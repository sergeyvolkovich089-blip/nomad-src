//! Sector-level media and their slices.
//!
//! A provider's disk is a run of sectors (512 B or 4 KiB). Partition
//! tables and FAT address it at that granularity, and a partition may
//! start on any sector (classic MBR partitions start at sector 63), so
//! the 4 KiB block translation hlfs wants happens above the partition
//! offset, in [`Slice`], never below it.
//!
//! [`Slice`] is a window of one shared disk: the whole medium or one
//! partition. It is a block device for both engines: `hlfs` (4 KiB
//! blocks) and `hadris` (the disk's own sectors).

use alloc::{boxed::Box, sync::{Arc, Weak}, vec, vec::Vec};

use crate::sync::{Guard, Lock, now_ms, relax};
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use hadris_io::{Error, ErrorKind, ErrorType};
use hadris_storage::{BlockIndex, BlockSize};
use hlfs::consts::BLK;
use hlfs::err::{HlfsError, HlfsResult};

/// Why a sector transfer failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskError {
    Io,
    Bounds,
    ReadOnly,
    /// The disk is flushing, and the reader does not wait ([`Haste`]).
    Busy,
}

impl fmt::Display for DiskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DiskError::Io => "disk transfer failed",
            DiskError::Bounds => "sector range outside the slice",
            DiskError::ReadOnly => "medium is read-only",
            DiskError::Busy => "the disk is flushing",
        })
    }
}

impl core::error::Error for DiskError {}

/// A medium addressed in sectors.
pub trait Sectors {
    /// Bytes per sector: a power of two from 512 to 4096.
    fn sector_size(&self) -> u32;
    fn sectors(&self) -> u64;
    /// `buf` holds whole sectors; implementations split large transfers.
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DiskError>;
    fn write(&mut self, lba: u64, data: &[u8], fua: bool) -> Result<(), DiskError>;
    fn flush(&mut self) -> Result<(), DiskError>;
    /// The most bytes one device round trip moves (reads of more are
    /// split by the device itself; this only sizes readahead).
    fn max_transfer(&self) -> usize {
        BLK
    }
}

/// One medium, shared by its slices and by the threads that reach it
/// (the front and the medium's worker and flusher, [`crate::lanes`]).
pub struct Disk {
    sectors: Lock<Box<dyn Sectors + Send>>,
    /// The holder of the lock is in a flush: that takes much longer than a
    /// transfer.
    flushing: AtomicBool,
    max_transfer: usize,
    /// Jobs that wait for the end of a flush ([`Self::courtesy`]).
    waiting: AtomicU32,
    /// How long the last flush took.
    flush_ms: AtomicU64,
    /// The last field: it goes when the device is closed.
    open: Arc<()>,
}

/// The least a flush gives way to those who wait: a slow stick reads a piece
/// of a job (`lanes::FILL_CHUNK`) in this time.
const COURTESY_MS: u64 = 100;

pub type SharedDisk = Arc<Disk>;

impl Disk {
    pub fn shared(sectors: Box<dyn Sectors + Send>) -> SharedDisk {
        let max_transfer = sectors.max_transfer();
        Arc::new(Self {
            sectors: Lock::new(sectors),
            flushing: AtomicBool::new(false),
            max_transfer,
            waiting: AtomicU32::new(0),
            flush_ms: AtomicU64::new(0),
            open: Arc::new(()),
        })
    }

    /// Alive until the device under it is closed.
    pub fn open(&self) -> Weak<()> {
        Arc::downgrade(&self.open)
    }

    /// A job starts or stops waiting for a flush to end.
    pub fn wait(&self, waits: bool) {
        if waits {
            self.waiting.fetch_add(1, Ordering::Relaxed);
        } else {
            self.waiting.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Before a flush, with nothing locked: those who waited for the last
    /// one go first. Flushes in a row would leave them the disk for moments
    /// only; so they get as much time as that flush took.
    pub fn courtesy(&self) {
        let Some(start) = now_ms() else { return };
        let limit = self.flush_ms.load(Ordering::Relaxed).max(COURTESY_MS);
        while self.waiting.load(Ordering::Relaxed) != 0 && now_ms().is_some_and(|now| now - start < limit) {
            relax();
        }
    }

    pub fn into_inner(self) -> Box<dyn Sectors + Send> {
        self.sectors.into_inner()
    }

    pub fn lock(&self) -> Guard<'_, Box<dyn Sectors + Send>> {
        self.sectors.lock()
    }

    pub fn flushing(&self) -> bool {
        self.flushing.load(Ordering::Acquire)
    }

    /// Everything written before is on the media. `begun` runs as soon as
    /// the others see [`Self::flushing`].
    pub fn flush(&self, begun: impl FnOnce()) -> Result<(), DiskError> {
        let mut sectors = self.lock();
        self.flushing.store(true, Ordering::Release);
        begun();
        let start = now_ms();
        let flushed = sectors.flush();
        let took = now_ms().zip(start).map_or(0, |(now, start)| now.saturating_sub(start));
        self.flush_ms.store(took, Ordering::Relaxed);
        self.flushing.store(false, Ordering::Release);
        flushed
    }
}

/// Whether the volume over a [`Slice`] waits for a flush of the disk. It may
/// take seconds, and whoever waits for it inside the volume keeps everybody
/// else out of it. The volume's lock holder decides ([`crate::shared`]).
#[derive(Default)]
pub struct Haste {
    on: AtomicBool,
    refused: AtomicBool,
}

impl Haste {
    /// From now on reads during a flush are refused, or wait again.
    pub fn set(&self, on: bool) {
        self.on.store(on, Ordering::Relaxed);
    }

    /// A read was refused since the last call. The volume may not have
    /// passed the refusal on: what it answered is worth nothing.
    pub fn refused(&self) -> bool {
        self.refused.swap(false, Ordering::Relaxed)
    }
}

/// A window of a shared disk, in the disk's sectors.
#[derive(Clone)]
pub struct Slice {
    disk: SharedDisk,
    haste: Arc<Haste>,
    start: u64,
    len: u64,
    sector: u32,
    read_only: bool,
}

impl Slice {
    pub fn whole(disk: SharedDisk, read_only: bool) -> Self {
        let (sector, len) = {
            let d = disk.lock();
            (d.sector_size(), d.sectors())
        };
        Self { disk, haste: Arc::default(), start: 0, len, sector, read_only }
    }

    /// The sub-window `[start, start + len)` in this slice's sectors.
    pub fn sub(&self, start: u64, len: u64) -> Option<Self> {
        let end = start.checked_add(len)?;
        (len > 0 && end <= self.len).then(|| Self { start: self.start + start, len, haste: Arc::default(), ..self.clone() })
    }

    /// The same window, open to writes: the one partition of a protected
    /// medium the system owns ([`crate::media`]).
    pub(crate) fn unprotected(self) -> Self {
        self.with_read_only(false)
    }

    pub(crate) fn with_read_only(self, read_only: bool) -> Self {
        Self { read_only, ..self }
    }

    pub fn disk(&self) -> &SharedDisk {
        &self.disk
    }

    /// Shared with this slice's clones: the volume has one of them.
    pub fn haste(&self) -> &Haste {
        &self.haste
    }

    pub fn start(&self) -> u64 {
        self.start
    }

    pub fn sectors(&self) -> u64 {
        self.len
    }

    pub fn sector_size(&self) -> u32 {
        self.sector
    }

    pub fn read_only(&self) -> bool {
        self.read_only
    }

    pub fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), DiskError> {
        let at = self.locate(lba, buf.len())?;
        let hurry = self.haste.on.load(Ordering::Relaxed);
        let Some(mut disk) = self.disk.sectors.lock_unless(&|| hurry && self.disk.flushing()) else {
            self.haste.refused.store(true, Ordering::Relaxed);
            return Err(DiskError::Busy);
        };
        disk.read(at, buf)
    }

    pub fn write_sectors(&self, lba: u64, data: &[u8], fua: bool) -> Result<(), DiskError> {
        if self.read_only {
            return Err(DiskError::ReadOnly);
        }
        let at = self.locate(lba, data.len())?;
        self.disk.lock().write(at, data, fua)
    }

    pub fn flush_disk(&self) -> Result<(), DiskError> {
        self.disk.flush(|| ())
    }

    /// Zeroes `count` sectors from `lba`, clamped to the slice.
    pub fn zero(&self, lba: u64, count: u64) -> Result<(), DiskError> {
        let count = count.min(self.len.saturating_sub(lba));
        let sector = u64::from(self.sector);
        let per = (self.disk.max_transfer.max(BLK) as u64 / sector).min(count.max(1));
        let chunk = vec![0u8; (per * sector) as usize];
        let mut done = 0;
        while done < count {
            let n = per.min(count - done);
            self.write_sectors(lba + done, &chunk[..(n * sector) as usize], false)?;
            done += n;
        }
        Ok(())
    }

    fn locate(&self, lba: u64, bytes: usize) -> Result<u64, DiskError> {
        let sector = u64::from(self.sector);
        let count = bytes as u64 / sector;
        if bytes as u64 % sector != 0 || lba.checked_add(count).is_none_or(|end| end > self.len) {
            return Err(DiskError::Bounds);
        }
        Ok(self.start + lba)
    }

    fn per_block(&self) -> Option<u64> {
        (self.sector as usize <= BLK && BLK % self.sector as usize == 0).then(|| (BLK / self.sector as usize) as u64)
    }
}

fn hlfs_error(error: DiskError) -> HlfsError {
    match error {
        DiskError::Bounds => HlfsError::Range,
        other => HlfsError::Io(alloc::string::ToString::to_string(&other)),
    }
}

impl hlfs::block::BlockDevice for Slice {
    fn nblocks(&self) -> u64 {
        self.per_block().map_or(0, |per| self.len / per)
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
        self.check_lba(lba)?;
        let per = self.per_block().ok_or(HlfsError::Range)?;
        self.read_sectors(lba * per, buf).map_err(hlfs_error)
    }

    fn write_block(&mut self, lba: u64, data: &[u8; BLK], fua: bool) -> HlfsResult<()> {
        self.check_lba(lba)?;
        let per = self.per_block().ok_or(HlfsError::Range)?;
        self.write_sectors(lba * per, data, fua).map_err(hlfs_error)
    }

    // `locate` holds a run to the slice's end.
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> HlfsResult<()> {
        let at = self.per_block().and_then(|per| lba.checked_mul(per)).ok_or(HlfsError::Range)?;
        self.read_sectors(at, buf).map_err(hlfs_error)
    }

    fn write_blocks(&mut self, lba: u64, data: &[u8]) -> HlfsResult<()> {
        let at = self.per_block().and_then(|per| lba.checked_mul(per)).ok_or(HlfsError::Range)?;
        self.write_sectors(at, data, false).map_err(hlfs_error)
    }

    fn max_transfer_blocks(&self) -> usize {
        (self.disk.max_transfer / BLK).max(1)
    }

    fn flush(&mut self) -> HlfsResult<()> {
        self.flush_disk().map_err(hlfs_error)
    }
}

fn hadris_error(error: DiskError) -> Error<DiskError> {
    let kind = match error {
        DiskError::Io | DiskError::Busy => ErrorKind::Io,
        DiskError::Bounds => ErrorKind::InvalidInput,
        DiskError::ReadOnly => ErrorKind::ReadOnly,
    };
    Error::device(error, "disk transfer").with_kind(kind)
}

impl ErrorType for Slice {
    type Error = DiskError;
}

impl hadris_storage::sync::BlockDevice for Slice {
    fn block_size(&self) -> BlockSize {
        BlockSize::new(self.sector).unwrap_or(BlockSize::new(512).unwrap())
    }

    fn block_count(&self) -> u64 {
        self.len
    }

    fn writable(&self) -> bool {
        !self.read_only
    }

    fn read_blocks(&mut self, first: BlockIndex, buf: &mut [u8]) -> Result<(), Error<DiskError>> {
        self.read_sectors(first.get(), buf).map_err(hadris_error)
    }

    fn write_blocks(&mut self, first: BlockIndex, buf: &[u8]) -> Result<(), Error<DiskError>> {
        self.write_sectors(first.get(), buf, false).map_err(hadris_error)
    }

    fn flush(&mut self) -> Result<(), Error<DiskError>> {
        self.flush_disk().map_err(hadris_error)
    }
}

/// Gathers writes that follow one another into pieces of the disk's largest
/// transfer: who makes a file system writes its tables block by block, and
/// on a rotating disk each write may cost a turn.
pub(crate) struct Gather<'a> {
    slice: &'a Slice,
    at: u64,
    run: Vec<u8>,
}

impl<'a> Gather<'a> {
    pub(crate) fn new(slice: &'a Slice) -> Self {
        Self { slice, at: 0, run: Vec::new() }
    }

    fn put(&mut self) -> Result<(), Error<DiskError>> {
        let run = core::mem::take(&mut self.run);
        if run.is_empty() { Ok(()) } else { self.slice.write_sectors(self.at, &run, false).map_err(hadris_error) }
    }
}

impl ErrorType for Gather<'_> {
    type Error = DiskError;
}

/// Who writes here ends with a `flush`: what is gathered goes out with it.
impl hadris_storage::sync::BlockDevice for Gather<'_> {
    fn block_size(&self) -> BlockSize {
        hadris_storage::sync::BlockDevice::block_size(self.slice)
    }

    fn block_count(&self) -> u64 {
        self.slice.sectors()
    }

    fn writable(&self) -> bool {
        !self.slice.read_only()
    }

    fn read_blocks(&mut self, first: BlockIndex, buf: &mut [u8]) -> Result<(), Error<DiskError>> {
        self.put()?;
        self.slice.read_sectors(first.get(), buf).map_err(hadris_error)
    }

    fn write_blocks(&mut self, first: BlockIndex, buf: &[u8]) -> Result<(), Error<DiskError>> {
        let next = self.at + (self.run.len() / self.slice.sector_size() as usize) as u64;
        if first.get() != next || self.run.len() + buf.len() > self.slice.disk.max_transfer {
            self.put()?;
            self.at = first.get();
        }
        self.run.extend_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error<DiskError>> {
        self.put()?;
        self.slice.flush_disk().map_err(hadris_error)
    }
}

/// The tables and directories of a FAT volume, read a run at a time and kept:
/// its driver looks each name up sector by sector, from the directory's
/// beginning. Writes go to the disk at once, and into what is kept.
pub(crate) struct Kept {
    slice: Slice,
    /// (the run's first sector, its bytes, asked for since the hand came by).
    runs: Vec<(u64, Vec<u8>, bool)>,
    hand: usize,
}

impl Kept {
    const RUN: usize = 16 * 1024;
    const MOST: usize = 64;

    pub(crate) fn new(slice: Slice) -> Self {
        Self { slice, runs: Vec::new(), hand: 0 }
    }

    /// The run from sector `at`; `None`: it cannot be had whole.
    fn run(&mut self, at: u64) -> Option<&[u8]> {
        let found = self.runs.iter().position(|run| run.0 == at);
        let place = match found {
            Some(place) => place,
            None => {
                let sector = self.slice.sector_size() as usize;
                let len = ((Self::RUN / sector) as u64).min(self.slice.sectors().checked_sub(at)?);
                let mut bytes = vec![0; len as usize * sector];
                self.slice.read_sectors(at, &mut bytes).ok()?;
                if self.runs.len() < Self::MOST {
                    self.runs.push((at, bytes, true));
                    self.runs.len() - 1
                } else {
                    while core::mem::take(&mut self.runs[self.hand].2) {
                        self.hand = (self.hand + 1) % Self::MOST;
                    }
                    let place = self.hand;
                    self.hand = (place + 1) % Self::MOST;
                    self.runs[place] = (at, bytes, true);
                    place
                }
            }
        };
        self.runs[place].2 = true;
        Some(&self.runs[place].1)
    }
}

impl ErrorType for Kept {
    type Error = DiskError;
}

impl hadris_storage::sync::BlockDevice for Kept {
    fn block_size(&self) -> BlockSize {
        hadris_storage::sync::BlockDevice::block_size(&self.slice)
    }

    fn block_count(&self) -> u64 {
        self.slice.sectors()
    }

    fn writable(&self) -> bool {
        !self.slice.read_only()
    }

    fn read_blocks(&mut self, first: BlockIndex, buf: &mut [u8]) -> Result<(), Error<DiskError>> {
        let sector = self.slice.sector_size() as usize;
        let per = (Self::RUN / sector) as u64;
        let (first, count) = (first.get(), (buf.len() / sector) as u64);
        let at = first / per * per;
        // Files are read in long pieces: they go by.
        if buf.len() < Self::RUN && first + count <= at + per {
            let from = (first - at) as usize * sector;
            if let Some(held) = self.run(at).and_then(|run| run.get(from..from + buf.len())) {
                buf.copy_from_slice(held);
                return Ok(());
            }
        }
        self.slice.read_sectors(first, buf).map_err(hadris_error)
    }

    fn write_blocks(&mut self, first: BlockIndex, buf: &[u8]) -> Result<(), Error<DiskError>> {
        let sector = u64::from(self.slice.sector_size());
        let (from, to) = (first.get() * sector, first.get() * sector + buf.len() as u64);
        let written = self.slice.write_sectors(first.get(), buf, false);
        self.runs.retain_mut(|(at, run, _)| {
            let (start, end) = (*at * sector, *at * sector + run.len() as u64);
            let (a, b) = (from.max(start), to.min(end));
            if a < b && written.is_ok() {
                run[(a - start) as usize..(b - start) as usize].copy_from_slice(&buf[(a - from) as usize..(b - from) as usize]);
            }
            // What a refused write left on the disk nobody knows.
            a >= b || written.is_ok()
        });
        self.hand = 0;
        written.map_err(hadris_error)
    }

    fn flush(&mut self) -> Result<(), Error<DiskError>> {
        self.slice.flush_disk().map_err(hadris_error)
    }
}

/// A disk that is only read, a run at a time: who reads a partition table
/// asks for it sector by sector.
pub(crate) struct Ahead {
    slice: Slice,
    at: u64,
    run: Vec<u8>,
    /// The run that cannot be had whole: its sectors are read one by one.
    broken: Option<u64>,
    /// Something asked for could not be read.
    pub(crate) failed: bool,
}

impl Ahead {
    const RUN: usize = 32 * 1024;

    pub(crate) fn new(slice: Slice) -> Self {
        Self { slice, at: 0, run: Vec::new(), broken: None, failed: false }
    }
}

impl ErrorType for Ahead {
    type Error = DiskError;
}

impl hadris_storage::sync::BlockDevice for Ahead {
    fn block_size(&self) -> BlockSize {
        hadris_storage::sync::BlockDevice::block_size(&self.slice)
    }

    fn block_count(&self) -> u64 {
        self.slice.sectors()
    }

    fn writable(&self) -> bool {
        false
    }

    fn read_blocks(&mut self, first: BlockIndex, buf: &mut [u8]) -> Result<(), Error<DiskError>> {
        let sector = self.slice.sector_size() as usize;
        let (first, count) = (first.get(), (buf.len() / sector) as u64);
        let held = |ahead: &Self| {
            let from = usize::try_from(first.checked_sub(ahead.at)?).ok()?.checked_mul(sector)?;
            Some(from..from.checked_add(buf.len())?).filter(|run| run.end <= ahead.run.len())
        };
        if held(self).is_none() {
            // The run that holds the first sector: at the disk's end the
            // array of a table lies before its header.
            let per = (Self::RUN / sector) as u64;
            let at = first / per * per;
            let len = per.min(self.slice.sectors().saturating_sub(at));
            let mut run = Vec::new();
            if first + count <= at + len && self.broken != Some(at) {
                run.resize(len as usize * sector, 0);
                if self.slice.read_sectors(at, &mut run).is_err() {
                    self.broken = Some(at);
                    run.clear();
                }
            }
            if run.is_empty() {
                let read = self.slice.read_sectors(first, buf);
                self.failed |= read.is_err();
                return read.map_err(hadris_error);
            }
            (self.at, self.run) = (at, run);
        }
        let run = held(self).ok_or_else(|| hadris_error(DiskError::Bounds))?;
        buf.copy_from_slice(&self.run[run]);
        Ok(())
    }

    fn write_blocks(&mut self, _first: BlockIndex, _buf: &[u8]) -> Result<(), Error<DiskError>> {
        Err(hadris_error(DiskError::ReadOnly))
    }

    fn flush(&mut self) -> Result<(), Error<DiskError>> {
        Ok(())
    }
}

/// A disk image that nothing may write to, with what was written to it kept
/// in memory: the root volume of a system started from a read-only medium.
/// It is as large as the image and forgets everything at power-off.
pub struct Overlay {
    image: &'static [u8],
    /// One place per [`BLK`] of the image; `None`: as in the image.
    changed: Vec<Option<Box<[u8]>>>,
}

impl Overlay {
    pub const SECTOR: usize = 512;

    pub fn new(image: &'static [u8]) -> Self {
        let mut changed = Vec::new();
        changed.resize_with(image.len().div_ceil(BLK), || None);
        Self { image, changed }
    }

    /// The parts of `len` bytes from sector `lba`, block by block:
    /// (block, offset in it, range of the caller's buffer).
    fn parts(&self, lba: u64, len: usize) -> Result<impl Iterator<Item = (usize, usize, core::ops::Range<usize>)> + use<>, DiskError> {
        let start = usize::try_from(lba).ok().and_then(|lba| lba.checked_mul(Self::SECTOR)).ok_or(DiskError::Bounds)?;
        let end = start.checked_add(len).ok_or(DiskError::Bounds)?;
        if len % Self::SECTOR != 0 || end > self.image.len() / Self::SECTOR * Self::SECTOR {
            return Err(DiskError::Bounds);
        }
        let mut at = start;
        Ok(core::iter::from_fn(move || {
            let (block, offset, from) = (at / BLK, at % BLK, at - start);
            let take = (BLK - offset).min(end - at);
            at += take;
            (take != 0).then_some((block, offset, from..from + take))
        }))
    }
}

impl Sectors for Overlay {
    fn sector_size(&self) -> u32 {
        Self::SECTOR as u32
    }

    fn sectors(&self) -> u64 {
        (self.image.len() / Self::SECTOR) as u64
    }

    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DiskError> {
        for (block, offset, range) in self.parts(lba, buf.len())? {
            let from = match &self.changed[block] {
                Some(own) => &own[offset..],
                None => &self.image[block * BLK + offset..],
            };
            let len = range.len();
            buf[range].copy_from_slice(&from[..len]);
        }
        Ok(())
    }

    fn write(&mut self, lba: u64, data: &[u8], _fua: bool) -> Result<(), DiskError> {
        for (block, offset, range) in self.parts(lba, data.len())? {
            let place = &mut self.changed[block];
            if place.is_none() {
                // No memory is this disk's error, not the server's end.
                let mut own = Vec::new();
                own.try_reserve_exact(BLK).map_err(|_| DiskError::Io)?;
                let old = &self.image[block * BLK..];
                own.extend_from_slice(&old[..old.len().min(BLK)]);
                own.resize(BLK, 0);
                *place = Some(own.into_boxed_slice());
            }
            if let Some(own) = place {
                own[offset..offset + range.len()].copy_from_slice(&data[range]);
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DiskError> {
        Ok(())
    }

    fn max_transfer(&self) -> usize {
        16 * BLK
    }
}

/// A disk in memory, for host tests and RAM-backed media.
pub struct MemDisk {
    pub data: Vec<u8>,
    sector: u32,
}

impl MemDisk {
    pub fn new(sectors: u64, sector: u32) -> Self {
        Self { data: vec![0; (sectors * u64::from(sector)) as usize], sector }
    }

    fn range(&self, lba: u64, len: usize) -> Result<core::ops::Range<usize>, DiskError> {
        let start = lba.checked_mul(u64::from(self.sector)).ok_or(DiskError::Bounds)? as usize;
        let end = start.checked_add(len).ok_or(DiskError::Bounds)?;
        if len % self.sector as usize != 0 || end > self.data.len() {
            return Err(DiskError::Bounds);
        }
        Ok(start..end)
    }
}

impl Sectors for MemDisk {
    fn sector_size(&self) -> u32 {
        self.sector
    }

    fn sectors(&self) -> u64 {
        self.data.len() as u64 / u64::from(self.sector)
    }

    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DiskError> {
        let range = self.range(lba, buf.len())?;
        buf.copy_from_slice(&self.data[range]);
        Ok(())
    }

    fn write(&mut self, lba: u64, data: &[u8], _fua: bool) -> Result<(), DiskError> {
        let range = self.range(lba, data.len())?;
        self.data[range].copy_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DiskError> {
        Ok(())
    }

    fn max_transfer(&self) -> usize {
        16 * BLK
    }
}

/// A [`MemDisk`] handed out as a shared disk, with a handle to inspect it.
pub fn shared(disk: MemDisk) -> SharedDisk {
    Disk::shared(Box::new(disk))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hlfs::block::BlockDevice as _;

    #[test]
    fn a_partition_at_an_odd_sector_still_serves_whole_blocks() {
        let whole = Slice::whole(shared(MemDisk::new(200, 512)), false);
        let mut part = whole.sub(63, 80).unwrap();
        assert_eq!(part.nblocks(), 10);
        part.write_block(1, &[7; BLK], false).unwrap();
        let mut sector = [0; 512];
        whole.read_sectors(63 + 8, &mut sector).unwrap();
        assert_eq!(sector, [7; 512]);
        assert!(part.read_block(10, &mut [0; BLK]).is_err());
        assert!(whole.sub(150, 51).is_none());
        assert_eq!(part.read_sectors(79, &mut [0; 1024]), Err(DiskError::Bounds));
    }

    #[test]
    fn an_overlay_keeps_changes_and_leaves_the_image() {
        // 5 blocks and a half: the last one is not whole.
        let image: &'static [u8] = Vec::leak((0..5 * BLK + 2048).map(|i| (i / 512) as u8).collect());
        let before = image.to_vec();
        let mut disk = Overlay::new(image);
        let mut model = before.clone();
        assert_eq!(disk.sectors(), (image.len() / 512) as u64);
        // Across blocks, inside one, at the very end, again over the same place.
        for (n, (lba, sectors)) in [(6u64, 5usize), (17, 1), (40, 4), (0, 44), (7, 9), (43, 1)].into_iter().enumerate() {
            let data = vec![0xA0 + n as u8; sectors * 512];
            disk.write(lba, &data, false).unwrap();
            model[lba as usize * 512..][..data.len()].copy_from_slice(&data);
            let mut all = vec![0; model.len()];
            disk.read(0, &mut all).unwrap();
            assert_eq!(all, model);
            let mut one = [0; 512];
            disk.read(lba + sectors as u64 - 1, &mut one).unwrap();
            assert_eq!(one, [0xA0 + n as u8; 512]);
        }
        assert_eq!(image, before);
        assert_eq!(disk.write(44, &[0; 512], false), Err(DiskError::Bounds));
        assert_eq!(disk.read(43, &mut [0; 1024]), Err(DiskError::Bounds));
        assert_eq!(disk.read(0, &mut [0; 100]), Err(DiskError::Bounds));
        assert_eq!(disk.read(u64::MAX, &mut [0; 512]), Err(DiskError::Bounds));
    }

    #[test]
    fn what_is_kept_of_a_volume_is_what_the_disk_holds() {
        use hadris_storage::sync::BlockDevice as _;
        // 3 MiB and a bit: more runs than are kept, the last one not whole.
        let disk = shared(MemDisk::new(6005, 512));
        let slice = Slice::whole(disk, false);
        let mut kept = Kept::new(slice.clone());
        let mut seed = 7u64;
        let mut next = |most: u64| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) % most
        };
        for turn in 0..6000 {
            let len = 1 + next(if turn % 9 == 0 { 70 } else { 8 });
            let at = next(6005 - len + 1);
            let mut bytes = vec![0; len as usize * 512];
            if next(3) == 0 {
                bytes.fill(turn as u8);
                kept.write_blocks(BlockIndex::new(at), &bytes).unwrap();
            } else {
                let mut there = bytes.clone();
                kept.read_blocks(BlockIndex::new(at), &mut bytes).unwrap();
                slice.read_sectors(at, &mut there).unwrap();
                assert_eq!(bytes, there, "turn {turn}: {len} sectors from {at}");
            }
        }
        assert_eq!(kept.runs.len(), Kept::MOST);
        assert!(kept.read_blocks(BlockIndex::new(6004), &mut [0; 1024]).is_err());
        assert!(kept.read_blocks(BlockIndex::new(9000), &mut [0; 512]).is_err());
    }

    #[test]
    fn a_read_only_slice_refuses_writes_before_the_disk_sees_them() {
        let whole = Slice::whole(shared(MemDisk::new(16, 512)), true);
        assert_eq!(whole.write_sectors(0, &[1; 512], false), Err(DiskError::ReadOnly));
        assert!(!hadris_storage::sync::BlockDevice::writable(&whole));
    }
}
