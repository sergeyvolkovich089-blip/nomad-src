//! Block media announced by the storage supervisor. Failed probes leave
//! the device available for explicit formatting or another mount attempt.
//!
//! ## Volumes
//!
//! A medium is one disk of sectors; its volumes are what mounts. The
//! probe order decides what the disk is:
//!
//! 1. HLFS on the whole disk (its superblocks are unambiguous, and a
//!    whole-disk HLFS never carries a table);
//! 2. a GPT (or hybrid) table: one volume per partition;
//! 3. FAT or exFAT on the whole disk ("superfloppy" sticks): their boot
//!    sector also ends in 55 AA, so it is tried before reading an MBR;
//! 4. an MBR table: one volume per partition, logical ones included;
//! 5. otherwise the whole disk, unformatted.
//!
//! The whole-disk volume takes the medium's name; partition `n` (the
//! table slot plus one, so MBR logicals start at 5) takes `name.n`.
//! Each volume tries HLFS, then FAT, then exFAT.
//!
//! Formatting and repartitioning erase the signatures the probe trusts
//! (table copies at both ends, the three HLFS superblocks), so a stale
//! layout can never win over the new one.

use alloc::{boxed::Box, collections::BTreeMap, format, string::String, sync::Weak, vec, vec::Vec};

use core::sync::atomic::{AtomicUsize, Ordering};

use fs::{FormatFrame, PartitionFrame};
use hadris_fat::exfat::sync::ExFatFs;
use hadris_fat::sync::FatFs;
use hadris_fs::{DateTime, ErrorKind, Guid, MountOptions};
use hadris_part::{DiskLayout, MbrType, PartitionKind, PartitionSpec, PartitionTable, Size};
use hlfs::{block::BlockDevice, consts::BLK, mkfs, volume::Volume};

use crate::backend::FsBackend;
use crate::disk::{Disk, Gather, Kept, Sectors, Slice};
use crate::hadris_backend::{CLOCK, HadrisBackend, MutationClock};
use crate::hlfs_backend::HlfsBackend;
use crate::install::{Claim, Listing};
use crate::server::Vfs;
use crate::shared::{BackendCell, SharedBackend};

/// Bytes wiped at each end of a slice before it gets a new layout:
/// covers a GPT (header and 128 entries) on 512 B and 4 KiB sectors.
const WIPE_BYTES: u64 = 64 * 1024;

/// The disk connection is created only after an arrival passes validation.
pub type Connect = dyn FnMut(u64, usize) -> Result<Device, u64>;

pub struct Device {
    pub disk: Box<dyn Sectors + Send>,
    pub read_only: bool,
}

/// A volume's engine: `Send`, because the medium's worker reads and
/// writes through it beside the front (`crate::shared`).
type Backing = Box<dyn FsBackend + Send>;

type Opened = Result<Backing, u64>;

pub(crate) struct Vol {
    pub(crate) name: String,
    /// 0 for the whole disk, else the table slot plus one.
    pub(crate) part: u32,
    /// The GPT unique partition GUID (on-disk bytes), when there is one.
    pub(crate) guid: Option<[u8; 16]>,
    pub(crate) slice: Slice,
    pub(crate) backend: Option<usize>,
    /// The mounted engine, shared with the VFS's face of it.
    cell: Option<BackendCell>,
}

/// A medium is either the system's as a whole ([`fs::FS_MEDIA_WHOLE`]) or
/// protected: `whole` and all its slices refuse writes, except the root
/// volume's partition, and that is the only one mounted unasked. A provider
/// that says nothing, or a root GUID the disk does not have, leaves a disk
/// nobody can write to.
///
/// While an installer has a place on it ([`crate::install`]), its two
/// partitions are the only writable ones of either kind.
pub(crate) struct Medium {
    pub(crate) name: String,
    /// What the maker calls the disk; may be empty.
    pub(crate) model: String,
    pub(crate) protected: bool,
    /// The device refuses writes by itself.
    pub(crate) media_ro: bool,
    pub(crate) whole: Slice,
    slot: usize,
    pub(crate) volumes: Vec<Vol>,
    pub(crate) claim: Option<Claim>,
    /// For the installer's plane; `None`: to be read.
    pub(crate) listing: Option<Listing>,
    /// How many times in a row it could not be read.
    pub(crate) misread: u8,
}

#[derive(Default)]
pub struct Media {
    pub(crate) entries: BTreeMap<u64, Medium>,
    /// The disk the system was started from, by GUID, when its own root is
    /// elsewhere (`fs.boot.disk`): no place for another system.
    pub(crate) started_from: Option<[u8; 16]>,
    /// The connection slots of removed media, until their disks are closed.
    leaving: Vec<(usize, Weak<()>)>,
}

/// The text form of a GUID (`fs.root.guid`) as its 16 on-disk bytes.
pub fn parse_guid(text: &str) -> Option<[u8; 16]> {
    text.parse::<hadris_part::Guid>().ok().map(|g| g.to_bytes())
}

pub(crate) fn hadris_status(kind: ErrorKind) -> u64 {
    match kind {
        ErrorKind::NoSpace | ErrorKind::FileTooLarge => fs::FS_E_NOSPC,
        ErrorKind::InvalidInput | ErrorKind::LimitExceeded | ErrorKind::NameTooLong => fs::FS_E_BAD_PATH,
        ErrorKind::ReadOnly => fs::FS_E_READ_ONLY,
        ErrorKind::Unsupported => fs::FS_E_UNSUPPORTED,
        _ => fs::FS_E_IO,
    }
}

/// Whether the slice is an HLFS volume, damaged or not: the first
/// superblock's magic, or either copy parsing (a wiped first block must
/// still reach the checker, which reports it).
pub(crate) fn hlfs_signature(slice: &Slice) -> bool {
    use hlfs::format::superblock::Superblock;
    let mut dev = slice.clone();
    let mut buf = [0u8; BLK];
    if dev.read_block(0, &mut buf).is_ok() && buf[..4] == hlfs::consts::MAGIC_HLFS.to_le_bytes() {
        return true;
    }
    let (_, c, b) = Superblock::copies(dev.nblocks());
    [c, b].into_iter().any(|lba| {
        lba != 0 && lba < dev.nblocks() && dev.read_block(lba, &mut buf).is_ok() && Superblock::parse(&buf).is_ok()
    })
}

fn say(line: &str) {
    nomad::log::log(line.as_bytes());
}

/// Blocks a volume's cache may grow to: a share of the memory the server is
/// born with ([`set_cache_room`]).
static CACHE_BLOCKS: AtomicUsize = AtomicUsize::new(hlfs::cache::DEFAULT_CACHE_BLOCKS);

/// A 16th of `pages`, from 4 MiB to 1 GiB: a program started again and the
/// libraries that each run of a compiler reads should come from memory.
pub fn set_cache_room(pages: u64) {
    let blocks = (pages / 16).clamp(hlfs::cache::DEFAULT_CACHE_BLOCKS as u64, 1 << 18);
    CACHE_BLOCKS.store(blocks as usize, Ordering::Relaxed);
}

fn open_hlfs(slice: &Slice) -> Option<Backing> {
    // The block cache (2026-12-09): directories, heads and group
    // headers re-read from the cache; sequential reads ride readahead.
    match Volume::mount(hlfs::cache::CachedDevice::with_capacity(slice.clone(), CACHE_BLOCKS.load(Ordering::Relaxed))) {
        Ok(volume) => {
            if let Some(txn) = volume.log_damaged {
                say(&format!("fs: hlfs journal damaged at {txn}: what came after is gone"));
            }
            if volume.losses > 0 {
                say(&format!("fs: hlfs: synced bytes of {} files have nowhere to go: a page or a map is damaged", volume.losses));
            }
            if volume.unkept > 0 {
                say("fs: hlfs: the history is damaged: earlier states of files are not kept");
            }
            Some(Box::new(HlfsBackend::with_read_only(volume, slice.read_only())))
        }
        Err(error) => {
            if hlfs_signature(slice) {
                say(&format!("fs: hlfs volume refused: {error}"));
            }
            None
        }
    }
}

fn mount_options(slice: &Slice) -> MountOptions {
    let options = MountOptions::new().with_clock(&CLOCK);
    if slice.read_only() { options.read_only() } else { options }
}

fn open_fat(slice: &Slice) -> Option<Backing> {
    if let Ok(fat) = FatFs::mount(Kept::new(slice.clone()), mount_options(slice)) {
        return Some(Box::new(HadrisBackend::new(fat)));
    }
    let exfat = ExFatFs::mount(Kept::new(slice.clone()), mount_options(slice)).ok()?;
    Some(Box::new(HadrisBackend::new(exfat)))
}

fn open(slice: &Slice) -> Opened {
    open_hlfs(slice).or_else(|| open_fat(slice)).ok_or(fs::FS_E_IO)
}

/// The medium's volumes, with any backend the probe already opened.
fn layout(whole: &Slice) -> Vec<(u32, Option<[u8; 16]>, Slice, Option<Backing>)> {
    if let Some(backend) = open_hlfs(whole) {
        return vec![(0, None, whole.clone(), Some(backend))];
    }
    // Of a table with an unreadable copy the other one is enough to mount.
    let (table, _) = crate::install::read_table(whole);
    let gpt = table.as_ref().is_some_and(|disk| !matches!(disk.table(), PartitionTable::Mbr(_)));
    if !gpt && let Some(backend) = open_fat(whole) {
        return vec![(0, None, whole.clone(), Some(backend))];
    }
    let parts: Vec<_> = table
        .iter()
        .flat_map(|disk| disk.partitions())
        .filter_map(|p| {
            let guid = p.unique_guid().map(|g| g.to_bytes());
            Some((p.slot() as u32 + 1, guid, whole.sub(p.start(), p.len())?, None))
        })
        .collect();
    if parts.is_empty() { vec![(0, None, whole.clone(), None)] } else { parts }
}

/// Erases what the probe would recognize: both ends (tables, boot
/// sectors) and the HLFS superblock copies.
pub(crate) fn wipe(slice: &Slice) -> Result<(), u64> {
    let sector = u64::from(slice.sector_size());
    let edge = WIPE_BYTES / sector;
    let io = |_| fs::FS_E_IO;
    slice.zero(0, edge).map_err(io)?;
    slice.zero(slice.sectors().saturating_sub(edge), edge).map_err(io)?;
    let blocks = BlockDevice::nblocks(slice);
    if blocks > 0 {
        let per = BLK as u64 / sector;
        let (a, c, b) = hlfs::format::superblock::Superblock::copies(blocks);
        for block in [a, c, b] {
            slice.zero(block * per, per).map_err(io)?;
        }
    }
    slice.flush_disk().map_err(io)
}

/// Writes an empty file system of `engine`, its request checked before the
/// first write. `fresh`: no volume ever had this UUID.
pub(crate) fn make(slice: &mut Slice, engine: u64, frame: &FormatFrame, now_ms: u64, fresh: bool) -> Result<(), u64> {
        let label = frame.label_text();
        let serial = u32::from_le_bytes(frame.uuid[..4].try_into().unwrap());
        let time = DateTime::new((now_ms / 1000) as i64, 0).map_err(|_| fs::FS_E_BAD_PATH)?;
        let offset = slice.start() * u64::from(slice.sector_size());
        match engine {
            fs::FS_FORMAT_HLFS => {}
            fs::FS_FORMAT_FAT => {
                if label.is_some_and(|l| hadris_fat::VolumeLabel::new(l).is_err()) {
                    return Err(fs::FS_E_BAD_PATH);
                }
            }
            fs::FS_FORMAT_EXFAT => {
                if label.is_some_and(|l| hadris_fat::exfat::VolumeLabel::new(l).is_err()) {
                    return Err(fs::FS_E_BAD_PATH);
                }
            }
            _ => return Err(fs::FS_E_UNSUPPORTED),
        }
        wipe(slice)?;
        MutationClock::set(now_ms);
        match engine {
            fs::FS_FORMAT_HLFS => {
                let options = mkfs::MkfsOpts {
                    vol_blocks: BlockDevice::nblocks(slice),
                    journal_len_blocks: 0,
                    ag_size_blocks: 0,
                    cluster_cap: 0,
                    uuid: frame.uuid,
                    time_ns: hlfs::consts::EPOCH_OFFSET_UNIX_NS.saturating_add(now_ms.saturating_mul(1_000_000)),
                    embed: Vec::new(),
                };
                let made = if fresh { mkfs::mkfs_fresh(slice, &options) } else { mkfs::mkfs(slice, &options) };
                made.map_err(HlfsBackend::<Slice>::status)?;
            }
            fs::FS_FORMAT_FAT => {
                let mut options = hadris_fat::FatOptions::new()
                    .with_serial(serial)
                    .with_time(time)
                    .with_partition_offset(offset);
                if let Some(label) = label.and_then(|l| hadris_fat::VolumeLabel::new(l).ok()) {
                    options = options.with_label(label);
                }
                hadris_fat::sync::format(&mut Gather::new(slice), &options).map_err(|e| hadris_status(e.kind()))?;
            }
            _ => {
                let mut options = hadris_fat::exfat::ExFatOptions::new()
                    .with_serial(serial)
                    .with_time(time)
                    .with_volume_guid(Some(Guid::from_bytes(frame.uuid)))
                    .with_partition_offset(offset);
                if let Some(label) = label.and_then(|l| hadris_fat::exfat::VolumeLabel::new(l).ok()) {
                    options = options.with_label(label);
                }
                hadris_fat::exfat::sync::format(&mut Gather::new(slice), &options).map_err(|e| hadris_status(e.kind()))?;
            }
        }
        slice.flush_disk().map_err(|_| fs::FS_E_IO)
}

impl Medium {
    fn volume_name(&self, part: u32) -> String {
        if part == 0 { self.name.clone() } else { format!("{}.{part}", self.name) }
    }

    fn mounted(&self) -> bool {
        self.volumes.iter().any(|v| v.backend.is_some())
    }

    /// Replaces the volumes from a fresh probe. The engines it opened by the
    /// way, and the only partition to mount, if there is a choice.
    pub(crate) fn probe(&mut self, vfs: &Vfs) -> (Vec<Option<Backing>>, Option<u32>) {
        let mut found = layout(&self.whole);
        let mut only = None;
        if let Some(claim) = &self.claim {
            for (_, _, slice, _) in &mut found {
                let read_only = self.media_ro || !claim.covers(slice);
                *slice = slice.clone().with_read_only(read_only);
            }
        } else if self.protected {
            // The first match: a second partition with this GUID is a copy.
            let root = found.iter_mut().find(|(_, guid, ..)| vfs.wants_root(*guid));
            const NONE: u32 = u32::MAX;
            only = Some(root.as_ref().map_or(NONE, |(part, ..)| *part));
            if let Some((_, _, slice, _)) = root.filter(|_| !self.media_ro) {
                *slice = slice.clone().unprotected();
            }
        }
        let mut opened = Vec::with_capacity(found.len());
        self.volumes = found
            .into_iter()
            .map(|(part, guid, slice, backend)| {
                opened.push(backend);
                Vol { name: self.volume_name(part), part, guid, slice, backend: None, cell: None }
            })
            .collect();
        (opened, only)
    }

    /// A fresh probe, and the volumes mounted.
    pub(crate) fn rescan(&mut self, vfs: &mut Vfs) -> Result<(), u64> {
        let (opened, only) = self.probe(vfs);
        self.mount(vfs, opened, only)
    }

    /// Mounts every unmounted volume (or only partition `only`).
    /// Succeeds if any volume is mounted.
    pub(crate) fn mount(&mut self, vfs: &mut Vfs, mut opened: Vec<Option<Backing>>, only: Option<u32>) -> Result<(), u64> {
        opened.resize_with(self.volumes.len(), || None);
        let mut failure = None;
        for (vol, opened) in self.volumes.iter_mut().zip(opened) {
            if vol.backend.is_some() || only.is_some_and(|part| part != vol.part) {
                continue;
            }
            let attempt = vfs.check_media_name(&vol.name).and_then(|()| opened.map_or_else(|| open(&vol.slice), Ok));
            match attempt {
                Ok(backend) => {
                    let cell = crate::shared::cell_on(backend, vol.slice.clone());
                    let face: Box<dyn FsBackend> = Box::new(SharedBackend(cell.clone()));
                    vol.backend = Some(if vfs.wants_root(vol.guid) {
                        vfs.mount_root(&vol.name, face)
                    } else {
                        vfs.mount_media(&vol.name, face)
                    });
                    vol.cell = Some(cell);
                }
                Err(status) => {
                    failure.get_or_insert(status);
                }
            }
        }
        match failure {
            _ if self.mounted() => Ok(()),
            Some(status) => Err(status),
            None if self.protected => Err(fs::FS_E_NOT_FOUND),
            None => Ok(()),
        }
    }

    pub(crate) fn unmount(&mut self, vfs: &mut Vfs, eject: bool) -> Result<(), u64> {
        if eject && self.volumes.iter().filter_map(|v| v.backend).any(|b| vfs.media_busy(b)) {
            return Err(fs::FS_E_BUSY);
        }
        for vol in &mut self.volumes {
            if let Some(backend) = vol.backend {
                vfs.unmount_media(backend, eject)?;
                vol.backend = None;
                vol.cell = None;
            }
        }
        Ok(())
    }

    /// Volumes must be unmounted and the disk writable before a layout change.
    fn writable(&self) -> Result<(), u64> {
        if self.mounted() {
            return Err(fs::FS_E_BUSY);
        }
        if self.whole.read_only() {
            return Err(fs::FS_E_READ_ONLY);
        }
        Ok(())
    }
}

impl Media {
    /// The inner result is the mount attempt: the backend of the first
    /// mounted volume. The outer result reports whether the event was
    /// accepted and the connection retained.
    pub fn arrive(
        &mut self,
        vfs: &mut Vfs,
        id: u64,
        name: &str,
        flags: u64,
        connect: impl FnOnce(usize) -> Result<Device, u64>,
    ) -> Result<Result<usize, u64>, u64> {
        let taken = |m: &Medium| m.name == name || m.volumes.iter().any(|v| v.name == name);
        if self.entries.contains_key(&id) || self.entries.values().any(taken) {
            return Err(fs::FS_E_EXISTS);
        }
        vfs.check_media_name(name)?;
        // The lowest free connection slot — no count of its own
        // (2026-12-09; it was 16): the slot picks the device ring's VA,
        // and the connect answers BUSY when that window is spent.
        // A removed medium keeps its window while a worker is still in it.
        self.leaving.retain(|(_, open)| open.strong_count() != 0);
        let taken = |slot| self.entries.values().any(|m| m.slot == slot) || self.leaving.iter().any(|&(s, _)| s == slot);
        let slot = (0..).find(|&slot| !taken(slot)).ok_or(fs::FS_E_BUSY)?;
        let Device { disk, read_only } = connect(slot)?;
        let protected = flags & fs::FS_MEDIA_WHOLE == 0;
        let mut medium = Medium {
            name: String::from(name),
            model: String::new(),
            protected,
            media_ro: read_only,
            whole: Slice::whole(Disk::shared(disk), read_only || protected),
            slot,
            volumes: Vec::new(),
            claim: None,
            listing: None,
            misread: 0,
        };
        let status = medium.rescan(vfs).map(|()| medium.volumes.iter().find_map(|v| v.backend).unwrap_or(0));
        self.entries.insert(id, medium);
        Ok(status)
    }

    /// The maker's name of a disk that arrived.
    pub fn describe(&mut self, id: u64, model: String) {
        if let Some(medium) = self.entries.get_mut(&id) {
            medium.model = model;
        }
    }

    pub(crate) fn medium(&mut self, id: u64) -> Result<&mut Medium, u64> {
        self.entries.get_mut(&id).ok_or(fs::FS_E_NOT_FOUND)
    }

    pub fn mount(&mut self, vfs: &mut Vfs, id: u64) -> Result<(), u64> {
        let medium = self.medium(id)?;
        if medium.claim.is_some() {
            return Err(fs::FS_E_BUSY);
        }
        medium.mount(vfs, Vec::new(), None)
    }

    pub fn eject(&mut self, vfs: &mut Vfs, id: u64) -> Result<(), u64> {
        let medium = self.medium(id)?;
        medium.unmount(vfs, true)?;
        if medium.claim.take().is_some() {
            let _ = medium.probe(vfs);
        }
        Ok(())
    }

    pub fn remove(&mut self, vfs: &mut Vfs, id: u64) -> Result<(), u64> {
        let mut medium = self.entries.remove(&id).ok_or(fs::FS_E_NOT_FOUND)?;
        self.leaving.push((medium.slot, medium.whole.disk().open()));
        medium.unmount(vfs, false)
    }

    pub(crate) fn backends(&self, id: u64) -> Vec<usize> {
        self.entries.get(&id).into_iter()
            .flat_map(|medium| medium.volumes.iter().filter_map(|volume| volume.backend))
            .collect()
    }

    /// The mounted volumes' data-plane routes: (VFS backend index, the
    /// medium's connection slot — its worker lane's key, the engine).
    pub fn routes(&self) -> Vec<(usize, usize, BackendCell)> {
        self.entries
            .values()
            .flat_map(|m| m.volumes.iter().filter_map(move |v| Some((v.backend?, m.slot, v.cell.clone()?))))
            .collect()
    }

    /// Volume names of a medium and whether each is mounted (diagnostics, tests).
    pub fn volumes(&self, id: u64) -> Vec<(String, bool)> {
        self.entries
            .get(&id)
            .map(|m| m.volumes.iter().map(|v| (v.name.clone(), v.backend.is_some())).collect())
            .unwrap_or_default()
    }

    /// The volume at `cursor` (the order is the media ids', then the
    /// volumes' own) and the cursor of the next one — 0 at the end.
    pub fn list(&self, cursor: u64) -> Option<(fs::MediaRow, u64)> {
        let total = self.entries.values().map(|m| m.volumes.len() as u64).sum::<u64>();
        let (id, medium, vol) = self
            .entries
            .iter()
            .flat_map(|(id, m)| m.volumes.iter().map(move |v| (*id, m, v)))
            .nth(usize::try_from(cursor).ok()?)?;
        let _ = medium;
        let mut row = fs::MediaRow { media_id: id, partition: vol.part, ..fs::MediaRow::ZERO };
        if vol.backend.is_some() {
            row.flags |= fs::FS_ROW_MOUNTED as u32;
        }
        if vol.slice.read_only() {
            row.flags |= fs::FS_ROW_READ_ONLY as u32;
        }
        row.bytes = vol.slice.sectors().saturating_mul(u64::from(vol.slice.sector_size()));
        let name = vol.name.as_bytes();
        let n = name.len().min(row.name.len() - 1);
        row.name[..n].copy_from_slice(&name[..n]);
        Some((row, if cursor + 1 < total { cursor + 1 } else { 0 }))
    }

    /// Checks one unmounted HLFS volume (`partition` as in the listing).
    /// The check mounts the volume itself, which replays its journal, so
    /// a mounted one answers E_BUSY; FAT and exFAT have no checker here.
    pub fn fsck(&mut self, id: u64, partition: u32, level: u64) -> Result<fs::FsckFrame, u64> {
        if level > fs::FS_FSCK_ALLOCATOR {
            return Err(fs::FS_E_BAD_PATH);
        }
        let medium = self.medium(id)?;
        let vol = medium.volumes.iter().find(|v| v.part == partition).ok_or(fs::FS_E_NOT_FOUND)?;
        if vol.backend.is_some() {
            return Err(fs::FS_E_BUSY);
        }
        let slice = vol.slice.clone();
        // A volume another engine owns has no HLFS superblock: say so
        // instead of reporting a damaged HLFS.
        if !hlfs_signature(&slice) {
            return Err(fs::FS_E_UNSUPPORTED);
        }
        let report = match level {
            fs::FS_FSCK_STRUCTURE => hlfs::fsck::fsck_level0(slice, false),
            fs::FS_FSCK_PAGES => hlfs::fsck::fsck_level0(slice, true),
            _ => hlfs::fsck::fsck_level2(slice),
        };
        let mut frame = fs::FsckFrame {
            issues: u32::try_from(report.issues.len()).unwrap_or(u32::MAX),
            objects: report.objects as u64,
            pages_ok: report.pages_ok,
            pages_bad: report.pages_bad,
            unaccounted_blocks: report.unaccounted_blocks,
            ..fs::FsckFrame::ZERO
        };
        let mut at = 0;
        for issue in &report.issues {
            let line = issue.as_bytes();
            if at + line.len() + 1 > frame.text.len() {
                break;
            }
            frame.text[at..at + line.len()].copy_from_slice(line);
            frame.text[at + line.len()] = b'\n';
            at += line.len() + 1;
        }
        frame.text_len = at as u32;
        Ok(frame)
    }

    pub fn format(&mut self, vfs: &mut Vfs, id: u64, engine: u64, frame: &FormatFrame, now_ms: u64) -> Result<(), u64> {
        let medium = self.medium(id)?;
        medium.writable()?;
        if frame.uuid == [0; 16] {
            return Err(fs::FS_E_BAD_PATH);
        }
        let (name, mut slice) = if frame.partition == 0 {
            (medium.name.clone(), medium.whole.clone())
        } else {
            let vol = medium.volumes.iter().find(|v| v.part == frame.partition).ok_or(fs::FS_E_NOT_FOUND)?;
            (vol.name.clone(), vol.slice.clone())
        };
        // Check before writing: a conflicting path must not lead to a
        // successful format followed by a predictable mount refusal.
        vfs.check_media_name(&name)?;
        medium.changed();
        make(&mut slice, engine, frame, now_ms, false)?;
        if frame.partition == 0 {
            medium.rescan(vfs)
        } else {
            medium.mount(vfs, Vec::new(), Some(frame.partition))
        }
    }

    pub fn partition(&mut self, vfs: &mut Vfs, id: u64, table: u64, frame: &PartitionFrame) -> Result<(), u64> {
        let medium = self.medium(id)?;
        medium.writable()?;
        let mut layout = match table {
            fs::FS_TABLE_GPT => DiskLayout::gpt(Guid::from_bytes(frame.disk)),
            fs::FS_TABLE_MBR => DiskLayout::mbr(),
            _ => return Err(fs::FS_E_UNSUPPORTED),
        };
        let last = frame.parts().len() - 1;
        for (i, part) in frame.parts().iter().enumerate() {
            let kind = match table {
                fs::FS_TABLE_GPT if part.kind != [0; 16] => PartitionKind::Gpt(Guid::from_bytes(part.kind)),
                fs::FS_TABLE_MBR if part.kind[0] != 0 && part.kind[1..] == [0; 15] => PartitionKind::Mbr(MbrType::new(part.kind[0])),
                _ => return Err(fs::FS_E_BAD_PATH),
            };
            let size = match part.size {
                0 if i == last => Size::Remaining,
                0 => return Err(fs::FS_E_BAD_PATH),
                bytes => Size::Bytes(bytes),
            };
            layout = layout.partition(PartitionSpec::new(kind, size));
        }
        // Validate the layout before erasing anything.
        let whole = medium.whole.clone();
        let geometry = hadris_storage::sync::BlockDevice::block_size(&whole);
        layout.build(whole.sectors(), geometry).map_err(|e| hadris_status(e.kind()))?;
        medium.changed();
        wipe(&whole)?;
        hadris_part::sync::create(&mut whole.clone(), &layout).map_err(|e| hadris_status(e.kind()))?;
        whole.flush_disk().map_err(|_| fs::FS_E_IO)?;
        // Fresh partitions are expected to be blank: their mount
        // failures are not the request's.
        let _ = medium.rescan(vfs);
        Ok(())
    }
}
