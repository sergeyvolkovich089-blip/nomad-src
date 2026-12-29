//! The installer's plane: a place for another system on some disk.
//!
//! A place is a run of a disk and the partitions in it that may go: none
//! for unused space, one or several to replace, or the disk as a whole.
//! [`Media::install`] checks it against the table as it is now, before the
//! first write, and lays out two partitions there, a boot partition (FAT)
//! and a root volume (HLFS). They are the disk's only writable volumes until
//! [`Media::installed`], built-in or not: the claim knows them by the
//! sectors computed here, never by a GUID the client named.
//!
//! Beside other systems only the two GPT copies change, one after the
//! other, so a power cut leaves one of them whole. Sector 0 is not touched:
//! it may hold somebody's boot code.

use alloc::{string::String, vec::Vec};

use fs::{DiskRow, InstallFrame};
use hadris_part::{Disk as Table, Gpt, GptEntry, Guid, PartitionKind, PartitionName, PartitionTable, gpt::types};

use crate::disk::{Ahead, Slice};
use crate::media::{Media, Medium, hadris_status, hlfs_signature, make, wipe};
use crate::server::Vfs;

/// Partitions start and end on it, as every system's tools do.
const ALIGN: u64 = 1 << 20;
/// The least a boot partition and a root volume are good for.
const BOOT_MIN: u64 = 64 << 20;
const ROOT_MIN: u64 = 256 << 20;

/// The type of a Nomad root volume's partition (build/disk.py).
pub const NOMAD_ROOT: Guid = Guid::from_bytes([
    0xa4, 0xae, 0xc5, 0xe6, 0x10, 0x51, 0xfa, 0x45, 0x82, 0xe7, 0x1b, 0x72, 0x9b, 0xd0, 0xa6, 0xfb,
]);

/// What an installer holds of a disk.
pub(crate) struct Claim {
    /// Whose it is.
    badge: u64,
    /// The boot partition and the root volume: first sector and count.
    extents: [(u64, u64); 2],
}

impl Claim {
    pub(crate) fn covers(&self, slice: &Slice) -> bool {
        self.extents.contains(&(slice.start(), slice.sectors()))
    }
}

/// A layout that passed the checks, not written yet.
struct Plan {
    table: Table,
    extents: [(u64, u64); 2],
}

fn sector(whole: &Slice) -> u64 {
    u64::from(whole.sector_size())
}

/// The partition table of a disk, and whether all that was asked of the disk
/// could be read: without that, no table does not mean an empty disk.
pub(crate) fn read_table(whole: &Slice) -> (Option<Table>, bool) {
    let mut ahead = Ahead::new(whole.clone());
    let table = hadris_part::sync::read(&mut ahead).ok();
    (table, !ahead.failed)
}

fn disk_guid(table: Option<&Table>) -> Option<[u8; 16]> {
    match table?.table() {
        PartitionTable::Gpt(gpt) => Some(gpt.disk_guid().to_bytes()),
        PartitionTable::Hybrid(hybrid) => Some(hybrid.gpt().disk_guid().to_bytes()),
        _ => None,
    }
}

/// The table of a disk that a place inside it can be had on: a GPT, both
/// copies sound, that no MBR partitions mirror.
fn divisible(table: &Table) -> Option<&Gpt> {
    match table.table() {
        PartitionTable::Gpt(gpt) if gpt.damaged_copy().is_none() => Some(gpt),
        _ => None,
    }
}

/// The usable sectors of `gpt` as a range, whatever its header says.
fn usable(gpt: &Gpt, sectors: u64) -> core::ops::Range<u64> {
    gpt.first_usable()..gpt.last_usable().saturating_add(1).min(sectors)
}

/// The aligned part of a run of sectors.
fn aligned(run: core::ops::Range<u64>, sector: u64) -> core::ops::Range<u64> {
    let step = (ALIGN / sector).max(1);
    let start = run.start.div_ceil(step) * step;
    start..(run.end / step * step).max(start)
}

fn plan(whole: &Slice, old: Option<Table>, flags: u64, frame: &InstallFrame) -> Result<Plan, u64> {
    let sector = sector(whole);
    let in_sectors = |bytes: u64| (bytes % sector == 0).then_some(bytes / sector).ok_or(fs::FS_E_BAD_PATH);
    let refused = |e: hadris_part::TableError| hadris_status(e.kind());
    let replaced = frame.replaced_used().ok_or(fs::FS_E_BAD_PATH)?;
    let (start, len) = (in_sectors(frame.start)?, in_sectors(frame.bytes)?);
    let end = start.checked_add(len).ok_or(fs::FS_E_BAD_PATH)?;
    if disk_guid(old.as_ref()).unwrap_or_default() != frame.disk {
        return Err(fs::FS_E_NOT_FOUND);
    }

    let (mut gpt, place) = if flags & fs::FS_INSTALL_WHOLE != 0 {
        if !replaced.is_empty() || frame.new_disk == [0; 16] {
            return Err(fs::FS_E_BAD_PATH);
        }
        if (start, len) != (0, whole.sectors()) {
            return Err(fs::FS_E_NOT_FOUND);
        }
        let size = hadris_storage::sync::BlockDevice::block_size(whole);
        let gpt = Gpt::new(Guid::from_bytes(frame.new_disk), whole.sectors(), size).map_err(refused)?;
        let place = usable(&gpt, whole.sectors());
        (gpt, place)
    } else {
        let mut gpt = old.as_ref().and_then(divisible).ok_or(fs::FS_E_UNSUPPORTED)?.clone();
        for part in replaced {
            let (at, len) = (in_sectors(part.start)?, in_sectors(part.bytes)?);
            let slot = gpt
                .partitions()
                .find(|p| p.unique_guid() == Some(Guid::from_bytes(part.guid)) && (p.start(), p.len()) == (at, len))
                .map(|p| p.slot())
                .ok_or(fs::FS_E_NOT_FOUND)?;
            if at < start || at + len > end {
                return Err(fs::FS_E_BAD_PATH);
            }
            gpt.remove(slot).map_err(refused)?;
        }
        let room = usable(&gpt, whole.sectors());
        // What is left and touches the place came after the listing.
        if start < room.start || end > room.end || gpt.partitions().any(|p| p.start() < end && start < p.end()) {
            return Err(fs::FS_E_NOT_FOUND);
        }
        (gpt, start..end)
    };

    let place = aligned(place, sector);
    let step = (ALIGN / sector).max(1);
    let boot = frame.boot_bytes.div_ceil(ALIGN).saturating_mul(step);
    let root = (place.end - place.start).saturating_sub(boot);
    if boot.saturating_mul(sector) < BOOT_MIN || root.saturating_mul(sector) < ROOT_MIN {
        return Err(fs::FS_E_NOSPC);
    }
    let extents = [(place.start, boot), (place.start + boot, root)];
    let parts = [(types::EFI_SYSTEM, frame.boot_guid, "Nomad boot"), (NOMAD_ROOT, frame.root_guid, "Nomad")];
    for ((kind, guid, name), (start, len)) in parts.into_iter().zip(extents) {
        let name = PartitionName::new(name).map_err(refused)?;
        gpt.add(GptEntry::new(kind, Guid::from_bytes(guid), start, len).with_name(name)).map_err(refused)?;
    }
    let table = match old {
        Some(mut old) if flags & fs::FS_INSTALL_WHOLE == 0 => {
            *old.table_mut() = PartitionTable::Gpt(gpt);
            old
        }
        _ => Table::new(gpt),
    };
    Ok(Plan { table, extents })
}

/// Writes the plan's table: the new partitions first lose what was there,
/// so that no old volume shows up in them.
fn write_table(whole: &Slice, flags: u64, plan: &Plan) -> Result<(), u64> {
    let io = |_| fs::FS_E_IO;
    if flags & fs::FS_INSTALL_WHOLE != 0 {
        wipe(whole)?;
    }
    for (start, len) in plan.extents {
        wipe(&whole.sub(start, len).ok_or(fs::FS_E_BOUNDS)?)?;
    }
    if flags & fs::FS_INSTALL_WHOLE != 0 {
        return hadris_part::sync::write(&mut whole.clone(), &plan.table).map_err(|e| hadris_status(e.kind()));
    }
    // The runs are the backup copy (array, header), the primary, sector 0.
    let mut written = 0;
    for run in plan.table.runs().filter(|run| run.lba() != 0) {
        whole.write_sectors(run.lba(), run.bytes(), false).map_err(io)?;
        written += 1;
        if written % 2 == 0 {
            whole.flush_disk().map_err(io)?;
        }
    }
    Ok(())
}

/// So many times a disk that cannot be read is asked for its table.
const MISREADS: u8 = 3;

/// What a disk says of itself: its table and what its partitions hold. An
/// installer's window asks for the disks every other second, and reading both
/// ends of a rotating disk and every partition anew would keep it, and all
/// who wait for this server, busy with nothing else. Nobody but this server
/// writes to the disk, so it holds until a change of the layout
/// ([`Medium::changed`]).
pub(crate) struct Listing {
    table: Option<Table>,
    /// By the first sector of a partition; 0: of a disk without a table.
    contents: Vec<(u64, u64)>,
    /// The table is what the disk holds. If not, nothing is offered there.
    sound: bool,
}

impl Listing {
    fn read(whole: &Slice) -> Self {
        let (table, sound) = read_table(whole);
        let contents = match &table {
            // The disk of a table holds partitions, not a file system.
            Some(table) => table
                .partitions()
                .filter_map(|p| Some((p.start(), content(&whole.sub(p.start(), p.len())?))))
                .collect(),
            None if !sound => Vec::new(),
            None => [(0, content(whole))].into(),
        };
        Self { table, contents, sound }
    }

    fn content(&self, start: u64) -> u64 {
        self.contents.iter().find(|(at, _)| *at == start).map_or(0, |(_, content)| *content)
    }
}

/// What the first bytes of a run say it holds.
fn content(slice: &Slice) -> u64 {
    if hlfs_signature(slice) {
        return fs::FS_FORMAT_HLFS;
    }
    // The btrfs superblock is the farthest, at 64 KiB.
    let per = u64::from(4096 / slice.sector_size().max(1)).max(1);
    let mut head = [0; 4096];
    let read = |at: u64, out: &mut [u8; 4096]| slice.read_sectors(at / 4096 * per, out).is_ok();
    if !read(0, &mut head) {
        return 0;
    }
    let at = |offset: usize, magic: &[u8]| head[offset..].starts_with(magic);
    match () {
        () if at(3, b"NTFS    ") => fs::FS_CONTENT_NTFS,
        () if at(3, b"-FVE-FS-") => fs::FS_CONTENT_BITLOCKER,
        () if at(3, b"EXFAT   ") => fs::FS_FORMAT_EXFAT,
        () if at(0, b"LUKS\xba\xbe") => fs::FS_CONTENT_LUKS,
        () if at(0, b"XFSB") => fs::FS_CONTENT_XFS,
        () if at(512, b"LABELONE") => fs::FS_CONTENT_LVM,
        () if at(1080, b"\x53\xef") => fs::FS_CONTENT_EXT,
        () if at(4086, b"SWAPSPACE2") => fs::FS_CONTENT_SWAP,
        () if at(510, b"\x55\xaa") && (at(54, b"FAT1") || at(82, b"FAT32")) => fs::FS_FORMAT_FAT,
        () => {
            let mut far = [0; 4096];
            let btrfs = slice.sectors() > 17 * per && read(64 << 10, &mut far) && far[64..].starts_with(b"_BHRfS_M");
            if btrfs { fs::FS_CONTENT_BTRFS } else { 0 }
        }
    }
}

/// `text` into a NUL-padded field, cut between characters.
fn put(out: &mut [u8], text: &str) {
    let mut n = text.len().min(out.len() - 1);
    while !text.is_char_boundary(n) {
        n -= 1;
    }
    out[..n].copy_from_slice(&text.as_bytes()[..n]);
}

impl Medium {
    /// The disk is about to change: what was read of it no longer counts.
    pub(crate) fn changed(&mut self) {
        self.listing = None;
        self.misread = 0;
    }

    /// What the disk holds. A disk that cannot be read is asked again, but not
    /// for ever: a bad sector costs seconds each time.
    fn listing(&mut self) -> Listing {
        self.listing.take().unwrap_or_else(|| {
            let listing = Listing::read(&self.whole);
            self.misread += u8::from(!listing.sound);
            listing
        })
    }

    fn keep(&mut self, listing: Listing) {
        if listing.sound || self.misread >= MISREADS {
            self.listing = Some(listing);
        }
    }

    /// The rows of one disk.
    fn rows(&self, listing: &Listing, id: u64, in_use: bool) -> Vec<DiskRow> {
        let sector = sector(&self.whole);
        let table = listing.table.as_ref();
        let gpt = table.and_then(divisible);
        let mounted = |part: u32| self.volumes.iter().find(|v| v.part == part);
        let row = |kind: u64, start: u64, len: u64| DiskRow {
            media_id: id,
            start: start * sector,
            bytes: len * sector,
            kind: kind as u32,
            sector: sector as u32,
            ..DiskRow::ZERO
        };

        let mut disk = row(fs::FS_DISK_WHOLE, 0, self.whole.sectors());
        let mut parts = Vec::new();
        let mut flags = 0;
        for (bit, on) in [
            (fs::FS_DISK_READ_ONLY, self.media_ro || !listing.sound),
            (fs::FS_DISK_UNREAD, !listing.sound),
            (fs::FS_DISK_BUILT_IN, self.protected),
            (fs::FS_DISK_IN_USE, in_use),
            (fs::FS_DISK_TABLE, table.is_some()),
            (fs::FS_DISK_DIVIDES, gpt.is_some()),
        ] {
            flags |= if on { bit as u32 } else { 0 };
        }
        disk.flags = flags;
        put(&mut disk.name, if self.model.is_empty() { &self.name } else { &self.model });
        put(&mut disk.volume, &self.name);
        disk.guid = disk_guid(table).unwrap_or_default();
        if table.is_none() {
            disk.content = listing.content(0);
        }

        for p in table.iter().flat_map(|table| table.partitions()) {
            // A lying table: such a partition is not a volume either.
            if self.whole.sub(p.start(), p.len()).is_none() {
                continue;
            }
            let mut part = row(fs::FS_DISK_PART, p.start(), p.len());
            part.partition = p.slot() as u32 + 1;
            part.content = listing.content(p.start());
            part.guid = p.unique_guid().map_or([0; 16], |guid| guid.to_bytes());
            match p.kind() {
                PartitionKind::Gpt(guid) => part.type_guid = guid.to_bytes(),
                PartitionKind::Mbr(kind) => part.type_guid[0] = kind.code(),
                _ => {}
            }
            if let Some(name) = p.name() {
                put(&mut part.name, &name.chars().collect::<String>());
            }
            if let Some(vol) = mounted(part.partition) {
                put(&mut part.volume, &vol.name);
                part.flags |= if vol.backend.is_some() { fs::FS_DISK_MOUNTED as u32 } else { 0 };
            }
            parts.push(part);
        }
        parts.sort_by_key(|part| part.start);
        if let Some(gpt) = gpt {
            let room = usable(gpt, self.whole.sectors());
            let mut free = Vec::new();
            let mut at = room.start;
            let taken = parts.iter().map(|part| (part.start / sector, (part.start + part.bytes) / sector));
            for (start, end) in taken.chain([(room.end, room.end)]) {
                let gap = aligned(at..start.max(at), sector);
                if !gap.is_empty() {
                    free.push(row(fs::FS_DISK_FREE, gap.start, gap.end - gap.start));
                }
                at = at.max(end);
            }
            parts.extend(free);
            parts.sort_by_key(|part| part.start);
        }
        parts.insert(0, disk);
        parts
    }

    /// Ends the claim on this disk: both volumes written out and unmounted,
    /// the disk as it was before.
    fn release(&mut self, vfs: &mut Vfs) -> Result<(), u64> {
        self.unmount(vfs, true)?;
        self.claim = None;
        let flushed = self.whole.flush_disk().map_err(|_| fs::FS_E_IO);
        let _ = self.rescan(vfs);
        flushed
    }

    /// Fills the place: from here on something is written.
    fn fill(&mut self, vfs: &mut Vfs, flags: u64, frame: &InstallFrame, plan: &Plan, now_ms: u64) -> Result<[u32; 2], u64> {
        write_table(&self.whole.clone().unprotected(), flags, plan)?;
        // Without mounting: the other volumes of the disk stay out of it.
        let _ = self.probe(vfs);
        let mut parts = [0; 2];
        for (i, (start, len)) in plan.extents.into_iter().enumerate() {
            let vol = self.volumes.iter().find(|v| (v.slice.start(), v.slice.sectors()) == (start, len));
            let vol = vol.ok_or(fs::FS_E_IO)?;
            parts[i] = vol.part;
            let (engine, uuid, label) = match i {
                0 => (fs::FS_FORMAT_FAT, frame.boot_guid, "NOMAD"),
                _ => (fs::FS_FORMAT_HLFS, frame.root_guid, ""),
            };
            let mut format = fs::FormatFrame { uuid, partition: vol.part, label: [0; 16] };
            put(&mut format.label, label);
            // Its GUID is new: no volume here had it (`Media::install`).
            make(&mut vol.slice.clone(), engine, &format, now_ms, true)?;
        }
        for part in parts {
            self.mount(vfs, Vec::new(), Some(part))?;
        }
        // A mounted sibling hides the other's failure.
        let mounted = |part| self.volumes.iter().any(|v| v.part == part && v.backend.is_some());
        if parts.into_iter().all(mounted) { Ok(parts) } else { Err(fs::FS_E_IO) }
    }
}

impl Media {
    /// The running system's own disk: its root volume is there, or it was
    /// started from it.
    fn in_use(started_from: Option<[u8; 16]>, vfs: &Vfs, id: u64, medium: &Medium, table: Option<&Table>) -> bool {
        id == fs::FS_MEMORY_MEDIA_ID
            || vfs.root_backend().is_some_and(|root| medium.volumes.iter().any(|v| v.backend == Some(root)))
            || started_from.is_some() && started_from == disk_guid(table)
    }

    /// See [`Self::started_from`].
    pub fn set_started_from(&mut self, disk: [u8; 16]) {
        self.started_from = Some(disk);
    }

    /// `room` rows from `cursor` on, and the cursor of the next (0: no more).
    pub fn disks(&mut self, vfs: &Vfs, cursor: u64, room: usize) -> (Vec<DiskRow>, u64) {
        let started_from = self.started_from;
        let mut rows = Vec::new();
        for (&id, medium) in &mut self.entries {
            let listing = medium.listing();
            rows.extend(medium.rows(&listing, id, Self::in_use(started_from, vfs, id, medium, listing.table.as_ref())));
            medium.keep(listing);
        }
        let from = usize::try_from(cursor).unwrap_or(usize::MAX).min(rows.len());
        let to = from.saturating_add(room).min(rows.len());
        (rows[from..to].to_vec(), if to < rows.len() { to as u64 } else { 0 })
    }

    /// Makes the place `frame` describes on disk `id` (see the module's
    /// head). The boot and the root partition's numbers.
    pub fn install(&mut self, vfs: &mut Vfs, badge: u64, id: u64, flags: u64, frame: &InstallFrame, now_ms: u64) -> Result<(u32, u32), u64> {
        let new = [frame.boot_guid, frame.root_guid];
        if flags & !fs::FS_INSTALL_WHOLE != 0 || new.contains(&[0; 16]) || new[0] == new[1] {
            return Err(fs::FS_E_BAD_PATH);
        }
        let medium = self.entries.get(&id).ok_or(fs::FS_E_NOT_FOUND)?;
        // As the disk is now, not as it was listed.
        let (table, sound) = read_table(&medium.whole);
        if medium.media_ro || !sound || Self::in_use(self.started_from, vfs, id, medium, table.as_ref()) {
            return Err(fs::FS_E_READ_ONLY);
        }
        // Two root volumes with one GUID, and the system takes the first.
        let known = |guid: &[u8; 16]| self.entries.values().any(|m| m.volumes.iter().any(|v| v.guid == Some(*guid)));
        if new.iter().any(|guid| known(guid) || vfs.is_root_guid(guid)) {
            return Err(fs::FS_E_EXISTS);
        }
        let plan = plan(&medium.whole, table, flags, frame)?;
        // What an installer that ended left behind.
        for medium in self.entries.values_mut().filter(|m| m.claim.is_some()) {
            medium.release(vfs)?;
        }
        let medium = self.medium(id)?;
        medium.unmount(vfs, true)?;
        medium.changed();
        medium.claim = Some(Claim { badge, extents: plan.extents });
        match medium.fill(vfs, flags, frame, &plan, now_ms) {
            Ok([boot, root]) => Ok((boot, root)),
            Err(status) => {
                let _ = medium.unmount(vfs, false);
                medium.claim = None;
                let _ = medium.rescan(vfs);
                Err(status)
            }
        }
    }

    /// The volumes an installation on disk `id` unmounts first: there, and
    /// where an installer that ended left its own.
    pub fn in_the_way(&self, id: u64) -> Vec<usize> {
        let claimed = self.entries.iter().filter(|&(&at, m)| at == id || m.claim.is_some());
        claimed.flat_map(|(&at, _)| self.backends(at)).collect()
    }

    /// Ends the installation `badge` began on disk `id`.
    pub fn installed(&mut self, vfs: &mut Vfs, badge: u64, id: u64) -> Result<(), u64> {
        let medium = self.medium(id)?;
        match &medium.claim {
            None => Err(fs::FS_E_NOT_FOUND),
            Some(claim) if claim.badge != badge => Err(fs::FS_E_PERM),
            Some(_) => medium.release(vfs),
        }
    }
}
