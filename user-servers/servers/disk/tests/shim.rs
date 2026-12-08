//! Tests of the server loop's payload path: the invocation unpacking and
//! `handle` — request decode, frame resolution through the seam, dispatch,
//! reply encoding — against the RAM disk and the frame fake. The register
//! plumbing itself (`run`) is QEMU-tested; everything decidable here is
//! tested here.

use std::vec::Vec;

use gio::{
    GIO_E_BOUNDS, GIO_E_BUFFER_RANGE, GIO_E_NO_BUFFER, GIO_OP_FLUSH, GIO_OP_INFO, GIO_OP_READ,
    GIO_OP_WRITE, GIO_OP_WRITE_FUA, VOID_CAP,
};
use ioserver_disk::cache::BlockCache;
use ioserver_disk::device::{BlockDevice, MemDevice};
use ioserver_disk::frame::{FrameResolver, FrameResolverFake};
use ioserver_disk::server::Volume;
use ioserver_disk::shim::{handle, Invocation};

const BLOCKS: u64 = 32;
const BLOCK: u64 = 512;

fn invocation(opcode: u64, tag: u64, lba: u64, count: u64, frame_cap: u64) -> Invocation {
    Invocation {
        brand: 0x21, // outside 0x100..=0x1FF: brands never collide with error codes
        resume_cap: 0x55,
        data: [opcode, tag, lba, count],
        caps: [frame_cap, VOID_CAP, VOID_CAP, VOID_CAP],
    }
}

#[test]
fn invocation_unpacks_the_delivered_register_file() {
    // r1..r10: r1 = CALL marker, r2..r5 data, r6..r9 caps, r10 resume.
    let regs: [u64; 10] = [1, 0xDEAD, 2, 3, 4, 5, 6, 7, 8, 9];
    let inv = Invocation::unpack(&regs, 0xB0);
    assert_eq!(inv.brand, 0xB0);
    assert_eq!(inv.resume_cap, 9);
    assert_eq!(inv.data, [0xDEAD, 2, 3, 4]);
    assert_eq!(inv.caps, [5, 6, 7, 8]);
}

#[test]
fn info_needs_no_frame() {
    let mut vol = Volume::new(MemDevice::new(BLOCKS, BLOCK, false)).unwrap();
    let mut r = FrameResolverFake::new();
    let out = handle(&mut vol, &mut r, &invocation(GIO_OP_INFO, 7, 0, 0, VOID_CAP));
    assert_eq!(out, [7, gio::GIO_OK, BLOCKS, BLOCK]);
    // FLUSH likewise.
    let out = handle(&mut vol, &mut r, &invocation(GIO_OP_FLUSH, 8, 0, 0, VOID_CAP));
    assert_eq!(out, [8, gio::GIO_OK, 0, 0]);
}

#[test]
fn write_and_read_round_trip_through_a_resolved_frame() {
    let mut vol = Volume::new(MemDevice::new(BLOCKS, BLOCK, false)).unwrap();
    let mut r = FrameResolverFake::new();
    r.add(4, vec![0u8; 2 * BLOCK as usize], false);

    // WRITE two 0xAA blocks from the client's frame (cap 4) at lba 5.
    {
        // Fill the client's frame through the resolver's own window: the
        // test writes the request's source bytes "in client memory".
        let frame = r.resolve(4, 2 * BLOCK as usize).unwrap();
        // SAFETY: test-owned buffer, exclusive.
        let bytes = unsafe { core::slice::from_raw_parts_mut(frame.ptr, frame.len) };
        bytes[..2 * BLOCK as usize].fill(0xAA);
        r.release(frame);
    }
    let out = handle(&mut vol, &mut r, &invocation(GIO_OP_WRITE, 1, 5, 2, 4));
    assert_eq!(out, [1, gio::GIO_OK, 2, 0]);
    assert_eq!(r.bytes(4).unwrap()[0], 0xAA, "the source frame is untouched");

    // Zero the frame, READ back from the disk into it.
    {
        let frame = r.resolve(4, 2 * BLOCK as usize).unwrap();
        // SAFETY: test-owned buffer, exclusive.
        let bytes = unsafe { core::slice::from_raw_parts_mut(frame.ptr, frame.len) };
        bytes.fill(0);
        r.release(frame);
    }
    let out = handle(&mut vol, &mut r, &invocation(GIO_OP_READ, 2, 5, 2, 4));
    assert_eq!(out, [2, gio::GIO_OK, 2, 0]);
    assert!(r.bytes(4).unwrap()[..2 * BLOCK as usize]
        .iter()
        .all(|&b| b == 0xAA));
}

#[test]
fn read_only_frame_writes_are_hardened_reads_refused() {
    let mut vol = Volume::new(MemDevice::new(BLOCKS, BLOCK, false)).unwrap();
    let mut r = FrameResolverFake::new();
    r.add(9, vec![0x5Au8; BLOCK as usize], true);

    // WRITE through the read-only frame: allowed, the device only reads it.
    let out = handle(&mut vol, &mut r, &invocation(GIO_OP_WRITE, 3, 1, 1, 9));
    assert_eq!(out, [3, gio::GIO_OK, 1, 0]);
    let mut back = [0u8; BLOCK as usize];
    vol.device_mut().read(1, &mut back).unwrap();
    assert!(back.iter().all(|&b| b == 0x5A), "the data landed");

    // READ through the read-only frame: refused before any byte moves.
    let out = handle(&mut vol, &mut r, &invocation(GIO_OP_READ, 4, 1, 1, 9));
    assert_eq!(out, [4, GIO_E_NO_BUFFER, 0, 0]);
    assert!(r.bytes(9).unwrap().iter().all(|&b| b == 0x5A));
}

#[test]
fn write_fua_resolves_a_frame_and_the_commit_block_lands_immediately() {
    // Through the write-back cache: the FUA request gets its frame
    // resolved (a well-formed write shape), and the media holds the
    // bytes when the reply is out — the journal's commit block.
    let mut vol = Volume::new(BlockCache::new(MemDevice::new(BLOCKS, BLOCK, false), 4)).unwrap();
    let mut r = FrameResolverFake::new();
    r.add(5, vec![0x5Au8; BLOCK as usize], true);

    let out = handle(&mut vol, &mut r, &invocation(GIO_OP_WRITE_FUA, 13, 3, 1, 5));
    assert_eq!(out, [13, gio::GIO_OK, 1, 0]);
    let mut back = [0u8; BLOCK as usize];
    vol.device_mut().device_mut().read(3, &mut back).unwrap();
    assert!(back.iter().all(|&b| b == 0x5A), "on the media, immediately");
    assert!(r.bytes(5).unwrap().iter().all(|&b| b == 0x5A), "the source frame is untouched");

    // A bad WRITE_FUA never resolves a frame: the words check fires
    // first (the frame cap 5 exists, but the request is out of bounds).
    let out = handle(&mut vol, &mut r, &invocation(GIO_OP_WRITE_FUA, 14, BLOCKS, 1, 5));
    assert_eq!(out, [14, GIO_E_BOUNDS, 0, 0]);
    assert!(
        r.bytes(5).unwrap().iter().all(|&b| b == 0x5A),
        "the refused request never touched the frame"
    );
}

#[test]
fn frame_problems_report_their_codes() {
    let mut vol = Volume::new(MemDevice::new(BLOCKS, BLOCK, false)).unwrap();
    let mut r = FrameResolverFake::new();

    // No frame at all (VOID_CAP).
    let out = handle(&mut vol, &mut r, &invocation(GIO_OP_READ, 5, 0, 1, VOID_CAP));
    assert_eq!(out, [5, GIO_E_NO_BUFFER, 0, 0]);

    // Unknown cap id.
    let out = handle(&mut vol, &mut r, &invocation(GIO_OP_READ, 6, 0, 1, 99));
    assert_eq!(out, [6, GIO_E_NO_BUFFER, 0, 0]);

    // Frame too small for the transfer.
    r.add(3, vec![0u8; BLOCK as usize], false);
    let out = handle(&mut vol, &mut r, &invocation(GIO_OP_READ, 7, 0, 2, 3));
    assert_eq!(out, [7, GIO_E_BUFFER_RANGE, 0, 0]);
    assert!(
        r.bytes(3).unwrap().iter().all(|&b| b == 0),
        "the frame was never touched"
    );
}

#[test]
fn protocol_validation_runs_before_the_resolver() {
    let mut vol = Volume::new(MemDevice::new(BLOCKS, BLOCK, false)).unwrap();
    let mut r = FrameResolverFake::new();
    r.add(2, vec![0u8; BLOCK as usize], false);

    // Out of bounds: refused with E_BOUNDS, the frame untouched.
    let out = handle(&mut vol, &mut r, &invocation(GIO_OP_WRITE, 9, 100, 1, 2));
    assert_eq!(out, [9, GIO_E_BOUNDS, 0, 0]);
    assert!(r.bytes(2).unwrap().iter().all(|&b| b == 0));

    // An unknown opcode never reaches the resolver either.
    let out = handle(&mut vol, &mut r, &invocation(99, 10, 0, 0, 2));
    assert_eq!(out, [10, gio::GIO_E_BAD_OPCODE, 0, 0]);
}

/// A device that records the share ledger's state while it runs: the
/// zero-copy DMA class's precondition is the client's window being
/// published for the whole duration of the device call (`share` looks
/// it up by vaddr) — this is the host assertion of the entry shim's
/// `track_window`/`untrack_window` wiring.
struct ObservingDevice {
    seen_while_running: Vec<(u64, u64, u64, u64, u64)>,
}

impl BlockDevice for ObservingDevice {
    fn info(&self) -> gio::DeviceInfo {
        gio::DeviceInfo { lba_count: BLOCKS, block_size: BLOCK, media_ro: false }
    }

    fn read(&mut self, _lba: u64, _buf: &mut [u8]) -> Result<(), ioserver_disk::device::DeviceError> {
        self.seen_while_running = ioserver_disk::virtio::windows_ledger();
        Ok(())
    }

    fn write(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), ioserver_disk::device::DeviceError> {
        self.seen_while_running = ioserver_disk::virtio::windows_ledger();
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ioserver_disk::device::DeviceError> {
        Ok(())
    }
}

/// A resolver whose windows live at a distinctive base: the share
/// ledger is a global, and cargo runs the tests in parallel — the
/// assertions below must be immune to another test's in-flight
/// publication (they key on *our* window, never on the ledger's global
/// emptiness).
struct UniqueResolver {
    bytes: Vec<u8>,
}

const UNIQUE_VIRT: u64 = 0x5150_0000_0000_0000;

impl FrameResolver for UniqueResolver {
    fn resolve(&mut self, frame_cap: u64, need: usize) -> Result<ioserver_disk::frame::ResolvedFrame, u64> {
        if frame_cap != 6 {
            return Err(GIO_E_NO_BUFFER);
        }
        if need > self.bytes.len() {
            return Err(GIO_E_BUFFER_RANGE);
        }
        Ok(ioserver_disk::frame::ResolvedFrame {
            ptr: self.bytes.as_mut_ptr(),
            len: self.bytes.len(),
            read_only: false,
            phys: 0x6000,
            virt: UNIQUE_VIRT,
            pages: 1,
            cap: 6,
        })
    }

    fn release(&mut self, _frame: ioserver_disk::frame::ResolvedFrame) {}
}

#[test]
fn the_resolved_window_is_published_for_the_devices_dma_and_unpublished_after() {
    let device = ObservingDevice { seen_while_running: Vec::new() };
    let mut vol = Volume::new(device).unwrap();
    let mut r = UniqueResolver { bytes: vec![0u8; BLOCK as usize] };

    // Before anything: no window of ours is live.
    assert!(!ioserver_disk::virtio::windows_ledger().iter().any(|w| w.0 == UNIQUE_VIRT));

    let out = handle(&mut vol, &mut r, &invocation(GIO_OP_READ, 11, 0, 1, 6));
    assert_eq!(out, [11, gio::GIO_OK, 1, 0]);
    // While the device ran, the ledger carried our window — vaddr,
    // length, frame cap, phys and pages all riding along (the Hal's
    // `share` translation needs every one of them). Keyed on *our*
    // vaddr per the rule above: a parallel test's in-flight
    // publication may ride along in the same global ledger.
    let seen = &vol.device_mut().seen_while_running;
    let ours: Vec<_> = seen.iter().filter(|w| w.0 == UNIQUE_VIRT).collect();
    assert_eq!(ours.len(), 1, "our window was live for the device, exactly once");
    assert_eq!(*ours[0], (UNIQUE_VIRT, BLOCK, 6, 0x6000, 1));
    // After the reply: unpublished again — the release must not leave a
    // stale window the next request's DMA could hit.
    assert!(!ioserver_disk::virtio::windows_ledger().iter().any(|w| w.0 == UNIQUE_VIRT));

    // A refused request (bad handle) never publishes.
    let out = handle(&mut vol, &mut r, &invocation(GIO_OP_READ, 12, 0, 1, 99));
    assert_eq!(out, [12, GIO_E_NO_BUFFER, 0, 0]);
    assert!(!ioserver_disk::virtio::windows_ledger().iter().any(|w| w.0 == UNIQUE_VIRT));
    assert_eq!(
        vol.device_mut().seen_while_running.iter().filter(|w| w.0 == UNIQUE_VIRT).count(),
        1,
        "the device ran once"
    );
}
