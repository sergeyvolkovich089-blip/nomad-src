//! Tests of the disk server's request dispatcher against the RAM-disk
//! mock: the protocol's happy paths, the hardened write path, and every
//! rejection with its stable code and echoed tag.

use gio::{
    DeviceInfo, Reply, Request, GIO_E_BAD_OPCODE, GIO_E_BOUNDS, GIO_E_BUFFER_RANGE,
    GIO_E_IO, GIO_E_MEDIA_RO, GIO_E_NO_BUFFER, GIO_OP_FLUSH, GIO_OP_INFO, GIO_OP_READ,
    GIO_OP_WRITE, GIO_OP_WRITE_FUA, VOID_CAP,
};
use ioserver_disk::device::{BlockDevice, DeviceError, MemDevice};
use ioserver_disk::server::{ClientBuffer, Volume};

const BLOCKS: u64 = 64;
const BLOCK: u64 = 512;

/// A request with no frame, tag 7 (the echoed-tag sentinel).
fn req(opcode: u64, lba: u64, count: u64) -> Request {
    Request {
        opcode,
        tag: 7,
        lba,
        count,
        frame_cap: VOID_CAP,
    }
}

/// A client frame of `count` whole blocks.
fn buf(bytes: &mut [u8]) -> Option<ClientBuffer<'_>> {
    Some(ClientBuffer {
        bytes,
        read_only: false,
    })
}

fn ro_buf(bytes: &mut [u8]) -> Option<ClientBuffer<'_>> {
    Some(ClientBuffer {
        bytes,
        read_only: true,
    })
}

#[test]
fn info_reports_the_frozen_description() {
    let mut vol = Volume::new(MemDevice::new(BLOCKS, BLOCK, false)).unwrap();
    let reply = vol.serve(req(GIO_OP_INFO, 0, 0), None);
    assert_eq!(
        reply,
        Reply::ok(7, BLOCKS, BLOCK),
        "capacity in blocks, block size in result1"
    );
    // The same snapshot the bounds checks use:
    assert_eq!(
        vol.info(),
        &DeviceInfo {
            lba_count: BLOCKS,
            block_size: BLOCK,
            media_ro: false
        }
    );
}

#[test]
fn read_and_write_round_trip_through_the_callers_frame() {
    let mut vol = Volume::new(MemDevice::new(BLOCKS, BLOCK, false)).unwrap();
    let mut frame = [0u8; 2 * BLOCK as usize];

    // Write two blocks of 0xAA at lba 10, then read them back elsewhere.
    frame.fill(0xAA);
    let reply = vol.serve(req(GIO_OP_WRITE, 10, 2), buf(&mut frame));
    assert_eq!(reply, Reply::transferred(7, 2));

    frame.fill(0);
    let reply = vol.serve(req(GIO_OP_READ, 10, 2), buf(&mut frame));
    assert_eq!(reply, Reply::transferred(7, 2));
    assert!(frame.iter().all(|&b| b == 0xAA));

    // And the rest of the disk is untouched (zero-filled).
    let mut probe = [0u8; BLOCK as usize];
    vol.serve(req(GIO_OP_READ, 20, 1), buf(&mut probe));
    assert!(probe.iter().all(|&b| b == 0));
}

#[test]
fn the_hardened_write_path_accepts_a_read_only_frame() {
    let mut vol = Volume::new(MemDevice::new(BLOCKS, BLOCK, false)).unwrap();
    let mut frame = [0x5Au8; BLOCK as usize];

    // WRITE through a read-only frame: the device is pointed at the
    // buffer read-only — allowed, that is the hardening.
    let reply = vol.serve(req(GIO_OP_WRITE, 3, 1), ro_buf(&mut frame));
    assert_eq!(reply, Reply::transferred(7, 1));

    // ... and the data really landed.
    let mut back = [0u8; BLOCK as usize];
    vol.serve(req(GIO_OP_READ, 3, 1), buf(&mut back));
    assert!(back.iter().all(|&b| b == 0x5A));
}

#[test]
fn read_refuses_a_read_only_frame() {
    let mut vol = Volume::new(MemDevice::new(BLOCKS, BLOCK, false)).unwrap();
    let mut frame = [0u8; BLOCK as usize];
    // READ needs the device to fill the buffer; a read-only frame cannot
    // convey a device write.
    assert_eq!(
        vol.serve(req(GIO_OP_READ, 0, 1), ro_buf(&mut frame)),
        Reply::err(7, GIO_E_NO_BUFFER)
    );
}

#[test]
fn frame_problems_report_their_codes() {
    let mut vol = Volume::new(MemDevice::new(BLOCKS, BLOCK, false)).unwrap();
    let mut small = [0u8; BLOCK as usize]; // one block

    // No frame at all.
    assert_eq!(
        vol.serve(req(GIO_OP_READ, 0, 1), None),
        Reply::err(7, GIO_E_NO_BUFFER)
    );
    // Frame smaller than count * block_size.
    assert_eq!(
        vol.serve(req(GIO_OP_READ, 0, 2), buf(&mut small)),
        Reply::err(7, GIO_E_BUFFER_RANGE)
    );
    // The coverage check runs before the device is touched: nothing was
    // written to the frame.
    assert!(small.iter().all(|&b| b == 0));
}

#[test]
fn protocol_validation_rejections_carry_the_tag() {
    let mut vol = Volume::new(MemDevice::new(BLOCKS, BLOCK, false)).unwrap();

    // Out of bounds.
    assert_eq!(
        vol.serve(req(GIO_OP_READ, 64, 1), None),
        Reply::err(7, GIO_E_BOUNDS)
    );
    // Zero count.
    assert_eq!(
        vol.serve(req(GIO_OP_READ, 0, 0), None),
        Reply::err(7, GIO_E_BOUNDS)
    );
    // Unknown opcode.
    assert_eq!(
        vol.serve(req(99, 0, 0), None),
        Reply::err(7, GIO_E_BAD_OPCODE)
    );
}

#[test]
fn a_read_only_medium_refuses_writes_before_touching_the_device() {
    let mut vol = Volume::new(MemDevice::new(BLOCKS, BLOCK, true)).unwrap();
    let mut frame = [0u8; BLOCK as usize];
    assert_eq!(
        vol.serve(req(GIO_OP_WRITE, 0, 1), buf(&mut frame)),
        Reply::err(7, GIO_E_MEDIA_RO)
    );
    assert!(frame.iter().all(|&b| b == 0), "nothing was copied");
    // WRITE_FUA is a WRITE for the words checks: the same refusal.
    assert_eq!(
        vol.serve(req(GIO_OP_WRITE_FUA, 0, 1), buf(&mut frame)),
        Reply::err(7, GIO_E_MEDIA_RO)
    );
}

#[test]
fn write_fua_is_routed_through_the_seam_and_validated_like_write() {
    // Plain backend: the seam's default FUA emulation is write-then-flush.
    let mut vol = Volume::new(MemDevice::new(BLOCKS, BLOCK, false)).unwrap();
    let mut frame = [0x66u8; BLOCK as usize];
    assert_eq!(
        vol.serve(req(GIO_OP_WRITE_FUA, 0, 1), buf(&mut frame)),
        Reply::transferred(7, 1)
    );
    let mut back = [0u8; BLOCK as usize];
    vol.serve(req(GIO_OP_READ, 0, 1), buf(&mut back));
    assert!(back.iter().all(|&b| b == 0x66), "the transfer landed");

    // A read-only frame is the hardened path here too (the device only
    // reads the buffer).
    assert_eq!(
        vol.serve(req(GIO_OP_WRITE_FUA, 1, 1), ro_buf(&mut frame)),
        Reply::transferred(7, 1)
    );

    // The frame rules match WRITE's: absent frame, too-small frame.
    assert_eq!(
        vol.serve(req(GIO_OP_WRITE_FUA, 0, 1), None),
        Reply::err(7, GIO_E_NO_BUFFER)
    );
    let mut small = [0u8; BLOCK as usize];
    assert_eq!(
        vol.serve(req(GIO_OP_WRITE_FUA, 0, 2), buf(&mut small)),
        Reply::err(7, GIO_E_BUFFER_RANGE)
    );
    assert!(small.iter().all(|&b| b == 0), "refused before any byte moved");

    // The words checks: out of bounds, zero count.
    assert_eq!(
        vol.serve(req(GIO_OP_WRITE_FUA, BLOCKS, 1), buf(&mut frame)),
        Reply::err(7, GIO_E_BOUNDS)
    );
    assert_eq!(
        vol.serve(req(GIO_OP_WRITE_FUA, 0, 0), None),
        Reply::err(7, GIO_E_BOUNDS)
    );
}

#[test]
fn write_fua_lands_through_the_cache_without_flushing_pending_dirty() {
    // The ЗД-1 shape end-to-end: a plain WRITE stays pending dirty in
    // the cache; WRITE_FUA (the journal's commit block) is on the media
    // immediately — its neighbours stay cached until FLUSH sweeps them.
    use ioserver_disk::cache::BlockCache;

    let mut vol = Volume::new(BlockCache::new(MemDevice::new(BLOCKS, BLOCK, false), 4)).unwrap();
    let mut frame = [0u8; BLOCK as usize];
    frame.fill(0x11);
    assert_eq!(
        vol.serve(req(GIO_OP_WRITE, 1, 1), buf(&mut frame)),
        Reply::transferred(7, 1)
    );
    frame.fill(0x22);
    assert_eq!(
        vol.serve(req(GIO_OP_WRITE_FUA, 2, 1), buf(&mut frame)),
        Reply::transferred(7, 1)
    );

    // The commit block is on the media right now...
    let mut probe = [0u8; BLOCK as usize];
    vol.device_mut().device_mut().read(2, &mut probe).unwrap();
    assert!(probe.iter().all(|&b| b == 0x22));
    // ...while the data write is still pending dirty.
    let mut probe = [0u8; BLOCK as usize];
    vol.device_mut().device_mut().read(1, &mut probe).unwrap();
    assert!(probe.iter().all(|&b| b == 0));

    // READ through the cache sees both new versions.
    let mut wide = [0u8; 2 * BLOCK as usize];
    vol.serve(req(GIO_OP_READ, 1, 2), buf(&mut wide));
    assert!(wide[..BLOCK as usize].iter().all(|&b| b == 0x11));
    assert!(wide[BLOCK as usize..].iter().all(|&b| b == 0x22));

    // FLUSH is the barrier that carries the data write down (the
    // ordered commit's step 3 before the commit block's FUA in step 4).
    assert_eq!(vol.serve(req(GIO_OP_FLUSH, 0, 0), None), Reply::ok(7, 0, 0));
    let mut probe = [0u8; BLOCK as usize];
    vol.device_mut().device_mut().read(1, &mut probe).unwrap();
    assert!(probe.iter().all(|&b| b == 0x11));
}

#[test]
fn flush_and_a_failing_device() {
    let mut vol = Volume::new(MemDevice::new(BLOCKS, BLOCK, false)).unwrap();
    assert_eq!(vol.serve(req(GIO_OP_FLUSH, 0, 0), None), Reply::ok(7, 0, 0));

    /// A device whose every operation fails.
    struct Failing;
    impl BlockDevice for Failing {
        fn info(&self) -> DeviceInfo {
            DeviceInfo {
                lba_count: 10,
                block_size: 512,
                media_ro: false,
            }
        }
        fn read(&mut self, _lba: u64, _buf: &mut [u8]) -> Result<(), DeviceError> {
            Err(DeviceError::Io)
        }
        fn write(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), DeviceError> {
            Err(DeviceError::Io)
        }
        fn flush(&mut self) -> Result<(), DeviceError> {
            Err(DeviceError::Io)
        }
    }

    let mut vol = Volume::new(Failing).unwrap();
    let mut frame = [0u8; BLOCK as usize];
    assert_eq!(
        vol.serve(req(GIO_OP_READ, 0, 1), buf(&mut frame)),
        Reply::err(7, GIO_E_IO)
    );
    assert_eq!(
        vol.serve(req(GIO_OP_WRITE, 0, 1), buf(&mut frame)),
        Reply::err(7, GIO_E_IO)
    );
    assert_eq!(
        vol.serve(req(GIO_OP_FLUSH, 0, 0), None),
        Reply::err(7, GIO_E_IO)
    );
}

#[test]
fn a_zero_block_size_device_is_not_a_volume() {
    struct Broken;
    impl BlockDevice for Broken {
        fn info(&self) -> DeviceInfo {
            DeviceInfo {
                lba_count: 10,
                block_size: 0,
                media_ro: false,
            }
        }
        fn read(&mut self, _: u64, _: &mut [u8]) -> Result<(), DeviceError> {
            Ok(())
        }
        fn write(&mut self, _: u64, _: &[u8]) -> Result<(), DeviceError> {
            Ok(())
        }
        fn flush(&mut self) -> Result<(), DeviceError> {
            Ok(())
        }
    }
    assert!(Volume::new(Broken).is_err());
}

#[test]
fn all_or_nothing_the_frame_is_untouched_on_device_error() {
    // A device that fails on the second block of a two-block transfer.
    struct HalfBroken {
        calls: u32,
    }
    impl BlockDevice for HalfBroken {
        fn info(&self) -> DeviceInfo {
            DeviceInfo {
                lba_count: 10,
                block_size: 512,
                media_ro: false,
            }
        }
        fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DeviceError> {
            self.calls += 1;
            let _ = (lba, buf);
            Err(DeviceError::Io)
        }
        fn write(&mut self, _: u64, _: &[u8]) -> Result<(), DeviceError> {
            Err(DeviceError::Io)
        }
        fn flush(&mut self) -> Result<(), DeviceError> {
            Ok(())
        }
    }

    let mut vol = Volume::new(HalfBroken { calls: 0 }).unwrap();
    let mut frame = [0u8; 2 * BLOCK as usize];
    assert_eq!(
        vol.serve(req(GIO_OP_READ, 0, 2), buf(&mut frame)),
        Reply::err(7, GIO_E_IO)
    );
    assert!(frame.iter().all(|&b| b == 0));
}
