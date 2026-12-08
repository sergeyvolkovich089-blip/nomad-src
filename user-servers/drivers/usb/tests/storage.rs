use std::{cell::RefCell, collections::VecDeque, rc::Rc};

use drv_usb::{
    Probe, ScsiDisk,
    bot::{Bot, BulkTransport, Data, Error, TransferError},
};
use ioserver_disk::device::BlockDevice;
use gio::{GIO_E_IO, GIO_E_MEDIA_RO, GIO_OK, GIO_OP_INFO, GIO_OP_READ, GIO_OP_WRITE, GIO_OP_WRITE_FUA, VOID_CAP};
use ioserver_disk::{frame::FrameResolverFake, server::Volume, shim::{Invocation, handle}};

#[derive(Debug)]
enum Step {
    Command { tag: u32, bytes: u32, input: bool, cdb: Vec<u8> },
    Read(Result<Vec<u8>, TransferError>),
    Write(Vec<u8>),
    Clear(bool),
    Reset,
    MaxLun(Result<u8, TransferError>),
}

struct Script(VecDeque<Step>);

impl Script {
    fn next(&mut self) -> Step {
        self.0.pop_front().expect("unexpected USB transfer")
    }
}

impl Drop for Script {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert!(self.0.is_empty(), "unused USB steps: {:?}", self.0);
        }
    }
}

impl BulkTransport for Script {
    fn bulk_out(&mut self, data: &[u8]) -> Result<usize, TransferError> {
        match self.next() {
            Step::Command { tag, bytes, input, cdb } => {
                assert_eq!(data.len(), 31);
                assert_eq!(&data[..4], b"USBC");
                assert_eq!(&data[4..8], &tag.to_le_bytes());
                assert_eq!(&data[8..12], &bytes.to_le_bytes());
                assert_eq!(&data[12..15], &[if input { 0x80 } else { 0 }, 0, cdb.len() as u8]);
                assert_eq!(&data[15..15 + cdb.len()], cdb);
                assert!(data[15 + cdb.len()..].iter().all(|&b| b == 0));
            }
            Step::Write(bytes) => assert_eq!(bytes, data),
            step => panic!("unexpected bulk OUT at {step:?}"),
        }
        Ok(data.len())
    }

    fn bulk_in(&mut self, data: &mut [u8]) -> Result<usize, TransferError> {
        let Step::Read(reply) = self.next() else { panic!("unexpected bulk IN") };
        let reply = reply?;
        data[..reply.len()].copy_from_slice(&reply);
        Ok(reply.len())
    }

    fn clear_halt(&mut self, input: bool) -> Result<(), TransferError> {
        assert!(matches!(self.next(), Step::Clear(direction) if direction == input));
        Ok(())
    }

    fn reset(&mut self) -> Result<(), TransferError> {
        assert!(matches!(self.next(), Step::Reset));
        Ok(())
    }

    fn max_lun(&mut self) -> Result<u8, TransferError> {
        let Step::MaxLun(reply) = self.next() else { panic!("unexpected GET MAX LUN") };
        reply
    }
}

fn shared(steps: impl IntoIterator<Item = Step>) -> Rc<RefCell<Bot<Script>>> {
    Rc::new(RefCell::new(Bot::new(Script(steps.into_iter().collect()))))
}

fn disk(steps: impl IntoIterator<Item = Step>) -> ScsiDisk<Script> {
    match ScsiDisk::probe(&shared(steps), 0).unwrap() {
        Probe::Ready(disk) => disk,
        _ => panic!("medium not ready"),
    }
}

/// A fixed-format sense reply for REQUEST SENSE at `tag`.
fn sense(tag: u32, key: u8, asc: u8) -> [Step; 3] {
    let mut data = vec![0; 18];
    data[0] = 0x70;
    data[2] = key;
    data[7] = 10;
    data[12] = asc;
    [command(tag, 18, true, &[0x03, 0, 0, 0, 18, 0]), Step::Read(Ok(data)), status(tag, 0, 0)]
}

fn command(tag: u32, bytes: u32, input: bool, cdb: &[u8]) -> Step {
    Step::Command { tag, bytes, input, cdb: cdb.to_vec() }
}

fn status(tag: u32, residue: u32, status: u8) -> Step {
    let mut csw = b"USBS".to_vec();
    csw.extend(tag.to_le_bytes());
    csw.extend(residue.to_le_bytes());
    csw.push(status);
    Step::Read(Ok(csw))
}

const FLUSH: [u8; 10] = [0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn probe(cache_status: u8) -> Vec<Step> {
    vec![
        command(1, 36, true, &[0x12, 0, 0, 0, 36, 0]),
        Step::Read(Ok(vec![0; 36])),
        status(1, 0, 0),
        command(2, 0, false, &[0; 6]),
        status(2, 0, 0),
        command(3, 8, true, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        Step::Read(Ok(vec![0, 0, 0, 31, 0, 0, 2, 0])),
        status(3, 0, 0),
        command(4, 4, true, &[0x1a, 8, 0x3f, 0, 4, 0]),
        Step::Read(Ok(vec![3, 0, 0, 0])),
        status(4, 0, 0),
        command(5, 0, false, &FLUSH),
        status(5, 0, cache_status),
    ]
}

fn request(op: u64, lba: u64, count: u64, cap: u64) -> Invocation {
    Invocation {
        brand: 77,
        resume_cap: 0,
        data: [op, 21, lba, count],
        caps: [cap, VOID_CAP, VOID_CAP, VOID_CAP],
    }
}

#[test]
fn scsi_serves_gio_reads_and_flushes_fua_writes() {
    let mut steps = probe(0);
    steps.extend([
        command(6, 512, false, &[0x2a, 0, 0, 0, 0, 12, 0, 0, 1, 0]),
        Step::Write(vec![0x37; 512]),
        status(6, 0, 0),
        command(7, 0, false, &FLUSH),
        status(7, 0, 0),
        command(8, 512, true, &[0x28, 0, 0, 0, 0, 12, 0, 0, 1, 0]),
        Step::Read(Ok(vec![0x37; 512])),
        status(8, 0, 0),
        command(9, 512, true, &[0x28, 0, 0, 0, 0, 13, 0, 0, 1, 0]),
        Step::Read(Ok(vec![0x37; 64])),
        status(9, 448, 0),
    ]);
    let mut volume = Volume::new(disk(steps)).unwrap();
    let mut frames = FrameResolverFake::new();
    frames.add(4, vec![0x37; 512], true);
    frames.add(5, vec![0; 512], false);
    let mut call = |op, lba, count, cap| handle(&mut volume, &mut frames, &request(op, lba, count, cap));
    assert_eq!(call(GIO_OP_INFO, 0, 0, VOID_CAP), [21, GIO_OK, 32, 512]);
    assert_eq!(call(GIO_OP_WRITE_FUA, 12, 1, 4), [21, GIO_OK, 1, 0]);
    assert_eq!(call(GIO_OP_READ, 12, 1, 5), [21, GIO_OK, 1, 0]);
    assert_eq!(call(GIO_OP_READ, 13, 1, 5), [21, GIO_E_IO, 0, 0]);
    assert_eq!(frames.bytes(5).unwrap(), &[0x37; 512]);
}

#[test]
fn refusing_synchronize_cache_leaves_the_medium_read_only() {
    let mut volume = Volume::new(disk(probe(1))).unwrap();
    assert!(volume.info().media_ro);
    let mut frames = FrameResolverFake::new();
    frames.add(4, vec![0; 512], false);
    let out = handle(&mut volume, &mut frames, &request(GIO_OP_WRITE, 1, 1, 4));
    assert_eq!(out, [21, GIO_E_MEDIA_RO, 0, 0]);
}

#[test]
fn bad_csw_tag_requires_bot_reset_and_both_endpoints_cleared() {
    let steps = [
        command(1, 0, false, &[0; 6]),
        status(99, 0, 0),
        Step::Reset,
        Step::Clear(true),
        Step::Clear(false),
        command(2, 0, false, &[0; 6]),
        Step::Read(Err(TransferError::Stall)),
        Step::Clear(true),
        status(2, 0, 0),
    ];
    let mut bot = Bot::new(Script(VecDeque::from(steps)));
    assert_eq!(bot.execute(0, &[0; 6], Data::None), Err(Error::InvalidResponse));
    assert_eq!(bot.execute(0, &[0; 6], Data::None), Ok(0));
}

#[test]
fn probe_rides_out_unit_attention_and_reports_missing_media() {
    let mut steps = vec![
        command(1, 36, true, &[0x12, 0, 0, 0, 36, 0]),
        Step::Read(Ok(vec![0; 36])),
        status(1, 0, 0),
        command(2, 0, false, &[0; 6]),
        status(2, 0, 1),
    ];
    steps.extend(sense(3, 6, 0x29)); // power on or bus reset
    steps.extend([command(4, 0, false, &[0; 6]), status(4, 0, 1)]);
    steps.extend(sense(5, 2, 0x3a)); // medium not present
    assert!(matches!(ScsiDisk::probe(&shared(steps), 0), Ok(Probe::NoMedium)));

    let mut steps = vec![
        command(1, 36, true, &[0x12, 0, 0, 0, 36, 0]),
        Step::Read(Ok(vec![0; 36])),
        status(1, 0, 0),
        command(2, 0, false, &[0; 6]),
        status(2, 0, 1),
    ];
    steps.extend(sense(3, 2, 0x04)); // becoming ready
    assert!(matches!(ScsiDisk::probe(&shared(steps), 0), Ok(Probe::NotReady)));

    let steps = [
        command(1, 36, true, &[0x12, 0, 0, 0, 36, 0]),
        Step::Read(Ok(vec![0x7f; 36])), // no device at this LUN
        status(1, 0, 0),
    ];
    assert!(matches!(ScsiDisk::probe(&shared(steps), 0), Ok(Probe::Absent)));
}

#[test]
fn media_past_two_tebibytes_use_sixteen_byte_commands() {
    let mut capacity = vec![0; 32];
    capacity[..8].copy_from_slice(&0x1_2345_6788u64.to_be_bytes());
    capacity[8..12].copy_from_slice(&512u32.to_be_bytes());
    let steps = vec![
        command(1, 36, true, &[0x12, 0, 0, 0, 36, 0]),
        Step::Read(Ok(vec![0; 36])),
        status(1, 0, 0),
        command(2, 0, false, &[0; 6]),
        status(2, 0, 0),
        command(3, 8, true, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        Step::Read(Ok(vec![0xff, 0xff, 0xff, 0xff, 0, 0, 2, 0])),
        status(3, 0, 0),
        command(4, 32, true, &[0x9e, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0]),
        Step::Read(Ok(capacity)),
        status(4, 0, 0),
        command(5, 4, true, &[0x1a, 8, 0x3f, 0, 4, 0]),
        Step::Read(Ok(vec![3, 0, 0x80, 0])), // write protected
        status(5, 0, 0),
        command(6, 512, true, &[0x88, 0, 0, 0, 0, 1, 0x23, 0x45, 0x67, 0x88, 0, 0, 0, 1, 0, 0]),
        Step::Read(Ok(vec![9; 512])),
        status(6, 0, 0),
        command(7, 512, true, &[0x28, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 1, 0]),
        Step::Read(Ok(vec![8; 512])),
        status(7, 0, 0),
    ];
    let mut disk = disk(steps);
    assert_eq!((disk.info().lba_count, disk.info().media_ro), (0x1_2345_6789, true));
    let mut block = [0; 512];
    disk.read(0x1_2345_6788, &mut block).unwrap();
    assert_eq!(block, [9; 512]);
    disk.read(0xffff_ffff, &mut block).unwrap();
    assert_eq!(block, [8; 512]);
    assert!(disk.read(0x1_2345_6789, &mut block).is_err());
}

#[test]
fn io_retries_reset_attention_but_gives_up_a_swapped_medium() {
    let mut steps = probe(0);
    steps.extend([
        command(6, 512, true, &[0x28, 0, 0, 0, 0, 1, 0, 0, 1, 0]),
        Step::Read(Ok(vec![])),
        status(6, 512, 1),
    ]);
    steps.extend(sense(7, 6, 0x29)); // reset: retry the same command
    steps.extend([
        command(8, 512, true, &[0x28, 0, 0, 0, 0, 1, 0, 0, 1, 0]),
        Step::Read(Ok(vec![5; 512])),
        status(8, 0, 0),
        command(9, 512, true, &[0x28, 0, 0, 0, 0, 2, 0, 0, 1, 0]),
        Step::Read(Ok(vec![])),
        status(9, 512, 1),
    ]);
    steps.extend(sense(10, 6, 0x28)); // medium may have changed
    let mut disk = disk(steps);
    let mut block = [0; 512];
    disk.read(1, &mut block).unwrap();
    assert_eq!(block, [5; 512]);
    assert!(!disk.medium_lost());
    assert!(disk.read(2, &mut block).is_err());
    assert!(disk.medium_lost());
    // A lost medium refuses I/O without touching the bus.
    assert!(disk.read(1, &mut block).is_err());
    assert!(disk.flush().is_err());
    disk.check_medium();
}

#[test]
fn idle_removable_medium_is_polled_until_it_leaves() {
    let mut steps = probe(0);
    let mut inquiry = vec![0; 36];
    inquiry[1] = 0x80; // RMB
    steps[1] = Step::Read(Ok(inquiry));
    steps.extend([command(6, 0, false, &[0; 6]), status(6, 0, 0)]);
    steps.extend([command(7, 0, false, &[0; 6]), status(7, 0, 1)]);
    steps.extend(sense(8, 2, 0x3a));
    let mut disk = disk(steps);
    disk.check_medium();
    assert!(!disk.medium_lost());
    disk.check_medium();
    assert!(disk.medium_lost());
}

#[test]
fn max_lun_treats_stall_and_garbage_as_one_lun() {
    let mut bot = Bot::new(Script(VecDeque::from([
        Step::MaxLun(Ok(1)),
        Step::MaxLun(Err(TransferError::Stall)),
        Step::MaxLun(Ok(200)),
        Step::MaxLun(Err(TransferError::Disconnected)),
    ])));
    assert_eq!(bot.max_lun(), Ok(1));
    assert_eq!(bot.max_lun(), Ok(0));
    assert_eq!(bot.max_lun(), Ok(0));
    assert_eq!(bot.max_lun(), Err(Error::Transfer(TransferError::Disconnected)));
}
