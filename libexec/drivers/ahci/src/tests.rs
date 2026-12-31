use alloc::{rc::Rc, vec, vec::Vec};
use core::time::Duration;

use ioserver_disk::device::{BlockDevice, DeviceError};

use crate::controller::{Controller, Fault, StartError, Unusable};
use crate::disk::Disk;
use crate::model::{Drive, Model, Trouble, drives};
use crate::regs::*;

const REGISTERS: u64 = 4096;
/// The size of the disk this was written for, and an address on it above
/// what 28 bits reach.
const SECTORS: u64 = 1_953_525_168;
const FAR: u64 = 1_066_817_536;

type Rig = (Model, Rc<Controller<Model>>, Disk<Model>);

fn found(model: &Model, read_only: bool) -> (Rc<Controller<Model>>, Vec<(u32, Result<Disk<Model>, Unusable>)>) {
    let ctl = Controller::start(model.clone(), model.area(), REGISTERS).unwrap();
    let disks = ctl.disks(read_only);
    (ctl, disks)
}

/// One disk on port 2 of 4.
fn rig_with(drive: Drive, read_only: bool) -> Rig {
    let model = Model::new(drives(&[None, None, Some(&drive), None]));
    let (ctl, mut disks) = found(&model, read_only);
    let (port, disk) = disks.pop().unwrap();
    assert!(disks.is_empty() && port == 2);
    (model, ctl, disk.unwrap_or_else(|why| panic!("{why:?}")))
}

fn rig() -> Rig {
    rig_with(Drive::new(1, SECTORS), false)
}

fn bytes(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| seed.wrapping_add((i / 512) as u8) ^ i as u8).collect()
}

fn trouble(model: &Model, all: &[Option<Trouble>]) {
    model.drive(2, |drive| drive.troubles.extend(all));
}

#[test]
fn every_disk_is_found_and_nothing_else() {
    let disc = Drive { signature: 0xeb14_0101, ..Drive::new(7, 100) };
    let old = Drive { sectors: 0, ..Drive::new(8, 0) };
    let model = Model::new(drives(&[None, Some(&disc), Some(&Drive::new(1, SECTORS)), Some(&old), Some(&Drive::new(2, 5000))]));
    let (_ctl, disks) = found(&model, false);
    let ports: Vec<_> = disks.iter().map(|(port, disk)| (*port, disk.is_ok())).collect();
    assert_eq!(ports, [(1, false), (2, true), (3, false), (4, true)]);
    assert!(matches!(disks[0].1, Err(Unusable::NoDisk(0xeb14_0101))));
    let info = disks[1].1.as_ref().map(|d| (d.info().lba_count, d.info().block_size, d.info().media_ro, d.model()));
    assert_eq!(info.ok(), Some((SECTORS, 512, false, "MODEL1".into())));
    // Both work, turn about.
    let mut disks: Vec<_> = disks.into_iter().filter_map(|(_, disk)| disk.ok()).collect();
    for round in 0..3 {
        for (i, disk) in disks.iter_mut().enumerate() {
            let data = bytes(round * 2 + i as u8, 4096);
            disk.write(8, &data).unwrap();
            let mut back = vec![0; 4096];
            disk.read(8, &mut back).unwrap();
            assert_eq!(back, data);
        }
    }
}

#[test]
fn a_controller_without_disks_says_so_soon() {
    let model = Model::new(drives(&[None; 6]));
    let (_ctl, disks) = found(&model, false);
    assert!(disks.is_empty());
    assert!(model.0.borrow().now < Duration::from_millis(700), "{:?}", model.0.borrow().now);
}

#[test]
fn a_transfer_goes_to_its_place_and_nowhere_else() {
    let (model, _ctl, mut disk) = rig();
    // 300 sectors: three commands, the last a short one.
    let data = bytes(9, 300 * 512);
    disk.write(FAR + 8, &data).unwrap();
    assert_eq!(model.log(2), [(ATA_WRITE, FAR + 8, 128), (ATA_WRITE, FAR + 136, 128), (ATA_WRITE, FAR + 264, 44)]);
    let written: Vec<u64> = model.drive(2, |drive| drive.cache.keys().copied().collect());
    assert_eq!(written, (FAR + 8..FAR + 308).collect::<Vec<_>>());
    let mut back = vec![0; 302 * 512];
    disk.read(FAR + 7, &mut back).unwrap();
    assert_eq!(back[..8], (FAR + 7).to_le_bytes(), "the sector before keeps its bytes");
    assert_eq!(back[512..301 * 512], data);
    assert_eq!(back[301 * 512..][..8], (FAR + 308).to_le_bytes(), "and the one after");
    // The last sector, and none past it.
    disk.read(SECTORS - 1, &mut back[..512]).unwrap();
    model.log(2);
    assert_eq!(disk.read(SECTORS - 1, &mut back[..1024]), Err(DeviceError::Io));
    assert_eq!(disk.read(u64::MAX, &mut back[..1024]), Err(DeviceError::Io));
    assert_eq!(disk.write(SECTORS, &data[..512]), Err(DeviceError::Io));
    assert_eq!(disk.write(0, &data[..100]), Err(DeviceError::Io));
    assert!(model.log(2).is_empty());
}

#[test]
fn large_sectors_count_as_large() {
    let (model, _ctl, mut disk) = rig_with(Drive { sector: 4096, ..Drive::new(1, 1 << 30) }, false);
    assert_eq!(disk.info().block_size, 4096);
    let data = bytes(3, 20 * 4096);
    disk.write(77, &data).unwrap();
    assert_eq!(model.log(2), [(ATA_WRITE, 77, 16), (ATA_WRITE, 93, 4)]);
    let mut back = vec![0; 20 * 4096];
    disk.read(77, &mut back).unwrap();
    assert_eq!(back, data);
}

#[test]
fn a_flush_goes_out_only_after_writes() {
    let (model, _ctl, mut disk) = rig();
    // Whoever had the disk before may have left something in its cache.
    disk.flush().unwrap();
    disk.flush().unwrap();
    assert_eq!(model.log(2), [(ATA_FLUSH, 0, 0)]);
    disk.write_fua(FAR, &bytes(1, 512)).unwrap();
    disk.flush().unwrap();
    assert_eq!(model.log(2), [(ATA_WRITE, FAR, 1), (ATA_FLUSH, 0, 0)]);
    assert_eq!(model.drive(2, |drive| drive.media[&FAR].clone()), bytes(1, 512));
}

#[test]
fn a_read_only_disk_never_sees_a_write() {
    for (drive, asked) in [(Drive::new(1, SECTORS), true), (Drive { flush: false, ..Drive::new(1, SECTORS) }, false)] {
        let (model, _ctl, mut disk) = rig_with(drive, asked);
        assert!(disk.info().media_ro);
        let mut back = vec![0; 512];
        disk.read(FAR, &mut back).unwrap();
        assert_eq!(back[..8], FAR.to_le_bytes());
        assert_eq!(disk.write(FAR, &[1; 512]), Err(DeviceError::Io));
        assert_eq!(disk.write_fua(FAR, &[1; 512]), Err(DeviceError::Io));
        disk.flush().unwrap();
        assert_eq!(model.log(2), [(ATA_READ, FAR, 1)]);
    }
}

#[test]
fn what_the_disk_refuses_is_not_tried_again() {
    for how in [Trouble::Refused, Trouble::RefusedQuietly] {
        let (model, ctl, mut disk) = rig();
        trouble(&model, &[None, Some(how)]);
        // The first command of the write went through.
        assert_eq!(disk.write(FAR, &bytes(1, 300 * 512)), Err(DeviceError::IncompleteWrite { written: 128, uncertain: 128 }));
        assert_eq!(disk.take_fault(), Some(Fault::Disk { status: 0x51, error: 0x40 }));
        assert_eq!(model.log(2), [(ATA_WRITE, FAR, 128), (ATA_WRITE, FAR + 128, 128)]);
        // A failed read shows nothing of what it got.
        trouble(&model, &[None, Some(how)]);
        let mut back = vec![0xee; 200 * 512];
        assert_eq!(disk.read(FAR, &mut back), Err(DeviceError::Io));
        assert!(back.iter().all(|&b| b == 0xee));
        // The port works on.
        disk.read(FAR, &mut back).unwrap();
        assert_eq!(back[..128 * 512], bytes(1, 300 * 512)[..128 * 512]);
        assert!(!ctl.broken());
    }
}

#[test]
fn trouble_on_the_way_is_tried_again() {
    for how in [Trouble::Crc, Trouble::Short, Trouble::Never, Trouble::Stuck] {
        let (model, ctl, mut disk) = rig();
        trouble(&model, &[Some(how)]);
        let data = bytes(5, 64 * 512);
        disk.write(FAR, &data).unwrap_or_else(|e| panic!("{how:?}: {e:?}"));
        trouble(&model, &[Some(how)]);
        let mut back = vec![0; 64 * 512];
        disk.read(FAR, &mut back).unwrap();
        assert_eq!(back, data, "{how:?}");
        // The disk had no power cut: its cache is whole.
        disk.flush().unwrap();
        assert_eq!(model.drive(2, |drive| drive.media.len()), 64);
        assert!(!ctl.broken());
    }
}

#[test]
fn trouble_without_end_is_an_error_within_two_minutes() {
    for how in [Trouble::Crc, Trouble::Never] {
        let (model, ctl, mut disk) = rig();
        let begun = model.0.borrow().now;
        trouble(&model, &[Some(how); 3]);
        assert_eq!(disk.write(FAR, &[1; 1024]), Err(DeviceError::IncompleteWrite { written: 0, uncertain: 2 }));
        assert!(model.0.borrow().now - begun < Duration::from_secs(120));
        model.drive(2, |drive| drive.troubles.clear());
        disk.write(FAR, &[2; 1024]).unwrap();
        assert!(!ctl.broken());
    }
}

#[test]
fn an_engine_that_never_stops_ends_the_driver() {
    let drive = Drive::new(1, SECTORS);
    let model = Model::new(drives(&[Some(&Drive::new(2, 5000)), None, Some(&drive)]));
    let (ctl, disks) = found(&model, false);
    let mut disks: Vec<_> = disks.into_iter().map(|(_, disk)| disk.ok().unwrap()).collect();
    trouble(&model, &[Some(Trouble::StuckForGood)]);
    assert_eq!(disks[1].read(FAR, &mut [0; 512]), Err(DeviceError::Io));
    assert!(ctl.broken());
    // The buffer may still be the controller's: no port may use it.
    model.log(0);
    assert_eq!(disks[0].read(1, &mut [0; 512]), Err(DeviceError::Io));
    assert_eq!(disks[0].write(1, &[0; 512]), Err(DeviceError::Io));
    assert!(model.log(0).is_empty());
}

#[test]
fn a_failed_flush_is_not_tried_again() {
    for how in [Trouble::Refused, Trouble::Never, Trouble::Crc] {
        let (model, _ctl, mut disk) = rig();
        disk.write(FAR, &[1; 512]).unwrap();
        model.log(2);
        trouble(&model, &[Some(how)]);
        assert_eq!(disk.flush(), Err(DeviceError::Io), "{how:?}");
        assert!(model.log(2).len() <= 1);
        // The next one goes to the disk: nothing says the first did it all.
        disk.flush().unwrap();
        assert_eq!(model.log(2), [(ATA_FLUSH, 0, 0)]);
    }
}

#[test]
fn a_power_cut_with_unflushed_writes_fails_the_next_flush() {
    // Between commands, and in the middle of one.
    for during in [false, true] {
        let (model, _ctl, mut disk) = rig();
        disk.write(FAR, &[1; 512]).unwrap();
        if during {
            trouble(&model, &[Some(Trouble::PowerCut)]);
        } else {
            let same = model.drive(2, |drive| drive.clone());
            model.replace(2, Some(same));
        }
        disk.write(FAR + 8, &[2; 512]).unwrap();
        assert_eq!(disk.flush(), Err(DeviceError::Io), "FAR is gone, during: {during}");
        disk.write(FAR, &[1; 512]).unwrap();
        disk.flush().unwrap();
        // With nothing unflushed a power cut costs nothing.
        let same = model.drive(2, |drive| drive.clone());
        model.replace(2, Some(same));
        let mut back = [0; 512];
        disk.read(FAR, &mut back).unwrap();
        assert_eq!(back, [1; 512]);
        disk.write(FAR, &[3; 512]).unwrap();
        disk.flush().unwrap();
    }
}

#[test]
fn another_disk_on_the_port_gets_nothing() {
    let (model, ctl, mut disk) = rig();
    disk.write(FAR, &[1; 512]).unwrap();
    let first = model.drive(2, |drive| drive.clone());
    model.replace(2, Some(Drive::new(2, SECTORS)));
    for _ in 0..2 {
        assert_eq!(disk.write(FAR, &[1; 512]), Err(DeviceError::Io));
        assert_eq!(disk.read(FAR, &mut [0; 512]), Err(DeviceError::Io));
        assert_eq!(disk.flush(), Err(DeviceError::Io));
    }
    assert!(model.log(2).is_empty());
    model.replace(2, None);
    assert_eq!(disk.read(FAR, &mut [0; 512]), Err(DeviceError::Io));
    assert!(!ctl.broken());
    // The right one is welcome back. The flushes above have already said
    // that its cache is gone.
    model.replace(2, Some(first));
    disk.write(FAR, &[4; 512]).unwrap();
    disk.flush().unwrap();
    assert_eq!(model.drive(2, |drive| drive.media[&FAR].clone()), [4; 512]);
}

#[test]
fn a_disk_that_spins_up_is_waited_for() {
    rig_with(Drive { ready: Duration::from_secs(20), ..Drive::new(1, SECTORS) }, false);
    let model = Model::new(drives(&[Some(&Drive { ready: Duration::from_secs(50), ..Drive::new(1, SECTORS) })]));
    let (_ctl, disks) = found(&model, false);
    assert!(matches!(disks[..], [(0, Err(Unusable::Silent))]));
}

#[test]
fn the_controller_is_taken_over_from_the_firmware() {
    let drive = Drive::new(1, SECTORS);
    let model = Model::new(drives(&[Some(&drive), None]));
    model.0.borrow_mut().firmware_owns = true;
    model.0.borrow_mut().forgets_ports = true;
    let (_ctl, disks) = found(&model, false);
    assert!(matches!(disks[..], [(0, Ok(_))]));

    let model = Model::new(drives(&[Some(&drive)]));
    model.0.borrow_mut().firmware_owns = true;
    model.0.borrow_mut().firmware_stays = true;
    assert_eq!(Controller::start(model.clone(), model.area(), REGISTERS).err(), Some(StartError::Firmware));

    // 32-bit addresses only, and the memory above them.
    let model = Model::new(drives(&[Some(&drive)]));
    model.0.borrow_mut().cap = 0;
    assert_eq!(Controller::start(model.clone(), model.area(), REGISTERS).err(), Some(StartError::Address));

    // Ports beyond the register file are not there.
    let model = Model::new(drives(&[None, None, Some(&drive)]));
    let ctl = Controller::start(model.clone(), model.area(), 0x200).unwrap();
    assert!(ctl.disks(false).is_empty());
}
