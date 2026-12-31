//! srv-log: the machine's log, written to the stick it booted from.
//!
//! The kernel keeps everything it prints to the serial port (and every
//! `SYS_LOG` line of every process) in a ring (`arch_x86::klog`, the
//! boot cap `BOOT_CAP_LOG`, handed to this server read-only as
//! `ROLE_LOG`). A machine with no serial cable still has that log, but
//! only until power-off: this server copies the ring to a file on the
//! first FAT volume that looks like our ESP (`/usbN.P/nomad/boot.pak`),
//! `/usbN.P/nomad.log`, and syncs after every batch — so the log
//! survives a hard power cut and can be read on any PC.
//!
//! Ring layout (header page, then data): `0` magic "NOMADLOG", `8` data
//! capacity, `16` head (bytes ever written). A reader that falls a
//! whole lap behind skips to the oldest byte still there.
//!
//! The server keeps no door: nothing connects to it.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use core::sync::atomic::{AtomicU64, Ordering};

use fs::{
    FS_E_NOT_FOUND, FS_KIND_FILE, FS_OK, FS_OP_CLOSE, FS_OP_CREATE, FS_OP_FSYNC, FS_OP_OPEN_BUF,
    FS_OP_STAT, FS_OP_WALK, FS_OP_WRITE_BUF, FS_WRITE_BUF_HEADER,
};
use nomad::cap::{CapHandle, Rights};
use nomad::session::ClientSession;
use nomad::{CapKind, MsgRegs, SysResult};

const PAGE: usize = 4096;
const VOID: u64 = u64::MAX;
const MAGIC: u64 = u64::from_le_bytes(*b"NOMADLOG");
const HEADER: usize = 4096;
/// Where the ring maps (read-only).
const RING_VA: usize = 0x0000_0002_6000_0000;
const FS_RING_VA: usize = 0x0000_0002_6800_0000;
const FS_SCRATCH_VA: usize = 0x0000_0002_6810_0000;
/// How often the ring is looked at (ms).
const PERIOD_MS: u64 = 500;
/// How many volumes (`usbN.P`) the probe tries.
const MAX_DISK: u32 = 4;
const MAX_PART: u32 = 8;
const FILE: &str = "nomad.log";
const MARK: &[u8] = b"\n=== srv-log: boot ===\n";

#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"log: panic");
    // SAFETY: a valid fault; nothing to unwind into.
    unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
    unreachable!()
}

fn say(tag: &[u8]) {
    let mut line = [0u8; 32];
    let n = tag.len().min(32);
    line[..n].copy_from_slice(&tag[..n]);
    nomad::log::log(&line);
}

struct Fs {
    door: CapHandle,
    pool: CapHandle,
    as_cap: CapHandle,
    scratch: Option<CapHandle>,
    session: Option<ClientSession>,
    tag: u64,
    /// The probe's failures were logged once already.
    probe_said: bool,
}

struct Answer {
    status: u64,
    r0: u64,
}

impl Fs {
    fn page(&mut self) -> &mut [u8] {
        // The first touch maps the frame (a failure leaves it unmapped:
        // callers go through `call`, which reports it).
        if self.connect().is_err() {
            // No frame: scribble on a dead page; `call` refuses anyway.
            static mut DEAD: [u8; PAGE] = [0; PAGE];
            // SAFETY: single thread; the bytes are never read back.
            return unsafe { &mut *core::ptr::addr_of_mut!(DEAD) };
        }
        // SAFETY: mapped RW at connect, one page, ours alone.
        unsafe { core::slice::from_raw_parts_mut(FS_SCRATCH_VA as *mut u8, PAGE) }
    }

    fn connect(&mut self) -> Result<(), ()> {
        if self.scratch.is_none() {
            let frame = match nomad::mem::mem_alloc_kind(self.pool, CapKind::Ref, 0) {
                SysResult::Ok(h) => CapHandle(h),
                SysResult::Err(_) => return Err(()),
            };
            if let SysResult::Err(_) = nomad::mem::mem_map(
                frame,
                CapKind::Owned,
                self.as_cap,
                CapKind::Ref,
                FS_SCRATCH_VA,
                Rights::READ.union(Rights::WRITE),
            ) {
                let _ = nomad::cap::cap_destroy_owned(frame);
                return Err(());
            }
            self.scratch = Some(frame);
        }
        if self.session.is_none() {
            self.session = Some(
                ClientSession::connect_conveyed(self.door, CapKind::Ref, self.pool, self.as_cap, FS_RING_VA)
                    .map_err(|_| ())?,
            );
        }
        Ok(())
    }

    /// One request; `frame` conveys the scratch page.
    fn call(&mut self, op: u64, handle: u64, offset: u64, frame: bool) -> Result<Answer, ()> {
        self.connect()?;
        let scratch = self.scratch.ok_or(())?;
        self.tag = self.tag.wrapping_add(1) & 0xFFFF_FFFF;
        let tag = self.tag;
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = op;
        msg.r[2] = tag;
        msg.r[3] = handle;
        msg.r[4] = offset;
        let mut caps = [CapHandle(VOID as usize); 4];
        let mut minted = None;
        if frame {
            let reference = match nomad::cap::cap_mint(
                scratch,
                CapKind::Owned,
                Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER),
                0,
            ) {
                SysResult::Ok(h) => CapHandle(h),
                SysResult::Err(_) => return Err(()),
            };
            caps[0] = reference;
            minted = Some(reference);
        }
        let mut reply_caps = [CapHandle(VOID as usize); 4];
        let session = self.session.as_mut().ok_or(())?;
        match session.call(&mut msg, &caps, &mut reply_caps) {
            Ok(0) => {}
            _ => {
                if let Some(reference) = minted {
                    let _ = nomad::cap::cap_destroy(reference);
                }
                self.session = None;
                return Err(());
            }
        }
        for extra in &reply_caps {
            if extra.0 as u64 != VOID {
                let _ = nomad::cap::cap_destroy(*extra);
            }
        }
        if msg.r[1] != tag {
            return Err(());
        }
        Ok(Answer { status: msg.r[2], r0: msg.r[3] })
    }

    fn ok(&mut self, op: u64, handle: u64, offset: u64, frame: bool) -> Result<u64, u64> {
        let a = self.call(op, handle, offset, frame).map_err(|_| u64::MAX)?;
        if a.status != FS_OK {
            return Err(a.status);
        }
        Ok(a.r0)
    }

    fn close(&mut self, handle: u64) {
        let _ = self.ok(FS_OP_CLOSE, handle, 0, false);
    }

    /// Opens an absolute path (NUL-terminated in the frame).
    fn open(&mut self, path: &[u8]) -> Result<u64, u64> {
        let frame = self.page();
        if path.len() + 1 > PAGE {
            return Err(u64::MAX);
        }
        frame[..path.len()].copy_from_slice(path);
        frame[path.len()] = 0;
        self.ok(FS_OP_OPEN_BUF, 0, 0, true)
    }

    fn name(&mut self, name: &str) -> Result<(), u64> {
        fs::encode_name(name, self.page()).map(|_| ()).ok_or(u64::MAX)
    }

    /// The node's byte size (STAT's record: size at 48).
    fn size(&mut self, handle: u64) -> Result<u64, u64> {
        self.ok(FS_OP_STAT, handle, 0, true)?;
        let f = self.page();
        Ok(u64::from_le_bytes(f[48..56].try_into().unwrap()))
    }

    /// Finds our volume and opens the log file on it: the file handle
    /// and its current size.
    fn find_log(&mut self) -> Option<(u64, u64)> {
        for disk in 0..MAX_DISK {
            for part in 0..=MAX_PART {
                let mut path = [0u8; 48];
                let n = volume_path(&mut path, disk, part);
                let mut probe = [0u8; 64];
                let m = join(&mut probe, &path[..n], b"/nomad/boot.pak");
                let h = match self.open(&probe[..m]) {
                    Ok(h) => h,
                    Err(e) => {
                        // Said once: the probe repeats every few seconds.
                        if disk == 0 && part < 3 && !self.probe_said {
                            let mut l = *b"log: probe p=. st=00000000";
                            l[13] = b'0' + part as u8;
                            for i in 0..8 {
                                l[18 + i] = b"0123456789abcdef"[((e >> (28 - 4 * i)) & 15) as usize];
                            }
                            nomad::log::log(&l[..26]);
                        }
                        continue;
                    }
                };
                self.close(h);
                let Ok(dir) = self.open(&path[..n]) else { continue };
                let file = match self.name(FILE).and_then(|()| self.ok(FS_OP_WALK, dir, 0, true)) {
                    Err(FS_E_NOT_FOUND) => self
                        .name(FILE)
                        .and_then(|()| self.ok(FS_OP_CREATE, dir, FS_KIND_FILE as u64, true)),
                    other => other,
                };
                self.close(dir);
                let Ok(file) = file else { continue };
                let Ok(size) = self.size(file) else {
                    self.close(file);
                    continue;
                };
                return Some((file, size));
            }
        }
        self.probe_said = true;
        None
    }

    /// Appends `bytes` at `offset`, then syncs. `false` on any refusal.
    fn append(&mut self, file: u64, mut offset: u64, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() {
            let chunk = bytes.len().min(PAGE - FS_WRITE_BUF_HEADER);
            let frame = self.page();
            frame[..8].copy_from_slice(&(chunk as u64).to_le_bytes());
            frame[FS_WRITE_BUF_HEADER..FS_WRITE_BUF_HEADER + chunk].copy_from_slice(&bytes[..chunk]);
            match self.ok(FS_OP_WRITE_BUF, file, offset, true) {
                Ok(n) if n > 0 => {
                    let n = (n as usize).min(chunk);
                    offset += n as u64;
                    bytes = &bytes[n..];
                }
                _ => return false,
            }
        }
        self.ok(FS_OP_FSYNC, file, 0, false).is_ok()
    }
}

/// `/usb.P` or `/usbN.P` (disk 0 is plain `usb`; `part` 0 is the bare disk).
fn volume_path(out: &mut [u8; 48], disk: u32, part: u32) -> usize {
    out[..4].copy_from_slice(b"/usb");
    let mut n = 4;
    if disk > 0 {
        out[n] = b'0' + disk as u8;
        n += 1;
    }
    if part > 0 {
        out[n] = b'.';
        out[n + 1] = b'0' + part as u8;
        n += 2;
    }
    n
}

fn join(out: &mut [u8], a: &[u8], b: &[u8]) -> usize {
    out[..a.len()].copy_from_slice(a);
    out[a.len()..a.len() + b.len()].copy_from_slice(b);
    a.len() + b.len()
}

fn sleep_ms(ms: u64) {
    let (SysResult::Ok(h), SysResult::Ok(now), SysResult::Ok(freq)) = (
        nomad::sleep::sleep_handle_create(),
        nomad::time::time_now(),
        nomad::time::time_freq(),
    ) else {
        return;
    };
    let ticks = (freq as u64 / 1000).saturating_mul(ms) as usize;
    let _ = nomad::sleep::sleep_wait_until(CapHandle(h), CapKind::Owned, now + ticks);
    let _ = nomad::cap::cap_destroy_owned(CapHandle(h));
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    // SAFETY: the loader mapped the tranche page at `arg0`.
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else { nomad::task::task_exit(2) };
    let (Some(as_e), Some(pool_e), Some(ring_e)) = (
        tranche.first(nomad::tranche::ROLE_SELF_AS),
        tranche.first(nomad::tranche::ROLE_POOL),
        tranche.first(nomad::tranche::ROLE_LOG),
    ) else {
        say(b"log: no ring");
        nomad::task::task_exit(3)
    };
    let as_cap = CapHandle(as_e.handle as usize);
    let door = tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|e| e.badge == fs::FS_SERVICE_BRAND)
        .map(|e| CapHandle(e.handle as usize));
    let Some(door) = door else {
        say(b"log: no fs door");
        nomad::task::task_exit(4)
    };
    if let SysResult::Err(_) =
        nomad::mem::mem_map(CapHandle(ring_e.handle as usize), CapKind::Ref, as_cap, CapKind::Ref, RING_VA, Rights::READ)
    {
        say(b"log: ring map refused");
        nomad::task::task_exit(5);
    }
    // SAFETY: mapped read-only just above; the header page is always there.
    let (magic, cap) = unsafe {
        (
            core::ptr::read_volatile(RING_VA as *const u64),
            core::ptr::read_volatile((RING_VA + 8) as *const u64) as usize,
        )
    };
    if magic != MAGIC || cap == 0 || HEADER + cap > ring_e.aux as usize * PAGE {
        say(b"log: bad ring");
        nomad::task::task_exit(6);
    }
    // SAFETY: header (8 bytes at 16) is the ring's head word.
    let head = unsafe { &*((RING_VA + 16) as *const AtomicU64) };
    let mut fs = Fs { door, pool: CapHandle(pool_e.handle as usize), as_cap, scratch: None, session: None, tag: 1, probe_said: false };
    say(b"log: up");

    let mut tail = 0u64; // bytes of the ring already copied
    let mut target: Option<(u64, u64)> = None; // (file, next offset)
    let mut buf = [0u8; 2048];
    // Cycles to wait before the next volume probe: the volumes arrive
    // seconds after boot, and a probe is a walk through srv-fs.
    let mut patience = 8u32;
    loop {
        let h = head.load(Ordering::Acquire);
        // The volume is looked for on the clock, not on new lines: the
        // stick may mount after the boot has gone quiet.
        if target.is_none() {
            if patience > 0 {
                patience -= 1;
            } else {
                match fs.find_log() {
                    Some((file, size)) => {
                        say(b"log: file found");
                        let mut at = size;
                        if fs.append(file, at, MARK) {
                            at += MARK.len() as u64;
                            target = Some((file, at));
                        } else {
                            // The volume went away mid-marker: the
                            // descriptor goes back before the next probe
                            // (a leaked handle would pin srv-fs's
                            // session forever).
                            fs.close(file);
                            patience = 6;
                            say(b"log: write failed");
                        }
                    }
                    None => patience = 6,
                }
            }
        }
        if h > tail {
            if let Some((file, mut at)) = target {
                // A whole lap behind: what is left is the newest `cap`.
                if h - tail > cap as u64 {
                    tail = h - cap as u64;
                }
                let mut failed = false;
                while tail < h && !failed {
                    let n = ((h - tail) as usize).min(buf.len());
                    for (i, slot) in buf[..n].iter_mut().enumerate() {
                        // SAFETY: inside the data area (modulo cap).
                        *slot = unsafe {
                            core::ptr::read_volatile((RING_VA + HEADER + ((tail as usize + i) % cap)) as *const u8)
                        };
                    }
                    if fs.append(file, at, &buf[..n]) {
                        at += n as u64;
                        tail += n as u64;
                    } else {
                        failed = true;
                    }
                }
                if failed {
                    // The volume went away (unplugged): the descriptor
                    // goes back before the next probe, and the probe
                    // itself backs off a few cycles instead of hammering
                    // srv-fs every period.
                    fs.close(file);
                    target = None;
                    patience = 6;
                    say(b"log: write failed");
                } else {
                    target = Some((file, at));
                }
            }
        }
        sleep_ms(PERIOD_MS);
    }
}
