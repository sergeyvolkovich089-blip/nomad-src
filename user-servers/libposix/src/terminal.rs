//! The session-backed console. Only cells and terminal events cross the wire.

#![cfg(any(target_os = "none", test))]

use crate::vt::Vt;
use termabi::*;

fn key_bytes(event: &TermEvent, vt: &Vt, out: &mut [u8; 8]) -> usize {
    if !matches!(event.value, 1 | 2) || event.usage >> 16 != 7 {
        return 0;
    }
    let id = event.usage & 0xffff;
    let mods = event.mods as u64;
    let mut suffix = &b""[..];
    let mut text = [0; 4];
    let bytes = match id {
        0x4f..=0x52 | 0x4a | 0x4d => {
            let final_byte = match id {
                0x4f => b'C',
                0x50 => b'D',
                0x51 => b'B',
                0x52 => b'A',
                0x4a => b'H',
                _ => b'F',
            };
            text[..3].copy_from_slice(&[27, if vt.app_cursor() { b'O' } else { b'[' }, final_byte]);
            &text[..3]
        }
        0x28 | 0x58 => &b"\n"[..],
        0x29 => &b"\x1b"[..],
        0x2a => &b"\x7f"[..],
        0x2b if mods & TERM_MOD_SHIFT != 0 => &b"\x1b[Z"[..],
        0x2b => &b"\t"[..],
        0x49 => &b"\x1b[2~"[..],
        0x4c => &b"\x1b[3~"[..],
        0x4b => &b"\x1b[5~"[..],
        0x4e => &b"\x1b[6~"[..],
        0x3a..=0x3d => {
            text[..3].copy_from_slice(&[27, b'O', b'P' + (id - 0x3a) as u8]);
            &text[..3]
        }
        0x3e..=0x45 => {
            suffix = match id {
                0x3e => b"15~",
                0x3f => b"17~",
                0x40 => b"18~",
                0x41 => b"19~",
                0x42 => b"20~",
                0x43 => b"21~",
                0x44 => b"23~",
                _ => b"24~",
            };
            &b"\x1b["[..]
        }
        _ if event.codepoint != 0 => {
            let Some(ch) = char::from_u32(event.codepoint) else {
                return 0;
            };
            if mods & TERM_MOD_CTRL != 0 && ch.is_ascii() {
                let c = ch.to_ascii_uppercase() as u8;
                text[0] = match c {
                    b'@'..=b'_' => c & 0x1f,
                    b' ' => 0,
                    b'?' => 0x7f,
                    _ => c,
                };
                &text[..1]
            } else {
                ch.encode_utf8(&mut text).as_bytes()
            }
        }
        _ => return 0,
    };
    let prefix = usize::from(mods & TERM_MOD_ALT != 0);
    if prefix != 0 {
        out[0] = 27;
    }
    let end = prefix + bytes.len();
    out[prefix..end].copy_from_slice(bytes);
    out[end..end + suffix.len()].copy_from_slice(suffix);
    end + suffix.len()
}

#[cfg(target_os = "none")]
mod target {
    use super::*;
    use crate::tty::Termios;
    use crate::vt::IMAGE_WORDS;
    use crate::{Console, Errno};
    use alloc::collections::VecDeque;
    use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering::*};
    use nomad::abi::CapKind::{Owned, Ref};
    use nomad::cap::{self, CapHandle, Rights};
    use nomad::ring::{EventFrame, Ring};
    use nomad::{SysResult, ipc, mem};

    const PAGE: usize = 4096;
    const GRID_LEN: usize = PAGE << TERM_GRID_ORDER;
    const INPUT_LEN: usize = PAGE << TERM_INPUT_RING_ORDER;
    const GRID_VA: usize = 0x0000_3F90_0000_0000;
    const INPUT_VA: usize = GRID_VA + GRID_LEN;
    const PASTE_VA: usize = INPUT_VA + INPUT_LEN;
    const HISTORY_VA: usize = PASTE_VA + TERM_PASTE_BYTES;
    const HISTORY_LEN: usize = PAGE << TERM_HISTORY_ORDER;
    const STATE_VA: usize = HISTORY_VA + HISTORY_LEN;
    const STATE_LEN: usize = PAGE << TERM_STATE_ORDER;
    const CELL_CAPACITY: usize = (GRID_LEN - TERM_CELLS_OFFSET) / Cell::LEN;
    const HIDDEN_CAPACITY: usize = (STATE_LEN - TERM_STATE_CELLS_OFFSET) / Cell::LEN;

    // StateHeader (term.nidl).
    const S_LOCK: usize = 16;
    const S_WRITER: usize = 24;
    const S_FG: usize = 32;
    const S_SID: usize = 40;
    const S_FLAGS: usize = 48;
    const S_TERMIOS_SET: usize = 56;
    const S_TERMIOS: usize = 64;
    /// The acquisitions counter (StateHeader.reserved): a waiter tells a
    /// holder that keeps the lock from one that takes it again and again.
    const S_TAKEN: usize = 12;
    // The client area: this library's own layout (the provider never
    // reads it).
    const C_EPOCH: usize = TERM_STATE_CLIENT_OFFSET;
    const C_FOCUSED: usize = C_EPOCH + 4;
    const C_PENDING_HEAD: usize = C_EPOCH + 8;
    const C_PENDING_LEN: usize = C_EPOCH + 12;
    /// The hidden_epoch of the cells at TERM_STATE_CELLS_OFFSET (+1; 0 none).
    const C_HIDDEN: usize = C_EPOCH + 16;
    const C_IMAGE: usize = C_EPOCH + 256;
    const C_PENDING: usize = C_IMAGE + IMAGE_WORDS * 4 + 128;
    const PENDING_MAX: usize = TERM_PASTE_BYTES;
    const _: () = assert!(C_PENDING + PENDING_MAX <= TERM_STATE_CELLS_OFFSET);
    /// A holder keeps the lock for one bounded operation, never across a
    /// wait or a stop (signals stop a process at its call's border): one
    /// that keeps it this long without letting go died holding it.
    const LOCK_LEASE_NS: u64 = 1_000_000_000;

    pub struct Terminal {
        door: CapHandle,
        input: Ring,
        vt: Vt,
        features: u64,
        version: u64,
        epoch: u32,
        focused: bool,
        hung_up: bool,
        /// Typed bytes not read yet, when the terminal is this process's
        /// alone (shared: in the state frame).
        pending: VecDeque<u8>,
        rgb_written: usize,
        /// The SET_WAKE lane's receiving end, bound to the process's
        /// wake handle.
        lane: Option<CapHandle>,
        /// The provider answered on the lane: input rings.
        rung: bool,
        /// This process instance's name in the state frame (lock holder,
        /// writer); 0 — not shared.
        token: u64,
    }

    fn ok(result: SysResult) -> Result<usize, Errno> {
        match result {
            SysResult::Ok(v) => Ok(v),
            SysResult::Err(_) => Err(Errno::Io),
        }
    }

    fn valid_geometry(cols: usize, rows: usize) -> bool {
        (1..=crate::vt::COLS_MAX).contains(&cols)
            && (1..=TERM_ROWS_MAX).contains(&rows)
            && cols * rows <= CELL_CAPACITY
    }

    fn grid_u32(offset: usize) -> &'static AtomicU32 {
        // The provider mapped this aligned field for the lifetime of Terminal.
        unsafe { &*((GRID_VA + offset) as *const AtomicU32) }
    }

    fn grid_u64(offset: usize) -> &'static AtomicU64 {
        unsafe { &*((GRID_VA + offset) as *const AtomicU64) }
    }

    fn state_u32(offset: usize) -> &'static AtomicU32 {
        // Mapped for the lifetime of a shared Terminal.
        unsafe { &*((STATE_VA + offset) as *const AtomicU32) }
    }

    fn state_u64(offset: usize) -> &'static AtomicU64 {
        unsafe { &*((STATE_VA + offset) as *const AtomicU64) }
    }

    fn state_u8(offset: usize) -> &'static AtomicU8 {
        unsafe { &*((STATE_VA + offset) as *const AtomicU8) }
    }

    fn cell_of(word: u64) -> Cell {
        Cell { codepoint: word as u32, attr: (word >> 32) as u32 }
    }

    fn word_of(cell: &Cell) -> u64 {
        u64::from(cell.codepoint) | (u64::from(cell.attr) << 32)
    }

    fn now_ns() -> u64 {
        match (nomad::time::time_now(), nomad::time::time_freq()) {
            (SysResult::Ok(t), SysResult::Ok(f)) if f > 0 => (t as u128 * 1_000_000_000 / f as u128) as u64,
            _ => 0,
        }
    }

    fn recv_frame(
        reply: CapHandle,
        aspace: CapHandle,
        va: usize,
        rights: Rights,
    ) -> Result<usize, Errno> {
        let mut buf = [0u64; 2];
        let value = ok(ipc::ipc_recv_buf(reply, Owned, buf.as_mut_ptr() as usize, buf.len()).0)?;
        if buf[0] != 1 {
            return Err(Errno::Io);
        }
        let frame = CapHandle(buf[1] as usize);
        let mapped = ok(mem::mem_map(frame, Ref, aspace, Ref, va, rights));
        // Mappings hold their own object reference.
        let _ = cap::cap_destroy(frame);
        mapped.map(|_| value)
    }

    /// musl's x86-64 `struct termios` as bytes (60 of them).
    fn termios_bytes(t: &Termios) -> [u8; 60] {
        let mut b = [0u8; 60];
        b[0..4].copy_from_slice(&t.c_iflag.to_le_bytes());
        b[4..8].copy_from_slice(&t.c_oflag.to_le_bytes());
        b[8..12].copy_from_slice(&t.c_cflag.to_le_bytes());
        b[12..16].copy_from_slice(&t.c_lflag.to_le_bytes());
        b[16] = t.c_line;
        b[17..49].copy_from_slice(&t.c_cc);
        b[52..56].copy_from_slice(&t.c_ispeed.to_le_bytes());
        b[56..60].copy_from_slice(&t.c_ospeed.to_le_bytes());
        b
    }

    fn termios_of(b: &[u8; 60]) -> Termios {
        let word = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let mut cc = [0u8; crate::tty::NCCS];
        cc.copy_from_slice(&b[17..49]);
        Termios {
            c_iflag: word(0),
            c_oflag: word(4),
            c_cflag: word(8),
            c_lflag: word(12),
            c_line: b[16],
            c_cc: cc,
            c_ispeed: word(52),
            c_ospeed: word(56),
        }
    }

    impl Terminal {
        /// Opens the session `door` names. `pid` makes this process's
        /// name in a shared session.
        pub fn open(door: CapHandle, aspace: CapHandle, pid: u64) -> Result<Self, Errno> {
            let mut last = Err(Errno::Io);
            // A provider of version 1 answers version 2 with E_VERSION.
            for version in [TERM_VERSION, 1] {
                let reply = CapHandle(ok(ipc::ipc_channel_create(8))?);
                let result = Self::handshake(door, aspace, reply, version, pid);
                let _ = ipc::ipc_channel_close(reply, Owned);
                let _ = cap::cap_destroy_owned(reply);
                if result.is_err() {
                    for (va, len) in [
                        (GRID_VA, GRID_LEN),
                        (INPUT_VA, INPUT_LEN),
                        (PASTE_VA, TERM_PASTE_BYTES),
                        (HISTORY_VA, HISTORY_LEN),
                        (STATE_VA, STATE_LEN),
                    ] {
                        let _ = mem::mem_unmap_kind(aspace, Ref, va, len);
                    }
                }
                match result {
                    Err(Errno::NoSys) => last = Err(Errno::Io),
                    other => return other,
                }
            }
            last
        }

        fn handshake(
            door: CapHandle,
            aspace: CapHandle,
            reply: CapHandle,
            version: u64,
            pid: u64,
        ) -> Result<Self, Errno> {
            let sender = CapHandle(ok(cap::cap_mint(
                reply,
                Owned,
                Rights::WRITE.union(Rights::TRANSFER),
                0,
            ))?);
            let open = (TERM_OP_OPEN | (version << 8)) as usize;
            if ok(ipc::ipc_try_send_cap(door, Ref, open, sender, Ref, false)).is_err() {
                let _ = cap::cap_destroy(sender);
                return Err(Errno::Io);
            }
            match ok(ipc::ipc_recv(reply, Owned).0)? as u64 {
                TERM_OK => {}
                TERM_E_VERSION if version != 1 => return Err(Errno::NoSys),
                _ => return Err(Errno::Io),
            }
            let rw = Rights::READ.union(Rights::WRITE);
            let geometry = recv_frame(reply, aspace, GRID_VA, rw)?;
            let mut features = recv_frame(reply, aspace, INPUT_VA, rw)? as u64;
            if features & TERM_FEATURE_PASTE != 0 {
                recv_frame(reply, aspace, PASTE_VA, Rights::READ)?;
            }
            if features & TERM_FEATURE_SCROLLBACK != 0 {
                recv_frame(reply, aspace, HISTORY_VA, rw)?;
            }
            if version == 1 {
                features &= !TERM_FEATURE_SHARED;
            }
            if features & TERM_FEATURE_SHARED != 0 {
                recv_frame(reply, aspace, STATE_VA, rw)?;
                if state_u64(0).load(Acquire) != TERM_STATE_MAGIC {
                    return Err(Errno::Io);
                }
            }
            let (cols, rows, epoch) = (
                geometry & 0xffff,
                (geometry >> 16) & 0xffff,
                (geometry >> 32) as u32,
            );
            if !valid_geometry(cols, rows)
                || grid_u64(0).load(Acquire) != TERM_GRID_MAGIC
                || u64::from(grid_u32(8).load(Relaxed)) != version
            {
                return Err(Errno::Io);
            }
            // SAFETY: OPEN conveys the EventFrame of this fixed order.
            let input = unsafe { EventFrame::attach(INPUT_VA as *mut u8, INPUT_LEN) }
                .map_err(|_| Errno::Io)?
                .ring();
            let mut vt = Vt::new(cols, rows);
            vt.set_features(features);
            let token = if features & TERM_FEATURE_SHARED != 0 {
                // The pid, and the clock against a pid used again.
                let stamp = match nomad::time::time_now() {
                    SysResult::Ok(t) => t as u64,
                    SysResult::Err(_) => 0,
                };
                (pid & 0xffff_ffff) | (stamp << 32) | 1 << 63
            } else {
                0
            };
            let mut terminal = Self {
                door,
                input,
                vt,
                features,
                version,
                epoch,
                focused: features & TERM_FEATURE_FOCUS == 0,
                hung_up: false,
                pending: VecDeque::new(),
                rgb_written: 0,
                lane: None,
                rung: false,
                token,
            };
            if terminal.shared() {
                terminal.lock();
                if state_u64(S_WRITER).load(Acquire) == 0 {
                    // The first opener: its fresh screen is the session's.
                    state_u32(C_EPOCH).store(epoch, Relaxed);
                    state_u32(C_FOCUSED).store(u32::from(terminal.focused), Relaxed);
                    terminal.publish();
                } else {
                    terminal.sync_in();
                }
                terminal.leave();
            } else {
                terminal.publish();
            }
            terminal.lane = Self::set_wake(door);
            Ok(terminal)
        }

        fn shared(&self) -> bool {
            self.token != 0
        }

        /// Takes the state frame's lock (shared only).
        fn lock(&mut self) {
            let lock = state_u64(S_LOCK);
            let taken = state_u32(S_TAKEN);
            let mut seen = (0, 0);
            let mut since = 0;
            let mut spins = 0u32;
            loop {
                let holder = match lock.compare_exchange(0, self.token, Acquire, Relaxed) {
                    Ok(_) => break,
                    Err(holder) => holder,
                };
                let now = (holder, taken.load(Relaxed));
                if now != seen {
                    seen = now;
                    since = now_ns();
                } else if now_ns().wrapping_sub(since) > LOCK_LEASE_NS
                    && lock.compare_exchange(holder, self.token, Acquire, Relaxed).is_ok()
                {
                    // The holder died in the middle: whatever it left is
                    // reloaded and drawn again, and the grid's batch it
                    // opened is closed.
                    let generation = grid_u64(32);
                    let g = generation.load(Relaxed);
                    if g & 1 != 0 {
                        generation.store(g.wrapping_add(1), SeqCst);
                    }
                    state_u64(S_WRITER).store(1, Relaxed);
                    break;
                }
                spins += 1;
                if spins < 100 {
                    core::hint::spin_loop();
                } else {
                    let _ = nomad::task::task_yield();
                }
            }
            taken.fetch_add(1, Relaxed);
        }

        fn unlock(&mut self) {
            let _ = state_u64(S_LOCK).compare_exchange(self.token, 0, Release, Relaxed);
        }

        /// Lock and take the session's state (shared); nothing alone.
        fn enter(&mut self) {
            if self.shared() {
                self.lock();
                self.sync_in();
            }
        }

        /// Store the state and unlock (shared); nothing alone.
        fn leave(&mut self) {
            if self.shared() {
                self.sync_out();
                self.unlock();
            }
        }

        /// Another process wrote last: its state becomes ours.
        fn sync_in(&mut self) {
            let writer = state_u64(S_WRITER).load(Acquire);
            if writer == self.token {
                return;
            }
            let mut words = [0u32; IMAGE_WORDS];
            for (i, w) in words.iter_mut().enumerate() {
                *w = state_u32(C_IMAGE + 4 * i).load(Relaxed);
            }
            let hidden = state_u32(C_HIDDEN).load(Relaxed) != 0;
            let loaded = self.vt.load_image(
                &words,
                CELL_CAPACITY,
                |i| cell_of(grid_u64(TERM_CELLS_OFFSET + i * Cell::LEN).load(Relaxed)),
                |i| {
                    if hidden && i < HIDDEN_CAPACITY {
                        cell_of(state_u64(TERM_STATE_CELLS_OFFSET + i * Cell::LEN).load(Relaxed))
                    } else {
                        Cell { codepoint: 0, attr: crate::vt::ATTR_PLAIN }
                    }
                },
                |i| grid_u32(192 + i * 4).load(Relaxed),
            );
            if loaded.is_some() {
                self.rgb_written = self.vt.rgb().len();
                self.epoch = state_u32(C_EPOCH).load(Relaxed);
                self.focused = state_u32(C_FOCUSED).load(Relaxed) != 0;
            }
            if writer == 1 || loaded.is_none() {
                // Left by a holder that died, or never saved: draw it all.
                self.vt.touch_all();
            }
        }

        fn sync_out(&mut self) {
            let mut words = [0u32; IMAGE_WORDS];
            self.vt.save_image(&mut words);
            for (i, &w) in words.iter().enumerate() {
                state_u32(C_IMAGE + 4 * i).store(w, Relaxed);
            }
            if let Some((epoch, cells)) = self.vt.hidden() {
                let mark = epoch.wrapping_add(1).max(1);
                if state_u32(C_HIDDEN).load(Relaxed) != mark && cells.len() <= HIDDEN_CAPACITY {
                    for (i, cell) in cells.iter().enumerate() {
                        state_u64(TERM_STATE_CELLS_OFFSET + i * Cell::LEN).store(word_of(cell), Relaxed);
                    }
                    state_u32(C_HIDDEN).store(mark, Relaxed);
                }
            }
            state_u32(C_EPOCH).store(self.epoch, Relaxed);
            state_u32(C_FOCUSED).store(u32::from(self.focused), Relaxed);
            state_u64(S_WRITER).store(self.token, Release);
        }

        fn pending_len(&self) -> usize {
            if self.shared() {
                (state_u32(C_PENDING_LEN).load(Relaxed) as usize).min(PENDING_MAX)
            } else {
                self.pending.len()
            }
        }

        fn push_pending(&mut self, bytes: &[u8]) {
            if !self.shared() {
                self.pending.extend(bytes);
                return;
            }
            let head = state_u32(C_PENDING_HEAD).load(Relaxed) as usize % PENDING_MAX;
            let mut len = self.pending_len();
            for &b in bytes.iter().take(PENDING_MAX - len) {
                state_u8(C_PENDING + (head + len) % PENDING_MAX).store(b, Relaxed);
                len += 1;
            }
            state_u32(C_PENDING_LEN).store(len as u32, Relaxed);
        }

        fn take_pending(&mut self, buf: &mut [u8]) -> usize {
            if !self.shared() {
                let n = buf.len().min(self.pending.len());
                for (dst, src) in buf.iter_mut().zip(self.pending.drain(..n)) {
                    *dst = src;
                }
                return n;
            }
            let head = state_u32(C_PENDING_HEAD).load(Relaxed) as usize % PENDING_MAX;
            let len = self.pending_len();
            let n = buf.len().min(len);
            for (i, dst) in buf[..n].iter_mut().enumerate() {
                *dst = state_u8(C_PENDING + (head + i) % PENDING_MAX).load(Relaxed);
            }
            state_u32(C_PENDING_HEAD).store(((head + n) % PENDING_MAX) as u32, Relaxed);
            state_u32(C_PENDING_LEN).store((len - n) as u32, Relaxed);
            n
        }

        /// Gives the provider a lane to ring. `None` — no lane: the
        /// reads poll.
        fn set_wake(door: CapHandle) -> Option<CapHandle> {
            let wake = crate::real::process_wake()?;
            let lane = CapHandle(ok(ipc::ipc_channel_create(2)).ok()?);
            let bound = ipc::ipc_channel_notify(lane, Owned, wake, Owned, crate::real::WAKE_TERMINAL);
            let sender = cap::cap_mint(lane, Owned, Rights::WRITE.union(Rights::TRANSFER), 0);
            let sent = match (ok(bound), ok(sender)) {
                (Ok(_), Ok(sender)) => {
                    let sender = CapHandle(sender);
                    let op = TERM_OP_SET_WAKE as usize;
                    let sent = ok(ipc::ipc_try_send_cap(door, Ref, op, sender, Ref, false)).is_ok();
                    if !sent {
                        let _ = cap::cap_destroy(sender);
                    }
                    sent
                }
                (_, sender) => {
                    if let Ok(sender) = sender {
                        let _ = cap::cap_destroy(CapHandle(sender));
                    }
                    false
                }
            };
            if !sent {
                let _ = ipc::ipc_channel_close(lane, Owned);
                let _ = cap::cap_destroy_owned(lane);
                return None;
            }
            Some(lane)
        }

        /// Empties the lane: a word means the provider rings.
        fn drain_lane(&mut self) {
            let Some(lane) = self.lane else { return };
            while let SysResult::Ok(_) = ipc::ipc_try_recv(lane, Owned).0 {
                self.rung = true;
            }
        }

        fn publish(&mut self) {
            let generation = grid_u64(32);
            let start = generation.load(Relaxed);
            generation.store(start.wrapping_add(1), SeqCst);
            let dirty = self.vt.take_dirty();
            for row in 0..self.vt.rows() {
                if dirty[row / 64] & (1u64 << (row % 64)) == 0 {
                    continue;
                }
                for (col, cell) in self.vt.row(row).iter().enumerate() {
                    let index = row * self.vt.cols() + col;
                    grid_u64(TERM_CELLS_OFFSET + index * Cell::LEN).store(word_of(cell), Relaxed);
                }
            }
            let (x, y, visible) = self.vt.cursor();
            grid_u32(40).store(x as u32 | ((y as u32) << 16), Relaxed);
            let shape = match self.vt.cursor_shape() {
                3 | 4 => TERM_CURSOR_UNDERLINE,
                5 | 6 => TERM_CURSOR_BAR,
                _ => TERM_CURSOR_BLOCK,
            };
            let flags = if visible {
                shape | TERM_CURSOR_VISIBLE
            } else {
                shape
            };
            grid_u32(44).store(flags as u32, Relaxed);
            grid_u32(48).store(self.epoch, Relaxed);
            grid_u32(52).store(self.vt.bell(), Relaxed);
            for (index, &rgb) in self.vt.rgb().iter().enumerate().skip(self.rgb_written) {
                grid_u32(192 + index * 4).store(rgb, Relaxed);
            }
            self.rgb_written = self.vt.rgb().len();
            let scrolled = self.vt.scrolled();
            if self.features & TERM_FEATURE_SCROLLBACK != 0 {
                let cols = self.vt.cols();
                let rows = crate::vt::history_rows(cols, self.features);
                let history = self.vt.take_history();
                let first = scrolled.wrapping_sub((history.len() / cols) as u32);
                for (i, cell) in history.into_iter().enumerate() {
                    let row = first.wrapping_add((i / cols) as u32) as usize & (rows - 1);
                    let offset = (row * cols + i % cols) * Cell::LEN;
                    // HISTORY_VA was mapped writable when this feature was negotiated.
                    unsafe { &*((HISTORY_VA + offset) as *const AtomicU64) }.store(word_of(&cell), Relaxed);
                }
            }
            grid_u32(164).store(scrolled, Relaxed);
            if let Some(title) = self.vt.take_title() {
                let title = core::str::from_utf8(&title).unwrap_or("");
                let mut len = title.len().min(64);
                while !title.is_char_boundary(len) {
                    len -= 1;
                }
                for (offset, &byte) in title.as_bytes()[..len].iter().enumerate() {
                    unsafe { &*((GRID_VA + 64 + offset) as *const AtomicU8) }.store(byte, Relaxed);
                }
                grid_u32(60).store(len as u32, Relaxed);
                grid_u32(56).fetch_add(1, Relaxed);
            }
            for (i, bits) in dirty.into_iter().enumerate() {
                grid_u64(128 + i * 8).fetch_or(bits, Relaxed);
            }
            generation.store(start.wrapping_add(2), SeqCst);
            let kick = grid_u32(160);
            if kick.swap(1, AcqRel) == 0
                && ok(ipc::ipc_try_send(
                    self.door,
                    Ref,
                    TERM_OP_EVENT_KICK as usize,
                ))
                .is_err()
            {
                kick.store(0, Release);
            }
        }

        fn events(&mut self) -> Result<(), Errno> {
            // Before the ring: a word that comes after is a new look.
            self.drain_lane();
            let mut raw = [0; TermEvent::LEN];
            // Bound work per read and avoid collecting unbounded pending input.
            for _ in 0..INPUT_LEN / TermEvent::LEN {
                if self.pending_len() >= TERM_PASTE_BYTES - 8 {
                    break;
                }
                if self.input.read_into(&mut raw).map_err(|_| Errno::Io)? != raw.len() {
                    break;
                }
                let Some(event) = TermEvent::decode(&raw) else {
                    continue;
                };
                match event.kind as u64 {
                    TERM_EVENT_RESIZE => {
                        let (cols, rows, epoch) =
                            (event.a as usize, event.b as usize, event.value as u32);
                        if epoch != self.epoch && valid_geometry(cols, rows) {
                            self.epoch = epoch;
                            self.vt.resize(cols, rows);
                            self.publish();
                        }
                    }
                    TERM_EVENT_FOCUS => self.focused = event.value == 1,
                    TERM_EVENT_HANGUP => self.hung_up = true,
                    TERM_EVENT_KEY if self.focused => {
                        let mut bytes = [0; 8];
                        let len = key_bytes(&event, &self.vt, &mut bytes);
                        self.push_pending(&bytes[..len]);
                    }
                    TERM_EVENT_TEXT if self.focused => {
                        if let Some(ch) = char::from_u32(event.codepoint) {
                            self.push_pending(ch.encode_utf8(&mut [0; 4]).as_bytes());
                        }
                    }
                    TERM_EVENT_PASTE if self.features & TERM_FEATURE_PASTE != 0 => {
                        let offset = event.codepoint as usize;
                        let len = event.value as u32 as usize;
                        if self.focused
                            && offset <= TERM_PASTE_BYTES
                            && len <= TERM_PASTE_BYTES - offset
                        {
                            let bytes = unsafe {
                                core::slice::from_raw_parts((PASTE_VA + offset) as *const u8, len)
                            };
                            if core::str::from_utf8(bytes).is_ok() {
                                let bytes = alloc::vec::Vec::from(bytes);
                                self.push_pending(&bytes);
                            }
                        }
                        grid_u32(168).store(event.usage, Release);
                    }
                    _ => {}
                }
            }
            self.hung_up |= self.input.is_closed()
                || (self.shared() && state_u64(S_FLAGS).load(Acquire) & TERM_STATE_HANGUP != 0);
            Ok(())
        }

        fn write_locked(&mut self, data: &[u8]) -> Result<usize, Errno> {
            self.events()?;
            if self.hung_up {
                return Err(Errno::Io);
            }
            self.vt.feed(data);
            let responses = self.vt.take_responses();
            self.push_pending(&responses);
            self.publish();
            Ok(data.len())
        }

        fn read_locked(&mut self, buf: &mut [u8]) -> Result<usize, Errno> {
            self.events()?;
            let n = self.take_pending(buf);
            if n == 0 && !self.hung_up {
                return Err(Errno::Again);
            }
            Ok(n)
        }
    }

    impl Console for Terminal {
        fn write(&mut self, data: &[u8]) -> Result<usize, Errno> {
            self.enter();
            let result = self.write_locked(data);
            self.leave();
            result
        }

        fn read(&mut self, buf: &mut [u8]) -> Result<usize, Errno> {
            self.enter();
            let result = self.read_locked(buf);
            self.leave();
            result
        }

        fn is_tty(&self) -> bool {
            true
        }

        fn winsize(&mut self) -> Option<(u16, u16)> {
            self.enter();
            let _ = self.events();
            let size = (self.vt.cols() as u16, self.vt.rows() as u16);
            self.leave();
            Some(size)
        }

        fn framed(&self) -> bool {
            true
        }

        fn rings(&mut self) -> bool {
            self.drain_lane();
            self.rung && !self.hung_up
        }

        fn shared_termios(&mut self) -> Option<Option<Termios>> {
            if !self.shared() {
                return None;
            }
            self.lock();
            let set = state_u32(S_TERMIOS_SET).load(Relaxed) != 0;
            let mut b = [0u8; 60];
            for (i, byte) in b.iter_mut().enumerate() {
                *byte = state_u8(S_TERMIOS + i).load(Relaxed);
            }
            self.unlock();
            Some(set.then(|| termios_of(&b)))
        }

        fn set_shared_termios(&mut self, t: &Termios) {
            if !self.shared() {
                return;
            }
            self.lock();
            for (i, &byte) in termios_bytes(t).iter().enumerate() {
                state_u8(S_TERMIOS + i).store(byte, Relaxed);
            }
            state_u32(S_TERMIOS_SET).store(1, Release);
            self.unlock();
        }

        fn job_words(&mut self) -> Option<(u64, u64)> {
            self.shared()
                .then(|| (state_u64(S_SID).load(Acquire), state_u64(S_FG).load(Acquire)))
        }

        fn set_job_words(&mut self, sid: u64, fg: u64) -> bool {
            if !self.shared() {
                return false;
            }
            self.lock();
            let held = state_u64(S_SID).load(Relaxed);
            let ok = held == 0 || held == sid;
            if ok {
                state_u64(S_SID).store(sid, Relaxed);
                state_u64(S_FG).store(fg, Release);
            }
            self.unlock();
            ok
        }

        fn hung_up(&mut self) -> bool {
            self.hung_up
                || self.input.is_closed()
                || (self.shared() && state_u64(S_FLAGS).load(Acquire) & TERM_STATE_HANGUP != 0)
        }
    }

    impl Drop for Terminal {
        fn drop(&mut self) {
            // A shared session outlives any one of its processes.
            if self.version == 1 {
                let _ = ipc::ipc_try_send(self.door, Ref, TERM_OP_CLOSE as usize);
            }
            if let Some(lane) = self.lane.take() {
                let _ = ipc::ipc_channel_close(lane, Owned);
                let _ = cap::cap_destroy_owned(lane);
            }
        }
    }
}

#[cfg(target_os = "none")]
pub use target::Terminal;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_arrows_control_keys_and_utf8() {
        let mut vt = Vt::new(80, 25);
        let mut event = TermEvent {
            value: 1,
            usage: 0x70052,
            ..TermEvent::ZERO
        };
        let mut bytes = [0; 8];
        let n = key_bytes(&event, &vt, &mut bytes);
        assert_eq!(&bytes[..n], b"\x1b[A");
        vt.feed(b"\x1b[?1h");
        let n = key_bytes(&event, &vt, &mut bytes);
        assert_eq!(&bytes[..n], b"\x1bOA");
        event.usage = 0x70006;
        event.mods = TERM_MOD_CTRL as u32;
        event.codepoint = 'c' as u32;
        assert_eq!(key_bytes(&event, &vt, &mut bytes), 1);
        assert_eq!(bytes[0], 3);
        event.codepoint = 'é' as u32;
        event.mods = 0;
        let n = key_bytes(&event, &vt, &mut bytes);
        assert_eq!(&bytes[..n], "é".as_bytes());
        event.value = 0;
        assert_eq!(key_bytes(&event, &vt, &mut bytes), 0);
    }
}
