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
    const CELL_CAPACITY: usize = (GRID_LEN - TERM_CELLS_OFFSET) / Cell::LEN;

    pub struct Terminal {
        door: CapHandle,
        input: Ring,
        vt: Vt,
        features: u64,
        epoch: u32,
        focused: bool,
        hung_up: bool,
        pending: VecDeque<u8>,
        rgb_written: usize,
        /// The SET_WAKE lane's receiving end, bound to the process's
        /// wake handle.
        lane: Option<CapHandle>,
        /// The provider answered on the lane: input rings.
        rung: bool,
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

    impl Terminal {
        pub fn open(door: CapHandle, aspace: CapHandle) -> Result<Self, Errno> {
            let reply = CapHandle(ok(ipc::ipc_channel_create(8))?);
            let result = Self::handshake(door, aspace, reply);
            let _ = ipc::ipc_channel_close(reply, Owned);
            let _ = cap::cap_destroy_owned(reply);
            if result.is_err() {
                for (va, len) in [
                    (GRID_VA, GRID_LEN),
                    (INPUT_VA, INPUT_LEN),
                    (PASTE_VA, TERM_PASTE_BYTES),
                    (HISTORY_VA, HISTORY_LEN),
                ] {
                    let _ = mem::mem_unmap_kind(aspace, Ref, va, len);
                }
            }
            result
        }

        fn handshake(door: CapHandle, aspace: CapHandle, reply: CapHandle) -> Result<Self, Errno> {
            let sender = CapHandle(ok(cap::cap_mint(
                reply,
                Owned,
                Rights::WRITE.union(Rights::TRANSFER),
                0,
            ))?);
            let open = (TERM_OP_OPEN | (TERM_VERSION << 8)) as usize;
            if ok(ipc::ipc_try_send_cap(door, Ref, open, sender, Ref, false)).is_err() {
                let _ = cap::cap_destroy(sender);
                return Err(Errno::Io);
            }
            if ok(ipc::ipc_recv(reply, Owned).0)? != TERM_OK as usize {
                return Err(Errno::Io);
            }
            let rw = Rights::READ.union(Rights::WRITE);
            let geometry = recv_frame(reply, aspace, GRID_VA, rw)?;
            let features = recv_frame(reply, aspace, INPUT_VA, rw)? as u64;
            if features & TERM_FEATURE_PASTE != 0 {
                recv_frame(reply, aspace, PASTE_VA, Rights::READ)?;
            }
            if features & TERM_FEATURE_SCROLLBACK != 0 {
                recv_frame(reply, aspace, HISTORY_VA, rw)?;
            }
            let (cols, rows, epoch) = (
                geometry & 0xffff,
                (geometry >> 16) & 0xffff,
                (geometry >> 32) as u32,
            );
            if !valid_geometry(cols, rows)
                || grid_u64(0).load(Acquire) != TERM_GRID_MAGIC
                || u64::from(grid_u32(8).load(Relaxed)) != TERM_VERSION
            {
                return Err(Errno::Io);
            }
            // SAFETY: OPEN conveys the EventFrame of this fixed order.
            let input = unsafe { EventFrame::attach(INPUT_VA as *mut u8, INPUT_LEN) }
                .map_err(|_| Errno::Io)?
                .ring();
            let mut vt = Vt::new(cols, rows);
            vt.set_features(features);
            let mut terminal = Self {
                door,
                input,
                vt,
                features,
                epoch,
                focused: features & TERM_FEATURE_FOCUS == 0,
                hung_up: false,
                pending: VecDeque::new(),
                rgb_written: 0,
                lane: None,
                rung: false,
            };
            terminal.publish();
            terminal.lane = Self::set_wake(door);
            Ok(terminal)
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
                    let word = u64::from(cell.codepoint) | (u64::from(cell.attr) << 32);
                    grid_u64(TERM_CELLS_OFFSET + index * Cell::LEN).store(word, Relaxed);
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
                    let word = u64::from(cell.codepoint) | (u64::from(cell.attr) << 32);
                    // HISTORY_VA was mapped writable when this feature was negotiated.
                    unsafe { &*((HISTORY_VA + offset) as *const AtomicU64) }.store(word, Relaxed);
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
                if self.pending.len() >= TERM_PASTE_BYTES {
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
                        self.pending.extend(&bytes[..len]);
                    }
                    TERM_EVENT_TEXT if self.focused => {
                        if let Some(ch) = char::from_u32(event.codepoint) {
                            self.pending.extend(ch.encode_utf8(&mut [0; 4]).as_bytes());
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
                                self.pending.extend(bytes);
                            }
                        }
                        grid_u32(168).store(event.usage, Release);
                    }
                    _ => {}
                }
            }
            self.hung_up |= self.input.is_closed();
            Ok(())
        }
    }

    impl Console for Terminal {
        fn write(&mut self, data: &[u8]) -> Result<usize, Errno> {
            self.events()?;
            if self.hung_up {
                return Err(Errno::Io);
            }
            self.vt.feed(data);
            let room = TERM_PASTE_BYTES.saturating_sub(self.pending.len());
            self.pending
                .extend(self.vt.take_responses().into_iter().take(room));
            self.publish();
            Ok(data.len())
        }

        fn read(&mut self, buf: &mut [u8]) -> Result<usize, Errno> {
            self.events()?;
            let n = buf.len().min(self.pending.len());
            if n == 0 && !self.hung_up {
                return Err(Errno::Again);
            }
            for (dst, src) in buf.iter_mut().zip(self.pending.drain(..n)) {
                *dst = src;
            }
            Ok(n)
        }

        fn is_tty(&self) -> bool {
            true
        }

        fn winsize(&mut self) -> Option<(u16, u16)> {
            let _ = self.events();
            Some((self.vt.cols() as u16, self.vt.rows() as u16))
        }

        fn framed(&self) -> bool {
            true
        }

        fn rings(&mut self) -> bool {
            self.drain_lane();
            self.rung && !self.hung_up
        }
    }

    impl Drop for Terminal {
        fn drop(&mut self) {
            let _ = ipc::ipc_try_send(self.door, Ref, TERM_OP_CLOSE as usize);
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
