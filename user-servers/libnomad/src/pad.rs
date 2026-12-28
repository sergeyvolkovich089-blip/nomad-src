//! A program's window in the shell (proto/pad.nidl), the program's side:
//! the session with the console, and the lines a stream is made into. No
//! allocation. The runtime (nomad-rt) keeps the one session a program has.
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::Poll;

use padabi::*;

use crate::cap::{self, CapHandle, CapKind, Rights};
use crate::tranche::{ROLE_SELF_AS, Tranche};
use crate::{SysResult, ipc, mem, sleep, time};

pub mod ring;
pub use padabi as wire;
use ring::{FRAME, PAYLOAD, Put, Ring, Taken};

/// Clear of what the runtimes map (0x4001... to 0x4400...).
const RING_VA: usize = 0x0000_6300_0000_0000;
/// A console that takes nothing for this long is gone.
const STALL_MS: usize = 5000;
/// Two threads may wait on the one bell, which wakes one of them: a wait
/// looks again by itself after this long.
const LOOK_MS: usize = 100;
/// The bytes of a question the console shows (native/libpad's padwire.h).
pub const QUESTION_MAX: usize = 95;

fn ok(r: SysResult) -> Option<usize> {
    match r {
        SysResult::Ok(v) => Some(v),
        SysResult::Err(_) => None,
    }
}

fn after(ms: usize) -> usize {
    let (now, frequency) = (ok(time::time_now()).unwrap_or(0), ok(time::time_freq()).unwrap_or(0));
    now.saturating_add(frequency / 1000 * ms)
}

/// The session with the console. It lasts as long as the program: the
/// console gives a program one, and a second OPEN takes it over
/// ([`Window::door`]).
pub struct Window {
    door: CapHandle,
    /// Our reply channel, where the console says "room" and "answered".
    reply: CapHandle,
    /// What a word on `reply` rings.
    bell: CapHandle,
    ring: Ring,
    /// The console took nothing for [`STALL_MS`]: until it does, a record
    /// that finds no room is dropped at once.
    stalled: AtomicBool,
}

// Capabilities are process-wide numbers; the ring's words are atomic.
unsafe impl Send for Window {}
unsafe impl Sync for Window {}

impl Window {
    /// The window the launcher gave with `tranche`, if it did.
    pub fn open(tranche: &Tranche) -> Option<Self> {
        let door = CapHandle(tranche.first(PAD_ROLE_PAD)?.handle as usize);
        let aspace = CapHandle(tranche.first(ROLE_SELF_AS)?.handle as usize);
        let reply = CapHandle(ok(ipc::ipc_channel_create(4))?);
        // A console that dies closes it, so no wait is for ever.
        let _ = ipc::ipc_channel_orphan_close(reply);
        let made = Self::handshake(door, aspace, reply);
        if made.is_none() {
            let _ = ipc::ipc_channel_close(reply, CapKind::Owned);
            let _ = cap::cap_destroy_owned(reply);
        }
        let (ring, bell) = made?;
        Some(Self { door, reply, bell, ring, stalled: AtomicBool::new(false) })
    }

    fn handshake(door: CapHandle, aspace: CapHandle, reply: CapHandle) -> Option<(Ring, CapHandle)> {
        let rights = Rights::WRITE.union(Rights::TRANSFER);
        let sender = CapHandle(ok(cap::cap_mint(reply, CapKind::Owned, rights, 0))?);
        let word = (PAD_OP_OPEN | PAD_VERSION << 8) as usize;
        if ok(ipc::ipc_try_send_cap(door, CapKind::Ref, word, sender, CapKind::Ref, false)).is_none() {
            let _ = cap::cap_destroy(sender);
            return None;
        }
        if ok(ipc::ipc_recv(reply, CapKind::Owned).0)? as u64 != PAD_OK {
            return None;
        }
        let mut caps = [0u64; 2];
        let capacity = ok(ipc::ipc_recv_buf(reply, CapKind::Owned, caps.as_mut_ptr() as usize, 2).0);
        if caps[0] == 0 || caps[1] == 0 || caps[1] == VOID_CAP {
            return None;
        }
        // The frame is the console's; pinned, it outlives a console that
        // goes away while this side still looks into it.
        let frame = CapHandle(caps[1] as usize);
        let rw = Rights::READ.union(Rights::WRITE);
        let mapped = ok(mem::mem_map_pinned(frame, CapKind::Ref, aspace, CapKind::Ref, RING_VA, rw));
        let _ = cap::cap_destroy(frame);
        mapped?;
        let made = (|| {
            let ring = unsafe { Ring::new(RING_VA as *mut u8, capacity? as u64) }?;
            let bell = CapHandle(ok(sleep::sleep_handle_create())?);
            if ok(ipc::ipc_channel_notify(reply, CapKind::Owned, bell, CapKind::Owned, 1)).is_none() {
                let _ = cap::cap_destroy_owned(bell);
                return None;
            }
            Some((ring, bell))
        })();
        if made.is_none() {
            let _ = mem::mem_unmap_kind(aspace, CapKind::Ref, RING_VA, FRAME);
        }
        made
    }

    fn kick(&self) {
        // A full channel already holds a kick.
        let _ = ipc::ipc_try_send(self.door, CapKind::Ref, PAD_OP_EVENT_KICK as usize);
    }

    fn wait(&self, until: usize) {
        let _ = sleep::sleep_wait_until(self.bell, CapKind::Owned, after(LOOK_MS).min(until));
    }

    /// Takes the waiting words; whether the console is gone.
    fn gone(&self) -> bool {
        for _ in 0..4096 {
            match ipc::ipc_try_recv(self.reply, CapKind::Owned).0 {
                SysResult::Ok(_) => {}
                SysResult::Err(e) => return self.ring.closed() || e == crate::abi::code::IPC_CLOSED,
            }
        }
        self.ring.closed()
    }

    /// Writes a record of at most [`PAYLOAD`] bytes, waiting for room;
    /// `false`: nobody reads it. One thread at a time.
    pub fn put(&self, kind: u64, arg: u64, payload: &[u8]) -> bool {
        loop {
            let tail = match self.ring.put(kind, arg, payload) {
                Put::Done { kick } => {
                    if kick {
                        self.kick();
                    }
                    self.stalled.store(false, Ordering::Relaxed);
                    return true;
                }
                Put::Closed => return false,
                Put::Full { tail } => tail,
            };
            if self.ring.claim_kick() {
                self.kick();
            }
            if self.stalled.load(Ordering::Relaxed) {
                return false;
            }
            let give_up = after(STALL_MS);
            while self.ring.want_room() == tail {
                self.wait(give_up);
                if self.ring.tail() != tail {
                    break;
                }
                if self.gone() || after(0) >= give_up {
                    self.stalled.store(true, Ordering::Relaxed);
                    return false;
                }
            }
        }
    }

    /// Waits for the answer to a `PAD_KIND_ASK`; `None`: the console is
    /// gone. One thread at a time.
    pub fn answer(&self, line: &mut [u8; PAD_ANSWER_MAX]) -> Option<Taken> {
        loop {
            match self.poll_answer(line) {
                Poll::Ready(taken) => return taken,
                Poll::Pending => self.wait_answer(),
            }
        }
    }

    /// [`Window::answer`], without the wait.
    pub fn poll_answer(&self, line: &mut [u8; PAD_ANSWER_MAX]) -> Poll<Option<Taken>> {
        match self.ring.take_answer(line) {
            None if self.gone() => Poll::Ready(None),
            None => Poll::Pending,
            taken => Poll::Ready(taken),
        }
    }

    /// Sleeps until the console says something, or it is time to look.
    pub fn wait_answer(&self) {
        self.wait(usize::MAX);
    }

    /// The console's words ring `other` (a sleep handle and its badge) from
    /// now on, and at once; `None`: this window's own bell again. Who waits
    /// for room meanwhile looks by itself.
    pub fn ring(&self, other: Option<(CapHandle, usize)>) -> bool {
        let (handle, badge) = other.unwrap_or((self.bell, 1));
        ok(ipc::ipc_channel_notify(self.reply, CapKind::Owned, handle, CapKind::Owned, badge)).is_some()
    }

    /// The console's door, for the program's next image (`execve`): its OPEN
    /// ends this window.
    pub fn door(&self) -> CapHandle {
        self.door
    }

    /// A place on the console for a program this one starts: the sender for
    /// its launch and the number of its session. Until [`Window::child_end`]
    /// it stands in front of this program's own. One thread at a time: the
    /// name has one place.
    pub fn child(&self, terminal: bool, name: &str) -> Option<(u64, u64)> {
        self.ring.name(name);
        let lane = CapHandle(ok(ipc::ipc_channel_create(2))?);
        let _ = ipc::ipc_channel_orphan_close(lane);
        let made = (|| {
            let sender = CapHandle(ok(cap::cap_mint(lane, CapKind::Owned, Rights::WRITE.union(Rights::TRANSFER), 0))?);
            let kind = if terminal { PAD_CHILD_TERMINAL } else { PAD_CHILD_PAD };
            let word = (PAD_OP_CHILD | kind << 8) as usize;
            if ok(ipc::ipc_try_send_cap(self.door, CapKind::Ref, word, sender, CapKind::Ref, false)).is_none() {
                let _ = cap::cap_destroy(sender);
                return None;
            }
            if ok(ipc::ipc_recv(lane, CapKind::Owned).0)? as u64 != PAD_OK {
                return None;
            }
            let mut caps = [0u64; 2];
            let session = ok(ipc::ipc_recv_buf(lane, CapKind::Owned, caps.as_mut_ptr() as usize, 2).0);
            (caps[0] != 0 && caps[1] != 0 && caps[1] != VOID_CAP).then_some((caps[1], session? as u64))
        })();
        let _ = ipc::ipc_channel_close(lane, CapKind::Owned);
        let _ = cap::cap_destroy_owned(lane);
        made
    }

    /// The child of `session` is gone, with this status.
    pub fn child_end(&self, session: u64, status: u8) {
        let word = PAD_OP_CHILD_END | (session & 0xFFFF_FFFF) << 8 | u64::from(status) << 40;
        let _ = ipc::ipc_try_send(self.door, CapKind::Ref, word as usize);
    }

    /// How many times Ctrl+C was pressed in front of a child's window.
    pub fn cancels(&self) -> u32 {
        self.ring.cancels()
    }

    /// Waits for one more Ctrl+C than `seen`; `false`: the child is `over`, or
    /// the console gone.
    pub fn wait_cancel(&self, seen: u32, over: &AtomicBool) -> bool {
        while self.ring.cancels() == seen {
            if over.load(Ordering::Acquire) || self.gone() {
                return false;
            }
            self.wait(usize::MAX);
        }
        true
    }
}

/// The unfinished line of a stream: a window takes whole ones.
pub struct Line {
    text: [u8; PAYLOAD],
    len: usize,
    /// A carriage return came: what follows writes the line anew.
    returned: bool,
}

impl Line {
    pub const fn new() -> Self {
        Self { text: [0; PAYLOAD], len: 0, returned: false }
    }

    /// Takes `bytes` and shows the lines they end. A line longer than a
    /// record is shown in pieces.
    pub fn feed(&mut self, bytes: &[u8], mut show: impl FnMut(&[u8])) {
        for &byte in bytes {
            match byte {
                b'\n' => {
                    self.returned = false;
                    self.end(&mut show);
                }
                b'\r' => self.returned = true,
                _ => {
                    if core::mem::take(&mut self.returned) {
                        self.len = 0;
                    }
                    match byte {
                        b'\t' => {
                            for _ in 0..8 - self.columns() % 8 {
                                self.push(b' ', &mut show);
                            }
                        }
                        0x08 => self.len = self.last(),
                        0..0x20 | 0x7f => self.push(b' ', &mut show),
                        _ => self.push(byte, &mut show),
                    }
                }
            }
        }
    }

    /// Shows what is left without its newline.
    pub fn finish(&mut self, mut show: impl FnMut(&[u8])) {
        if self.len != 0 {
            self.end(&mut show);
        }
    }

    /// Moves the unfinished line out, to ask a question with it. One that is
    /// too long for that is shown, and the question is empty.
    pub fn question(&mut self, out: &mut [u8; QUESTION_MAX], mut show: impl FnMut(&[u8])) -> usize {
        if self.len > QUESTION_MAX {
            self.end(&mut show);
        }
        let len = core::mem::take(&mut self.len);
        out[..len].copy_from_slice(&self.text[..len]);
        self.returned = false;
        len
    }

    fn end(&mut self, show: &mut impl FnMut(&[u8])) {
        let len = core::mem::take(&mut self.len);
        show(&self.text[..len]);
    }

    fn columns(&self) -> usize {
        self.text[..self.len].iter().filter(|&&b| !continues(b)).count()
    }

    /// Where the last character starts.
    fn last(&self) -> usize {
        self.text[..self.len].iter().rposition(|&b| !continues(b)).unwrap_or(0)
    }

    fn push(&mut self, byte: u8, show: &mut impl FnMut(&[u8])) {
        if self.len == PAYLOAD {
            // The character `byte` goes on moves to the next piece.
            let whole = if continues(byte) { self.last() } else { PAYLOAD };
            let whole = if whole == 0 { PAYLOAD } else { whole };
            show(&self.text[..whole]);
            self.text.copy_within(whole.., 0);
            self.len -= whole;
        }
        self.text[self.len] = byte;
        self.len += 1;
    }
}

impl Default for Line {
    fn default() -> Self {
        Self::new()
    }
}

/// A byte inside a UTF-8 character.
fn continues(byte: u8) -> bool {
    byte & 0xc0 == 0x80
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(pieces: &[&[u8]]) -> Vec<String> {
        let (mut line, mut out) = (Line::new(), Vec::new());
        let mut show = |l: &[u8]| out.push(String::from_utf8(l.to_vec()).unwrap());
        for piece in pieces {
            line.feed(piece, &mut show);
        }
        line.finish(&mut show);
        line.finish(&mut show);
        out
    }

    #[test]
    fn a_stream_becomes_lines() {
        assert_eq!(shown(&[b"one\ntw", b"o\n\nlast"]), ["one", "two", "", "last"]);
        assert_eq!(shown(&[]), [""; 0]);
        assert_eq!(shown(&["ї\tb\ta\x07\n".as_bytes()]), ["ї       b       a "]);
    }

    #[test]
    fn a_line_written_anew_is_shown_as_it_ends() {
        assert_eq!(shown(&[b"10%\r", b"20%\r100%\r\n", b"next\r\n"]), ["100%", "next"]);
        assert_eq!(shown(&["- ї\x08/\n\x08".as_bytes()]), ["- /"]);
    }

    #[test]
    fn an_unfinished_line_is_a_question() {
        let (mut line, mut out, mut asked) = (Line::new(), Vec::new(), [0; QUESTION_MAX]);
        let mut show = |l: &[u8]| out.push(l.to_vec());
        line.feed(b"hello\nname? ", &mut show);
        assert_eq!(line.question(&mut asked, &mut show), 6);
        assert_eq!(&asked[..6], b"name? ");
        assert_eq!(line.question(&mut asked, &mut show), 0);
        line.feed(&[b'x'; QUESTION_MAX], &mut show);
        assert_eq!(line.question(&mut asked, &mut show), QUESTION_MAX);
        line.feed(&[b'y'; QUESTION_MAX + 1], &mut show);
        assert_eq!(line.question(&mut asked, &mut show), 0);
        line.finish(&mut show);
        assert_eq!(out, [b"hello".to_vec(), vec![b'y'; QUESTION_MAX + 1]]);
    }

    #[test]
    fn a_long_line_is_cut_between_characters() {
        let text = "ї".repeat(PAYLOAD);
        let got = shown(&[b"x", text.as_bytes()]);
        assert_eq!(got.concat(), format!("x{text}"));
        assert!(got.iter().all(|l| l.len() <= PAYLOAD) && got.len() == 3);
        // Bytes that are no text at all go through too.
        let mut line = Line::new();
        let mut n = 0;
        line.feed(&[0x80; 2 * PAYLOAD + 1], |l| n += l.len());
        line.finish(|l| n += l.len());
        assert_eq!(n, 2 * PAYLOAD + 1);
    }
}
