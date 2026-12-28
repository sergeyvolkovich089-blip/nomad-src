//! Where the program's words go when its launcher named no place for them:
//! into its window in the shell, or into the system's log if it has none.
//! Its input comes from there too, a line at a time.
use core::task::Poll;
use core::time::Duration;

pub use nomad::pad::{Window, ring, wire};
use nomad::cap::CapHandle;
use nomad::pad::{Line, QUESTION_MAX, ring::Taken};

use crate::{lock::Lock, relay::{AT_THE_END, Relay, Sink}};

/// Takes one line, without its newline.
pub type Client = extern "C" fn(text: *const u8, len: usize);

enum Place {
    Unknown,
    Log,
    Own(Window),
    /// A C program opened the window with libpad: the session is there.
    Client(Client),
}

struct Out {
    place: Place,
    /// The program's next image has the window ([`hand_over`]).
    left: bool,
    line: Line,
}

static OUT: Lock<Out> = Lock::new(Out { place: Place::Unknown, left: false, line: Line::new() });

impl Out {
    fn place(&mut self) -> &Place {
        // Before the runtime knows its tranche nothing is known.
        if let (Place::Unknown, Some(tranche)) = (&self.place, crate::tranche()) {
            self.place = Window::open(&tranche).map_or(Place::Log, Place::Own);
        }
        &self.place
    }

    fn write(&mut self, bytes: &[u8]) -> bool {
        self.place();
        if self.left {
            return false;
        }
        match &self.place {
            Place::Own(window) => self.line.feed(bytes, |line| text(window, line)),
            Place::Client(client) => self.line.feed(bytes, |line| client(line.as_ptr(), line.len())),
            Place::Unknown | Place::Log => return false,
        }
        true
    }

    fn finish(&mut self) {
        match &self.place {
            Place::Own(window) => self.line.finish(|line| text(window, line)),
            Place::Client(client) => self.line.finish(|line| client(line.as_ptr(), line.len())),
            Place::Unknown | Place::Log => {}
        }
    }
}

fn text(window: &Window, line: &[u8]) {
    window.put(wire::PAD_KIND_TEXT, wire::PAD_STYLE_NORMAL, line);
}

/// Writes bytes of a stream.
pub fn write(bytes: &[u8]) {
    if !OUT.with(|out| out.write(bytes)) {
        crate::console_write(bytes);
    }
}

/// The window, for what has no turn to wait for: answers, Ctrl+C.
pub fn window() -> Option<&'static Window> {
    OUT.with(|out| match out.place() {
        // SAFETY: `OUT` is a static, and an own window stays in it.
        Place::Own(window) => Some(unsafe { &*core::ptr::from_ref(window) }),
        _ => None,
    })
}

/// Replaces the program (`execve`). `launch` gets the window's door for the
/// next image and says whether that one runs now; until then nobody prints.
pub fn hand_over(launch: &mut dyn FnMut(Option<CapHandle>) -> bool) {
    crate::relay::drain();
    OUT.with(|out| {
        out.finish();
        let door = match out.place() {
            Place::Own(window) => Some(window.door()),
            _ => None,
        };
        out.left = launch(door);
    });
}

/// Writes records that stay together, after what was printed before them.
pub fn records<R>(write: impl FnOnce(&Window) -> R) -> Option<R> {
    OUT.with(|out| {
        out.finish();
        match out.place() {
            Place::Own(window) => Some(write(window)),
            _ => None,
        }
    })
}

/// libpad in C has the window now; `None`: no longer.
pub fn attach(client: Option<Client>) {
    OUT.with(|out| {
        out.finish();
        if !matches!(out.place, Place::Own(_)) {
            out.place = client.map_or(Place::Log, Place::Client);
        }
    });
}

pub(crate) fn finish() {
    OUT.with_for(AT_THE_END, Out::finish);
}

// What the user types. The console has no input to read ahead: a read that
// finds nothing asks for a line, and the unfinished line of the output is the
// question. Escape is the end of the input, for that one read.

#[derive(Clone, Copy, PartialEq, Debug)]
enum Typed {
    Nothing,
    Asked,
    Line,
    End,
}

struct In {
    typed: Typed,
    /// The answer rings a handle that is not the window's ([`ring`]).
    lent: bool,
    line: [u8; wire::PAD_ANSWER_MAX + 1],
    at: usize,
    len: usize,
}

/// Before [`OUT`], never inside it. Held while a thread waits for the user, so
/// there is one question at a time.
static IN: Lock<In> = Lock::new(In {
    typed: Typed::Nothing,
    lent: false,
    line: [0; wire::PAD_ANSWER_MAX + 1],
    at: 0,
    len: 0,
});

/// `prompt`: `None` is the unfinished line. `false`: there is nobody to ask.
fn question(kind: u64, prompt: Option<&[u8]>) -> bool {
    OUT.with(|out| {
        out.place();
        let Out { place: Place::Own(window), left: false, line } = out else { return false };
        let mut unfinished = [0; QUESTION_MAX];
        let prompt = match prompt {
            Some(prompt) => {
                line.finish(|l| text(window, l));
                prompt
            }
            None => {
                let len = line.question(&mut unfinished, |l| text(window, l));
                &unfinished[..len]
            }
        };
        window.put(wire::PAD_KIND_ASK, kind, prompt)
    })
}

impl In {
    /// Takes the answer, if there is one and somebody asked.
    fn look(&mut self) {
        if self.typed != Typed::Asked {
            return;
        }
        let Some(window) = window() else {
            self.typed = Typed::End;
            return;
        };
        let line = self.line.first_chunk_mut().expect("longer by the newline");
        self.typed = match window.poll_answer(line) {
            Poll::Pending => return,
            Poll::Ready(Some(Taken::Line(len))) => {
                self.line[len] = b'\n';
                (self.at, self.len) = (0, len + 1);
                Typed::Line
            }
            Poll::Ready(_) => Typed::End,
        };
        if core::mem::take(&mut self.lent) {
            window.ring(None);
        }
    }

    /// Asks if nobody did; whether a read has its answer.
    fn ready(&mut self) -> bool {
        if self.typed == Typed::Nothing {
            self.typed = if question(wire::PAD_ASK_LINE, None) { Typed::Asked } else { Typed::End };
        }
        self.look();
        self.typed != Typed::Asked
    }

    fn give(&mut self, out: &mut [u8]) -> usize {
        let n = if self.typed == Typed::Line { out.len().min(self.len - self.at) } else { 0 };
        out[..n].copy_from_slice(&self.line[self.at..self.at + n]);
        self.at += n;
        if self.typed != Typed::Line || self.at == self.len {
            self.typed = Typed::Nothing;
        }
        n
    }
}

fn wait() {
    if let Some(window) = window() {
        window.wait_answer();
    }
}

/// Reads what the user types, waiting for it. 0: the input ended, or the
/// program has no window.
pub fn read(out: &mut [u8]) -> usize {
    IN.with(|input| {
        while !input.ready() {
            wait();
        }
        input.give(out)
    })
}

/// [`read`] for who must not wait here; `None`: the user is asked and did not
/// answer yet.
pub fn try_read(out: &mut [u8]) -> Option<usize> {
    IN.with_for(Duration::ZERO, |input| input.ready().then(|| input.give(out))).flatten()
}

/// Whether [`try_read`] has something to say. Asks the user too.
pub fn ready() -> bool {
    IN.with_for(Duration::ZERO, In::ready) == Some(true)
}

/// The answer [`try_read`] did not have will ring `handle` with `badge`;
/// `false`: look again now and then.
pub fn ring(handle: CapHandle, badge: usize) -> bool {
    IN.with_for(Duration::ZERO, |input| {
        if input.typed == Typed::Asked && !input.lent {
            input.lent = window().is_some_and(|window| window.ring(Some((handle, badge))));
        }
        input.lent
    }) == Some(true)
}

/// Asks a question of the program's own and waits for the answer; `None`:
/// there is nobody to ask. A line some reader asked for stays for the readers.
pub fn ask(prompt: &[u8], secret: bool, line: &mut [u8; wire::PAD_ANSWER_MAX]) -> Option<Taken> {
    IN.with(|input| {
        while input.typed == Typed::Asked {
            wait();
            input.look();
        }
        let kind = if secret { wire::PAD_ASK_SECRET } else { wire::PAD_ASK_LINE };
        if question(kind, Some(prompt)) { window()?.answer(line) } else { None }
    })
}

// A program started from this one has no window of its own: what it prints
// is shown here (crate::relay).

static CHILDREN: Relay = Relay::new();

struct Shown;
impl Sink for Shown {
    fn put(&self, bytes: &[u8]) {
        crate::stdio::show(bytes);
    }
}

/// The pipe whose writing end a child gets for its words, if this program
/// shows them.
pub fn children_pipe() -> Option<u64> {
    let shown = crate::stdio::hooked() || OUT.with(|out| matches!(out.place(), Place::Own(_) | Place::Client(_)));
    if shown { CHILDREN.pipe(&Shown) } else { None }
}
