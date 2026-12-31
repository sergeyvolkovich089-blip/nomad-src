//! A crate of macros on Nomad is a program of its own, and the compiler
//! talks to it: rustc stays static and loads no code, a macro has no way
//! into the compiler's memory, and one that panics ends itself alone.
//!
//! rustc links such a crate as a program (`main` is
//! [`__nomad_proc_macro_main`]) and starts it when the first of its macros is
//! called. The words of the bridge are bytes already; between processes they
//! go through the program's stdin and stdout. A message is the length of its
//! bytes, its kind and the bytes.
//!
//! prepare.py lays this file into std, build/rust.py into rustc: both sides.

use std::io::{self, BufReader, Read, Write};
use std::os::nomad::rt;
use std::panic;
use std::path::PathBuf;
use std::process::{self, Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use super::client::Client;
use super::{BridgeConfig, Buffer, PanicMessage};

/// To the program: a macro's number, whether to show panics, the input.
const RUN: u8 = 0;
/// To the compiler: a question of the macro. Back: the answer.
const CALL: u8 = 1;
/// To the compiler: what the macro made.
const DONE: u8 = 2;
/// To the compiler: the macro panicked with these words, its program ends.
const PANIC: u8 = 3;

fn send(to: &mut impl Write, kind: u8, parts: &[&[u8]]) -> io::Result<()> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    // One piece: a write wakes the other side.
    let mut message = Vec::with_capacity(5 + length);
    message.extend(u32::try_from(length).map_err(io::Error::other)?.to_le_bytes());
    message.push(kind);
    parts.iter().for_each(|part| message.extend_from_slice(part));
    to.write_all(&message)
}

fn receive(from: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0; 5];
    from.read_exact(&mut head)?;
    let [length @ .., kind] = head;
    let length = u64::from(u32::from_le_bytes(length));
    let mut bytes = Vec::new();
    if from.take(length).read_to_end(&mut bytes)? as u64 != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok((kind, bytes))
}

// ---------------------------------------------------------- the compiler

/// A crate of macros, as the compiler sees it.
pub struct Program {
    path: PathBuf,
    /// Started before and waiting. A macro may expand another one of its
    /// crate while it runs: that one gets a second process.
    idle: Mutex<Vec<Running>>,
}

struct Running {
    child: Child,
    to: ChildStdin,
    from: BufReader<ChildStdout>,
}

/// One macro of a [`Program`].
#[derive(Copy, Clone)]
pub struct Away {
    program: &'static Program,
    number: u32,
}

impl Program {
    /// The `count` macros of the crate at `path`, in the crate's order.
    pub fn macros(path: PathBuf, count: usize) -> &'static [Client] {
        extern "C" fn nowhere(_: BridgeConfig<'_>) -> Buffer {
            unreachable!("the macro is in another program")
        }
        let program = &*Box::leak(Box::new(Program { path, idle: Mutex::new(Vec::new()) }));
        let away = |number| Some(Away { program, number });
        (0..count as u32).map(|number| Client { run: nowhere, away: away(number) }).collect::<Vec<_>>().leak()
    }

    fn start(&self) -> io::Result<Running> {
        let mut child = Command::new(&self.path).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        let (to, from) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        Ok(Running { child, to, from: BufReader::new(from) })
    }
}

impl Running {
    /// The inner error: the words of a panic.
    fn talk(
        &mut self,
        number: u32,
        input: &[u8],
        show_panics: bool,
        mut answer: impl FnMut(Buffer) -> Buffer,
    ) -> io::Result<Result<Buffer, String>> {
        send(&mut self.to, RUN, &[&number.to_le_bytes(), &[show_panics.into()], input])?;
        loop {
            match receive(&mut self.from)? {
                (CALL, asked) => send(&mut self.to, CALL, &[&answer(asked.into())])?,
                (DONE, made) => return Ok(Ok(made.into())),
                (PANIC, words) => return Ok(Err(String::from_utf8_lossy(&words).into_owned())),
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
    }
}

impl Away {
    pub(super) fn run(
        self,
        input: Buffer,
        show_panics: bool,
        answer: impl FnMut(Buffer) -> Buffer,
    ) -> Result<Buffer, PanicMessage> {
        let path = self.program.path.display();
        let waiting = self.program.idle.lock().unwrap().pop();
        let mut running = waiting
            .map_or_else(|| self.program.start(), Ok)
            .map_err(|error| PanicMessage::String(format!("cannot start {path}: {error}")))?;
        let error = match running.talk(self.number, &input, show_panics, answer) {
            Ok(Ok(made)) => {
                self.program.idle.lock().unwrap().push(running);
                return Ok(made);
            }
            Ok(Err(words)) => return Err(PanicMessage::String(words)),
            Err(error) => error,
        };
        // Without its streams it ends, if it has not yet.
        let Running { mut child, to, from } = running;
        drop((to, from));
        let end = child.wait().map_or_else(|error| error.to_string(), |status| status.to_string());
        let why = match error.kind() {
            io::ErrorKind::UnexpectedEof => String::new(),
            _ => format!(": {error}"),
        };
        Err(PanicMessage::String(format!("{path} ended ({end}){why}")))
    }
}

// ----------------------------------------------------------- the program

/// The stream to or from the compiler.
#[derive(Clone)]
struct Line(rt::pipe::Pipe);

fn broken(error: rt::pipe::Error) -> io::Error {
    io::Error::other(format!("{error:?}"))
}

impl Read for Line {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.0.read(out).map_err(broken)
    }
}

impl Write for Line {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes).map_err(broken)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

static SHOW_PANICS: AtomicBool = AtomicBool::new(false);

/// The `main` of a crate of macros. Weak: more than one copy of this crate
/// may come into a program, and none of them is asked for there.
#[linkage = "weak"]
#[unsafe(no_mangle)]
extern "C" fn __nomad_proc_macro_main(_: isize, _: *const *const u8) -> i32 {
    unsafe extern "C" {
        /// The linker's second name for the table rustc makes of the macros.
        #[linkage = "extern_weak"]
        static __nomad_proc_macro_decls: *const &'static [Client];
    }
    // SAFETY: the address of that table, or null in any other program.
    let macros = unsafe { __nomad_proc_macro_decls.as_ref() };
    let (Some(&macros), Some((input, output))) = (macros, rt::stdio::take()) else {
        eprintln!("these are procedural macros: rustc starts this program");
        return 1;
    };
    // Here and not in a thread: a fault in the main one ends the program,
    // and the compiler learns of it.
    serve(macros, BufReader::new(Line(input)), Line(output));
    0
}

fn serve(macros: &[Client], mut from: impl Read, mut to: Line) {
    let (usual, last) = (panic::take_hook(), to.clone());
    // Nothing unwinds here: the words go to the compiler, and the program ends.
    panic::set_hook(Box::new(move |info| {
        if SHOW_PANICS.load(Ordering::Relaxed) {
            usual(info);
        }
        let words = info.payload_as_str().unwrap_or("Box<dyn Any>");
        let _ = send(&mut last.clone(), PANIC, &[words.as_bytes()]);
        process::exit(101);
    }));
    while let Ok((RUN, message)) = receive(&mut from) {
        let [a, b, c, d, show_panics, input @ ..] = &message[..] else { return };
        let Some(one) = macros.get(u32::from_le_bytes([*a, *b, *c, *d]) as usize) else { return };
        SHOW_PANICS.store(*show_panics != 0, Ordering::Relaxed);
        let mut dispatch = |asked: Buffer| -> Buffer {
            match send(&mut to, CALL, &[&asked]).and_then(|()| receive(&mut from)) {
                Ok((CALL, answer)) => answer.into(),
                // The compiler has ended.
                _ => process::exit(1),
            }
        };
        let made = (one.run)(BridgeConfig {
            input: input.to_vec().into(),
            dispatch: (&mut dispatch).into(),
            force_show_panics: *show_panics != 0,
        });
        let _ = io::stdout().flush();
        if send(&mut to, DONE, &[&made]).is_err() {
            return;
        }
    }
}
