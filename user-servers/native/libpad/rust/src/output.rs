//! What a program prints goes into the shell's window, line by line, in
//! place of the system's log.
use std::os::nomad::rt::stdio;
use std::sync::{Mutex, OnceLock};

use crate::{Pad, Style};

static WINDOW: OnceLock<Pad> = OnceLock::new();
/// The line that is not finished.
static LINE: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// The window, from now on that of `print!` too. `None`: there is none, and
/// everything stays as it was.
pub fn open() -> Option<&'static Pad> {
    if let Some(pad) = Pad::open() {
        let _ = WINDOW.set(pad);
        static CONSOLE: stdio::Console = stdio::Console { show, finish };
        stdio::set_console(&CONSOLE);
    }
    WINDOW.get()
}

fn write(line: &mut Vec<u8>) {
    if let Some(pad) = WINDOW.get() {
        pad.text(Style::Normal, &String::from_utf8_lossy(line));
    }
    line.clear();
}

fn show(bytes: &[u8]) {
    let mut line = LINE.lock().unwrap();
    for &byte in bytes {
        match byte {
            b'\n' => write(&mut line),
            b'\t' => {
                let stop = (line.len() / 8 + 1) * 8;
                line.resize(stop, b' ');
            }
            b'\r' => {}
            _ => line.push(byte),
        }
    }
}

fn finish() {
    let mut line = LINE.lock().unwrap();
    if !line.is_empty() {
        write(&mut line);
    }
}
