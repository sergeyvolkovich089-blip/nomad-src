//! What a program prints goes into the shell's window, line by line, in
//! place of the system's log. A program with C++ in it (rustc) has the
//! same from `nomad-c`.
#![cfg(target_os = "nomad")]
#![feature(nomad_ext, rustc_private)]

use nomad_pad::{Pad, Style};
use std::os::nomad::rt::stdio;
use std::sync::Mutex;

struct Window {
    pad: Pad,
    line: Vec<u8>,
}
static WINDOW: Mutex<Option<Window>> = Mutex::new(None);

impl Window {
    fn show(&mut self) {
        self.pad.text(Style::Normal, &String::from_utf8_lossy(&self.line));
        self.line.clear();
    }
}

/// Without a window everything stays as it was.
pub fn open() {
    let Some(pad) = Pad::open() else { return };
    *WINDOW.lock().unwrap() = Some(Window { pad, line: Vec::new() });
    static CONSOLE: stdio::Console = stdio::Console { show, finish };
    stdio::set_console(&CONSOLE);
}

fn show(bytes: &[u8]) {
    let mut window = WINDOW.lock().unwrap();
    let Some(window) = window.as_mut() else { return };
    for &byte in bytes {
        match byte {
            b'\n' => window.show(),
            b'\t' => window.line.resize((window.line.len() / 8 + 1) * 8, b' '),
            b'\r' => {}
            _ => window.line.push(byte),
        }
    }
}

fn finish() {
    if let Some(mut window) = WINDOW.lock().unwrap().take()
        && !window.line.is_empty()
    {
        window.show();
    }
}
