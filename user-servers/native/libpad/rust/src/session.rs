//! The window as the program sees it. The session is the runtime's:
//! `println!` writes there too, and in order.
use std::os::nomad::rt::window::{self, Window, ring::Taken, wire::*};
use std::sync::atomic::AtomicBool;

use crate::{Answer, Style, text};

/// The program's window. Every `Pad` is the same one.
pub struct Pad(&'static Window);

impl Pad {
    /// The window the shell gave this program.
    pub fn open() -> Option<Self> {
        window::window().map(Self)
    }

    /// Lines of text; `false` when nobody reads them any more.
    pub fn text(&self, style: Style, text: &str) -> bool {
        let lines = text::lines(text);
        window::records(|w| lines.iter().all(|line| w.put(PAD_KIND_TEXT, style as u64, line.as_bytes()))) == Some(true)
    }

    /// A table; `right` names the columns aligned to the right. Extra
    /// cells of a row are dropped, missing ones are empty.
    pub fn table<S: AsRef<str>>(&self, head: &[&str], right: &[usize], rows: &[Vec<S>]) -> bool {
        let columns = head.len().min(PAD_COLS_MAX);
        if columns == 0 {
            return true;
        }
        let align = |c: usize| if right.contains(&c) { PAD_ALIGN_RIGHT } else { PAD_ALIGN_LEFT } as u8;
        let aligns: Vec<u8> = (0..columns).map(align).collect();
        window::records(|w| {
            w.put(PAD_KIND_TABLE, columns as u64, &text::row(&head[..columns], &aligns))
                && rows.iter().all(|cells| {
                    let cells: Vec<&str> = (0..columns).map(|c| cells.get(c).map_or("", |s| s.as_ref())).collect();
                    w.put(PAD_KIND_ROW, columns as u64, &text::row(&cells, &[]))
                })
                && w.put(PAD_KIND_END, 0, &[])
        }) == Some(true)
    }

    /// Asks for a line on the shell's input panel and waits for it.
    /// `secret`: what is typed is not shown. Other threads may write
    /// meanwhile, but only one may ask.
    pub fn ask(&self, prompt: &str, secret: bool) -> Answer {
        let kind = if secret { PAD_ASK_SECRET } else { PAD_ASK_LINE };
        let prompt = text::lines(prompt).swap_remove(0);
        if window::records(|w| w.put(PAD_KIND_ASK, kind, prompt.as_bytes())) != Some(true) {
            return Answer::Gone;
        }
        let mut line = [0; PAD_ANSWER_MAX];
        let answer = match self.0.answer(&mut line) {
            Some(Taken::Line(len)) => Answer::Line(String::from_utf8_lossy(&line[..len]).into_owned()),
            Some(Taken::None) => Answer::Escape,
            None => Answer::Gone,
        };
        line.fill(0);
        std::hint::black_box(&line);
        answer
    }

    /// A place on the console for a program this one starts: the sender for
    /// its launch and the number of its session. Until [`Pad::child_end`] it
    /// stands in front of this program's own.
    pub fn child(&self, terminal: bool, name: &str) -> Option<(u64, u64)> {
        window::records(|w| w.child(terminal, name))?
    }

    /// The child of `session` is gone, with this status.
    pub fn child_end(&self, session: u64, status: u8) {
        self.0.child_end(session, status);
    }

    /// How many times Ctrl+C was pressed in front of a child's window.
    pub fn cancels(&self) -> u32 {
        self.0.cancels()
    }

    /// Waits for one more Ctrl+C than `seen`; `false`: the child is `over`, or
    /// the console gone.
    pub fn wait_cancel(&self, seen: u32, over: &AtomicBool) -> bool {
        self.0.wait_cancel(seen, over)
    }
}
