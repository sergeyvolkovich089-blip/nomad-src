//! A Linux host in place of Nomad: a terminal, for work on the program.
use std::io::{BufRead, stdin, stdout};
use std::path::Path;
use std::sync::Arc;

use crate::ui::{Input, Screen, Style};

struct Terminal;

impl Screen for Terminal {
    fn text(&self, style: Style, text: &str) {
        let code = match style {
            Style::Normal => 0,
            Style::Dim => 2,
            Style::Strong => 1,
            Style::Error => 31,
            Style::Ok => 32,
        };
        // A closed stdout is not worth a panic.
        let _ = std::io::Write::write_all(&mut stdout(), format!("\x1b[{code}m{text}\x1b[0m\n").as_bytes());
    }
    /// An empty line stands for Escape: a terminal sends no Escape alone.
    fn ask(&self, prompt: &str, _secret: bool) -> Input {
        let _ = std::io::Write::write_all(&mut stdout(), prompt.as_bytes());
        let _ = std::io::Write::flush(&mut stdout());
        let mut line = String::new();
        match stdin().lock().read_line(&mut line) {
            Ok(0) | Err(_) => Input::Gone,
            Ok(_) => match line.trim_end_matches(['\n', '\r']) {
                "" => Input::Escape,
                line => Input::Line(line.to_owned()),
            },
        }
    }
}

pub fn screen() -> Option<Arc<dyn Screen>> {
    Some(Arc::new(Terminal))
}

/// Linux programs keep the network and all of the user's files.
pub fn fence(_: &Path) -> Result<(), String> {
    Ok(())
}

/// They keep /tmp as well.
pub fn scratch() -> Option<&'static Path> {
    None
}

pub fn status() -> String {
    "a Linux host: no Nomad state to show".into()
}
