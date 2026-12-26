//! The user's side: lines out, lines in. On Nomad the shell's pad, on a
//! Linux host (for work on the program itself) the terminal.
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;

use futures_channel::mpsc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    Normal,
    Dim,
    Strong,
    Error,
    Ok,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Input {
    Line(String),
    Escape,
    /// Nobody is there any more.
    Gone,
}

/// What one screen does.
pub trait Screen: Send + Sync + 'static {
    fn text(&self, style: Style, text: &str);
    /// Waits for a line.
    fn ask(&self, prompt: &str, secret: bool) -> Input;
}

/// The screen and the thread that keeps a question open on it: the user
/// can speak or press Escape while the agent works.
#[derive(Clone)]
pub struct Ui {
    screen: Arc<dyn Screen>,
    questions: Sender<(String, bool)>,
}

impl Ui {
    pub fn new(screen: Arc<dyn Screen>) -> (Self, mpsc::UnboundedReceiver<Input>) {
        let (questions, asked): (_, Receiver<(String, bool)>) = channel();
        let (tx, answers) = mpsc::unbounded();
        let asking = screen.clone();
        thread::Builder::new()
            .name("questions".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                for (prompt, secret) in asked {
                    let input = asking.ask(&prompt, secret);
                    let end = input == Input::Gone;
                    if tx.unbounded_send(input).is_err() || end {
                        return;
                    }
                }
            })
            .expect("a thread for the questions");
        (Self { screen, questions }, answers)
    }

    pub fn text(&self, style: Style, text: &str) {
        self.screen.text(style, text);
    }

    /// Puts a question; its answer comes from the receiver. One answer
    /// comes for each question.
    pub fn ask(&self, prompt: &str, secret: bool) {
        // The thread ends only when nobody is there to answer.
        let _ = self.questions.send((prompt.to_owned(), secret));
    }
}

/// Text of the model as it comes: whole lines go out, and code between
/// ``` fences is set apart.
pub struct Lines {
    ui: Ui,
    style: Style,
    held: String,
    code: bool,
}

impl Lines {
    pub fn new(ui: &Ui, style: Style) -> Self {
        Self { ui: ui.clone(), style, held: String::new(), code: false }
    }

    pub fn push(&mut self, text: &str) {
        self.held.push_str(text);
        while let Some(end) = self.held.find('\n') {
            let line: String = self.held.drain(..=end).collect();
            self.line(&line[..end]);
        }
    }

    /// The last line, which has no end of its own.
    pub fn finish(&mut self) {
        let last = std::mem::take(&mut self.held);
        if !last.trim().is_empty() {
            self.line(&last);
        }
        self.code = false;
    }

    fn line(&mut self, line: &str) {
        if line.trim_start().starts_with("```") {
            self.code = !self.code;
            return;
        }
        let heading = line.trim_start_matches('#');
        let (style, line) = if self.code {
            (Style::Dim, line)
        } else if heading.len() < line.len() && heading.starts_with(' ') {
            (Style::Strong, heading.trim_start())
        } else {
            (self.style, line)
        };
        self.ui.text(style, line);
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Records what is shown and answers from a script.
    #[derive(Default)]
    pub struct Script {
        pub shown: Mutex<Vec<(Style, String)>>,
        pub answers: Mutex<Vec<Input>>,
    }

    impl Screen for Script {
        fn text(&self, style: Style, text: &str) {
            self.shown.lock().unwrap().push((style, text.to_owned()));
        }
        fn ask(&self, _: &str, _: bool) -> Input {
            let mut answers = self.answers.lock().unwrap();
            if answers.is_empty() { Input::Gone } else { answers.remove(0) }
        }
    }

    #[test]
    fn text_goes_out_by_lines() {
        let screen = Arc::new(Script::default());
        let (ui, _answers) = Ui::new(screen.clone());
        let mut lines = Lines::new(&ui, Style::Normal);
        for piece in ["one\nt", "wo\n## Ti", "tle\n```sh\n# ls", "\n```\n#tag\nlast"] {
            lines.push(piece);
        }
        lines.finish();
        let shown = screen.shown.lock().unwrap();
        let want = [
            (Style::Normal, "one"),
            (Style::Normal, "two"),
            (Style::Strong, "Title"),
            (Style::Dim, "# ls"),
            (Style::Normal, "#tag"),
            (Style::Normal, "last"),
        ];
        assert_eq!(*shown, want.map(|(s, t)| (s, t.to_owned())));
    }
}
