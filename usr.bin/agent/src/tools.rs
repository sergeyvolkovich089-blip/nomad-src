//! What Claude can do here, and what the user is asked about first.
//!
//! A call goes through two steps. [`plan`] checks the input, finds the
//! real files and says what to ask; [`Plan::run`] then does exactly what
//! was shown. The system's own limits stand behind this: the program and
//! its children hold only the capabilities of the session they run in.
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anthropic::types::beta::messages::BetaTool;
use schemars::JsonSchema;
use serde::Deserialize;

use crate::ui::Style;

/// What one result may bring into the conversation, in bytes.
const RESULT_MAX: usize = 40_000;
const FILE_MAX: u64 = 8 << 20;
const LINES: usize = 1000;
const MATCHES: usize = 200;
const ENTRIES: usize = 1000;
/// Lines of a change shown with the question about it.
const SHOWN: usize = 40;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ReadFile {
    /// The file: absolute, or relative to the working directory.
    path: String,
    /// The first line to read, counted from 1. The start of the file if absent.
    first_line: Option<usize>,
    /// How many lines to read, 1000 if absent.
    lines: Option<usize>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct WriteFile {
    path: String,
    /// The whole new content of the file.
    content: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct EditFile {
    path: String,
    /// The exact text to replace, as it stands in the file.
    old: String,
    /// The text to put in its place.
    new: String,
    /// Replace every occurrence. If absent or false, `old` must occur exactly once.
    all: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListDir {
    path: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Search {
    /// The text to find. Plain text, not a regular expression; case matters.
    text: String,
    /// A file, or a directory to search with everything under it.
    path: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Run {
    /// The program and its arguments, one string each. The program is a
    /// name looked up in PATH or a path. There is no shell: no quoting,
    /// wildcards, pipes or redirections.
    argv: Vec<String>,
    /// The program's own working directory, in yours; yours if absent.
    cwd: Option<String>,
    /// Text for the program's standard input; empty if absent.
    stdin: Option<String>,
    /// Seconds after which the program is stopped: 60 if absent, at most 3600.
    timeout_s: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SystemStatus {}

pub fn definitions() -> Vec<BetaTool> {
    let tools = [
        BetaTool::for_type::<ReadFile>("read_file").description(
            "Reads a text file. Each line comes with its number and a tab, which are not part of the file.",
        ),
        BetaTool::for_type::<WriteFile>("write_file").description(
            "Creates a file, or replaces the whole content of one, creating missing directories. \
             To change a part of a file use edit_file.",
        ),
        BetaTool::for_type::<EditFile>("edit_file").description("Replaces text in a file."),
        BetaTool::for_type::<ListDir>("list_dir")
            .description("Lists a directory: names, sizes, and a / after each directory."),
        BetaTool::for_type::<Search>("search")
            .description("Finds text in a file or in all files under a directory. Gives path:line: text."),
        BetaTool::for_type::<Run>("run").description(
            "Runs a program without a terminal and gives its exit code and output. The program has no \
             network and sees the working directory and the installed programs alone. Programs that \
             draw on the screen or ask questions do not work here.",
        ),
        BetaTool::for_type::<SystemStatus>("system_status").description(
            "Gives the state of the machine: load of each core, memory, uptime and the running programs.",
        ),
    ];
    tools.map(|t| t.eager_input_streaming(true)).into()
}

/// What the user allowed for the rest of the conversation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grant {
    /// Everything under a directory.
    Read(PathBuf),
    Write(PathBuf),
    Run(PathBuf),
}

/// Whether `dir` holds the whole system: the root, which Nomad shows
/// under its volume's name too (`/usb.2`).
pub fn holds_system(dir: &Path) -> bool {
    dir.parent().is_none() || dir.join("system/binaries").is_dir()
}

pub struct Rules {
    /// The working directory, without links.
    pub cwd: PathBuf,
    pub grants: Vec<Grant>,
}

impl Rules {
    fn covers(&self, dir: &Path, path: &Path) -> bool {
        // A grant for the root would be a grant for everything.
        dir.parent().is_some() && path.starts_with(dir)
    }
    fn may_read(&self, path: &Path) -> bool {
        self.covers(&self.cwd, path)
            || self.grants.iter().any(|g| match g {
                Grant::Read(dir) | Grant::Write(dir) => self.covers(dir, path),
                Grant::Run(_) => false,
            })
    }
    fn may_write(&self, path: &Path) -> bool {
        self.grants.iter().any(|g| matches!(g, Grant::Write(dir) if self.covers(dir, path)))
    }
}

/// A question for the user.
pub struct Ask {
    pub title: String,
    pub detail: Vec<(Style, String)>,
    /// What "always" would allow, and how it reads.
    pub always: Option<(Grant, String)>,
}

pub struct Plan {
    /// One line about the call.
    pub line: String,
    pub ask: Option<Ask>,
    action: Action,
}

enum Action {
    Read { path: PathBuf, first: usize, lines: usize },
    Write { path: PathBuf, content: String, old: Option<Vec<u8>> },
    List(PathBuf),
    Search { text: String, path: PathBuf },
    Run { program: PathBuf, args: Vec<String>, cwd: PathBuf, stdin: Option<String>, timeout: Duration },
    Status,
}

pub struct Outcome {
    pub text: String,
    pub error: bool,
    /// One line for the user.
    pub brief: String,
    /// The end of a program's output, for the user.
    pub tail: Vec<String>,
}

impl Outcome {
    pub fn error(text: impl Into<String>) -> Self {
        let text = text.into();
        let brief = text.lines().next().unwrap_or("").to_owned();
        Self { text, error: true, brief, tail: Vec::new() }
    }
    fn ok(text: String, brief: impl Into<String>) -> Self {
        Self { text, error: false, brief: brief.into(), tail: Vec::new() }
    }
}

/// A word as the user must see it: what could pass for something else
/// is quoted and escaped.
fn word(s: &str) -> String {
    let plain = |c: char| c.is_alphanumeric() || "/._-+=:,@%~".contains(c);
    if !s.is_empty() && s.chars().all(plain) { s.to_owned() } else { format!("{s:?}") }
}

fn shown(path: &Path) -> String {
    word(&path.to_string_lossy())
}

/// The file `path` really names: links resolved, also when its last
/// parts do not exist yet.
fn resolve(cwd: &Path, path: &str) -> Result<PathBuf, String> {
    if path.is_empty() {
        return Err("the path is empty".into());
    }
    let whole = cwd.join(path);
    let mut missing = Vec::new();
    let mut base = whole.as_path();
    loop {
        match fs::canonicalize(base) {
            Ok(real) => return Ok(missing.iter().rev().fold(real, |p, part| p.join(part))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", shown(&whole))),
        }
        // A link to nowhere exists itself: a write would follow it.
        if fs::symlink_metadata(base).is_ok() {
            return Err(format!("{}: a link to a missing file", shown(base)));
        }
        match (base.components().next_back(), base.parent()) {
            (Some(Component::Normal(name)), Some(parent)) => {
                missing.push(name.to_owned());
                base = parent;
            }
            _ => return Err(format!("{}: no such directory", shown(&whole))),
        }
    }
}

fn find_program(cwd: &Path, name: &str) -> Result<PathBuf, String> {
    if name.contains('/') {
        let path = fs::canonicalize(cwd.join(name)).map_err(|e| format!("{}: {e}", word(name)))?;
        return if path.is_file() { Ok(path) } else { Err(format!("{}: not a program", word(name))) };
    }
    let dirs = std::env::var_os("PATH").unwrap_or_else(|| "/system/binaries".into());
    std::env::split_paths(&dirs)
        .filter(|_| !name.is_empty())
        .filter_map(|dir| fs::canonicalize(cwd.join(dir).join(name)).ok())
        .find(|p| p.is_file())
        .ok_or_else(|| format!("no program {} in PATH ({})", word(name), dirs.to_string_lossy()))
}

fn input<'a, T: Deserialize<'a>>(input: &'a serde_json::Value) -> Result<T, String> {
    T::deserialize(input).map_err(|e| format!("the input does not match the tool's schema: {e}"))
}

fn read_ask(rules: &Rules, path: &Path, verb: &str) -> Option<Ask> {
    let dir = if path.is_dir() { path } else { path.parent().unwrap_or(path) };
    (!rules.may_read(path)).then(|| Ask {
        title: format!("{verb} {} (outside the working directory)", shown(path)),
        detail: Vec::new(),
        always: (!holds_system(dir)).then(|| (Grant::Read(dir.into()), format!("read anything under {}", shown(dir)))),
    })
}

fn write_ask(rules: &Rules, path: &Path, title: String, detail: Vec<(Style, String)>) -> Option<Ask> {
    let dir = if rules.covers(&rules.cwd, path) { &rules.cwd } else { path.parent().unwrap_or(path) };
    (!rules.may_write(path)).then(|| Ask {
        title,
        detail,
        always: (!holds_system(dir)).then(|| (Grant::Write(dir.into()), format!("write anything under {}", shown(dir)))),
    })
}

fn clipped(lines: impl Iterator<Item = (Style, String)>) -> Vec<(Style, String)> {
    let mut all: Vec<_> = lines.collect();
    if all.len() > SHOWN {
        let more = all.len() - SHOWN;
        all.truncate(SHOWN);
        all.push((Style::Strong, format!("({more} more lines are not shown)")));
    }
    all
}

pub fn plan(rules: &Rules, tool: &str, json: &serde_json::Value) -> Result<Plan, String> {
    let cwd = &rules.cwd;
    match tool {
        "read_file" => {
            let r: ReadFile = input(json)?;
            let path = resolve(cwd, &r.path)?;
            Ok(Plan {
                line: format!("read {}", shown(&path)),
                ask: read_ask(rules, &path, "read"),
                action: Action::Read {
                    path,
                    first: r.first_line.unwrap_or(1).max(1),
                    lines: r.lines.unwrap_or(LINES),
                },
            })
        }
        "write_file" => {
            let w: WriteFile = input(json)?;
            let path = resolve(cwd, &w.path)?;
            let old = existing(&path)?;
            let what = match &old {
                Some(old) => format!("replace {} ({} bytes) with {} bytes", shown(&path), old.len(), w.content.len()),
                None => format!("create {}, {} bytes", shown(&path), w.content.len()),
            };
            let detail = clipped(w.content.lines().map(|l| (Style::Ok, format!("+ {l}"))));
            Ok(Plan {
                line: format!("write {}", shown(&path)),
                ask: write_ask(rules, &path, what, detail),
                action: Action::Write { path, content: w.content, old },
            })
        }
        "edit_file" => {
            let e: EditFile = input(json)?;
            let path = resolve(cwd, &e.path)?;
            let bytes = existing(&path)?.ok_or_else(|| format!("{}: no such file", shown(&path)))?;
            // Whether the text is there is a fact about the file.
            if !rules.may_read(&path) {
                return Err(format!("read {} first", shown(&path)));
            }
            let text = std::str::from_utf8(&bytes).map_err(|_| format!("{}: not text", shown(&path)))?;
            if e.old.is_empty() || e.old == e.new {
                return Err("`old` must not be empty or the same as `new`".into());
            }
            let found = text.matches(&e.old).count();
            let all = e.all.unwrap_or(false);
            if found == 0 || (found > 1 && !all) {
                return Err(format!("{}: `old` occurs {found} times", shown(&path)));
            }
            let content = text.replace(&e.old, &e.new);
            let times = if found > 1 { format!(" in {found} places") } else { String::new() };
            let gone = e.old.lines().map(|l| (Style::Error, format!("- {l}")));
            let come = e.new.lines().map(|l| (Style::Ok, format!("+ {l}")));
            let detail = [clipped(gone), clipped(come)].concat();
            Ok(Plan {
                line: format!("edit {}{times}", shown(&path)),
                ask: write_ask(rules, &path, format!("change {}{times}", shown(&path)), detail),
                action: Action::Write { path, content, old: Some(bytes) },
            })
        }
        "list_dir" => {
            let l: ListDir = input(json)?;
            let path = resolve(cwd, &l.path)?;
            Ok(Plan {
                line: format!("list {}", shown(&path)),
                ask: read_ask(rules, &path, "list"),
                action: Action::List(path),
            })
        }
        "search" => {
            let s: Search = input(json)?;
            if s.text.is_empty() || s.text.contains('\n') {
                return Err("`text` must be a part of one line".into());
            }
            let path = resolve(cwd, &s.path)?;
            Ok(Plan {
                line: format!("search {:?} in {}", s.text, shown(&path)),
                ask: read_ask(rules, &path, "search in"),
                action: Action::Search { text: s.text, path },
            })
        }
        "run" => {
            let r: Run = input(json)?;
            let (name, args) = r.argv.split_first().ok_or("`argv` is empty")?;
            if r.argv.iter().any(|a| a.contains('\0')) {
                return Err("an argument holds a NUL".into());
            }
            let program = find_program(cwd, name)?;
            let dir = match &r.cwd {
                Some(dir) => resolve(cwd, dir)?,
                None => cwd.clone(),
            };
            if !dir.is_dir() {
                return Err(format!("{}: not a directory", shown(&dir)));
            }
            if !rules.covers(cwd, &dir) {
                return Err(format!("{}: programs run in the working directory and see nothing of the user's outside it", shown(&dir)));
            }
            let timeout = r.timeout_s.unwrap_or(60);
            if !(1..=3600).contains(&timeout) {
                return Err("`timeout_s` must be from 1 to 3600".into());
            }
            let words = std::iter::once(shown(&program)).chain(args.iter().map(|a| word(a)));
            let line = words.collect::<Vec<_>>().join(" ");
            let place = if dir == *cwd { String::new() } else { format!(" (in {})", shown(&dir)) };
            let given = r.stdin.iter().flat_map(|s| s.lines()).map(|l| (Style::Dim, format!("< {l}")));
            let ask = (!rules.grants.contains(&Grant::Run(program.clone()))).then(|| Ask {
                title: format!("run {line}{place}"),
                detail: clipped(given),
                always: Some((
                    Grant::Run(program.clone()),
                    format!("run {} with any arguments", shown(&program)),
                )),
            });
            Ok(Plan {
                line: format!("run {line}{place}"),
                ask,
                action: Action::Run {
                    program,
                    args: args.to_vec(),
                    cwd: dir,
                    stdin: r.stdin,
                    timeout: Duration::from_secs(timeout),
                },
            })
        }
        "system_status" => {
            let SystemStatus {} = input(json)?;
            Ok(Plan { line: "look at the system's state".into(), ask: None, action: Action::Status })
        }
        _ => Err(format!("there is no tool {tool:?}")),
    }
}

fn existing(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let failed = |e: std::io::Error| format!("{}: {e}", shown(path));
    match fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(failed(e)),
        Ok(m) if !m.is_file() => Err(format!("{}: not a file", shown(path))),
        Ok(m) if m.len() > FILE_MAX => Err(format!("{}: larger than 8 MiB", shown(path))),
        Ok(_) => fs::read(path).map(Some).map_err(failed),
    }
}

/// Keeps the result inside the limit, at whole characters.
fn limited(mut text: String) -> String {
    if text.len() > RESULT_MAX {
        let whole = text.len();
        text.truncate(text.floor_char_boundary(RESULT_MAX));
        text.push_str(&format!("\n[cut: the first {RESULT_MAX} of {whole} bytes]"));
    }
    text
}

impl Plan {
    /// Does it, on a thread that may block. `stop`: the user pressed
    /// Escape.
    pub fn run(self, stop: &AtomicBool) -> Outcome {
        let done = match self.action {
            Action::Read { path, first, lines } => read(&path, first, lines),
            Action::Write { path, content, old } => write(&path, &content, old),
            Action::List(path) => list(&path),
            Action::Search { text, path } => search(&text, &path, stop),
            Action::Run { program, args, cwd, stdin, timeout } => {
                run(&program, &args, &cwd, stdin, timeout, stop)
            }
            Action::Status => Ok(Outcome::ok(crate::platform::status(), "")),
        };
        done.unwrap_or_else(Outcome::error)
    }
}

fn read(path: &Path, first: usize, lines: usize) -> Result<Outcome, String> {
    let failed = |e: std::io::Error| format!("{}: {e}", shown(path));
    if path.is_dir() {
        return Err(format!("{}: a directory; use list_dir", shown(path)));
    }
    let mut file = BufReader::new(fs::File::open(path).map_err(failed)?);
    let (mut out, mut line, mut n, mut taken) = (String::new(), Vec::new(), 0usize, 0usize);
    let mut rest = false;
    loop {
        line.clear();
        // A line without an end must not fill the memory.
        let got = file.by_ref().take(RESULT_MAX as u64).read_until(b'\n', &mut line).map_err(failed)?;
        if got == 0 {
            break;
        }
        if line.contains(&0) {
            return Err(format!("{}: not a text file", shown(path)));
        }
        n += 1;
        if n < first {
            continue;
        }
        if taken == lines || out.len() > RESULT_MAX {
            rest = true;
            break;
        }
        let text = String::from_utf8_lossy(&line);
        out.push_str(&format!("{n}\t{}\n", text.trim_end_matches(['\n', '\r'])));
        taken += 1;
    }
    if rest {
        out.push_str(&format!("[the file goes on; next line: {n}]\n"));
    }
    if taken == 0 {
        out = if n == 0 { "[the file is empty]".into() } else { format!("[the file has {n} lines]") };
    }
    Ok(Outcome::ok(limited(out), format!("{taken} lines")))
}

fn write(path: &Path, content: &str, old: Option<Vec<u8>>) -> Result<Outcome, String> {
    let failed = |e: std::io::Error| format!("{}: {e}", shown(path));
    // What the user saw is what gets replaced.
    if existing(path)? != old {
        return Err(format!("{}: changed since it was read; nothing was written", shown(path)));
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(failed)?;
    }
    fs::write(path, content).map_err(failed)?;
    let brief = format!("{} bytes written", content.len());
    Ok(Outcome::ok(brief.clone(), brief))
}

fn list(path: &Path) -> Result<Outcome, String> {
    let failed = |e: std::io::Error| format!("{}: {e}", shown(path));
    let mut rows = Vec::new();
    for entry in fs::read_dir(path).map_err(failed)? {
        let entry = entry.map_err(failed)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        rows.push(match entry.metadata() {
            Ok(m) if m.is_dir() => format!("{name}/"),
            Ok(m) if m.is_symlink() => format!("{name} (link)"),
            Ok(m) => format!("{name}  {} bytes", m.len()),
            Err(_) => name,
        });
    }
    rows.sort();
    let all = rows.len();
    if all > ENTRIES {
        rows.truncate(ENTRIES);
        rows.push(format!("[{} more]", all - ENTRIES));
    }
    let text = if all == 0 { "[the directory is empty]".into() } else { rows.join("\n") };
    Ok(Outcome::ok(limited(text), format!("{all} entries")))
}

fn search(text: &str, path: &Path, stop: &AtomicBool) -> Result<Outcome, String> {
    let mut queue = vec![path.to_owned()];
    let (mut found, mut files, mut skipped) = (Vec::new(), 0usize, 0usize);
    let mut full = false;
    'all: while let Some(path) = queue.pop() {
        if stop.load(Ordering::Relaxed) {
            return Err("stopped by the user".into());
        }
        // Links are not followed: they may lead out of what was allowed.
        let Ok(meta) = fs::symlink_metadata(&path) else {
            skipped += 1;
            continue;
        };
        if meta.is_dir() {
            match fs::read_dir(&path) {
                Ok(dir) => queue.extend(dir.flatten().map(|e| e.path())),
                Err(_) => skipped += 1,
            }
            continue;
        }
        if !meta.is_file() || meta.len() > FILE_MAX {
            skipped += 1;
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            skipped += 1;
            continue;
        };
        if bytes[..bytes.len().min(1024)].contains(&0) {
            skipped += 1;
            continue;
        }
        files += 1;
        for (n, line) in String::from_utf8_lossy(&bytes).lines().enumerate() {
            if line.contains(text) {
                if found.len() == MATCHES {
                    full = true;
                    break 'all;
                }
                let line = &line[..line.floor_char_boundary(300)];
                found.push(format!("{}:{}: {line}", path.display(), n + 1));
            }
        }
    }
    let brief = format!("{} matches in {files} files", found.len());
    let mut out = found.join("\n");
    if out.is_empty() {
        out = "[no matches]".into();
    }
    if full {
        out.push_str(&format!("\n[stopped after {MATCHES} matches]"));
    }
    out.push_str(&format!("\n[{files} text files searched, {skipped} skipped: links, binary, large or unreadable]"));
    Ok(Outcome::ok(limited(out), brief))
}

/// The start and the end of a stream, with the middle left out.
#[derive(Default)]
struct Capture {
    head: Vec<u8>,
    tail: Vec<u8>,
    total: usize,
}

const HEAD: usize = RESULT_MAX / 4;
const TAIL: usize = RESULT_MAX / 4;

impl Capture {
    fn push(&mut self, bytes: &[u8]) {
        self.total += bytes.len();
        let head = bytes.len().min(HEAD - self.head.len());
        self.head.extend_from_slice(&bytes[..head]);
        self.tail.extend_from_slice(&bytes[head..]);
        if self.tail.len() > 2 * TAIL {
            self.tail.drain(..self.tail.len() - TAIL);
        }
    }
    fn text(&self) -> String {
        let tail = &self.tail[self.tail.len().saturating_sub(TAIL)..];
        let left_out = self.total - self.head.len() - tail.len();
        if left_out == 0 {
            return String::from_utf8_lossy(&[&self.head[..], tail].concat()).into_owned();
        }
        format!(
            "{}\n[{left_out} bytes left out]\n{}",
            String::from_utf8_lossy(&self.head),
            String::from_utf8_lossy(tail)
        )
    }
}

fn collect(mut from: impl Read + Send + 'static) -> (Arc<Mutex<Capture>>, thread::JoinHandle<()>) {
    let capture = Arc::new(Mutex::new(Capture::default()));
    let to = capture.clone();
    let reader = thread::spawn(move || {
        let mut buf = [0; 4096];
        while let Ok(n @ 1..) = from.read(&mut buf) {
            to.lock().unwrap().push(&buf[..n]);
        }
    });
    (capture, reader)
}

fn run(
    program: &Path,
    args: &[String],
    cwd: &Path,
    stdin: Option<String>,
    timeout: Duration,
    stop: &AtomicBool,
) -> Result<Outcome, String> {
    let mut command = Command::new(program);
    command.args(args).current_dir(cwd).stdout(Stdio::piped()).stderr(Stdio::piped());
    command.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    command.env_remove("ANTHROPIC_API_KEY");
    if let Some(dir) = crate::platform::scratch() {
        command.env("TMPDIR", dir);
    }
    let mut child = command.spawn().map_err(|e| {
        let long = args.iter().map(|a| a.len() + 1).sum::<usize>() > 1024;
        let hint = if long && cfg!(target_os = "nomad") {
            "; arguments and environment together must fit in 2048 bytes: use a file or stdin"
        } else {
            ""
        };
        format!("{} did not start: {e}{hint}", shown(program))
    })?;
    if let (Some(text), Some(mut to)) = (stdin, child.stdin.take()) {
        // The program may not read it, or only after it has written.
        thread::spawn(move || to.write_all(text.as_bytes()));
    }
    let streams = [child.stdout.take().map(collect), child.stderr.take().map(collect)];
    let start = Instant::now();
    let mut ended = None;
    let mut nap = 2;
    let mut killed: Option<(&str, Instant)> = None;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(e) => return Err(format!("lost sight of {}: {e}", shown(program))),
        }
        let why = if stop.load(Ordering::Relaxed) {
            Some("stopped by the user")
        } else if start.elapsed() >= timeout {
            Some("stopped: it ran past its time")
        } else {
            None
        };
        match (killed, why) {
            (None, Some(why)) => {
                let _ = child.kill();
                killed = Some((why, Instant::now()));
            }
            (Some((_, at)), _) if at.elapsed() > Duration::from_secs(3) => break None,
            _ => {}
        }
        thread::sleep(Duration::from_millis(nap));
        nap = (nap * 2).min(50);
    };
    // The end of the output comes with the end of the program, unless a
    // child of its own still holds the pipe.
    let wait = Instant::now();
    for (_, reader) in streams.iter().flatten() {
        while !reader.is_finished() && wait.elapsed() < Duration::from_secs(1) {
            thread::sleep(Duration::from_millis(2));
        }
        if !reader.is_finished() {
            ended = Some("[a program it started still runs and holds its output]");
        }
    }
    let [out, err] = streams.map(|s| s.map_or(String::new(), |(c, _)| c.lock().unwrap().text()));
    let how = match (killed, status) {
        (Some((why, _)), Some(_)) => why.to_owned(),
        (Some((why, _)), None) => format!("{why}, but it has not ended yet"),
        (None, Some(status)) => match status.code() {
            Some(code) => format!("exit code {code}"),
            None => format!("ended by the system: {status}"),
        },
        (None, None) => unreachable!("only a killed program is given up on"),
    };
    let mut text = format!("[{how}]\n{out}");
    if !err.is_empty() {
        text.push_str(&format!("\n[stderr]\n{err}"));
    }
    if let Some(note) = ended {
        text.push_str(&format!("\n{note}"));
    }
    let lines: Vec<&str> = out.lines().chain(err.lines()).collect();
    let tail = lines[lines.len().saturating_sub(8)..].iter().map(|l| (*l).to_owned()).collect();
    let error = killed.is_some() || !status.is_some_and(|s| s.success());
    Ok(Outcome { text, error, brief: format!("{how}, {} lines", lines.len()), tail })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::AtomicU32;

    /// A directory with `work` (the working directory) and `other`.
    struct Place(PathBuf);
    impl Place {
        fn new() -> (Self, Rules) {
            static N: AtomicU32 = AtomicU32::new(0);
            let name = format!("nomad-agent-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed));
            let root = fs::canonicalize(std::env::temp_dir()).unwrap().join(name);
            fs::create_dir_all(root.join("work/sub")).unwrap();
            fs::create_dir_all(root.join("other")).unwrap();
            fs::write(root.join("work/a.txt"), "one\ntwo\nthree\n").unwrap();
            fs::write(root.join("other/secret"), "hidden\n").unwrap();
            let rules = Rules { cwd: root.join("work"), grants: Vec::new() };
            (Self(root), rules)
        }
    }
    impl Drop for Place {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn go(rules: &Rules, tool: &str, input: serde_json::Value) -> Outcome {
        plan(rules, tool, &input).unwrap_or_else(|e| panic!("{e}")).run(&AtomicBool::new(false))
    }

    #[test]
    fn schemas_name_every_field() {
        for tool in definitions() {
            let json = serde_json::to_value(&tool).unwrap();
            assert_eq!(json["input_schema"]["type"], "object", "{json}");
            assert_eq!(json["eager_input_streaming"], true);
            assert!(json["description"].as_str().unwrap().len() > 20);
        }
    }

    #[test]
    fn reads_in_the_working_directory_are_free() {
        let (place, mut rules) = Place::new();
        let ask = |rules: &Rules, path: &str| plan(rules, "read_file", &json!({"path": path})).unwrap().ask;
        assert!(ask(&rules, "a.txt").is_none());
        assert!(ask(&rules, "sub/../a.txt").is_none());
        assert!(ask(&rules, "../other/secret").is_some());
        assert!(ask(&rules, "/etc/passwd").is_some());
        // A link out of the directory is judged by where it leads.
        std::os::unix::fs::symlink(place.0.join("other"), rules.cwd.join("link")).unwrap();
        let outside = ask(&rules, "link/secret").unwrap();
        let (grant, _) = outside.always.unwrap();
        assert_eq!(grant, Grant::Read(place.0.join("other")));
        rules.grants.push(grant);
        assert!(ask(&rules, "link/secret").is_none());
        assert!(ask(&rules, "/etc/passwd").is_some());
        // From the root nothing is free, and no answer opens it all.
        let root = Rules { cwd: "/".into(), grants: vec![Grant::Read("/".into())] };
        assert!(ask(&root, "etc/passwd").is_some());
        assert!(plan(&root, "write_file", &json!({"path": "/x", "content": ""})).unwrap().ask.unwrap().always.is_none());
    }

    #[test]
    fn reading_by_parts() {
        let (_place, rules) = Place::new();
        assert_eq!(go(&rules, "read_file", json!({"path": "a.txt"})).text, "1\tone\n2\ttwo\n3\tthree\n");
        let part = go(&rules, "read_file", json!({"path": "a.txt", "first_line": 2, "lines": 1}));
        assert_eq!(part.text, "2\ttwo\n[the file goes on; next line: 3]\n");
        let past = go(&rules, "read_file", json!({"path": "a.txt", "first_line": 9}));
        assert_eq!(past.text, "[the file has 3 lines]");
        fs::write(rules.cwd.join("long"), "ї".repeat(RESULT_MAX * 2)).unwrap();
        assert!(go(&rules, "read_file", json!({"path": "long"})).text.len() < RESULT_MAX + 100);
        fs::write(rules.cwd.join("bin"), b"\x7fELF\0\0").unwrap();
        assert!(go(&rules, "read_file", json!({"path": "bin"})).error);
    }

    #[test]
    fn writes_ask_and_do_what_was_shown() {
        let (_place, mut rules) = Place::new();
        let new = json!({"path": "deep/er/new.txt", "content": "x\n"});
        let asked = plan(&rules, "write_file", &new).unwrap();
        let ask = asked.ask.as_ref().unwrap();
        assert_eq!(ask.detail, [(Style::Ok, "+ x".into())]);
        assert!(!asked.run(&AtomicBool::new(false)).error);
        assert_eq!(fs::read_to_string(rules.cwd.join("deep/er/new.txt")).unwrap(), "x\n");

        rules.grants.push(Grant::Write(rules.cwd.clone()));
        let edit = json!({"path": "a.txt", "old": "two", "new": "2"});
        let planned = plan(&rules, "edit_file", &edit).unwrap();
        assert!(planned.ask.is_none());
        // Someone else writes between the question and the answer.
        fs::write(rules.cwd.join("a.txt"), "one\ntwo\nfour\n").unwrap();
        let late = planned.run(&AtomicBool::new(false));
        assert!(late.error && late.text.contains("changed since"), "{}", late.text);
        assert!(!go(&rules, "edit_file", edit).error);
        assert_eq!(fs::read_to_string(rules.cwd.join("a.txt")).unwrap(), "one\n2\nfour\n");
        assert!(plan(&rules, "write_file", &json!({"path": "../other/x", "content": ""})).unwrap().ask.is_some());
    }

    #[test]
    fn edits_that_do_not_fit() {
        let (_place, rules) = Place::new();
        let refused = |input| plan(&rules, "edit_file", &input).err().unwrap();
        assert!(refused(json!({"path": "a.txt", "old": "zero", "new": "1"})).contains("0 times"));
        assert!(refused(json!({"path": "a.txt", "old": "e", "new": "1"})).contains("3 times"));
        assert!(refused(json!({"path": "../other/secret", "old": "hid", "new": "1"})).contains("first"));
        assert!(refused(json!({"path": "none", "old": "a", "new": "1"})).contains("no such file"));
        assert!(refused(json!({"path": "a.txt", "old": "a", "new": "1", "more": 1})).contains("schema"));
        assert!(refused(json!({"path": "a.txt"})).contains("schema"));
    }

    #[test]
    fn search_stays_inside() {
        let (place, rules) = Place::new();
        std::os::unix::fs::symlink(place.0.join("other"), rules.cwd.join("link")).unwrap();
        fs::write(rules.cwd.join("sub/b.txt"), "two hidden\n").unwrap();
        let out = go(&rules, "search", json!({"text": "hidden", "path": "."})).text;
        assert!(out.contains("sub/b.txt:1: two hidden"), "{out}");
        assert!(!out.contains("secret"), "{out}");
        assert!(go(&rules, "list_dir", json!({"path": "."})).text.starts_with("a.txt  14 bytes\nlink (link)\nsub/"));
    }

    #[test]
    fn programs_run_with_their_words() {
        let (_place, mut rules) = Place::new();
        let odd = json!({"argv": ["printf", "%s|%s", "a b", "c\nrun rm"]});
        let planned = plan(&rules, "run", &odd).unwrap();
        let ask = planned.ask.as_ref().unwrap();
        assert!(ask.title.ends_with(r#"printf "%s|%s" "a b" "c\nrun rm""#), "{}", ask.title);
        rules.grants.push(ask.always.clone().unwrap().0);
        let done = planned.run(&AtomicBool::new(false));
        assert_eq!((done.text.as_str(), done.error), ("[exit code 0]\na b|c\nrun rm", false));
        assert!(plan(&rules, "run", &json!({"argv": ["printf", "x"]})).unwrap().ask.is_none());
        assert!(plan(&rules, "run", &json!({"argv": ["cat"]})).unwrap().ask.is_some());

        let big = "line\n".repeat(50_000);
        let echoed = go(&rules, "run", json!({"argv": ["cat"], "stdin": big, "cwd": "sub"}));
        assert!(echoed.text.contains("bytes left out") && echoed.text.len() < RESULT_MAX, "{}", echoed.brief);
        assert_eq!(echoed.tail.len(), 8);
        let failed = go(&rules, "run", json!({"argv": ["sh", "-c", "echo no >&2; exit 3"]}));
        assert!(failed.error && failed.text == "[exit code 3]\n\n[stderr]\nno\n", "{}", failed.text);
        assert!(plan(&rules, "run", &json!({"argv": ["no-such-program"]})).is_err());
    }

    #[test]
    fn programs_are_stopped() {
        let (_place, rules) = Place::new();
        let start = Instant::now();
        let late = go(&rules, "run", json!({"argv": ["sh", "-c", "echo hi; exec sleep 60"], "timeout_s": 1}));
        assert!(late.error && late.text.contains("past its time") && late.text.contains("hi"), "{}", late.text);
        let stop = AtomicBool::new(true);
        let stopped = plan(&rules, "run", &json!({"argv": ["sleep", "60"]})).unwrap().run(&stop);
        assert!(stopped.text.contains("stopped by the user"));
        // A grandchild that keeps the pipe does not keep us.
        let left = go(&rules, "run", json!({"argv": ["sh", "-c", "sleep 5 & echo done"]}));
        assert!(!left.error && left.text.contains("still runs"), "{}", left.text);
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
