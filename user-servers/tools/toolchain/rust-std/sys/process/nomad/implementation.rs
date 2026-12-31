//! Nomad process PAL: native manager, inherited context, console stdio.
use super::{ChildPipe, Command, Stdio};
use crate::sys::pipe;
use nomad_rt::stdio::{self, Stream};
use crate::ffi::OsStr;
use crate::num::NonZero;
use crate::path::{Path, PathBuf};
use crate::process::StdioPipes;
use crate::{env, fmt, fs, io};
use nomad_rt::exec::{self, Error, wire as w};

pub(crate) fn error(e: Error) -> io::Error {
    use io::ErrorKind as K;
    let k = match e {
        Error::Unsupported => K::Unsupported,
        Error::Invalid | Error::Bounds => K::InvalidInput,
        Error::Busy => K::WouldBlock,
        Error::Fs(status) => return crate::sys::fs::nomad::error(status),
        Error::Pm(w::PM_E_NO_AUTHORITY | w::PM_E_SIGNATURE | w::PM_E_EXECD) => K::PermissionDenied,
        Error::Pm(w::PM_E_BAD_HANDLE | w::PM_E_BAD_MANIFEST) => K::InvalidData,
        Error::Resources { .. } | Error::Pm(w::PM_E_RESOURCES | w::PM_E_TABLE_FULL) => K::OutOfMemory,
        Error::Pm(w::PM_E_NO_TASK | w::PM_E_NO_SERVICE) => K::NotFound,
        Error::Pm(w::PM_E_ARGS) => K::InvalidInput,
        _ => K::Other,
    };
    io::Error::new(k, format!("Nomad process: {e:?}"))
}

/// Why a program was not started: what its manifest has to do with it, in words.
fn refused(e: Error) -> io::Error {
    let why = match e {
        Error::Pm(w::PM_E_BAD_HANDLE) => "it has no manifest",
        Error::Pm(w::PM_E_BAD_MANIFEST) => "its manifest is not valid",
        Error::Pm(w::PM_E_SIGNATURE) => "its manifest is not signed by a key this system trusts",
        Error::Pm(w::PM_E_NO_AUTHORITY) => "its manifest asks for rights that the user or the program starting it does not have",
        Error::Pm(w::PM_E_NO_SERVICE) => "its manifest asks for a service this system does not have",
        _ => return error(e),
    };
    io::Error::new(error(e).kind(), why)
}

fn absolute(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() { path.to_owned() } else { base.join(path) }
}

fn executable(program: &OsStr, cwd: &Path, path: Option<&OsStr>) -> io::Result<PathBuf> {
    let name = program.as_encoded_bytes();
    if name.is_empty() || name.contains(&0) { return Err(io::ErrorKind::InvalidInput.into()); }
    let check = |p: &Path| -> io::Result<PathBuf> {
        let p = fs::canonicalize(p)?;
        if !fs::metadata(&p)?.is_file() { return Err(io::ErrorKind::IsADirectory.into()); }
        Ok(p)
    };
    // Resolve executable paths in the parent's cwd. Command::current_dir
    // sets the child's initial cwd, not the executable search base.
    if name.contains(&b'/') { return check(&absolute(cwd, Path::new(program))); }
    let mut last = io::ErrorKind::NotFound.into();
    for dir in env::split_paths(path.unwrap_or(OsStr::new("/system/bin:/bin"))) {
        match check(&absolute(cwd, &dir).join(program)) {
            Ok(p) => return Ok(p),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) if matches!(e.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::NotADirectory | io::ErrorKind::IsADirectory) => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

// Stream assignment is separate from the pipe's ownership. Keep the
// child's endpoints alive in the parent until srv-exec accepts the launch.
fn stream(spec: &Stdio, slot: usize) -> io::Result<(Stream, Option<ChildPipe>)> {
    let child = match spec {
        Stdio::Inherit => stdio::get(slot),
        Stdio::Null => Stream::Null,
        Stdio::ParentStdout => stdio::get(1),
        Stdio::ParentStderr => stdio::get(2),
        Stdio::Pipe(p) => Stream::Pipe(p.0.clone()),
        Stdio::MakePipe => {
            let (r, w) = pipe::pipe()?;
            return if slot == 0 { Ok((Stream::Pipe(r.0), Some(w))) }
                else { Ok((Stream::Pipe(w.0), Some(r))) };
        }
        Stdio::InheritFile(_) => return Err(io::ErrorKind::Unsupported.into()),
    };
    if let Stream::Pipe(p) = &child {
        if p.is_reader() != (slot == 0) { return Err(io::ErrorKind::InvalidInput.into()); }
    }
    Ok((child, None))
}

pub(super) fn spawn(c: &mut Command, default: Stdio, needs_stdin: bool) -> io::Result<(Process, StdioPipes)> {
    let parent_cwd = env::current_dir()?;
    let cwd = match c.cwd.as_ref() {
        Some(dir) => {
            if dir.is_empty() { return Err(io::ErrorKind::InvalidInput.into()); }
            fs::canonicalize(absolute(&parent_cwd, Path::new(dir)))?
        }
        None => parent_cwd.clone(),
    };
    if !fs::metadata(&cwd)?.is_dir() { return Err(io::ErrorKind::NotADirectory.into()); }
    let vars = c.env.capture();
    let image = executable(&c.program, &parent_cwd, vars.get(OsStr::new("PATH")).map(|v| v.as_os_str()))?;
    let image = image.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    let mut sidecar = image.to_owned();
    sidecar.push_str(".mf");
    let args: Vec<_> = c.args.iter().map(|v| v.as_encoded_bytes()).collect();
    let mut rows = Vec::new();
    for (k, v) in vars {
        let key = k.as_encoded_bytes();
        let value = v.as_encoded_bytes();
        if key.is_empty() || key.contains(&b'=') || key.contains(&0) || value.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut row = key.to_vec();
        row.push(b'=');
        row.extend_from_slice(value);
        rows.push(row);
    }
    let env: Vec<_> = rows.iter().map(|r| r.as_slice()).collect();
    let (input, stdin) = stream(c.stdin.as_ref().unwrap_or(if needs_stdin { &default } else { &Stdio::Null }), 0)?;
    let (output, stdout) = stream(c.stdout.as_ref().unwrap_or(&default), 1)?;
    let (errors, stderr) = stream(c.stderr.as_ref().unwrap_or(&default), 2)?;
    let pid = exec::spawn_with_stdio(image, Some(&sidecar), &args, &env,
        cwd.to_str().ok_or(io::ErrorKind::InvalidInput)?,
        [input.spec(0), output.spec(1), errors.spec(2)]).map_err(refused)?;
    drop((input, output, errors));
    Ok((Process { pid, status: None }, StdioPipes { stdin, stdout, stderr }))
}

pub(super) fn read_output(out: ChildPipe, stdout: &mut Vec<u8>, err: ChildPipe, stderr: &mut Vec<u8>) -> io::Result<()> {
    crate::thread::scope(|scope| {
        // Drain separately: a child may fill stderr before writing stdout.
        let reader = crate::thread::Builder::new().spawn_scoped(scope, move || err.read_to_end(stderr))?;
        let result = out.read_to_end(stdout);
        drop(out);
        let other = reader.join().map_err(|_| io::Error::other("stderr reader failed"))?;
        result?;
        other?;
        Ok(())
    })
}
pub(super) fn output(c: &mut Command) -> io::Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let (mut process, pipes) = spawn(c, Stdio::MakePipe, false)?;
    drop(pipes.stdin);
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    match (pipes.stdout, pipes.stderr) {
        (Some(out), Some(err)) => read_output(out, &mut stdout, err, &mut stderr)?,
        (Some(out), None) => { out.read_to_end(&mut stdout)?; }
        (None, Some(err)) => { err.read_to_end(&mut stderr)?; }
        (None, None) => {}
    }
    Ok((process.wait()?, stdout, stderr))
}

pub struct Process { pid: u32, status: Option<ExitStatus> }
impl Process {
    pub fn id(&self) -> u32 { self.pid }
    pub fn kill(&mut self) -> io::Result<()> {
        if self.status.is_some() { return Ok(()); }
        exec::kill(self.pid).map_err(error)
    }
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.status { return Ok(status); }
        let status = ExitStatus(exec::wait(self.pid).map_err(error)?);
        self.status = Some(status);
        Ok(status)
    }
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.status { return Ok(Some(status)); }
        self.status = exec::try_wait(self.pid).map_err(error)?.map(ExitStatus);
        Ok(self.status)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitStatus(u64);
impl Default for ExitStatus {
    fn default() -> Self { Self(w::PM_DEATH_EXIT) }
}
impl ExitStatus {
    pub fn code(&self) -> Option<i32> {
        if self.0 & !w::PM_DEATH_MASK == w::PM_DEATH_EXIT {
            i32::try_from(self.0 & w::PM_DEATH_MASK).ok()
        } else { None }
    }
    pub fn exit_ok(&self) -> Result<(), ExitStatusError> {
        if self.code() == Some(0) { Ok(()) } else { Err(ExitStatusError(*self)) }
    }
}
impl fmt::Display for ExitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(code) = self.code() { write!(f, "exit code: {code}") }
        else if self.0 & w::PM_DEATH_KILL != 0 { f.write_str("terminated") }
        else { write!(f, "process fault: {:#x}", self.0 & w::PM_DEATH_MASK) }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitStatusError(ExitStatus);
impl ExitStatusError {
    pub fn code(self) -> Option<NonZero<i32>> { self.0.code().and_then(NonZero::new) }
}
impl From<ExitStatusError> for ExitStatus {
    fn from(e: ExitStatusError) -> Self { e.0 }
}
