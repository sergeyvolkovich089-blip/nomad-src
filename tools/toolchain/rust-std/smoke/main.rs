use std::cell::Cell;
use std::collections::HashMap;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

thread_local! {
    static STATE: Cell<u32> = const { Cell::new(7) };
}

fn files() -> std::io::Result<()> {
    use std::fs::{self, File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    let root = if std::env::var_os("NOMAD_SMOKE_CONTEXT").is_some() { "/tmp/rust-std-birth-smoke" } else { "/tmp/rust-std-smoke" };
    println!("RUST-STD-FS-BEGIN");
    fs::create_dir_all(format!("{root}/sub"))?;
    // The root, a volume, a folder of the system.
    for there in ["/", "/tmp", "/system"] {
        assert_eq!(fs::create_dir(there).unwrap_err().kind(), std::io::ErrorKind::AlreadyExists, "{there}");
        fs::create_dir_all(there)?;
    }
    println!("RUST-STD-FS-MKDIR-OK");
    let path = format!("{root}/sub/file");
    let copy = format!("{root}/copy");
    let moved = format!("{root}/moved");
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)?;
    let input: Vec<u8> = (0..10000).map(|i| (i % 251) as u8).collect();
    println!("RUST-STD-FS-OPEN-OK");
    f.write_all(&input)?;
    println!("RUST-STD-FS-WRITE-OK");
    f.sync_all()?;
    f.seek(SeekFrom::Start(0))?;
    let mut duplicate = f.try_clone()?;
    let mut prefix = [0u8; 23];
    duplicate.read_exact(&mut prefix)?;
    assert_eq!(&prefix, &input[..23]);
    assert_eq!(f.stream_position()?, 23);
    let mut output = Vec::new();
    f.read_to_end(&mut output)?;
    assert_eq!(output, input[23..]);
    f.set_len(5000)?;
    assert_eq!(f.metadata()?.len(), 5000);
    drop(duplicate);
    drop(f);
    // A lock is the open file's: it keeps out another one here too.
    let (one, two) = (File::open(&path)?, File::open(&path)?);
    one.lock()?;
    assert!(matches!(two.try_lock_shared(), Err(fs::TryLockError::WouldBlock)));
    let holder = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        drop(one);
    });
    two.lock()?;
    two.unlock()?;
    holder.join().unwrap();
    File::open(&path)?.try_lock_shared()?;
    drop(two);
    OpenOptions::new()
        .append(true)
        .open(&path)?
        .write_all(b"tail")?;
    assert_eq!(fs::read(&path)?[5000..], *b"tail");
    assert_eq!(fs::copy(&path, &copy)?, 5004);
    fs::rename(&copy, &moved)?;
    assert_eq!(File::open(&moved)?.metadata()?.len(), 5004);
    assert_eq!(
        fs::canonicalize(format!("{root}/sub/../moved"))?.to_str(),
        Some(moved.as_str())
    );
    assert_eq!(fs::read_dir(root)?.count(), 2);
    assert!(std::path::Path::new(&moved).is_absolute());
    assert!(std::path::Path::new("sub/file").is_relative());
    let cwd = std::env::current_dir()?;
    std::env::set_current_dir(format!("{root}/sub"))?;
    assert_eq!(std::env::current_dir()?, std::path::PathBuf::from(format!("{root}/sub")));
    assert_eq!(fs::read("file")?.len(), 5004);
    assert_eq!(fs::read("../moved")?.len(), 5004);
    fs::write("relative", b"relative")?;
    assert_eq!(fs::read(format!("{root}/sub/relative"))?, b"relative");
    assert!(std::env::set_current_dir("file").is_err());
    assert_eq!(std::env::current_dir()?, std::path::PathBuf::from(format!("{root}/sub")));
    let mut entries = fs::read_dir(".")?;
    std::env::set_current_dir(cwd)?;
    let entry = entries.next().unwrap()?;
    assert!(entry.metadata()?.is_file());
    drop(entries);
    println!("RUST-STD-CWD-OK");
    assert!(!fs::exists(&copy)?);
    fs::remove_dir_all(root)?;
    assert!(!fs::exists(root)?);
    Ok(())
}

fn native_child(mode: &str) -> ! {
    assert!(std::process::id() >= 0x1000);
    match mode {
        "native-child" => {
            assert_eq!(std::env::current_dir().unwrap(), std::path::PathBuf::from("/tmp"));
            assert_eq!(std::env::var("NOMAD_SMOKE_CONTEXT").as_deref(), Ok("from-launcher"));
            assert_eq!(std::env::var("NATIVE_CHILD").as_deref(), Ok("yes"));
            assert!(std::env::var_os("EMPTY").is_none());
            assert_eq!(std::env::var_os("RAW").unwrap().as_encoded_bytes(), b"\xff");
            assert_eq!(std::env::args_os().nth(2).unwrap(), "argument");
            println!("RUST-NATIVE-CHILD-OK");
            std::process::exit(37);
        }
        "native-clear" => {
            assert_eq!(std::env::vars_os().count(), 1);
            assert_eq!(std::env::var("ONLY").as_deref(), Ok("value"));
            assert_eq!(std::env::current_dir().unwrap(), std::path::PathBuf::from("/system"));
            std::process::exit(0);
        }
        "native-pipe-output" => {
            use std::io::Write;
            std::io::stderr().write_all(&vec![0xd3; 96 * 1024]).unwrap();
            std::io::stderr().flush().unwrap();
            std::io::stdout().write_all(&vec![0x42; 96 * 1024]).unwrap();
            std::io::stdout().flush().unwrap();
            std::process::exit(0);
        }
        "native-pipe-echo" => {
            use std::io::{Read, Write};
            let mut data = Vec::new();
            std::io::stdin().read_to_end(&mut data).unwrap();
            std::io::stdout().write_all(&data).unwrap();
            std::io::stdout().flush().unwrap();
            std::process::exit(0);
        }
        "native-pipe-merge" => {
            println!("pipe-out");
            eprintln!("pipe-err");
            std::process::exit(0);
        }
        "native-end" => std::process::exit(0),
        "native-sleep" => {
            std::thread::sleep(Duration::from_secs(30));
            std::process::exit(99);
        }
        _ => unreachable!(),
    }
}

fn pipe_smoke(exe: &str) -> std::io::Result<()> {
    use std::io::{self, Read, Write};
    use std::process::{Command, Stdio};
    let (mut reader, writer) = io::pipe()?;
    let mut clone = writer.try_clone()?;
    drop(writer);
    let expected: Vec<u8> = (0..96 * 1024).map(|i| (i % 251) as u8).collect();
    let sent = expected.clone();
    let t = std::thread::spawn(move || clone.write_all(&sent));
    let mut data = Vec::new();
    reader.read_to_end(&mut data)?;
    t.join().unwrap()?;
    assert_eq!(data, expected);
    drop(reader);
    let (reader, mut writer) = io::pipe()?;
    drop(reader);
    assert_eq!(writer.write(b"x").unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    drop(writer);
    for _ in 0..35 { drop(io::pipe()?); }
    println!("RUST-NATIVE-PIPE-LOCAL-OK");
    let output = Command::new(exe).arg("native-pipe-output").output()?;
    assert!(output.status.success(), "capture exit: {}", output.status);
    assert_eq!(output.stdout, vec![0x42; 96 * 1024]);
    assert_eq!(output.stderr, vec![0xd3; 96 * 1024]);
    println!("RUST-NATIVE-PIPE-CAPTURE-OK");
    let mut child = Command::new(exe).arg("native-pipe-echo")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    child.stdin.take().unwrap().write_all(&expected)?;
    let out = child.wait_with_output()?;
    assert!(out.status.success());
    assert_eq!(out.stdout, expected);
    assert!(out.stderr.is_empty());
    println!("RUST-NATIVE-PIPE-ECHO-OK");
    let (mut reader, writer) = io::pipe()?;
    let mut cmd = Command::new(exe);
    cmd.arg("native-pipe-merge").stdout(Stdio::from(writer.try_clone()?)).stderr(Stdio::from(writer));
    let mut child = cmd.spawn()?;
    drop(cmd);
    data.clear();
    reader.read_to_end(&mut data)?;
    assert!(child.wait()?.success());
    assert!(data.windows(8).any(|v| v == b"pipe-out"));
    assert!(data.windows(8).any(|v| v == b"pipe-err"));
    println!("RUST-NATIVE-PIPE-MERGE-OK");
    drop(reader);
    let mut child = Command::new(exe).arg("native-sleep").stdout(Stdio::piped()).spawn()?;
    child.kill()?;
    assert_eq!(child.stdout.take().unwrap().read(&mut [0; 1])?, 0);
    assert!(!child.wait()?.success());
    println!("RUST-NATIVE-PIPE-KILL-OK");
    let out = Command::new("/system/bin/cxx-shared-smoke").arg("pipe-child").output()?;
    assert!(out.status.success(), "C++ child exit: {}", out.status);
    assert!(out.stdout.windows(b"CXX-NATIVE-PIPE-OUT".len()).any(|v| v == b"CXX-NATIVE-PIPE-OUT"));
    assert!(out.stderr.windows(b"CXX-NATIVE-PIPE-ERR".len()).any(|v| v == b"CXX-NATIVE-PIPE-ERR"));
    println!("CXX-NATIVE-PIPE-CAPTURE-OK");
    println!("RUST-NATIVE-PIPE-OK");
    Ok(())
}

/// Programs that end at once, started while every processor is busy: they are
/// often gone before their parent reads the answer to the launch, and the
/// answer comes without the reference to them. It must still be an answer.
fn busy_launches(exe: &str) -> std::io::Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    let stop = AtomicBool::new(false);
    std::thread::scope(|threads| {
        for _ in 0..8 {
            threads.spawn(|| while !stop.load(Relaxed) { std::hint::spin_loop() });
        }
        let started = (0..100).try_for_each(|_| {
            let status = std::process::Command::new(exe).arg("native-end").status()?;
            if status.success() { Ok(()) } else { Err(std::io::Error::other(status.to_string())) }
        });
        stop.store(true, Relaxed);
        started
    })?;
    println!("RUST-NATIVE-BUSY-LAUNCH-OK");
    Ok(())
}

fn process_smoke() -> std::io::Result<()> {
    use std::process::Command;
    let exe = "/system/bin/rust-std-smoke";
    assert_eq!(Command::new("/tmp/nomad-no-such-program").spawn().unwrap_err().kind(), std::io::ErrorKind::NotFound);
    // One argument over the whole of what a program is started with (64 KiB).
    assert_eq!(Command::new(exe).arg("x".repeat(65 * 1024)).spawn().unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    let mut child = Command::new("rust-std-smoke")
        .arg("native-child").arg("argument")
        .env("PATH", "/system/bin").env("NATIVE_CHILD", "yes").env_remove("EMPTY")
        .spawn()?;
    assert_ne!(child.id(), std::process::id());
    let status = child.wait()?;
    assert_eq!(status.code(), Some(37));
    assert!(!status.success());
    assert_eq!(child.try_wait()?, Some(status));
    child.kill()?;
    assert!(Command::new(exe).arg("native-clear").env_clear().env("ONLY", "value")
        .current_dir("/system").status()?.success());
    let mut child = Command::new(exe).arg("native-sleep").spawn()?;
    assert!(child.try_wait()?.is_none());
    child.kill()?;
    let status = child.wait()?;
    assert_eq!(status.code(), None);
    assert!(!status.success());
    assert_eq!(child.wait()?, status);
    println!("RUST-NATIVE-PROCESS-OK");
    pipe_smoke(exe)?;
    busy_launches(exe)?;
    Ok(())
}

fn main() {
    std::panic::set_hook(Box::new(|info| eprintln!("RUST-STD-SMOKE-FAIL: {info}")));
    if let Some(mode) = std::env::args().nth(1) {
        if mode.starts_with("native-") { native_child(&mode); }
    }
    let start = Instant::now();
    let data: HashMap<_, _> = (0..64).map(|n| (format!("key-{n}"), n)).collect();
    STATE.set(STATE.get() + data["key-42"]);
    assert_eq!(STATE.get(), 49);
    assert!(Instant::now() >= start);
    assert_eq!(
        UNIX_EPOCH
            .checked_sub(Duration::from_secs(1))
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap_err()
            .duration(),
        Duration::from_secs(1)
    );
    let mutex = Mutex::new(());
    let (_guard, timeout) = Condvar::new()
        .wait_timeout(mutex.lock().unwrap(), Duration::from_millis(5))
        .unwrap();
    assert!(timeout.timed_out());
    drop(_guard);
    let handles: Vec<_> = (0..4)
        .map(|i| {
            std::thread::spawn(move || {
                assert_eq!(STATE.get(), 7);
                STATE.set(i);
                std::thread::sleep(Duration::from_millis(2));
                STATE.get()
            })
        })
        .collect();
    for (i, handle) in handles.into_iter().enumerate() {
        assert_eq!(handle.join().unwrap(), i as u32);
    }
    assert_eq!(STATE.get(), 49);
    assert!(std::thread::available_parallelism().unwrap().get() >= 1);
    let args = std::env::args_os().collect::<Vec<_>>();
    if args.len() > 1 {
        assert_eq!(args[1], "birth-test");
        assert_eq!(std::env::var("NOMAD_SMOKE_CONTEXT").as_deref(), Ok("from-launcher"));
        assert_eq!(std::env::var("EMPTY").as_deref(), Ok(""));
        assert_eq!(std::env::var_os("RAW").unwrap().as_encoded_bytes(), b"\xff");
        assert_eq!(std::env::current_dir().unwrap(), std::path::PathBuf::from("/tmp"));
        println!("RUST-STD-BIRTH-OK");
    }
    let snapshot = std::env::vars_os().collect::<Vec<_>>();
    unsafe { std::env::set_var("TEST_NATIVE_ENV", "value"); }
    assert_eq!(std::env::var("TEST_NATIVE_ENV").as_deref(), Ok("value"));
    assert!(!snapshot.iter().any(|(k, _)| k == "TEST_NATIVE_ENV"));
    unsafe { std::env::set_var("TEST_NATIVE_ENV", "new"); }
    assert_eq!(std::env::var("TEST_NATIVE_ENV").as_deref(), Ok("new"));
    unsafe { std::env::remove_var("TEST_NATIVE_ENV"); }
    assert!(std::env::var_os("TEST_NATIVE_ENV").is_none());
    assert_eq!(std::env::temp_dir(), std::path::PathBuf::from("/tmp"));
    assert_eq!(std::env::join_paths(["/tmp", "/system"]).unwrap(), "/tmp:/system");
    println!("RUST-STD-ENV-OK");
    println!("RUST-STD-THREADS-OK");
    if let Err(e) = files() {
        eprintln!("RUST-STD-FS-FAIL: {e}");
        panic!("filesystem");
    }
    println!("RUST-STD-FS-OK");
    if args.len() > 1 {
        if let Err(e) = process_smoke() {
            eprintln!("RUST-NATIVE-PROCESS-FAIL: {e}");
            panic!("native process");
        }
    }
    println!("RUST-STD-SMOKE-OK");
}
