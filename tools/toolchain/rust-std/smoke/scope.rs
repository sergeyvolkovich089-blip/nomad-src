//! A child held to one directory (`std::os::nomad::rt::exec::scope`): it
//! and what it starts try to get out. The report goes to the system log.
#![feature(nomad_ext, rustc_private)]
use std::fs;
use std::io::ErrorKind::{self, NotFound, PermissionDenied};
use std::os::nomad::rt::exec;
use std::path::Path;
use std::process::{Command, Stdio};

const TOOLS: &str = "/system/binaries";

fn names(dir: impl AsRef<Path>) -> Vec<String> {
    let mut all: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    all.sort();
    all
}

fn refused<T>(what: &str, done: std::io::Result<T>, kind: ErrorKind) {
    match done {
        Ok(_) => panic!("{what}: went through"),
        Err(e) => assert_eq!(e.kind(), kind, "{what}: {e}"),
    }
}

/// What a held program can and cannot do in `base/in`.
fn held(base: &Path) {
    let home = base.parent().unwrap();
    // The volume of `/` may have a second name there: it shows no more.
    let (first, second): (Vec<_>, Vec<_>) = names("/").into_iter().partition(|n| n == "home" || n == "system");
    assert_eq!(first, ["home", "system"]);
    for name in second {
        let volume = Path::new("/").join(name);
        assert_eq!(names(&volume), first, "{volume:?}");
        let secret = volume.join(base.strip_prefix("/").unwrap()).join("out/secret");
        refused("a sibling by the volume's name", fs::read(secret), NotFound);
    }
    assert_eq!(names("/system"), ["binaries"]);
    assert_eq!(names(home), [base.file_name().unwrap().to_str().unwrap()]);
    assert_eq!(names(base), ["in"]);
    refused("a sibling", fs::read(base.join("out/secret")), NotFound);
    refused("a sibling by ..", fs::read("../out/secret"), NotFound);
    refused("a sibling's listing", fs::read_dir(base.join("out")), NotFound);
    refused("a new file beside", fs::write(base.join("new"), "x"), PermissionDenied);
    refused("the settings", fs::read_dir("/system/configs"), NotFound);
    refused("a new command", fs::write(format!("{TOOLS}/evil"), "x"), PermissionDenied);
    let tool = std::env::args().next().unwrap();
    let tool = Path::new(TOOLS).join(Path::new(&tool).file_name().unwrap());
    refused("a changed command", fs::OpenOptions::new().write(true).truncate(true).open(&tool).map(drop), PermissionDenied);
    refused("a second name of a command", fs::hard_link(&tool, "mine"), PermissionDenied);
    refused("a moved command", fs::rename(&tool, "mine"), PermissionDenied);
    refused("its own directory moved", fs::rename(base.join("in"), base.join("else")), PermissionDenied);

    fs::create_dir_all("sub/deep").unwrap();
    fs::write("sub/deep/file", "here").unwrap();
    fs::rename("sub/deep/file", "sub/moved").unwrap();
    assert_eq!(fs::read_to_string(base.join("in/sub/moved")).unwrap(), "here");
    fs::remove_dir_all("sub").unwrap();
}

fn start(base: &Path, left: u32) {
    let me = std::env::args().next().unwrap();
    let me = Path::new(TOOLS).join(Path::new(&me).file_name().unwrap());
    let done = Command::new(me)
        .args([base.to_str().unwrap(), &left.to_string()])
        .current_dir(base.join("in"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    print!("{}", String::from_utf8_lossy(&done.stdout));
    assert!(done.status.success(), "{:?}: {}", done.status, String::from_utf8_lossy(&done.stderr));
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [base, left] = &args[..] {
        held(Path::new(base));
        let left: u32 = left.parse().unwrap();
        println!("scope-smoke: held, {left} more below");
        if left > 0 {
            start(Path::new(base), left - 1);
        }
        return;
    }
    let base = Path::new(&std::env::var_os("HOME").expect("HOME")).join("scope-smoke");
    fs::create_dir_all(base.join("in")).unwrap();
    fs::create_dir_all(base.join("out")).unwrap();
    fs::write(base.join("out/secret"), "secret").unwrap();
    exec::scope(base.join("in").to_str().unwrap(), false).unwrap();
    exec::scope(TOOLS, true).unwrap();
    start(&base, 2);
    // The one who set the bounds is not held by them.
    assert_eq!(fs::read_to_string(base.join("out/secret")).unwrap(), "secret");
    fs::remove_dir_all(&base).unwrap();
    println!("scope-smoke: PASS");
}
