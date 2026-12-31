//! A static Rust program loads a library in Rust and one in C through the
//! `libloading` crate. smoke-auth starts it (profile `a`).
use libloading::{Library, Symbol};
use std::ffi::c_char;
use std::{fs, thread};

const PLUG: &str = "/system/lib/plug/librustplug.so";
const FILE: &str = "/home/posix-root-smoke.txt";

fn main() {
    // A thread from before the loader was there.
    let (go, wait) = std::sync::mpsc::channel::<usize>();
    let early = thread::spawn(move || {
        let visit: extern "C" fn() -> i32 = unsafe { std::mem::transmute(wait.recv().unwrap()) };
        (visit(), visit())
    });

    let refused = |path: &str| match unsafe { Library::new(path) } {
        Ok(_) => panic!("{path} was loaded"),
        Err(e) => println!("rust-dl: {path}: {e}"),
    };
    refused("/home/posix-root-smoke.txt");
    refused("/system/lib/plug/missing.so");

    let lib = unsafe { Library::new(PLUG) }.unwrap();
    let again = unsafe { Library::new("librustplug.so") }.unwrap();
    unsafe {
        let visit: Symbol<extern "C" fn() -> i32> = lib.get("rustplug_visit").unwrap();
        assert_eq!((visit(), visit()), (41, 42));
        let same: Symbol<extern "C" fn() -> i32> = again.get("rustplug_visit").unwrap();
        assert_eq!(same(), 43, "one library, not two");
        go.send(*visit as usize).unwrap();
        assert_eq!(early.join().unwrap(), (41, 42), "a thread of its own, older than the library");
        assert!(lib.get::<extern "C" fn()>("rustplug_missing").is_err());

        let threads: Symbol<extern "C" fn() -> i32> = lib.get("rustplug_threads").unwrap();
        assert_eq!(threads(), 0);

        // One heap: made there, dropped here.
        let text: Symbol<extern "C" fn() -> *mut String> = lib.get("rustplug_text").unwrap();
        assert_eq!(*Box::from_raw(text()), "made in the library");

        // One session of the file server, used from both sides at once.
        let read: Symbol<unsafe extern "C" fn(*const c_char) -> i64> = lib.get("rustplug_read").unwrap();
        let size = fs::read(FILE).unwrap().len() as i64;
        thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| (0..50).for_each(|_| assert_eq!(read(c"/home/posix-root-smoke.txt".as_ptr()), size)));
                s.spawn(|| (0..50).for_each(|_| assert_eq!(fs::read(FILE).unwrap().len() as i64, size)));
            }
        });

        lib.get::<extern "C" fn()>("rustplug_say").unwrap()();
        assert_eq!(visit(), 44, "nobody touched the main thread's");
    }
    println!("RUST-DL-SMOKE-OK");
}
