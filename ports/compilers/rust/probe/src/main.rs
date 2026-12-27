//! Rust and C++ in one program, as rustc and LLVM are: one runtime, one
//! heap, threads made by either side. Exit 64 is success. The end comes
//! from a thread that is not the main one: C++'s, or Rust's (`rust`).
use std::ffi::{c_char, c_int, c_void};

unsafe extern "C" {
    fn probe_ready() -> c_int;
    fn probe_call(n: c_int) -> c_int;
    fn probe_threads() -> c_int;
    fn probe_file(path: *const c_char) -> c_int;
    fn probe_text() -> *mut c_char;
    fn probe_exit(code: c_int);
    fn free(p: *mut c_void);
}

fn main() {
    nomad_c::open_window();
    // Constructors run before main, and C and Rust see the same arguments.
    assert_eq!(unsafe { probe_ready() }, 42);
    assert!(std::env::args().next().is_some());
    // An exception thrown and caught in C++, on Rust's threads too.
    assert_eq!(unsafe { probe_call(1) }, 1);
    let threads: Vec<_> = (0..8)
        .map(|n| {
            std::thread::Builder::new()
                .stack_size(8 << 20)
                .spawn(move || (0..200).all(|i| unsafe { probe_call(n * 1000 + i) } == n * 1000 + i))
                .unwrap()
        })
        .collect();
    // C++ makes threads at the same time: their stacks must not meet.
    assert_eq!(unsafe { probe_threads() }, 0);
    assert!(threads.into_iter().all(|t| t.join().unwrap()));
    // Memory of one side, freed by the other.
    for _ in 0..1000 {
        unsafe {
            let text = probe_text();
            assert_eq!(std::ffi::CStr::from_ptr(text), c"from C++");
            free(text.cast());
        }
    }
    // A file written by C++ and read by Rust.
    let path = std::env::temp_dir().join("rust-cxx-smoke");
    let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { probe_file(name.as_ptr()) }, 0);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "written by C++\n");
    std::fs::remove_file(&path).unwrap();
    println!("rust-cxx-smoke: RUST-CXX-OK");
    if std::env::args().nth(1).as_deref() == Some("rust") {
        std::thread::spawn(|| std::process::exit(64));
    } else {
        unsafe { probe_exit(64) };
    }
    std::thread::sleep(std::time::Duration::from_secs(20));
    println!("rust-cxx-smoke: still here");
}
