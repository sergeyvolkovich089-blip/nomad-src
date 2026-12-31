//! A library in Rust, with a `std` of its own: dl/main.rs and the C program
//! posix-root-smoke load it.
use std::cell::{Cell, RefCell};
use std::ffi::{CStr, c_char};
use std::sync::{Mutex, atomic::{AtomicI32, Ordering}};
use std::{fs, thread};

thread_local! {
    static VISITS: Cell<i32> = const { Cell::new(40) };
    static NAMES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// 41, 42, ... in every thread anew.
#[unsafe(no_mangle)]
pub extern "C" fn rustplug_visit() -> i32 {
    VISITS.set(VISITS.get() + 1);
    NAMES.with_borrow_mut(|names| {
        names.push(format!("visit {}", names.len() + 1));
        assert_eq!(names.last().unwrap(), &format!("visit {}", VISITS.get() - 40));
    });
    VISITS.get()
}

/// Threads that this library starts: they have their thread-locals too, and
/// what they leave there is dropped. 0 when all is well.
#[unsafe(no_mangle)]
pub extern "C" fn rustplug_threads() -> i32 {
    static DROPPED: AtomicI32 = AtomicI32::new(0);
    struct Mark;
    impl Drop for Mark {
        fn drop(&mut self) {
            DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
    thread_local!(static MARK: Mark = const { Mark });
    let total = Mutex::new(0);
    thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                MARK.with(|_| ());
                for _ in 0..1000 {
                    let word = vec![1u8; 100];
                    *total.lock().unwrap() += word.len();
                }
                assert_eq!(rustplug_visit(), 41);
            });
        }
    });
    if total.into_inner().unwrap() != 400_000 {
        return 1;
    }
    // The scope waits for the closures, not for the destructors.
    for _ in 0..200 {
        if DROPPED.load(Ordering::Relaxed) == 4 {
            return 0;
        }
        thread::sleep(std::time::Duration::from_millis(5));
    }
    2
}

/// How many bytes a file has, by reading it; -1: none.
///
/// # Safety
/// `path` ends with a 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustplug_read(path: *const c_char) -> i64 {
    let path = unsafe { CStr::from_ptr(path) }.to_str().unwrap();
    fs::read(path).map_or(-1, |bytes| bytes.len() as i64)
}

/// A block of the process's one heap.
#[unsafe(no_mangle)]
pub extern "C" fn rustplug_text() -> *mut String {
    Box::into_raw(Box::new("made in the library".to_string()))
}

#[unsafe(no_mangle)]
pub extern "C" fn rustplug_say() {
    println!("rustplug: said by the library");
}
