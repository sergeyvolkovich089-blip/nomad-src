//! The server's lock among threads. A process of its own: being threaded is
//! the whole process's state, and the lock's other tests need it off.

use std::sync::Arc;

use srv_fs::sync::{Lock, set_threaded};

#[test]
fn many_threads_share_a_lock() {
    set_threaded();
    let lock = Arc::new(Lock::new(0u64));
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let lock = lock.clone();
            std::thread::spawn(move || (0..5000).for_each(|_| *lock.lock() += 1))
        })
        .collect();
    threads.into_iter().for_each(|t| t.join().unwrap());
    assert_eq!(*lock.lock(), 20_000);
}
