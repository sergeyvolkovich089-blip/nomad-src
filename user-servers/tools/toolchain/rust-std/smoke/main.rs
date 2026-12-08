use std::cell::Cell;
use std::collections::HashMap;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

thread_local! {
    static STATE: Cell<u32> = const { Cell::new(7) };
}

fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("RUST-STD-SMOKE-FAIL")));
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
    let _ = std::env::args_os().collect::<Vec<_>>();
    println!("RUST-STD-SMOKE-OK");
}
