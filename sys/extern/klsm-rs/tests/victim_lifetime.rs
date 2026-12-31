//! Check: victim slots are REUSED after handle drop, so the registry limit
//! applies to *concurrently live* handles, not to the number of handles ever
//! created.  (Before the fix, victim_count only grew and handle #129
//! panicked even with a single live handle at a time.)
use klsm::{Handle, Klsm};

// The EBR participant registry is process-global: the limit-enforcement
// test below deliberately occupies ALL slots, which would starve the
// reuse test's registrations if the two ran concurrently in this process.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn victim_slots_are_reused() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let q = Klsm::new(8);
    // Far more sequential create/drop cycles than MAX_PARTICIPANTS.
    for i in 0..1000u64 {
        let mut h = Handle::new(&q);
        h.insert(i);
        assert_eq!(h.delete_min(), Some(i));
        drop(h);
    }
}

#[test]
#[should_panic(expected = "too many concurrent")]
fn concurrent_handle_limit_still_enforced() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // The registry still bounds SIMULTANEOUSLY live handles (the panic may
    // come from either the EBR participant registry or the victim registry,
    // both capped at MAX_PARTICIPANTS).
    let q = Klsm::new(8);
    let live: Vec<Handle<'_>> = (0..129).map(|_| Handle::new(&q)).collect();
    drop(live);
}
