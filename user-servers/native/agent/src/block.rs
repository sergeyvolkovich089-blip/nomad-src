//! Runs the SDK's futures on the main thread. The SDK needs no runtime,
//! only wakers and a timer: threads of transport.rs and ui.rs wake this
//! one, and [`Timer`] keeps its deadlines here.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use anthropic::transport::AsyncSleep;

thread_local! {
    static TIMERS: RefCell<BTreeMap<(Instant, u64), Waker>> = const { RefCell::new(BTreeMap::new()) };
}

struct Unpark {
    thread: Thread,
    woken: AtomicBool,
}

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.woken.store(true, Ordering::Release);
        self.thread.unpark();
    }
}

pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let unpark = Arc::new(Unpark { thread: thread::current(), woken: AtomicBool::new(true) });
    let waker = Waker::from(unpark.clone());
    let mut cx = Context::from_waker(&waker);
    loop {
        if unpark.woken.swap(false, Ordering::AcqRel)
            && let Poll::Ready(out) = future.as_mut().poll(&mut cx)
        {
            return out;
        }
        let now = Instant::now();
        let next = TIMERS.with_borrow_mut(|timers| {
            while let Some(first) = timers.first_entry()
                && first.key().0 <= now
            {
                first.remove().wake();
            }
            timers.first_key_value().map(|((at, _), _)| *at - now)
        });
        if !unpark.woken.load(Ordering::Acquire) {
            match next {
                Some(wait) => thread::park_timeout(wait),
                None => thread::park(),
            }
        }
    }
}

/// The SDK's clock for timeouts and retries.
pub struct Timer;

impl AsyncSleep for Timer {
    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        // A time past what the clock can tell never comes.
        Sleep(Instant::now().checked_add(duration).map(|at| (at, NEXT.fetch_add(1, Ordering::Relaxed))))
    }
}

struct Sleep(Option<(Instant, u64)>);

impl Future for Sleep {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let Some(key) = self.0 else { return Poll::Pending };
        if Instant::now() >= key.0 {
            return Poll::Ready(());
        }
        TIMERS.with_borrow_mut(|timers| timers.insert(key, cx.waker().clone()));
        Poll::Pending
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        if let Some(key) = &self.0 {
            TIMERS.with_borrow_mut(|timers| timers.remove(key));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_channel::oneshot;
    use futures_util::future::{Either, select};

    #[test]
    fn a_timer_and_a_thread_race() {
        let (tx, rx) = oneshot::channel();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            tx.send(7).unwrap();
        });
        let long = Box::pin(Timer.sleep(Duration::from_secs(60)));
        assert!(matches!(block_on(select(long, rx)), Either::Right((Ok(7), _))));
        // The loser's deadline went with it.
        assert!(TIMERS.with_borrow(BTreeMap::is_empty));

        let (_tx, rx) = oneshot::channel::<()>();
        let start = Instant::now();
        let short = pin!(Timer.sleep(Duration::from_millis(30)));
        assert!(matches!(block_on(select(short, rx)), Either::Left(_)));
        assert!(start.elapsed() >= Duration::from_millis(30));
        block_on(Timer.sleep(Duration::ZERO));
    }
}
