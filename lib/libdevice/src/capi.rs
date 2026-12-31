//! The C ABI: the seam libc's OS layer (llvm-libc's `write`/`read` on a
//! device fd, `fopen("/dev/…")`) calls. Stream objects only, today: the
//! byte plane is what C's file model speaks.
//!
//! ```c
//! int     nomad_device_init(uint64_t dev_door, uint64_t pool, uint64_t as_cap,
//!                           uint64_t va_base, uint64_t va_len);
//! int     nomad_device_open(const char *name, size_t len);   /* >= 0: handle */
//! ssize_t nomad_device_read(int h, void *buf, size_t len);   /* >= 0: bytes  */
//! ssize_t nomad_device_write(int h, const void *buf, size_t len);
//! int     nomad_device_flush(int h);
//! ```
//!
//! Negative returns are `-(status)`: the protocol's own code, or 1000 +
//! a transport word. Single-threaded by construction (one table, no
//! locks): the first libc client is a single-threaded process.

use crate::real::{self, Env, PageBuffer, SessionChannel};
use crate::stream::Stream;
use crate::{Catalog, Error};
use core::cell::UnsafeCell;

const MAX_OPEN: usize = 16;

struct State {
    env: Option<Env>,
    catalog: Option<Catalog<SessionChannel>>,
    open: [Option<Stream<SessionChannel, PageBuffer>>; MAX_OPEN],
}

struct Cell(UnsafeCell<State>);
// SAFETY: single-threaded by construction (see the module docs).
unsafe impl Sync for Cell {}

static STATE: Cell = Cell(UnsafeCell::new(State {
    env: None,
    catalog: None,
    open: [const { None }; MAX_OPEN],
}));

fn state() -> &'static mut State {
    // SAFETY: see `Cell`.
    unsafe { &mut *STATE.0.get() }
}

fn code(e: Error) -> isize {
    match e {
        Error::Status(s) => -(s as isize),
        Error::Transport(t) => -(1000 + (t & 0xFFFF) as isize),
        Error::Protocol => -2000,
        Error::NoMemory => -2001,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn nomad_device_init(dev_door: u64, pool: u64, as_cap: u64, va_base: u64, va_len: u64) -> i32 {
    let st = state();
    let mut env = Env::new(pool, as_cap, va_base, va_len);
    match real::catalog(&mut env, dev_door) {
        Ok(cat) => {
            st.env = Some(env);
            st.catalog = Some(cat);
            0
        }
        Err(e) => code(e) as i32,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn nomad_device_open(name: *const u8, len: usize) -> i32 {
    let st = state();
    let (Some(env), Some(cat)) = (st.env.as_mut(), st.catalog.as_mut()) else {
        return -2002;
    };
    // SAFETY: the caller passes `len` readable bytes.
    let bytes = unsafe { core::slice::from_raw_parts(name, len) };
    let Ok(name) = core::str::from_utf8(bytes) else {
        return -2003;
    };
    let Some(slot) = st.open.iter().position(|s| s.is_none()) else {
        return -2004;
    };
    match real::open_stream_name(cat, env, name) {
        Ok(stream) => {
            st.open[slot] = Some(stream);
            slot as i32
        }
        Err(e) => code(e) as i32,
    }
}

fn stream(h: i32) -> Option<&'static mut Stream<SessionChannel, PageBuffer>> {
    state().open.get_mut(usize::try_from(h).ok()?)?.as_mut()
}

#[unsafe(no_mangle)]
pub extern "C" fn nomad_device_read(h: i32, buf: *mut u8, len: usize) -> isize {
    let Some(s) = stream(h) else { return -2005 };
    // SAFETY: the caller passes `len` writable bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    match s.read(out) {
        Ok(n) => n as isize,
        Err(e) => code(e),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn nomad_device_write(h: i32, buf: *const u8, len: usize) -> isize {
    let Some(s) = stream(h) else { return -2005 };
    // SAFETY: the caller passes `len` readable bytes.
    let data = unsafe { core::slice::from_raw_parts(buf, len) };
    match s.write(data) {
        Ok(n) => n as isize,
        Err(e) => code(e),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn nomad_device_flush(h: i32) -> i32 {
    let Some(s) = stream(h) else { return -2005 };
    match s.flush() {
        Ok(()) => 0,
        Err(e) => code(e) as i32,
    }
}
