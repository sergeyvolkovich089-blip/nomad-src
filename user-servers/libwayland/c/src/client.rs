//! libwayland-client's C ABI over [`wayland::client::Display`].
//!
//! A `struct wl_proxy *` is a [`Proxy`]; a `struct wl_display *` is a
//! [`Display`], whose first field is its own proxy (object 1), because
//! generated code casts one to the other. Events leave the core in
//! arrival order and are sorted into the queue of their proxy; a queue
//! dispatches its events by calling the proxy's listener (or
//! dispatcher) with the arguments converted to C.
//!
//! Listener code may call back into the library — marshal, destroy
//! proxies, even dispatch — so no Rust reference to library state is
//! held across a call into C: the event is taken out of its queue
//! first, and everything after the call re-reads through raw pointers.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_void, CStr};

use wayland::client::{ClientError, Display as Core, Event, DISPLAY_ID};
use wayland::conn::{ConnError, Flush};
use wayland::iface::Interface;
use wayland::protocol::wayland::{wl_callback, wl_display, WL_CALLBACK_INTERFACE, WL_DISPLAY_INTERFACE};
use wayland::wire::Arg;

use crate::args::{self, CArgs, Dispatcher, WlArgument};
use crate::errno::*;
use crate::{fdtab, util, CLink};

/// `struct wl_object` (libwayland's, first in every proxy).
#[repr(C)]
pub struct WlObject {
    pub interface: *const Interface,
    pub implementation: *const c_void,
    pub id: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Plain,
    /// `wl_proxy_create_wrapper`: shares the object, has its own queue.
    Wrapper,
    /// The display's own proxy.
    Display,
}

/// `struct wl_proxy`.
#[repr(C)]
pub struct Proxy {
    pub object: WlObject,
    display: *mut Display,
    queue: *mut Queue,
    user_data: *mut c_void,
    dispatcher: Option<Dispatcher>,
    dispatcher_data: *const c_void,
    version: u32,
    tag: *const *const c_char,
    kind: Kind,
}

/// `struct wl_event_queue`.
pub struct Queue {
    display: *mut Display,
    events: VecDeque<Event>,
    /// NUL-terminated, or empty.
    name: Vec<u8>,
}

/// `struct wl_display` (client).
#[repr(C)]
pub struct Display {
    /// Object 1; must stay the first field.
    proxy: Proxy,
    core: Core<CLink>,
    proxies: BTreeMap<u32, *mut Proxy>,
    default_queue: *mut Queue,
    queues: Vec<*mut Queue>,
    /// The errno of the failure that killed the connection, 0 if alive.
    error: c_int,
    /// `wl_display.sync` callbacks of roundtrips: id → done.
    syncs: BTreeMap<u32, bool>,
    reading: bool,
}

// ---------------------------------------------------------------------------
// Construction and teardown
// ---------------------------------------------------------------------------

impl Display {
    /// Wraps a connected core display.
    pub fn new(core: Core<CLink>) -> *mut Display {
        let d = Box::into_raw(Box::new(Display {
            proxy: Proxy {
                object: WlObject { interface: &WL_DISPLAY_INTERFACE, implementation: core::ptr::null(), id: DISPLAY_ID },
                display: core::ptr::null_mut(),
                queue: core::ptr::null_mut(),
                user_data: core::ptr::null_mut(),
                dispatcher: None,
                dispatcher_data: core::ptr::null(),
                version: 1,
                tag: core::ptr::null(),
                kind: Kind::Display,
            },
            core,
            proxies: BTreeMap::new(),
            default_queue: core::ptr::null_mut(),
            queues: Vec::new(),
            error: 0,
            syncs: BTreeMap::new(),
            reading: false,
        }));
        // SAFETY: just allocated, not yet shared.
        unsafe {
            let q = Box::into_raw(Box::new(Queue { display: d, events: VecDeque::new(), name: b"Default Queue\0".to_vec() }));
            (*d).default_queue = q;
            (*d).proxy.display = d;
            (*d).proxy.queue = q;
            let own = &raw mut (*d).proxy;
            (*d).proxies.insert(DISPLAY_ID, own);
        }
        d
    }
}

/// Where the public door comes from: `name`, else `$WAYLAND_DISPLAY`,
/// as `cap:N` (a capability word of this process, decimal or `0x`
/// hex); else the spawner's grant (`ROLE_SERVICE`, brand `wayl`).
fn resolve_door(name: *const c_char) -> Option<nomad::caps::Cap> {
    unsafe extern "C" {
        fn getenv(name: *const c_char) -> *mut c_char;
    }
    let mut text = name;
    if text.is_null() {
        // SAFETY: a NUL-terminated literal; getenv is ISO C.
        text = unsafe { getenv(c"WAYLAND_DISPLAY".as_ptr()) };
    }
    if !text.is_null() {
        // SAFETY: a C string from the caller or the environment.
        let s = unsafe { CStr::from_ptr(text) }.to_str().ok()?;
        if let Some(word) = s.strip_prefix("cap:") {
            let word = match word.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16).ok()?,
                None => word.parse().ok()?,
            };
            return Some(nomad::caps::Cap::from_word(word));
        }
        if !name.is_null() {
            return None; // a named display that is not a capability
        }
    }
    // SAFETY: read-only after startup.
    unsafe { *crate::BOOT.get() }.and_then(|b| b.door)
}

fn connect_door(door: nomad::caps::Cap) -> *mut Display {
    #[cfg(target_os = "none")]
    {
        let Some(link) = crate::new_link() else { return core::ptr::null_mut() };
        match Core::connect(link, door) {
            Ok(core) => Display::new(core),
            Err(_) => core::ptr::null_mut(),
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        // Host builds connect through `crate::host` (tests).
        let _ = door;
        core::ptr::null_mut()
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wl_display_connect(name: *const c_char) -> *mut Display {
    match resolve_door(name) {
        Some(door) => connect_door(door),
        None => {
            util::log("wl_display_connect: no public door (WAYLAND_DISPLAY=cap:N or a `wayl` grant)");
            core::ptr::null_mut()
        }
    }
}

/// On nomad the "fd" is a descriptor of wayland-c's table holding the
/// public door (`wl_nomad_fd_from_cap`); the door moves into the display.
#[unsafe(no_mangle)]
pub extern "C" fn wl_display_connect_to_fd(fd: c_int) -> *mut Display {
    match fdtab::take(fd) {
        Some(door) => connect_door(door),
        None => core::ptr::null_mut(),
    }
}

/// nomad: connects through a public door capability word.
#[unsafe(no_mangle)]
pub extern "C" fn wl_nomad_display_connect_door(door: u64) -> *mut Display {
    connect_door(nomad::caps::Cap::from_word(door))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_disconnect(display: *mut Display) {
    if display.is_null() {
        return;
    }
    // SAFETY: a display from wl_display_connect, not used afterwards.
    let d = unsafe { Box::from_raw(display) };
    let Display { core, proxies, default_queue, queues, .. } = *d;
    for (id, p) in proxies {
        if id != DISPLAY_ID {
            // SAFETY: library-made proxies; the program must not use
            // them after disconnecting (libwayland's rule too).
            drop(unsafe { Box::from_raw(p) });
        }
    }
    let mut core = core;
    for q in queues.into_iter().chain(core::iter::once(default_queue)) {
        // SAFETY: library-made queues.
        let q = unsafe { Box::from_raw(q) };
        for ev in q.events {
            release_event(&mut core, ev);
        }
    }
    core.disconnect();
}

/// Drops an undelivered event's capabilities.
fn release_event(core: &mut Core<CLink>, ev: Event) {
    for a in ev.args {
        if let Arg::Fd(c) = a {
            wayland::link::Link::release(core.link_mut(), c);
        }
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Records why the connection died; every later call answers -1.
unsafe fn fail(d: *mut Display, e: ClientError) -> c_int {
    // SAFETY: the caller's live display.
    let d = unsafe { &mut *d };
    if d.error == 0 {
        d.error = match e {
            ClientError::Protocol(ref p) => {
                util::log_protocol_error(p.object, p.code, &p.message);
                EPROTO
            }
            ClientError::Conn(ConnError::Closed) | ClientError::Refused(_) => EPIPE,
            ClientError::Conn(ConnError::Overflow) => ENOMEM,
            ClientError::BadArgs | ClientError::BadRequest | ClientError::NoObject(_) => EINVAL,
            _ => EPROTO,
        };
    }
    util::error(d.error)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_get_error(display: *mut Display) -> c_int {
    // SAFETY: the caller's live display.
    unsafe { (*display).error }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_get_protocol_error(
    display: *mut Display,
    interface: *mut *const Interface,
    id: *mut u32,
) -> u32 {
    // SAFETY: the caller's live display and out-pointers (may be null).
    unsafe {
        let d = &*display;
        let (code, object) = match d.core.error() {
            Some(p) => (p.code, p.object),
            None => (0, 0),
        };
        if !interface.is_null() {
            *interface = d.proxies.get(&object).map_or(core::ptr::null(), |p| (**p).object.interface);
        }
        if !id.is_null() {
            *id = object;
        }
        code
    }
}

// ---------------------------------------------------------------------------
// Reading and routing
// ---------------------------------------------------------------------------

/// Moves the core's decoded events into their proxies' queues.
unsafe fn route(d: *mut Display) {
    loop {
        // SAFETY: the caller's live display; short borrows only.
        let dm = unsafe { &mut *d };
        let Some(ev) = dm.core.next_event() else { return };
        if let Some(done) = dm.syncs.get_mut(&ev.object) {
            if ev.interface.same(&WL_CALLBACK_INTERFACE) && ev.opcode == wl_callback::evt::DONE {
                *done = true;
                dm.core.destroy(ev.object);
            }
            continue;
        }
        let Some(&parent) = dm.proxies.get(&ev.object) else {
            release_event(&mut dm.core, ev);
            continue;
        };
        // SAFETY: proxies in the map are live.
        let (queue, version) = unsafe { ((*parent).queue, (*parent).version) };
        // Objects the compositor created with this event.
        for a in &ev.args {
            if let Arg::NewId(id) = *a
                && let Some((iface, _)) = dm.core.object(id)
            {
                let p = new_proxy(d, iface, version, id, queue);
                dm.proxies.insert(id, p);
            }
        }
        // SAFETY: a live queue (destroyed queues hand their proxies back
        // to the default one).
        unsafe { (*queue).events.push_back(ev) };
    }
}

fn new_proxy(d: *mut Display, iface: &'static Interface, version: u32, id: u32, queue: *mut Queue) -> *mut Proxy {
    Box::into_raw(Box::new(Proxy {
        object: WlObject { interface: iface, implementation: core::ptr::null(), id },
        display: d,
        queue,
        user_data: core::ptr::null_mut(),
        dispatcher: None,
        dispatcher_data: core::ptr::null(),
        version,
        tag: core::ptr::null(),
        kind: Kind::Plain,
    }))
}

/// Flushes and reads, waiting at most `timeout_ms` (`None`: forever)
/// for something to arrive. Returns false when the time ran out.
unsafe fn read(d: *mut Display, timeout_ms: Option<u32>) -> Result<bool, ()> {
    // SAFETY: the caller's live display.
    let dm = unsafe { &mut *d };
    if dm.error != 0 {
        util::error(dm.error);
        return Err(());
    }
    match dm.core.dispatch_until(timeout_ms) {
        Ok(n) => {
            // SAFETY: as above.
            unsafe { route(d) };
            Ok(n > 0 || timeout_ms == Some(0))
        }
        Err(e) => {
            // SAFETY: as above.
            unsafe {
                route(d);
                fail(d, e);
            }
            Err(())
        }
    }
}

/// Dispatches one event of `q`; `None` when the queue is empty.
unsafe fn dispatch_one(d: *mut Display, q: *mut Queue) -> Option<()> {
    // SAFETY: live display and queue; the event leaves the queue before
    // any C code runs.
    let ev = unsafe { (*q).events.pop_front()? };
    let dm = unsafe { &mut *d };
    let Some(&p) = dm.proxies.get(&ev.object) else {
        release_event(&mut dm.core, ev);
        return Some(());
    };
    let Event { opcode, args: mut list, interface, .. } = ev;
    let Some(msg) = interface.events().get(opcode as usize) else { return Some(()) };
    let proxies = &dm.proxies;
    let c = CArgs::new(
        &mut list,
        |id| proxies.get(&id).map_or(core::ptr::null_mut(), |p| *p as *mut c_void),
        |id| proxies.get(&id).map_or(0, |p| *p as u64),
        fdtab::insert,
    );
    // SAFETY: a live proxy; the listener table and dispatcher are the
    // program's (libwayland's contract for them).
    unsafe {
        if let Some(dispatcher) = (*p).dispatcher {
            let mut u = c.unions();
            dispatcher((*p).dispatcher_data, p.cast(), opcode as u32, msg, u.as_mut_ptr());
        } else if !(*p).object.implementation.is_null() {
            let table = (*p).object.implementation as *const *const c_void;
            let f = *table.add(opcode as usize);
            if !f.is_null() {
                args::invoke(f, (*p).user_data, p.cast(), &c.raw);
            }
        }
    }
    Some(())
}

unsafe fn dispatch_pending(d: *mut Display, q: *mut Queue, single: bool) -> c_int {
    let mut n = 0;
    // SAFETY: live display and queue (the program keeps them alive while
    // dispatching them).
    unsafe {
        while dispatch_one(d, q).is_some() {
            n += 1;
            if single || (*d).error != 0 {
                break;
            }
        }
        if (*d).error != 0 { util::error((*d).error) } else { n }
    }
}

unsafe fn dispatch_queue(d: *mut Display, q: *mut Queue, timeout_ms: Option<u32>) -> c_int {
    // SAFETY: the caller's live display and queue.
    unsafe {
        if (*d).error != 0 {
            return util::error((*d).error);
        }
        if (*q).events.is_empty() {
            match read(d, timeout_ms) {
                Ok(true) => {}
                Ok(false) => return 0,
                Err(()) => return -1,
            }
        }
        dispatch_pending(d, q, false)
    }
}

fn timeout_ms(ts: *const Timespec) -> Option<u32> {
    if ts.is_null() {
        return None;
    }
    // SAFETY: a caller's timespec.
    let t = unsafe { &*ts };
    if t.tv_sec < 0 {
        return Some(0);
    }
    let ms = (t.tv_sec as u64).saturating_mul(1000).saturating_add(t.tv_nsec.max(0) as u64 / 1_000_000);
    Some(ms.min(u32::MAX as u64) as u32)
}

/// `struct timespec` (x86-64: two 64-bit words).
#[repr(C)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

fn queue_or_default(d: *mut Display, q: *mut Queue) -> *mut Queue {
    // SAFETY: the caller's live display.
    if q.is_null() { unsafe { (*d).default_queue } } else { q }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_dispatch(display: *mut Display) -> c_int {
    unsafe { dispatch_queue(display, queue_or_default(display, core::ptr::null_mut()), None) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_dispatch_queue(display: *mut Display, queue: *mut Queue) -> c_int {
    unsafe { dispatch_queue(display, queue_or_default(display, queue), None) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_dispatch_timeout(display: *mut Display, timeout: *const Timespec) -> c_int {
    unsafe { dispatch_queue(display, queue_or_default(display, core::ptr::null_mut()), timeout_ms(timeout)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_dispatch_queue_timeout(
    display: *mut Display,
    queue: *mut Queue,
    timeout: *const Timespec,
) -> c_int {
    unsafe { dispatch_queue(display, queue_or_default(display, queue), timeout_ms(timeout)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_dispatch_pending(display: *mut Display) -> c_int {
    unsafe { dispatch_pending(display, (*display).default_queue, false) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_dispatch_pending_single(display: *mut Display) -> c_int {
    unsafe { dispatch_pending(display, (*display).default_queue, true) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_dispatch_queue_pending(display: *mut Display, queue: *mut Queue) -> c_int {
    unsafe { dispatch_pending(display, queue_or_default(display, queue), false) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_dispatch_queue_pending_single(display: *mut Display, queue: *mut Queue) -> c_int {
    unsafe { dispatch_pending(display, queue_or_default(display, queue), true) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_flush(display: *mut Display) -> c_int {
    // SAFETY: the caller's live display.
    unsafe {
        if (*display).error != 0 {
            return util::error((*display).error);
        }
        match (*display).core.flush() {
            Ok(Flush::Done) => 0,
            Ok(Flush::Pending) => util::error(EAGAIN),
            Err(e) => fail(display, e),
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_roundtrip_queue(display: *mut Display, queue: *mut Queue) -> c_int {
    let d = display;
    let q = queue_or_default(d, queue);
    // SAFETY: the caller's live display and queue.
    unsafe {
        if (*d).error != 0 {
            return util::error((*d).error);
        }
        let cb = match (*d).core.send(DISPLAY_ID, wl_display::req::SYNC, alloc::vec![Arg::NewId(0)], None) {
            Ok(Some(id)) => id,
            Ok(None) => return -1,
            Err(e) => return fail(d, e),
        };
        (*d).syncs.insert(cb, false);
        let mut total = 0;
        loop {
            let n = dispatch_queue(d, q, None);
            if n < 0 {
                (*d).syncs.remove(&cb);
                return -1;
            }
            total += n;
            if (*d).syncs.get(&cb) == Some(&true) {
                (*d).syncs.remove(&cb);
                let n = dispatch_pending(d, q, false);
                return if n < 0 { -1 } else { total + n };
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_roundtrip(display: *mut Display) -> c_int {
    unsafe { wl_display_roundtrip_queue(display, core::ptr::null_mut()) }
}

/// nomad has no descriptor to poll: -1. Wait with
/// `wl_display_dispatch_timeout` (or `wl_display_read_events`, which
/// blocks) instead.
#[unsafe(no_mangle)]
pub extern "C" fn wl_display_get_fd(_display: *mut Display) -> c_int {
    -1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_prepare_read_queue(display: *mut Display, queue: *mut Queue) -> c_int {
    let q = queue_or_default(display, queue);
    // SAFETY: the caller's live display and queue.
    unsafe {
        if !(*q).events.is_empty() {
            return util::error(EAGAIN);
        }
        (*display).reading = true;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_prepare_read(display: *mut Display) -> c_int {
    unsafe { wl_display_prepare_read_queue(display, core::ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_cancel_read(display: *mut Display) {
    // SAFETY: the caller's live display.
    unsafe { (*display).reading = false };
}

/// Reads what the compositor sent, waiting for it (there is no `poll`
/// on nomad to wait first).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_read_events(display: *mut Display) -> c_int {
    // SAFETY: the caller's live display.
    unsafe {
        (*display).reading = false;
        match read(display, None) {
            Ok(_) => 0,
            Err(()) => -1,
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wl_display_set_max_buffer_size(_display: *mut Display, _size: usize) {}

// ---------------------------------------------------------------------------
// Queues
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_create_queue_with_name(display: *mut Display, name: *const c_char) -> *mut Queue {
    let mut n = Vec::new();
    if !name.is_null() {
        // SAFETY: a caller's C string.
        n.extend_from_slice(unsafe { CStr::from_ptr(name) }.to_bytes_with_nul());
    }
    let q = Box::into_raw(Box::new(Queue { display, events: VecDeque::new(), name: n }));
    // SAFETY: the caller's live display.
    unsafe { (*display).queues.push(q) };
    q
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_create_queue(display: *mut Display) -> *mut Queue {
    unsafe { wl_display_create_queue_with_name(display, core::ptr::null()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_event_queue_destroy(queue: *mut Queue) {
    if queue.is_null() {
        return;
    }
    // SAFETY: a library-made queue, not used afterwards.
    unsafe {
        let d = (*queue).display;
        let dm = &mut *d;
        dm.queues.retain(|&q| q != queue);
        let default = dm.default_queue;
        for &p in dm.proxies.values() {
            if (*p).queue == queue {
                (*p).queue = default;
            }
        }
        let q = Box::from_raw(queue);
        for ev in q.events {
            release_event(&mut dm.core, ev);
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_event_queue_get_name(queue: *const Queue) -> *const c_char {
    // SAFETY: a live queue.
    unsafe { if (*queue).name.is_empty() { core::ptr::null() } else { (*queue).name.as_ptr().cast() } }
}

// ---------------------------------------------------------------------------
// Proxies
// ---------------------------------------------------------------------------

/// Sends a request; makes the new proxy of a `new_id` (of `interface`
/// at `version`, or the object `wl_proxy_create` reserved).
unsafe fn marshal(
    proxy: *mut Proxy,
    opcode: u32,
    interface: *const Interface,
    version: u32,
    flags: u32,
    args: *const WlArgument,
) -> *mut Proxy {
    // SAFETY: the caller's live proxy and argument array (libwayland's
    // contract for wl_proxy_marshal_array_flags).
    unsafe {
        let d = (*proxy).display;
        let result = marshal_inner(d, proxy, opcode, interface, version, args);
        if flags & 1 != 0 {
            wl_proxy_destroy(proxy);
        }
        result
    }
}

unsafe fn marshal_inner(
    d: *mut Display,
    proxy: *mut Proxy,
    opcode: u32,
    interface: *const Interface,
    version: u32,
    args: *const WlArgument,
) -> *mut Proxy {
    // SAFETY: as in `marshal`.
    unsafe {
        if (*d).error != 0 {
            return core::ptr::null_mut();
        }
        let iface = &*(*proxy).object.interface;
        let Some(msg) = iface.requests().get(opcode as usize) else {
            fail(d, ClientError::BadRequest);
            return core::ptr::null_mut();
        };
        let list = match args::from_c(msg, args, |o| (*(o as *mut Proxy)).object.id) {
            Ok(l) => l,
            Err(_) => {
                fail(d, ClientError::BadArgs);
                return core::ptr::null_mut();
            }
        };
        // Generated code passes the display's version (0) for objects
        // made from the display; upstream skips its version checks for
        // 0, the core counts from 1.
        let child = (!interface.is_null()).then(|| (&*interface, version.max(1)));
        let id = (*proxy).object.id;
        let reserved = list.iter().find_map(|a| match a {
            Arg::NewId(n) if *n != 0 => Some(*n),
            _ => None,
        });
        match (*d).core.send(id, opcode as u16, list, child) {
            Ok(Some(new)) if reserved == Some(new) => (*d).proxies.get(&new).copied().unwrap_or(core::ptr::null_mut()),
            Ok(Some(new)) => {
                let (iface, version) = (*d).core.object(new).expect("just made");
                let p = new_proxy(d, iface, version, new, (*proxy).queue);
                (*d).proxies.insert(new, p);
                p
            }
            Ok(None) => core::ptr::null_mut(),
            Err(e) => {
                fail(d, e);
                core::ptr::null_mut()
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_marshal_array_flags(
    proxy: *mut Proxy,
    opcode: u32,
    interface: *const Interface,
    version: u32,
    flags: u32,
    args: *mut WlArgument,
) -> *mut Proxy {
    unsafe { marshal(proxy, opcode, interface, version, flags, args) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_marshal_array(proxy: *mut Proxy, opcode: u32, args: *mut WlArgument) {
    // SAFETY: the caller's live proxy.
    unsafe { marshal(proxy, opcode, core::ptr::null(), (*proxy).version, 0, args) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_marshal_array_constructor(
    proxy: *mut Proxy,
    opcode: u32,
    args: *mut WlArgument,
    interface: *const Interface,
) -> *mut Proxy {
    // SAFETY: the caller's live proxy.
    unsafe { marshal(proxy, opcode, interface, (*proxy).version, 0, args) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_marshal_array_constructor_versioned(
    proxy: *mut Proxy,
    opcode: u32,
    args: *mut WlArgument,
    interface: *const Interface,
    version: u32,
) -> *mut Proxy {
    unsafe { marshal(proxy, opcode, interface, version, 0, args) }
}

/// The legacy constructor path: a proxy whose id is reserved now and
/// sent by a later `wl_proxy_marshal` that names it as its `new_id`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_create(factory: *mut Proxy, interface: *const Interface) -> *mut Proxy {
    // SAFETY: the caller's live factory proxy and a static table.
    unsafe {
        let d = (*factory).display;
        let version = (*factory).version;
        let id = (*d).core.reserve(&*interface, version);
        let p = new_proxy(d, &*interface, version, id, (*factory).queue);
        (*d).proxies.insert(id, p);
        p
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_destroy(proxy: *mut Proxy) {
    if proxy.is_null() {
        return;
    }
    // SAFETY: a live proxy; it is not used afterwards.
    unsafe {
        match (*proxy).kind {
            Kind::Display => return,
            Kind::Wrapper => {
                util::log("wl_proxy_destroy: called on a wrapper (use wl_proxy_wrapper_destroy)");
                return;
            }
            Kind::Plain => {}
        }
        let d = (*proxy).display;
        let id = (*proxy).object.id;
        let q = (*proxy).queue;
        // Events already queued for it must not reach a later object
        // that reuses the id.
        let (keep, drop_): (VecDeque<Event>, VecDeque<Event>) = core::mem::take(&mut (*q).events).into_iter().partition(|e| e.object != id);
        (*q).events = keep;
        for ev in drop_ {
            release_event(&mut (*d).core, ev);
        }
        (*d).proxies.remove(&id);
        (*d).core.destroy(id);
        drop(Box::from_raw(proxy));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_create_wrapper(proxy: *mut c_void) -> *mut c_void {
    let p = proxy as *mut Proxy;
    // SAFETY: a live proxy.
    unsafe {
        let w = new_proxy((*p).display, &*(*p).object.interface, (*p).version, (*p).object.id, (*p).queue);
        (*w).kind = Kind::Wrapper;
        (*w).user_data = (*p).user_data;
        (*w).tag = (*p).tag;
        w.cast()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_wrapper_destroy(wrapper: *mut c_void) {
    let w = wrapper as *mut Proxy;
    // SAFETY: a wrapper from wl_proxy_create_wrapper.
    unsafe {
        if !w.is_null() && (*w).kind == Kind::Wrapper {
            drop(Box::from_raw(w));
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_add_listener(proxy: *mut Proxy, implementation: *const c_void, data: *mut c_void) -> c_int {
    // SAFETY: a live proxy.
    unsafe {
        if !(*proxy).object.implementation.is_null() || (*proxy).dispatcher.is_some() {
            util::log("wl_proxy_add_listener: the proxy already has a listener");
            return -1;
        }
        (*proxy).object.implementation = implementation;
        (*proxy).user_data = data;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_get_listener(proxy: *mut Proxy) -> *const c_void {
    // SAFETY: a live proxy.
    unsafe { (*proxy).object.implementation }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_add_dispatcher(
    proxy: *mut Proxy,
    dispatcher: Option<Dispatcher>,
    dispatcher_data: *const c_void,
    data: *mut c_void,
) -> c_int {
    // SAFETY: a live proxy.
    unsafe {
        if !(*proxy).object.implementation.is_null() || (*proxy).dispatcher.is_some() {
            return -1;
        }
        (*proxy).dispatcher = dispatcher;
        (*proxy).dispatcher_data = dispatcher_data;
        (*proxy).user_data = data;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_set_user_data(proxy: *mut Proxy, data: *mut c_void) {
    unsafe { (*proxy).user_data = data };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_get_user_data(proxy: *mut Proxy) -> *mut c_void {
    unsafe { (*proxy).user_data }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_get_version(proxy: *mut Proxy) -> u32 {
    // The display reports 0, as libwayland does.
    unsafe { if (*proxy).kind == Kind::Display { 0 } else { (*proxy).version } }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_get_id(proxy: *mut Proxy) -> u32 {
    unsafe { (*proxy).object.id }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_set_tag(proxy: *mut Proxy, tag: *const *const c_char) {
    unsafe { (*proxy).tag = tag };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_get_tag(proxy: *mut Proxy) -> *const *const c_char {
    unsafe { (*proxy).tag }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_get_class(proxy: *mut Proxy) -> *const c_char {
    unsafe { (*(*proxy).object.interface).name }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_get_interface(proxy: *mut Proxy) -> *const Interface {
    unsafe { (*proxy).object.interface }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_get_display(proxy: *mut Proxy) -> *mut Display {
    unsafe { (*proxy).display }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_set_queue(proxy: *mut Proxy, queue: *mut Queue) {
    // SAFETY: a live proxy and queue (null: the default queue).
    unsafe {
        let d = (*proxy).display;
        (*proxy).queue = queue_or_default(d, queue);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_proxy_get_queue(proxy: *const Proxy) -> *mut Queue {
    unsafe { (*proxy).queue }
}

/// Host tests: a C display over a core display connected by the test.
#[cfg(not(target_os = "none"))]
pub fn from_core(core: Core<CLink>) -> *mut Display {
    Display::new(core)
}

/// Host tests: the client's link (to make frames in its "process").
#[cfg(not(target_os = "none"))]
pub unsafe fn link<'a>(display: *mut Display) -> &'a mut CLink {
    unsafe { (*display).core.link_mut() }
}
