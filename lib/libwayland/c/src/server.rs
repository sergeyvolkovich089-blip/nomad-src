//! libwayland-server's C ABI over [`wayland::server::Server`].
//!
//! The core accepts connections, decodes requests, keeps every client's
//! object map and runs `wl_display`/`wl_registry`. This layer gives the
//! C objects around it: a `wl_client` per connected client, a
//! `wl_resource` per object the compositor created (`wl_resource_create`
//! on an id the core already reserved), a `wl_global` per advertised
//! global, the event loop (idle and timer sources) and `wl_shm`.
//!
//! As on the client side, C code runs from inside our calls and may call
//! back (destroy resources or the client whose request is running), so
//! no Rust reference to library state lives across a call into C: after
//! one, objects are looked up again by id.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_void};

use wayland::iface::{Interface, Message};
use wayland::server::{display_error, ClientId, Server, ServerEvent};
use wayland::shm::{ShmBuffer, ShmPool};
use wayland::wire::Arg;
use wayland::protocol::wayland::{wl_buffer, wl_shm, wl_shm_pool, WL_BUFFER_INTERFACE, WL_SHM_INTERFACE, WL_SHM_POOL_INTERFACE};

use crate::args::{self, CArgs, Dispatcher, WlArgument};
use crate::{fdtab, util, CLink};

// ---------------------------------------------------------------------------
// wl_list / wl_signal / wl_listener
// ---------------------------------------------------------------------------

/// `struct wl_list`.
#[repr(C)]
pub struct WlList {
    pub prev: *mut WlList,
    pub next: *mut WlList,
}

impl WlList {
    const fn dangling() -> WlList {
        WlList { prev: core::ptr::null_mut(), next: core::ptr::null_mut() }
    }
}

/// `wl_notify_func_t`.
pub type Notify = unsafe extern "C" fn(listener: *mut WlListener, data: *mut c_void);

/// `struct wl_listener`.
#[repr(C)]
pub struct WlListener {
    pub link: WlList,
    pub notify: Option<Notify>,
}

/// `struct wl_signal`.
#[repr(C)]
pub struct WlSignal {
    pub listener_list: WlList,
}

unsafe extern "C" {
    fn wl_list_init(list: *mut WlList);
    fn wl_list_insert(list: *mut WlList, elm: *mut WlList);
    fn wl_list_remove(elm: *mut WlList);
    fn wl_signal_emit_mutable(signal: *mut WlSignal, data: *mut c_void);
    /// `wayland-c.c`: which side's log handler `util::log` uses.
    static mut wl_nomad_log_server_side: c_int;
}

/// A signal that lives in a boxed object (its list points at itself).
unsafe fn signal_init(s: *mut WlSignal) {
    // SAFETY: the caller's stable signal.
    unsafe { wl_list_init(&raw mut (*s).listener_list) };
}

unsafe fn signal_add(s: *mut WlSignal, l: *mut WlListener) {
    // SAFETY: an initialized signal and the caller's listener.
    unsafe { wl_list_insert((*s).listener_list.prev, &raw mut (*l).link) };
}

unsafe fn signal_get(s: *mut WlSignal, notify: Option<Notify>) -> *mut WlListener {
    // SAFETY: an initialized signal; `link` is the listener's first
    // field, so a link pointer is the listener pointer.
    unsafe {
        let head = &raw mut (*s).listener_list;
        let mut e = (*head).next;
        while e != head {
            let l = e as *mut WlListener;
            if (*l).notify.map(|f| f as usize) == notify.map(|f| f as usize) {
                return l;
            }
            e = (*e).next;
        }
    }
    core::ptr::null_mut()
}

unsafe fn signal_emit(s: *mut WlSignal, data: *mut c_void) {
    // SAFETY: an initialized signal.
    unsafe { wl_signal_emit_mutable(s, data) };
}

fn server_side<T>(f: impl FnOnce() -> T) -> T {
    // SAFETY: a plain int the C side reads while logging.
    unsafe { wl_nomad_log_server_side += 1 };
    let r = f();
    unsafe { wl_nomad_log_server_side -= 1 };
    r
}

// ---------------------------------------------------------------------------
// Objects
// ---------------------------------------------------------------------------

/// `wl_resource_destroy_func_t`.
pub type ResourceDestroy = unsafe extern "C" fn(resource: *mut Resource);
/// `wl_global_bind_func_t`.
pub type Bind = unsafe extern "C" fn(client: *mut Client, data: *mut c_void, version: u32, id: u32);
/// `wl_display_global_filter_func_t`.
pub type GlobalFilterFn = unsafe extern "C" fn(client: *const Client, global: *const Global, data: *mut c_void) -> bool;
/// `wl_protocol_logger_func_t`.
pub type LoggerFn = unsafe extern "C" fn(user_data: *mut c_void, direction: c_int, message: *const LoggerMessage);

/// `struct wl_resource`: the (deprecated, still public) upstream layout
/// first, then ours.
#[repr(C)]
pub struct Resource {
    pub object: crate::client::WlObject,
    pub destroy: Option<ResourceDestroy>,
    pub link: WlList,
    pub destroy_signal: WlSignal,
    pub client: *mut Client,
    pub data: *mut c_void,
    version: u32,
    dispatcher: Option<Dispatcher>,
}

/// `struct wl_client`.
pub struct Client {
    id: ClientId,
    display: *mut Display,
    link: WlList,
    resources: BTreeMap<u32, *mut Resource>,
    destroy_signal: WlSignal,
    destroy_late_signal: WlSignal,
    resource_created_signal: WlSignal,
    user_data: *mut c_void,
    user_data_dtor: Option<unsafe extern "C" fn(*mut c_void)>,
}

/// `struct wl_global`.
pub struct Global {
    display: *mut Display,
    iface: &'static Interface,
    version: u32,
    data: *mut c_void,
    bind: Option<Bind>,
    name: u32,
    removed: bool,
    withdrawn: Option<unsafe extern "C" fn(*mut Global)>,
}

/// `struct wl_protocol_logger`.
pub struct Logger {
    display: *mut Display,
    func: LoggerFn,
    data: *mut c_void,
}

/// `struct wl_protocol_logger_message`.
#[repr(C)]
pub struct LoggerMessage {
    pub resource: *mut Resource,
    pub message_opcode: c_int,
    pub message: *const Message,
    pub arguments_count: c_int,
    pub arguments: *const WlArgument,
}

/// The maps the global filter needs while the core is borrowed.
struct Tables {
    clients: BTreeMap<ClientId, *mut Client>,
    globals: BTreeMap<u32, *mut Global>,
    filter: Option<(GlobalFilterFn, *mut c_void)>,
}

/// `struct wl_display` (server).
pub struct Display {
    core: Server<CLink>,
    event_loop: *mut EventLoop,
    tables: *mut Tables,
    client_list: WlList,
    destroy_signal: WlSignal,
    create_client_signal: WlSignal,
    loggers: Vec<*mut Logger>,
    shm_formats: Vec<u32>,
    terminated: bool,
}

unsafe fn tables<'a>(d: *mut Display) -> &'a mut Tables {
    // SAFETY: the caller's live display; its tables box lives as long.
    unsafe { &mut *(*d).tables }
}

fn client_of(d: *mut Display, id: ClientId) -> Option<*mut Client> {
    // SAFETY: the caller's live display.
    unsafe { tables(d).clients.get(&id).copied() }
}

// ---------------------------------------------------------------------------
// wl_display
// ---------------------------------------------------------------------------

fn new_core_link() -> Option<CLink> {
    #[cfg(target_os = "none")]
    {
        crate::new_link()
    }
    #[cfg(not(target_os = "none"))]
    {
        Some(crate::host::kernel().link())
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wl_display_create() -> *mut Display {
    let Some(link) = new_core_link() else { return core::ptr::null_mut() };
    let Ok(core) = Server::new(link) else { return core::ptr::null_mut() };
    let tables = Box::into_raw(Box::new(Tables { clients: BTreeMap::new(), globals: BTreeMap::new(), filter: None }));
    let d = Box::into_raw(Box::new(Display {
        core,
        event_loop: core::ptr::null_mut(),
        tables,
        client_list: WlList::dangling(),
        destroy_signal: WlSignal { listener_list: WlList::dangling() },
        create_client_signal: WlSignal { listener_list: WlList::dangling() },
        loggers: Vec::new(),
        shm_formats: alloc::vec![wl_shm::enums::format::ARGB8888, wl_shm::enums::format::XRGB8888],
        terminated: false,
    }));
    // SAFETY: just allocated.
    unsafe {
        wl_list_init(&raw mut (*d).client_list);
        signal_init(&raw mut (*d).destroy_signal);
        signal_init(&raw mut (*d).create_client_signal);
        let l = wl_event_loop_create();
        (*l).display = d;
        (*d).event_loop = l;
        // The core asks the C filter through the tables (never through
        // the display, which is borrowed while the core runs).
        let t = tables as *const Tables;
        (*d).core.set_global_filter(Some(Box::new(move |cid, _iface, name| {
            // SAFETY: the tables outlive the core (freed after it).
            let t = &*t;
            match (t.filter, t.clients.get(&cid), t.globals.get(&name)) {
                (Some((f, data)), Some(&c), Some(&g)) => f(c, g, data),
                _ => true,
            }
        })));
    }
    d
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_destroy(display: *mut Display) {
    if display.is_null() {
        return;
    }
    // SAFETY: a display from wl_display_create, unused afterwards.
    unsafe {
        signal_emit(&raw mut (*display).destroy_signal, display.cast());
        wl_display_destroy_clients(display);
        let globals: Vec<*mut Global> = tables(display).globals.values().copied().collect();
        for g in globals {
            wl_global_destroy(g);
        }
        for l in core::mem::take(&mut (*display).loggers) {
            drop(Box::from_raw(l));
        }
        let lp = (*display).event_loop;
        (*lp).display = core::ptr::null_mut();
        wl_event_loop_destroy(lp);
        let d = Box::from_raw(display);
        let Display { core, tables, .. } = *d;
        drop(core);
        drop(Box::from_raw(tables));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_get_event_loop(display: *mut Display) -> *mut EventLoop {
    unsafe { (*display).event_loop }
}

/// No socket on nomad: the name is accepted and bound to nothing (the
/// compositor hands out `wl_nomad_display_public_door`).
#[unsafe(no_mangle)]
pub extern "C" fn wl_display_add_socket(_display: *mut Display, _name: *const c_char) -> c_int {
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn wl_display_add_socket_auto(_display: *mut Display) -> *const c_char {
    c"wayland-0".as_ptr()
}

#[unsafe(no_mangle)]
pub extern "C" fn wl_display_add_socket_fd(_display: *mut Display, _fd: c_int) -> c_int {
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn wl_display_remove_socket_fd(_display: *mut Display, _fd: c_int) -> c_int {
    -1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_nomad_display_public_door(display: *mut Display) -> u64 {
    // SAFETY: the caller's live display.
    unsafe { (*display).core.public_door().map_or(nomad::caps::VOID, |c| c.word()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_terminate(display: *mut Display) {
    unsafe { (*display).terminated = true };
}

unsafe fn terminated(display: *const Display) -> bool {
    // SAFETY: the caller's live display.
    unsafe { core::ptr::read_volatile(&raw const (*display).terminated) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_run(display: *mut Display) {
    // SAFETY: the caller's live display.
    unsafe {
        (*display).terminated = false;
        // `terminated` is set by C code the loop runs (wl_display_terminate).
        while !terminated(display) {
            wl_display_flush_clients(display);
            if wl_event_loop_dispatch((*display).event_loop, -1) < 0 {
                break;
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_flush_clients(display: *mut Display) {
    // SAFETY: the caller's live display.
    unsafe {
        (*display).core.flush_all();
        process(display);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_destroy_clients(display: *mut Display) {
    // SAFETY: the caller's live display.
    unsafe {
        let clients: Vec<*mut Client> = tables(display).clients.values().copied().collect();
        for c in clients {
            wl_client_destroy(c);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wl_display_set_default_max_buffer_size(_display: *mut Display, _size: usize) {}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_get_serial(display: *const Display) -> u32 {
    unsafe { (*display).core.serial() }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_next_serial(display: *mut Display) -> u32 {
    unsafe { (*display).core.next_serial() }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_add_destroy_listener(display: *mut Display, listener: *mut WlListener) {
    unsafe { signal_add(&raw mut (*display).destroy_signal, listener) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_add_client_created_listener(display: *mut Display, listener: *mut WlListener) {
    unsafe { signal_add(&raw mut (*display).create_client_signal, listener) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_get_destroy_listener(display: *mut Display, notify: Option<Notify>) -> *mut WlListener {
    unsafe { signal_get(&raw mut (*display).destroy_signal, notify) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_get_client_list(display: *mut Display) -> *mut WlList {
    unsafe { &raw mut (*display).client_list }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_set_global_filter(display: *mut Display, filter: Option<GlobalFilterFn>, data: *mut c_void) {
    unsafe { tables(display).filter = filter.map(|f| (f, data)) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_add_protocol_logger(display: *mut Display, func: LoggerFn, data: *mut c_void) -> *mut Logger {
    let l = Box::into_raw(Box::new(Logger { display, func, data }));
    unsafe { (*display).loggers.push(l) };
    l
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_protocol_logger_destroy(logger: *mut Logger) {
    // SAFETY: a logger from wl_display_add_protocol_logger.
    unsafe {
        let d = (*logger).display;
        (*d).loggers.retain(|&l| l != logger);
        drop(Box::from_raw(logger));
    }
}

unsafe fn log_message(d: *mut Display, direction: c_int, r: *mut Resource, opcode: u32, args: &[WlArgument]) {
    // SAFETY: the caller's live display and resource.
    unsafe {
        if (*d).loggers.is_empty() {
            return;
        }
        let iface = &*(*r).object.interface;
        let table = if direction == 0 { iface.requests() } else { iface.events() };
        let Some(msg) = table.get(opcode as usize) else { return };
        let m = LoggerMessage {
            resource: r,
            message_opcode: opcode as c_int,
            message: msg,
            arguments_count: args.len() as c_int,
            arguments: args.as_ptr(),
        };
        for l in (*d).loggers.clone() {
            ((*l).func)((*l).data, direction, &m);
        }
    }
}

// ---------------------------------------------------------------------------
// The core's events
// ---------------------------------------------------------------------------

/// Hands every core event to the C objects.
unsafe fn process(d: *mut Display) {
    // SAFETY: the caller's live display; nothing borrowed across C calls.
    unsafe {
        while let Some(ev) = (*d).core.next_event() {
            match ev {
                ServerEvent::Connected(cid) => connected(d, cid),
                ServerEvent::Bind { client, global, id, version, .. } => {
                    let (Some(c), Some(&g)) = (client_of(d, client), tables(d).globals.get(&global)) else { continue };
                    if let Some(bind) = (*g).bind {
                        server_side(|| bind(c, (*g).data, version, id));
                    }
                }
                ServerEvent::Request { client, object, opcode, args, .. } => request(d, client, object, opcode, args),
                ServerEvent::Disconnected(cid) => {
                    if let Some(c) = client_of(d, cid) {
                        teardown(c);
                    }
                }
            }
        }
    }
}

unsafe fn connected(d: *mut Display, cid: ClientId) {
    let c = Box::into_raw(Box::new(Client {
        id: cid,
        display: d,
        link: WlList::dangling(),
        resources: BTreeMap::new(),
        destroy_signal: WlSignal { listener_list: WlList::dangling() },
        destroy_late_signal: WlSignal { listener_list: WlList::dangling() },
        resource_created_signal: WlSignal { listener_list: WlList::dangling() },
        user_data: core::ptr::null_mut(),
        user_data_dtor: None,
    }));
    // SAFETY: just allocated; the display is live.
    unsafe {
        signal_init(&raw mut (*c).destroy_signal);
        signal_init(&raw mut (*c).destroy_late_signal);
        signal_init(&raw mut (*c).resource_created_signal);
        wl_list_insert((*d).client_list.prev, &raw mut (*c).link);
        tables(d).clients.insert(cid, c);
        server_side(|| signal_emit(&raw mut (*d).create_client_signal, c.cast()));
    }
}

unsafe fn request(d: *mut Display, cid: ClientId, object: u32, opcode: u16, mut list: Vec<Arg>) {
    // SAFETY: the caller's live display; the client and resource are
    // looked up here and not used after the C call.
    unsafe {
        let Some(c) = client_of(d, cid) else { return };
        let Some(&r) = (*c).resources.get(&object) else {
            // The core knows the object, the compositor never made it.
            (*d).core.post_error(cid, object, display_error::INVALID_OBJECT, "object has no implementation");
            return;
        };
        let iface = &*(*r).object.interface;
        let Some(msg) = iface.requests().get(opcode as usize) else { return };
        let res = &(*c).resources;
        let cargs = CArgs::new(
            &mut list,
            |id| res.get(&id).map_or(core::ptr::null_mut(), |p| *p as *mut c_void),
            |id| id as u64,
            fdtab::insert,
        );
        let mut unions = cargs.unions();
        log_message(d, 0, r, opcode as u32, &unions);
        server_side(|| {
            if let Some(dispatcher) = (*r).dispatcher {
                dispatcher((*r).object.implementation, r.cast(), opcode as u32, msg, unions.as_mut_ptr());
                return;
            }
            let table = (*r).object.implementation as *const *const c_void;
            let f = if table.is_null() { core::ptr::null() } else { *table.add(opcode as usize) };
            if f.is_null() {
                (*d).core.post_error(cid, object, display_error::IMPLEMENTATION, "request has no listener");
                return;
            }
            args::invoke(f, c.cast(), r.cast(), &cargs.raw);
        });
    }
}

/// Frees a client's C side: the signals run, every resource is
/// destroyed, the client is unlinked. The core side is already gone or
/// goes with `wl_client_destroy`.
unsafe fn teardown(c: *mut Client) {
    // SAFETY: a live client, freed here.
    unsafe {
        let d = (*c).display;
        server_side(|| signal_emit(&raw mut (*c).destroy_signal, c.cast()));
        while let Some((&id, &r)) = (*c).resources.iter().next_back() {
            let _ = id;
            destroy_resource(r, false);
        }
        server_side(|| signal_emit(&raw mut (*c).destroy_late_signal, c.cast()));
        tables(d).clients.remove(&(*c).id);
        wl_list_remove(&raw mut (*c).link);
        if let Some(dtor) = (*c).user_data_dtor {
            dtor((*c).user_data);
        }
        drop(Box::from_raw(c));
    }
}

// ---------------------------------------------------------------------------
// wl_client
// ---------------------------------------------------------------------------

/// There are no sockets to wrap: NULL.
#[unsafe(no_mangle)]
pub extern "C" fn wl_client_create(_display: *mut Display, _fd: c_int) -> *mut Client {
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_destroy(client: *mut Client) {
    // SAFETY: a live client.
    unsafe {
        let d = (*client).display;
        let id = (*client).id;
        teardown(client);
        // The core drops the connection; its Disconnected event finds no
        // client any more.
        (*d).core.disconnect(id);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_flush(client: *mut Client) {
    unsafe { (*(*client).display).core.flush_all() };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_get_link(client: *mut Client) -> *mut WlList {
    unsafe { &raw mut (*client).link }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_from_link(link: *mut WlList) -> *mut Client {
    let off = core::mem::offset_of!(Client, link);
    (link as *mut u8).wrapping_sub(off).cast()
}

/// nomad has no peer credentials on a channel: pid, uid and gid are 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_get_credentials(_client: *const Client, pid: *mut c_int, uid: *mut u32, gid: *mut u32) {
    // SAFETY: the caller's out-pointers (each may be null).
    unsafe {
        if !pid.is_null() {
            *pid = 0;
        }
        if !uid.is_null() {
            *uid = 0;
        }
        if !gid.is_null() {
            *gid = 0;
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wl_client_get_fd(_client: *mut Client) -> c_int {
    -1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_add_destroy_listener(client: *mut Client, listener: *mut WlListener) {
    unsafe { signal_add(&raw mut (*client).destroy_signal, listener) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_get_destroy_listener(client: *mut Client, notify: Option<Notify>) -> *mut WlListener {
    unsafe { signal_get(&raw mut (*client).destroy_signal, notify) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_add_destroy_late_listener(client: *mut Client, listener: *mut WlListener) {
    unsafe { signal_add(&raw mut (*client).destroy_late_signal, listener) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_get_destroy_late_listener(client: *mut Client, notify: Option<Notify>) -> *mut WlListener {
    unsafe { signal_get(&raw mut (*client).destroy_late_signal, notify) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_add_resource_created_listener(client: *mut Client, listener: *mut WlListener) {
    unsafe { signal_add(&raw mut (*client).resource_created_signal, listener) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_get_object(client: *mut Client, id: u32) -> *mut Resource {
    unsafe { (*client).resources.get(&id).copied().unwrap_or(core::ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_post_no_memory(client: *mut Client) {
    // SAFETY: a live client.
    unsafe { (*(*client).display).core.post_error((*client).id, 1, display_error::NO_MEMORY, "no memory") };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_nomad_client_post_implementation_error(client: *mut Client, msg: *const c_char) {
    // SAFETY: a live client and a C string.
    unsafe {
        let m = core::ffi::CStr::from_ptr(msg).to_str().unwrap_or("implementation error");
        (*(*client).display).core.post_error((*client).id, 1, display_error::IMPLEMENTATION, m);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_for_each_resource(
    client: *mut Client,
    iterator: unsafe extern "C" fn(*mut Resource, *mut c_void) -> c_int,
    data: *mut c_void,
) {
    // SAFETY: a live client; the iterator may destroy resources, so ids
    // are re-checked.
    unsafe {
        let ids: Vec<u32> = (*client).resources.keys().copied().collect();
        for id in ids {
            let Some(&r) = (*client).resources.get(&id) else { continue };
            if iterator(r, data) == 0 {
                break; // WL_ITERATOR_STOP
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_set_user_data(client: *mut Client, data: *mut c_void, dtor: Option<unsafe extern "C" fn(*mut c_void)>) {
    unsafe {
        (*client).user_data = data;
        (*client).user_data_dtor = dtor;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_get_user_data(client: *mut Client) -> *mut c_void {
    unsafe { (*client).user_data }
}

#[unsafe(no_mangle)]
pub extern "C" fn wl_client_set_max_buffer_size(_client: *mut Client, _size: usize) {}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_get_display(client: *mut Client) -> *mut Display {
    unsafe { (*client).display }
}

/// Deprecated: `wl_resource_create` + `wl_resource_set_implementation`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_add_object(
    client: *mut Client,
    interface: *const Interface,
    implementation: *const c_void,
    id: u32,
    data: *mut c_void,
) -> *mut Resource {
    // SAFETY: as for wl_resource_create.
    unsafe {
        let r = wl_resource_create(client, interface, (*interface).version, id);
        if !r.is_null() {
            wl_resource_set_implementation(r, implementation, data, None);
        }
        r
    }
}

/// Deprecated: a server-allocated `wl_client_add_object`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_client_new_object(
    client: *mut Client,
    interface: *const Interface,
    implementation: *const c_void,
    data: *mut c_void,
) -> *mut Resource {
    unsafe { wl_client_add_object(client, interface, implementation, 0, data) }
}

/// Deprecated: a resource the caller allocated with the old public
/// layout cannot be adopted here; refused with 0.
#[unsafe(no_mangle)]
pub extern "C" fn wl_client_add_resource(_resource: *mut Resource, _client: *mut Client) -> u32 {
    util::log("wl_client_add_resource: not supported (use wl_resource_create)");
    0
}

// ---------------------------------------------------------------------------
// wl_resource
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_create(client: *mut Client, interface: *const Interface, version: c_int, id: u32) -> *mut Resource {
    // SAFETY: a live client and a static interface table.
    unsafe {
        let d = (*client).display;
        if version < 0 || (id != 0 && (*client).resources.contains_key(&id)) {
            return core::ptr::null_mut();
        }
        let Ok(id) = (*d).core.create_resource((*client).id, &*interface, version as u32, id) else {
            return core::ptr::null_mut();
        };
        let r = Box::into_raw(Box::new(Resource {
            object: crate::client::WlObject { interface, implementation: core::ptr::null(), id },
            destroy: None,
            link: WlList::dangling(),
            destroy_signal: WlSignal { listener_list: WlList::dangling() },
            client,
            data: core::ptr::null_mut(),
            version: version as u32,
            dispatcher: None,
        }));
        wl_list_init(&raw mut (*r).link);
        signal_init(&raw mut (*r).destroy_signal);
        (*client).resources.insert(id, r);
        signal_emit(&raw mut (*client).resource_created_signal, r.cast());
        r
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_set_implementation(
    resource: *mut Resource,
    implementation: *const c_void,
    data: *mut c_void,
    destroy: Option<ResourceDestroy>,
) {
    unsafe {
        (*resource).object.implementation = implementation;
        (*resource).data = data;
        (*resource).destroy = destroy;
        (*resource).dispatcher = None;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_set_dispatcher(
    resource: *mut Resource,
    dispatcher: Option<Dispatcher>,
    implementation: *const c_void,
    data: *mut c_void,
    destroy: Option<ResourceDestroy>,
) {
    unsafe {
        (*resource).dispatcher = dispatcher;
        (*resource).object.implementation = implementation;
        (*resource).data = data;
        (*resource).destroy = destroy;
    }
}

/// Destroys a resource; `tell_client` confirms a client id with
/// `delete_id` (not when the whole client goes).
unsafe fn destroy_resource(r: *mut Resource, tell_client: bool) {
    // SAFETY: a live resource, freed here.
    unsafe {
        let c = (*r).client;
        let d = (*c).display;
        let id = (*r).object.id;
        (*c).resources.remove(&id);
        server_side(|| {
            signal_emit(&raw mut (*r).destroy_signal, r.cast());
            if let Some(f) = (*r).destroy {
                f(r);
            }
        });
        if tell_client {
            (*d).core.destroy_resource((*c).id, id);
        }
        drop(Box::from_raw(r));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_destroy(resource: *mut Resource) {
    if !resource.is_null() {
        unsafe { destroy_resource(resource, true) };
    }
}

unsafe fn post(resource: *mut Resource, opcode: u32, args: *mut WlArgument) {
    // SAFETY: a live resource and an argument array matching the event.
    unsafe {
        let c = (*resource).client;
        let d = (*c).display;
        let iface = &*(*resource).object.interface;
        let Some(msg) = iface.events().get(opcode as usize) else {
            util::log("wl_resource_post_event: no such event");
            return;
        };
        let list = match args::from_c(msg, args, |o| (*(o as *mut Resource)).object.id) {
            Ok(l) => l,
            Err(_) => {
                util::log("wl_resource_post_event: bad arguments");
                return;
            }
        };
        let n = list.len();
        log_message(d, 1, resource, opcode, core::slice::from_raw_parts(args, n));
        if (*d).core.send_event((*c).id, (*resource).object.id, opcode as u16, list).is_err() {
            wl_client_post_no_memory(c);
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_post_event_array(resource: *mut Resource, opcode: u32, args: *mut WlArgument) {
    unsafe { post(resource, opcode, args) };
}

/// Events are buffered until the next flush either way.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_queue_event_array(resource: *mut Resource, opcode: u32, args: *mut WlArgument) {
    unsafe { post(resource, opcode, args) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_nomad_resource_post_error(resource: *mut Resource, code: u32, msg: *const c_char) {
    // SAFETY: a live resource and a C string.
    unsafe {
        let c = (*resource).client;
        let m = core::ffi::CStr::from_ptr(msg).to_str().unwrap_or("error");
        (*(*c).display).core.post_error((*c).id, (*resource).object.id, code, m);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_post_no_memory(resource: *mut Resource) {
    unsafe { wl_client_post_no_memory((*resource).client) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_get_id(resource: *const Resource) -> u32 {
    unsafe { (*resource).object.id }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_get_link(resource: *mut Resource) -> *mut WlList {
    unsafe { &raw mut (*resource).link }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_from_link(link: *mut WlList) -> *mut Resource {
    let off = core::mem::offset_of!(Resource, link);
    (link as *mut u8).wrapping_sub(off).cast()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_find_for_client(list: *mut WlList, client: *mut Client) -> *mut Resource {
    // SAFETY: a list of resource links.
    unsafe {
        let mut e = (*list).next;
        while e != list {
            let r = wl_resource_from_link(e);
            if (*r).client == client {
                return r;
            }
            e = (*e).next;
        }
    }
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_get_client(resource: *mut Resource) -> *mut Client {
    unsafe { (*resource).client }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_set_user_data(resource: *mut Resource, data: *mut c_void) {
    unsafe { (*resource).data = data };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_get_user_data(resource: *mut Resource) -> *mut c_void {
    unsafe { (*resource).data }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_get_version(resource: *const Resource) -> c_int {
    unsafe { (*resource).version as c_int }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_set_destructor(resource: *mut Resource, destroy: Option<ResourceDestroy>) {
    unsafe { (*resource).destroy = destroy };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_instance_of(resource: *mut Resource, interface: *const Interface, implementation: *const c_void) -> c_int {
    // SAFETY: a live resource and a static table.
    unsafe { ((*(*resource).object.interface).same(&*interface) && (*resource).object.implementation == implementation) as c_int }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_get_class(resource: *const Resource) -> *const c_char {
    unsafe { (*(*resource).object.interface).name }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_get_interface(resource: *mut Resource) -> *const Interface {
    unsafe { (*resource).object.interface }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_add_destroy_listener(resource: *mut Resource, listener: *mut WlListener) {
    unsafe { signal_add(&raw mut (*resource).destroy_signal, listener) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_resource_get_destroy_listener(resource: *mut Resource, notify: Option<Notify>) -> *mut WlListener {
    unsafe { signal_get(&raw mut (*resource).destroy_signal, notify) }
}

// ---------------------------------------------------------------------------
// wl_global
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_global_create(
    display: *mut Display,
    interface: *const Interface,
    version: c_int,
    data: *mut c_void,
    bind: Option<Bind>,
) -> *mut Global {
    // SAFETY: a live display and a static table.
    unsafe {
        let iface = &*interface;
        if version < 1 || version > iface.version {
            util::log("wl_global_create: version out of the interface's range");
            return core::ptr::null_mut();
        }
        let g = Box::into_raw(Box::new(Global {
            display,
            iface,
            version: version as u32,
            data,
            bind,
            name: 0,
            removed: false,
            withdrawn: None,
        }));
        // Filed before the core announces it: the filter looks it up.
        let name = (*display).core.globals_next_name();
        (*g).name = name;
        tables(display).globals.insert(name, g);
        let made = (*display).core.create_global(iface, version as u32);
        debug_assert_eq!(made, name);
        g
    }
}

/// Deprecated: `wl_global_create` at the interface's version.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_add_global(
    display: *mut Display,
    interface: *const Interface,
    data: *mut c_void,
    bind: Option<Bind>,
) -> *mut Global {
    unsafe { wl_global_create(display, interface, (*interface).version, data, bind) }
}

/// Deprecated: `wl_global_destroy`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_remove_global(_display: *mut Display, global: *mut Global) {
    unsafe { wl_global_destroy(global) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_global_remove(global: *mut Global) {
    // SAFETY: a live global.
    unsafe {
        if (*global).removed {
            util::log("wl_global_remove: called twice");
            return;
        }
        (*global).removed = true;
        (*(*global).display).core.remove_global((*global).name);
        if let Some(f) = (*global).withdrawn {
            f(global);
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_global_set_withdrawn_listener(global: *mut Global, func: Option<unsafe extern "C" fn(*mut Global)>) {
    unsafe { (*global).withdrawn = func };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_global_destroy(global: *mut Global) {
    // SAFETY: a live global, freed here.
    unsafe {
        let d = (*global).display;
        if !(*global).removed {
            (*global).removed = true;
            (*d).core.remove_global((*global).name);
        }
        tables(d).globals.remove(&(*global).name);
        drop(Box::from_raw(global));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_global_get_interface(global: *const Global) -> *const Interface {
    unsafe { (*global).iface }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_global_get_name(global: *const Global, _client: *const Client) -> u32 {
    unsafe { (*global).name }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_global_get_version(global: *const Global) -> u32 {
    unsafe { (*global).version }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_global_get_display(global: *const Global) -> *mut Display {
    unsafe { (*global).display }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_global_get_user_data(global: *const Global) -> *mut c_void {
    unsafe { (*global).data }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_global_set_user_data(global: *mut Global, data: *mut c_void) {
    unsafe { (*global).data = data };
}

/// `wl_fixes.ack_global_remove`: the core keeps no per-client record of
/// removed globals, so there is nothing to release.
#[unsafe(no_mangle)]
pub extern "C" fn wl_fixes_handle_ack_global_remove(_fixes: *mut Resource, _registry: *mut Resource, _name: u32) {}

// ---------------------------------------------------------------------------
// The event loop
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceKind {
    Idle,
    Timer,
}

/// `struct wl_event_source`.
pub struct Source {
    kind: SourceKind,
    lp: *mut EventLoop,
    func: *const c_void,
    data: *mut c_void,
    /// A timer's deadline (ms on [`now_ms`]'s clock); `None`: disarmed.
    deadline: Option<u64>,
    /// Removed while its own callback ran: freed when the call returns.
    removed: bool,
}

/// `struct wl_event_loop`.
pub struct EventLoop {
    /// The display whose clients this loop serves (null for a loop of
    /// its own).
    display: *mut Display,
    idles: Vec<*mut Source>,
    timers: Vec<*mut Source>,
    /// The source whose callback is running.
    running: *mut Source,
    destroy_signal: WlSignal,
}

fn now_ms() -> u64 {
    #[cfg(target_os = "none")]
    {
        let freq = nomad::time::time_freq().unwrap_or(1000).max(1000) as u64;
        let now = nomad::time::time_now().unwrap_or(0) as u64;
        now / (freq / 1000)
    }
    #[cfg(not(target_os = "none"))]
    {
        extern crate std;
        std::thread_local! {
            static START: std::time::Instant = std::time::Instant::now();
        }
        START.with(|s| s.elapsed().as_millis() as u64)
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wl_event_loop_create() -> *mut EventLoop {
    let l = Box::into_raw(Box::new(EventLoop {
        display: core::ptr::null_mut(),
        idles: Vec::new(),
        timers: Vec::new(),
        running: core::ptr::null_mut(),
        destroy_signal: WlSignal { listener_list: WlList::dangling() },
    }));
    // SAFETY: just allocated.
    unsafe { signal_init(&raw mut (*l).destroy_signal) };
    l
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_event_loop_destroy(lp: *mut EventLoop) {
    if lp.is_null() {
        return;
    }
    // SAFETY: a loop from wl_event_loop_create, unused afterwards.
    unsafe {
        signal_emit(&raw mut (*lp).destroy_signal, lp.cast());
        let l = Box::from_raw(lp);
        for s in l.idles.into_iter().chain(l.timers) {
            drop(Box::from_raw(s));
        }
    }
}

fn new_source(lp: *mut EventLoop, kind: SourceKind, func: *const c_void, data: *mut c_void) -> *mut Source {
    Box::into_raw(Box::new(Source { kind, lp, func, data, deadline: None, removed: false }))
}

/// No descriptors to watch on nomad: NULL.
#[unsafe(no_mangle)]
pub extern "C" fn wl_event_loop_add_fd(_lp: *mut EventLoop, _fd: c_int, _mask: u32, _func: *const c_void, _data: *mut c_void) -> *mut Source {
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "C" fn wl_event_source_fd_update(_source: *mut Source, _mask: u32) -> c_int {
    -1
}

/// No POSIX signals on nomad: NULL.
#[unsafe(no_mangle)]
pub extern "C" fn wl_event_loop_add_signal(_lp: *mut EventLoop, _signal: c_int, _func: *const c_void, _data: *mut c_void) -> *mut Source {
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_event_loop_add_timer(lp: *mut EventLoop, func: *const c_void, data: *mut c_void) -> *mut Source {
    let s = new_source(lp, SourceKind::Timer, func, data);
    unsafe { (*lp).timers.push(s) };
    s
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_event_source_timer_update(source: *mut Source, ms_delay: c_int) -> c_int {
    // SAFETY: a live timer source.
    unsafe {
        if (*source).kind != SourceKind::Timer {
            return -1;
        }
        (*source).deadline = (ms_delay > 0).then(|| now_ms() + ms_delay as u64);
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_event_loop_add_idle(lp: *mut EventLoop, func: *const c_void, data: *mut c_void) -> *mut Source {
    let s = new_source(lp, SourceKind::Idle, func, data);
    unsafe { (*lp).idles.push(s) };
    s
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_event_source_remove(source: *mut Source) -> c_int {
    if source.is_null() {
        return 0;
    }
    // SAFETY: a live source.
    unsafe {
        let lp = (*source).lp;
        (*lp).idles.retain(|&s| s != source);
        (*lp).timers.retain(|&s| s != source);
        if (*lp).running == source {
            (*source).removed = true;
        } else {
            drop(Box::from_raw(source));
        }
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn wl_event_source_check(_source: *mut Source) {}

/// Runs one source's callback; an idle source is used up by it.
unsafe fn run_source(lp: *mut EventLoop, s: *mut Source) {
    // SAFETY: a live loop and a source just taken off (idle) or found
    // in (timer) its list.
    unsafe {
        (*lp).running = s;
        match (*s).kind {
            SourceKind::Idle => {
                let f: unsafe extern "C" fn(*mut c_void) = core::mem::transmute((*s).func);
                server_side(|| f((*s).data));
            }
            SourceKind::Timer => {
                let f: unsafe extern "C" fn(*mut c_void) -> c_int = core::mem::transmute((*s).func);
                server_side(|| f((*s).data));
            }
        }
        (*lp).running = core::ptr::null_mut();
        if (*s).removed || (*s).kind == SourceKind::Idle {
            drop(Box::from_raw(s));
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_event_loop_dispatch_idle(lp: *mut EventLoop) {
    // SAFETY: a live loop; idles added by an idle run in this pass too,
    // as upstream does.
    unsafe {
        while !(*lp).idles.is_empty() {
            let s = (*lp).idles.remove(0);
            run_source(lp, s);
        }
    }
}

unsafe fn run_timers(lp: *mut EventLoop) {
    let now = now_ms();
    // SAFETY: a live loop; each due timer is disarmed before it runs.
    unsafe {
        let due: Vec<*mut Source> = (*lp).timers.iter().copied().filter(|&s| (*s).deadline.is_some_and(|d| d <= now)).collect();
        for s in due {
            if !(*lp).timers.contains(&s) {
                continue; // removed by an earlier timer
            }
            (*s).deadline = None;
            run_source(lp, s);
        }
    }
}

/// Waits up to `timeout` ms (-1: no limit) for client traffic or the
/// next timer, then runs what is due. 0, or -1 when the display's
/// channel failed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_event_loop_dispatch(lp: *mut EventLoop, timeout: c_int) -> c_int {
    // SAFETY: a live loop (and its display, if any).
    unsafe {
        wl_event_loop_dispatch_idle(lp);
        let mut wait = if timeout < 0 { None } else { Some(timeout as u64) };
        let now = now_ms();
        for &s in &(*lp).timers {
            if let Some(d) = (*s).deadline {
                let left = d.saturating_sub(now);
                wait = Some(wait.map_or(left, |w| w.min(left)));
            }
        }
        let d = (*lp).display;
        let mut status = 0;
        if !d.is_null() {
            let wait = wait.map(|w| w.min(u32::MAX as u64) as u32);
            if (*d).core.dispatch_until(wait).is_err() {
                status = -1;
            }
            process(d);
            (*d).core.flush_all();
            process(d);
        }
        run_timers(lp);
        wl_event_loop_dispatch_idle(lp);
        status
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wl_event_loop_get_fd(_lp: *mut EventLoop) -> c_int {
    -1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_event_loop_add_destroy_listener(lp: *mut EventLoop, listener: *mut WlListener) {
    unsafe { signal_add(&raw mut (*lp).destroy_signal, listener) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_event_loop_get_destroy_listener(lp: *mut EventLoop, notify: Option<Notify>) -> *mut WlListener {
    unsafe { signal_get(&raw mut (*lp).destroy_signal, notify) }
}

// ---------------------------------------------------------------------------
// wl_shm
// ---------------------------------------------------------------------------

/// `struct wl_shm_pool`: a mapped pool shared by its resource and its
/// buffers.
pub struct Pool {
    display: *mut Display,
    pool: Option<ShmPool>,
    refs: usize,
}

/// `struct wl_shm_buffer`.
pub struct ShmBufferC {
    pool: *mut Pool,
    geometry: ShmBuffer,
    /// The resource (until destroyed) plus `wl_shm_buffer_ref`s.
    refs: usize,
}

unsafe fn pool_unref(p: *mut Pool) {
    // SAFETY: a live pool, freed with its last reference.
    unsafe {
        (*p).refs -= 1;
        if (*p).refs == 0 {
            if let Some(pool) = (*p).pool.take() {
                pool.close((*(*p).display).core.link_mut());
            }
            drop(Box::from_raw(p));
        }
    }
}

unsafe fn buffer_unref(b: *mut ShmBufferC) {
    // SAFETY: a live buffer, freed with its last reference.
    unsafe {
        (*b).refs -= 1;
        if (*b).refs == 0 {
            pool_unref((*b).pool);
            drop(Box::from_raw(b));
        }
    }
}

unsafe extern "C" fn shm_bind(client: *mut Client, data: *mut c_void, version: u32, id: u32) {
    // SAFETY: called by `process` with a live client.
    unsafe {
        let d = data as *mut Display;
        let r = wl_resource_create(client, &WL_SHM_INTERFACE, version as c_int, id);
        if r.is_null() {
            wl_client_post_no_memory(client);
            return;
        }
        wl_resource_set_dispatcher(r, Some(shm_dispatch), core::ptr::null(), d.cast(), None);
        for f in (*d).shm_formats.clone() {
            let mut a = [WlArgument { u: f }];
            post(r, wl_shm::evt::FORMAT as u32, a.as_mut_ptr());
        }
    }
}

unsafe extern "C" fn shm_dispatch(_impl: *const c_void, target: *mut c_void, opcode: u32, _msg: *const Message, args: *mut WlArgument) -> c_int {
    let r = target as *mut Resource;
    // SAFETY: called by `request` with the live resource and its args.
    unsafe {
        match opcode as u16 {
            wl_shm::req::CREATE_POOL => {
                let (id, fd, size) = ((*args).u, (*args.add(1)).i, (*args.add(2)).i);
                let Some(frame) = fdtab::take(fd) else {
                    shm_error(r, wl_shm::enums::error::INVALID_FD, c"invalid fd");
                    return 0;
                };
                let c = (*r).client;
                let d = (*c).display;
                let pool = match ShmPool::open((*d).core.link_mut(), frame, size) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = e.reason;
                        shm_error(r, e.code, c"invalid pool");
                        return 0;
                    }
                };
                let pr = wl_resource_create(c, &WL_SHM_POOL_INTERFACE, (*r).version as c_int, id);
                if pr.is_null() {
                    pool.close((*d).core.link_mut());
                    wl_client_post_no_memory(c);
                    return 0;
                }
                let p = Box::into_raw(Box::new(Pool { display: d, pool: Some(pool), refs: 1 }));
                wl_resource_set_dispatcher(pr, Some(pool_dispatch), core::ptr::null(), p.cast(), Some(pool_resource_destroyed));
            }
            wl_shm::req::RELEASE => wl_resource_destroy(r),
            _ => {}
        }
    }
    0
}

unsafe fn shm_error(r: *mut Resource, code: u32, msg: &core::ffi::CStr) {
    unsafe { wl_nomad_resource_post_error(r, code, msg.as_ptr()) };
}

unsafe extern "C" fn pool_resource_destroyed(r: *mut Resource) {
    unsafe { pool_unref((*r).data as *mut Pool) };
}

unsafe extern "C" fn pool_dispatch(_impl: *const c_void, target: *mut c_void, opcode: u32, _msg: *const Message, args: *mut WlArgument) -> c_int {
    let r = target as *mut Resource;
    // SAFETY: called by `request` with the live resource and its args.
    unsafe {
        let p = (*r).data as *mut Pool;
        match opcode as u16 {
            wl_shm_pool::req::CREATE_BUFFER => {
                let a = |i: usize| (*args.add(i)).i;
                let id = (*args).u;
                let geometry = ShmBuffer { offset: a(1), width: a(2), height: a(3), stride: a(4), format: (*args.add(5)).u };
                let d = (*p).display;
                if !(*d).shm_formats.contains(&geometry.format) {
                    shm_error(r, wl_shm::enums::error::INVALID_FORMAT, c"invalid format");
                    return 0;
                }
                let Some(pool) = (*p).pool.as_ref() else { return 0 };
                if let Err(e) = pool.check_buffer(&geometry) {
                    shm_error(r, e.code, c"invalid width, height or stride");
                    return 0;
                }
                let br = wl_resource_create((*r).client, &WL_BUFFER_INTERFACE, 1, id);
                if br.is_null() {
                    wl_client_post_no_memory((*r).client);
                    return 0;
                }
                (*p).refs += 1;
                let b = Box::into_raw(Box::new(ShmBufferC { pool: p, geometry, refs: 1 }));
                wl_resource_set_dispatcher(br, Some(buffer_dispatch), core::ptr::null(), b.cast(), Some(buffer_resource_destroyed));
            }
            wl_shm_pool::req::DESTROY => wl_resource_destroy(r),
            wl_shm_pool::req::RESIZE => {
                let size = (*args).i;
                if let Some(pool) = (*p).pool.as_mut()
                    && let Err(e) = pool.resize(size)
                {
                    shm_error(r, e.code, c"invalid size");
                }
            }
            _ => {}
        }
    }
    0
}

unsafe extern "C" fn buffer_resource_destroyed(r: *mut Resource) {
    unsafe { buffer_unref((*r).data as *mut ShmBufferC) };
}

unsafe extern "C" fn buffer_dispatch(_impl: *const c_void, target: *mut c_void, opcode: u32, _msg: *const Message, _args: *mut WlArgument) -> c_int {
    if opcode as u16 == wl_buffer::req::DESTROY {
        unsafe { wl_resource_destroy(target as *mut Resource) };
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_init_shm(display: *mut Display) -> c_int {
    let g = unsafe { wl_global_create(display, &WL_SHM_INTERFACE, 2, display.cast(), Some(shm_bind)) };
    if g.is_null() { -1 } else { 0 }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_display_add_shm_format(display: *mut Display, format: u32) -> *mut u32 {
    // SAFETY: a live display.
    unsafe {
        let f = &mut (*display).shm_formats;
        if !f.contains(&format) {
            f.push(format);
        }
        let i = f.iter().position(|&x| x == format).expect("present");
        &raw mut f[i]
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_shm_buffer_get(resource: *mut Resource) -> *mut ShmBufferC {
    // SAFETY: a live resource (or null).
    unsafe {
        if resource.is_null() || (*resource).dispatcher.map(|f| f as usize) != Some(buffer_dispatch as Dispatcher as usize) {
            return core::ptr::null_mut();
        }
        (*resource).data.cast()
    }
}

/// The pool is mapped pinned: a client that pulls its frame cannot make
/// reads fault, so there is nothing to guard.
#[unsafe(no_mangle)]
pub extern "C" fn wl_shm_buffer_begin_access(_buffer: *mut ShmBufferC) {}

#[unsafe(no_mangle)]
pub extern "C" fn wl_shm_buffer_end_access(_buffer: *mut ShmBufferC) {}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_shm_buffer_get_data(buffer: *mut ShmBufferC) -> *mut c_void {
    // SAFETY: a live buffer; its pool's mapping lives while it does.
    unsafe {
        match (*(*buffer).pool).pool.as_ref() {
            Some(p) => p.data().add((*buffer).geometry.offset as usize).cast(),
            None => core::ptr::null_mut(),
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_shm_buffer_get_stride(buffer: *const ShmBufferC) -> i32 {
    unsafe { (*buffer).geometry.stride }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_shm_buffer_get_format(buffer: *const ShmBufferC) -> u32 {
    unsafe { (*buffer).geometry.format }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_shm_buffer_get_width(buffer: *const ShmBufferC) -> i32 {
    unsafe { (*buffer).geometry.width }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_shm_buffer_get_height(buffer: *const ShmBufferC) -> i32 {
    unsafe { (*buffer).geometry.height }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_shm_buffer_ref(buffer: *mut ShmBufferC) -> *mut ShmBufferC {
    unsafe { (*buffer).refs += 1 };
    buffer
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_shm_buffer_unref(buffer: *mut ShmBufferC) {
    if !buffer.is_null() {
        unsafe { buffer_unref(buffer) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_shm_buffer_ref_pool(buffer: *mut ShmBufferC) -> *mut Pool {
    // SAFETY: a live buffer.
    unsafe {
        let p = (*buffer).pool;
        (*p).refs += 1;
        p
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wl_shm_pool_unref(pool: *mut Pool) {
    unsafe { pool_unref(pool) };
}

/// Deprecated (a buffer without a pool): not supported.
#[unsafe(no_mangle)]
pub extern "C" fn wl_shm_buffer_create(_client: *mut Client, _id: u32, _w: i32, _h: i32, _stride: i32, _format: u32) -> *mut ShmBufferC {
    core::ptr::null_mut()
}

/// Host tests: the server's link (to hand a door to a client link).
#[cfg(not(target_os = "none"))]
pub unsafe fn core_link<'a>(display: *mut Display) -> &'a mut CLink {
    unsafe { (*display).core.link_mut() }
}
