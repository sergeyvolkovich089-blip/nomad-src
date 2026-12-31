//! The server half: what libwayland-server does, on nomad IPC.
//!
//! A [`Server`] owns one listening channel. Every client talks to it
//! through a door minted with that client's badge, so one blocking
//! receive serves the whole event loop — the nomad shape of `epoll` over
//! client sockets. Per client the server keeps a [`Connection`] and the
//! resource map.
//!
//! The core protocol is handled inside, as libwayland-server does:
//! `wl_display.sync`, `wl_display.get_registry`, `wl_registry.bind`
//! (validated against the globals), `delete_id`, and protocol errors
//! (`invalid_object`, `invalid_method`), which disconnect the client
//! after the error event is flushed. Everything else reaches the
//! compositor as a [`ServerEvent`].

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::conn::{ConnError, Connection, Flush};
use crate::iface::Interface;
use crate::link::{door, split, word, Convey, Envelope, Link, LinkError};
use crate::map::{ObjectMap, Range, SERVER_ID_START};
use crate::protocol::wayland::{
    wl_callback, wl_display, wl_registry, WL_DISPLAY_INTERFACE, WL_REGISTRY_INTERFACE,
};
use crate::ring::{Frame, Side};
use crate::wire::{Arg, ArgType, Signature};
use nomad::caps::Cap;

/// A client's identity within one server.
pub type ClientId = u32;

/// The badge tag of personal doors (`"WL"` in the top bytes).
pub const CLIENT_BADGE_TAG: u64 = 0x574C << 48;
/// The badge of public doors handed out by [`Server::public_door`]
/// (`"WP"` in the top bytes).
pub const PUBLIC_BADGE: u64 = 0x5750 << 48;
/// The largest connection frame accepted (pages).
pub const MAX_FRAME_PAGES: usize = 64;

/// REFUSE reasons.
pub mod refuse {
    pub const TOO_MANY_CLIENTS: u64 = 1;
    pub const KERNEL: u64 = 2;
}

/// `wl_display.error` codes.
pub mod display_error {
    pub const INVALID_OBJECT: u32 = 0;
    pub const INVALID_METHOD: u32 = 1;
    pub const NO_MEMORY: u32 = 2;
    pub const IMPLEMENTATION: u32 = 3;
}

/// What the compositor has to act on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerEvent {
    /// A client finished the handshake.
    Connected(ClientId),
    /// A client bound a global; `id` is its new resource.
    Bind { client: ClientId, global: u32, interface: &'static Interface, id: u32, version: u32 },
    /// A request for a compositor-implemented object. New ids in `args`
    /// are already live resources.
    Request { client: ClientId, object: u32, interface: &'static Interface, opcode: u16, args: Vec<Arg> },
    /// A client is gone; its resources are freed.
    Disconnected(ClientId),
}

/// Why a server call failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerError {
    Link(LinkError),
    NoClient(ClientId),
    NoObject(u32),
    BadEvent,
    Conn(ConnError),
}

impl From<LinkError> for ServerError {
    fn from(e: LinkError) -> Self {
        ServerError::Link(e)
    }
}

struct Resource {
    iface: &'static Interface,
    version: u32,
}

struct Client {
    /// `None` until FRAME arrives.
    conn: Option<Connection>,
    /// The client's event channel sender (until FRAME it is held here).
    events: Cap,
    objects: ObjectMap<Resource>,
    /// Disconnect once the output is flushed (after a protocol error).
    doomed: bool,
}

struct Global {
    name: u32,
    iface: &'static Interface,
    version: u32,
    live: bool,
}

/// Decides whether a client sees a global (`wl_display_set_global_filter`):
/// `(client, interface, name) -> visible`.
pub type GlobalFilter = alloc::boxed::Box<dyn Fn(ClientId, &'static Interface, u32) -> bool>;

/// A Wayland server.
pub struct Server<L: Link> {
    link: L,
    listener: Cap,
    clients: BTreeMap<ClientId, Client>,
    next_client: ClientId,
    globals: Vec<Global>,
    events: VecDeque<ServerEvent>,
    /// Clients with something to read (kicked or sent a capability).
    ready: VecDeque<ClientId>,
    serial: u32,
    max_clients: usize,
    filter: Option<GlobalFilter>,
}

impl<L: Link> Server<L> {
    /// A server with a fresh listening channel.
    pub fn new(mut link: L) -> Result<Self, ServerError> {
        let listener = link.create_channel()?;
        Ok(Self::with_listener(link, listener))
    }

    /// Uses a listening channel installed by the process launcher.
    pub fn with_listener(link: L, listener: Cap) -> Self {
        Server {
            link,
            listener,
            clients: BTreeMap::new(),
            next_client: 1,
            globals: Vec::new(),
            events: VecDeque::new(),
            ready: VecDeque::new(),
            serial: 0,
            max_clients: 1024,
            filter: None,
        }
    }

    /// Mints a public door: hand it to processes that may connect (the
    /// `WAYLAND_DISPLAY` of nomad).
    pub fn public_door(&mut self) -> Result<Cap, ServerError> {
        Ok(self.link.mint_sender(self.listener, PUBLIC_BADGE)?)
    }

    /// The next event serial (`wl_display_next_serial`).
    pub fn next_serial(&mut self) -> u32 {
        self.serial = self.serial.wrapping_add(1);
        self.serial
    }

    /// The current serial (`wl_display_get_serial`).
    pub fn serial(&self) -> u32 {
        self.serial
    }

    /// Installs (or clears) the filter that hides globals from clients.
    /// It applies to the `global` events sent from now on and to every
    /// bind.
    pub fn set_global_filter(&mut self, filter: Option<GlobalFilter>) {
        self.filter = filter;
    }

    fn visible(&self, client: ClientId, iface: &'static Interface, name: u32) -> bool {
        self.filter.as_ref().is_none_or(|f| f(client, iface, name))
    }

    /// The name the next [`Server::create_global`] will return.
    pub fn globals_next_name(&self) -> u32 {
        self.globals.len() as u32 + 1
    }

    /// Advertises a global; returns its name.
    pub fn create_global(&mut self, iface: &'static Interface, version: u32) -> u32 {
        let name = self.globals.len() as u32 + 1;
        self.globals.push(Global { name, iface, version, live: true });
        // Announce to every registry already bound.
        let regs: Vec<(ClientId, u32)> = self.registries();
        for (c, reg) in regs {
            if !self.visible(c, iface, name) {
                continue;
            }
            let args = alloc::vec![Arg::Uint(name), Arg::str(iface.name()), Arg::Uint(version)];
            let _ = self.send_event(c, reg, wl_registry::evt::GLOBAL, args);
        }
        name
    }

    /// Withdraws a global (`global_remove` to every registry).
    pub fn remove_global(&mut self, name: u32) {
        let Some(g) = self.globals.iter_mut().find(|g| g.name == name && g.live) else { return };
        g.live = false;
        let iface = g.iface;
        for (c, reg) in self.registries() {
            if !self.visible(c, iface, name) {
                continue;
            }
            let _ = self.send_event(c, reg, wl_registry::evt::GLOBAL_REMOVE, alloc::vec![Arg::Uint(name)]);
        }
    }

    fn registries(&self) -> Vec<(ClientId, u32)> {
        let mut out = Vec::new();
        for (&cid, c) in &self.clients {
            for (id, r) in c.objects.iter() {
                if r.iface.same(&WL_REGISTRY_INTERFACE) {
                    out.push((cid, id));
                }
            }
        }
        out
    }

    /// The interface and version of a client's resource.
    pub fn resource(&self, client: ClientId, id: u32) -> Option<(&'static Interface, u32)> {
        self.clients.get(&client)?.objects.get(id).map(|r| (r.iface, r.version))
    }

    /// Takes the next event for the compositor.
    pub fn next_event(&mut self) -> Option<ServerEvent> {
        self.events.pop_front()
    }

    /// Receives channel messages (blocking for the first one when
    /// `block`), reads every ready client and decodes its requests, and
    /// flushes. Returns the number of new [`ServerEvent`]s.
    pub fn dispatch(&mut self, block: bool) -> Result<usize, ServerError> {
        self.dispatch_until(if block { None } else { Some(0) })
    }

    /// [`Server::dispatch`] waiting at most `timeout_ms` for the first
    /// message (`None`: no limit, `Some(0)`: no wait).
    pub fn dispatch_until(&mut self, timeout_ms: Option<u32>) -> Result<usize, ServerError> {
        let before = self.events.len();
        if timeout_ms != Some(0) && self.ready.is_empty() {
            if let Some(env) = self.link.recv_until(self.listener, timeout_ms)? {
                if let Some(c) = self.route(env)
                    && !self.ready.contains(&c)
                {
                    self.ready.push_back(c);
                }
            }
        }
        self.drain_listener(false)?;
        while let Some(c) = self.ready.pop_front() {
            self.read_client(c);
        }
        self.flush_all();
        Ok(self.events.len() - before)
    }

    /// Routes every waiting listener message (blocking for the first
    /// one when `block`); clients with input join `ready`.
    fn drain_listener(&mut self, block: bool) -> Result<(), ServerError> {
        let mut first = block;
        loop {
            let env = match self.link.recv(self.listener, first) {
                Ok(Some(env)) => env,
                Ok(None) => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            first = false;
            if let Some(c) = self.route(env)
                && !self.ready.contains(&c) {
                    self.ready.push_back(c);
                }
        }
    }

    /// Handles one listener message; returns the client to read.
    fn route(&mut self, env: Envelope) -> Option<ClientId> {
        let (kind, aux) = split(env.word);
        if env.badge & (0xFFFF << 48) != CLIENT_BADGE_TAG {
            // Public door: only CONNECT is meaningful.
            match (kind, env.cap) {
                (door::CONNECT, Some(sender)) => self.accept(sender),
                (_, Some(c)) => self.link.release(c),
                _ => {}
            }
            return None;
        }
        let cid = (env.badge & 0xFFFF_FFFF) as ClientId;
        let Some(client) = self.clients.get_mut(&cid) else {
            // A door of a client that is gone.
            if let Some(c) = env.cap {
                self.link.release(c);
            }
            return None;
        };
        match (kind, env.cap, client.conn.is_some()) {
            (door::FRAME, Some(frame), false) => {
                self.attach_frame(cid, frame, aux);
                None
            }
            (_, cap, true) => {
                let conn = client.conn.as_mut().expect("checked");
                if let Some(c) = cap
                    && kind != door::CAP {
                        self.link.release(c);
                        return Some(cid);
                    }
                conn.deliver(env, &mut self.link);
                Some(cid)
            }
            (door::BYE, _, false) => {
                self.drop_client(cid, false);
                None
            }
            (_, cap, false) => {
                // Anything else before FRAME is a broken handshake.
                if let Some(c) = cap {
                    self.link.release(c);
                }
                self.drop_client(cid, false);
                None
            }
        }
    }

    fn accept(&mut self, sender: Cap) {
        if self.clients.len() >= self.max_clients {
            let _ = self.link.try_send(sender, word(door::REFUSE, refuse::TOO_MANY_CLIENTS), None);
            self.link.release(sender);
            return;
        }
        let cid = self.next_client;
        self.next_client = self.next_client.wrapping_add(1).max(1);
        let personal = match self.link.mint_sender(self.listener, CLIENT_BADGE_TAG | cid as u64) {
            Ok(p) => p,
            Err(_) => {
                let _ = self.link.try_send(sender, word(door::REFUSE, refuse::KERNEL), None);
                self.link.release(sender);
                return;
            }
        };
        if self.link.try_send(sender, word(door::ACCEPT, cid as u64), Some((personal, Convey::Move))).is_err() {
            self.link.release(personal);
            self.link.release(sender);
            return;
        }
        self.clients.insert(cid, Client { conn: None, events: sender, objects: ObjectMap::new(), doomed: false });
    }

    fn attach_frame(&mut self, cid: ClientId, frame: Cap, _claimed_pages: u64) {
        // The page count comes from the kernel, never from the client.
        let mapped = match self.link.frame_pages(frame) {
            Ok(p) if (2..=MAX_FRAME_PAGES).contains(&p) => self.link.map(frame, p, true),
            Ok(_) => Err(LinkError::Kernel(0)),
            Err(e) => Err(e),
        };
        let mapped = match mapped {
            Ok(m) => m,
            Err(_) => {
                self.link.release(frame);
                self.drop_client(cid, true);
                return;
            }
        };
        // SAFETY: mapped read-write for the frame's real length.
        let f = match unsafe { Frame::attach(mapped.base, mapped.len) } {
            Ok(f) => f,
            Err(_) => {
                self.link.unmap(mapped);
                self.link.release(frame);
                self.drop_client(cid, true);
                return;
            }
        };
        let client = self.clients.get_mut(&cid).expect("caller checked");
        client.conn = Some(Connection::new(f, Side::Server, mapped, frame, client.events));
        client
            .objects
            .insert_at(1, Resource { iface: &WL_DISPLAY_INTERFACE, version: 1 })
            .ok()
            .expect("fresh map");
        self.events.push_back(ServerEvent::Connected(cid));
    }

    fn read_client(&mut self, cid: ClientId) {
        let mut retried = false;
        loop {
            let Some(client) = self.clients.get_mut(&cid) else { return };
            if client.doomed {
                return;
            }
            let Some(conn) = client.conn.as_mut() else { return };
            if conn.pump(&mut self.link).is_err() {
                self.drop_client(cid, true);
                return;
            }
            let h = match conn.peek() {
                Ok(Some(h)) => h,
                Ok(None) => {
                    if conn.peer_finished() {
                        self.drop_client(cid, true);
                    }
                    return;
                }
                Err(_) => {
                    self.drop_client(cid, true);
                    return;
                }
            };
            let Some(res) = client.objects.get(h.object) else {
                self.post_error(cid, h.object, display_error::INVALID_OBJECT, "invalid object");
                return;
            };
            let (iface, version) = (res.iface, res.version);
            let Some(msg) = iface.requests().get(h.opcode as usize) else {
                self.post_error(cid, h.object, display_error::INVALID_METHOD, "invalid method");
                return;
            };
            if msg.since() > version {
                self.post_error(cid, h.object, display_error::INVALID_METHOD, "request needs a newer version");
                return;
            }
            let args = match conn.take(h, msg.signature()) {
                Ok(a) => a,
                Err(ConnError::NeedCaps) if !retried => {
                    // The capabilities ride the listener: drain it once.
                    retried = true;
                    if self.drain_listener(false).is_err() {
                        return;
                    }
                    continue;
                }
                Err(_) => {
                    self.post_error(cid, h.object, display_error::INVALID_METHOD, "malformed request");
                    return;
                }
            };
            retried = false;
            // Object arguments must name live resources; new ids become
            // resources now (insert_at enforces libwayland's id rules).
            let sig: Vec<_> = Signature::new(msg.signature()).collect();
            let mut bad = false;
            for (i, a) in args.iter().enumerate() {
                match a {
                    Arg::Object(0) => {}
                    Arg::Object(id) if client.objects.get(*id).is_none() => bad = true,
                    Arg::NewId(id) if sig[i].ty == ArgType::NewId => {
                        let child = msg.arg_interface(i).map(|t| (t, version));
                        if let Some((t, v)) = child
                            && client.objects.insert_at(*id, Resource { iface: t, version: v }).is_err() {
                                bad = true;
                            }
                    }
                    _ => {}
                }
            }
            if bad {
                self.post_error(cid, h.object, display_error::INVALID_OBJECT, "invalid object or new id");
                return;
            }
            if iface.same(&WL_DISPLAY_INTERFACE) {
                self.display_request(cid, h.opcode, &args);
            } else if iface.same(&WL_REGISTRY_INTERFACE) {
                self.registry_request(cid, h.object, &args);
            } else {
                self.events.push_back(ServerEvent::Request { client: cid, object: h.object, interface: iface, opcode: h.opcode, args });
            }
        }
    }

    fn display_request(&mut self, cid: ClientId, opcode: u16, args: &[Arg]) {
        match opcode {
            wl_display::req::SYNC => {
                let cb = args[0].as_object().unwrap_or(0);
                let serial = self.next_serial();
                let _ = self.send_event(cid, cb, wl_callback::evt::DONE, alloc::vec![Arg::Uint(serial)]);
                self.destroy_resource(cid, cb);
            }
            wl_display::req::GET_REGISTRY => {
                let reg = args[0].as_object().unwrap_or(0);
                let globals: Vec<(u32, &'static Interface, u32)> = self
                    .globals
                    .iter()
                    .filter(|g| g.live && self.visible(cid, g.iface, g.name))
                    .map(|g| (g.name, g.iface, g.version))
                    .collect();
                for (name, iface, version) in globals {
                    let a = alloc::vec![Arg::Uint(name), Arg::str(iface.name()), Arg::Uint(version)];
                    let _ = self.send_event(cid, reg, wl_registry::evt::GLOBAL, a);
                }
            }
            _ => {}
        }
    }

    fn registry_request(&mut self, cid: ClientId, registry: u32, args: &[Arg]) {
        // bind(name: u, interface: s, version: u, id: n)
        let (Some(name), Some(iname), Some(version), Some(id)) =
            (args[0].as_uint(), args[1].as_str(), args[2].as_uint(), args[3].as_object())
        else {
            self.post_error(cid, registry, display_error::INVALID_METHOD, "malformed bind");
            return;
        };
        let Some(g) = self.globals.iter().find(|g| g.name == name && g.live && self.visible(cid, g.iface, g.name)) else {
            self.post_error(cid, registry, display_error::INVALID_OBJECT, "invalid global");
            return;
        };
        if g.iface.name() != iname || version == 0 || version > g.version {
            self.post_error(cid, registry, display_error::INVALID_OBJECT, "invalid interface or version for global");
            return;
        }
        let iface = g.iface;
        let client = self.clients.get_mut(&cid).expect("live client");
        if client.objects.insert_at(id, Resource { iface, version }).is_err() {
            self.post_error(cid, registry, display_error::INVALID_OBJECT, "invalid new id");
            return;
        }
        self.events.push_back(ServerEvent::Bind { client: cid, global: name, interface: iface, id, version });
    }

    /// Creates a resource (`wl_resource_create`). With `id == 0` the
    /// server allocates one in its own range. A client-chosen `id` names
    /// the object the client created with a request's or a bind's
    /// `new_id`: the library already reserved it, and this call confirms
    /// its interface and sets its version. Returns the id.
    pub fn create_resource(&mut self, client: ClientId, iface: &'static Interface, version: u32, id: u32) -> Result<u32, ServerError> {
        let c = self.clients.get_mut(&client).ok_or(ServerError::NoClient(client))?;
        if id == 0 {
            return Ok(c.objects.alloc(Range::Server, Resource { iface, version }));
        }
        if let Some(r) = c.objects.get_mut(id) {
            if !r.iface.same(iface) {
                return Err(ServerError::NoObject(id));
            }
            r.version = version;
            return Ok(id);
        }
        c.objects.insert_at(id, Resource { iface, version }).map_err(|_| ServerError::NoObject(id))?;
        Ok(id)
    }

    /// The resources of a client (ids, ascending by range).
    pub fn resources(&self, client: ClientId) -> Vec<u32> {
        self.clients.get(&client).map(|c| c.objects.iter().map(|(id, _)| id).collect()).unwrap_or_default()
    }

    /// Queues an event. An `Arg::NewId(0)` placeholder becomes a new
    /// server-allocated resource of the event's table interface; a
    /// non-zero `Arg::NewId` names a resource made beforehand with
    /// [`Server::create_resource`] (the libwayland-server order). The
    /// last new id is returned.
    pub fn send_event(&mut self, client: ClientId, object: u32, opcode: u16, mut args: Vec<Arg>) -> Result<Option<u32>, ServerError> {
        let c = self.clients.get_mut(&client).ok_or(ServerError::NoClient(client))?;
        let r = c.objects.get(object).ok_or(ServerError::NoObject(object))?;
        let (iface, version) = (r.iface, r.version);
        let msg = iface.events().get(opcode as usize).ok_or(ServerError::BadEvent)?;
        if msg.since() > version {
            return Err(ServerError::BadEvent);
        }
        let mut allocated: Vec<u32> = Vec::new();
        let unwind = |c: &mut Client, ids: &[u32]| {
            for &id in ids {
                c.objects.remove(id);
            }
        };
        let mut new_id = None;
        for (i, a) in args.iter_mut().enumerate() {
            if let Arg::NewId(existing) = a {
                let Some(child) = msg.arg_interface(i) else {
                    unwind(c, &allocated);
                    return Err(ServerError::BadEvent);
                };
                if *existing != 0 {
                    if !c.objects.get(*existing).is_some_and(|r| r.iface.same(child)) {
                        unwind(c, &allocated);
                        return Err(ServerError::NoObject(*existing));
                    }
                    new_id = Some(*existing);
                    continue;
                }
                let id = c.objects.alloc(Range::Server, Resource { iface: child, version });
                *a = Arg::NewId(id);
                allocated.push(id);
                new_id = Some(id);
            }
        }
        let Some(conn) = c.conn.as_mut() else {
            unwind(c, &allocated);
            return Err(ServerError::NoClient(client));
        };
        let r = conn.queue(object, opcode, msg.signature(), &args);
        if r.is_err() {
            unwind(c, &allocated);
        }
        match r {
            Ok(()) => Ok(new_id),
            Err(ConnError::Overflow) => {
                // The client stopped reading: libwayland-server drops it.
                c.doomed = true;
                Err(ServerError::Conn(ConnError::Overflow))
            }
            Err(e) => Err(ServerError::Conn(e)),
        }
    }

    /// Frees a resource; a client-allocated id is confirmed with
    /// `wl_display.delete_id` so the client may reuse it.
    pub fn destroy_resource(&mut self, client: ClientId, id: u32) {
        let Some(c) = self.clients.get_mut(&client) else { return };
        if c.objects.remove(id).is_none() {
            return;
        }
        if id < SERVER_ID_START {
            let _ = self.send_event(client, 1, wl_display::evt::DELETE_ID, alloc::vec![Arg::Uint(id)]);
        }
    }

    /// Sends `wl_display.error` and disconnects the client after the
    /// next flush (`wl_resource_post_error`).
    pub fn post_error(&mut self, client: ClientId, object: u32, code: u32, message: &str) {
        let args = alloc::vec![Arg::Object(object), Arg::Uint(code), Arg::str(message)];
        let _ = self.send_event(client, 1, wl_display::evt::ERROR, args);
        if let Some(c) = self.clients.get_mut(&client) {
            c.doomed = true;
        }
    }

    /// Flushes every client; drops the doomed and the vanished.
    pub fn flush_all(&mut self) {
        let ids: Vec<ClientId> = self.clients.keys().copied().collect();
        for cid in ids {
            let c = self.clients.get_mut(&cid).expect("listed");
            let Some(conn) = c.conn.as_mut() else { continue };
            match conn.flush(&mut self.link) {
                Ok(Flush::Done) if c.doomed => self.drop_client(cid, true),
                Ok(_) => {}
                Err(_) => self.drop_client(cid, true),
            }
        }
    }

    /// Disconnects a client (`wl_client_destroy`).
    pub fn disconnect(&mut self, client: ClientId) {
        self.drop_client(client, true);
    }

    fn drop_client(&mut self, cid: ClientId, announce: bool) {
        let Some(c) = self.clients.remove(&cid) else { return };
        match c.conn {
            // Closing the connection releases the frame, the mapping and
            // the event sender.
            Some(conn) => conn.close(&mut self.link, true),
            None => self.link.release(c.events),
        }
        if announce {
            self.events.push_back(ServerEvent::Disconnected(cid));
        }
    }

    /// Connected clients.
    pub fn clients(&self) -> impl Iterator<Item = ClientId> + '_ {
        self.clients.keys().copied()
    }

    /// The link, shared (tests and diagnostics).
    pub fn link_ref(&self) -> &L {
        &self.link
    }

    /// The link (the compositor maps `wl_shm` pools through it).
    pub fn link_mut(&mut self) -> &mut L {
        &mut self.link
    }
}

