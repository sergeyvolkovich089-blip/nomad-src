//! The client half: what libwayland-client does, on nomad IPC.
//!
//! [`Display`] owns the connection, the object map and an event queue.
//! Requests go out with [`Display::send`] (new ids are allocated here,
//! exactly as `wl_proxy_marshal_flags` does), events come back from
//! [`Display::dispatch`] + [`Display::next_event`]. The core protocol's
//! own bookkeeping — `wl_display.error`, `wl_display.delete_id`, zombie
//! objects — is handled inside, as in libwayland.
//!
//! The API is deliberately untyped (interface tables + [`Arg`]); typed
//! wrappers and the `wl_proxy_*` C ABI sit on top of it.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::conn::{ConnError, Connection, Flush};
use crate::iface::Interface;
use crate::link::{door, split, word, Convey, Link, LinkError};
use crate::map::{ObjectMap, Range, SERVER_ID_START};
use crate::protocol::wayland::{wl_callback, wl_display, wl_registry, WL_CALLBACK_INTERFACE, WL_DISPLAY_INTERFACE};
use crate::ring::{Frame, Side, DEFAULT_ORDER};
use crate::wire::{Arg, ArgType, Signature};
use nomad::caps::Cap;

/// Why a client operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientError {
    Conn(ConnError),
    /// The compositor refused the connection (`aux` of REFUSE).
    Refused(u64),
    /// The compositor reported a protocol error; the connection is dead.
    Protocol(ProtocolError),
    /// No such live object.
    NoObject(u32),
    /// The opcode does not exist or needs a newer version.
    BadRequest,
    /// The arguments do not fit the request.
    BadArgs,
    /// The compositor sent something that does not parse.
    BadEvent,
}

impl From<ConnError> for ClientError {
    fn from(e: ConnError) -> Self {
        ClientError::Conn(e)
    }
}
impl From<LinkError> for ClientError {
    fn from(e: LinkError) -> Self {
        ClientError::Conn(e.into())
    }
}

/// A `wl_display.error` event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolError {
    pub object: u32,
    pub code: u32,
    pub message: Vec<u8>,
}

/// One received event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub object: u32,
    pub interface: &'static Interface,
    pub opcode: u16,
    pub args: Vec<Arg>,
}

impl Event {
    /// Whether this is `opcode` of an object of `iface`.
    pub fn is(&self, iface: &Interface, opcode: u16) -> bool {
        self.interface.same(iface) && self.opcode == opcode
    }
}

struct Proxy {
    iface: &'static Interface,
    version: u32,
    /// Destroyed locally; waiting for `delete_id`. Its events are
    /// dropped (their capabilities released).
    zombie: bool,
    /// `delete_id` already arrived (the compositor destroyed it first):
    /// a local destroy frees the id at once.
    id_deleted: bool,
}

/// A client connection.
pub struct Display<L: Link> {
    link: L,
    conn: Connection,
    /// The event channel (owned; the compositor holds a sender).
    inbox: Cap,
    objects: ObjectMap<Proxy>,
    events: VecDeque<Event>,
    error: Option<ProtocolError>,
}

/// A connection whose CONNECT is sent and whose ACCEPT is awaited.
///
/// The handshake: create the event channel, give the compositor a
/// sender to it with CONNECT, receive the personal door with ACCEPT,
/// then hand over the connection frame with FRAME. The compositor has to
/// answer between the two halves, which is why they are separate (a
/// single-threaded host test, or an event loop, runs the server there).
pub struct Connecting<L: Link> {
    link: L,
    inbox: Cap,
}

impl<L: Link> Connecting<L> {
    /// Sends CONNECT.
    pub fn start(mut link: L, public_door: Cap) -> Result<Self, ClientError> {
        let inbox = link.create_channel()?;
        let sender = match link.mint_sender(inbox, 0) {
            Ok(s) => s,
            Err(e) => {
                link.release(inbox);
                return Err(e.into());
            }
        };
        if let Err(e) = link.send(public_door, word(door::CONNECT, 0), Some((sender, Convey::Move))) {
            link.release(sender);
            link.release(inbox);
            return Err(e.into());
        }
        Ok(Connecting { link, inbox })
    }

    /// Waits for ACCEPT, sets up the frame and sends FRAME.
    pub fn finish(self) -> Result<Display<L>, ClientError> {
        let Connecting { mut link, inbox } = self;
        let fail = |link: &mut L, e: ClientError| {
            link.release(inbox);
            Err(e)
        };
        let env = match link.recv(inbox, true) {
            Ok(Some(env)) => env,
            Ok(None) => return fail(&mut link, ClientError::Conn(ConnError::Closed)),
            Err(e) => return fail(&mut link, e.into()),
        };
        let personal = match (split(env.word), env.cap) {
            ((door::ACCEPT, _), Some(c)) => c,
            ((door::REFUSE, why), c) => {
                if let Some(c) = c {
                    link.release(c);
                }
                return fail(&mut link, ClientError::Refused(why));
            }
            (_, c) => {
                if let Some(c) = c {
                    link.release(c);
                }
                return fail(&mut link, ClientError::Conn(ConnError::Closed));
            }
        };
        let pages = 1usize << DEFAULT_ORDER;
        let frame_cap = match link.alloc_frame(DEFAULT_ORDER) {
            Ok(c) => c,
            Err(e) => {
                link.release(personal);
                return fail(&mut link, e.into());
            }
        };
        let mapped = match link.map(frame_cap, pages, true) {
            Ok(m) => m,
            Err(e) => {
                link.release(frame_cap);
                link.release(personal);
                return fail(&mut link, e.into());
            }
        };
        // SAFETY: freshly mapped read-write, page aligned, ours.
        let frame = match unsafe { Frame::init(mapped.base, mapped.len, DEFAULT_ORDER as u32) } {
            Ok(f) => f,
            Err(e) => {
                link.unmap(mapped);
                link.release(frame_cap);
                link.release(personal);
                return fail(&mut link, ClientError::Conn(e.into()));
            }
        };
        let conn = Connection::new(frame, Side::Client, mapped, frame_cap, personal);
        if let Err(e) = link.send(personal, word(door::FRAME, pages as u64), Some((frame_cap, Convey::Copy))) {
            conn.close(&mut link, true);
            return fail(&mut link, e.into());
        }
        let mut objects = ObjectMap::new();
        let id = objects.alloc(Range::Client, Proxy { iface: &WL_DISPLAY_INTERFACE, version: 1, zombie: false, id_deleted: false });
        debug_assert_eq!(id, DISPLAY_ID);
        Ok(Display { link, conn, inbox, objects, events: VecDeque::new(), error: None })
    }
}

/// The object id of `wl_display`.
pub const DISPLAY_ID: u32 = 1;

impl<L: Link> Display<L> {
    /// Connects through the compositor's public door (the nomad
    /// counterpart of `wl_display_connect`): [`Connecting::start`] then
    /// [`Connecting::finish`], blocking for the compositor's ACCEPT.
    pub fn connect(link: L, public_door: Cap) -> Result<Self, ClientError> {
        Connecting::start(link, public_door)?.finish()
    }

    /// The protocol error that killed the connection, if any.
    pub fn error(&self) -> Option<&ProtocolError> {
        self.error.as_ref()
    }

    /// The interface and version of a live object.
    pub fn object(&self, id: u32) -> Option<(&'static Interface, u32)> {
        self.objects.get(id).filter(|p| !p.zombie).map(|p| (p.iface, p.version))
    }

    /// Queues a request. Every `Arg::NewId` placeholder gets a fresh id
    /// of the interface the request's table names (or `child` for the
    /// untyped `new_id` of `wl_registry.bind`), at the sender's version
    /// unless `child` says otherwise. Returns the last new id.
    pub fn send(
        &mut self,
        object: u32,
        opcode: u16,
        mut args: Vec<Arg>,
        child: Option<(&'static Interface, u32)>,
    ) -> Result<Option<u32>, ClientError> {
        if let Some(e) = &self.error {
            return Err(ClientError::Protocol(e.clone()));
        }
        let proxy = self.objects.get(object).filter(|p| !p.zombie).ok_or(ClientError::NoObject(object))?;
        let (iface, version) = (proxy.iface, proxy.version);
        let msg = iface.requests().get(opcode as usize).ok_or(ClientError::BadRequest)?;
        if msg.since() > version {
            return Err(ClientError::BadRequest);
        }
        let mut new_id = None;
        let mut allocated = Vec::new();
        for (i, spec) in Signature::new(msg.signature()).enumerate() {
            if spec.ty != ArgType::NewId {
                continue;
            }
            let Some(&Arg::NewId(existing)) = args.get(i) else {
                self.unwind(&allocated);
                return Err(ClientError::BadArgs);
            };
            if existing != 0 {
                // An object made beforehand with `reserve` (the legacy
                // `wl_proxy_create` + `wl_proxy_marshal` order).
                match self.objects.get_mut(existing) {
                    // Sent now: the compositor owes a delete_id for it.
                    Some(p) if !p.zombie => p.id_deleted = false,
                    _ => {
                        self.unwind(&allocated);
                        return Err(ClientError::BadArgs);
                    }
                }
                new_id = Some(existing);
                continue;
            }
            let (child_iface, child_version) = match (msg.arg_interface(i), child) {
                (_, Some(c)) => c,
                (Some(t), None) => (t, version),
                (None, None) => {
                    self.unwind(&allocated);
                    return Err(ClientError::BadArgs);
                }
            };
            let id = self.objects.alloc(Range::Client, Proxy { iface: child_iface, version: child_version, zombie: false, id_deleted: false });
            allocated.push(id);
            args[i] = Arg::NewId(id);
            new_id = Some(id);
        }
        if let Err(e) = self.conn.queue(object, opcode, msg.signature(), &args) {
            self.unwind(&allocated);
            return Err(e.into());
        }
        Ok(new_id)
    }

    /// Allocates an object id without sending anything; a later
    /// [`Display::send`] names it in its `Arg::NewId` slot. A reserved id
    /// that is never sent is freed at once by [`Display::destroy`] (no
    /// `delete_id` will come for it).
    pub fn reserve(&mut self, iface: &'static Interface, version: u32) -> u32 {
        self.objects.alloc(Range::Client, Proxy { iface, version, zombie: false, id_deleted: true })
    }

    fn unwind(&mut self, ids: &[u32]) {
        for &id in ids {
            self.objects.remove(id);
        }
    }

    /// `wl_registry.bind(name, interface, version)` with the untyped
    /// `new_id` spelled out. Returns the new object.
    pub fn bind(&mut self, registry: u32, name: u32, iface: &'static Interface, version: u32) -> Result<u32, ClientError> {
        let args = alloc::vec![Arg::Uint(name), Arg::str(iface.name()), Arg::Uint(version), Arg::NewId(0)];
        self.send(registry, wl_registry::req::BIND, args, Some((iface, version)))?
            .ok_or(ClientError::BadArgs)
    }

    /// Forgets an object locally (after its destructor request, or for
    /// objects without one, like `wl_callback`). Client-allocated ids
    /// stay reserved until the compositor's `delete_id`.
    pub fn destroy(&mut self, id: u32) {
        if id == DISPLAY_ID {
            return;
        }
        let deleted = self.objects.get(id).is_some_and(|p| p.id_deleted);
        if id >= SERVER_ID_START || deleted {
            self.objects.remove(id);
        } else if let Some(p) = self.objects.get_mut(id) {
            p.zombie = true;
        }
    }

    /// Pushes buffered requests to the compositor.
    pub fn flush(&mut self) -> Result<Flush, ClientError> {
        Ok(self.conn.flush(&mut self.link)?)
    }

    /// Flushes, receives and decodes. With `block`, waits until at
    /// least one event is queued. Returns the number of new events.
    pub fn dispatch(&mut self, block: bool) -> Result<usize, ClientError> {
        self.dispatch_until(if block { None } else { Some(0) })
    }

    /// [`Display::dispatch`] waiting at most `timeout_ms` for the first
    /// event (`None`: no limit, `Some(0)`: no wait). Returns the number
    /// of new events; 0 when the time ran out.
    pub fn dispatch_until(&mut self, timeout_ms: Option<u32>) -> Result<usize, ClientError> {
        let block = timeout_ms != Some(0);
        let before = self.events.len();
        loop {
            if let Some(e) = &self.error {
                return Err(ClientError::Protocol(e.clone()));
            }
            self.flush()?;
            self.drain_inbox(false)?;
            self.conn.pump(&mut self.link)?;
            self.decode_all()?;
            if let Some(e) = &self.error {
                return Err(ClientError::Protocol(e.clone()));
            }
            if self.events.len() > before || !block {
                return Ok(self.events.len() - before);
            }
            if self.conn.peer_finished() {
                return Err(ClientError::Conn(ConnError::Closed));
            }
            // Nothing yet: sleep on the event channel.
            if !self.wait_inbox(timeout_ms)? {
                return Ok(0);
            }
        }
    }

    /// Waits for one channel message (handled like `drain_inbox`'s);
    /// `false` when the time ran out.
    fn wait_inbox(&mut self, timeout_ms: Option<u32>) -> Result<bool, ClientError> {
        match self.link.recv_until(self.inbox, timeout_ms)? {
            Some(env) => {
                self.conn.deliver(env, &mut self.link);
                self.drain_inbox(false)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Takes the next queued event.
    pub fn next_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Sends `wl_display.sync` and dispatches until its `done`; other
    /// events stay queued, in order.
    pub fn roundtrip(&mut self) -> Result<(), ClientError> {
        let cb = self
            .send(DISPLAY_ID, wl_display::req::SYNC, alloc::vec![Arg::NewId(0)], None)?
            .ok_or(ClientError::BadArgs)?;
        loop {
            if let Some(pos) = self.events.iter().position(|e| e.object == cb && e.is(&WL_CALLBACK_INTERFACE, wl_callback::evt::DONE)) {
                self.events.remove(pos);
                self.destroy(cb);
                return Ok(());
            }
            self.dispatch(true)?;
        }
    }

    fn drain_inbox(&mut self, block: bool) -> Result<(), ClientError> {
        let mut first = block;
        loop {
            let env = match self.link.recv(self.inbox, first) {
                Ok(Some(env)) => env,
                Ok(None) => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            first = false;
            self.conn.deliver(env, &mut self.link);
        }
    }

    fn decode_all(&mut self) -> Result<(), ClientError> {
        let mut retried = false;
        while let Some(h) = self.conn.peek()? {
            let Some(p) = self.objects.get(h.object) else {
                // libwayland drops events for unknown objects too, but it
                // cannot know their fd count; neither can we.
                return Err(ClientError::BadEvent);
            };
            let (iface, version, zombie) = (p.iface, p.version, p.zombie);
            let Some(msg) = iface.events().get(h.opcode as usize) else {
                return Err(ClientError::BadEvent);
            };
            let r = if zombie {
                self.conn.discard(h, crate::wire::fd_count(msg.signature()), &mut self.link).map(|_| None)
            } else {
                self.conn.take(h, msg.signature()).map(Some)
            };
            let args = match r {
                Ok(a) => a,
                Err(ConnError::NeedCaps) if !retried => {
                    // The capabilities were sent before the bytes: one
                    // more drain finds them.
                    retried = true;
                    self.drain_inbox(false)?;
                    continue;
                }
                Err(ConnError::Wire(_)) | Err(ConnError::NeedCaps) => return Err(ClientError::BadEvent),
                Err(e) => return Err(e.into()),
            };
            retried = false;
            let Some(args) = args else { continue };
            // Server-created objects (new_id in an event).
            for (i, a) in args.iter().enumerate() {
                if let Arg::NewId(id) = a {
                    let child = msg.arg_interface(i).ok_or(ClientError::BadEvent)?;
                    if self.objects.insert_at(*id, Proxy { iface: child, version, zombie: false, id_deleted: false }).is_err() {
                        return Err(ClientError::BadEvent);
                    }
                }
            }
            if h.object == DISPLAY_ID {
                self.display_event(h.opcode, &args)?;
                continue;
            }
            self.events.push_back(Event { object: h.object, interface: iface, opcode: h.opcode, args });
        }
        Ok(())
    }

    fn display_event(&mut self, opcode: u16, args: &[Arg]) -> Result<(), ClientError> {
        match opcode {
            wl_display::evt::ERROR => {
                let object = args[0].as_object().unwrap_or(0);
                let code = args[1].as_uint().unwrap_or(0);
                let message = match &args[2] {
                    Arg::Str(Some(s)) => s.clone(),
                    _ => Vec::new(),
                };
                self.error = Some(ProtocolError { object, code, message });
            }
            wl_display::evt::DELETE_ID => {
                let id = args[0].as_uint().unwrap_or(0);
                match self.objects.get_mut(id) {
                    Some(p) if p.zombie => {
                        self.objects.remove(id);
                    }
                    Some(p) => p.id_deleted = true,
                    None => {}
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Closes the connection and releases everything.
    pub fn disconnect(mut self) {
        let _ = self.conn.flush(&mut self.link);
        // Release capabilities still queued in our channel.
        while let Ok(Some(env)) = self.link.recv(self.inbox, false) {
            if let Some(c) = env.cap {
                self.link.release(c);
            }
        }
        self.conn.close(&mut self.link, true);
        self.link.release(self.inbox);
    }

    /// The link (for callers that drive several connections).
    pub fn link_mut(&mut self) -> &mut L {
        &mut self.link
    }
}
