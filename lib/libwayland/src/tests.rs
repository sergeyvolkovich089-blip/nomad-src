//! Client and server together, over the host kernel model.

use alloc::vec;
use alloc::vec::Vec;

use crate::client::{ClientError, Connecting, Display, DISPLAY_ID};
use crate::conn::Flush;
use crate::link::host::{HostKernel, HostLink};
use crate::link::Link;
use crate::map::SERVER_ID_START;
use crate::protocol::wayland::*;
use crate::server::{display_error, Server, ServerEvent};
use crate::wire::Arg;

struct World {
    k: HostKernel,
    server: Server<HostLink>,
}

fn world() -> World {
    let k = HostKernel::new();
    let server = Server::new(k.link()).unwrap();
    World { k, server }
}

impl World {
    /// A connected client (handshake driven step by step).
    fn connect(&mut self) -> (Display<HostLink>, u32) {
        let client_link = self.k.link();
        let door = self.server.public_door().unwrap();
        let door = self.k.give(&HostLinkRef::server(&self.server), door, &client_link);
        let pending = Connecting::start(client_link, door).unwrap();
        self.server.dispatch(false).unwrap(); // ACCEPT
        let d = pending.finish().unwrap();
        self.server.dispatch(false).unwrap(); // FRAME
        let cid = match self.server.next_event() {
            Some(ServerEvent::Connected(c)) => c,
            e => panic!("expected Connected, got {e:?}"),
        };
        (d, cid)
    }
}

/// Borrow helper: the server's link for `HostKernel::give`.
struct HostLinkRef;
impl HostLinkRef {
    fn server(s: &Server<HostLink>) -> &HostLink {
        s.link_ref()
    }
}

/// Client flushes, server dispatches, client receives.
fn turn(w: &mut World, d: &mut Display<HostLink>) {
    d.flush().unwrap();
    w.server.dispatch(false).unwrap();
    d.dispatch(false).unwrap();
}

fn events(d: &mut Display<HostLink>) -> Vec<crate::client::Event> {
    let mut v = Vec::new();
    while let Some(e) = d.next_event() {
        v.push(e);
    }
    v
}

fn registry(w: &mut World, d: &mut Display<HostLink>) -> (u32, Vec<(u32, alloc::string::String, u32)>) {
    let reg = d.send(DISPLAY_ID, wl_display::req::GET_REGISTRY, vec![Arg::NewId(0)], None).unwrap().unwrap();
    turn(w, d);
    let globals = events(d)
        .into_iter()
        .filter(|e| e.object == reg && e.is(&WL_REGISTRY_INTERFACE, wl_registry::evt::GLOBAL))
        .map(|e| (e.args[0].as_uint().unwrap(), e.args[1].as_str().unwrap().into(), e.args[2].as_uint().unwrap()))
        .collect();
    (reg, globals)
}

#[test]
fn handshake_registry_and_sync() {
    let mut w = world();
    let comp = w.server.create_global(&WL_COMPOSITOR_INTERFACE, 6);
    let shm = w.server.create_global(&WL_SHM_INTERFACE, 1);
    let (mut d, _cid) = w.connect();
    let (_reg, globals) = registry(&mut w, &mut d);
    assert_eq!(globals, vec![(comp, "wl_compositor".into(), 6), (shm, "wl_shm".into(), 1)]);

    // sync → done, then delete_id frees the callback id for reuse.
    let cb = d.send(DISPLAY_ID, wl_display::req::SYNC, vec![Arg::NewId(0)], None).unwrap().unwrap();
    turn(&mut w, &mut d);
    let ev = events(&mut d);
    assert_eq!(ev.len(), 1);
    assert!(ev[0].object == cb && ev[0].is(&WL_CALLBACK_INTERFACE, wl_callback::evt::DONE));
    d.destroy(cb);
    turn(&mut w, &mut d);
    let cb2 = d.send(DISPLAY_ID, wl_display::req::SYNC, vec![Arg::NewId(0)], None).unwrap().unwrap();
    assert_eq!(cb2, cb, "delete_id returned the id to the allocator");
}

#[test]
fn globals_added_later_reach_bound_registries() {
    let mut w = world();
    let (mut d, _) = w.connect();
    let (reg, globals) = registry(&mut w, &mut d);
    assert!(globals.is_empty());
    let out = w.server.create_global(&WL_OUTPUT_INTERFACE, 4);
    turn(&mut w, &mut d);
    let ev = events(&mut d);
    assert!(ev[0].object == reg && ev[0].args[0] == Arg::Uint(out));
    w.server.remove_global(out);
    turn(&mut w, &mut d);
    let ev = events(&mut d);
    assert!(ev[0].is(&WL_REGISTRY_INTERFACE, wl_registry::evt::GLOBAL_REMOVE));
}

#[test]
fn bind_and_requests_with_new_ids() {
    let mut w = world();
    let comp = w.server.create_global(&WL_COMPOSITOR_INTERFACE, 6);
    let (mut d, cid) = w.connect();
    let (reg, _) = registry(&mut w, &mut d);
    let c = d.bind(reg, comp, &WL_COMPOSITOR_INTERFACE, 5).unwrap();
    let surf = d.send(c, wl_compositor::req::CREATE_SURFACE, vec![Arg::NewId(0)], None).unwrap().unwrap();
    assert_eq!(d.object(surf).unwrap().1, 5, "children inherit the version");
    d.send(surf, wl_surface::req::DAMAGE, vec![Arg::Int(1), Arg::Int(2), Arg::Int(3), Arg::Int(4)], None).unwrap();
    d.flush().unwrap();
    w.server.dispatch(false).unwrap();
    let ev: Vec<_> = core::iter::from_fn(|| w.server.next_event()).collect();
    assert_eq!(ev.len(), 3);
    assert!(matches!(ev[0], ServerEvent::Bind { client, global, id, version: 5, .. } if client == cid && global == comp && id == c));
    match &ev[1] {
        ServerEvent::Request { object, opcode, args, .. } => {
            assert_eq!((*object, *opcode), (c, wl_compositor::req::CREATE_SURFACE));
            assert_eq!(args[0], Arg::NewId(surf));
        }
        e => panic!("{e:?}"),
    }
    assert_eq!(w.server.resource(cid, surf).unwrap().0.name(), "wl_surface");
    assert!(matches!(&ev[2], ServerEvent::Request { object, args, .. } if *object == surf && args[3] == Arg::Int(4)));
}

#[test]
fn fd_arguments_are_capabilities() {
    let mut w = world();
    let shm = w.server.create_global(&WL_SHM_INTERFACE, 1);
    let (mut d, _) = w.connect();
    let (reg, _) = registry(&mut w, &mut d);
    let shm_id = d.bind(reg, shm, &WL_SHM_INTERFACE, 1).unwrap();

    // The client's "memfd": a frame it fills with a pattern.
    let frame = d.link_mut().alloc_frame(0).unwrap();
    let m = d.link_mut().map(frame, 1, true).unwrap();
    unsafe { core::ptr::copy_nonoverlapping(b"pixels!".as_ptr(), m.base, 7) };
    let pool = d
        .send(shm_id, wl_shm::req::CREATE_POOL, vec![Arg::NewId(0), Arg::Fd(frame), Arg::Int(4096)], None)
        .unwrap()
        .unwrap();
    d.flush().unwrap();
    w.server.dispatch(false).unwrap();
    let ev: Vec<_> = core::iter::from_fn(|| w.server.next_event()).collect();
    let fd = match &ev[1] {
        ServerEvent::Request { object, opcode, args, .. } if *object == shm_id && *opcode == wl_shm::req::CREATE_POOL => {
            assert_eq!(args[0], Arg::NewId(pool));
            args[1].as_fd().unwrap()
        }
        e => panic!("{e:?}"),
    };
    // The compositor maps the client's buffer through the capability.
    let link = w.server.link_mut();
    let pages = link.frame_pages(fd).unwrap();
    let sm = link.map(fd, pages, false).unwrap();
    let got = unsafe { core::slice::from_raw_parts(sm.base, 7) };
    assert_eq!(got, b"pixels!");
}

#[test]
fn server_created_objects_in_events() {
    let mut w = world();
    let seat = w.server.create_global(&WL_SEAT_INTERFACE, 7);
    let ddm = w.server.create_global(&WL_DATA_DEVICE_MANAGER_INTERFACE, 3);
    let (mut d, cid) = w.connect();
    let (reg, _) = registry(&mut w, &mut d);
    let seat_id = d.bind(reg, seat, &WL_SEAT_INTERFACE, 7).unwrap();
    let ddm_id = d.bind(reg, ddm, &WL_DATA_DEVICE_MANAGER_INTERFACE, 3).unwrap();
    let dev = d
        .send(ddm_id, wl_data_device_manager::req::GET_DATA_DEVICE, vec![Arg::NewId(0), Arg::Object(seat_id)], None)
        .unwrap()
        .unwrap();
    d.flush().unwrap();
    w.server.dispatch(false).unwrap();
    while w.server.next_event().is_some() {}
    let offer = w.server.send_event(cid, dev, wl_data_device::evt::DATA_OFFER, vec![Arg::NewId(0)]).unwrap().unwrap();
    assert!(offer >= SERVER_ID_START);
    w.server.send_event(cid, offer, wl_data_offer::evt::OFFER, vec![Arg::str("text/plain")]).unwrap();
    w.server.flush_all();
    d.dispatch(false).unwrap();
    let ev = events(&mut d);
    assert!(ev[0].is(&WL_DATA_DEVICE_INTERFACE, wl_data_device::evt::DATA_OFFER) && ev[0].args[0] == Arg::NewId(offer));
    assert_eq!(d.object(offer).unwrap().0.name(), "wl_data_offer");
    assert_eq!(ev[1].object, offer);
    assert_eq!(ev[1].args[0].as_str(), Some("text/plain"));
}

#[test]
fn bad_bind_is_a_protocol_error_and_disconnects() {
    let mut w = world();
    let comp = w.server.create_global(&WL_COMPOSITOR_INTERFACE, 4);
    let (mut d, cid) = w.connect();
    let (reg, _) = registry(&mut w, &mut d);
    d.bind(reg, comp, &WL_COMPOSITOR_INTERFACE, 6).unwrap(); // above the global's 4
    d.flush().unwrap();
    w.server.dispatch(false).unwrap();
    assert_eq!(w.server.next_event(), Some(ServerEvent::Disconnected(cid)));
    let r = d.dispatch(false);
    let err = d.error().cloned().expect("wl_display.error arrived");
    assert_eq!((err.object, err.code), (reg, display_error::INVALID_OBJECT));
    assert!(matches!(r, Err(ClientError::Protocol(_))));
}

#[test]
fn requests_on_unknown_objects_are_refused_by_the_server() {
    let mut w = world();
    let comp = w.server.create_global(&WL_COMPOSITOR_INTERFACE, 4);
    let (mut d, cid) = w.connect();
    let (reg, _) = registry(&mut w, &mut d);
    let c = d.bind(reg, comp, &WL_COMPOSITOR_INTERFACE, 4).unwrap();
    turn(&mut w, &mut d);
    while w.server.next_event().is_some() {}
    // The compositor destroys the resource; the client does not know yet.
    w.server.destroy_resource(cid, c);
    let _ = d.send(c, wl_compositor::req::CREATE_SURFACE, vec![Arg::NewId(0)], None).unwrap();
    d.flush().unwrap();
    w.server.dispatch(false).unwrap();
    assert_eq!(w.server.next_event(), Some(ServerEvent::Disconnected(cid)));
    let _ = d.dispatch(false);
    assert_eq!(d.error().unwrap().object, c);
}

#[test]
fn back_pressure_and_kick_suppression() {
    let mut w = world();
    let comp = w.server.create_global(&WL_COMPOSITOR_INTERFACE, 6);
    let (mut d, _) = w.connect();
    let (reg, _) = registry(&mut w, &mut d);
    let c = d.bind(reg, comp, &WL_COMPOSITOR_INTERFACE, 6).unwrap();
    let surf = d.send(c, wl_compositor::req::CREATE_SURFACE, vec![Arg::NewId(0)], None).unwrap().unwrap();
    turn(&mut w, &mut d);
    while w.server.next_event().is_some() {}

    // 4000 damage requests × 24 bytes = 96000 bytes: three rings' worth.
    const N: usize = 4000;
    for i in 0..N {
        d.send(surf, wl_surface::req::DAMAGE, vec![Arg::Int(i as i32), Arg::Int(0), Arg::Int(1), Arg::Int(1)], None)
            .unwrap();
    }
    let sends_before = w.k.sends();
    assert_eq!(d.flush().unwrap(), Flush::Pending, "the ring is full");
    assert_eq!(w.k.sends() - sends_before, 1, "one kick for a whole ring of messages");
    let mut got = 0usize;
    let mut last = -1i32;
    for _ in 0..20 {
        w.server.dispatch(false).unwrap();
        while let Some(e) = w.server.next_event() {
            let ServerEvent::Request { args, .. } = e else { panic!() };
            let x = args[0].as_int().unwrap();
            assert_eq!(x, last + 1, "in order, nothing lost");
            last = x;
            got += 1;
        }
        // The server's read kicked us back (want_space): flush again.
        d.dispatch(false).unwrap();
    }
    assert_eq!(got, N);
}

#[test]
fn disconnect_releases_everything() {
    let mut w = world();
    let (mut d, cid) = w.connect();
    let (_reg, _) = registry(&mut w, &mut d);
    let server_handles = w.server.link_ref().handle_count();
    d.disconnect();
    w.server.dispatch(false).unwrap();
    assert_eq!(w.server.next_event(), Some(ServerEvent::Disconnected(cid)));
    assert_eq!(w.server.clients().count(), 0);
    // The frame reference and the client's event sender are gone.
    assert_eq!(w.server.link_ref().handle_count(), server_handles - 2);
}

#[test]
fn many_clients_share_one_listener() {
    let mut w = world();
    w.server.create_global(&WL_SHM_INTERFACE, 1);
    let mut ds: Vec<_> = (0..5).map(|_| w.connect()).collect();
    let ids: Vec<u32> = ds.iter().map(|(_, c)| *c).collect();
    for (d, _) in ds.iter_mut() {
        d.send(DISPLAY_ID, wl_display::req::GET_REGISTRY, vec![Arg::NewId(0)], None).unwrap();
        d.flush().unwrap();
    }
    w.server.dispatch(false).unwrap();
    for (d, _) in ds.iter_mut() {
        d.dispatch(false).unwrap();
        assert_eq!(events(d).len(), 1);
    }
    let mut sorted = ids.clone();
    sorted.dedup();
    assert_eq!(sorted.len(), 5, "distinct badges, distinct clients");
}

#[test]
fn shm_pools_check_sizes_against_the_kernel() {
    use crate::shm::{ShmBuffer, ShmPool};
    let k = HostKernel::new();
    let mut client = k.link();
    let mut server = k.link();
    // A two-page frame handed to the "compositor".
    let frame = client.alloc_frame(1).unwrap();
    let theirs = k.give(&client, frame, &server);
    assert!(ShmPool::open(&mut server, theirs, 3 * 4096).is_err(), "bigger than the frame");
    let frame = client.alloc_frame(1).unwrap();
    let theirs = k.give(&client, frame, &server);
    let mut pool = ShmPool::open(&mut server, theirs, 4096).unwrap();
    let ok = ShmBuffer { offset: 0, width: 32, height: 32, stride: 128, format: 1 };
    assert_eq!(pool.check_buffer(&ok), Ok(()));
    let tall = ShmBuffer { height: 33, ..ok };
    assert!(pool.check_buffer(&tall).is_err(), "past the declared size");
    assert!(pool.resize(2048).is_err(), "pools never shrink");
    assert_eq!(pool.resize(8192), Ok(()));
    assert_eq!(pool.check_buffer(&tall), Ok(()));
    assert!(pool.resize(8193).is_err(), "never past the frame");
    assert!(pool.check_buffer(&ShmBuffer { stride: 64, ..ok }).is_err(), "stride below the width");
    assert!(pool.check_buffer(&ShmBuffer { format: 0x1234, ..ok }).is_err(), "unknown format");
    pool.close(&mut server);
    let _ = &mut client;
}
