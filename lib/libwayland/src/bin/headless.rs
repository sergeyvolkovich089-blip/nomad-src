//! Registry smoke compositor for the Wayland QEMU guest.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use nomad::caps::Cap;
use nomad::tranche::{ROLE_DOORBELL, ROLE_DOOR_MINT, ROLE_POOL, ROLE_SELF_AS, Tranche};
use wayland::link::nomad_link::{NomadLink, VaArena};
use wayland::protocol::wayland::{WL_COMPOSITOR_INTERFACE, WL_SHM_INTERFACE, wl_shm};
use wayland::server::{Server, ServerEvent, display_error};
use wayland::shm::{FORMAT_ARGB8888, FORMAT_XRGB8888};
use wayland::wire::Arg;

#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    fail(b"wayland-headless: panic", 3)
}

fn fail(message: &[u8], code: usize) -> ! {
    nomad::log::log(message);
    nomad::task::task_exit(code);
}

fn server(tranche: &Tranche<'_>) -> Option<Server<NomadLink>> {
    let cap = |role| tranche.first(role).map(|entry| Cap::from_word(entry.handle));
    let listener = cap(ROLE_DOORBELL)?;
    let arena = VaArena::new(0x0000_3c00_0000_0000, 0x0000_3c10_0000_0000);
    let link = NomadLink::new(cap(ROLE_POOL)?, cap(ROLE_SELF_AS)?, arena)
        .with_listener_mint(listener, cap(ROLE_DOOR_MINT)?);
    Some(Server::with_listener(link, listener))
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    // SAFETY: the loader mapped the tranche page before TASK_START.
    if !unsafe { libmalloc::global::init_from_tranche(arg0) } {
        fail(b"wayland-headless: heap setup failed", 1);
    }
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let Some(mut server) = Tranche::parse(page).as_ref().and_then(server) else {
        fail(b"wayland-headless: missing tranche grants", 1);
    };
    server.create_global(&WL_COMPOSITOR_INTERFACE, 1);
    let shm = server.create_global(&WL_SHM_INTERFACE, 1);
    nomad::log::log(b"wayland-headless: ready");
    loop {
        if server.dispatch(true).is_err() {
            fail(b"wayland-headless: dispatch failed", 2);
        }
        while let Some(event) = server.next_event() {
            match event {
                ServerEvent::Connected(_) => nomad::log::log(b"wayland-headless: client connected"),
                ServerEvent::Bind { client, global, id, .. } if global == shm => {
                    for format in [FORMAT_ARGB8888, FORMAT_XRGB8888] {
                        if server.send_event(client, id, wl_shm::evt::FORMAT, vec![Arg::Uint(format)]).is_err() {
                            server.disconnect(client);
                            break;
                        }
                    }
                }
                ServerEvent::Request { client, object, args, .. } => {
                    for arg in args {
                        if let Arg::Fd(cap) = arg {
                            wayland::link::Link::release(server.link_mut(), cap);
                        }
                    }
                    server.post_error(client, object, display_error::IMPLEMENTATION, "registry smoke supports discovery only");
                }
                _ => {}
            }
        }
    }
}
