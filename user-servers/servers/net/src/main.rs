//! srv-net — the network stack server composition root (docs/servers.md
//! §8, the IOServer.Net **NSR role**): smoltcp over the NIC_ABI client —
//! the driver's service cap comes through the Dev **role claim**, the
//! config channel's facts name the addresses.
//!
//! ## The bring-up chain
//!
//! ```text
//! birthright               proc +0, service ep +1, module window +2,
//!                         pool +3 (the grant order is the config's)
//! VarWindow::open          the module window's v5 table — the facts
//!                         `net.ip`, `net.prefix`, `net.gw` (the
//!                         address plan; the NIC is found by role)
//! the Dev service cap     SYS_CAP_ENUM by the `DEV_BRAND_SERVICE`
//!                         brand — the registry's door (a spawn
//!                         without it is the wiring tranche's bug)
//! the timer service cap   SYS_CAP_ENUM by the `TIMER_SERVICE_BRAND`
//!                         — the composition's clock (the loader's
//!                         connect grant; absent = the poll fallback)
//! NicClient::claim_class  DEV_CLAIM_CLASS(net) — the role claim: the
//!                         manager hands the best net-class driver's
//!                         service endpoint (the config carries no
//!                         topology; the sidecar's class is the wiring)
//! FramePool::new          the stack's own frames — the ABI's
//!                         zero-copy surface, the book recycles
//! INFO                    the MAC + the max packet (the MTU)
//! Interface::new          smoltcp over the phy: Ethernet medium,
//!                         static IPv4 from the facts
//! BIND                    the driver's RX/TX notifications steal the
//!                         stack's own park (the timer present)
//! listen + poll + park    TCP echo on port 7 — the smoke's service;
//!                         the tick is the timer's TIME_NOW, the park
//!                         wakes on the SLEEP expiry, the NIC's
//!                         notification and a client's CALL alike
//! ```
//!
//! **The timer composition** (docs/drivers.md §9): the tick is
//! `TIME_NOW` — retransmission timing is the clock's, not the loop
//! counter's — and the loop parks on its own service endpoint, one
//! outstanding `SLEEP` re-armed per round (`CANCEL` the stale arm,
//! arm the next, park). The NIC's `BIND` notification and the timer's
//! expiry steal the same park: any wake re-checks (the receiver's own
//! discipline). A boot without the timer connect (or a timer that
//! dies mid-run) degrades to the v1 yield-poll — the `BIND` is
//! withdrawn first so the driver's notifications never block on a
//! park that is not being parked (a SEND to an unwaited endpoint is
//! a rendezvous).
//!
//! ## Exit codes (the supervisor's ledger)
//!
//! | code | meaning |
//! |---|---|
//! | 1 | the birthright was incomplete (a spawn bug) |
//! | 2 | no Dev service authority — the registry's door is not granted (the wiring tranche) |
//! | 3 | the config facts are missing or malformed (the loader's flatten lied) |
//! | 4 | a kernel effect refused (the pool drew empty, a map came back) |
//! | 5 | the role claim or the INFO refused (no net-class device on this machine) |
//! | 6+ | the loop's raw exit word (the endpoint died; the supervisor's cue) |

#![no_std]
#![no_main]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

use alloc::vec;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpCidr, Ipv4Address};

use boot_protocol::vars::VarWindow;
use srv_net::client::{FramePool, NicClient, Pipeline, TimerClient, FRAME_LEN};
use srv_net::phy::NicPhy;

/// The park's period: the deadline the loop re-arms each round (the
/// idle wake — retransmission timing advances even on a silent
/// wire). 100 ms: the smoke's TCP echo granularity.
const POLL_PERIOD_NS: u64 = 100_000_000;

/// The outstanding sleep's correlation tag (one arm at a time — the
/// re-arm `CANCEL`s the stale one under the same tag).
const SLEEP_TAG: u64 = 0x4E_53; // "NS"

/// The service cap of the given brand — the tranche's `ROLE_SERVICE`
/// entries' badges (the Dev registry's door, the timer's service
/// cap): the loader mints each connect grant with the brand word as
/// the badge.
fn find_ep_by_brand(tranche: &nomad::tranche::Tranche<'_>, brand: u64) -> Option<u64> {
    tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|e| e.badge == brand)
        .map(|e| e.handle)
}

/// The smoke's heap (the disk server's convention — the stack's
/// buffers are heap Vecs; the packets are the pool frames').
const HEAP_SIZE: usize = 256 * 1024;

struct Bump {
    offset: AtomicUsize,
    arena: UnsafeCell<[u8; HEAP_SIZE]>,
}

// SAFETY: the arena is accessed only through the atomic-offset bump.
unsafe impl Sync for Bump {}

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe {
            let arena = &mut *self.arena.get();
            let align = layout.align().max(1);
            let mut old = self.offset.load(Ordering::Relaxed);
            loop {
                let aligned = (old + align - 1) & !(align - 1);
                let next = match aligned.checked_add(layout.size()) {
                    Some(next) if next <= arena.len() => next,
                    _ => return core::ptr::null_mut(),
                };
                match self.offset.compare_exchange_weak(
                    old,
                    next,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return arena.as_mut_ptr().add(aligned),
                    Err(seen) => old = seen,
                }
            }
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        // Bump: freed memory is reclaimed wholesale by the pool-backed
        // allocator (the seam the other binaries document too).
    }
}

#[global_allocator]
static HEAP_ALLOC: Bump = Bump {
    offset: AtomicUsize::new(0),
    arena: UnsafeCell::new([0; HEAP_SIZE]),
};

/// Полигон 2026-12-05: короткая строка в serial через SYS_LOG
/// (префикс + hex-код отказа — разводка бездействующих путей).
fn say_code(prefix: &str, code: u64) {
    struct W3<'b> {
        buf: &'b mut [u8],
        at: usize,
    }
    impl core::fmt::Write for W3<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let n = s.len().min(self.buf.len() - self.at);
            self.buf[self.at..self.at + n].copy_from_slice(&s.as_bytes()[..n]);
            self.at += n;
            Ok(())
        }
    }
    let mut line = [0u8; 32];
    let at = {
        let mut w = W3 { buf: &mut line, at: 0 };
        let _ = core::fmt::Write::write_fmt(&mut w, format_args!("{prefix}{code:#x}"));
        w.at
    };
    nomad::log::log(&line[..at]);
}

/// Fail-fast: a capability server has nothing to unwind into.
#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: `ud2` is a valid, side-effect-free fault on x86-64.
    unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
    unreachable!()
}

/// The documented, non-returning exit (the serial/timer convention).
///
/// | code | why |
/// |---|---|
/// | 1 | the birthright contract was violated |
/// | 2 | no Dev service authority (the wiring tranche) |
/// | 3 | the config facts are missing or malformed |
/// | 4 | a kernel effect refused |
/// | 5 | the claim or the INFO refused |
fn exit(code: u64) -> ! {
    // `TASK_EXIT`: the nomad kill path (the supervisor's watch fires,
    // the process tears down).
    nomad::task::task_exit(code as usize)
}

/// The module window's v5 table: the config facts (`net.ip`,
/// `net.prefix`, `net.gw` — the address plan; the NIC itself is found
/// **by role** (`DEV_CLAIM_CLASS(net)`), so the config carries no
/// topology).
struct Facts {
    pub ip: u64,
    pub prefix: u64,
    pub gw: u64,
}

/// Reads the facts — every one of them mandatory (a stack without an
/// address is a toy).
///
/// # Safety
/// The window is the bring-up's own live mapping of `pages` pages.
unsafe fn read_facts(module_virt: u64, pages: u64) -> Facts {
    let bytes = unsafe {
        core::slice::from_raw_parts(module_virt as *const u8, pages as usize * 4096)
    };
    let window = VarWindow::open(bytes).expect("the module window lied");
    let u64_var = |name: &str| -> Option<u64> {
        window.u64_var(boot_protocol::var_id(name)).ok()
    };
    Facts {
        ip: u64_var("net.ip").unwrap_or_else(|| exit(3)),
        prefix: u64_var("net.prefix").unwrap_or_else(|| exit(3)),
        gw: u64_var("net.gw").unwrap_or_else(|| exit(3)),
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: u64, _arg1: u64) -> ! {
    // The birthright tranche: the loader baked the page at `arg0` —
    // the roles name the config window (ROLE_MODULE, aux = pages:
    // the geometry rides the birthright itself), the doorbell, the
    // pool, the own AS, and the connect grants (ROLE_SERVICE, badge
    // = the brand word).
    let Some(page) = (|| {
        if arg0 == 0 || arg0 & 0xFFF != 0 {
            return None;
        }
        // SAFETY: the loader mapped the tranche page at `arg0`
        // before TASK_START.
        Some(unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) })
    })() else {
        exit(1);
    };
    let tranche = nomad::tranche::Tranche::parse(page).unwrap_or_else(|| exit(1));
    let as_cap = tranche.first(nomad::tranche::ROLE_SELF_AS).map(|e| e.handle).unwrap_or_else(|| exit(1));
    let doorbell = tranche.first(nomad::tranche::ROLE_DOORBELL).map(|e| e.handle).unwrap_or_else(|| exit(1));
    let pool_cap = tranche.first(nomad::tranche::ROLE_POOL).map(|e| e.handle).unwrap_or_else(|| exit(1));
    let module = tranche.first(nomad::tranche::ROLE_MODULE).unwrap_or_else(|| exit(3));

    // The module window: the config facts' frame, mapped read-only
    // into the stack's own space (the timer's convention; the page
    // count rides the tranche's aux word — the geometry's honest
    // carrier, PORT.md's kernel-gap answer).
    let pages = module.aux.max(1);
    // Полигон 2026-12-05: окно фактов — на семейной конвенции
    // 0x0000_0002_1000_0000 (perm/auth/timer: CONFIG/CRED/CLOCK_WINDOW).
    // Прежний 0x0000_6B00_0000_0000 сталкивался с SESSION_RING_BASE
    // (client.rs — та же страница): первая же сессия клейма мапилась
    // на занятое фактовое окно — MAP_ALREADY_MAPPED (0xc8), клейм
    // умирал, стек exit(5).
    const MODULE_VIRT: u64 = 0x0000_0002_1000_0000;
    match nomad::mem::mem_map(
        nomad::cap::CapHandle(module.handle as usize),
        nomad::cap::CapKind::Ref,
        nomad::cap::CapHandle(as_cap as usize),
        nomad::cap::CapKind::Ref,
        MODULE_VIRT as usize,
        nomad::cap::Rights::READ,
    ) {
        nomad::SysResult::Ok(_) => {}
        nomad::SysResult::Err(_) => exit(4),
    }
    let facts = unsafe { read_facts(MODULE_VIRT, pages) };

    // The registry's door: the Dev service endpoint, by brand (the
    // wiring tranche's grant — a spawn without it refuses here).
    let Some(dev_ep) = find_ep_by_brand(&tranche, devabi::DEV_BRAND_SERVICE) else {
        // No Dev authority: the registry's door is not granted —
        // the wiring tranche's documented refusal.
        exit(2);
    };

    // Полигон 2026-12-05: сессионные глобалы ставятся ДО первого
    // call(): claim_class ниже открывает сессию к devreg, а
    // connect_conveyed читает SESSION_POOL/SESSION_AS — при нулях
    // (install шёл после claim) mem_alloc(cap 0) отказывал, claim
    // падал и стек умирал exit(2) при живом devreg.
    srv_net::client::sessions_install(pool_cap, as_cap);

    // The composition's clock: the timer service endpoint, by brand
    // (the loader's connect grant under "tsrv"). Absent is honest —
    // the loop degrades to the v1 yield-poll (the tick discipline's
    // own fallback, documented in the module docs).
    let timer_ep = find_ep_by_brand(&tranche, timerabi::TIMER_SERVICE_BRAND);

    // The claim — **by role, not slot** (the typed plane): the stack
    // asks for a network interface and the manager hands it the best
    // net-class driver it can spawn (or join). The config no longer
    // carries the machine's topology; the sidecar's `class="net"` is
    // the wiring.
    // Полигон 2026-12-05: отказ клейма — код 5 по таблице модуля
    // («the role claim or the INFO refused»), не 2: разводка «нет
    // двери devreg» (2) vs «дверь есть, клейм не прошёл» (5). Код
    // отказа клейма — в serial (коннект сессии = mem_alloc/mem_map/
    // канал/минт/2×send — какой шаг отказал, видно отсюда).
    let driver_ep = match NicClient::claim_class(dev_ep, 0, devabi::DEV_CLASS_NET as u64) {
        Ok(ep) => ep,
        Err(code) => {
            say_code("claim err=", code);
            exit(5);
        }
    };
    // (Сессионные глобалы уже поставлены выше — до первого call();
    // Полигон 2026-12-05.)
    let client = NicClient { driver_ep };

    // The stack's frames: the ABI's zero-copy surface.
    const FRAME_SLOTS: usize = 16;
    let pool = match FramePool::new(pool_cap, as_cap, FRAME_SLOTS) {
        Ok(p) => p,
        Err(code) => {
            say_code("pool err=", code);
            exit(4);
        }
    };

    // The adapter's facts: the MAC and the packet bound.
    let info = match client.info() {
        Ok(i) => i,
        Err(code) => {
            say_code("info err=", code);
            exit(5);
        }
    };
    let mut mac = [0u8; 6];
    let mut packed = info.mac;
    for octet in mac.iter_mut().rev() {
        *octet = (packed & 0xFF) as u8;
        packed >>= 8;
    }

    // The phy: the hooks' pipeline (v1: empty — the loading tranche).
    let pipeline = Pipeline::new();
    let mut phy = NicPhy {
        client,
        pool,
        pipeline,
        max_packet: info.max_packet as usize,
    };

    // The interface: Ethernet over the NIC, static IPv4 from the
    // config facts.
    let config = Config::new(HardwareAddress::Ethernet(smoltcp::wire::EthernetAddress(mac)));
    let mut iface = Interface::new(config, &mut phy, Instant::from_millis(0));
    let octets = [
        (facts.ip >> 24) as u8,
        (facts.ip >> 16) as u8,
        (facts.ip >> 8) as u8,
        facts.ip as u8,
    ];
    let cidr = IpCidr::new(Ipv4Address::new(octets[0], octets[1], octets[2], octets[3]).into(), facts.prefix as u8);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(cidr);
    });
    let gw = Ipv4Address::new(
        (facts.gw >> 24) as u8,
        (facts.gw >> 16) as u8,
        (facts.gw >> 8) as u8,
        facts.gw as u8,
    );
    if iface.routes_mut().add_default_ipv4_route(gw).is_err() {
        exit(3);
    }

    // The echo service: one TCP socket, port 7.
    let mut sockets = SocketSet::new(vec![]);
    let tcp_rx = managed::ManagedSlice::Owned(vec![0u8; 8192]);
    let tcp_tx = managed::ManagedSlice::Owned(vec![0u8; 8192]);
    let socket = tcp::Socket::new(tcp_rx, tcp_tx);
    let echo = sockets.add(socket);
    sockets
        .get_mut::<tcp::Socket>(echo)
        .listen(7)
        .unwrap_or_else(|_| exit(3));

    // The socket plane: the frozen NSOCK wire (AUTH-REMOTE-DESIGN
    // §1) — the v1 drop ("net: CALL dropped (sockets unfrozen)")
    // is gone. The session model's own door rides the shared
    // ServerLoop; the plane answers a CALL the same poll turn it
    // arrives in (its sends ride the next stack poll's wire, its
    // receives land at the stack's ingress — the poll discipline is
    // the stack's own, below).
    let mut net_loop = match nomad::server::ServerLoop::bind_conveyed(
        nomad::cap::CapHandle(doorbell as usize),
        nomad::cap::CapHandle(as_cap as usize),
    ) {
        Ok(l) => l,
        Err(_) => exit(6),
    };
    let mut plane = srv_net::sockets::SocketPlane::new();
    let mut ns_io = srv_net::sockets::RealFrameIo { as_cap };

    // The park's composition (the timer present): the old kernel
    // delivered both the timer's expiry SEND and the client CALLs to
    // the one parked endpoint; nomad's channels are per-destination —
    // so the expiry rides the stack's **own notify channel** (the
    // ported srv-timer's contract: the SLEEP request's cap slot
    // carries the client's minted sender, the badge the tag), and
    // the loop parks there. The driver's BIND stays withdrawn in v1
    // (the pure poll — the packets flow at the period's latency; the
    // rendezvous plane rides the demux-worker round). The first arm
    // doubles as the timer's health probe: a timer that cannot take
    // the SLEEP (dead, or a lying connect grant) leaves the loop the
    // v1 yield-poll, not a park without a wake source.
    let had_timer = timer_ep.is_some();
    let mut timer = timer_ep.map(|ep| TimerClient { timer_ep: ep });
    // The notify channel: the expiry's destination (minted sender
    // conveyed per SLEEP, badge = the stack's tag — the ported
    // timer's own contract).
    let notify = match nomad::ipc::ipc_channel_create(16) {
        nomad::SysResult::Ok(h) => h,
        nomad::SysResult::Err(_) => exit(4),
    };
    // The ABI's SLEEP deadline is ABSOLUTE: the probe arms
    // now + the period. A relative period here armed a deadline
    // already in the past (bring-up runs seconds after the counter
    // started) and the hardware's past-comparator rule fired it at
    // once — the boot's only HPET shot, acked by nobody.
    let armed = match timer.as_ref().map(|t| t.time_now()) {
        Some(Ok(now)) => timer
            .as_ref()
            .map(|t| {
                t.sleep(now.saturating_add(POLL_PERIOD_NS), SLEEP_TAG, notify)
                    .is_ok()
            })
            .unwrap_or(false),
        // The timer went silent before its first answer: the loop's
        // degrade owns it (the driver's poll never needed a park).
        _ => false,
    };
    if !armed && had_timer {
        timer = None;
    }

    // The loop: the tick is the timer's TIME_NOW (retransmission
    // timing is the clock's, not the counter's), the park wakes on
    // the SLEEP expiry, the NIC's notification and a client's CALL
    // alike — any wake re-checks. The fallback (no timer, or one that
    // dies mid-run) is the v1 yield-poll with the loop-counter tick,
    // the BIND withdrawn so the driver's notifications never
    // rendezvous on a park that is not parked.
    let mut tick: u64 = 0;
    let mut last_ns: u64 = 0;
    loop {
        // 0. The doorbell drain: the socket plane — one dispatched
        //    word per call (the session model's whole machinery:
        //    CONNECT rings, REQ|NOTIFY trains, DONE replies), until
        //    the door is empty. The drain rides the head of every
        //    iteration in both compositions (a caller must not wedge
        //    on a server that parks elsewhere); a closed doorbell is
        //    the server's own death — the supervisor's cue.
        loop {
            let mut handler = srv_net::sockets::SocketsHandler {
                plane: &mut plane,
                set: &mut sockets,
                io: &mut ns_io,
                cx: iface.context(),
            };
            match net_loop.poll_once(&mut handler) {
                Ok(true) => {}
                Ok(false) => break,
                Err(_) => exit(7),
            }
        }

        // 1. The park (the expiry channel — the timer composition) or
        //    the yield (the fallback). The expiry word's sender badge
        //    is the tag (the mint's own word); any other word parks
        //    again. The service doorbell drains non-blockingly each
        //    round: a client CALL arrives as a REQ-shaped doorbell
        //    word (the session's ring behind it) — the sockets
        //    tranche is not frozen in v1, and the honest answer is
        //    the documented drop.
        let mut fired = false;
        if timer.is_some() {
            let mut capbuf = [0usize; 5];
            let (res, badge) = nomad::ipc::ipc_recv_buf(
                nomad::cap::CapHandle(notify),
                nomad::cap::CapKind::Owned,
                capbuf.as_mut_ptr() as usize,
                capbuf.len(),
            );
            match res {
                nomad::SysResult::Ok(_word) => {
                    // The expiry's word: the sender's badge is the
                    // tag (the mint's word — the correlation).
                    fired = badge as u64 == SLEEP_TAG;
                }
                nomad::SysResult::Err(c) => {
                    // The channel died: the supervisor's cue.
                    exit(c as u64 & 0xFF);
                }
            }
            // (The doorbell drain moved to the loop's head — every
            // iteration, both compositions.)
        } else {
            // The fallback: the yield-poll (the cheap preemption
            // point — the loop-counter tick below is the clock).
            let _ = nomad::task::task_yield();
        }

        // 2. The tick: on a fire-wake the timer just proved itself —
        //    ask it (the absolute clock smoltcp's timers want); on any
        //    other wake the period estimate rides (a 100 ms-granular
        //    `now` is the echo's documented resolution — a retransmit
        //    runs a period late at worst).
        let now_ns = if fired {
            match timer.as_ref().map(|t| t.time_now()) {
                Some(Ok(ns)) => {
                    last_ns = ns;
                    ns
                }
                _ => {
                    // The timer went silent between the fire and the
                    // read: withdraw the BIND first — the driver must
                    // not rendezvous on the dead park — then degrade to
                    // the poll.
                    let _ = phy.client.bind(nicabi::VOID_CAP);
                    timer = None;
                    tick = tick.wrapping_add(1);
                    tick.saturating_mul(1_000_000)
                }
            }
        } else {
            last_ns = last_ns.saturating_add(POLL_PERIOD_NS);
            last_ns
        };
        let now = Instant::from_millis((now_ns / 1_000_000) as i64);
        iface.poll(now, &mut phy, &mut sockets);

        // 3. The echo. The socket's `&mut` borrow ends at the block's
        //    close (NLL) — the poll below takes the set.
        {
            let socket = sockets.get_mut::<tcp::Socket>(echo);
            if socket.can_recv() {
                let mut buffer = [0u8; FRAME_LEN];
                if let Ok(len) = socket.recv_slice(&mut buffer) {
                    let _ = socket.send_slice(&buffer[..len]);
                }
            }
        }

        // 4. The re-arm: the fire's own round only. The stale arm is
        //    left to fire — a late spurious wake re-checks and costs
        //    nothing; nothing accumulates (each record dies at its own
        //    expiry), and the alarm never goes dark between rounds.
        if fired {
            if let Some(t) = timer.as_ref() {
                if t
                    .sleep(now_ns.saturating_add(POLL_PERIOD_NS), SLEEP_TAG, notify)
                    .is_err()
                {
                    // The timer went silent between the tick and the
                    // arm: the same degrade as above.
                    let _ = phy.client.bind(nicabi::VOID_CAP);
                    timer = None;
                }
            }
        }
    }
}
