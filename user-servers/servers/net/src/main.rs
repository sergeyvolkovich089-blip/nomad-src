//! srv-net — the network stack server composition root (docs/servers.md
//! §8, the IOServer.Net **NSR role**): smoltcp over the NIC_ABI client —
//! the driver's service cap comes through the Dev **role claim**, the
//! config channel's facts name the addresses.
//!
//! ## The bring-up chain
//!
//! ```text
//! birthright             the tranche: own AS, doorbell, pool, and the
//!                        optional config window (ROLE_MODULE)
//! VarWindow::open        the static address plan, if there is one:
//!                        `net.ip` + `net.prefix` [+ `net.gw`, `net.dns`]
//! NicClient::claim_class DEV_CLAIM_CLASS(net) at SRV.Dev's door — the
//!                        NIC by role, not by slot
//! INFO                   the MAC + the max packet (the MTU)
//! Interface::new         smoltcp over the phy; the static plan, or a
//!                        DHCPv4 client when no plan was given
//! BIND                   the driver rings our notify channel
//! poll + sleep           TCP echo on port 7, the NSOCK door
//! ```
//!
//! ## The wake
//!
//! One sleep handle (`SyncKObj`) carries every wake: the service
//! doorbell and the NIC's notify channel are both bound to it
//! (`IPC_CHANNEL_NOTIFY`), and the deadline is smoltcp's own
//! `poll_delay` (retransmits, DHCP renewals, DNS retries). A delivery
//! between the drain and the sleep stays in the handle's badge word,
//! so nothing is lost. The sleep never exceeds [`HEARTBEAT_MS`] — or
//! [`NO_IRQ_POLL_MS`] when the driver has no interrupt lane and only
//! looks at its rings when called.
//!
//! ## Exit codes (the supervisor's ledger)
//!
//! | code | meaning |
//! |---|---|
//! | 1 | the birthright was incomplete (a spawn bug) |
//! | 2 | no Dev service authority — the registry's door is not granted (the wiring tranche) |
//! | 3 | the static address facts are malformed (the loader's flatten lied) |
//! | 4 | a kernel effect refused (the pool drew empty, a map came back) |
//! | 5 | the role claim or the INFO refused (no net-class device on this machine) |
//! | 6+ | the loop's raw exit word (the endpoint died; the supervisor's cue) |

#![no_std]
#![no_main]

extern crate alloc;


use alloc::vec;
use smoltcp::iface::{Config, Interface, PollResult, SocketSet};
use smoltcp::socket::{dhcpv4, tcp};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv4Cidr};

use boot_protocol::vars::VarWindow;
use srv_net::client::{FramePool, NicClient, Pipeline};
use srv_net::phy::NicPhy;
use srv_net::sockets::{dns_socket, echo_turn, IfaceInfo, SocketPlane};

/// The longest sleep with a working interrupt lane: the safety net
/// against a notification lost on the driver's side.
const HEARTBEAT_MS: u64 = 1000;
/// The longest sleep when the driver only looks at its rings on a call.
const NO_IRQ_POLL_MS: u64 = 100;
/// The shortest sleep after a poll that moved nothing: smoltcp may ask
/// for "now" while the device refuses a frame, and that must not spin.
const IDLE_FLOOR_MS: u64 = 1;
/// The client words served between two polls of the stack: a client that
/// never stops calling must not hold up everyone's packets.
const DOOR_BATCH: usize = 64;
/// The echo service's port, and when it gives up on a silent peer (its
/// one socket would stay taken).
const ECHO_PORT: u16 = 7;
const ECHO_KEEP_ALIVE: Duration = Duration::from_secs(20);
const ECHO_TIMEOUT: Duration = Duration::from_secs(60);

/// The sleep handle's badge bits.
const WAKE_DOORBELL: usize = 1;
const WAKE_NIC: usize = 2;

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

/// The heap: libmalloc (dlmalloc over `MEM_ANON`, 2026-12-08) — it
/// frees and reuses memory; the bump arena before it never freed, so a
/// long-lived server ran out after enough requests. Armed first thing
/// in `_start`, before any allocation.
#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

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
/// | 3 | the static address facts are malformed |
/// | 4 | a kernel effect refused |
/// | 5 | the claim or the INFO refused |
fn exit(code: u64) -> ! {
    // `TASK_EXIT`: the nomad kill path (the supervisor's watch fires,
    // the process tears down).
    nomad::task::task_exit(code as usize)
}

/// The static address plan (the module window's VarTable). The words
/// are big-endian-packed (`10.0.0.1` = `0x0A000001`).
struct StaticPlan {
    addr: Ipv4Cidr,
    gw: Option<Ipv4Address>,
    dns: Option<Ipv4Address>,
}

/// Reads the plan: `None` when the window carries no `net.ip` (the
/// stack asks DHCPv4 instead).
///
/// # Safety
/// The window is the bring-up's own live mapping of `pages` pages.
unsafe fn read_plan(module_virt: u64, pages: u64) -> Option<StaticPlan> {
    let bytes = unsafe {
        core::slice::from_raw_parts(module_virt as *const u8, pages as usize * 4096)
    };
    let window = VarWindow::open(bytes).unwrap_or_else(|_| exit(3));
    let u64_var = |name: &str| window.u64_var(boot_protocol::var_id(name)).ok();
    let ip_var = |name: &str| u64_var(name).map(|w| Ipv4Address::from_bits(w as u32));
    let ip = ip_var("net.ip")?;
    let prefix = u64_var("net.prefix").filter(|p| *p <= 32).unwrap_or_else(|| exit(3));
    Some(StaticPlan {
        addr: Ipv4Cidr::new(ip, prefix as u8),
        gw: ip_var("net.gw"),
        dns: ip_var("net.dns"),
    })
}

/// The kernel clock (`TIME_NOW` ticks) as smoltcp's instants and back.
#[derive(Clone, Copy)]
struct Clock {
    freq: u64,
}

impl Clock {
    fn new() -> Self {
        match nomad::time::time_freq() {
            nomad::SysResult::Ok(f) if f > 0 => Self { freq: f as u64 },
            _ => exit(4),
        }
    }

    fn ticks(self) -> u64 {
        match nomad::time::time_now() {
            nomad::SysResult::Ok(t) => t as u64,
            nomad::SysResult::Err(_) => exit(4),
        }
    }

    fn now(self) -> Instant {
        Instant::from_micros((self.ticks() as u128 * 1_000_000 / self.freq as u128) as i64)
    }

    /// The absolute tick `delay` from now (rounded up, so the sleep
    /// never ends before smoltcp's own deadline).
    fn deadline(self, delay: Duration) -> usize {
        let ticks = (delay.total_micros() as u128 * self.freq as u128).div_ceil(1_000_000);
        self.ticks().saturating_add(ticks as u64) as usize
    }
}

/// The NSOCK wire's packing of an address.
fn wire_ip(a: Ipv4Address) -> u64 {
    let o = a.octets();
    netsockabi::ip_pack(o[0], o[1], o[2], o[3])
}

/// Applies an address configuration (the static plan, a DHCP lease, or
/// `None` — the lease is gone) to the interface, the resolver and the
/// plane's IFACE_INFO.
fn apply_config(
    iface: &mut Interface,
    sockets: &mut SocketSet<'_>,
    plane: &mut SocketPlane,
    resolver: smoltcp::iface::SocketHandle,
    config: Option<(Ipv4Cidr, Option<Ipv4Address>, &[IpAddress])>,
    dhcp: bool,
) {
    let (addr, gw, servers) = match config {
        Some((addr, gw, servers)) => (Some(addr), gw, servers),
        None => (None, None, &[][..]),
    };
    iface.update_ip_addrs(|addrs| {
        addrs.clear();
        if let Some(a) = addr {
            let _ = addrs.push(IpCidr::Ipv4(a));
        }
    });
    match gw {
        Some(g) => {
            let _ = iface.routes_mut().add_default_ipv4_route(g);
        }
        None => {
            iface.routes_mut().remove_default_ipv4_route();
        }
    }
    // The resolver: armed only while it has a server to ask (an
    // unarmed one refuses DNS_START instead of failing every lookup).
    plane.set_dns(Some(resolver));
    plane.dns_reset(sockets, servers);
    if servers.is_empty() {
        plane.set_dns(None);
    }
    plane.iface = match addr {
        Some(a) => IfaceInfo {
            ip: wire_ip(a.address()),
            prefix: a.prefix_len() as u64,
            gw: gw.map_or(0, wire_ip),
            dns0: match servers.first() {
                Some(IpAddress::Ipv4(v4)) => wire_ip(*v4),
                _ => 0,
            },
            configured: true,
            dhcp,
        },
        None => IfaceInfo { dhcp, ..IfaceInfo::default() },
    };
    let text = match addr {
        Some(a) => alloc::format!("net: {} {}", if dhcp { "dhcp" } else { "static" }, a),
        None => "net: no address".into(),
    };
    nomad::log::log(text.as_bytes());
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: u64, _arg1: u64) -> ! {
    // The heap first (the loader's tranche page at arg0).
    // SAFETY: the loader mapped the tranche page before TASK_START.
    if !unsafe { libmalloc::global::init_from_tranche(arg0 as usize) } {
        nomad::task::task_exit(3);
    }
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
    let module = tranche.first(nomad::tranche::ROLE_MODULE);

    // The module window (optional): the static address plan's frame,
    // mapped read-only; the page count rides the tranche's aux word.
    // Полигон 2026-12-05: окно фактов — на семейной конвенции
    // 0x0000_0002_1000_0000 (perm/auth/timer: CONFIG/CRED/CLOCK_WINDOW).
    // Прежний 0x0000_6B00_0000_0000 сталкивался с SESSION_RING_BASE
    // (client.rs — та же страница): первая же сессия клейма мапилась
    // на занятое фактовое окно — MAP_ALREADY_MAPPED (0xc8), клейм
    // умирал, стек exit(5).
    const MODULE_VIRT: u64 = 0x0000_0002_1000_0000;
    let plan = module.and_then(|module| {
        let nomad::SysResult::Ok(_) = nomad::mem::mem_map(
            nomad::cap::CapHandle(module.handle as usize),
            nomad::cap::CapKind::Ref,
            nomad::cap::CapHandle(as_cap as usize),
            nomad::cap::CapKind::Ref,
            MODULE_VIRT as usize,
            nomad::cap::Rights::READ,
        ) else {
            exit(4);
        };
        // SAFETY: mapped just above, for the process's life.
        unsafe { read_plan(MODULE_VIRT, module.aux.max(1)) }
    });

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
        ring: None,
        pushed: false,
    };
    match phy.client.attach(pool_cap, as_cap) {
        Ok(ring) => phy.ring = Some(ring),
        Err(code) => say_code("net: no NIC ring, err=", code),
    }

    // The interface: Ethernet over the NIC. The seed feeds smoltcp's
    // DHCP/DNS transaction ids and the ephemeral ports — guessable ones
    // would let anyone on the wire forge answers.
    let clock = Clock::new();
    let mut config = Config::new(HardwareAddress::Ethernet(smoltcp::wire::EthernetAddress(mac)));
    config.random_seed = match nomad::random::u64() {
        Ok(seed) => seed,
        Err(_) => {
            nomad::log::log(b"net: no entropy for the seed");
            clock.ticks()
        }
    };
    let mut iface = Interface::new(config, &mut phy, clock.now());

    // The echo service: one TCP socket, port 7.
    let mut sockets = SocketSet::new(vec![]);
    let tcp_rx = managed::ManagedSlice::Owned(vec![0u8; 8192]);
    let tcp_tx = managed::ManagedSlice::Owned(vec![0u8; 8192]);
    let mut socket = tcp::Socket::new(tcp_rx, tcp_tx);
    socket.set_keep_alive(Some(ECHO_KEEP_ALIVE));
    socket.set_timeout(Some(ECHO_TIMEOUT));
    let echo = sockets.add(socket);
    sockets
        .get_mut::<tcp::Socket>(echo)
        .listen(ECHO_PORT)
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
    let mut plane = SocketPlane::new();
    plane.reserved_tcp = Some(ECHO_PORT);

    // The addressing: the static plan, or a DHCPv4 client.
    let resolver = sockets.add(dns_socket(&[]));
    let dhcp = match &plan {
        Some(p) => {
            let dns = p.dns.map(IpAddress::Ipv4);
            let config = Some((p.addr, p.gw, dns.as_slice()));
            apply_config(&mut iface, &mut sockets, &mut plane, resolver, config, false);
            None
        }
        None => Some(sockets.add(dhcpv4::Socket::new())),
    };
    let mut ns_io = srv_net::sockets::RealFrameIo { as_cap };

    // The wake: one sleep handle, the doorbell and the NIC's notify
    // channel bound to it.
    use nomad::cap::{CapHandle, CapKind};
    let must = |r: nomad::SysResult| match r {
        nomad::SysResult::Ok(v) => v,
        nomad::SysResult::Err(code) => {
            say_code("wake err=", code as u64);
            exit(4)
        }
    };
    let sync = CapHandle(must(nomad::sleep::sleep_handle_create()));
    let nic_notify = CapHandle(must(nomad::ipc::ipc_channel_create(16)));
    must(nomad::ipc::ipc_channel_notify(
        CapHandle(doorbell as usize),
        CapKind::Ref,
        sync,
        CapKind::Owned,
        WAKE_DOORBELL,
    ));
    must(nomad::ipc::ipc_channel_notify(nic_notify, CapKind::Owned, sync, CapKind::Owned, WAKE_NIC));
    let max_sleep_ms = match phy.client.bind(Some(nic_notify.0)) {
        Ok(true) => HEARTBEAT_MS,
        Ok(false) => {
            nomad::log::log(b"net: NIC without irq, polling");
            NO_IRQ_POLL_MS
        }
        Err(code) => {
            say_code("net: bind err=", code);
            NO_IRQ_POLL_MS
        }
    };

    let mut last_look = clock.now();
    loop {
        // 1. The doorbell: the waiting client words (a REQ queues its
        //    sends for the poll below).
        let mut drained = false;
        for _ in 0..DOOR_BATCH {
            let mut handler = srv_net::sockets::SocketsHandler {
                plane: &mut plane,
                set: &mut sockets,
                io: &mut ns_io,
                cx: iface.context(),
            };
            match net_loop.poll_once(&mut handler) {
                Ok(true) => {}
                Ok(false) => {
                    drained = true;
                    break;
                }
                // A ring that could not be mapped: that client's connect
                // failed, the others go on.
                Err(nomad::server::LoopError::Window(_)) => {}
                Err(_) => exit(7),
            }
        }

        // What the clients' requests changed is not news to them.
        plane.settle(&sockets);

        // 2. The NIC's event words: their content is "look", which the
        //    poll does anyway — drained so the ring never stays full.
        while let (nomad::SysResult::Ok(_), _) =
            nomad::ipc::ipc_try_recv(nic_notify, CapKind::Owned)
        {}

        // 3. The stack.
        let now = clock.now();
        let look = max_sleep_ms != HEARTBEAT_MS
            || now - last_look >= Duration::from_millis(HEARTBEAT_MS);
        if look {
            last_look = now;
        }
        phy.begin(look);
        let moved = iface.poll(clock.now(), &mut phy, &mut sockets) != PollResult::None;
        phy.flush();
        plane.tick(&mut sockets, now);
        plane.ring(&sockets, &mut ns_io, moved);

        // 4. The lease.
        if let Some(h) = dhcp {
            let applied = match sockets.get_mut::<dhcpv4::Socket>(h).poll() {
                None => None,
                Some(dhcpv4::Event::Deconfigured) => Some(None),
                Some(dhcpv4::Event::Configured(c)) => {
                    let servers: vec::Vec<IpAddress> =
                        c.dns_servers.iter().map(|a| IpAddress::Ipv4(*a)).collect();
                    Some(Some((c.address, c.router, servers)))
                }
            };
            if let Some(lease) = applied {
                let config = lease.as_ref().map(|(a, gw, dns)| (*a, *gw, dns.as_slice()));
                apply_config(&mut iface, &mut sockets, &mut plane, resolver, config, true);
            }
        }

        // 5. The echo.
        echo_turn(sockets.get_mut::<tcp::Socket>(echo), ECHO_PORT);

        // 6. The sleep: until a wake, smoltcp's deadline or the cap. The
        //    doorbell's wake is spent: words left in it are served first.
        if !drained {
            continue;
        }
        let max = Duration::from_millis(max_sleep_ms);
        let mut delay = iface.poll_delay(clock.now(), &sockets).unwrap_or(max).min(max);
        if delay == Duration::ZERO {
            if moved {
                continue;
            }
            delay = Duration::from_millis(IDLE_FLOOR_MS);
        }
        if let nomad::SysResult::Err(code) =
            nomad::sleep::sleep_wait_until(sync, CapKind::Owned, clock.deadline(delay))
        {
            // The handle is our own: only a broken kernel contract
            // lands here.
            say_code("net: sleep err=", code as u64);
            exit(4);
        }
    }
}
