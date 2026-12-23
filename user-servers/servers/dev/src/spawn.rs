//! The spawn pipeline (§6 step 3): manifest → a running driver task,
//! every effect through a seam.
//!
//! The sequence is the boot spawn path's userspace twin — the same
//! pipeline the kernel's boot loader drives, executed by Dev against
//! its own authority, the load pipeline running **in-process** (the
//! linker is a library: `srv-link` the server died — it held no
//! authority of its own, and the IPC ceremony between Dev and its
//! own loader only ever carried Dev's own caps back and forth).
//! The port rebuilds the pipeline on the nomad loader's discipline
//! (`nomad::loader` — init's own batch):
//!
//! ```text
//! IPC_CHANNEL_CREATE       → the driver's service doorbell (Dev keeps
//!                            the cap: the mint source of every client
//!                            cap the claimers take)
//! pool cut (gap-shaped)    → the load purse: load_purse_pages(image) — the
//!                            whole upper bound of one image's load
//!                            draw, the load's own currency
//! pool cut (gap-shaped)    → the driver's DMA fund: manifest.dma pages
//! load_object (suspended)  → the loader discipline's first half: read
//!                            the image through the FS session, parse
//!                            (elfobj), AS_CREATE, per PT_LOAD:
//!                            MEM_ALLOC + MEM_MAP into the child (W^X)
//!                            + the RW copy window + the bytes, then
//!                            the stack — the child exists, unstarted
//! CAP_MINT_INTO            → [+0] the driver's own AS cap (the loader's
//!                            ROLE_SELF_AS discipline)
//! CAP_MINT_INTO            → [+1] the service doorbell (DRIVER_EP_BRAND)
//! CAP_MINT_INTO            → [+2] the device cap — exactly one
//! CAP_MINT_INTO            → [+3..] the resolved GSI lines, claim order
//! CAP_MINT_INTO            → [next] the driver's DMA fund
//! CAP_MINT_INTO            → [next] one ECAM function page with the
//!                            chosen BDF and slice flag in metadata
//! CAP_MINT_INTO            → [last] the function's BAR frames (v3):
//!                            one mint per live MMIO BAR, the full
//!                            window of Dev's kernel-granted frame —
//!                            the register files' authority
//! the lift                 → the tranche bake (the grant log — the
//!                            child discovers its caps by role) +
//!                            TASK_CREATE + TASK_CTX_CREATE +
//!                            TASK_CTX_REGS (arg0 = the tranche VA) +
//!                            TASK_START
//! ```
//!
//! The grants land back-to-back in the child's fresh table and the
//! lift bakes them into the boot tranche — `[arg0's page]` is the
//! whole endowment, the birthright contract `devabi` documents
//! (extended from the end: the old ids stay stable when new grants
//! grow the block).
//!
//! A failure after the load hands back the task destroys it (the
//! kill path's revoke: the grants, the drawn frames, the body — all
//! refunded); a failure before that never created one. The two cut
//! sub-pools stay cut — nomad pools cannot be destroyed (a known
//! seam of the pool design, PORT.md), so a refused spawn costs Dev
//! its two cuts; the DMA fund, though, is never touched by the load
//! and dies with the task's last capability, the books intact.
//! Either way the registry stays `Present` and the caller sees the
//! mapped DEV code.

use crate::manifest::{load_purse_pages, Manifest};
use alloc::vec::Vec;
use crate::pci::FunctionInfo;
use crate::transport::{rights, KernelError, KernelSeam};
use devabi::{DRIVER_EP_BRAND, ECAM_FUNCTION_LEN};
use linkabi::VOID_CAP;
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::loader::layout;
use nomad::SysResult;

/// Кеш вырезов пула (план C1, 2026-11-15): пулы в этом ядре не
/// уничтожаются — отказ спавна стоил Dev'у два выреза **навсегда**
/// (кошелёк загрузки + фонд DMA; модуль spawn.rs сам документировал
/// этот шов). Кеш возвращает НЕТРОНУТЫЕ вырезы (остаток — полный,
/// `SYS_POOL_QUERY`) на следующий спавн того же размера; частично
/// истраченный кошелёк (неудачная загрузка уже рисовала кадры) и
/// тронутый фонд не кешируются — теряются, как раньше. Пока
/// круговорот пулов не lands в ядре, это лучший ответ фланкирующему
/// спавну.
#[derive(Default)]
pub struct PoolCache {
    /// Непотраченный кошелёк загрузки (его размер — `pool_query`), если есть.
    purse: Option<u64>,
    /// DMA-фонды по размеру: (страницы, кап).
    funds: Vec<(u64, u64)>,
}

impl PoolCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Взять полный кошелёк загрузки из кеша. Повторная проверка
    /// остатка — паранойя против чужих трат между возвратом и взятием.
    fn take_purse<K: KernelSeam>(&mut self, kernel: &mut K, pages: u64) -> Option<u64> {
        let cap = self.purse?;
        match kernel.pool_query(cap) {
            Ok(remaining) if remaining >= pages => {
                self.purse = None;
                Some(cap)
            }
            // Мал для этого образа: остаётся в кеше для меньшего.
            Ok(_) => None,
            Err(_) => {
                self.purse = None; // истрачен мимо кеша — не наш больше
                None
            }
        }
    }

    /// Вернуть кошелёк в кеш — только непотраченный.
    fn put_purse<K: KernelSeam>(&mut self, kernel: &mut K, cap: u64, pages: u64) {
        if let Ok(remaining) = kernel.pool_query(cap) {
            if remaining >= pages {
                self.purse = Some(cap);
            }
        }
    }

    /// Взять DMA-фонд нужного размера.
    fn take_fund<K: KernelSeam>(&mut self, kernel: &mut K, pages: u64) -> Option<u64> {
        let pos = self.funds.iter().position(|&(p, _)| p == pages)?;
        let (_, cap) = self.funds.remove(pos);
        match kernel.pool_query(cap) {
            Ok(remaining) if remaining >= pages => Some(cap),
            _ => None,
        }
    }

    /// Вернуть фонд в кеш — только непотраченный.
    fn put_fund<K: KernelSeam>(&mut self, kernel: &mut K, cap: u64, pages: u64) {
        if let Ok(remaining) = kernel.pool_query(cap) {
            if remaining >= pages {
                self.funds.push((pages, cap));
            }
        }
    }
}

/// Dev's ECAM window authority: the frame cap and the physical base
/// of the whole window (the `GRANT_BOOT_FRAME` endowment). `None` —
/// no window was granted (an ECAM-less machine): the spawn skips the
/// config grant, and a driver that needs one fails its own probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcamAuthority {
    pub frame_cap: u64,
    pub base: u64,
    pub pages: u64,
    pub bus_lo: u8,
}

/// One of Dev's BAR-frame endowments (the kernel's `GRANT_DEVICE`
/// appendix, v3): a device-memory frame covering a page-rounded BAR
/// span, with the cap Dev holds over it. The spawn mints the full
/// window into the driver — the register file's authority; the driver
/// finds it by span, never by position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarWindow {
    /// Dev's frame capability over the span.
    pub cap: u64,
    /// The span's physical base (page-aligned — the kernel rounds).
    pub base: u64,
    /// The span's length in bytes (a page multiple).
    pub len: u64,
}

/// Why the pipeline refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnError {
    /// The load stage refused — the code is the LINK-family's own
    /// (`LINK_E_*`); the task never existed or the load's abort
    /// already tore it down.
    Link(u64),
    /// The load's handback violated its contract (a void proc cap, a
    /// void stack top — the spawner's words, both mandatory).
    Transport,
    /// A kernel effect refused — the half-built driver was destroyed.
    Grant(KernelError),
    /// The registry holds no device cap for the function.
    NoDeviceCap,
}

/// What a successful spawn left behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnedDriver {
    pub task_id: u64,
    /// Dev's proc cap on the driver task (the supervision lever).
    pub proc_cap: u64,
    /// Dev's cap on the driver's service endpoint (the claim mint
    /// source).
    pub service_ep: u64,
}

/// The load stage's handback — the suspended task's coordinates (the
/// linker library's contract: the proc cap and the stack top are the
/// spawner's words, both mandatory; the spawn re-checks them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadOutcome {
    pub task_id: u64,
    pub entry: u64,
    pub proc_cap: u64,
    pub stack_top: u64,
}

/// The load stage's seam: the suspended-load pipeline behind one
/// outcome. The real implementation runs the **nomad loader's
/// discipline** in-process over the spawner's own authority — the fs
/// session reads the image (page frames drawn from the purse are the
/// FS's own fill targets, zero copy), the purse pays every frame the
/// child consumes, the syscalls create the suspended child (the
/// segments-and-stack half of `nomad::loader`'s pipeline — the
/// tranche/TCB/start half is the pipeline's lift below); the host
/// tests script the handback, so the birthright half's dialogue logic
/// is tested without the syscalls (`Real*` runs only on the nomad
/// target — on a host the same opcode numbers mean something else).
pub trait LoadSeam {
    /// Loads `exec_handle` (the image handle in the `fs_cap` session)
    /// suspended, the load's every draw billed to `purse`, everything
    /// through `own_proc`'s authority. Errors are the LINK-family
    /// codes (`LINK_E_*` — the claim's dead ends all talk).
    fn load_suspended(
        &mut self,
        fs_cap: u64,
        exec_handle: u64,
        purse: u64,
        own_proc: u64,
    ) -> Result<LoadOutcome, u64>;
}

/// The real load's environment — the composition root arms it once
/// (`arm`: the tranche's two `ROLE_GROUP`s, for resource claims and for
/// the child's `AS_CREATE`, the `ROLE_SELF_AS` for the image/copy windows) before
/// the loop; single-threaded by construction. The VA frontier hands
/// out the load's private spans (the session rings, the image pages)
/// — every span is permanent (pools have no free), so the frontier
/// only moves forward.
pub mod loader_env {
    use core::cell::UnsafeCell;

    /// Where the load's private spans start (the session ring first,
    /// then the image pages — above every service window, below the
    /// copy window).
    const SPAN_BASE: usize = 0x0000_5000_0000_0000;

    struct Env {
        claims: UnsafeCell<u64>,
        drivers: UnsafeCell<u64>,
        as_cap: UnsafeCell<u64>,
        /// One frontier per thread lane (`transport::lanes`): the
        /// loop and the spawn worker load into disjoint spans.
        frontier: [UnsafeCell<usize>; crate::transport::lanes::LANES],
    }

    // SAFETY: the caps are written once by the composition root
    // before any second thread exists; each frontier belongs to one
    // lane, and a lane is one thread.
    unsafe impl Sync for Env {}

    static ENV: Env = Env {
        claims: UnsafeCell::new(0),
        drivers: UnsafeCell::new(0),
        as_cap: UnsafeCell::new(0),
        frontier: [
            UnsafeCell::new(SPAN_BASE),
            UnsafeCell::new(SPAN_BASE + crate::transport::lanes::LANE_VA_STRIDE),
        ],
    };

    /// Arms the loader (the composition root, once): the group that
    /// claims resources, the group drivers run in and Dev's own AS cap.
    pub fn arm(claims: u64, drivers: u64, as_cap: u64) {
        // SAFETY: the single writer.
        unsafe {
            *ENV.claims.get() = claims;
            *ENV.drivers.get() = drivers;
            *ENV.as_cap.get() = as_cap;
        }
    }

    pub(crate) fn claims() -> u64 {
        // SAFETY: the single writer's program order.
        unsafe { *ENV.claims.get() }
    }

    pub(super) fn drivers() -> u64 {
        // SAFETY: the single writer's program order.
        unsafe { *ENV.drivers.get() }
    }

    pub(super) fn as_cap() -> u64 {
        // SAFETY: the single writer's program order.
        unsafe { *ENV.as_cap.get() }
    }

    /// Takes the next `len` bytes of the load's private VA span.
    pub(super) fn take(len: usize) -> usize {
        // SAFETY: the single writer's program order.
        unsafe {
            let at = *ENV.frontier[crate::transport::lanes::current()].get();
            *ENV.frontier[crate::transport::lanes::current()].get() = at + len;
            at
        }
    }

    /// The frontier's current position (the next [`take`] continues
    /// from here — the caller marks a span's base before taking its
    /// pages one by one).
    pub(super) fn mark() -> usize {
        // SAFETY: the single writer's program order.
        unsafe { *ENV.frontier[crate::transport::lanes::current()].get() }
    }

    /// Returns the span from `at` on (the image buffer, released after
    /// the load): the next load reuses the same VAs.
    pub(super) fn rewind(at: usize) {
        // SAFETY: the single writer's program order.
        unsafe { *ENV.frontier[crate::transport::lanes::current()].get() = at }
    }
}

/// The load's segment copy window: one order-N span at a time, mapped
/// RW in Dev's own space while the bytes move (the loader's own
/// window discipline).
const LOAD_COPY_WINDOW: usize = 0x0000_5100_0000_0000;

/// The mode-1 read's scratch: an FS answering a module file hands back
/// a read-only sub-window instead of filling the ride frame — mapped
/// here for the copy, unmapped after (one page per READ).
const LOAD_SUBWINDOW: usize = 0x0000_5200_0000_0000;


/// The real load: the nomad loader's segments-and-stack discipline
/// over the spawner's own authority. **Runs only on the nomad
/// target.**
pub struct RealLoad;

impl LoadSeam for RealLoad {
    fn load_suspended(
        &mut self,
        fs_cap: u64,
        exec_handle: u64,
        purse: u64,
        own_proc: u64,
    ) -> Result<LoadOutcome, u64> {
        let group = loader_env::drivers();
        let as_cap = loader_env::as_cap();
        if group == 0 || as_cap == 0 || as_cap != own_proc {
            return Err(linkabi::LINK_E_NO_AUTHORITY);
        }
        // 1. The image: page frames drawn from the purse, each the
        //    FS's own fill target (the conveyed cap is a minted
        //    transferable reference — the frame stays the purse's).
        let mut frames = ImageFrames::new(as_cap);
        let image = read_image(fs_cap, exec_handle, purse, as_cap, &mut frames)?;
        // 2. Parse (fail-closed: a lying image is a parse error,
        //    never a half-copied child).
        // SAFETY: the image span covers exactly the pages the reads
        // filled; the parse only reads.
        let bytes = unsafe {
            core::slice::from_raw_parts(image.base as *const u8, image.bytes as usize)
        };
        let parsed = elfobj::parse(bytes).map_err(|_| {
            // The refusal's witness: what the reads delivered (length,
            // then the first eight bytes — `7F 45 4C 46 …` is an ELF).
            crate::fsread::hex_stage(b"dev: image len=XXXXXXXX.........", image.bytes, 15);
            let mut head = [0u8; 8];
            let k = bytes.len().min(8);
            head[..k].copy_from_slice(&bytes[..k]);
            let w = u64::from_be_bytes(head);
            crate::fsread::hex_stage(b"dev: image hi=XXXXXXXX..........", w >> 32, 14);
            crate::fsread::hex_stage(b"dev: image lo=XXXXXXXX..........", w & 0xffff_ffff, 14);
            linkabi::LINK_E_FORMAT
        })?;
        let dynamic = elfobj::needs_dynamic_linker(bytes).map_err(|_| linkabi::LINK_E_FORMAT)?;
        if elfobj::segments_share_page(&parsed)
            || (dynamic && parsed.kind != elfobj::ImageKind::Dyn)
        {
            return Err(linkabi::LINK_E_FORMAT);
        }
        // 3. The child: a fresh address space in a group of its own under
        //    the drivers', the name all its threads are killed by.
        let (group, kind) = (nomad::caps::handle_of(group as u64), nomad::caps::kind_of(group as u64));
        let own = match nomad::task_group::task_group_create(group, kind) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => return Err(load_res(17)),
        };
        let child = match nomad::mem::as_create(own, CapKind::Owned) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => {
                let _ = nomad::task_group::task_group_destroy(own, CapKind::Owned);
                return Err(load_res(1));
            }
        };
        crate::transport::tasks::born(nomad::caps::owned_word(child.0), own);
        let result = (|| {
            // 4. The segments: the loader's placement — PIE images at the
            //    IMAGE_BASE arena (RIP-relative code resolves as
            //    assembled), static ones at their own vaddrs.
            let base = match parsed.kind {
                elfobj::ImageKind::Dyn => layout::IMAGE_BASE,
                elfobj::ImageKind::Exec => 0,
            };
            // The static TLS template (2026-12-07): placement VA, checked
            // before the first segment lands.
            let template = match parsed.tls {
                Some(t) => nomad::tls::Template { vaddr: base + t.vaddr, filesz: t.filesz, memsz: t.memsz, align: t.align },
                None => nomad::tls::Template::NONE,
            };
            if template.validate().is_err() {
                return Err(linkabi::LINK_E_FORMAT);
            }
            let tls = parsed.tls.is_some().then_some(&template);
            for seg in parsed.segments.iter().take(parsed.count) {
                install_segment(child, seg, base, image.base, image.bytes as usize, purse, as_cap, tls)?;
            }
            // 5. The stack: zeroed anonymous pages, RW, the child's only.
            if let SysResult::Err(_) = nomad::mem::mem_anon(
                nomad::caps::handle_of(purse as u64),
                nomad::caps::kind_of(purse as u64),
                child,
                CapKind::Owned,
                (layout::STACK_TOP - layout::STACK_BYTES) as usize,
                layout::STACK_BYTES as usize,
                Rights::READ.union(Rights::WRITE),
            ) {
                return Err(load_res(3));
            }
            // 6. The main thread's TLS region (every child: `fs:[0]` is
            //    valid; with PT_TLS the template sits below it) and its
            //    tranche word for the lift (`task_start` binds TASK_TLS).
            let link_vaddr = parsed.tls.map_or(0, |t| t.vaddr);
            let init = nomad::tls::init_bytes(
                bytes,
                parsed.segments.iter().take(parsed.count).map(|s| (s.file_off, s.vaddr, s.filesz)),
                link_vaddr,
                template.filesz,
            )
            .ok_or(linkabi::LINK_E_FORMAT)?;
            let tls_region = if dynamic { libshared::entry::START_TLS_VA } else { nomad::tls::MAIN_REGION_VA };
            nomad::tls::install_main_region_at(
                tls_region,
                child,
                (nomad::caps::handle_of(purse), nomad::caps::kind_of(purse)),
                (nomad::caps::handle_of(as_cap), nomad::caps::kind_of(as_cap)),
                crate::transport::lanes::va(LOAD_COPY_WINDOW),
                &template,
                init,
                &|dst: &mut [u8]| nomad::reloc::apply_raw(bytes, link_vaddr, dst, base, Some(&template)),
            )
            .map_err(|e| match e {
                nomad::tls::InstallError::Template(_) => linkabi::LINK_E_FORMAT,
                nomad::tls::InstallError::Kernel(_) => load_res(4),
            })?;
            let word = nomad::tls::tranche_entry(&template);
            crate::transport::grant_log::push(crate::transport::grant_log::Entry {
                receiver: nomad::caps::owned_word(child.0),
                role: word.kind,
                handle: 0, // no cap: the word is pure data
                badge: word.badge,
                aux: word.aux,
            });
            if dynamic {
                let startup = crate::transport::shared_sessions::with(fs_cap, purse, as_cap, |session| unsafe {
                    libshared::entry::prepare(
                        session, exec_handle, child, nomad::caps::Cap::from_word(as_cap),
                        crate::transport::lanes::va(LOAD_COPY_WINDOW), bytes, base, false,
                    )
                })
                .ok_or(linkabi::LINK_E_NO_AUTHORITY)?
                .map_err(|_| load_res(15))?;
                crate::transport::grant_log::push(crate::transport::grant_log::Entry {
                    receiver: nomad::caps::owned_word(child.0),
                    role: startup.kind,
                    handle: startup.handle,
                    badge: startup.badge,
                    aux: startup.aux,
                });
            } else if let Some(relro) = parsed.relro.as_ref().filter(|range| !range.is_empty()) {
                if let SysResult::Err(_) = nomad::mem::mem_protect(
                    child, (base + relro.start) as usize, (relro.end - relro.start) as usize, Rights::READ,
                ) {
                    return Err(load_res(16));
                }
            }
            Ok(LoadOutcome {
                // The child's AS handle: the unique word the registry's
                // task book keys on (the TCB does not exist until the
                // lift — the pipeline's own order).
                // Ours by creation: the owned cap word (`nomad::caps`) —
                // every later syscall on it resolves in the owned table.
                task_id: nomad::caps::owned_word(child.0),
                entry: base + parsed.entry,
                proc_cap: nomad::caps::owned_word(child.0),
                stack_top: layout::STACK_TOP,
            })
        })();
        if result.is_err() {
            let proc = nomad::caps::owned_word(child.0);
            let _ = crate::transport::RealKernel::new(as_cap).task_destroy(proc);
        }
        result
    }
}

/// Applies a raw ELF image's `R_X86_64_RELATIVE` relocations that land
/// inside one loaded segment: `dst` is the segment's copy window (its
/// first byte is link-time VA `seg_vaddr`), every slot inside it gets
/// `base + addend`. The relocation table is found through `PT_DYNAMIC`
/// (`DT_RELA`/`DT_RELASZ`), its link-time VAs translated to file
/// offsets through the `PT_LOAD` table — the image is the raw ELF the
/// FS serves, not a flat memory image. Other relocation kinds do not
/// exist in the freestanding static-PIE drivers and are skipped; a
/// malformed table applies nothing (the parse already vetted the
/// segments the bytes came from).
pub fn apply_relative_relocs(image: &[u8], seg_vaddr: u64, dst: &mut [u8], base: u64) {
    // The shared pass (2026-12-07): moved to `nomad::reloc` so every
    // spawner relocates alike; this name stays for the callers/tests.
    nomad::reloc::apply_raw(image, seg_vaddr, dst, base, None);
}

/// The loader's allocation order covering `pages` (the loader's own
/// rule, restated for the stack's draw).
/// A load refusal for want of resources, voiced with its site (the
/// stand log names which draw or map said no).
fn load_res(site: u64) -> u64 {
    crate::fsread::hex_stage(b"dev: load res site=XXXXXXXX.....", site, 19);
    linkabi::LINK_E_RESOURCES
}


/// One buffered image: the span's base VA and the total byte count
/// (the short read's tail).
struct LoadedImage {
    base: usize,
    bytes: u64,
}

/// The image buffer's frames: released when the load ends, whatever
/// its outcome — the segments hold their own copies, and a frame cap
/// kept per image page would exhaust Dev's cap quota after a few
/// spawns (drv-usb's image alone is ≈ 150 pages).
struct ImageFrames {
    base: usize,
    as_cap: u64,
    frames: alloc::vec::Vec<CapHandle>,
}

impl ImageFrames {
    fn new(as_cap: u64) -> Self {
        Self { base: loader_env::mark(), as_cap, frames: alloc::vec::Vec::new() }
    }
}

impl Drop for ImageFrames {
    fn drop(&mut self) {
        if !self.frames.is_empty() {
            let _ = nomad::mem::mem_unmap_kind(
                nomad::caps::handle_of(self.as_cap),
                nomad::caps::kind_of(self.as_cap),
                self.base,
                self.frames.len() * 4096,
            );
        }
        for frame in self.frames.drain(..) {
            let _ = nomad::cap::cap_destroy(frame);
        }
        loader_env::rewind(self.base);
    }
}

/// Reads the whole file through the FS session, one purse page per
/// read — the page frame is the FS's own fill target (zero copy: the
/// session's cap train conveys a minted reference, the FS writes the
/// frame, the image buffer IS the frames).
fn read_image(
    fs_cap: u64,
    handle: u64,
    purse: u64,
    as_cap: u64,
    frames: &mut ImageFrames,
) -> Result<LoadedImage, u64> {
    // The reads ride Dev's one session to this FS cap (the shared
    // registry): `exec_handle` was opened in it, and a second session
    // under the same badge would replace the first server-side.
    let void = CapHandle(nomad::wire::VOID_CAP as usize);
    let base = frames.base;
    let mut tag = 0u64;
    let mut offset = 0u64;
    let mut page = 0usize;
    loop {
        // No page ceiling of its own: the purse (sized from the file)
        // is the bound — a draw past it refuses below.
        // The purse page: drawn, mapped into our space — the FS's
        // fill target and the image's own storage in one.
        let frame = match nomad::mem::mem_alloc_kind(
            nomad::caps::handle_of(purse as u64),
            nomad::caps::kind_of(purse as u64),
            0,
        ) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => return Err(load_res(4)),
        };
        let va = loader_env::take(4096);
        page += 1;
        frames.frames.push(frame);
        if let SysResult::Err(_) = nomad::mem::mem_map(
            frame,
            CapKind::Owned,
            nomad::caps::handle_of(as_cap as u64),
            nomad::caps::kind_of(as_cap as u64),
            va,
            Rights::READ.union(Rights::WRITE),
        ) {
            return Err(load_res(5));
        }
        // The conveyed cap: a minted reference (an owned handle cannot
        // ride the channel itself), moved to the FS by the train.
        let ride = match nomad::cap::cap_mint(
            frame,
            CapKind::Owned,
            Rights::READ
                .union(Rights::WRITE)
                .union(Rights::MAP)
                .union(Rights::TRANSFER),
            0,
        ) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => return Err(load_res(6)),
        };
        tag = tag.wrapping_add(1);
        let mut msg = nomad::MsgRegs::ZEROED;
        msg.r[1] = fs::FS_OP_READ;
        msg.r[2] = tag;
        msg.r[3] = handle;
        msg.r[4] = offset;
        let train = [ride, void, void, void];
        let mut reply_caps = [void; 4];
        crate::transport::shared_sessions::with(fs_cap, purse, as_cap, |session| {
            session.call(&mut msg, &train, &mut reply_caps)
        })
        .ok_or(linkabi::LINK_E_NO_AUTHORITY)?
        .map_err(|_| load_res(7))?;
        let reply = fs::Reply::decode(
            &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
            &[
                reply_caps[0].0 as u64,
                reply_caps[1].0 as u64,
                reply_caps[2].0 as u64,
                reply_caps[3].0 as u64,
            ],
        );
        if reply.tag != tag {
            return Err(load_res(8));
        }
        match reply.status {
            fs::FS_OK => {}
            fs::FS_E_NOT_FOUND => return Err(linkabi::LINK_E_NOT_FOUND),
            fs::FS_E_BAD_HANDLE => return Err(linkabi::LINK_E_BAD_HANDLE),
            _ => return Err(load_res(9)),
        }
        let n = reply.result0;
        if n > fs::FS_PAGE_SIZE {
            return Err(load_res(10));
        }
        if reply.window_cap != nomad::wire::VOID_CAP {
            // The mode-1 shape (a module-backed file): the bytes live in
            // the granted sub-window, not in our frame — copy them over.
            let window = nomad::caps::handle_of(reply.window_cap as u64);
            if let SysResult::Err(_) = nomad::mem::mem_map(
                window,
                CapKind::Ref,
                nomad::caps::handle_of(as_cap as u64),
                nomad::caps::kind_of(as_cap as u64),
                crate::transport::lanes::va(LOAD_SUBWINDOW),
                Rights::READ,
            ) {
                return Err(load_res(11));
            }
            // SAFETY: both mappings are live (our frame RW at `va`, the
            // sub-window RO at the scratch); `n` ≤ one page.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    crate::transport::lanes::va(LOAD_SUBWINDOW) as *const u8,
                    va as *mut u8,
                    n as usize,
                );
            }
            let _ = nomad::mem::mem_unmap_kind(
                nomad::caps::handle_of(as_cap as u64),
                nomad::caps::kind_of(as_cap as u64),
                crate::transport::lanes::va(LOAD_SUBWINDOW),
                fs::FS_PAGE_SIZE as usize,
            );
            let _ = nomad::cap::cap_destroy(window);
        }
        offset += n;
        if n < fs::FS_PAGE_SIZE {
            return Ok(LoadedImage { base, bytes: offset });
        }
    }
}

/// Installs one segment: the loader's own discipline — allocate, map
/// into the child (W^X per segment), open the RW copy window in our
/// own space, zero and copy the bytes, close the window. The image
/// bytes live at `image_base + file_off` (the FS filled the pages in
/// file order).
fn install_segment(
    child: CapHandle,
    seg: &elfobj::Segment,
    base: u64,
    image_base: usize,
    image_len: usize,
    purse: u64,
    as_cap: u64,
    tls: Option<&nomad::tls::Template>,
) -> Result<(), u64> {
    // A linker's PT_LOAD is congruent to its file offset modulo the
    // page, not page-aligned (lld's default layout: `vaddr = 0x3130`).
    // The mapping starts at the page floor; the bytes land `lead` into
    // it. Segments never share a page (lld advances the VA past the
    // previous segment's last page), so each gets frames of its own.
    if seg.filesz > seg.memsz {
        return Err(linkabi::LINK_E_FORMAT);
    }
    let lead = seg.vaddr & 0xFFF;
    let page_vaddr = seg.vaddr - lead;
    let pages = (lead + seg.memsz).div_ceil(4096);
    let rights = match seg.kind {
        elfobj::KIND_RX => Rights::READ.union(Rights::EXEC),
        elfobj::KIND_RW => Rights::READ.union(Rights::WRITE),
        _ => Rights::READ,
    };
    let vaddr = base + page_vaddr;
    let win_len = (pages * 4096) as usize;
    let mut fill = |dst: &mut [u8]| {
        // SAFETY: the image bytes live at `image_base + file_off` (the
        // FS filled the pages in file order), inside the image frames.
        let src = unsafe {
            core::slice::from_raw_parts((image_base + seg.file_off as usize) as *const u8, seg.filesz as usize)
        };
        // The pages arrive zeroed — the memsz tail stays zero.
        dst[lead as usize..lead as usize + src.len()].copy_from_slice(src);
        // A PIE image placed at `base`: its `R_X86_64_RELATIVE` slots
        // inside this segment get `base + addend`; a local
        // `R_X86_64_TPOFF64` needs the template.
        if base != 0 || tls.is_some() {
            // SAFETY: the whole image, read in by `read_image`.
            let image = unsafe { core::slice::from_raw_parts(image_base as *const u8, image_len) };
            nomad::reloc::apply_raw(image, page_vaddr, dst, base, tls);
        }
    };
    // One anonymous window, filled, moved into the child whole (any
    // page count, no frame cap per chunk — 2026-12-08).
    nomad::loader::anon_install(
        (nomad::caps::handle_of(purse), nomad::caps::kind_of(purse)),
        (nomad::caps::handle_of(as_cap), nomad::caps::kind_of(as_cap)),
        (child, CapKind::Owned),
        crate::transport::lanes::va(LOAD_COPY_WINDOW),
        vaddr as usize,
        win_len,
        rights,
        &mut fill,
    )
    .map_err(|_| load_res(12))
}

/// Runs the pipeline. `fs_cap`/`exec_handle` name the driver ELF: the
/// FS endpoint cap and the file handle **in that session** — Dev's own
/// for the auto path, the `DEV_LOAD` claimer's for the manual one (the
/// image frames bill to the driver's own fund, never Dev's memory).
/// `irqs` are the **resolved** GSI lines (the manifest's `line` claims
/// verbatim, its `route` claims already looked up against the baked
/// routing facts — `crate::manifest::resolved_lines`): the birthright
/// carries lines, never pins, and the kernel's ABI does not grow.
///
/// `own_pool` is Dev's purse (the driver's fund is cut from it),
/// `own_keeper` Dev's self-keeper conveyance (the kernel-granted Start
/// cap on Dev — `SYS_KEEPER_SET` designates it as every child's keeper
/// before the lift; `0` = not granted, and the children spawn
/// keeperless: their first fault is then abandoned by the kernel —
/// blocked forever, no death, no respawn, the dead-driver wedge).
/// `irqc` the interrupt-controller cap (the manifest's lines are
/// claimed through it). `load` is the load stage's seam — in
/// production the in-process linker over Dev's own authority
/// ([`RealLoad`]), the tests script the handback. `function` is
/// the device the driver takes (its placement names the config
/// window's slice); `ecam` Dev's window authority the slice is minted
/// from — absent, the driver starts without a config window (v2's
/// birthright appendix is optional by design: a device whose driver
/// needs no configuration still spawns). `bar_frames` are the
/// function's register-file windows (v3) — the kernel-granted frames
/// Dev holds that cover the function's decoded BAR spans, minted full
/// after the config window; empty is the v2 shape (an ECAM-less
/// spawner, or a device with no mappable BARs).
/// The heap's own fund (`<memory pages>`, 7.10): `None` when the manifest
/// states none (the DMA fund backs the heap). Cut like the DMA fund, from
/// the cache first.
fn cut_heap<K: KernelSeam>(
    kernel: &mut K,
    own_pool: u64,
    pool_cache: &mut PoolCache,
    pages: u32,
) -> Result<Option<u64>, SpawnError> {
    if pages == 0 {
        return Ok(None);
    }
    match pool_cache.take_fund(kernel, pages as u64) {
        Some(cap) => Ok(Some(cap)),
        None => kernel.pool_create(own_pool, pages as u64).map(Some).map_err(SpawnError::Grant),
    }
}

pub fn spawn_driver<K: KernelSeam>(
    kernel: &mut K,
    load: &mut dyn LoadSeam,
    own_proc: u64,
    own_keeper: u64,
    own_pool: u64,
    irqc_cap: u64,
    manifest: &Manifest,
    irqs: &[u32],
    fs_cap: u64,
    exec_handle: u64,
    image_bytes: u64,
    dev_cap: u64,
    function: &FunctionInfo,
    ecam: Option<EcamAuthority>,
    bar_frames: &[BarWindow],
    pool_cache: &mut PoolCache,
) -> Result<SpawnedDriver, SpawnError> {
    if dev_cap == 0 {
        return Err(SpawnError::NoDeviceCap);
    }

    // 1. The service endpoint — created before the task exists, so a
    //    spawn failure cannot leave a mint source without its driver
    //    (the endpoint dies with Dev's own authority).
    let service_ep = kernel.endpoint_create().map_err(SpawnError::Grant)?;

    // 2. Two cuts, two currencies (the pool_alloc fix of 2026-11-12):
    //    the load purse — the whole upper bound of one image's draw,
    //    frames, page-table pages and shadow costs of the load itself —
    //    and the driver's DMA fund, the manifest's own budget. One fund
    //    made the load's bookkeeping a tax on the driver's DMA budget:
    //    drv-net's 96 pages lost ~46 to the load (every order-0 draw
    //    costs frame + shadow = 2), and the first order-6 alloc refused
    //    0x118. Two funds make the manifest's `dma pages` a guarantee by
    //    construction, not by calibration.
    //    Кеш вырезов (план C1): нетронутая пара с прошлого отказа
    //    обслуживает этот спавн — новых вырезов нет.
    let purse_pages = load_purse_pages(image_bytes);
    let purse = match pool_cache.take_purse(kernel, purse_pages) {
        Some(cap) => cap,
        None => kernel
            .pool_create(own_pool, purse_pages)
            .map_err(SpawnError::Grant)?,
    };
    let driver_pool = match pool_cache.take_fund(kernel, manifest.dma_pages as u64) {
        Some(cap) => cap,
        None => kernel
            .pool_create(own_pool, manifest.dma_pages as u64)
            .map_err(SpawnError::Grant)?,
    };
    let heap_pool = match cut_heap(kernel, own_pool, pool_cache, manifest.memory_pages) {
        Ok(heap) => heap,
        Err(e) => {
            pool_cache.put_purse(kernel, purse, purse_pages);
            pool_cache.put_fund(kernel, driver_pool, manifest.dma_pages as u64);
            return Err(e);
        }
    };

    // 3+. Загрузка и рождения — отдельной функцией: любой отказ ниже
    //     возвращает НЕТРОНУТЫЕ вырезы в кеш одним местом (частично
    //     истраченный кошелёк кеш не берёт — pool_query честен).
    let spawned = spawn_driver_loaded(
        kernel,
        load,
        own_proc,
        own_keeper,
        irqc_cap,
        purse,
        driver_pool,
        heap_pool,
        service_ep,
        manifest,
        irqs,
        fs_cap,
        exec_handle,
        dev_cap,
        function,
        ecam,
        bar_frames,
    );
    if spawned.is_err() {
        pool_cache.put_purse(kernel, purse, purse_pages);
        pool_cache.put_fund(kernel, driver_pool, manifest.dma_pages as u64);
        if let Some(heap) = heap_pool {
            pool_cache.put_fund(kernel, heap, manifest.memory_pages as u64);
        }
    }
    spawned
}

/// Spawns a platform (`bus="platform"`) driver: no `ROLE_DEVICE`, ECAM
/// slice, or PCI BARs — instead mints each [`PlatResource`] with its
/// `phys` badge and `(span | plat_aux << PLAT_AUX_SHIFT)` aux word.
#[allow(clippy::too_many_arguments)]
pub fn spawn_platform_driver<K: KernelSeam>(
    kernel: &mut K,
    load: &mut dyn LoadSeam,
    own_proc: u64,
    own_keeper: u64,
    own_pool: u64,
    manifest: &Manifest,
    fs_cap: u64,
    exec_handle: u64,
    image_bytes: u64,
    resources: &[crate::registry::PlatResource],
    pool_cache: &mut PoolCache,
) -> Result<SpawnedDriver, SpawnError> {
    if resources.is_empty() {
        return Err(SpawnError::NoDeviceCap);
    }
    let service_ep = kernel.endpoint_create().map_err(SpawnError::Grant)?;
    let purse_pages = load_purse_pages(image_bytes);
    let purse = match pool_cache.take_purse(kernel, purse_pages) {
        Some(cap) => cap,
        None => kernel
            .pool_create(own_pool, purse_pages)
            .map_err(SpawnError::Grant)?,
    };
    let driver_pool = match pool_cache.take_fund(kernel, manifest.dma_pages as u64) {
        Some(cap) => cap,
        None => kernel
            .pool_create(own_pool, manifest.dma_pages as u64)
            .map_err(SpawnError::Grant)?,
    };
    let heap_pool = match cut_heap(kernel, own_pool, pool_cache, manifest.memory_pages) {
        Ok(heap) => heap,
        Err(e) => {
            pool_cache.put_purse(kernel, purse, purse_pages);
            pool_cache.put_fund(kernel, driver_pool, manifest.dma_pages as u64);
            return Err(e);
        }
    };

    let spawned = spawn_platform_loaded(
        kernel,
        load,
        own_proc,
        own_keeper,
        purse,
        driver_pool,
        heap_pool,
        service_ep,
        fs_cap,
        exec_handle,
        resources,
    );
    if spawned.is_err() {
        pool_cache.put_purse(kernel, purse, purse_pages);
        pool_cache.put_fund(kernel, driver_pool, manifest.dma_pages as u64);
        if let Some(heap) = heap_pool {
            pool_cache.put_fund(kernel, heap, manifest.memory_pages as u64);
        }
    }
    spawned
}

#[allow(clippy::too_many_arguments)]
fn spawn_platform_loaded<K: KernelSeam>(
    kernel: &mut K,
    load: &mut dyn LoadSeam,
    own_proc: u64,
    own_keeper: u64,
    purse: u64,
    driver_pool: u64,
    heap_pool: Option<u64>,
    service_ep: u64,
    fs_cap: u64,
    exec_handle: u64,
    resources: &[crate::registry::PlatResource],
) -> Result<SpawnedDriver, SpawnError> {
    let outcome = load
        .load_suspended(fs_cap, exec_handle, purse, own_proc)
        .map_err(|code| {
            crate::fsread::hex_stage(b"dev: sp load st=XXXXXXXX........", code, 16);
            SpawnError::Link(code)
        })?;
    let (task_id, entry, proc_cap, stack_top) = (
        outcome.task_id,
        outcome.entry,
        outcome.proc_cap,
        outcome.stack_top,
    );
    if proc_cap == VOID_CAP || stack_top == VOID_CAP {
        if proc_cap != VOID_CAP {
            let _ = kernel.task_destroy(proc_cap);
        }
        return Err(SpawnError::Transport);
    }

    let grant_at = |stage: u64, e: KernelError| {
        crate::fsread::hex_stage(b"dev: grant stg=XXXXXXXX refused.", (stage << 24) | (e.0 & 0xff_ffff), 15);
        SpawnError::Grant(e)
    };
    let start_result = (|| -> Result<(), SpawnError> {
        let first = kernel.cap_mint(proc_cap, proc_cap, 0, 0, 0).map_err(|e| grant_at(1, e))?;
        kernel
            .endpoint_grant(proc_cap, service_ep, DRIVER_EP_BRAND)
            .map_err(|e| grant_at(2, e))?;
        kernel
            .cap_mint(proc_cap, driver_pool, rights::DELEGATE, 0, 0)
            .map_err(|e| grant_at(5, e))?;
        for r in resources {
            let (role, span) = match r.kind {
                nomad::boot::RES_IOPORT => (nomad::tranche::ROLE_IOPORT, r.len),
                nomad::boot::RES_MMIO => (nomad::tranche::ROLE_MMIO, r.len.div_ceil(0x1000)),
                nomad::boot::RES_IRQ => (nomad::tranche::ROLE_IRQ, 0),
                _ => continue,
            };
            let aux = span | (u64::from(r.aux) << nomad::tranche::PLAT_AUX_SHIFT);
            kernel
                .platform_resource_grant(proc_cap, role, r.cap, r.phys, aux)
                .map_err(|e| grant_at(8, e))?;
        }
        // The heap's own fund (`<memory pages>`), badged — after every
        // positional grant.
        if let Some(heap) = heap_pool {
            kernel
                .cap_mint(proc_cap, heap, rights::DELEGATE, nomad::tranche::POOL_BADGE_HEAP, 0)
                .map_err(|e| grant_at(14, e))?;
        }
        if own_keeper != 0 {
            kernel.keeper_set(proc_cap, own_keeper).map_err(|e| grant_at(9, e))?;
        }
        kernel
            .task_start(proc_cap, entry, stack_top, first)
            .map_err(|e| grant_at(10, e))
    })();

    match start_result {
        Ok(()) => Ok(SpawnedDriver { task_id, proc_cap, service_ep }),
        Err(e) => {
            let _ = kernel.task_destroy(proc_cap);
            Err(e)
        }
    }
}

/// Шаги 3–4 одного спавна: загрузка (кошелёк платит), рождения
/// (фонд делегируется), подъём. Выделено из `spawn_driver`, чтобы
/// отказ возвращал вырезы в кеш одним местом.
#[allow(clippy::too_many_arguments)]
fn spawn_driver_loaded<K: KernelSeam>(
    kernel: &mut K,
    load: &mut dyn LoadSeam,
    own_proc: u64,
    own_keeper: u64,
    irqc_cap: u64,
    purse: u64,
    driver_pool: u64,
    heap_pool: Option<u64>,
    service_ep: u64,
    manifest: &Manifest,
    irqs: &[u32],
    fs_cap: u64,
    exec_handle: u64,
    dev_cap: u64,
    function: &FunctionInfo,
    ecam: Option<EcamAuthority>,
    bar_frames: &[BarWindow],
) -> Result<SpawnedDriver, SpawnError> {
    // 3. The suspended load, through the seam: the linker library's
    //    pipeline over Dev's own authority — the fs session reads the
    //    image (the handle Dev's own open minted), the purse pays every
    //    frame, page-table page and shadow the load draws, the kernel
    //    funnel creates the suspended task. Its lift is ours (the
    //    grants must land in a created-but-not-started space, the §5
    //    security rule). The boot path runs this much and no more:
    //    mapping and bootstrap relocations before the child starts.
    let outcome = load
        .load_suspended(fs_cap, exec_handle, purse, own_proc)
        .map_err(|code| {
            // The stage line the load refusal speaks: the pipeline's own
            // LINK-family code (the claim's dead ends all talk).
            crate::fsread::hex_stage(b"dev: sp load st=XXXXXXXX........", code, 16);
            SpawnError::Link(code)
        })?;
    let (task_id, entry, proc_cap, stack_top) = (
        outcome.task_id,
        outcome.entry,
        outcome.proc_cap,
        outcome.stack_top,
    );
    if proc_cap == VOID_CAP || stack_top == VOID_CAP {
        // The load's contract: the proc cap and the stack top are the
        // spawner's words, both mandatory — a half-built task left
        // behind is destroyed when the proc cap can still name it
        // (the abort path's own rule); a void proc cap cannot, and
        // the stage line says so.
        crate::fsread::hex_stage(b"dev: sp void proc=XXXXXXXX......", proc_cap, 18);
        if proc_cap != VOID_CAP {
            let _ = kernel.task_destroy(proc_cap);
        }
        return Err(SpawnError::Transport);
    }

    // 4. The birthrights, back-to-back (the abort path cleans up).
    let spawned = birthrights_and_start(
        kernel,
        Birthrights {
            proc_cap,
            service_ep,
            dev_cap,
            dma_bits: manifest.dma_bits,
            driver_pool,
            heap_pool,
            irqc_cap,
            entry,
            stack_top,
            irqs,
            config: ecam.map(|e| {
                (
                    e,
                    function.ecam_id(),
                )
            }),
            bar_frames,
            function_id: function.ecam_id(),
            self_keeper: own_keeper,
            media: manifest.media,
            catalog: manifest.catalog,
            timer: manifest.timer,
            reset: manifest.reset,
            firmware: &manifest.firmware,
        },
    );

    match spawned {
        Ok(()) => Ok(SpawnedDriver { task_id, proc_cap, service_ep }),
        Err(e) => {
            // The half-built driver: destroy refunds the body, the
            // drawn frames and the capability blocks (best-effort --
            // the refusal the caller sees is the original one). The
            // two cut sub-pools stay cut: pools are never destroyed
            // in this kernel (the module's own documented seam).
            let _ = kernel.task_destroy(proc_cap);
            Err(e)
        }
    }
}

/// The birthright block + the lift (the inner half, split out so the
/// abort path is one match arm).
fn birthrights_and_start<K: KernelSeam>(
    kernel: &mut K,
    b: Birthrights<'_>,
) -> Result<(), SpawnError> {
    // Every refused step names itself on the log (stage, kernel code):
    // a DEV_E_SPAWN with no stage cost a whole stand run to locate.
    let grant_at = |stage: u64, e: KernelError| {
        crate::fsread::hex_stage(b"dev: grant stg=XXXXXXXX refused.", (stage << 24) | (e.0 & 0xff_ffff), 15);
        SpawnError::Grant(e)
    };

    // [+0] the driver's own proc cap (self-`SYS_MAP`).
    let first = kernel.cap_mint(b.proc_cap, b.proc_cap, 0, 0, 0).map_err(|e| grant_at(1, e))?;
    // [+1] the service endpoint, branded for discovery.
    kernel
        .endpoint_grant(b.proc_cap, b.service_ep, DRIVER_EP_BRAND)
        .map_err(|e| grant_at(2, e))?;
    // [+2] the device cap — exactly one function (the least-privilege
    // rule: a compromised driver holds one device, never the bus).
    kernel.device_grant(b.proc_cap, b.dev_cap, b.dma_bits).map_err(|e| grant_at(3, e))?;
    // [+3..] the manifest's GSI lines, manifest order.
    for &line in b.irqs {
        kernel.irq_create(b.proc_cap, b.irqc_cap, line as u64).map_err(|e| grant_at(4, e))?;
    }
    // [next] the driver's DMA fund, delegable (it may cut sub-pools of
    // its own — the KeyKOS space bank all the way down).
    kernel
        .cap_mint(b.proc_cap, b.driver_pool, rights::DELEGATE, 0, 0)
        .map_err(|e| grant_at(5, e))?;
    // Give the driver one configuration page. The tranche keeps the
    // real BDF, while its slice bit tells the driver to use offset 0.
    if let Some((ecam, function_id)) = b.config {
        let bus = (function_id >> 8) as u8;
        let device = ((function_id >> 3) & 31) as u8;
        let function = (function_id & 7) as u8;
        let relative_bus = bus.checked_sub(ecam.bus_lo).ok_or(SpawnError::Transport)?;
        let offset = devabi::ecam_function_base(0, relative_bus, device, function);
        if offset.checked_add(ECAM_FUNCTION_LEN).is_none_or(|end| end > ecam.pages * 4096) {
            return Err(SpawnError::Transport);
        }
        let slice_base = ecam.base.checked_add(offset).ok_or(SpawnError::Transport)?;
        let handle = kernel.cap_mint(b.proc_cap, ecam.frame_cap, 0,
            slice_base, ECAM_FUNCTION_LEN)
            .map_err(|e| {
                crate::fsread::hex_stage(b"dev: slice base=XXXXXXXX........", slice_base, 16);
                crate::fsread::hex_stage(b"dev: ecam base=XXXXXXXX.........", ecam.base, 15);
                crate::fsread::hex_stage(b"dev: ecam pages=XXXXXXXX........", ecam.pages, 16);
                crate::fsread::hex_stage(b"dev: function=XXXXXXXX..........", function_id as u64, 14);
                grant_at(6, e)
            })?;
        kernel.annotate_ecam_grant(b.proc_cap, handle, slice_base,
            nomad::tranche::ecam_aux(1, ecam.bus_lo, function_id as u16)
                | nomad::tranche::ECAM_SLICE_BIT);
    }
    // [last] the function's BAR frames (v3): the full windows of the
    // kernel-granted device frames Dev holds over the decoded spans —
    // full rights (the register files are the driver's to write; the
    // kernel forces the device memtype on every map through them).
    for bar in b.bar_frames {
        kernel
            .cap_mint(b.proc_cap, bar.cap, 0, bar.base, bar.len)
            .map_err(|e| grant_at(7, e))?;
    }
    // The function's I/O-port windows (its I/O BARs, claimed by Dev at
    // boot): a PIO device's register file — `ROLE_IOPORT` grants after
    // the memory windows.
    kernel.ioport_grant(b.proc_cap, b.function_id).map_err(|e| grant_at(8, e))?;
    // The captured video BIOS (a display adapter's `ROLE_VBIOS`), if
    // boot got one: absent is normal — the driver has other sources.
    kernel.vbios_grant(b.proc_cap, b.function_id).map_err(|e| grant_at(15, e))?;
    // The package's staged firmware (`ROLE_FIRMWARE`, declaration order).
    kernel.firmware_grant(b.proc_cap, b.firmware).map_err(|e| grant_at(17, e))?;
    // The FS media lane for a `<media/>` driver (a storage controller).
    if b.media && kernel.media_grant(b.proc_cap, b.service_ep).map_err(|e| grant_at(11, e))?.is_none() {
        crate::fsread::hex_stage(b"dev: media lane absent XXXXXXXX.", b.function_id, 23);
    }
    if b.catalog && kernel.catalog_grant(b.proc_cap).map_err(|e| grant_at(12, e))?.is_none() {
        crate::fsread::hex_stage(b"dev: no catalog door XXXXXXXX...", b.function_id, 21);
    }
    if b.reset && kernel.reset_grant(b.proc_cap, b.function_id).map_err(|e| grant_at(16, e))?.is_none() {
        crate::fsread::hex_stage(b"dev: no reset door XXXXXXXX.....", b.function_id, 19);
    }
    if b.timer && kernel.timer_grant(b.proc_cap).map_err(|e| grant_at(13, e))?.is_none() {
        crate::fsread::hex_stage(b"dev: no timer door XXXXXXXX.....", b.function_id, 19);
    }
    // The heap's own fund (`<memory pages>`, 7.10), badged `POOL_BADGE_HEAP`
    // so the driver's allocator tells it from the positional DMA fund.
    if let Some(heap) = b.heap_pool {
        kernel
            .cap_mint(b.proc_cap, heap, rights::DELEGATE, nomad::tranche::POOL_BADGE_HEAP, 0)
            .map_err(|e| grant_at(14, e))?;
    }

    // The keeper designation — before the lift, exactly as the boot
    // path stamps the root onto every boot task: a keeperless child's
    // first fault is abandoned by the kernel (blocked forever, no
    // death, no respawn — the dead-driver wedge of the 2026-11-13
    // hunt). Dev keeps what it spawns; the run loop's `OPC_FAULT`
    // branch reaps the faulted child and its death watch drives the
    // respawn. `0` = the conveyance was not granted (an older
    // kernel's boot): spawn keeperless, as before.
    if b.self_keeper != 0 {
        kernel.keeper_set(b.proc_cap, b.self_keeper).map_err(|e| grant_at(9, e))?;
    }

    // The lift: entry, the stack top Link placed, the argument word =
    // the first granted cap id (the birthright contract).
    kernel
        .task_start(b.proc_cap, b.entry, b.stack_top, first)
        .map_err(|e| grant_at(10, e))
}

/// The birthright inputs (the inner half's parameters, bundled).
struct Birthrights<'a> {
    proc_cap: u64,
    service_ep: u64,
    dev_cap: u64,
    /// The manifest's DMA address width, riding in `ROLE_DEVICE`'s `aux`.
    dma_bits: u8,
    driver_pool: u64,
    /// The heap's own fund (`<memory pages>`; `None` — the DMA fund).
    heap_pool: Option<u64>,
    irqc_cap: u64,
    entry: u64,
    stack_top: u64,
    irqs: &'a [u32],
    /// `(window authority, the function slice's base)` — the config
    /// grant's coordinates.
    config: Option<(EcamAuthority, u64)>,
    /// The function's register-file windows (v3) — minted after the
    /// config grant, in span order.
    bar_frames: &'a [BarWindow],
    /// The function's ECAM id (the I/O-port windows' key).
    function_id: u64,
    /// The spawner's self-keeper conveyance (`0` = none granted) —
    /// `SYS_KEEPER_SET` designates it as the child's keeper.
    self_keeper: u64,
    /// The manifest's `<media/>`: convey the FS media lane.
    media: bool,
    /// The manifest's `<grant service="dev"/>`: convey Dev's catalog door.
    catalog: bool,
    /// The manifest's `<grant service="timer"/>`: convey SRV.Timer's sender.
    timer: bool,
    /// The manifest's `<grant service="reset"/>`: convey the function's reset door.
    reset: bool,
    /// The manifest's `<firmware/>` list: the staged files to convey.
    firmware: &'a [crate::manifest::FirmwareRef],
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    /// The image size the spawn tests' purse derives from.
    const TEST_IMAGE_BYTES: u64 = 0x1000;
    use crate::manifest::Manifest;
    use crate::transport::fake::{Call as KCall, FakeKernel, FakeLoad};
    use alloc::vec;
    use alloc::vec::Vec;
    use linkabi::LINK_E_NOT_FOUND;

    const PROC: u64 = 0x777;
    const KEEPER: u64 = 0x900;
    const OWN_POOL: u64 = 0x888;
    const IRQC: u64 = 0xAAA;
    const FS: u64 = 11;
    const DEV: u64 = 0x40;
    const ECAM_CAP: u64 = 0xB01;
    const ECAM_BASE: u64 = 0xB000_0000;

    fn fn_info() -> FunctionInfo {
        FunctionInfo {
            bus: 0,
            device: 2,
            function: 0,
            vendor: 0x1AF4,
            device_id: 0x1001,
            class_code: 0x0100_02,
            revision: 0,
            header_type: 0,
            multi_function: false,
        }
    }

    fn manifest(irqs: &[u32], dma: u32) -> Manifest {
        let mut text =
            alloc::string::String::from("<driver name=\"t\" exec=\"t.elf\"><match bus=\"pci\" id=\"1af4:1001\"/>");
        for &i in irqs {
            text.push_str(&alloc::format!("<irq line=\"{}\"/>", i));
        }
        if dma != 16 {
            text.push_str(&alloc::format!("<dma pages=\"{}\"/>", dma));
        }
        text.push_str("</driver>");
        Manifest::parse(text.as_bytes()).unwrap()
    }

    #[test]
    fn a_pio_function_gets_its_port_windows_before_the_start() {
        let mut kernel = FakeKernel::new();
        // Two windows of the spawned function, one of another.
        let id = fn_info().ecam_id();
        kernel.io_windows = vec![(id, 0x10C0), (id + 1, 0x10C1), (id, 0x10C2)];
        let mut load = FakeLoad::new().ok(7, 0x1000, 0xA001, 0x11000);
        let mut cache = PoolCache::new();
        let m = manifest(&[], 16);
        spawn_driver(
            &mut kernel, &mut load, PROC, KEEPER, OWN_POOL, IRQC, &m, &[], FS, 5, TEST_IMAGE_BYTES, DEV,
            &fn_info(), None, &[], &mut cache,
        )
        .expect("the pipeline completes");
        let ports: Vec<u64> = kernel
            .calls
            .iter()
            .filter_map(|c| match c {
                KCall::IoportGrant { receiver: 0xA001, cap, .. } => Some(*cap),
                _ => None,
            })
            .collect();
        assert_eq!(ports, vec![0x10C0, 0x10C2], "only the function's own windows, claim order");
        let last_port = kernel.calls.iter().rposition(|c| matches!(c, KCall::IoportGrant { .. }));
        let start = kernel.calls.iter().position(|c| matches!(c, KCall::TaskStart { .. }));
        assert!(last_port < start, "the windows ride the tranche, before the lift");
    }

    #[test]
    fn the_pipeline_runs_the_full_dialogue_in_order() {
        let mut kernel = FakeKernel::new();
        // The load's handback: task 7, entry 0x1000, proc 0xA001,
        // stack 0x11000 (the pipeline's own in-process linker scripts
        // the same shape over the real seams).
        let mut load = FakeLoad::new().ok(7, 0x1000, 0xA001, 0x11000);
        let mut cache = PoolCache::new();
        let m = manifest(&[32, 33], 64);
        // The function's register-file windows (v3): two spans the
        // kernel granted (a 4 KiB BAR and a 64 KiB one).
        let bars = [
            BarWindow { cap: 0xB10, base: 0xF000_1000, len: 4096 },
            BarWindow { cap: 0xB11, base: 0xF400_0000, len: 65536 },
        ];

        let d = spawn_driver(
            &mut kernel,
            &mut load,
            PROC,
            KEEPER,
            OWN_POOL,
            IRQC,
            &m,
            &[32, 33],
            FS,
            5,
            TEST_IMAGE_BYTES,
            DEV,
            &fn_info(),
            Some(EcamAuthority { frame_cap: ECAM_CAP, base: ECAM_BASE, pages: 256, bus_lo: 0 }),
            &bars,
            &mut cache,
        )
        .expect("the pipeline completes");
        assert_eq!(
            d,
            SpawnedDriver { task_id: 7, proc_cap: 0xA001, service_ep: 0xE001 }
        );

        // The load rode Dev's own session, the image handle and the
        // load purse (the DMA fund never enters the load).
        assert_eq!(load.requests, vec![(FS, 5, 0x6001, PROC)]);

        // The kernel dialogue, in order: endpoint, the two cuts, then
        // the birthrights, the keeper stamp, then the lift.
        let dialogue: Vec<KCall> = kernel.calls.clone();
        assert_eq!(dialogue[0], KCall::EndpointCreate { ep: 0xE001 });
        assert_eq!(
            dialogue[1],
            KCall::PoolCreate { parent: OWN_POOL, pages: load_purse_pages(TEST_IMAGE_BYTES), out: 0x6001 },
            "the load purse: the whole upper bound of the image's draw"
        );
        assert_eq!(
            dialogue[2],
            KCall::PoolCreate { parent: OWN_POOL, pages: 64, out: 0x6002 },
            "the DMA fund: exactly the manifest's dma pages"
        );
        assert_eq!(
            dialogue[3],
            KCall::CapMint { receiver: 0xA001, src: 0xA001, rights: 0, base: 0, len: 0, out: 0x5001 }
        );
        assert_eq!(
            dialogue[4],
            KCall::EndpointGrant { receiver: 0xA001, ep: 0xE001, brand: DRIVER_EP_BRAND, out: 0x5002 }
        );
        assert_eq!(
            dialogue[5],
            KCall::DeviceGrant { receiver: 0xA001, dev: DEV, dma_bits: 64, out: 0x5003 }
        );
        assert_eq!(
            dialogue[6],
            KCall::IrqCreate { owner: 0xA001, irqc: IRQC, line: 32, out: 0x5004 }
        );
        assert_eq!(
            dialogue[7],
            KCall::IrqCreate { owner: 0xA001, irqc: IRQC, line: 33, out: 0x5005 }
        );
        assert_eq!(
            dialogue[8],
            KCall::CapMint {
                receiver: 0xA001,
                src: 0x6002,
                rights: rights::DELEGATE,
                base: 0,
                len: 0,
                out: 0x5006
            },
            "the DMA fund (0x6002) is the delegable birthright, never the purse"
        );
        // The config grant is the one-page function slice.
        assert_eq!(
            dialogue[9],
            KCall::CapMint {
                receiver: 0xA001,
                src: ECAM_CAP,
                rights: 0,
                base: ECAM_BASE + (2 << 15),
                len: ECAM_FUNCTION_LEN,
                out: 0x5007
            },
            "the v2 config grant rides after the pool"
        );
        // [last+1..] the BAR frames (v3): full windows, full rights,
        // after the config grant, in span order.
        assert_eq!(
            dialogue[10],
            KCall::CapMint {
                receiver: 0xA001,
                src: 0xB10,
                rights: 0,
                base: 0xF000_1000,
                len: 4096,
                out: 0x5008
            },
            "the first BAR frame rides full-window"
        );
        assert_eq!(
            dialogue[11],
            KCall::CapMint {
                receiver: 0xA001,
                src: 0xB11,
                rights: 0,
                base: 0xF400_0000,
                len: 65536,
                out: 0x5009
            },
            "the second BAR frame follows"
        );
        assert_eq!(
            dialogue[12],
            KCall::KeeperSet { proc: 0xA001, start: KEEPER },
            "the keeper stamp lands before the lift (the dead-driver wedge)"
        );
        assert_eq!(
            dialogue[13],
            KCall::TaskStart { proc: 0xA001, ip: 0x1000, sp: 0x11000, arg: 0x5001 },
            "arg = the first granted cap id (the birthright contract)"
        );
        assert_eq!(dialogue.len(), 14, "nothing else touched the kernel");
    }

    /// `<memory pages>` (7.10): a third cut — the heap's fund — granted
    /// after every positional birthright, badged `POOL_BADGE_HEAP`.
    #[test]
    fn a_memory_fund_is_cut_apart_and_granted_badged() {
        let mut kernel = FakeKernel::new();
        let mut load = FakeLoad::new().ok(7, 0x1000, 0xA001, 0x11000);
        let mut cache = PoolCache::new();
        let mut m = manifest(&[32], 64);
        m.memory_pages = 512;
        spawn_driver(
            &mut kernel,
            &mut load,
            PROC,
            KEEPER,
            OWN_POOL,
            IRQC,
            &m,
            &[32],
            FS,
            5,
            TEST_IMAGE_BYTES,
            DEV,
            &fn_info(),
            None,
            &[],
            &mut cache,
        )
        .expect("the pipeline completes");
        let pools: Vec<u64> = kernel
            .calls
            .iter()
            .filter_map(|c| match c {
                KCall::PoolCreate { pages, .. } => Some(*pages),
                _ => None,
            })
            .collect();
        assert_eq!(pools, [load_purse_pages(TEST_IMAGE_BYTES), 64, 512]);
        let heap_cut = 0x6003;
        let grants: Vec<&KCall> = kernel
            .calls
            .iter()
            .filter(|c| matches!(c, KCall::CapMint { rights, .. } if *rights == rights::DELEGATE))
            .collect();
        assert_eq!(grants.len(), 2, "the DMA fund, then the heap's");
        assert!(matches!(
            grants[1],
            KCall::CapMint { src, base, len: 0, .. } if *src == heap_cut && *base == nomad::tranche::POOL_BADGE_HEAP
        ));
        let pos = |want: &dyn Fn(&KCall) -> bool| kernel.calls.iter().position(|c| want(c)).unwrap();
        assert!(
            pos(&|c| matches!(c, KCall::CapMint { src, .. } if *src == heap_cut))
                > pos(&|c| matches!(c, KCall::IrqCreate { .. })),
            "after the positional grants"
        );
    }

    #[test]
    fn a_mid_pipeline_failure_destroys_the_half_built_driver() {
        let mut kernel = FakeKernel::new();
        let mut load = FakeLoad::new().ok(7, 0x1000, 0xA001, 0x11000);
        let mut cache = PoolCache::new();
        // Fail everything after the birthrights began (the device grant
        // is the 6th kernel effect, 0-indexed 5 — the first refusal).
        kernel.fail_after(4);
        let m = manifest(&[], 16);

        let err = spawn_driver(
            &mut kernel,
            &mut load,
            PROC,
            KEEPER,
            OWN_POOL,
            IRQC,
            &m,
            &[],
            FS,
            5,
            TEST_IMAGE_BYTES,
            DEV,
            &fn_info(),
            None,
            &[],
            &mut cache,
        )
        .unwrap_err();
        assert!(matches!(err, SpawnError::Grant(_)));
        // The abort: the suspended task was destroyed.
        assert!(kernel.calls.iter().any(|k| matches!(k, KCall::TaskDestroy { proc: 0xA001 })));
        // And the lift never happened.
        assert!(!kernel.calls.iter().any(|k| matches!(k, KCall::TaskStart { .. })));
        assert!(!kernel.calls.iter().any(|k| matches!(k, KCall::KeeperSet { .. })));
    }

    #[test]
    fn load_failures_map_and_never_touch_a_task() {
        let m = manifest(&[], 16);

        // A load refusal (not found): the code is the LINK vocabulary's
        // own — and no task existed (the load's abort tore it down), so
        // nothing is destroyed here.
        let mut kernel = FakeKernel::new();
        let mut load = FakeLoad::new().fail(LINK_E_NOT_FOUND);
        let mut cache = PoolCache::new();
        assert_eq!(
            spawn_driver(
                &mut kernel,
                &mut load,
                PROC,
                0,
                OWN_POOL,
                IRQC,
                &m,
                &[],
                FS,
                5,
                TEST_IMAGE_BYTES,
                DEV,
                &fn_info(),
                None,
                &[],
                &mut cache
            ),
            Err(SpawnError::Link(LINK_E_NOT_FOUND))
        );
        // The endpoint and both sub-pool cuts were spent — and the
        // untouched cuts went back to the cache (two pool_query
        // probes) — but no grant reached a task (none existed);
        // nothing to destroy.
        assert_eq!(kernel.calls.len(), 5);
        assert_eq!(
            kernel.calls.iter().filter(|k| matches!(k, KCall::PoolQuery { .. })).count(),
            2,
            "both cuts probed and taken back"
        );
        assert!(!kernel.calls.iter().any(|k| matches!(k, KCall::TaskDestroy { .. })));

        // A void proc cap (the handback's contract violated): transport
        // — and the half-built task cannot even be named for a destroy.
        let mut kernel = FakeKernel::new();
        let mut load = FakeLoad::new().ok(7, 0x1000, VOID_CAP, 0x11000);
        let mut cache = PoolCache::new();
        assert_eq!(
            spawn_driver(
                &mut kernel,
                &mut load,
                PROC,
                0,
                OWN_POOL,
                IRQC,
                &m,
                &[],
                FS,
                5,
                TEST_IMAGE_BYTES,
                DEV,
                &fn_info(),
                None,
                &[],
                &mut cache
            ),
            Err(SpawnError::Transport)
        );
        assert!(!kernel.calls.iter().any(|k| matches!(k, KCall::TaskDestroy { .. })));

        // A void stack top: the spawner cannot lift without it — but
        // the proc cap still names the half-built task, so the abort
        // refunds it.
        let mut kernel = FakeKernel::new();
        let mut load = FakeLoad::new().ok(7, 0x1000, 0xA001, VOID_CAP);
        let mut cache = PoolCache::new();
        assert_eq!(
            spawn_driver(
                &mut kernel,
                &mut load,
                PROC,
                0,
                OWN_POOL,
                IRQC,
                &m,
                &[],
                FS,
                5,
                TEST_IMAGE_BYTES,
                DEV,
                &fn_info(),
                None,
                &[],
                &mut cache
            ),
            Err(SpawnError::Transport)
        );
        assert!(kernel.calls.iter().any(|k| matches!(k, KCall::TaskDestroy { proc: 0xA001 })));
        assert!(!kernel.calls.iter().any(|k| matches!(k, KCall::TaskStart { .. })));
    }

    #[test]
    fn a_cap_less_device_refuses_before_anything() {
        let mut kernel = FakeKernel::new();
        let mut load = FakeLoad::new();
        let mut cache = PoolCache::new();
        let m = manifest(&[], 16);
        assert_eq!(
            spawn_driver(
                &mut kernel,
                &mut load,
                PROC,
                0,
                OWN_POOL,
                IRQC,
                &m,
                &[],
                FS,
                5,
                TEST_IMAGE_BYTES,
                0,
                &fn_info(),
                None,
                &[],
                &mut cache
            ),
            Err(SpawnError::NoDeviceCap)
        );
        assert!(kernel.calls.is_empty());
        assert!(load.requests.is_empty(), "the refusal precedes the load");
    }

    #[test]
    fn no_ecam_authority_spawns_without_the_config_grant() {
        // The v2 appendix is optional: an ECAM-less Dev spawns the same
        // pipeline minus the last mint — a driver that needs a config
        // window fails its own probe (fail-closed at the far end), a
        // driver that does not never notices.
        let mut kernel = FakeKernel::new();
        let mut load = FakeLoad::new().ok(7, 0x1000, 0xA001, 0x11000);
        let mut cache = PoolCache::new();
        let m = manifest(&[], 16);

        spawn_driver(
            &mut kernel,
            &mut load,
            PROC,
            0,
            OWN_POOL,
            IRQC,
            &m,
            &[32, 33],
            FS,
            5,
            TEST_IMAGE_BYTES,
            DEV,
            &fn_info(),
            None,
            &[],
            &mut cache,
        )
        .expect("the pipeline completes without the window");

        let mints: Vec<KCall> = kernel
            .calls
            .iter()
            .filter(|k| matches!(k, KCall::CapMint { .. }))
            .cloned()
            .collect();
        assert_eq!(mints.len(), 2, "proc self-mint + the DMA fund, no window mint");
        assert!(!kernel
            .calls
            .iter()
            .any(|k| matches!(k, KCall::CapMint { len: ECAM_FUNCTION_LEN, .. })));
        // Keeperless (the conveyance was not granted): no stamp — the
        // documented older-kernel shape, the children spawn as before.
        assert!(!kernel.calls.iter().any(|k| matches!(k, KCall::KeeperSet { .. })));
    }

    #[test]
    fn platform_spawn_grants_resources_with_plat_aux() {
        let mut kernel = FakeKernel::new();
        let mut load = FakeLoad::new().ok(12, 0x1000, 0xA012, 0x11000);
        let mut cache = PoolCache::new();
        let m = Manifest::parse(
            b"<driver name=\"rtc\" exec=\"rtc.elf\" class=\"rtc\"><match bus=\"platform\" hid=\"PNP0B00\"/></driver>",
        )
        .unwrap();
        let res = [crate::registry::PlatResource {
            kind: nomad::boot::RES_IOPORT,
            phys: 0x70,
            len: 2,
            aux: 0x32,
            cap: 0x9001,
        }];
        let spawned = spawn_platform_driver(
            &mut kernel, &mut load, PROC, KEEPER, OWN_POOL, &m, FS, 5, TEST_IMAGE_BYTES, &res,
            &mut cache,
        )
        .expect("platform spawn completes");
        assert_eq!(spawned.task_id, 12);
        let expected_aux = 2u64 | (0x32u64 << nomad::tranche::PLAT_AUX_SHIFT);
        assert!(kernel.calls.iter().any(|c| matches!(
            c,
            KCall::PlatformGrant {
                receiver: 0xA012,
                role: r,
                cap: 0x9001,
                badge: 0x70,
                aux,
                ..
            } if *r == nomad::tranche::ROLE_IOPORT && *aux == expected_aux
        )));
    }
}

#[cfg(test)]
mod reloc_tests {
    extern crate std;

    use super::apply_relative_relocs;
    use std::vec;

    fn put(image: &mut [u8], off: usize, bytes: &[u8]) {
        image[off..off + bytes.len()].copy_from_slice(bytes);
    }

    /// A minimal raw PIE: one PT_LOAD over the file, PT_DYNAMIC at
    /// 0x1000 naming a RELA table at link VA 0x1100 — three records:
    /// a RELATIVE inside the window, a RELATIVE past it, a non-RELATIVE.
    fn image() -> std::vec::Vec<u8> {
        let mut img = vec![0u8; 0x2000];
        put(&mut img, 0, b"\x7fELF");
        put(&mut img, 32, &64u64.to_le_bytes()); // e_phoff
        put(&mut img, 54, &56u16.to_le_bytes()); // e_phentsize
        put(&mut img, 56, &2u16.to_le_bytes()); // e_phnum
        // PT_LOAD: offset 0, vaddr 0, filesz 0x2000.
        put(&mut img, 64, &1u32.to_le_bytes());
        put(&mut img, 64 + 8, &0u64.to_le_bytes());
        put(&mut img, 64 + 16, &0u64.to_le_bytes());
        put(&mut img, 64 + 32, &0x2000u64.to_le_bytes());
        // PT_DYNAMIC: offset 0x1000, vaddr 0x1000, filesz 48.
        put(&mut img, 120, &2u32.to_le_bytes());
        put(&mut img, 120 + 8, &0x1000u64.to_le_bytes());
        put(&mut img, 120 + 16, &0x1000u64.to_le_bytes());
        put(&mut img, 120 + 32, &48u64.to_le_bytes());
        // .dynamic: DT_RELA 0x1100, DT_RELASZ 72, DT_NULL.
        put(&mut img, 0x1000, &7u64.to_le_bytes());
        put(&mut img, 0x1008, &0x1100u64.to_le_bytes());
        put(&mut img, 0x1010, &8u64.to_le_bytes());
        put(&mut img, 0x1018, &72u64.to_le_bytes());
        // .rela.dyn.
        let rela = |img: &mut [u8], at: usize, off: u64, info: u64, add: u64| {
            put(img, at, &off.to_le_bytes());
            put(img, at + 8, &info.to_le_bytes());
            put(img, at + 16, &add.to_le_bytes());
        };
        rela(&mut img, 0x1100, 0x1808, 8, 0x40);
        rela(&mut img, 0x1118, 0x3000, 8, 0x50);
        rela(&mut img, 0x1130, 0x1810, 1, 0x60);
        img
    }

    #[test]
    fn relative_slots_inside_the_segment_get_base_plus_addend() {
        let img = image();
        let mut window = vec![0u8; 0x1000];
        apply_relative_relocs(&img, 0x1000, &mut window, 0x1_0000_0000);
        assert_eq!(&window[0x808..0x810], &0x1_0000_0040u64.to_le_bytes());
        // The non-RELATIVE record and the slot past the window stay.
        assert_eq!(&window[0x810..0x818], &[0u8; 8]);
        assert!(window.iter().enumerate().all(|(i, b)| (0x808..0x810).contains(&i) || *b == 0));
    }

    #[test]
    fn a_segment_outside_every_slot_is_untouched() {
        let img = image();
        let mut window = vec![0u8; 0x800];
        apply_relative_relocs(&img, 0, &mut window, 0x1_0000_0000);
        assert!(window.iter().all(|b| *b == 0));
    }

    #[test]
    fn a_truncated_image_applies_nothing() {
        let mut window = vec![0u8; 0x100];
        apply_relative_relocs(&[0u8; 16], 0, &mut window, 0x1000);
        assert!(window.iter().all(|b| *b == 0));
    }
}
