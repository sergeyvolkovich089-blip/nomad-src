//! The plugin host (docs/drivers.md §7a): dlopen-a-driver, libshared's
//! `Shared*` API driving a [`PluginDescriptor`](drvplugabi::PluginDescriptor).
//!
//! The host is a thin orchestration over the env — the house rule
//! again: the seams stay outside (where bytes and pages come from is
//! the caller's composition), and this module only adds the plugin
//! discipline:
//!
//! ```text
//! load(path):  env.open(path, flags) → sym("mimoza_plugin")
//!              → read the descriptor out of the mapped page
//!              → validate (magic, ABI, kind) → PluginHandle
//! probe(h):    descriptor.probe(&ProbeCtx)        the witness
//! entry(h):    descriptor.entry(&EntryCtx)         the serve loop
//! ```
//!
//! **The descriptor read is a raw read** in the host's own address
//! space (the env mapped the pages — §3.1 held by construction). A
//! host over a mock memory seam (no real mappings) cannot load
//! plugins; the honest host tests run over real memory (the mmap
//! adapter in this module's tests) exactly the way the real adapter
//! runs over the kernel's `SYS_MAP`.
//!
//! The descriptor's doors are called exactly once per handle state
//! transition — probe any number of times (candidate probing against
//! several devices), entry exactly once (it never returns but by the
//! loop's exit).

use alloc::format;

use drvplugabi::{PluginDescriptor, PLUGIN_SYMBOL};
use libshared::{SharedEnv, SharedError, SharedHandle, SharedMemory, SharedSource};

/// Why a plugin operation refused. The [`SharedError`] half is the
/// env's own vocabulary; the plugin half is the descriptor's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PluginError {
    /// The env refused (open, sym, close — the whole dlopen surface).
    Shared(SharedError),
    /// The object exports no `mimoza_plugin` symbol.
    NoDescriptor,
    /// The exported symbol is not a valid descriptor (wrong size,
    /// magic, ABI, or kind — the payload names the cause).
    NotAPlugin(&'static str),
}

impl From<SharedError> for PluginError {
    fn from(e: SharedError) -> Self {
        PluginError::Shared(e)
    }
}

/// One loaded plugin: the env handle plus the descriptor read out of
/// its own data page (a copy — the doors are called through the copy;
/// the mapped storage is the plugin's).
#[derive(Clone, Copy)]
pub struct PluginHandle {
    pub(crate) object: SharedHandle,
    pub(crate) descriptor: PluginDescriptor,
}

/// The plugin host: a [`SharedEnv`] plus the plugin discipline.
pub struct PluginHost<S: SharedSource, M: SharedMemory> {
    env: SharedEnv<S, M>,
    /// The kind this host drives (checked at load — a mismatched
    /// plugin refuses, never guesses).
    kind: u32,
}

impl<S: SharedSource, M: SharedMemory> PluginHost<S, M> {
    /// Composes over the seams, driving `kind` plugins.
    pub fn new(source: S, memory: M, kind: u32) -> Self {
        Self { env: SharedEnv::new(source, memory), kind }
    }

    /// Composes over the seams with an explicit policy (the mmap-backed
    /// tests seat the arena over their region).
    pub fn with_policy(source: S, memory: M, policy: libshared::SharedPolicy, kind: u32) -> Self {
        Self { env: SharedEnv::with_policy(source, memory, policy), kind }
    }

    /// The env (composition roots install the runtime vtable on it —
    /// the `__tls_get_addr` callback can use the environment).
    pub fn env(&mut self) -> &mut SharedEnv<S, M> {
        &mut self.env
    }

    /// **dlopen-a-driver**: opens the object, resolves the descriptor
    /// symbol, reads and validates the descriptor. `flags` is the
    /// env's own word (reserved, zero — every binding is eager).
    pub fn load(&mut self, path: &str, flags: u64) -> Result<PluginHandle, PluginError> {
        let object = self.env.open(path, flags)?;
        let sym = self.env.sym(object, PLUGIN_SYMBOL).map_err(PluginError::Shared)?;
        if sym.size != core::mem::size_of::<PluginDescriptor>() as u64 {
            // The symbol's size is the honest tell: a `mimoza_plugin`
            // that is not 40 bytes is not the descriptor.
            self.env.close(object).ok();
            return Err(PluginError::NotAPlugin("shared: mimoza_plugin is not 32 bytes"));
        }
        // SAFETY: the env mapped the plugin's pages in this task's own
        // space; the descriptor is 8-aligned repr(C) (the ABI test
        // pins the layout) and `sym.addr` is its storage.
        let descriptor = unsafe { core::ptr::read_unaligned(sym.addr as *const PluginDescriptor) };
        if !descriptor.valid(Some(self.kind)) {
            self.env.close(object).ok();
            return Err(PluginError::NotAPlugin("shared: the descriptor fails the word checks"));
        }
        Ok(PluginHandle { object, descriptor })
    }

    /// **The witness**: `probe(&ctx)` — the plugin's own is-this-mine
    /// over the register file the host mapped. Callable any number of
    /// times (candidate probing).
    pub fn probe(&self, handle: &PluginHandle, ctx: &drvplugabi::ProbeCtx) -> u64 {
        // SAFETY: the door is the plugin's own total function per the
        // ABI contract; the ctx is the caller's plain data.
        unsafe { (handle.descriptor.probe)(ctx) }
    }

    /// **The serve loop**: `entry(&ctx)` — the plugin parks on the
    /// handed endpoint and runs its driver loop; the return is the
    /// loop's raw exit word.
    pub fn entry(&self, handle: &PluginHandle, ctx: &drvplugabi::EntryCtx) -> u64 {
        // SAFETY: as `probe` — the door is the plugin's.
        unsafe { (handle.descriptor.entry)(ctx) }
    }

    /// dlclose (the env's own refcount discipline).
    pub fn unload(&mut self, handle: PluginHandle) -> Result<(), PluginError> {
        self.env.close(handle.object).map_err(PluginError::Shared)
    }

    /// The handle's object facts (diagnostics).
    pub fn object(&self, handle: &PluginHandle) -> Option<&libshared::SharedObject> {
        self.env.object(handle.object)
    }
}

/// The diagnostic spelling of an error (the hosts' logs).
pub fn describe(err: &PluginError) -> alloc::string::String {
    match err {
        PluginError::Shared(SharedError::Format(cause)) => {
            format!("plugin: the env refused: {cause}")
        }
        PluginError::Shared(e) => format!("plugin: the env refused: {e:?}"),
        PluginError::NoDescriptor => format!("plugin: no {PLUGIN_SYMBOL} export"),
        PluginError::NotAPlugin(cause) => format!("plugin: {cause}"),
    }
}

#[cfg(all(test, any(unix, target_os = "linux"), target_arch = "x86_64"))]
mod tests {
    extern crate std;

    use super::*;
    use std::prelude::rust_2024::*;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Mutex;

    // ---- the fixtures: a splice builder + a real-memory seam ----------

    /// The host memory seam: the env's placements land in a real
    /// mmap'd region — the descriptor read and the doors' calls are
    /// the real thing, exactly like the kernel-backed adapter's world.
    struct MmapMemory {
        base: *mut u8,
        span: usize,
    }

    impl MmapMemory {
        fn new(pages: usize) -> Self {
            unsafe extern "C" {
                fn mmap(a: *mut u8, l: usize, p: i32, f: i32, fd: i32, o: i64) -> *mut u8;
            }
            // SAFETY: the anonymous mapping belongs to the test.
            let p = unsafe {
                mmap(
                    core::ptr::null_mut(),
                    pages * 4096,
                    1 | 2 | 4,
                    0x02 | 0x20,
                    -1,
                    0,
                )
            };
            assert!(!p.is_null());
            Self { base: p, span: pages * 4096 }
        }

        fn floor(&self) -> u64 {
            self.base as u64
        }
    }

    impl SharedMemory for MmapMemory {
        fn draw(&mut self) -> Result<(u64, u64), SharedError> {
            Ok((0, 0)) // no kernel: the mapping is the region itself
        }

        fn place(
            &mut self,
            _frame: u64,
            _phys: u64,
            virt: u64,
            _flags: u64,
            src: &[u8],
        ) -> Result<(), SharedError> {
            let off = (virt - self.floor()) as usize;
            if off + src.len() > self.span || virt < self.floor() {
                return Err(SharedError::Bounds);
            }
            // SAFETY: the region is ours; the bounds check held.
            unsafe {
                core::ptr::write_bytes(self.base.add(off), 0, 4096);
                core::ptr::copy_nonoverlapping(src.as_ptr(), self.base.add(off), src.len());
            }
            Ok(())
        }

        fn patch(&mut self, virt: u64, value: u64) -> Result<(), SharedError> {
            let off = (virt - self.floor()) as usize;
            if off + 8 > self.span || virt < self.floor() {
                return Err(SharedError::Bounds);
            }
            // SAFETY: as `place`.
            unsafe { core::ptr::write_unaligned(self.base.add(off) as *mut u64, value) };
            Ok(())
        }

        fn protect_readonly(&mut self, virt: u64, len: u64) -> Result<(), SharedError> {
            unsafe extern "C" { fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32; }
            if unsafe { mprotect(virt as *mut u8, len as usize, 1) } != 0 {
                return Err(SharedError::Resources);
            }
            Ok(())
        }

        fn unmap(&mut self, _phys: u64) -> Result<(), SharedError> {
            Ok(()) // the region lives with the test
        }

        fn free(&mut self, _frame: u64, _phys: u64) -> Result<(), SharedError> {
            // The host replay has no capabilities and no frames —
            // `draw` handed out the (0, 0) sentinel, and the region
            // lives with the test. The no-op keeps the unmap-then-free
            // shape exercised end to end (the libshared twin's shape).
            Ok(())
        }
    }

    /// The bytes source: a map of path → bytes.
    struct MapSource {
        files: Vec<(&'static str, Vec<u8>)>,
    }
    impl MapSource {
        fn put(&mut self, path: &'static str, bytes: &[u8]) {
            self.files.push((path, bytes.to_vec()));
        }
    }
    impl SharedSource for MapSource {
        fn bytes(&mut self, path: &str) -> Result<&[u8], SharedError> {
            match self.files.iter().find(|(p, _)| *p == path) {
                Some(&(_, ref b)) => Ok(b),
                None => Err(SharedError::NotFound),
            }
        }
    }

    /// The minimal .so splice: one exported data symbol whose storage
    /// is the caller's bytes, one lazy `JUMP_SLOT` importing a symbol
    /// of the caller's choosing (the shim object defines it).
    fn so_with_data(
        soname: &'static str,
        data_name: &'static str,
        data: &[u8],
        import: Option<&'static str>,
    ) -> Vec<u8> {
        // Layout: RX [0,0x1000); R [0x1000,0x2000) symtab/strtab/hash/dyn;
        // RW [0x2000,0x3000): the data at +0x10 (the exported symbol)
        // and a GOT slot at +0x08 (the lazy import).
        let mut v = vec![0u8; 0x3000];
        v[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        v[4] = 2;
        v[5] = 1;
        v[6] = 1;
        v[16..18].copy_from_slice(&3u16.to_le_bytes());
        v[18..20].copy_from_slice(&0x3eu16.to_le_bytes());
        v[20..24].copy_from_slice(&1u32.to_le_bytes());
        v[32..40].copy_from_slice(&64u64.to_le_bytes());
        v[52..54].copy_from_slice(&64u16.to_le_bytes());
        v[54..56].copy_from_slice(&56u16.to_le_bytes());
        v[56..58].copy_from_slice(&4u16.to_le_bytes());

        // The strtab: \0 soname \0 data_name \0 [import \0]
        let mut strtab: Vec<u8> = vec![0];
        let son = strtab.len() as u64;
        strtab.extend_from_slice(soname.as_bytes());
        strtab.push(0);
        let dn = strtab.len() as u64;
        strtab.extend_from_slice(data_name.as_bytes());
        strtab.push(0);
        let imp = import.map(|i| {
            let off = strtab.len() as u64;
            strtab.extend_from_slice(i.as_bytes());
            strtab.push(0);
            off
        });

        // The dynsym: null + the data symbol (defined, OBJECT) + the
        // import (undef, FUNC).
        let mut dynsym: Vec<u8> = vec![0u8; 24];
        let mut e = [0u8; 24];
        e[0..4].copy_from_slice(&(dn as u32).to_le_bytes());
        e[4] = (1 << 4) | 1; // STB_GLOBAL, STT_OBJECT
        e[6..8].copy_from_slice(&1u16.to_le_bytes());
        e[8..16].copy_from_slice(&0x2010u64.to_le_bytes()); // st_value: the RW data
        e[16..24].copy_from_slice(&(data.len() as u64).to_le_bytes());
        dynsym.extend_from_slice(&e);
        if let Some(off) = imp {
            let mut u = [0u8; 24];
            u[0..4].copy_from_slice(&(off as u32).to_le_bytes());
            u[4] = (1 << 4) | 2; // STB_GLOBAL, STT_FUNC
            dynsym.extend_from_slice(&u);
        }

        // The hash: nbucket 1, nchain = sym count.
        let sym_count = (dynsym.len() / 24) as u32;
        let mut hash: Vec<u8> = Vec::new();
        hash.extend_from_slice(&1u32.to_le_bytes());
        hash.extend_from_slice(&sym_count.to_le_bytes());
        hash.extend_from_slice(&0u32.to_le_bytes());
        hash.extend_from_slice(&vec![0u8; (sym_count * 4) as usize]);

        let symtab = 0x1000;
        let strtab_va = symtab + dynsym.len() as u64;
        let hash_va = strtab_va + strtab.len() as u64;
        let dynamic_va = hash_va + hash.len() as u64;

        // The jmprel (the lazy import's JUMP_SLOT at the RW GOT word).
        let mut jmprel: Vec<u8> = Vec::new();
        if imp.is_some() {
            jmprel.extend_from_slice(&0x2008u64.to_le_bytes()); // r_offset
            jmprel.extend_from_slice(&((2u64) << 32 | 7u64).to_le_bytes()); // sym 2, JUMP_SLOT
            jmprel.extend_from_slice(&0i64.to_le_bytes());
        }

        let mut table: Vec<(i64, u64)> = vec![
            (14, son),                                   // DT_SONAME
            (5, strtab_va),                              // DT_STRTAB
            (10, strtab.len() as u64),                   // DT_STRSZ
            (6, symtab),                                 // DT_SYMTAB
            (11, 24),                                    // DT_SYMENT
            (4, hash_va),                                // DT_HASH
        ];
        if imp.is_some() {
            // The PLT plane: DT_JMPREL at RW+0x40 (clear of the data
            // symbol at +0x10 and the GOT slot at +0x08), one RELA
            // entry, the RELA packing (DT_PLTREL = DT_RELA).
            table.push((23, 0x2040));
            table.push((2, jmprel.len() as u64)); // DT_PLTRELSZ
            table.push((20, 7)); // DT_PLTREL = DT_RELA
        }
        table.push((0, 0));
        let mut dyn_bytes: Vec<u8> = Vec::new();
        for &(t, val) in &table {
            dyn_bytes.extend_from_slice(&t.to_le_bytes());
            dyn_bytes.extend_from_slice(&val.to_le_bytes());
        }

        let phdrs: Vec<(u32, u32, u64, u64, u64, u64)> = vec![
            (1, 5, 0, 0, 0x1000, 0x1000),
            (1, 4, 0x1000, 0x1000, 0x1000, 0x1000),
            (1, 6, 0x2000, 0x2000, 0x100, 0x100),
            (2, 4, dynamic_va, dynamic_va, dyn_bytes.len() as u64, dyn_bytes.len() as u64),
        ];
        for (i, &(ty, flags, off, vaddr, filesz, memsz)) in phdrs.iter().enumerate() {
            let p = 64 + i * 56;
            v[p..p + 4].copy_from_slice(&ty.to_le_bytes());
            v[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
            v[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
            v[p + 16..p + 24].copy_from_slice(&vaddr.to_le_bytes());
            v[p + 32..p + 40].copy_from_slice(&filesz.to_le_bytes());
            v[p + 40..p + 48].copy_from_slice(&memsz.to_le_bytes());
        }
        let mut at = |va: usize, b: &[u8]| v[va..va + b.len()].copy_from_slice(b);
        at(symtab as usize, &dynsym);
        at(strtab_va as usize, &strtab);
        at(hash_va as usize, &hash);
        at(dynamic_va as usize, &dyn_bytes);
        if imp.is_some() {
            at(0x2040, &jmprel);
        }
        // The exported data at RW+0x10.
        at(0x2010, data);
        v
    }

    // ---- the plugin doors under test ----------------------------------

    static PROBED: AtomicUsize = AtomicUsize::new(0);
    static ENTRY_ARGS: AtomicU64 = AtomicU64::new(0);
    static LOG_SEEN: AtomicU64 = AtomicU64::new(0);

    /// The plugin's probe door: counts, refuses unless the register
    /// file's first word is the match id.
    unsafe extern "sysv64" fn probe(ctx: &drvplugabi::ProbeCtx) -> u64 {
        PROBED.fetch_add(1, Ordering::SeqCst);
        // SAFETY: the register file is the test's mapped page; the
        // read stays inside the handed length.
        let first = unsafe { core::ptr::read_unaligned(ctx.regs_base as *const u64) };
        if first == ctx.match_id {
            drvplugabi::PLUGIN_PROBE_OK
        } else {
            drvplugabi::PLUGIN_PROBE_REFUSE
        }
    }

    /// The plugin's base (the test parks it: the door's own image
    /// addressing — a real plugin's code would go through its own GOT
    /// via relocation; the fixture's door reads the slot by hand).
    static PLUGIN_BASE: AtomicU64 = AtomicU64::new(0);

    /// The plugin's entry door: records the ctx, then **calls the
    /// imported `plugin_log` through its eagerly bound PLT slot** — the
    /// round trip this whole module exists for.
    unsafe extern "sysv64" fn entry(ctx: &drvplugabi::EntryCtx) -> u64 {
        ENTRY_ARGS.store(ctx.ep_cap, Ordering::SeqCst);
        // The GOT slot: the word at the plugin's RW+0x08, bound to the
        // target at load (eager binding, read-only after RELRO).
        // SAFETY: the slot's page is the env's placement in the test's
        // mapping; the read is 8 bytes at a mapped address.
        let slot = unsafe {
            core::ptr::read_unaligned((PLUGIN_BASE.load(Ordering::SeqCst) + 0x2008) as *const u64)
        };
        let log: unsafe extern "sysv64" fn(u64) -> u64 = unsafe { core::mem::transmute(slot) };
        // SAFETY: the env bound the slot at load — the call rides the
        // eagerly bound PLT slot.
        unsafe { log(0x5151) }
    }

    /// The imported host function the shim object defines: the PLT binding's target.
    unsafe extern "sysv64" fn plugin_log(word: u64) -> u64 {
        LOG_SEEN.store(word, Ordering::SeqCst);
        word.wrapping_add(1)
    }

    /// The runtime vtable: the parked env answers the thunk.
    static HOST_LOCK: Mutex<()> = Mutex::new(());
    unsafe extern "sysv64" fn tls_addr(_m: u64, _o: u64) -> u64 {
        0
    }
    /// The host's own export surface for this test: `plugin_log` — the
    /// interpreter-member plane (the composition root's words, resolved
    /// before the link map). Built at runtime and leaked to 'static:
    /// a fn address is not a const-evaluable word.
    fn host_vtable() -> &'static libshared::runtime::RuntimeVtable {
        let exports: &'static [(&'static str, u64)] =
            Box::leak(vec![("plugin_log", plugin_log as *const () as u64)].into_boxed_slice());
        Box::leak(Box::new(libshared::runtime::RuntimeVtable {
            tls_addr,
            exports,
        }))
    }

    #[test]
    fn the_plugin_round_trip_loads_probes_and_calls_through_the_relocated_slot() {
        let _host = HOST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // The region: 16 pages for the arena.
        let memory = MmapMemory::new(16);
        let floor = memory.floor();
        let policy = libshared::SharedPolicy {
            arena_floor: floor,
            arena_ceiling: floor + 16 * 4096,
            ..libshared::SharedPolicy::default()
        };

        // The plugin descriptor: this module's two doors.
        let descriptor = drvplugabi::PluginDescriptor {
            magic: drvplugabi::PLUGIN_MAGIC,
            abi: drvplugabi::PLUGIN_ABI_VERSION,
            kind: drvplugabi::PLUGIN_KIND_CHAR,
            probe,
            entry,
        };
        let mut dbytes = [0u8; 32];
        // SAFETY: the descriptor is 40 bytes of plain data (the ABI
        // test pins the layout); the copy is address-stable.
        unsafe {
            core::ptr::copy_nonoverlapping(
                &descriptor as *const PluginDescriptor as *const u8,
                dbytes.as_mut_ptr(),
                32,
            );
        }

        // The plugin .so: the descriptor as its exported data, one lazy
        // import ("plugin_log") — which the HOST exports through the
        // vtable's table (the interpreter-member plane), the way a
        // dynamic host surfaces its own functions.
        let plugin_so = so_with_data(
            "serial-plugin.so",
            "mimoza_plugin",
            &dbytes,
            Some("plugin_log"),
        );

        let mut source = MapSource { files: Vec::new() };
        source.put("/drv/serial-plugin.so", &plugin_so);

        let mut host: PluginHost<MapSource, MmapMemory> =
            PluginHost::with_policy(source, memory, policy, drvplugabi::PLUGIN_KIND_CHAR);

        libshared::runtime::install(host_vtable());
        let plugin = host.load("/drv/serial-plugin.so", 0).expect("the plugin loads");
        let plugin_base = host.object(&plugin).unwrap().base;
        PLUGIN_BASE.store(plugin_base, Ordering::SeqCst);
        let slot = unsafe { core::ptr::read_unaligned((plugin_base + 0x2008) as *const u64) };
        assert_eq!(slot, plugin_log as *const () as u64);

        // Probe: a register file whose first word mismatches → refuse;
        // matches → OK. The register file is the region's own page.
        let regs = floor + 15 * 4096;
        // SAFETY: the region is ours.
        unsafe { core::ptr::write_unaligned(regs as *mut u64, 0x1415_c158) };
        let ctx = drvplugabi::ProbeCtx {
            regs_base: regs,
            regs_len: 0x100,
            irq: 4,
            match_id: 0x1415_c158,
            match_class: 0x0700_02,
        };
        assert_eq!(host.probe(&plugin, &ctx), drvplugabi::PLUGIN_PROBE_OK);
        // SAFETY: as above.
        unsafe { core::ptr::write_unaligned(regs as *mut u64, 0xdead_beef) };
        assert_eq!(host.probe(&plugin, &ctx), drvplugabi::PLUGIN_PROBE_REFUSE);
        assert_eq!(PROBED.load(Ordering::SeqCst), 2, "probe is callable repeatedly");

        let ectx = drvplugabi::EntryCtx {
            regs_base: regs,
            regs_len: 0x100,
            ep_cap: 0x42,
            irq_cap: 0x43,
            pool_cap: 0x44,
        };
        let out = host.entry(&plugin, &ectx);
        assert_eq!(out, 0x5152, "entry: plugin_log's answer");
        assert_eq!(ENTRY_ARGS.load(Ordering::SeqCst), 0x42, "the ctx reached the door");
        assert_eq!(LOG_SEEN.load(Ordering::SeqCst), 0x5151, "the PLT call reached the host fn");
        let out2 = host.entry(&plugin, &ectx);
        assert_eq!(out2, 0x5152);
        libshared::runtime::uninstall();
    }
}
