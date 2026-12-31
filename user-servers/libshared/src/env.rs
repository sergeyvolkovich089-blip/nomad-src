//! Eager placement, dependency loading, and relocation of shared objects.

use alloc::string::String;
use alloc::vec::Vec;
use hashbrown::HashMap;

use elf::abi::{SHN_ABS, STB_GLOBAL, STB_WEAK, STT_TLS, STV_DEFAULT, STV_PROTECTED};
use elfobj::reloc::{
    PatchWriter, Rela, RelocCtx, R_X86_64_64, R_X86_64_DTPOFF64, R_X86_64_DTPMOD64,
    R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT, R_X86_64_RELATIVE, R_X86_64_TPOFF64, apply_rela,
    apply_rela_sym,
};
use elfobj::{Image, ImageKind, KIND_RW, segments_share_page};

use crate::dynamic::Dynamic;
use crate::memory::{SharedMemory, SHARED_PAGE};
use crate::runtime;
use crate::source::SharedSource;
use crate::{SharedError, SharedPolicy};

/// An opened shared object — the dlopen handle. Opaque, cheap, only
/// meaningful to the env that minted it. Its id doubles as the **DTV
/// module id** the `DTPMOD64` relocation bakes and `__tls_get_addr`
/// takes — the env's own numbering, one word per namespace.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct SharedHandle {
    pub(crate) id: u64,
}

/// One recorded export: a defined, global-or-weak dynamic symbol at its
/// placed address — or, for an `STT_TLS` symbol, its offset within the
/// defining object's TLS block (the kind the export table records; the
/// two never mix: a TLS relocation binds only TLS exports, a normal
/// one only normal exports — the ELF rule).
#[derive(Clone, Debug)]
pub struct SharedExport {
    /// The runtime address (`base + st_value − base_vaddr`) — or the
    /// **block offset** when `tls` (dlsym answers the block word).
    pub value: u64,
    /// The symbol's size (`st_size`).
    pub size: u64,
    /// `STT_TLS`: `value` is the offset within the owner's block.
    pub tls: bool,
}

/// One placed page's ledger entry — the close path's unmap list *and*
/// (since the frame-destroy verb) the frame the page's memory bills to.
/// `frame = 0` is the sentinel for pages whose frames this env did NOT
/// draw. The FS cache retains ownership of these frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageSlot {
    /// The page's final VA.
    pub virt: u64,
    /// The frame's physical base (the unmap verb's key).
    pub phys: u64,
    /// The W^X kind the page mapped with.
    pub flags: u64,
    /// The frame capability that paid for the page — `0` when none did
    /// here (a shared file page).
    pub frame: u64,
}

/// ELF64 ABI program header, kept independently of the transient file view.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Phdr {
    pub typ: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub paddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct ImageHeaders {
    pub bias: u64,
    pub name: Vec<u8>,
    pub phdr: Vec<Phdr>,
}

impl ImageHeaders {
    fn new(bytes: &[u8], bias: u64, path: &str) -> Result<Self, SharedError> {
        let elf = elf::ElfBytes::<elf::endian::LittleEndian>::minimal_parse(bytes)
            .map_err(|_| SharedError::Format("shared: invalid program headers"))?;
        let headers = elf.segments().ok_or(SharedError::Format("shared: missing program headers"))?;
        // Bound the snapshot independently of load-segment limits.
        if headers.len() > 128 {
            return Err(SharedError::Bounds);
        }
        let mut name = path.as_bytes().to_vec();
        name.push(0);
        let phdr = headers.iter().map(|p| Phdr {
            typ: p.p_type, flags: p.p_flags, offset: p.p_offset,
            vaddr: p.p_vaddr, paddr: p.p_paddr, filesz: p.p_filesz,
            memsz: p.p_memsz, align: p.p_align,
        }).collect();
        Ok(Self { bias, name, phdr })
    }
}

/// One link-map member: the object's facts and its two ledgers (pages,
/// dependency claims).
#[derive(Clone, Debug)]
pub struct SharedObject {
    headers: ImageHeaders,
    /// The dedup key: `DT_SONAME`, else the path the object was opened
    /// by (soname-less objects dedup by path only — documented).
    pub key: String,
    /// The path this copy was loaded from (diagnostics).
    pub path: String,
    pub(crate) id: u64,
    /// The load base (page-aligned).
    pub base: u64,
    /// The page-rounded span.
    pub span_pages: u64,
    /// The claim count: the caller's `open` + one per dependent object
    /// (dlclose decrements; zero tears down).
    pub refs: u64,
    /// The placement ledger in placement order — the close path's
    /// unmap-then-free list (each entry's `frame` dies with the destroy
    /// verb after its unmap; `frame = 0` entries unmap only).
    pub pages: Vec<PageSlot>,
    /// Indexed exports for ordinary and TLS symbols.
    exports: HashMap<String, SharedExport>,
    tls_exports: HashMap<String, SharedExport>,
    /// The dependency claims (handles), in `DT_NEEDED` order.
    pub(crate) needed: Vec<SharedHandle>,
    /// The `PT_TLS` facts: the staged template and, once materialized,
    /// the block's base in the static surplus (the lazy half — `None`
    /// until the first touch).
    pub tls: Option<TlsState>,
    /// `RTLD_GLOBAL`: its exports join every object's scope, after the
    /// executable (the lowest priority — no interposition).
    pub global: bool,
    /// The constructors: `DT_INIT` (placed address), then the placed
    /// `DT_INIT_ARRAY` (address, count). Run once — see
    /// [`SharedEnv::take_inits`].
    pub init: Option<u64>,
    pub init_array: Option<(u64, u64)>,
    /// Whether [`SharedEnv::take_inits`] already handed them out.
    pub inited: bool,
}

/// One object's constructors, in run order: `init` first, then each
/// word of `array` (address, count) — the words are relocated function
/// pointers the caller reads from its own memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitStep {
    pub init: Option<u64>,
    pub array: Option<(u64, u64)>,
}

/// The `dladdr` answer: the containing object, and the nearest export
/// at or below the address (if any).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddrInfo {
    pub handle: SharedHandle,
    pub path: String,
    pub base: u64,
    pub symbol: Option<(String, u64)>,
}

/// One object's TLS facts — the `PT_TLS` half of the open.
#[derive(Clone, Debug)]
pub struct TlsState {
    /// The staged template bytes (`.tdata`; `filesz` long).
    pub template: Vec<u8>,
    /// The whole block's size (`.tdata` + `.tbss`).
    pub memsz: u64,
    /// The block's alignment (the surplus cursor honors it).
    pub align: u64,
    /// The materialized block's base (`None` until the first touch —
    /// the DTV discipline's lazy half).
    pub base: Option<u64>,
}

impl SharedObject {
    /// Where the object's own `name` is, if it exports it.
    pub fn export(&self, name: &str) -> Option<u64> {
        self.exports.get(name).map(|export| export.value)
    }
}

/// A resolved symbol — the dlsym answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedSym {
    pub addr: u64,
    pub size: u64,
}

pub struct SharedEnv<S: SharedSource, M: SharedMemory> {
    source: S,
    memory: M,
    policy: SharedPolicy,
    objects: Vec<SharedObject>,
    next_id: u64,
    next_base: u64,
    /// The static-TLS surplus cursor (where the next block lands).
    tls_cursor: u64,
}

impl<S: SharedSource, M: SharedMemory> SharedEnv<S, M> {
    /// Composes over the seams with the default policy.
    pub fn new(source: S, memory: M) -> Self {
        Self::with_policy(source, memory, SharedPolicy::default())
    }

    /// Composes over the seams with an explicit policy.
    pub fn with_policy(source: S, memory: M, policy: SharedPolicy) -> Self {
        let next_base = (policy.arena_floor + SHARED_PAGE - 1) & !(SHARED_PAGE - 1);
        let tls_cursor = if policy.tls_from_top { policy.tls_ceiling } else {
            (policy.tls_floor + SHARED_PAGE - 1) & !(SHARED_PAGE - 1)
        };
        Self {
            source,
            memory,
            policy,
            objects: Vec::new(),
            next_id: 1,
            next_base,
            tls_cursor,
        }
    }

    /// The policy in force.
    pub fn policy(&self) -> &SharedPolicy {
        &self.policy
    }

    /// **dlopen**: loads `path` (plus its `DT_NEEDED` closure) and
    /// returns the handle. A second `open` of the same object (by
    /// soname, else by path) bumps the refcount and returns the same
    /// handle. The flags word is reserved and must be zero.
    pub fn open(&mut self, path: &str, flags: u64) -> Result<SharedHandle, SharedError> {
        self.open_with(path, flags, &mut |_| Ok(()))
    }

    /// [`Self::open`], and `admit` sees every new object, relocated, before
    /// it counts as loaded: none of its code has run. A refusal takes back
    /// the whole open.
    pub fn open_with(
        &mut self, path: &str, flags: u64, admit: &mut dyn FnMut(&SharedObject) -> Result<(), SharedError>,
    ) -> Result<SharedHandle, SharedError> {
        if flags != 0 {
            return Err(SharedError::BadFlags);
        }
        let previous: Vec<_> = self.objects.iter().map(|obj| obj.refs).collect();
        let result = open_object(
            &mut self.source,
            &mut self.memory,
            &mut self.objects,
            &mut self.next_id,
            &mut self.next_base,
            &mut self.tls_cursor,
            &self.policy,
            path,
            false,
        )
        .and_then(|handle| self.objects[previous.len()..].iter().try_for_each(admit).map(|()| handle));
        if result.is_err() {
            self.rollback(previous.len(), &previous);
        }
        result
    }

    /// Link the already mapped executable and its dependencies. The main thread
    /// already has its variant-II TLS block and thread pointer from the spawner.
    ///
    /// # Safety
    /// The caller must have mapped the validated ELF load segments at `bias`.
    /// If PT_TLS is present, `main_tls` must name its writable main-thread block.
    pub unsafe fn link_main(
        &mut self, bytes: &[u8], bias: u64, main_tls: Option<u64>,
    ) -> Result<(), SharedError> {
        if !self.objects.is_empty() {
            return Err(SharedError::Bounds);
        }
        let image = elfobj::parse(bytes).map_err(SharedError::Format)?;
        if image.kind != ImageKind::Dyn || segments_share_page(&image) {
            return Err(SharedError::Format("shared: dynamic executable must be a non-overlapping PIE"));
        }
        let dynamic = Dynamic::parse(bytes, &image).map_err(SharedError::Format)?;
        let planned = plan_relocations(&dynamic)?;
        let mut main = SharedObject {
            headers: ImageHeaders::new(bytes, bias, "")?,
            key: String::from("<main>"),
            path: String::new(),
            id: self.next_id,
            base: bias.checked_add(image.base_vaddr).ok_or(SharedError::Bounds)?,
            span_pages: image.span().div_ceil(SHARED_PAGE),
            refs: 1,
            pages: Vec::new(),
            exports: HashMap::new(),
            tls_exports: HashMap::new(),
            needed: Vec::new(),
            tls: None,
            global: false,
            init: None,
            init_array: None,
            // The crt runs the executable's own constructors.
            inited: true,
        };
        stage_tls(&image, bytes, &mut main)?;
        if let Some(tls) = &mut main.tls {
            tls.base = Some(main_tls.ok_or(SharedError::Resources)?);
        }
        // An executable linked for plugins (`--export-dynamic`) exports
        // its whole libc: its table is bounded by the symbol cap only.
        record_exports(&dynamic, &image, &mut main, crate::dynamic::MAX_SYMS)?;
        self.next_id += 1;
        self.objects.push(main);
        let result = self.finish_main(&image, &planned, &dynamic.needed);
        if result.is_err() {
            self.rollback(0, &[]);
        }
        result
    }

    fn finish_main(&mut self, image: &Image, planned: &[Planned], needed: &[String]) -> Result<(), SharedError> {
        load_dependencies(
            &mut self.source, &mut self.memory, &mut self.objects, 0, &mut self.next_id,
            &mut self.next_base, &mut self.tls_cursor, &self.policy, needed,
        )?;
        relocate_object(
            &mut self.memory, &mut self.objects, 0, image, planned, &mut self.tls_cursor, &self.policy,
        )?;
        for obj in &mut self.objects {
            if obj.tls.is_some() {
                materialize_tls(&mut self.memory, obj, &mut self.tls_cursor, &self.policy)?;
            }
        }
        Ok(())
    }

    pub(crate) fn image_headers(&self) -> Vec<ImageHeaders> {
        self.objects.iter().map(|obj| obj.headers.clone()).collect()
    }

    /// Snapshot the relocated, immutable TLS templates, not the mutable
    /// blocks of the initial thread (which constructors may change).
    pub(crate) fn tls_templates(&self) -> Vec<(u64, TlsState)> {
        self.objects.iter().filter_map(|obj| {
            let tls = obj.tls.as_ref()?;
            tls.base?;
            Some((obj.id, tls.clone()))
        }).collect()
    }

    fn rollback(&mut self, count: usize, refs: &[u64]) {
        while self.objects.len() > count {
            let obj = self.objects.pop().unwrap();
            let _ = release_pages(&mut self.memory, &obj.pages);
        }
        for (obj, saved) in self.objects.iter_mut().zip(refs) {
            obj.refs = *saved;
        }
    }

    /// Resolve an export from the runtime, this object, or its direct dependencies.
    pub fn sym(&mut self, handle: SharedHandle, name: &str) -> Result<SharedSym, SharedError> {
        let owner = self.objects.iter().position(|o| o.id == handle.id)
            .ok_or(SharedError::NotLoaded)?;
        if let Some(addr) = interpreter_export(name) {
            return Ok(SharedSym { addr, size: 0 });
        }
        if let Some((_, e)) = find_export(&self.objects, owner, name, false) {
            return Ok(SharedSym { addr: e.value, size: e.size });
        }
        let (idx, e) = find_export(&self.objects, owner, name, true)
            .ok_or(SharedError::Undefined)?;
        let (id, offset, size) = (self.objects[idx].id, e.value, e.size);
        Ok(SharedSym { addr: self.tls_addr(id, offset)?, size })
    }

    /// **dlclose**: releases one claim (the decrement and the zero
    /// teardown both live in one place — `decref`). At zero the pages
    /// unmap and their env-drawn frames free (reverse placement order;
    /// the destroy verb refunds the pool) and the dependency claims
    /// release — a dependency nobody else holds tears down with it. A
    /// `DT_NEEDED` cycle keeps its members resident (glibc's rule —
    /// the claims never all drain). Cleanup continues after a refused unmap or free,
    /// the teardown always completes, the first refusal travels back.
    pub fn close(&mut self, handle: SharedHandle) -> Result<(), SharedError> {
        let live = self
            .objects
            .iter()
            .find(|o| o.id == handle.id)
            .map(|o| o.refs > 0)
            .ok_or(SharedError::NotLoaded)?;
        if !live {
            return Err(SharedError::NotLoaded);
        }
        decref(&mut self.memory, &mut self.objects, handle.id)
    }

    /// **The `__tls_get_addr` core** (the DTV discipline's lazy half):
    /// `module`'s block materializes on the first touch — the template
    /// staged at open copies into a fresh surplus page, mapped RW —
    /// and every later call answers the cached base. `module` is the
    /// [`SharedHandle`] id (the DTV numbering v1 speaks).
    pub fn tls_addr(&mut self, module: u64, offset: u64) -> Result<u64, SharedError> {
        let idx = self
            .objects
            .iter()
            .position(|o| o.id == module)
            .ok_or(SharedError::NotLoaded)?;
        let base = materialize_tls(
            &mut self.memory,
            &mut self.objects[idx],
            &mut self.tls_cursor,
            &self.policy,
        )?;
        if offset >= self.objects[idx].tls.as_ref().unwrap().memsz {
            return Err(SharedError::Bounds);
        }
        Ok(base + offset)
    }

    /// The handle of the live object whose key is `key` (the soname, or
    /// the path a soname-less object was opened by).
    pub fn find(&self, key: &str) -> Option<SharedHandle> {
        self.objects.iter().find(|o| o.key == key).map(|o| SharedHandle { id: o.id })
    }

    /// One object's facts, by handle.
    pub fn object(&self, handle: SharedHandle) -> Option<&SharedObject> {
        self.objects.iter().find(|o| o.id == handle.id)
    }

    /// The whole link map, in load order.
    pub fn objects(&self) -> &[SharedObject] {
        &self.objects
    }

    /// The source seam (composition/tests).
    pub fn source_mut(&mut self) -> &mut S {
        &mut self.source
    }

    /// The memory seam (composition/tests).
    pub fn memory_mut(&mut self) -> &mut M {
        &mut self.memory
    }

    /// The policy, to tighten it after startup (plugin dirs, TLS).
    pub fn policy_mut(&mut self) -> &mut SharedPolicy {
        &mut self.policy
    }

    /// The executable's handle (`dlopen(NULL)`), when the env linked one.
    pub fn main_handle(&self) -> Option<SharedHandle> {
        self.objects.first().filter(|o| o.key == "<main>").map(|o| SharedHandle { id: o.id })
    }

    /// Whether `handle` names a live object.
    pub fn is_live(&self, handle: SharedHandle) -> bool {
        self.objects.iter().any(|o| o.id == handle.id && o.refs > 0)
    }

    /// `RTLD_GLOBAL`: the object's exports join every scope (lowest
    /// priority). Never cleared (musl keeps it for the object's life).
    pub fn set_global(&mut self, handle: SharedHandle) -> Result<(), SharedError> {
        let obj = self.objects.iter_mut().find(|o| o.id == handle.id && o.refs > 0)
            .ok_or(SharedError::NotLoaded)?;
        obj.global = true;
        Ok(())
    }

    /// `dlsym(RTLD_DEFAULT, name)`: the runtime, the executable and its
    /// dependencies, then the global objects.
    pub fn sym_default(&mut self, name: &str) -> Result<SharedSym, SharedError> {
        if let Some(addr) = interpreter_export(name) {
            return Ok(SharedSym { addr, size: 0 });
        }
        // The executable's scope (when this env linked one), then globals.
        if self.main_handle().is_some()
            && let Some((_, e)) = find_export(&self.objects, 0, name, false)
        {
            return Ok(SharedSym { addr: e.value, size: e.size });
        }
        let globals: Vec<usize> = (0..self.objects.len())
            .filter(|&i| self.objects[i].global && self.objects[i].refs > 0).collect();
        for idx in globals {
            if let Some(e) = self.objects[idx].exports.get(name) {
                return Ok(SharedSym { addr: e.value, size: e.size });
            }
        }
        Err(SharedError::Undefined)
    }

    /// The constructors not yet run, dependencies first (the reverse of
    /// placement order: an object is placed before its `DT_NEEDED`).
    /// Each object is handed out once; the caller runs them outside any
    /// lock it holds around the env (a constructor may `dlopen`).
    pub fn take_inits(&mut self) -> Vec<InitStep> {
        let mut out = Vec::new();
        for obj in self.objects.iter_mut().rev() {
            if obj.inited || obj.refs == 0 {
                continue;
            }
            obj.inited = true;
            if obj.init.is_some() || obj.init_array.is_some() {
                out.push(InitStep { init: obj.init, array: obj.init_array });
            }
        }
        out
    }

    /// `dladdr`: the live object whose span holds `addr`, and its
    /// nearest ordinary export at or below it.
    pub fn addr_info(&self, addr: u64) -> Option<AddrInfo> {
        let obj = self.objects.iter().filter(|o| o.refs > 0).find(|o| {
            let lo = o.base & !(SHARED_PAGE - 1);
            addr >= lo && addr < lo + o.span_pages * SHARED_PAGE
        })?;
        let symbol = obj.exports.iter()
            .filter(|(_, e)| e.value <= addr)
            .max_by_key(|(_, e)| e.value)
            .map(|(n, e)| (n.clone(), e.value));
        Some(AddrInfo { handle: SharedHandle { id: obj.id }, path: obj.path.clone(), base: obj.base, symbol })
    }

}

/// The one-pager placement unit's flags: the segment kind's W^X
/// spelling (`SYS_MAP`'s `r5`).
const fn kind_flags(kind: u64) -> u64 {
    // The real bits mirror `nomad::abi::map_flags`; restated locally
    // so the core stays funnel-free (the seam's whole point).
    const READ: u64 = 1;
    const WRITE: u64 = 1 << 1;
    const EXECUTE: u64 = 1 << 2;
    const USER: u64 = 1 << 3;
    match kind {
        elfobj::KIND_RX => READ | EXECUTE | USER,
        elfobj::KIND_RW => READ | WRITE | USER,
        // KIND_RO, and the impossible default: least privilege.
        _ => READ | USER,
    }
}

struct Planned {
    rela: Rela,
    name: Option<String>,
    defined: Option<(u64, u8, u16)>,
    weak: bool,
}

fn plan_relocations(dynamic: &Dynamic<'_>) -> Result<Vec<Planned>, SharedError> {
    dynamic.relas.iter().chain(&dynamic.jmprel).map(|&rela| {
        let mut plan = Planned { rela, name: None, defined: None, weak: false };
        match rela.r_type {
            R_X86_64_RELATIVE => {}
            R_X86_64_DTPMOD64 | R_X86_64_DTPOFF64 | R_X86_64_TPOFF64 if rela.r_sym == 0 => {}
            R_X86_64_GLOB_DAT | R_X86_64_64 | R_X86_64_JUMP_SLOT
            | R_X86_64_DTPMOD64 | R_X86_64_DTPOFF64 | R_X86_64_TPOFF64 => {
                let fact = dynamic.fact(rela.r_sym).map_err(SharedError::Format)?;
                if fact.shndx != 0 {
                    plan.defined = Some((fact.value, fact.sym_type, fact.shndx));
                } else if !fact.name.is_empty() {
                    plan.name = Some(String::from(fact.name));
                    plan.weak = fact.bind == STB_WEAK;
                } else {
                    return Err(SharedError::Format("shared: relocation names no symbol"));
                }
            }
            _ => return Err(SharedError::Format(
                "elf: relocation type refused (v3 speaks RELATIVE, GLOB_DAT, 64, JUMP_SLOT, TPOFF64, DTPMOD64, DTPOFF64)",
            )),
        }
        Ok(plan)
    }).collect()
}

/// The open pipeline (see the module docs). One function, one
/// recursion level per `DT_NEEDED` edge, one uniform unwind.
#[allow(clippy::too_many_arguments)]
fn open_object<S: SharedSource, M: SharedMemory>(
    source: &mut S,
    memory: &mut M,
    objects: &mut Vec<SharedObject>,
    next_id: &mut u64,
    next_base: &mut u64,
    tls_cursor: &mut u64,
    policy: &SharedPolicy,
    path: &str,
    dependency: bool,
) -> Result<SharedHandle, SharedError> {
    // The cheap dedup: an object already loaded *by this path* (its key
    // is the path when it carries no soname).
    if let Some(idx) = objects.iter().position(|o| o.path == path) {
        objects[idx].refs += 1;
        return Ok(SharedHandle { id: objects[idx].id });
    }

    let share_file_pages = source.shares_file_pages();
    let bytes = source.bytes(path)?;
    if let Some(pins) = &policy.pins {
        // A plugin directory the manifest names: hashless unless the
        // policy asks for pins there too (then by file name).
        let plugin = (!dependency).then(|| plugin_name(policy, path)).flatten();
        let name = match plugin {
            Some(name) => name,
            None => {
                let Some(name) = path.strip_prefix(policy.needed_root) else {
                    return Err(SharedError::Format("shared: library path outside needed root"));
                };
                if name.is_empty() || name.contains('/') {
                    return Err(SharedError::Format("shared: library path outside needed root"));
                }
                name
            }
        };
        if plugin.is_none() || policy.plugins_need_pins {
            let Some(pin) = pins.iter().find(|p| p.name == name) else {
                return Err(SharedError::Format("shared: library not declared in manifest"));
            };
            use sha2::Digest as _;
            let digest: [u8; 32] = sha2::Sha256::digest(bytes).into();
            if digest != pin.sha256 {
                return Err(SharedError::Format("shared: library sha256 pin mismatch"));
            }
        }
    }
    let image = elfobj::parse(bytes).map_err(SharedError::Format)?;
    if image.kind != ImageKind::Dyn {
        return Err(SharedError::Format("shared: not position-independent (ET_EXEC)"));
    }
    if segments_share_page(&image) {
        return Err(SharedError::Format("elf: segments share a page (one W^X kind per page)"));
    }
    let dyn_ = Dynamic::parse(bytes, &image).map_err(SharedError::Format)?;

    // Explicit alias opens deduplicate by SONAME. A DT_NEEDED edge
    // reuses only the resolved dependency path.
    let key = match &dyn_.soname {
        Some(soname) => soname.clone(),
        None => String::from(path),
    };
    if !dependency && let Some(idx) = objects.iter().position(|o| o.key == key) {
        objects[idx].refs += 1;
        return Ok(SharedHandle { id: objects[idx].id });
    }

    if objects.len() >= policy.max_objects {
        return Err(SharedError::Bounds);
    }
    let span_pages = (image.top_vaddr - (image.base_vaddr & !(SHARED_PAGE - 1))).div_ceil(SHARED_PAGE);
    if span_pages > policy.max_pages {
        return Err(SharedError::Bounds);
    }
    let base_page = *next_base;
    let image_page = image.base_vaddr & !(SHARED_PAGE - 1);
    let base = base_page + (image.base_vaddr - image_page);
    if base_page
        .checked_add(span_pages * SHARED_PAGE)
        .is_none_or(|top| top > policy.arena_ceiling)
    {
        return Err(SharedError::Bounds);
    }

    let planned = plan_relocations(&dyn_)?;
    let needed = dyn_.needed.clone();

    // The record goes on the map before anything touches memory — the
    // cycle-breaker (a dependency's back-edge dedups against it).
    let id = *next_id;
    *next_id += 1;
    objects.push(SharedObject {
        headers: ImageHeaders::new(bytes, base.checked_sub(image.base_vaddr).ok_or(SharedError::Bounds)?, path)?,
        key,
        path: String::from(path),
        id,
        base,
        span_pages,
        refs: 1,
        pages: Vec::new(),
        exports: HashMap::new(),
        tls_exports: HashMap::new(),
        needed: Vec::new(),
        tls: None,
        global: false,
        init: dyn_.init.map(|va| base + (va - image.base_vaddr)),
        init_array: dyn_.init_array.map(|(va, n)| (base + (va - image.base_vaddr), n)),
        inited: false,
    });
    // The requester's slot: appends during the dependency loads never
    // shift it (a failed dep load unwinds the whole open anyway).
    let my = objects.len() - 1;
    let handle = SharedHandle { id };

    // Every later refusal unwinds the record whole (pages placed so
    // far, dependency claims made so far — `decref` cascades).
    macro_rules! unwind {
        ($err:expr) => {{
            let _ = decref(memory, objects, id);
            return Err($err);
        }};
    }

    // 1. The segment pages: draw, fill (bytes + zero tail), map at the
    //    final VA with the segment's W^X kind.
    let mut shared_pages = Vec::new();
    let mut order: Vec<usize> = (0..image.count).collect();
    order.sort_by_key(|&i| image.segments[i].vaddr);
    for &si in &order {
        let seg = &image.segments[si];
        let first = seg.vaddr & !(SHARED_PAGE - 1);
        let end = seg.vaddr + seg.memsz;
        for page in (first..end).step_by(SHARED_PAGE as usize) {
            let va = base_page + (page - image_page);
            let start = seg.vaddr.max(page);
            let file_end = (seg.vaddr + seg.filesz).min(page.saturating_add(SHARED_PAGE));
            let flags = kind_flags(seg.kind);
            if share_file_pages && seg.kind != KIND_RW && start < file_end {
                shared_pages.push((va, flags, seg.file_off + (start - seg.vaddr), start - page, file_end - start));
                continue;
            }
            let mut padded = [0; SHARED_PAGE as usize];
            let src = if start < file_end {
                let off = (seg.file_off + (start - seg.vaddr)) as usize;
                let len = (file_end - start) as usize;
                let data = &bytes[off..off + len];
                let prefix = (start - page) as usize;
                if prefix == 0 {
                    data
                } else {
                    padded[prefix..prefix + len].copy_from_slice(data);
                    &padded[..prefix + len]
                }
            } else {
                &[]
            };
            let (frame, phys) = match memory.draw() {
                Ok(pair) => pair,
                Err(e) => unwind!(e),
            };
            if let Err(e) = memory.place(frame, phys, va, flags, src) {
                let _ = memory.free(frame, phys);
                unwind!(e);
            }
            objects[my].pages.push(PageSlot { virt: va, phys, flags, frame });
        }
    }
    // The cursor advances past this object's span **before** the
    // dependencies load — a dependency is a fresh placement, never an
    // overwrite of the requester's pages (the monotonic-cursor rule).
    *next_base = base_page + span_pages * SHARED_PAGE;

    if let Err(e) = stage_tls(&image, bytes, &mut objects[my]) {
        unwind!(e);
    }
    if let Err(e) = record_exports(&dyn_, &image, &mut objects[my], policy.max_exports) {
        unwind!(e);
    }

    // Whole pages (every byte the segment's own) map in runs straight
    // from the file snapshot — one MEM_MAP_RANGE per run, no grant per
    // page, the same physical pages in every process (2026-12-08). Edge
    // pages, and any run the seam cannot map, take the page grants.
    let mut rest = Vec::new();
    for (i, n, whole) in page_runs(&shared_pages) {
        let (virt, flags, offset, _, _) = shared_pages[i];
        let mapped = whole
            && source
                .image_cap()
                .is_some_and(|cap| memory.map_shared_run(cap, offset / SHARED_PAGE, n as u64, virt, flags).is_ok());
        if mapped {
            for k in 0..n as u64 {
                let va = virt + k * SHARED_PAGE;
                objects[my].pages.push(PageSlot { virt: va, phys: va, flags, frame: 0 });
            }
        } else {
            rest.extend_from_slice(&shared_pages[i..i + n]);
        }
    }
    for (virt, flags, offset, prefix, len) in rest {
        let cap = match source.shared_page(offset, prefix, len, flags & 4 != 0) {
            Ok(cap) => cap,
            Err(e) => unwind!(e),
        };
        if let Err(e) = memory.map_shared(cap, virt, flags) {
            unwind!(e);
        }
        objects[my].pages.push(PageSlot { virt, phys: virt, flags, frame: 0 });
    }

    if let Err(e) = load_dependencies(source, memory, objects, my, next_id, next_base, tls_cursor, policy, &needed) {
        unwind!(e);
    }
    if let Err(e) = relocate_object(memory, objects, my, &image, &planned, tls_cursor, policy) {
        unwind!(e);
    }
    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
fn load_dependencies<S: SharedSource, M: SharedMemory>(
    source: &mut S, memory: &mut M, objects: &mut Vec<SharedObject>, requester: usize,
    next_id: &mut u64, next_base: &mut u64, tls_cursor: &mut u64, policy: &SharedPolicy,
    needed: &[String],
) -> Result<(), SharedError> {
    for name in needed {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(SharedError::Format("shared: DT_NEEDED is not a library name"));
        }
        let mut path = String::from(policy.needed_root);
        path.push_str(name);
        let dep = open_object(source, memory, objects, next_id, next_base, tls_cursor, policy, &path, true)?;
        objects[requester].needed.push(dep);
    }
    Ok(())
}

fn stage_tls(image: &Image, bytes: &[u8], object: &mut SharedObject) -> Result<(), SharedError> {
    let Some(tls) = &image.tls else { return Ok(()) };
    if tls.memsz < tls.filesz {
        return Err(SharedError::Format("shared: PT_TLS memsz below filesz"));
    }
    if !tls.align.max(1).is_power_of_two() || tls.align > SHARED_PAGE {
        return Err(SharedError::Format("shared: invalid PT_TLS alignment"));
    }
    let range = if tls.filesz == 0 { 0..0 } else {
        tls_template_range(image, tls.vaddr, tls.filesz)
            .ok_or(SharedError::Format("shared: PT_TLS template outside the image"))?
    };
    object.tls = Some(TlsState {
        template: bytes[range].to_vec(),
        memsz: tls.memsz,
        align: tls.align,
        base: None,
    });
    Ok(())
}

fn record_exports(dynamic: &Dynamic<'_>, image: &Image, obj: &mut SharedObject, max: usize) -> Result<(), SharedError> {
    for f in dynamic.facts().map_err(SharedError::Format)? {
        if f.shndx == 0 || f.name.is_empty() || !matches!(f.bind, STB_GLOBAL | STB_WEAK)
            || !matches!(f.visibility, STV_DEFAULT | STV_PROTECTED)
        {
            continue;
        }
        let tls = f.sym_type == STT_TLS;
        let value = if tls || f.shndx == SHN_ABS {
            f.value
        } else {
            obj.base + f.value.checked_sub(image.base_vaddr)
                .ok_or(SharedError::Format("shared: symbol outside the image"))?
        };
        let table = if tls { &mut obj.tls_exports } else { &mut obj.exports };
        table.entry(String::from(f.name)).or_insert(SharedExport { value, size: f.size, tls });
        if obj.exports.len() + obj.tls_exports.len() > max {
            return Err(SharedError::Format("shared: export table too large"));
        }
    }
    Ok(())
}

fn relocate_object<M: SharedMemory>(
    memory: &mut M, objects: &mut [SharedObject], requester: usize, image: &Image,
    planned: &[Planned], tls_cursor: &mut u64, policy: &SharedPolicy,
) -> Result<(), SharedError> {
    let base = objects[requester].base;
    let bias = base.wrapping_sub(image.base_vaddr);
    let map = |va: u64| -> Result<u64, &'static str> {
        // An ELF pointer may denote the one-past-end sentinel (e.g.
        // a C++ static array's end). This never authorizes a write there:
        // rw_target below independently validates the full 8-byte target.
        if va < image.base_vaddr || va > image.top_vaddr {
            return Err("elf: relocation address outside the image");
        }
        Ok(bias.wrapping_add(va))
    };
    let ctx = RelocCtx { base: 0, map: &map };

    for p in planned {
        let rela = p.rela;
        if !rw_target(image, rela.r_offset) {
            return Err(SharedError::Format("shared: relocation into a read-only segment"));
        }
        let value = match rela.r_type {
            R_X86_64_RELATIVE => None,
            R_X86_64_GLOB_DAT | R_X86_64_64 | R_X86_64_JUMP_SLOT => {
                let value = if let Some((value, kind, section)) = p.defined {
                    if kind == STT_TLS { return Err(SharedError::Undefined); }
                    if section == SHN_ABS { value } else { map(value).map_err(SharedError::Format)? }
                } else {
                    let name = p.name.as_deref().ok_or(SharedError::Undefined)?;
                    interpreter_export(name)
                        .or_else(|| find_export(objects, requester, name, false).map(|(_, export)| export.value))
                        .or_else(|| p.weak.then_some(0))
                        .ok_or(SharedError::Undefined)?
                };
                Some(value)
            }
            _ => {
                let (owner, offset) = if let Some((offset, kind, _)) = p.defined {
                    if kind != STT_TLS { return Err(SharedError::Undefined); }
                    (requester, offset)
                } else if let Some(name) = p.name.as_deref() {
                    find_export(objects, requester, name, true).map(|(idx, export)| (idx, export.value))
                        .ok_or(SharedError::Undefined)?
                } else {
                    // DTPMOD64 with symbol 0 names the relocation's own module.
                    (requester, 0)
                };
                if objects[owner].tls.is_none() {
                    return Err(SharedError::Format("shared: TLS relocation without PT_TLS"));
                }
                Some(match rela.r_type {
                    R_X86_64_DTPOFF64 => offset,
                    R_X86_64_DTPMOD64 => objects[owner].id,
                    _ => {
                        if policy.thread_pointer == 0 {
                            return Err(SharedError::Format("shared: TPOFF64 without a thread pointer (the TP seam)"));
                        }
                        // A startup object's block has the same distance in
                        // every thread. A later one has no fixed place.
                        if !policy.static_tls && objects[owner].tls.as_ref().is_none_or(|t| t.base.is_none()) {
                            return Err(SharedError::Format(
                                "shared: a library opened after startup needs -ftls-model=global-dynamic (TPOFF64)",
                            ));
                        }
                        let tls = materialize_tls(memory, &mut objects[owner], tls_cursor, policy)?;
                        (tls + offset).wrapping_sub(policy.thread_pointer)
                    }
                })
            }
        };
        let tls = image.tls.as_ref().and_then(|t| {
            let offset = rela.r_offset.checked_sub(t.vaddr)?;
            (offset.checked_add(8)? <= t.filesz).then_some(offset)
        })
            .and_then(|offset| objects[requester].tls.as_mut().map(|t| (t, offset)));
        let mut writer = MemoryWriter { memory, tls };
        match value {
            Some(v) => apply_rela_sym(&ctx, rela, v, &mut writer),
            None => apply_rela(&ctx, rela, &mut writer),
        }.map_err(SharedError::Format)?;
    }

    if let Some(relro) = image.relro.as_ref().filter(|range| !range.is_empty()) {
        let start = bias.wrapping_add(relro.start);
        let len = relro.end - relro.start;
        memory.protect_readonly(start, len)?;
        for page in &mut objects[requester].pages {
            if (start..start + len).contains(&page.virt) {
                page.flags = kind_flags(elfobj::KIND_RO);
            }
        }
    }
    Ok(())
}

/// Whether a link-time address falls inside one of the image's RW
/// segments — the relocation target's W^X check.
fn rw_target(image: &Image, va: u64) -> bool {
    image.segments[..image.count]
        .iter()
        .any(|seg| seg.kind == KIND_RW && va >= seg.vaddr && va.checked_add(8).is_some_and(|end| end <= seg.vaddr + seg.memsz))
}

/// Resolve in the requester's own exports and its direct DT_NEEDED entries.
fn find_export<'a>(
    objects: &'a [SharedObject], requester: usize, name: &str, tls: bool,
) -> Option<(usize, &'a SharedExport)> {
    let own = &objects[requester];
    let dependencies = own.needed.iter()
        .filter_map(|h| objects.iter().position(|o| o.id == h.id));
    // Startup DSOs may import public symbols from the executable. A standalone
    // SharedEnv has no executable and still resolves only along DT_NEEDED.
    let executable = (requester != 0 && objects[0].key == "<main>").then_some(0);
    // RTLD_GLOBAL objects come last: they never shadow a nearer definition.
    let globals = (0..objects.len()).filter(|&idx| objects[idx].global && objects[idx].refs > 0);
    core::iter::once(requester).chain(dependencies).chain(executable).chain(globals).find_map(|idx| {
        let object = &objects[idx];
        let table = if tls { &object.tls_exports } else { &object.exports };
        table.get(name).map(|export| (idx, export))
    })
}

/// The file name of `path` when it lies directly or deeper inside one of
/// the policy's plugin directories (no `.`/`..`/empty components).
fn plugin_name<'p>(policy: &SharedPolicy, path: &'p str) -> Option<&'p str> {
    policy.plugin_dirs.iter().find_map(|dir| {
        let rest = path.strip_prefix(dir.as_str())?.strip_prefix('/')?;
        if rest.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
            return None;
        }
        rest.rsplit('/').next()
    })
}

fn interpreter_export(name: &str) -> Option<u64> {
    runtime::current().and_then(|vt| vt.export(name)).or_else(|| match name {
        "__tls_get_addr" => Some(runtime::shared_tls_get_addr as *const () as u64),
        _ => None,
    })
}

/// Where a `PT_TLS` template's bytes live in the file: the covering
/// `PT_LOAD`'s file-backed span (a lying phdr answers `None`).
fn tls_template_range(image: &Image, vaddr: u64, filesz: u64) -> Option<core::ops::Range<usize>> {
    for seg in &image.segments[..image.count] {
        if vaddr >= seg.vaddr && vaddr < seg.vaddr + seg.filesz {
            let end = vaddr.checked_add(filesz)?;
            if end > seg.vaddr + seg.filesz {
                return None;
            }
            let off = (seg.file_off + (vaddr - seg.vaddr)) as usize;
            return Some(off..off + filesz as usize);
        }
    }
    None
}

/// Materializes one object's TLS block: the surplus cursor's next
/// page-aligned slot, template bytes at the head, zero tail (`.tbss`),
/// RW, mapped once — the second call answers the cached base.
fn materialize_tls<M: SharedMemory>(
    memory: &mut M,
    obj: &mut SharedObject,
    tls_cursor: &mut u64,
    policy: &SharedPolicy,
) -> Result<u64, SharedError> {
    if let Some(base) = obj.tls.as_ref().and_then(|t| t.base) {
        return Ok(base);
    }
    let Some(tls) = obj.tls.as_ref() else {
        return Err(SharedError::Format("shared: no PT_TLS to materialize"));
    };
    let pages = tls.memsz.div_ceil(SHARED_PAGE);
    let len = pages.checked_mul(SHARED_PAGE).ok_or(SharedError::Bounds)?;
    let (start, next) = if policy.tls_from_top {
        let start = tls_cursor.checked_sub(len).ok_or(SharedError::Bounds)?;
        if start < policy.tls_floor {
            return Err(SharedError::Bounds);
        }
        (start, start)
    } else {
        let top = tls_cursor.checked_add(len).ok_or(SharedError::Bounds)?;
        if top > policy.tls_ceiling {
            return Err(SharedError::Bounds);
        }
        (*tls_cursor, top)
    };
    let previous = obj.pages.len();
    for page in 0..pages {
        let va = start + page * SHARED_PAGE;
        let in_file =
            core::cmp::min(SHARED_PAGE, (tls.template.len() as u64).saturating_sub(page * SHARED_PAGE));
        let src = if in_file > 0 {
            &tls.template[(page * SHARED_PAGE) as usize..(page * SHARED_PAGE + in_file) as usize]
        } else {
            &tls.template[0..0]
        };
        let flags = kind_flags(elfobj::KIND_RW);
        let (frame, phys) = match memory.draw() {
            Ok(pair) => pair,
            Err(e) => {
                let _ = release_pages(memory, &obj.pages[previous..]);
                obj.pages.truncate(previous);
                return Err(e);
            }
        };
        if let Err(e) = memory.place(frame, phys, va, flags, src) {
            let _ = memory.free(frame, phys);
            let _ = release_pages(memory, &obj.pages[previous..]);
            obj.pages.truncate(previous);
            return Err(e);
        }
        obj.pages.push(PageSlot { virt: va, phys, flags, frame });
    }
    obj.tls.as_mut().unwrap().base = Some(start);
    *tls_cursor = next;
    Ok(start)
}

/// Releases one claim; at zero, tears the object down (per page,
/// reverse placement order: unmap, then destroy the page's drawn frame
/// — the destroy refunds the pool; entries with the `frame = 0`
/// sentinel unmap only, their frames are the client's), then releases
/// the dependency claims recursively. The teardown always completes, the first
/// refusal travels back — a refused free must not wedge dlclose (the
/// frames then stay with the pool until the task's own death; the
/// pool's books carry the debit).
fn decref<M: SharedMemory>(
    memory: &mut M,
    objects: &mut Vec<SharedObject>,
    id: u64,
) -> Result<(), SharedError> {
    let Some(idx) = objects.iter().position(|o| o.id == id) else {
        return Err(SharedError::NotLoaded);
    };
    if objects[idx].refs == 0 {
        return Err(SharedError::NotLoaded);
    }
    objects[idx].refs -= 1;
    if objects[idx].refs > 0 {
        return Ok(());
    }
    let obj = objects.remove(idx);
    let mut first = release_pages(memory, &obj.pages).err();
    let needed = obj.needed.clone();
    for dep in needed.iter().rev() {
        if let Err(e) = decref(memory, objects, dep.id) {
            first.get_or_insert(e);
        }
    }
    match first {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn release_pages<M: SharedMemory>(memory: &mut M, pages: &[PageSlot]) -> Result<(), SharedError> {
    let mut first = None;
    for page in pages.iter().rev() {
        if let Err(e) = memory.unmap(page.phys) {
            first.get_or_insert(e);
        }
        if page.frame != 0 {
            // The destroy half of dlclose: this env drew the frame, so
            // it returns it (revoke everywhere, allocator, pool
            // refund) — after its unmap, the revoke discipline's
            // order. A failed unmap does not skip the destroy: the
            // kernel's revoke sweeps the mapping a refused unmap left.
            if let Err(e) = memory.free(page.frame, page.phys) {
                first.get_or_insert(e);
            }
        }
    }
    first.map_or(Ok(()), Err)
}

/// The relocation writer over the memory seam: the writer-space is the
/// caller's own address space (the patch verb), the offsets the map
/// closure produced are final VAs.
struct MemoryWriter<'a, M: SharedMemory + ?Sized> {
    memory: &'a mut M,
    tls: Option<(&'a mut TlsState, u64)>,
}

impl<M: SharedMemory + ?Sized> PatchWriter for MemoryWriter<'_, M> {
    fn patch(&mut self, off: u64, value: u64) -> Result<(), &'static str> {
        const REFUSED: &str = "shared: the placement refused a relocation write";
        self.memory.patch(off, value).map_err(|_| REFUSED)?;
        if let Some((tls, offset)) = self.tls.as_mut() {
            let i = *offset as usize;
            tls.template[i..i + 8].copy_from_slice(&value.to_le_bytes());
            if let Some(base) = tls.base {
                self.memory.patch(base + *offset, value).map_err(|_| REFUSED)?;
            }
        }
        Ok(())
    }
}

/// Splits the shared page list `(virt, flags, file_off, prefix, len)`
/// into runs `(first index, count, whole)`: a whole run is consecutive
/// full pages (every byte the segment's own, page-aligned in the file,
/// contiguous in VA and file, one flag set) — mappable in one go from
/// the file snapshot; anything else is a run of one for the page grant.
fn page_runs(pages: &[(u64, u64, u64, u64, u64)]) -> Vec<(usize, usize, bool)> {
    let whole = |p: &(u64, u64, u64, u64, u64)| p.3 == 0 && p.4 == SHARED_PAGE && p.2 % SHARED_PAGE == 0;
    let mut out = Vec::new();
    let mut i = 0;
    while i < pages.len() {
        if !whole(&pages[i]) {
            out.push((i, 1, false));
            i += 1;
            continue;
        }
        let (virt, flags, offset, _, _) = pages[i];
        let mut n = 1;
        while let Some(next) = pages.get(i + n) {
            let k = n as u64;
            if !whole(next) || next.0 != virt + k * SHARED_PAGE || next.1 != flags || next.2 != offset + k * SHARED_PAGE {
                break;
            }
            n += 1;
        }
        out.push((i, n, true));
        i += n;
    }
    out
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::memory::TestMemory;
    use crate::source::TestSource;
    use crate::testso::{SoRela, SoSpec, SoSym, TlsSpec, build};
    use std::prelude::rust_2024::*;

    const RELATIVE: u32 = 8;
    const GLOB_DAT: u32 = 6;
    const JUMP_SLOT: u32 = 7;
    const TPOFF64: u32 = 18;
    const DTPMOD64: u32 = 16;
    const DTPOFF64: u32 = 17;
    const STT_TLS_T: u8 = 6;

    /// The flag spellings the mock sees (READ|EXECUTE|USER etc. — the
    /// real `map_flags` bits, restated for the funnel-free core).
    const RX_FLAGS: u64 = 1 | 4 | 8;
    const RO_FLAGS: u64 = 1 | 8;
    const RW_FLAGS: u64 = 1 | 2 | 8;

    fn spec() -> SoSpec {
        SoSpec::default()
    }

    fn pinned_env(dirs: &[&str]) -> SharedEnv<TestSource, TestMemory> {
        let policy = SharedPolicy {
            pins: Some(Vec::new()),
            plugin_dirs: dirs.iter().map(|d| String::from(*d)).collect(),
            ..SharedPolicy::default()
        };
        SharedEnv::with_policy(TestSource::new(), TestMemory::new(), policy)
    }

    #[test]
    fn a_plugin_dir_loads_without_pins_and_everything_else_stays_pinned() {
        let (bytes, _) = house_object();
        let mut e = pinned_env(&["/apps/x/plugins"]);
        for path in [
            "/apps/x/plugins/p.so",
            "/apps/x/plugins/sub/q.so",
            "/apps/x/other/p.so",
            "/apps/x/plugins/../p.so",
            "/apps/x/pluginsevil/p.so",
            "/lib/libhouse.so",
        ] {
            e.source_mut().put(path, &bytes);
        }
        let h = e.open("/apps/x/plugins/p.so", 0).expect("a plugin dir is hashless");
        // A second path to the same soname dedups.
        assert_eq!(e.open("/apps/x/plugins/sub/q.so", 0), Ok(h));
        for refused in ["/apps/x/other/p.so", "/apps/x/plugins/../p.so", "/apps/x/pluginsevil/p.so"] {
            assert!(matches!(e.open(refused, 0), Err(SharedError::Format(_))), "{refused}");
        }
        assert_eq!(
            e.open("/lib/libhouse.so", 0),
            Err(SharedError::Format("shared: library not declared in manifest"))
        );

        // The switch: pins required in plugin dirs too (by file name).
        let mut strict = pinned_env(&["/apps/x/plugins"]);
        strict.policy_mut().plugins_need_pins = true;
        strict.source_mut().put("/apps/x/plugins/p.so", &bytes);
        assert_eq!(
            strict.open("/apps/x/plugins/p.so", 0),
            Err(SharedError::Format("shared: library not declared in manifest"))
        );
    }

    #[test]
    fn a_plugins_dt_needed_still_resolves_only_pinned_libs() {
        let plugin = SoSpec { soname: Some("libplug.so"), needed: vec!["libdep.so"], ..spec() };
        let (plugin_bytes, _) = build(&plugin);
        let (dep_bytes, _) = build(&SoSpec { soname: Some("libdep.so"), ..spec() });
        let mut e = pinned_env(&["/plugins"]);
        e.source_mut().put("/plugins/libplug.so", &plugin_bytes);
        e.source_mut().put("/lib/libdep.so", &dep_bytes);
        e.source_mut().put("/plugins/libdep.so", &dep_bytes);
        assert_eq!(
            e.open("/plugins/libplug.so", 0),
            Err(SharedError::Format("shared: library not declared in manifest"))
        );
        assert!(e.objects().is_empty(), "the refused load unwinds whole");
    }

    #[test]
    fn a_global_object_joins_every_scope_last() {
        let g = SoSpec {
            soname: Some("libg.so"),
            syms: vec![SoSym::func("g_fn", 0x80, 4, 1, true)],
            ..spec()
        };
        let (g_bytes, _) = build(&g);
        let probe = SoSpec {
            soname: Some("libuser.so"),
            syms: vec![SoSym::func("g_fn", 0, 0, 1, false)],
            relas: vec![SoRela { off: 0, ty: GLOB_DAT, sym: 1, addend: 0 }],
            ..spec()
        };
        let facts = build(&probe).1;
        let user = SoSpec {
            relas: vec![SoRela { off: facts.rw_base + 0x10, ty: GLOB_DAT, sym: 1, addend: 0 }],
            ..probe
        };
        let (user_bytes, _) = build(&user);

        let mut e = env();
        e.source_mut().put("/p/libg.so", &g_bytes);
        e.source_mut().put("/p/libuser.so", &user_bytes);
        let hg = e.open("/p/libg.so", 0).unwrap();
        assert_eq!(e.open("/p/libuser.so", 0), Err(SharedError::Undefined), "a local object is not in scope");
        assert_eq!(e.sym_default("g_fn"), Err(SharedError::Undefined));
        e.set_global(hg).unwrap();
        let hu = e.open("/p/libuser.so", 0).expect("a global object is");
        let g_base = e.object(hg).unwrap().base;
        let u_base = e.object(hu).unwrap().base;
        assert_eq!(e.memory_mut().read_u64(u_base + facts.rw_base + 0x10), Some(g_base + 0x80));
        assert_eq!(e.sym_default("g_fn").map(|s| s.addr), Ok(g_base + 0x80));
    }

    #[test]
    fn constructors_come_out_dependencies_first_and_once() {
        let (dep_bytes, _) = build(&SoSpec {
            soname: Some("libdep.so"),
            extra_dynamic: vec![(12, 0x80)],
            ..spec()
        });
        let probe = SoSpec { soname: Some("libtop.so"), needed: vec!["libdep.so"], ..spec() };
        let facts = build(&probe).1;
        let (top_bytes, _) = build(&SoSpec {
            extra_dynamic: vec![(25, facts.rw_base), (27, 16)],
            ..probe
        });
        let mut e = env();
        e.source_mut().put("/lib/libdep.so", &dep_bytes);
        e.source_mut().put("/lib/libtop.so", &top_bytes);
        let top = e.open("/lib/libtop.so", 0).unwrap();
        let dep = e.find("libdep.so").unwrap();
        let (top_base, dep_base) = (e.object(top).unwrap().base, e.object(dep).unwrap().base);
        assert_eq!(
            e.take_inits(),
            vec![
                InitStep { init: Some(dep_base + 0x80), array: None },
                InitStep { init: None, array: Some((top_base + facts.rw_base, 2)) },
            ]
        );
        assert!(e.take_inits().is_empty(), "handed out once");
        // A second open of a loaded object brings no new constructors.
        e.open("/lib/libtop.so", 0).unwrap();
        assert!(e.take_inits().is_empty());
    }

    #[test]
    fn an_init_array_outside_the_image_refuses() {
        let (bytes, _) = build(&SoSpec { extra_dynamic: vec![(25, 0x7fff_0000), (27, 8)], ..spec() });
        let mut e = env();
        e.source_mut().put("/lib/x.so", &bytes);
        assert_eq!(e.open("/lib/x.so", 0), Err(SharedError::Format("shared: DT_INIT_ARRAY outside the image")));
    }

    #[test]
    fn a_late_object_has_tls_but_no_fixed_place_for_it() {
        let object = |soname, relas| {
            build(&SoSpec {
                soname: Some(soname),
                tls: Some(TlsSpec { template: vec![1, 2, 3, 4], memsz: 16, align: 8 }),
                syms: vec![SoSym { name: "counter", value: 8, size: 4, bind: 1, sym_type: 6, defined: true }],
                relas,
                ..spec()
            })
            .0
        };
        let rela = |ty| vec![SoRela { off: 0x2010, ty, sym: 1, addend: 0 }];
        let mut e = env();
        e.policy_mut().thread_pointer = 0x5000_0000_1000;
        e.policy_mut().static_tls = false;
        e.source_mut().put("/lib/dynamic.so", &object("dynamic.so", rela(DTPMOD64)));
        e.source_mut().put("/lib/fixed.so", &object("fixed.so", rela(TPOFF64)));
        let h = e.open("/lib/dynamic.so", 0).unwrap();
        let tls = e.object(h).unwrap().tls.as_ref().unwrap();
        assert_eq!((tls.template.as_slice(), tls.memsz, tls.base), (&[1, 2, 3, 4][..], 16, None));
        assert!(matches!(e.open("/lib/fixed.so", 0), Err(SharedError::Format(_))));
        assert_eq!(e.objects().len(), 1, "the refused one left nothing");
    }

    #[test]
    fn whole_pages_group_into_runs_and_edges_stay_single() {
        const P: u64 = SHARED_PAGE;
        let rx = 4;
        let pages = [
            (0x10_000, rx, 0x100, 0x100, P - 0x100), // head: partial
            (0x11_000, rx, P, 0, P),                 // whole …
            (0x12_000, rx, 2 * P, 0, P),             // … whole
            (0x13_000, rx, 3 * P, 0, 0x80),          // tail: partial
            (0x20_000, 0, 5 * P, 0, P),              // RO whole, apart
            (0x21_000, rx, 6 * P, 0, P),             // flags differ
        ];
        assert_eq!(
            super::page_runs(&pages),
            vec![(0, 1, false), (1, 2, true), (3, 1, false), (4, 1, true), (5, 1, true)]
        );
    }

    fn env() -> SharedEnv<TestSource, TestMemory> {
        SharedEnv::new(TestSource::new(), TestMemory::new())
    }

    /// A minimal house object with one export, a data word and one
    /// RELATIVE relocation pointing back at its text.
    fn house_object() -> (Vec<u8>, crate::testso::SoFacts) {
        let mut s = spec();
        s.soname = Some("libhouse.so");
        s.syms = vec![SoSym::func("house_fn", 0x80, 0x20, 1, true)];
        build(&s)
    }

    #[test]
    fn open_places_every_segment_page_with_wx_flags() {
        let (bytes, facts) = house_object();
        let mut e = env();
        e.source_mut().put("/lib/libhouse.so", &bytes);
        let h = e.open("/lib/libhouse.so", 0).expect("opens");

        let (rx, r, rw) = {
            let obj = e.object(h).unwrap();
            (obj.base, obj.base + facts.r_base, obj.base + facts.rw_base)
        };
        // One page per segment: RX, RO, RW — in vaddr order.
        assert_eq!(
            e.memory_mut().placed(),
            vec![(rx, RX_FLAGS), (r, RO_FLAGS), (rw, RW_FLAGS)]
        );
        // The headers page carries the file's head bytes verbatim.
        let (_, _, head) = e.memory_mut().snapshot(rx, 4).unwrap();
        assert_eq!(&head, b"\x7fELF");
    }

    #[test]
    fn the_second_object_lands_above_the_first() {
        let (bytes, _) = house_object();
        let mut e = env();
        e.source_mut().put("/lib/libhouse.so", &bytes);
        let h1 = e.open("/lib/libhouse.so", 0).unwrap();
        let s2 = SoSpec {
            soname: Some("libother.so"),
            ..spec()
        };
        let (b2, _) = build(&s2);
        e.source_mut().put("/lib/libother.so", &b2);
        let h2 = e.open("/lib/libother.so", 0).unwrap();
        let (a, b) = (e.object(h1).unwrap(), e.object(h2).unwrap());
        assert!(b.base >= a.base + a.span_pages * SHARED_PAGE, "the cursor never retreats");
    }

    #[test]
    fn relative_end_sentinel_is_a_value_not_a_write_target() {
        let facts = build(&SoSpec {
            relas: vec![SoRela { off: 0, ty: RELATIVE, sym: 0, addend: 0 }],
            ..spec()
        }).1;
        let top = facts.rw_base + facts.rw_memsz;
        for (target, addend, accepted) in [
            (facts.rw_base + 0x10, top, true),
            (facts.rw_base + 0x10, top + 1, false),
            (top, top, false),
        ] {
            let probe = SoSpec {
                relas: vec![SoRela { off: target, ty: RELATIVE, sym: 0, addend: addend as i64 }],
                ..spec()
            };
            let bytes = build(&probe).0;
            let mut e = env();
            e.source_mut().put("/lib/librel.so", &bytes);
            let opened = e.open("/lib/librel.so", 0);
            assert_eq!(opened.is_ok(), accepted, "target={target:#x} addend={addend:#x}");
            if let Ok(h) = opened {
                let base = e.object(h).unwrap().base;
                assert_eq!(e.memory_mut().read_u64(base + target), Some(base + top));
            }
        }
    }

    #[test]
    fn a_relative_relocation_points_back_into_the_text() {
        let probe = SoSpec {
            soname: Some("librel.so"),
            syms: vec![SoSym::func("f", 0x80, 8, 1, true)],
            ..spec()
        };
        let facts = build(&probe).1; // learn the RW data word's VA
        let s = SoSpec {
            soname: Some("librel.so"),
            syms: vec![SoSym::func("f", 0x80, 8, 1, true)],
            relas: vec![SoRela { off: facts.rw_base + 0x10, ty: RELATIVE, sym: 0, addend: 0x80 }],
            ..spec()
        };
        let bytes = build(&s).0;
        let mut e = env();
        e.source_mut().put("/lib/librel.so", &bytes);
        let h = e.open("/lib/librel.so", 0).expect("opens");
        let obj_base = e.object(h).unwrap().base;
        assert_eq!(
            e.memory_mut().read_u64(obj_base + facts.rw_base + 0x10),
            Some(obj_base + 0x80),
            "*(base + addend − base_vaddr) at the final VA"
        );
    }

    #[test]
    fn a_data_relocation_binds_a_dependency_export() {
        // libbase exports "answer"; libuser GLOB_DATs it at its RW data
        // word. The user is placed first (requester before dependencies —
        // glibc's append discipline); the dependency binds at load.
        let base = SoSpec {
            soname: Some("libbase.so"),
            syms: vec![SoSym::func("answer", 0x80, 4, 1, true)],
            ..spec()
        };
        let (base_bytes, _) = build(&base);
        // GLOB_DAT names dynsym slot 1 (the null symbol is slot 0): the
        // user imports "answer" (undefined, global).
        let probe = SoSpec {
            soname: Some("libuser.so"),
            needed: vec!["libbase.so"],
            syms: vec![SoSym::func("answer", 0, 0, 1, false)],
            relas: vec![SoRela { off: 0, ty: GLOB_DAT, sym: 1, addend: 0 }],
            ..spec()
        };
        let user_facts = build(&probe).1; // learn the RW data word's VA
        let user = SoSpec {
            soname: Some("libuser.so"),
            needed: vec!["libbase.so"],
            syms: vec![SoSym::func("answer", 0, 0, 1, false)],
            relas: vec![SoRela { off: user_facts.rw_base + 0x10, ty: GLOB_DAT, sym: 1, addend: 0 }],
            ..spec()
        };
        let user_bytes = build(&user).0;

        let mut e = env();
        e.source_mut().put("/lib/libbase.so", &base_bytes);
        e.source_mut().put("/lib/libuser.so", &user_bytes);
        let h = e.open("/lib/libuser.so", 0).expect("opens");

        let (u_base, b) = {
            let u = e.object(h).unwrap();
            (u.base, e.find("libbase.so").unwrap())
        };
        let b_base = e.object(b).unwrap().base;
        assert!(u_base < b_base, "the requester lands before its dependency");
        let got = e.memory_mut().read_u64(u_base + user_facts.rw_base + 0x10);
        assert_eq!(got, Some(b_base + 0x80), "GLOB_DAT = the dependency's placed export");
        // The dependency is claimed exactly once (the requester's edge).
        assert_eq!(e.object(b).unwrap().refs, 1);
    }

    #[test]
    fn jump_slots_bind_only_to_declared_dependencies() {
        let mk = |soname: &'static str| SoSpec {
            soname: Some(soname),
            syms: vec![SoSym::func("dup", 0x80, 4, 1, true)],
            ..spec()
        };
        let (first, _) = build(&mk("libfirst.so"));
        let (second, _) = build(&mk("libsecond.so"));
        let probe = SoSpec {
            soname: Some("libuser.so"),
            needed: vec!["libsecond.so"],
            syms: vec![SoSym::func("dup", 0, 0, 1, false)],
            jmprel: vec![SoRela { off: 0, ty: JUMP_SLOT, sym: 1, addend: 0 }],
            ..spec()
        };
        let user_facts = build(&probe).1; // learn the RW data word's VA
        let user = SoSpec {
            soname: Some("libuser.so"),
            needed: vec!["libsecond.so"],
            syms: vec![SoSym::func("dup", 0, 0, 1, false)],
            jmprel: vec![SoRela { off: user_facts.rw_base + 0x10, ty: JUMP_SLOT, sym: 1, addend: 0 }],
            ..spec()
        };
        let user_bytes = build(&user).0;

        let mut e = env();
        e.source_mut().put("/lib/libfirst.so", &first);
        e.source_mut().put("/lib/libsecond.so", &second);
        e.source_mut().put("/lib/libuser.so", &user_bytes);
        let unrelated = e.open("/lib/libfirst.so", 0).expect("preloaded");
        let h = e.open("/lib/libuser.so", 0).expect("opens");
        let u_base = e.object(h).unwrap().base;
        let dependency_base = e.object(e.find("libsecond.so").unwrap()).unwrap().base;
        assert_eq!(
            e.memory_mut().read_u64(u_base + user_facts.rw_base + 0x10),
            Some(dependency_base + 0x80),
            "the explicit dependency supplies the symbol"
        );
        assert_ne!(e.sym(unrelated, "dup"), e.sym(h, "dup"));
    }

    #[test]
    fn an_undefined_symbol_refuses_and_unwinds_the_whole_load() {
        let probe = SoSpec {
            soname: Some("libuser.so"),
            needed: vec!["libbase.so"],
            syms: vec![SoSym::func("answer", 0, 0, 1, false)],
            relas: vec![SoRela { off: 0, ty: GLOB_DAT, sym: 1, addend: 0 }],
            ..spec()
        };
        let user_facts = build(&probe).1; // learn the RW data word's VA
        let user = SoSpec {
            soname: Some("libuser.so"),
            needed: vec!["libbase.so"],
            syms: vec![SoSym::func("answer", 0, 0, 1, false)],
            relas: vec![SoRela { off: user_facts.rw_base + 0x10, ty: GLOB_DAT, sym: 1, addend: 0 }],
            ..spec()
        };
        let user_bytes = build(&user).0;
        // libbase exists but exports nothing — "answer" stays undefined.
        let base = SoSpec { soname: Some("libbase.so"), ..spec() };
        let (base_bytes, _) = build(&base);

        let mut e = env();
        e.source_mut().put("/lib/libbase.so", &base_bytes);
        e.source_mut().put("/lib/libuser.so", &user_bytes);
        let placed_before = e.memory_mut().placed().len();
        assert_eq!(e.open("/lib/libuser.so", 0), Err(SharedError::Undefined));
        // The whole load unwound: no pages stay, no objects stay.
        assert_eq!(e.memory_mut().placed().len(), placed_before, "every page unmapped");
        assert!(e.objects().is_empty(), "no half-built object stays on the map");
    }

    #[test]
    fn a_failed_dependency_unwinds_the_freshly_loaded_sibling() {
        // libuser needs libok and libmissing: the missing one refuses,
        // and the successfully-loaded libok must unwind with it.
        let ok = SoSpec { soname: Some("libok.so"), ..spec() };
        let (ok_bytes, _) = build(&ok);
        let user = SoSpec {
            soname: Some("libuser.so"),
            needed: vec!["libok.so", "libmissing.so"],
            ..spec()
        };
        let (user_bytes, _) = build(&user);

        let mut e = env();
        e.source_mut().put("/lib/libok.so", &ok_bytes);
        e.source_mut().put("/lib/libuser.so", &user_bytes);
        assert_eq!(e.open("/lib/libuser.so", 0), Err(SharedError::NotFound));
        assert!(e.objects().is_empty(), "libok unwound with the failed open");
        assert!(e.memory_mut().placed().is_empty());
    }

    #[test]
    fn a_reused_dependency_decrements_not_unmaps_on_unwind() {
        // libok is loaded by the user directly first; a second open of
        // libuser (needing libok) fails — libok must survive the unwind.
        let ok = SoSpec { soname: Some("libok.so"), ..spec() };
        let (ok_bytes, _) = build(&ok);
        let user = SoSpec {
            soname: Some("libuser.so"),
            needed: vec!["libok.so", "libmissing.so"],
            ..spec()
        };
        let (user_bytes, _) = build(&user);

        let mut e = env();
        e.source_mut().put("/lib/libok.so", &ok_bytes);
        e.source_mut().put("/lib/libuser.so", &user_bytes);
        let direct = e.open("/lib/libok.so", 0).expect("the direct load");
        assert_eq!(e.open("/lib/libuser.so", 0), Err(SharedError::NotFound));
        assert_eq!(e.object(direct).unwrap().refs, 1, "the failed open's claim released");
        let direct_base = e.object(direct).unwrap().base;
        assert!(e.memory_mut().snapshot(direct_base, 4).is_some());
    }

    #[test]
    fn the_bss_tail_maps_zero() {
        let s = SoSpec { soname: Some("libbss.so"), bss: 0x1000, ..spec() };
        let (bytes, facts) = build(&s);
        let mut e = env();
        e.source_mut().put("/lib/libbss.so", &bytes);
        let h = e.open("/lib/libbss.so", 0).expect("opens");
        let obj_base = e.object(h).unwrap().base;
        // filesz page + one whole BSS page, all zero.
        let bss_va = obj_base + facts.rw_base + facts.rw_filesz;
        let bss_va = (bss_va + 0xfff) & !0xfff; // the first whole zero page
        let (_, flags, page) = e.memory_mut().snapshot(bss_va, SHARED_PAGE).unwrap();
        assert_eq!(flags, RW_FLAGS);
        assert!(page.iter().all(|&b| b == 0), "the BSS page is zero");
    }

    #[test]
    fn dedup_by_soname_returns_the_same_handle_and_bumps_refs() {
        let (bytes, _) = house_object();
        let mut e = env();
        e.source_mut().put("/lib/libhouse.so", &bytes);
        e.source_mut().put("/an/alias/path.so", &bytes);
        let h1 = e.open("/lib/libhouse.so", 0).unwrap();
        let h2 = e.open("/an/alias/path.so", 0).expect("the soname dedup hits");
        assert_eq!(h1, h2);
        assert_eq!(e.object(h1).unwrap().refs, 2);
        assert_eq!(e.objects().len(), 1);
        // And by the same path a third time.
        let h3 = e.open("/lib/libhouse.so", 0).unwrap();
        assert_eq!(h3, h1);
        assert_eq!(e.object(h1).unwrap().refs, 3);
    }

    #[test]
    fn close_unmaps_at_zero_and_cascades_to_unclaimed_dependencies() {
        let base = SoSpec {
            soname: Some("libbase.so"),
            syms: vec![SoSym::func("answer", 0x80, 4, 1, true)],
            ..spec()
        };
        let (base_bytes, _) = build(&base);
        let user = SoSpec {
            soname: Some("libuser.so"),
            needed: vec!["libbase.so"],
            ..spec()
        };
        let (user_bytes, _) = build(&user);
        let mut e = env();
        e.source_mut().put("/lib/libbase.so", &base_bytes);
        e.source_mut().put("/lib/libuser.so", &user_bytes);
        let h = e.open("/lib/libuser.so", 0).expect("opens");
        let (u_pages, b_pages) = {
            let u = e.object(h).unwrap().clone();
            let b = e.object(e.find("libbase.so").unwrap()).unwrap().clone();
            (u.pages.clone(), b.pages.clone())
        };
        e.close(h).expect("closes");
        assert!(e.objects().is_empty(), "user and dependency both tore down");
        for page in u_pages.iter().chain(b_pages.iter()) {
            assert_eq!(
                e.memory_mut().unmap(page.phys),
                Err(SharedError::Resources),
                "page {:#x} unmapped",
                page.phys
            );
            // And the frame died with it: the destroy verb refuses a
            // second time (the pair already freed).
            assert_eq!(
                e.memory_mut().freed().iter().filter(|&&(f, _)| f == page.frame).count(),
                1,
                "frame {:#x} freed exactly once",
                page.frame
            );
        }
        assert_eq!(e.sym(h, "answer"), Err(SharedError::NotLoaded));
    }

    #[test]
    fn dlclose_frees_the_drawn_frames_open_sym_close() {
        // The release discipline end-to-end: open → sym → close, and
        // the freed `(frame, phys)` pairs match the drawn ones exactly
        // (every env-drawn page, placement-reversed).
        let (bytes, _) = house_object();
        let mut e = env();
        e.source_mut().put("/lib/libhouse.so", &bytes);
        let h = e.open("/lib/libhouse.so", 0).expect("opens");
        assert!(e.sym(h, "house_fn").is_ok(), "the object is live and resolves");
        let drawn: Vec<(u64, u64)> =
            e.object(h).unwrap().pages.iter().map(|p| (p.frame, p.phys)).collect();
        assert!(!drawn.is_empty());
        assert!(drawn.iter().all(|&(f, _)| f != 0), "every env-drawn page carries its frame");
        e.close(h).expect("closes");
        let freed = e.memory_mut().freed();
        let mut reversed = drawn.clone();
        reversed.reverse();
        assert_eq!(freed, reversed, "dlclose frees the drawn pairs, placement-reversed");
        // The mock's map is empty and nothing double-freed.
        assert!(e.memory_mut().placed().is_empty());
    }

    #[test]
    fn a_failed_open_unwinds_its_drawn_frames_too() {
        // The unwind path: a refusal after the record exists runs the
        // same decref — unmap + destroy per page.
        let probe = SoSpec {
            soname: Some("libunwind.so"),
            syms: vec![SoSym::func("answer", 0, 0, 1, false)],
            relas: vec![SoRela { off: 0x2010, ty: GLOB_DAT, sym: 1, addend: 0 }],
            ..spec()
        };
        let (bytes, _) = build(&probe);
        let mut e = env();
        e.source_mut().put("/lib/libunwind.so", &bytes);
        assert_eq!(e.open("/lib/libunwind.so", 0), Err(SharedError::Undefined));
        assert!(e.memory_mut().placed().is_empty(), "every page unmapped");
        assert!(!e.memory_mut().freed().is_empty(), "every drawn frame destroyed");
        assert_eq!(e.memory_mut().draws() as usize, e.memory_mut().freed().len());
    }

    #[test]
    fn close_keeps_the_object_while_another_claim_holds_it() {
        let (bytes, _) = house_object();
        let mut e = env();
        e.source_mut().put("/lib/libhouse.so", &bytes);
        let h1 = e.open("/lib/libhouse.so", 0).unwrap();
        let h2 = e.open("/lib/libhouse.so", 0).unwrap();
        e.close(h1).expect("the first claim releases");
        assert_eq!(e.object(h2).unwrap().refs, 1);
        assert!(e.memory_mut().placed().len() > 0, "the pages stay mapped");
        e.close(h2).expect("the last claim releases");
        assert!(e.objects().is_empty());
    }

    #[test]
    fn a_dependency_cycle_keeps_its_members_resident() {
        // a.so needs b.so; b.so needs a.so — the back-edge dedups
        // against the in-flight record, both load, glibc's residency
        // rule holds (the claims never all drain).
        let a = SoSpec { soname: Some("a.so"), needed: vec!["b.so"], ..spec() };
        let b = SoSpec { soname: Some("b.so"), needed: vec!["a.so"], ..spec() };
        let (a_bytes, _) = build(&a);
        let (b_bytes, _) = build(&b);
        let mut e = env();
        e.source_mut().put("/lib/a.so", &a_bytes);
        e.source_mut().put("/lib/b.so", &b_bytes);
        let h = e.open("/lib/a.so", 0).expect("the cycle loads");
        let (ra, rb) = (e.object(h).unwrap().refs, e.object(e.find("b.so").unwrap()).unwrap().refs);
        assert_eq!((ra, rb), (2, 1), "a: the user + b's edge; b: a's edge");
        e.close(h).expect("the user's claim releases");
        assert_eq!(e.objects().len(), 2, "the cycle stays resident");
    }

    #[test]
    fn sym_finds_runtime_and_own_exports() {
        let (bytes, _) = house_object();
        let mut e = env();
        e.source_mut().put("/lib/libhouse.so", &bytes);
        let h = e.open("/lib/libhouse.so", 0).unwrap();
        let obj_base = e.object(h).unwrap().base;
        // The interpreter's export wins first — the runtime glue every
        // plugin may call by name.
        let glue = e.sym(h, "__tls_get_addr").expect("the interpreter exports it");
        assert_eq!(glue.addr, runtime::shared_tls_get_addr as *const () as u64);
        let s = e.sym(h, "house_fn").expect("resolves");
        assert_eq!(s.addr, obj_base + 0x80);
        assert_eq!(s.size, 0x20);
        assert_eq!(e.sym(h, "nope"), Err(SharedError::Undefined));
        // An import (undefined sym) is not an export — even named.
        let s2 = SoSpec {
            soname: Some("libimp.so"),
            syms: vec![SoSym::func("imported", 0, 0, 1, false)],
            ..spec()
        };
        let (b2, _) = build(&s2);
        e.source_mut().put("/lib/libimp.so", &b2);
        let h2 = e.open("/lib/libimp.so", 0).unwrap();
        assert_eq!(e.sym(h2, "imported"), Err(SharedError::Undefined));
        // Weak exports resolve like global ones; locals never record.
        let s3 = SoSpec {
            soname: Some("libweak.so"),
            syms: vec![
                SoSym::func("weak_one", 0x80, 1, 2, true),
                SoSym::func("local_one", 0x90, 1, 0, true),
            ],
            ..spec()
        };
        let (b3, _) = build(&s3);
        e.source_mut().put("/lib/libweak.so", &b3);
        let h3 = e.open("/lib/libweak.so", 0).unwrap();
        assert!(e.sym(h3, "weak_one").is_ok());
        assert_eq!(e.sym(h3, "local_one"), Err(SharedError::Undefined));
        assert_eq!(e.sym(h3, "house_fn"), Err(SharedError::Undefined));
    }

    fn tls_object() -> (Vec<u8>, crate::testso::SoFacts) {
        let mut s = spec();
        s.soname = Some("libtls.so");
        s.tls = Some(TlsSpec { template: vec![0x11, 0x22], memsz: 0x100, align: 8 });
        s.syms = vec![SoSym { name: "tls_var", value: 8, size: 4, bind: 1, sym_type: STT_TLS_T, defined: true }];
        build(&s)
    }

    #[test]
    fn pt_tls_stages_the_template_and_materializes_lazily() {
        let (bytes, _) = tls_object();
        let mut e = env();
        e.source_mut().put("/lib/libtls.so", &bytes);
        let h = e.open("/lib/libtls.so", 0).expect("opens");

        // At open: the template is staged, nothing materialized.
        let obj = e.object(h).unwrap().clone();
        assert_eq!(obj.tls.as_ref().unwrap().template, vec![0x11, 0x22]);
        assert_eq!(obj.tls.as_ref().unwrap().base, None, "the block waits");
        let tls_pages_before = e
            .memory_mut()
            .placed()
            .iter()
            .filter(|(v, _)| *v >= e.policy().tls_floor && *v < e.policy().tls_ceiling)
            .count();
        assert_eq!(tls_pages_before, 0, "no surplus page placed at open");

        // First touch: the block materializes at the surplus floor,
        // page-aligned, template at the head, zero tail, RW.
        let addr = e.tls_addr(h.id, 8).expect("materializes");
        let start = e.policy().tls_floor;
        assert_eq!(addr, start + 8);
        let (_, flags, page) = e.memory_mut().snapshot(start, SHARED_PAGE).unwrap();
        assert_eq!(flags, RW_FLAGS);
        assert_eq!(&page[..2], &[0x11, 0x22]);
        assert!(page[2..].iter().all(|&b| b == 0), "the tbss tail is zero");
        // The block's pages joined the object's ledger (close unmaps
        // them and frees their frames).
        assert!(
            e.object(h).unwrap().pages.iter().any(|p| p.virt == start && p.frame != 0),
            "the materialized page carries its frame"
        );
        // A second call answers the cached base — one materialization.
        assert_eq!(e.tls_addr(h.id, 0x40), Ok(start + 0x40));
        let placements = e
            .memory_mut()
            .placed()
            .iter()
            .filter(|(v, _)| *v >= e.policy().tls_floor && *v < e.policy().tls_ceiling)
            .count();
        assert_eq!(placements, 1, "exactly one page for a 0x100 block");
        // An unknown module refuses.
        assert_eq!(e.tls_addr(99, 0), Err(SharedError::NotLoaded));
    }

    #[test]
    fn dlsym_of_a_tls_symbol_answers_the_materialized_block_word() {
        let (bytes, _) = tls_object();
        let mut e = env();
        e.source_mut().put("/lib/libtls.so", &bytes);
        let h = e.open("/lib/libtls.so", 0).expect("opens");
        let s = e.sym(h, "tls_var").expect("the TLS export resolves");
        assert_eq!(s.addr, e.policy().tls_floor + 8, "base + the block offset");
        // A TLS symbol and a normal one never mix: the normal plane
        // does not see tls_var...
        // (the export's own table holds only TLS entries here)
        assert_eq!(e.sym(h, "house_fn"), Err(SharedError::Undefined));
    }

    #[test]
    fn the_tls_trio_binds_against_the_block_and_the_tp() {
        // libtls.so carries the trio against its own tls_var: DTPMOD64
        // (the module id), DTPOFF64 (the block offset), TPOFF64 (the
        // tpoff — forces the block, needs the TP).
        let probe = SoSpec {
            soname: Some("libtls.so"),
            tls: Some(TlsSpec { template: vec![1, 2, 3, 4], memsz: 0x40, align: 8 }),
            syms: vec![SoSym { name: "tls_var", value: 0x10, size: 4, bind: 1, sym_type: STT_TLS_T, defined: true }],
            relas: vec![
                SoRela { off: 0x2010, ty: DTPMOD64, sym: 1, addend: 0 },
                SoRela { off: 0x2018, ty: DTPOFF64, sym: 1, addend: 0 },
                SoRela { off: 0x2020, ty: TPOFF64, sym: 1, addend: 0 },
            ],
            ..spec()
        };
        let (bytes, facts) = build(&probe);
        let mut e = env();
        e.source_mut().put("/lib/libtls.so", &bytes);

        // The TP seam: a zero thread pointer refuses the TPOFF64 — the
        // surplus is real, the tpoff is not derivable.
        assert_eq!(
            e.open("/lib/libtls.so", 0),
            Err(SharedError::Format("shared: TPOFF64 without a thread pointer (the TP seam)"))
        );

        // With the TP set: the trio bakes. TP above the window start
        // (the kernel's variant-I placement), the block below it.
        let tp = e.policy().tls_ceiling + 0x1000;
        let e = {
            let policy = SharedPolicy { thread_pointer: tp, ..SharedPolicy::default() };
            let mut e = SharedEnv::with_policy(TestSource::new(), TestMemory::new(), policy);
            e.source_mut().put("/lib/libtls.so", &bytes);
            let h = e.open("/lib/libtls.so", 0).expect("opens with a TP");
            let obj = e.object(h).unwrap().clone();
            let base = obj.base;
            let id = obj.id;
            let block = obj.tls.as_ref().unwrap().base.unwrap();
            assert_eq!(block, e.policy().tls_floor, "TPOFF64 forced the materialization");
            assert_eq!(e.memory_mut().read_u64(base + facts.rw_base + 0x10), Some(id), "DTPMOD64: the module id");
            assert_eq!(e.memory_mut().read_u64(base + facts.rw_base + 0x18), Some(0x10), "DTPOFF64: the block offset");
            let tpoff = (block + 0x10).wrapping_sub(tp);
            assert_eq!(e.memory_mut().read_u64(base + facts.rw_base + 0x20), Some(tpoff), "TPOFF64: the negative tpoff");
            assert!((tpoff as i64) < 0 && (tpoff as i64) > -(1 << 31), "within disp32 reach");
            e
        };
        let _ = e;
    }

    #[test]
    fn startup_links_main_and_uses_one_tp_for_its_tls_and_library_tls() {
        let (library, _) = tls_object();
        let (main, facts) = build(&SoSpec {
            needed: vec!["libtls.so"],
            relro: true,
            tls: Some(TlsSpec { template: vec![0x33], memsz: 0x80, align: 8 }),
            syms: vec![SoSym { name: "tls_var", value: 0, size: 0, bind: 1, sym_type: STT_TLS_T, defined: false }],
            relas: vec![
                SoRela { off: 0x2010, ty: DTPMOD64, sym: 1, addend: 0 },
                SoRela { off: 0x2018, ty: TPOFF64, sym: 1, addend: 0 },
                SoRela { off: 0x2020, ty: TPOFF64, sym: 0, addend: 4 },
            ],
            ..spec()
        });
        assert!(elfobj::needs_dynamic_linker(&main).unwrap());
        assert!(!elfobj::needs_dynamic_linker(&library).unwrap());
        let bias = 0x8000_0000;
        let tls_region = 0x9000_0000;
        let tp = tls_region + SHARED_PAGE;
        let main_tls = tp - 0x80;
        let mut env = SharedEnv::with_policy(TestSource::new(), TestMemory::new(), SharedPolicy {
            tls_floor: tls_region - 0x10000, tls_ceiling: tls_region, tls_from_top: true,
            thread_pointer: tp, ..SharedPolicy::default()
        });
        env.source_mut().put("/lib/libtls.so", &library);
        let memory = env.memory_mut();
        let (frame, key) = memory.draw().unwrap();
        memory.place(frame, key, bias + facts.rw_base, RW_FLAGS, &[]).unwrap();
        unsafe { env.link_main(&main, bias, Some(main_tls)) }.unwrap();
        let library_tls = tls_region - SHARED_PAGE;
        let layout: Vec<_> = env.tls_templates().iter()
            .map(|(id, tls)| (*id, tls.base.unwrap(), tls.memsz)).collect();
        assert_eq!(layout, vec![(1, main_tls, 0x80), (2, library_tls, 0x100)]);
        assert_eq!(env.memory_mut().read_u64(bias + 0x2010), Some(2));
        assert_eq!(env.memory_mut().read_u64(bias + 0x2018), Some((library_tls + 8).wrapping_sub(tp)));
        assert_eq!(env.memory_mut().read_u64(bias + 0x2020), Some((main_tls + 4).wrapping_sub(tp)));
        assert_eq!(env.memory_mut().patch(bias + 0x2010, 9), Err(SharedError::Resources));
    }

    #[test]
    fn a_tls_symbol_for_a_normal_relocation_stays_undefined() {
        // A GLOB_DAT naming an STT_TLS symbol: the planes never mix.
        let probe = SoSpec {
            soname: Some("libmix.so"),
            tls: Some(TlsSpec { template: vec![9], memsz: 8, align: 8 }),
            syms: vec![SoSym { name: "tls_var", value: 0, size: 4, bind: 1, sym_type: STT_TLS_T, defined: true }],
            relas: vec![SoRela { off: 0x2010, ty: GLOB_DAT, sym: 1, addend: 0 }],
            ..spec()
        };
        let (bytes, _) = build(&probe);
        let mut e = env();
        e.source_mut().put("/lib/libmix.so", &bytes);
        assert_eq!(e.open("/lib/libmix.so", 0), Err(SharedError::Undefined));
    }

    #[test]
    fn the_tls_surplus_budget_refuses_past_the_ceiling() {
        let (bytes, _) = tls_object();
        let tiny = SharedPolicy {
            tls_floor: 0x5000_0000_0000 - 0x1000,
            tls_ceiling: 0x5000_0000_0000,
            ..SharedPolicy::default()
        };
        let mut e = SharedEnv::with_policy(TestSource::new(), TestMemory::new(), tiny);
        e.source_mut().put("/lib/libtls.so", &bytes);
        let h = e.open("/lib/libtls.so", 0).expect("opens");
        // The block (one page) fits; the second object's does not.
        assert!(e.tls_addr(h.id, 0).is_ok());
        let second = SoSpec {
            soname: Some("libtls2.so"),
            tls: Some(TlsSpec { template: vec![5], memsz: 0x100, align: 8 }),
            syms: vec![SoSym { name: "t2", value: 0, size: 1, bind: 1, sym_type: STT_TLS_T, defined: true }],
            ..spec()
        };
        let (b2, _) = build(&second);
        e.source_mut().put("/lib/libtls2.so", &b2);
        let h2 = e.open("/lib/libtls2.so", 0).expect("opens");
        assert_eq!(e.tls_addr(h2.id, 0), Err(SharedError::Bounds));
    }

    // ---- the refusal fixtures ----------------------------------------

    #[test]
    fn the_refusal_fixtures_refuse_with_their_cause() {
        let cases: Vec<(&'static str, SoSpec, SharedError)> = vec![
            (
                "ET_EXEC refuses",
                SoSpec { exec: true, ..spec() },
                SharedError::Format("shared: not position-independent (ET_EXEC)"),
            ),
            (
                "shared pages refuse",
                SoSpec { overlap: true, ..spec() },
                SharedError::Format("elf: segments share a page (one W^X kind per page)"),
            ),
            (
                "DT_TEXTREL refuses",
                SoSpec { textrel: true, ..spec() },
                SharedError::Format("shared: DT_TEXTREL (text relocations)"),
            ),
            (
                "malformed GNU hash table refuses",
                SoSpec { gnu_hash_only: true, ..spec() },
                SharedError::Format("shared: invalid DT_GNU_HASH geometry"),
            ),
        ];
        for (name, s, want) in cases {
            let (bytes, _) = build(&s);
            let mut e = env();
            e.source_mut().put("/lib/x.so", &bytes);
            assert_eq!(e.open("/lib/x.so", 0), Err(want), "{name}");
        }
        // A lying PT_TLS: the phdr claims 0x10000 template bytes where
        // the segment backs a handful — the template range refuses.
        {
            let s = SoSpec {
                tls: Some(TlsSpec { template: vec![1, 2, 3, 4], memsz: 8, align: 8 }),
                ..spec()
            };
            let (mut bytes, _) = build(&s);
            // The 5th phdr (PT_TLS), p_filesz at +32: patch it huge.
            let ph = 64 + 4 * 56 + 32;
            bytes[ph..ph + 8].copy_from_slice(&0x10000u64.to_le_bytes());
            bytes[ph + 8..ph + 16].copy_from_slice(&0x10000u64.to_le_bytes());
            let mut e = env();
            e.source_mut().put("/lib/x.so", &bytes);
            assert_eq!(
                e.open("/lib/x.so", 0),
                Err(SharedError::Format("shared: PT_TLS template outside the image"))
            );
        }
        // A static PIE (no PT_DYNAMIC at all): the v1 self-contained
        // image shape — SRV.Link's load, not a dlopen.
        let (mut bytes, _) = house_object();
        bytes.truncate(0x1000); // the RX page only: no dynamic tables
        let mut e = env();
        e.source_mut().put("/lib/static.so", &bytes);
        assert_eq!(
            e.open("/lib/static.so", 0),
            Err(SharedError::Format("elf: segment overruns the file")),
            "the truncated shape refuses at the parse"
        );
    }

    #[test]
    fn a_relocation_into_a_read_only_segment_refuses() {
        let s = SoSpec {
            soname: Some("libro.so"),
            relas: vec![SoRela { off: 0x80, ty: RELATIVE, sym: 0, addend: 0x80 }],
            ..spec()
        };
        let (bytes, _) = build(&s);
        let mut e = env();
        e.source_mut().put("/lib/libro.so", &bytes);
        assert_eq!(
            e.open("/lib/libro.so", 0),
            Err(SharedError::Format("shared: relocation into a read-only segment"))
        );
        assert!(e.objects().is_empty(), "the record unwound");
    }

    #[test]
    fn an_unsupported_relocation_type_refuses() {
        // R_X86_64_PLT32 (4) — a link-time type no dynamic table ever
        // speaks (R_X86_64_64 was this fixture's occupant until v3
        // adopted it — LLD's preemptible-GOT spelling).
        let probe = SoSpec {
            soname: Some("lib64.so"),
            relas: vec![SoRela { off: 0, ty: 4, sym: 0, addend: 0 }],
            ..spec()
        };
        let facts = build(&probe).1; // learn the RW data word's VA
        let s = SoSpec {
            soname: Some("lib64.so"),
            relas: vec![SoRela { off: facts.rw_base + 0x10, ty: 4, sym: 0, addend: 0 }],
            ..spec()
        };
        let bytes = build(&s).0;
        let mut e = env();
        e.source_mut().put("/lib/lib64.so", &bytes);
        let err = e.open("/lib/lib64.so", 0).unwrap_err();
        assert!(
            matches!(err, SharedError::Format(e) if e.contains("relocation type refused")),
            "got {err:?}"
        );
    }

    #[test]
    fn the_bounds_and_flag_policies_refuse() {
        let (bytes, _) = house_object();
        // Unknown flag bits (bit 1 and up).
        let mut e = env();
        e.source_mut().put("/lib/libhouse.so", &bytes);
        assert_eq!(e.open("/lib/libhouse.so", 2), Err(SharedError::BadFlags));
        assert_eq!(e.open("/lib/libhouse.so", u64::MAX), Err(SharedError::BadFlags));
        // A tiny arena.
        let tiny = SharedPolicy {
            arena_floor: 0x2000,
            arena_ceiling: 0x2000 + 2 * SHARED_PAGE - 1, // two pages: not three
            ..SharedPolicy::default()
        };
        let mut e = SharedEnv::with_policy(TestSource::new(), TestMemory::new(), tiny);
        e.source_mut().put("/lib/libhouse.so", &bytes);
        assert_eq!(e.open("/lib/libhouse.so", 0), Err(SharedError::Bounds));
        // One-object policy.
        let one = SharedPolicy { max_objects: 1, ..SharedPolicy::default() };
        let mut e = SharedEnv::with_policy(TestSource::new(), TestMemory::new(), one);
        e.source_mut().put("/lib/libhouse.so", &bytes);
        e.open("/lib/libhouse.so", 0).expect("the one allowed object");
        let other = SoSpec { soname: Some("libother.so"), ..spec() };
        let (b2, _) = build(&other);
        e.source_mut().put("/lib/libother.so", &b2);
        assert_eq!(e.open("/lib/libother.so", 0), Err(SharedError::Bounds));
        // Page budget.
        let tiny_pages = SharedPolicy { max_pages: 1, ..SharedPolicy::default() };
        let mut e = SharedEnv::with_policy(TestSource::new(), TestMemory::new(), tiny_pages);
        e.source_mut().put("/lib/libhouse.so", &bytes);
        assert_eq!(e.open("/lib/libhouse.so", 0), Err(SharedError::Bounds));
        // Export budget.
        let many: Vec<SoSym> = (0..8)
            .map(|i| SoSym::func(leak_name(i), 0x80, 1, 1, true))
            .collect();
        let s = SoSpec { soname: Some("libmany.so"), syms: many, ..spec() };
        let (b3, _) = build(&s);
        let few = SharedPolicy { max_exports: 4, ..SharedPolicy::default() };
        let mut e = SharedEnv::with_policy(TestSource::new(), TestMemory::new(), few);
        e.source_mut().put("/lib/libmany.so", &b3);
        let err = e.open("/lib/libmany.so", 0).unwrap_err();
        assert!(matches!(err, SharedError::Format(e) if e.contains("export table too large")), "got {err:?}");
    }

    /// &'static str names for the budget fixture (the builder speaks
    /// 'static names).
    fn leak_name(i: u8) -> &'static str {
        const NAMES: [&str; 8] =
            ["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7"];
        NAMES[i as usize]
    }

    #[test]
    fn missing_and_broken_sources_refuse_their_way() {
        let mut e = env();
        assert_eq!(e.open("/lib/absent.so", 0), Err(SharedError::NotFound));
        e.source_mut().put_broken("/lib/broken.so");
        assert_eq!(e.open("/lib/broken.so", 0), Err(SharedError::Io));
        // A double close and a sym on a dead handle.
        let (bytes, _) = house_object();
        e.source_mut().put("/lib/libhouse.so", &bytes);
        let h = e.open("/lib/libhouse.so", 0).unwrap();
        e.close(h).unwrap();
        assert_eq!(e.close(h), Err(SharedError::NotLoaded));
    }

    #[test]
    fn a_corrupted_symtab_pointer_refuses() {
        let (mut bytes, facts) = house_object();
        crate::testso::corrupt_dynamic(&mut bytes, &facts, crate::testso::DT_SYMTAB_T, 0xdead_0000);
        let mut e = env();
        e.source_mut().put("/lib/libhouse.so", &bytes);
        let err = e.open("/lib/libhouse.so", 0).unwrap_err();
        assert!(matches!(err, SharedError::Format(_)), "a lying DT_SYMTAB refuses, got {err:?}");
    }

    #[test]
    fn manifest_pins_verify_sha256_and_declaration() {
        use sha2::Digest as _;

        let dep_spec = SoSpec { soname: Some("libdep.so"), ..spec() };
        let (dep_bytes, _) = build(&dep_spec);
        let dep_sha: [u8; 32] = sha2::Sha256::digest(&dep_bytes).into();

        let top_spec = SoSpec {
            soname: Some("libtop.so"),
            needed: vec!["libdep.so"],
            ..spec()
        };
        let (top_bytes, _) = build(&top_spec);
        let top_sha: [u8; 32] = sha2::Sha256::digest(&top_bytes).into();

        // Matching pins for both direct and transitive objects succeed.
        let good = SharedPolicy {
            pins: Some(vec![
                crate::LibraryPin { name: "libtop.so".into(), sha256: top_sha },
                crate::LibraryPin { name: "libdep.so".into(), sha256: dep_sha },
            ]),
            ..SharedPolicy::default()
        };
        let mut e = SharedEnv::with_policy(TestSource::new(), TestMemory::new(), good);
        e.source_mut().put("/lib/libtop.so", &top_bytes);
        e.source_mut().put("/lib/libdep.so", &dep_bytes);
        let h = e.open("/lib/libtop.so", 0).unwrap();
        e.close(h).unwrap();

        // Mismatched SHA-256 fails and leaves no object mapped.
        let mut bad_sha = top_sha;
        bad_sha[0] ^= 0xff;
        let bad = SharedPolicy {
            pins: Some(vec![
                crate::LibraryPin { name: "libtop.so".into(), sha256: bad_sha },
                crate::LibraryPin { name: "libdep.so".into(), sha256: dep_sha },
            ]),
            ..SharedPolicy::default()
        };
        let mut e = SharedEnv::with_policy(TestSource::new(), TestMemory::new(), bad);
        e.source_mut().put("/lib/libtop.so", &top_bytes);
        e.source_mut().put("/lib/libdep.so", &dep_bytes);
        assert_eq!(
            e.open("/lib/libtop.so", 0),
            Err(SharedError::Format("shared: library sha256 pin mismatch"))
        );
        assert!(e.objects().is_empty());

        // Missing transitive declaration fails and rolls back the parent object.
        let missing_dep = SharedPolicy {
            pins: Some(vec![crate::LibraryPin { name: "libtop.so".into(), sha256: top_sha }]),
            ..SharedPolicy::default()
        };
        let mut e = SharedEnv::with_policy(TestSource::new(), TestMemory::new(), missing_dep);
        e.source_mut().put("/lib/libtop.so", &top_bytes);
        e.source_mut().put("/lib/libdep.so", &dep_bytes);
        assert_eq!(
            e.open("/lib/libtop.so", 0),
            Err(SharedError::Format("shared: library not declared in manifest"))
        );
        assert!(e.objects().is_empty());
    }

}
