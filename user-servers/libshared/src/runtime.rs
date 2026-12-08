//! Runtime exports and TLS resolution for dynamically linked objects.

use core::sync::atomic::{AtomicPtr, Ordering};

/// The `__tls_get_addr` argument: the general-dynamic pair the
/// toolchain lays in the caller's data and points `rdi` at. The module
/// word is the [`SharedHandle`](crate::SharedHandle) id the env
/// assigned (the DTV module id — the env's own numbering, documented).
#[repr(C)]
pub struct TlsIndex {
    pub module: u64,
    pub offset: u64,
}

/// The runtime TLS callback and the host export table.
pub struct RuntimeVtable {
    /// The `__tls_get_addr` core: `(module id, offset)` → the address
    /// of `offset` in that module's (lazily materialized) TLS block.
    /// Zero — no such module (the plugin faults).
    pub tls_addr: unsafe extern "sysv64" fn(module: u64, offset: u64) -> u64,
    /// **The host's exports** — the interpreter-member plane: names the
    /// env resolves *before* the link map (a dynamic host's own
    /// surface, exactly the `ld.so`-resident services glibc plugins
    /// call). The composition root chooses what its plugins may see;
    /// an empty table is the honest default.
    pub exports: &'static [(&'static str, u64)],
}

impl RuntimeVtable {
    /// The host export table's answer for `name`, if it carries one.
    pub fn export(&self, name: &str) -> Option<u64> {
        self.exports.iter().find(|(n, _)| *n == name).map(|&(_, a)| a)
    }
}

static VTABLE: AtomicPtr<RuntimeVtable> = AtomicPtr::new(core::ptr::null_mut());

/// Installs the vtable (the composition root's one call — a second
/// install overwrites the first, last-writer-wins; the doc's answer to
/// "who serves the callbacks").
pub fn install(vtable: &'static RuntimeVtable) {
    VTABLE.store(vtable as *const _ as *mut _, Ordering::Release);
}

/// Uninstalls the vtable — the callbacks answer zero from here on. The
/// composition root calls this when the env it parked goes away (a
/// vtable whose closures deref freed state is a dangling door; the
/// host tests' munmap path is the canonical example).
pub fn uninstall() {
    VTABLE.store(core::ptr::null_mut(), Ordering::Release);
}

/// The installed vtable, if any.
pub fn current() -> Option<&'static RuntimeVtable> {
    let p = VTABLE.load(Ordering::Acquire);
    if p.is_null() {
        return None;
    }
    // SAFETY: the pointer came from `install` — a `&'static`.
    Some(unsafe { &*p })
}

/// The `__tls_get_addr` thunk — the platform ABI shape (`rdi` → the
/// pair), routed through the installed vtable. This is a *named*
/// export: plugins reference it in their dynamic tables exactly like
/// compiled code references the loader's, and the env resolves it
/// before the link map (the interpreter's words win).
#[unsafe(no_mangle)]
pub extern "sysv64" fn shared_tls_get_addr(ti: *const TlsIndex) -> *mut u8 {
    // SAFETY: the pair lives in the caller's mapped data; a null or
    // wild pointer is the caller's fault (the keeper's, not ours).
    let Some(vt) = current() else { return core::ptr::null_mut() };
    if ti.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: the vtable entry is installed and total; the pair is
    // readable per the platform ABI contract.
    let (module, offset) = unsafe { ((*ti).module, (*ti).offset) };
    // SAFETY: the vtable entry is installed and total.
    let addr = unsafe { (vt.tls_addr)(module, offset) };
    addr as *mut u8
}

/// The ABI symbol that the target's linker sees on the executable side.
#[cfg(any(target_os = "none", target_os = "nomad"))]
#[unsafe(export_name = "__tls_get_addr")]
pub extern "sysv64" fn tls_get_addr_abi(index: *const TlsIndex) -> *mut u8 {
    shared_tls_get_addr(index)
}

#[cfg(test)]
pub(crate) mod tests {
    extern crate std;

    use std::prelude::rust_2024::*;

    use super::*;
    use core::sync::atomic::AtomicU64;

    /// The vtable-touching tests serialize on one lock — the runtime
    /// pointer is process-global in a test binary (the exec tests in
    /// the sibling module share it).
    pub(crate) static RT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn the_tls_get_addr_thunk_routes_through_the_vtable() {
        let _rt = RT_LOCK.lock().unwrap();
        static MODULE_SEEN: AtomicU64 = AtomicU64::new(0);
        unsafe extern "sysv64" fn tls_addr(module: u64, offset: u64) -> u64 {
            MODULE_SEEN.store(module, Ordering::SeqCst);
            0x5000_0000_1000 + offset
        }
        static VT: RuntimeVtable = RuntimeVtable { tls_addr, exports: &[] };
        // The vtable is a static; the process-global pointer is
        // test-scoped here (a host test binary — the real rule is one
        // install at composition).
        install(&VT);
        let ti = TlsIndex { module: 7, offset: 0x18 };
        let p = shared_tls_get_addr(&ti as *const TlsIndex);
        assert_eq!(p as u64, 0x5000_0000_1018);
        assert_eq!(MODULE_SEEN.load(Ordering::SeqCst), 7);
        // A null pair is the caller's fault: null back.
        assert!(shared_tls_get_addr(core::ptr::null()).is_null());
        // Leave nothing behind for the other tests.
        uninstall();
    }
}
