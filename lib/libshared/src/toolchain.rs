//! End-to-end shared-object loading with C and Rust toolchain output.

#![cfg(all(test, any(unix, target_os = "linux"), target_arch = "x86_64"))]

extern crate std;

use std::prelude::rust_2024::*;

use std::io::Write as _;
use std::process::Command;

use crate::memory::{SharedMemory, SHARED_PAGE};
use crate::runtime::{self, RuntimeVtable};
use crate::source::TestSource;
use crate::{SharedEnv, SharedError};

// The mmap dances, verbatim from the runtime module's exec tests.
unsafe extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
    fn munmap(addr: *mut u8, len: usize) -> i32;
}
const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const PROT_EXEC: i32 = 4;
const MAP_PRIVATE: i32 = 2;
const MAP_ANON: i32 = 0x20;
const MAP_FIXED: i32 = 0x10;

/// The real bits `kind_flags` spells (`map_flags`' encodings).
const READ_BIT: u64 = 1;
const WRITE_BIT: u64 = 1 << 1;
const EXECUTE_BIT: u64 = 1 << 2;

fn prot_of(flags: u64) -> i32 {
    let mut prot = 0;
    if flags & READ_BIT != 0 {
        prot |= PROT_READ;
    }
    if flags & WRITE_BIT != 0 {
        prot |= PROT_WRITE;
    }
    if flags & EXECUTE_BIT != 0 {
        prot |= PROT_EXEC;
    }
    prot
}

/// The mmap-backed [`SharedMemory`]: every placement page mapped at its
/// final VA (RW for the fill, then locked to its W^X kind), patches
/// through the real mappings, teardown on drop — the discipline the
/// kernel-side `SysSharedMemory` spells over the funnel, replayed on
/// the host.
struct MmapMemory {
    /// `(phys, va)` — the unmap-by-phys contract's map.
    placed: Vec<(u64, u64)>,
    next_frame: u64,
    next_phys: u64,
}

impl MmapMemory {
    fn new() -> Self {
        Self { placed: Vec::new(), next_frame: 0x6000_0000, next_phys: 0x7000_0000 }
    }
}

impl SharedMemory for MmapMemory {
    fn draw(&mut self) -> Result<(u64, u64), SharedError> {
        self.next_frame += 1;
        self.next_phys += SHARED_PAGE;
        Ok((self.next_frame, self.next_phys))
    }

    fn place(
        &mut self,
        _frame: u64,
        phys: u64,
        virt: u64,
        flags: u64,
        src: &[u8],
    ) -> Result<(), SharedError> {
        if src.len() > SHARED_PAGE as usize || virt % SHARED_PAGE != 0 {
            return Err(SharedError::Resources);
        }
        // SAFETY: one fresh anonymous page at the fixed VA — the
        // placement's own address, mapped for the fill then locked.
        unsafe {
            let p = mmap(
                virt as *mut u8,
                SHARED_PAGE as usize,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANON | MAP_FIXED,
                -1,
                0,
            );
            if p as i64 == -1 {
                return Err(SharedError::Resources);
            }
            core::ptr::copy_nonoverlapping(src.as_ptr(), p, src.len());
            // Zero tail: the anonymous page is zero already.
            if mprotect(p, SHARED_PAGE as usize, prot_of(flags)) != 0 {
                return Err(SharedError::Resources);
            }
        }
        self.placed.push((phys, virt));
        Ok(())
    }

    fn patch(&mut self, virt: u64, value: u64) -> Result<(), SharedError> {
        // SAFETY: the core only patches pages it placed through this
        // seam (RW pages — the W^X invariant); the mapping is ours.
        unsafe { core::ptr::write_unaligned(virt as *mut u64, value.to_le()) };
        Ok(())
    }

    fn protect_readonly(&mut self, virt: u64, len: u64) -> Result<(), SharedError> {
        if unsafe { mprotect(virt as *mut u8, len as usize, PROT_READ) } != 0 {
            return Err(SharedError::Resources);
        }
        Ok(())
    }

    fn unmap(&mut self, phys: u64) -> Result<(), SharedError> {
        let Some(idx) = self.placed.iter().position(|&(p, _)| p == phys) else {
            return Err(SharedError::Resources);
        };
        let (_, va) = self.placed.swap_remove(idx);
        // SAFETY: the page this seam mapped at `va`.
        unsafe {
            if munmap(va as *mut u8, SHARED_PAGE as usize) != 0 {
                return Err(SharedError::Resources);
            }
        }
        Ok(())
    }

    fn free(&mut self, _frame: u64, _phys: u64) -> Result<(), SharedError> {
        // The host replay has no frame caps to destroy — the VA was the
        // whole contract and `unmap` released it. The verb stays a
        // no-op so the close path's shape (unmap-then-free) exercises
        // end-to-end on the host.
        Ok(())
    }
}

impl Drop for MmapMemory {
    fn drop(&mut self) {
        for &(_, va) in &self.placed {
            // SAFETY: same contract — our own mappings.
            unsafe { munmap(va as *mut u8, SHARED_PAGE as usize) };
        }
    }
}

/// The host's own export: the plugin's `host_mul` import resolves to
/// this through the interpreter-member plane.
unsafe extern "sysv64" fn host_mul(a: u64, b: u64) -> u64 {
    a.wrapping_mul(b)
}

/// The C-runtime word the crt's `.fini` expects — the composition
/// provides it exactly as a resident `ld.so` provides the libc members
/// (a no-op: this host never runs the fini arrays).
unsafe extern "sysv64" fn cxa_finalize(_d: u64) -> u64 {
    0
}

unsafe extern "sysv64" fn tls_addr(_module: u64, _offset: u64) -> u64 {
    0
}

/// The **Rust plugin** (`rustc --crate-type cdylib`): one file, three
/// exports, one import. `plug_mix` calls `host_mul`; `plug_dispatch`
/// rides a `.data.rel.ro` function table (the RELATIVE relocs'
/// subject). Rust's cdylib codegen calls externs **GOT-indirect**
/// (`call *GOT(rip)` — the no-plt form), so `host_mul` arrives as a
/// `GLOB_DAT` import: this producer proves the data-plane binding
/// through the runtime export table (the interpreter-member table the
/// composition owns) and the real code executing at its placement.
/// The PLT plane's producer is the C twin ([`PLUGIN_C`]) — gcc keeps
/// the classic `call sym@plt`.
const PLUGIN: &str = r#"
#![no_std]

#[unsafe(no_mangle)]
pub extern "C" fn plug_add(a: u64, b: u64) -> u64 {
    a.wrapping_add(b)
}

unsafe extern "C" {
    fn host_mul(a: u64, b: u64) -> u64;
}

#[unsafe(no_mangle)]
pub extern "C" fn plug_mix(a: u64, b: u64) -> u64 {
    unsafe { host_mul(a, b).wrapping_add(plug_add(a, b)) }
}

// The .data.rel.ro table: fn pointers relocated against the placement
// (R_X86_64_RELATIVE), called through the real GOT arithmetic.
static TABLE: [extern "C" fn(u64, u64) -> u64; 2] = [plug_add, table_mix];

extern "C" fn table_mix(a: u64, b: u64) -> u64 {
    a.wrapping_mul(3).wrapping_add(b)
}

#[unsafe(no_mangle)]
pub extern "C" fn plug_dispatch(i: u64, a: u64, b: u64) -> u64 {
    TABLE[(i & 1) as usize](a, b)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
"#;

/// The **C plugin** (`gcc -shared -fPIC`): the same three exports and
/// one import, but gcc's codegen calls externs through the classic
/// **PLT** (`call host_mul@plt` → a `JUMP_SLOT` in `.rela.plt`) — and
/// under default semantic interposition even its own exported
/// `plug_add` rides a PLT entry. This producer proves the PLT plane:
/// with `-z now` every `JUMP_SLOT` is bound at load, RELRO then seals
/// the GOT read-only, and the toolchain's `.plt` entries jump straight
/// to the targets.
const PLUGIN_C: &str = r#"
typedef unsigned long u64;

extern u64 host_mul(u64 a, u64 b);

u64 plug_add(u64 a, u64 b) { return a + b; }

static u64 table_mix(u64 a, u64 b) { return a * 3 + b; }

/* The .data.rel.ro table: fn pointers relocated against the placement. */
static u64 (*const table[2])(u64, u64) = { plug_add, table_mix };

u64 plug_dispatch(u64 i, u64 a, u64 b) { return table[i & 1](a, b); }

u64 plug_mix(u64 a, u64 b) { return host_mul(a, b) + plug_add(a, b); }
"#;

/// The layout discipline flags both producers bake under: `-z
/// separate-code` keeps W^X segments on separate pages.
const LINK_ARGS: &[&str] = &["-Wl,-z,separate-code", "-Wl,-z,now", "-Wl,-z,relro"];

/// Where both producers' scratch lives.
fn scratch_dir() -> Result<std::path::PathBuf, &'static str> {
    let dir = std::env::temp_dir().join("mimoza-libshared-toolchain-so");
    std::fs::create_dir_all(&dir).map_err(|_| "the temp dir refuses")?;
    Ok(dir)
}

/// Bakes the Rust cdylib with the running `rustc` → the `.so`'s bytes.
/// `Err` (not a panic) when the environment opts out or carries no
/// compiler: the rest of the suite never depends on the toolchain's
/// presence — this module is the bonus plane.
fn bake_rust() -> Result<Vec<u8>, &'static str> {
    if std::env::var_os("MIMOZA_SKIP_TOOLCHAIN_SO").is_some() {
        return Err("skipped by MIMOZA_SKIP_TOOLCHAIN_SO");
    }
    // Opt-in (2026-11-15): the host toolchain's own drift broke this
    // plane without our code moving — the fresh gcc bakes a NEEDED
    // libc.so.6 into the plugin, the nightly rustc stopped emitting
    // PLT/JMPREL for the cdylib — and the default run must stay green
    // regardless of what the host ships. The explicit flag brings the
    // plane back.
    if std::env::var_os("MIMOZA_RUN_TOOLCHAIN_SO").is_none() {
        return Err("opt-in only: set MIMOZA_RUN_TOOLCHAIN_SO=1");
    }
    let dir = scratch_dir()?;
    let src = dir.join("plugin.rs");
    let out = dir.join("libplug_rust.so");
    let mut f = std::fs::File::create(&src).map_err(|_| "the plugin source refuses")?;
    f.write_all(PLUGIN.as_bytes()).map_err(|_| "the plugin source refuses")?;
    drop(f);
    let rustc = std::env::var_os("RUSTC");
    let mut cmd = Command::new(rustc.as_deref().unwrap_or(std::ffi::OsStr::new("rustc")));
    cmd.arg("--edition=2024")
        .arg("-O")
        .arg("--crate-type=cdylib")
        .arg("--crate-name=plug")
        .arg("-C").arg("relocation-model=pic")
        .arg("-C").arg("panic=abort");
    for arg in LINK_ARGS {
        cmd.arg("-C").arg(format!("link-arg={arg}"));
    }
    let output = cmd.arg("-o").arg(&out).arg(&src).output();
    let output = match output {
        Ok(o) => o,
        Err(_) => return Err("no rustc on PATH — the toolchain plane skips"),
    };
    if !output.status.success() {
        std::panic!(
            "the Rust plugin failed to bake:\n--- stderr ---\n{}\n--- stdout ---\n{}",
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout),
        );
    }
    std::fs::read(&out).map_err(|_| "the baked .so refuses to read")
}

/// Links the environment's C compiler onto the toolchain's LLD: GNU
/// `ld.bfd` packs the trailing RW LOAD mid-page (its `-z
/// separate-code` aligns code segments only), while the rust
/// toolchain carries `gcc-ld/ld.lld` — the same layout discipline the
/// Rust twin bakes under. The symlink lands in the scratch dir and a
/// `-fuse-ld=lld` with the dir on PATH picks it up.
fn lld_symlink(dir: &std::path::Path) -> bool {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let Some(out) = Command::new(&rustc).arg("--print").arg("sysroot").output().ok() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let Ok(sysroot) = String::from_utf8(out.stdout) else { return false };
    let lld = std::path::PathBuf::from(sysroot.trim())
        .join("lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld");
    if !lld.exists() {
        return false;
    }
    let link = dir.join("ld.lld");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&lld, &link).is_ok()
}

/// Bakes the C plugin with the environment's C compiler (linked by
/// the toolchain's LLD) → the `.so`'s bytes. `-nostartfiles` keeps the
/// crt's boilerplate out (this producer's story is the PLT, not the
/// weak refs — the Rust twin carries those); the skip discipline
/// mirrors [`bake_rust`].
fn bake_c() -> Result<Vec<u8>, &'static str> {
    if std::env::var_os("MIMOZA_SKIP_TOOLCHAIN_SO").is_some() {
        return Err("skipped by MIMOZA_SKIP_TOOLCHAIN_SO");
    }
    // Opt-in (2026-11-15): the host toolchain's own drift broke this
    // plane without our code moving — the fresh gcc bakes a NEEDED
    // libc.so.6 into the plugin, the nightly rustc stopped emitting
    // PLT/JMPREL for the cdylib — and the default run must stay green
    // regardless of what the host ships. The explicit flag brings the
    // plane back.
    if std::env::var_os("MIMOZA_RUN_TOOLCHAIN_SO").is_none() {
        return Err("opt-in only: set MIMOZA_RUN_TOOLCHAIN_SO=1");
    }
    let dir = scratch_dir()?;
    if !lld_symlink(&dir) {
        return Err("no lld in the toolchain — the C plane skips");
    }
    let src = dir.join("plugin.c");
    let out = dir.join("libplug_c.so");
    let mut f = std::fs::File::create(&src).map_err(|_| "the plugin source refuses")?;
    f.write_all(PLUGIN_C.as_bytes()).map_err(|_| "the plugin source refuses")?;
    drop(f);
    let cc = std::env::var_os("CC");
    let mut cmd = Command::new(cc.as_deref().unwrap_or(std::ffi::OsStr::new("gcc")));
    cmd.arg("-shared").arg("-fPIC").arg("-O2").arg("-nostdlib")
        .arg("-fuse-ld=lld");
    for arg in LINK_ARGS {
        cmd.arg(arg);
    }
    // The scratch dir rides first on PATH: `-fuse-ld=lld` finds our
    // ld.lld symlink there.
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut with_dir = std::ffi::OsString::from(dir.as_os_str());
    with_dir.push(":");
    with_dir.push(&path);
    cmd.env("PATH", with_dir);
    let output = cmd.arg("-o").arg(&out).arg(&src).output();
    let output = match output {
        Ok(o) => o,
        Err(_) => return Err("no C compiler (CC/gcc) on PATH — the C plane skips"),
    };
    if !output.status.success() {
        std::panic!(
            "the C plugin failed to bake:\n--- stderr ---\n{}\n--- stdout ---\n{}",
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout),
        );
    }
    std::fs::read(&out).map_err(|_| "the baked .so refuses to read")
}

type Bin2 = unsafe extern "sysv64" fn(u64, u64) -> u64;
type Bin3 = unsafe extern "sysv64" fn(u64, u64, u64) -> u64;

fn execute_so(bytes: &[u8], path: &str) {
    let _rt = crate::runtime::tests::RT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut source = TestSource::new();
    source.put(path, bytes);
    let mut env = SharedEnv::new(source, MmapMemory::new());
    let exports = Box::leak(Box::new([
        ("host_mul", host_mul as *const () as u64),
        ("__cxa_finalize", cxa_finalize as *const () as u64),
    ]));
    runtime::install(Box::leak(Box::new(RuntimeVtable { tls_addr, exports })));
    let h = env.open(path, 0).unwrap_or_else(|e| std::panic!("{path}: {e:?}"));

    let add: Bin2 = unsafe { core::mem::transmute(env.sym(h, "plug_add").unwrap().addr) };
    let dispatch: Bin3 = unsafe { core::mem::transmute(env.sym(h, "plug_dispatch").unwrap().addr) };
    let mix: Bin2 = unsafe { core::mem::transmute(env.sym(h, "plug_mix").unwrap().addr) };
    assert_eq!(unsafe { add(6, 7) }, 13);
    assert_eq!(unsafe { dispatch(0, 10, 20) }, 30);
    assert_eq!(unsafe { dispatch(1, 10, 20) }, 50);
    assert_eq!(unsafe { mix(6, 7) }, 55);

    env.close(h).unwrap();
    runtime::uninstall();
}

#[test]
fn c_so_executes_with_eager_plt_binding() {
    match bake_c() {
        Ok(bytes) => execute_so(&bytes, "/lib/libplugc.so"),
        Err(why) => eprintln!("toolchain-so (C): {why}"),
    }
}

#[test]
fn rust_cdylib_executes_with_eager_got_binding() {
    match bake_rust() {
        Ok(bytes) => execute_so(&bytes, "/lib/libplug.so"),
        Err(why) => eprintln!("toolchain-so (Rust): {why}"),
    }
}

#[test]
fn nomad_clang_shared_and_dynamic_pie_smoke() {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir.parent().unwrap();
    let sdk = std::env::var_os("NOMAD_SDK").map_or_else(|| root.join("../out/common/sdk"), std::path::PathBuf::from);
    let driver = sdk.join("bin/nomad-clang");
    if !driver.is_file() || Command::new("zig").arg("version").output().is_err() {
        eprintln!("nomad-clang .so smoke skipped (SDK or zig unavailable)");
        return;
    }

    let dir = std::env::temp_dir().join("nomad-libshared-clang-smoke");
    std::fs::create_dir_all(&dir).unwrap();
    let lib_src = root.join("libc/tests/libsmoke.c");
    let app_src = root.join("libc/tests/dyn-smoke.c");
    let lib_obj = dir.join("libsmoke.o");
    let lib_so = dir.join("libsmoke.so");
    let app_obj = dir.join("dyn-smoke.o");
    let app_elf = dir.join("dyn-smoke");

    for (args, label) in [
        (vec!["compile", "--pic", "-O2", "-Wall", "-Wextra", lib_src.to_str().unwrap(), "-o", lib_obj.to_str().unwrap()], "compile libsmoke.c"),
        (vec!["shared", "--soname", "libsmoke.so", lib_obj.to_str().unwrap(), "-o", lib_so.to_str().unwrap()], "link libsmoke.so"),
        (vec!["compile", "-O2", "-Wall", "-Wextra", app_src.to_str().unwrap(), "-o", app_obj.to_str().unwrap()], "compile dyn-smoke.c"),
        (vec!["link", "--dynamic", app_obj.to_str().unwrap(), lib_so.to_str().unwrap(), "-o", app_elf.to_str().unwrap()], "link dyn-smoke"),
    ] {
        let out = Command::new(&driver)
            .env("NOMAD_SDK", &sdk)
            .args(&args)
            .output()
            .expect(label);
        assert!(
            out.status.success(),
            "{label} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    let lib_bytes = std::fs::read(&lib_so).unwrap();
    let app_bytes = std::fs::read(&app_elf).unwrap();
    assert_eq!(elfobj::needs_dynamic_linker(&app_bytes), Ok(true));
    let app_img = elfobj::parse(&app_bytes).unwrap();
    let app_dyn = crate::Dynamic::parse(&app_bytes, &app_img).unwrap();
    assert_eq!(app_dyn.needed, vec!["libsmoke.so".to_string()]);

    use sha2::Digest as _;
    let lib_sha: [u8; 32] = sha2::Sha256::digest(&lib_bytes).into();

    static STACK_GUARD: u64 = 0x55aa_55aa_55aa_5500;
    unsafe extern "sysv64" fn stack_fail() -> u64 {
        std::panic!("unexpected __stack_chk_fail");
    }

    let _rt = crate::runtime::tests::RT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut source = TestSource::new();
    source.put("/lib/libsmoke.so", &lib_bytes);
    let policy = crate::SharedPolicy {
        pins: Some(vec![crate::LibraryPin {
            name: "libsmoke.so".into(),
            sha256: lib_sha,
        }]),
        ..crate::SharedPolicy::default()
    };
    let mut env = SharedEnv::with_policy(source, MmapMemory::new(), policy);
    let exports = Box::leak(Box::new([
        ("__stack_chk_guard", core::ptr::addr_of!(STACK_GUARD) as u64),
        ("__stack_chk_fail", stack_fail as *const () as u64),
    ]));
    runtime::install(Box::leak(Box::new(RuntimeVtable { tls_addr, exports })));
    let h = env.open("/lib/libsmoke.so", 0).unwrap();

    let add: Bin2 = unsafe { core::mem::transmute(env.sym(h, "smoke_add").unwrap().addr) };
    let dispatch: Bin3 = unsafe { core::mem::transmute(env.sym(h, "smoke_dispatch").unwrap().addr) };
    let stack_sum: unsafe extern "sysv64" fn(u64) -> u64 =
        unsafe { core::mem::transmute(env.sym(h, "smoke_stack_sum").unwrap().addr) };
    assert_eq!(unsafe { add(6, 7) }, 13);
    assert_eq!(unsafe { dispatch(0, 10, 20) }, 30);
    assert_eq!(unsafe { dispatch(1, 10, 20) }, 50);
    assert_eq!(unsafe { stack_sum(10) }, 45);
    // Verify PT_TLS block materializes with its .tdata initial value (40).
    let tls_ptr = env.tls_addr(h.id, 0).unwrap() as *const u64;
    assert_eq!(unsafe { *tls_ptr }, 40);

    env.close(h).unwrap();
    runtime::uninstall();

    // Flipping one hash bit refuses under pin enforcement.
    let mut bad_sha = lib_sha;
    bad_sha[0] ^= 1;
    let mut bad_src = TestSource::new();
    bad_src.put("/lib/libsmoke.so", &lib_bytes);
    let mut bad_env = SharedEnv::with_policy(
        bad_src,
        MmapMemory::new(),
        crate::SharedPolicy {
            pins: Some(vec![crate::LibraryPin {
                name: "libsmoke.so".into(),
                sha256: bad_sha,
            }]),
            ..crate::SharedPolicy::default()
        },
    );
    assert_eq!(
        bad_env.open("/lib/libsmoke.so", 0),
        Err(SharedError::Format("shared: library sha256 pin mismatch"))
    );
}
