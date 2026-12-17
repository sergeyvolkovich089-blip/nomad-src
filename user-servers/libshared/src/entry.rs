//! Startup data shared by the process spawner and the in-process linker.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, Ordering};

use nomad::caps::Cap;
use nomad::session::ClientSession;
use nomad::tranche::{self, Entry, Tranche};
use nomad::{CapHandle, CapKind, Rights, SysResult};

use crate::{
    FsSharedSource, LibraryPin, RealFs, RealKernel, SharedEnv, SharedError, SharedPolicy,
    SysSharedMemory, runtime,
};

/// Temporary read-only view of the main executable's raw ELF.
pub const START_IMAGE_VA: u64 = 0x0000_4000_8000_0000;
const START_IMAGE_LIMIT: u64 = 4 * 1024 * 1024;
/// The executable's variant-II region, immediately above the library TLS arena.
pub const START_TLS_VA: u64 = 0x0000_0002_0200_0000;
pub const START_TLS_FLOOR: u64 = START_TLS_VA - 16 * 1024 * 1024;
const FILL_SCRATCH_VA: u64 = 0x0000_4000_0000_2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartupPackage {
    pub fs: u64,
    pub pool: u64,
    pub aspace: u64,
    pub image_len: u64,
    pub bias: u64,
    pub image_pages: u64,
}

impl StartupPackage {
    pub fn from_tranche(tranche: &Tranche<'_>) -> Result<Option<Self>, SharedError> {
        let Some(start) = tranche.first(tranche::ROLE_STARTUP_LINK) else {
            return Ok(None);
        };
        let pool = tranche
            .first(tranche::ROLE_POOL)
            .ok_or(SharedError::Resources)?
            .handle;
        let aspace = tranche
            .first(tranche::ROLE_SELF_AS)
            .ok_or(SharedError::Resources)?
            .handle;
        if !valid_cap(start.handle)
            || !valid_cap(pool)
            || !valid_cap(aspace)
            || !(1..=START_IMAGE_LIMIT).contains(&start.badge)
            || !(start.badge.div_ceil(4096)..=START_IMAGE_LIMIT / 4096)
                .contains(&(start.aux & 0xfff))
        {
            return Err(SharedError::Format("shared: malformed startup package"));
        }
        Ok(Some(Self {
            fs: start.handle,
            pool,
            aspace,
            image_len: start.badge,
            bias: start.aux & !0xfff,
            image_pages: start.aux & 0xfff,
        }))
    }
}

fn valid_cap(cap: u64) -> bool {
    cap != 0 && cap != nomad::wire::VOID_CAP
}

fn fs_call(session: &mut ClientSession, op: u64, handle: u64, arg: u64) -> Result<fs::Reply, SharedError> {
    let mut msg = nomad::MsgRegs::ZEROED;
    msg.r[1] = op;
    msg.r[2] = 1;
    msg.r[3] = handle;
    msg.r[4] = arg;
    let void = CapHandle(nomad::wire::VOID_CAP as usize);
    let mut caps = [void; 4];
    let status = session
        .call(&mut msg, &[void; 4], &mut caps)
        .map_err(|_| SharedError::Io)?;
    let reply = fs::Reply::decode(
        &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
        &caps.map(|c| c.0 as u64),
    );
    if status != 0 || reply.tag != 1 || reply.status != fs::FS_OK {
        if valid_cap(reply.window_cap) {
            let _ = nomad::cap::cap_destroy(CapHandle(reply.window_cap as usize));
        }
        return Err(SharedError::Io);
    }
    Ok(reply)
}

fn checked(result: SysResult) -> Result<usize, SharedError> {
    match result {
        SysResult::Ok(value) => Ok(value),
        SysResult::Err(_) => Err(SharedError::Resources),
    }
}

/// Convey a verified snapshot of the executable and a fresh scoped FS door to a child.
///
/// # Safety
/// `scratch` must be free in the caller's address space and reserved for this operation.
pub unsafe fn prepare(
    session: &mut ClientSession,
    file: u64,
    child: CapHandle,
    own: Cap,
    scratch: usize,
    bytes: &[u8],
    bias: u64,
    posix_root: bool,
) -> Result<Entry, SharedError> {
    let len = bytes.len() as u64;
    if !(1..=START_IMAGE_LIMIT).contains(&len) {
        return Err(SharedError::Bounds);
    }
    let snapshot = fs_call(session, fs::FS_OP_IMAGE_WINDOW, file, 0)?;
    if !valid_cap(snapshot.window_cap) {
        return Err(SharedError::Io);
    }
    let cap = CapHandle(snapshot.window_cap as usize);
    let result = (|| {
        let pages = if snapshot.result1 == 0 {
            len.div_ceil(4096)
        } else {
            snapshot.result1
        };
        if snapshot.result0 != len
            || !(len.div_ceil(4096)..=START_IMAGE_LIMIT / 4096).contains(&pages)
        {
            return Err(SharedError::Io);
        }
        let info =
            crate::transport::frame_info(snapshot.window_cap).map_err(|_| SharedError::Io)?;
        if crate::transport::frame_pages(&info) != pages
            || info.rights_kind & Rights::WRITE.bits() as u64 != 0
        {
            return Err(SharedError::Io);
        }
        checked(nomad::mem::mem_map(
            cap,
            CapKind::Ref,
            own.handle(),
            own.kind(),
            scratch,
            Rights::READ,
        ))?;
        let mapped = unsafe { core::slice::from_raw_parts(scratch as *const u8, bytes.len()) };
        let same = mapped == bytes;
        checked(nomad::mem::mem_unmap_kind(
            own.handle(),
            own.kind(),
            scratch,
            pages as usize * 4096,
        ))?;
        if !same {
            return Err(SharedError::Io);
        }
        checked(nomad::mem::mem_map(
            cap,
            CapKind::Ref,
            child,
            CapKind::Owned,
            START_IMAGE_VA as usize,
            Rights::READ,
        ))?;
        // Store the exact mapped length separately from the file length.
        Ok(pages)
    })();
    let _ = nomad::cap::cap_destroy(cap);
    let pages = result?;
    let flags = if posix_root { fs::FS_CLONE_POSIX } else { 0 };
    let child_fs = fs_call(session, fs::FS_OP_CLONE_READ_SESSION, 0, flags)?.window_cap;
    if !valid_cap(child_fs) {
        return Err(SharedError::Io);
    }
    let door = CapHandle(child_fs as usize);
    let handle = checked(nomad::cap::cap_mint_into(
        child,
        CapKind::Owned,
        door,
        CapKind::Ref,
        Rights::WRITE,
        0,
    ));
    let _ = nomad::cap::cap_destroy(door);
    Ok(Entry {
        kind: tranche::ROLE_STARTUP_LINK,
        handle: handle? as u64,
        badge: len,
        // A PIE bias is page aligned. Bits below it carry pages (max 1024).
        aux: bias | pages,
    })
}

struct StartupTls {
    tp: u64,
    modules: Vec<(u64, u64, u64)>,
}

static STARTUP_TLS: AtomicPtr<StartupTls> = AtomicPtr::new(core::ptr::null_mut());

unsafe extern "sysv64" fn tls_address(module: u64, offset: u64) -> u64 {
    let Some(layout) = (unsafe { STARTUP_TLS.load(Ordering::Acquire).as_ref() }) else {
        return 0;
    };
    #[cfg(target_arch = "x86_64")]
    let tp: u64;
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, fs:[0]", out(reg) tp, options(readonly, nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "x86_64"))]
    let tp = 0;
    if tp != layout.tp {
        return 0;
    }
    layout
        .modules
        .iter()
        .find(|&&(id, _, size)| id == module && offset < size)
        .map_or(0, |&(_, base, _)| base + offset)
}

const PIN_MAGIC: [u8; 4] = *b"LPIN";
const PIN_HEADER: usize = 16;
const PIN_RECORD: usize = 64;
const PIN_NAME_MAX: usize = 31;
pub const LIB_PINS_MAX: usize = (4096 - PIN_HEADER) / PIN_RECORD;

/// Encode `(name, sha256)` library pins into a 4 KiB page for `ROLE_LIB_PINS`.
pub fn encode_lib_pins(out: &mut [u8; 4096], pins: &[(&[u8], &[u8; 32])]) -> Option<usize> {
    if pins.len() > LIB_PINS_MAX {
        return None;
    }
    out.fill(0);
    out[0..4].copy_from_slice(&PIN_MAGIC);
    out[4..8].copy_from_slice(&(pins.len() as u32).to_le_bytes());
    for (i, &(name, sha)) in pins.iter().enumerate() {
        if name.is_empty() || name.len() > PIN_NAME_MAX || name.contains(&b'/') {
            return None;
        }
        let s = core::str::from_utf8(name).ok()?;
        if s == "." || s == ".." {
            return None;
        }
        let off = PIN_HEADER + i * PIN_RECORD;
        out[off] = name.len() as u8;
        out[off + 1..off + 1 + name.len()].copy_from_slice(name);
        out[off + 32..off + 64].copy_from_slice(sha);
    }
    Some(PIN_HEADER + pins.len() * PIN_RECORD)
}

/// Decode manifest library pins from a read-only `ROLE_LIB_PINS` page.
pub fn decode_lib_pins(page: &[u8]) -> Result<Vec<LibraryPin>, SharedError> {
    if page.len() < PIN_HEADER || page.len() > 4096 || page[0..4] != PIN_MAGIC {
        return Err(SharedError::Format("shared: malformed lib pins page"));
    }
    let count = u32::from_le_bytes([page[4], page[5], page[6], page[7]]) as usize;
    let needed = PIN_HEADER.saturating_add(count.saturating_mul(PIN_RECORD));
    if count > LIB_PINS_MAX || needed > page.len() {
        return Err(SharedError::Format("shared: malformed lib pins table"));
    }
    let mut pins = Vec::with_capacity(count);
    for i in 0..count {
        let off = PIN_HEADER + i * PIN_RECORD;
        let len = page[off] as usize;
        if len == 0 || len > PIN_NAME_MAX {
            return Err(SharedError::Format("shared: malformed lib pin name"));
        }
        let Ok(name) = core::str::from_utf8(&page[off + 1..off + 1 + len]) else {
            return Err(SharedError::Format("shared: invalid lib pin utf8"));
        };
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(SharedError::Format("shared: invalid lib pin name"));
        }
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&page[off + 32..off + 64]);
        pins.push(LibraryPin {
            name: String::from(name),
            sha256,
        });
    }
    Ok(pins)
}

/// Complete dynamic startup before constructors and main. Static images are a no-op.
///
/// # Safety
/// The tranche and the mappings it describes must come from the process spawner.
pub unsafe fn link(
    tranche: &Tranche<'_>,
    exports: &'static [(&'static str, u64)],
) -> Result<(), SharedError> {
    let Some(pkg) = StartupPackage::from_tranche(tranche)? else {
        return Ok(());
    };
    let pins = if let Some(entry) = tranche.first(tranche::ROLE_LIB_PINS) {
        if entry.handle != 0
            || !(16..=4096).contains(&entry.badge)
            || entry.aux == 0
            || entry.aux & 0xfff != 0
        {
            return Err(SharedError::Format("shared: malformed lib pins entry"));
        }
        let page = unsafe { core::slice::from_raw_parts(entry.aux as *const u8, entry.badge as usize) };
        Some(decode_lib_pins(page)?)
    } else {
        None
    };
    let tls = tranche
        .first(tranche::ROLE_TLS)
        .and_then(|entry| nomad::tls::from_entry(&entry))
        .ok_or(SharedError::Format("shared: missing startup TLS template"))?;
    tls.validate()
        .map_err(|_| SharedError::Format("shared: invalid startup TLS template"))?;
    let main_tls = Some(START_TLS_VA + nomad::tls::template_offset(&tls));
    let tp = START_TLS_VA + tls.tp_offset();
    let linker = Box::leak(Box::new(runtime::RuntimeVtable {
        tls_addr: tls_address,
        exports,
    }));
    runtime::install(linker);
    let mut env = SharedEnv::with_policy(
        FsSharedSource::new(
            RealFs::new(pkg.pool, pkg.aspace),
            RealKernel::new(pkg.pool, pkg.aspace),
            pkg.fs,
        ),
        SysSharedMemory::new(RealKernel::new(pkg.pool, pkg.aspace), FILL_SCRATCH_VA),
        SharedPolicy {
            tls_floor: START_TLS_FLOOR,
            tls_ceiling: START_TLS_VA,
            tls_from_top: true,
            thread_pointer: tp,
            pins,
            ..SharedPolicy::default()
        },
    );
    let bytes =
        unsafe { core::slice::from_raw_parts(START_IMAGE_VA as *const u8, pkg.image_len as usize) };
    let result = unsafe { env.link_main(bytes, pkg.bias, main_tls) };
    if result.is_ok() {
        let tls = Box::new(StartupTls {
            tp,
            modules: env.tls_layout(),
        });
        STARTUP_TLS.store(Box::into_raw(tls), Ordering::Release);
    } else {
        runtime::uninstall();
    }
    // Drops FS windows and disconnects the startup session. The placement
    // records do not own shared FS frames, and the process keeps its mappings.
    drop(env);
    let own = Cap::from_word(pkg.aspace);
    let _ = nomad::cap::cap_destroy(CapHandle(pkg.fs as usize));
    let _ = nomad::mem::mem_unmap_kind(
        own.handle(),
        own.kind(),
        START_IMAGE_VA as usize,
        pkg.image_pages as usize * 4096,
    );
    result
}

#[cfg(test)]
mod tests {
    use super::{decode_lib_pins, encode_lib_pins};

    #[test]
    fn lib_pins_roundtrip_and_rejects_malformed() {
        let mut page = [0u8; 4096];
        let sha_a = [0x11u8; 32];
        let sha_b = [0x22u8; 32];
        let len = encode_lib_pins(&mut page, &[(b"liba.so", &sha_a), (b"libb.so", &sha_b)]).unwrap();
        let decoded = decode_lib_pins(&page[..len]).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].name, "liba.so");
        assert_eq!(decoded[0].sha256, sha_a);
        assert_eq!(decoded[1].name, "libb.so");
        assert_eq!(decoded[1].sha256, sha_b);

        assert!(encode_lib_pins(&mut page, &[(b"bad/path.so", &sha_a)]).is_none());
        assert!(encode_lib_pins(&mut page, &[(b"", &sha_a)]).is_none());
        page[0] = b'X';
        assert!(decode_lib_pins(&page[..len]).is_err());
    }
}
