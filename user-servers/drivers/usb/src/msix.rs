//! MSI-X for the xHC: one vector (interrupter 0). The kernel allocates
//! the line and the message (`MSI_ALLOC`); the driver writes the message
//! into the device's MSI-X table and enables the capability.
//!
//! The table must live in BAR0, the only BAR the driver maps. That holds
//! for QEMU's xHC and for the Intel and AMD controllers checked so far.
//! Anything else is refused, and the driver stays on polling.

use nomad::{CapHandle, CapKind, SysResult, abi};

const STATUS: usize = 0x06;
const STATUS_CAPABILITIES: u16 = 1 << 4;
const CAPABILITIES: usize = 0x34;
const CAP_MSIX: u8 = 0x11;
const CAP_WALK_MAX: usize = 48;
const CONTROL_ENABLE: u16 = 1 << 15;
const CONTROL_FUNCTION_MASK: u16 = 1 << 14;
const ENTRY_MASKED: u32 = 1;
/// `CAP_INFO` object type of an IRQ line.
const OBJECT_IRQ: u64 = 0;

/// The MSI-X capability as found in configuration space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Table {
    /// Offset of the capability in configuration space.
    pub capability: usize,
    pub bar: u8,
    pub offset: usize,
    pub entries: usize,
}

/// Walks the capability list of a mapped 4 KiB configuration page.
pub fn find(config: &[u8]) -> Option<Table> {
    let read16 = |at: usize| u16::from_le_bytes([config[at], config[at + 1]]);
    if read16(STATUS) & STATUS_CAPABILITIES == 0 {
        return None;
    }
    let mut at = usize::from(config[CAPABILITIES] & 0xfc);
    for _ in 0..CAP_WALK_MAX {
        if at < 0x40 || at + 8 > 256 {
            return None;
        }
        if config[at] == CAP_MSIX {
            let control = read16(at + 2);
            let table = u32::from_le_bytes(config[at + 4..at + 8].try_into().unwrap());
            return Some(Table {
                capability: at,
                bar: (table & 7) as u8,
                offset: (table & !7) as usize,
                entries: usize::from(control & 0x7ff) + 1,
            });
        }
        at = usize::from(config[at + 1] & 0xfc);
    }
    None
}

/// Arms entry 0 and enables MSI-X. Returns the line capability (owned).
///
/// # Safety
/// `config_va` maps the function's configuration page and `bar_va` its
/// BAR0 of `bar_len` bytes, both writable and uncached.
pub unsafe fn arm(config_va: usize, bar_va: usize, bar_len: usize, device: CapHandle) -> Result<CapHandle, &'static str> {
    // SAFETY: the caller maps the configuration page.
    let config = unsafe { core::slice::from_raw_parts(config_va as *const u8, 4096) };
    let table = find(config).ok_or("no MSI-X capability")?;
    if table.bar != 0 || table.offset + 16 > bar_len {
        return Err("MSI-X table outside BAR0");
    }
    let (result, data) = nomad::dma::msi_alloc(device, CapKind::Ref, abi::MSI_CPU_DEFAULT);
    let SysResult::Ok(address) = result else {
        return Err("MSI_ALLOC refused");
    };
    let line = discover_line().ok_or("MSI line capability not found")?;

    let entry = (bar_va + table.offset) as *mut u32;
    let control = (config_va + table.capability + 2) as *mut u16;
    // SAFETY: entry 0 of the device's MSI-X table and the capability's
    // message control word, both inside the caller's mappings.
    unsafe {
        entry.add(3).write_volatile(ENTRY_MASKED);
        entry.write_volatile(address as u32);
        entry.add(1).write_volatile((address as u64 >> 32) as u32);
        entry.add(2).write_volatile(data as u32);
        let value = control.read_volatile();
        control.write_volatile((value | CONTROL_ENABLE) & !CONTROL_FUNCTION_MASK);
        entry.add(3).write_volatile(0);
    }
    Ok(line)
}

/// `MSI_ALLOC` returns the message, not the handle; the line lands as
/// the only owned IRQ capability in the table (the driver holds no
/// other). drv-net finds its vectors the same way.
fn discover_line() -> Option<CapHandle> {
    let mut info = [0u8; 32];
    (0..64).map(CapHandle).find(|&handle| {
        matches!(nomad::cap::cap_info(handle, CapKind::Owned, info.as_mut_ptr() as usize, info.len()),
            SysResult::Ok(_))
            && nomad::cap::parse_cap_info(&info).object_type == OBJECT_IRQ
    })
}
