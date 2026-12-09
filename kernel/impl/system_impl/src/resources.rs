//! Runtime resource registration by the boot root-group holder.
use crate::abi::{self, CapKind};
use crate::cap::resolve_in_process;
use crate::dispatch::{Syscall, SyscallCtx};
use crate::syserr::SysError;
use alloc::vec::Vec;
use ksync::Mutex;
use system_types::boot::*;
use system_types::capability::{CapabilityData, KernelObjectIndex, Rights, encode_object_id};
use system_types::frames::CacheAttr;
use system_types::kobject::{FrameRangeKObj, IOPortKObj, IRQKObj, TaskGroupKObj};
use system_types::task::{ProcessId, cap_handle_index, cap_handle_type};
use system_types::traits::arch::Arch;
use system_types::traits::vm::PhysicalAddress;

struct Claim {
    owner: ProcessId,
    key: [u64; 4],
    object: usize,
    handle: usize,
}

pub struct ResourceClaims {
    entries: Mutex<Vec<Claim>>,
}

impl ResourceClaims {
    pub const fn new() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
        }
    }
}

fn validate_mmio(base: u64, len: u64, flags: u64, regions: &[MemoryRegion]) -> bool {
    let Some(end) = base.checked_add(len) else {
        return false;
    };
    let rw = RES_R | RES_W;
    len != 0
        && base % 4096 == 0
        && len % 4096 == 0
        && end <= 1u64 << 52
        && flags & !RES_CACHE_MASK == rw
        && matches!(flags & RES_CACHE_MASK, RES_CACHE_UC | RES_CACHE_WC)
        && !regions.iter().any(|region| {
            let limit = region
                .pages
                .checked_mul(4096)
                .and_then(|bytes| region.base.checked_add(bytes));
            region.kind != REGION_MMIO
                && limit.is_none_or(|limit| base < limit && region.base < end)
        })
}

impl<'a, A: Arch> Syscall<'a, A> {
    /// Returns an owned cap. Exact retries return the same live cap.
    pub(crate) fn resource_claim(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        // No object lock: the claims table's own mutex serializes claims.
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let authority = self.procs.with_process_ref(ctx.proc, |process| {
            resolve_in_process::<A, TaskGroupKObj>(process, args[0], kind, Rights::WRITE)
        })??;
        let root = self
            .boot_caps
            .ok_or(SysError::Unavailable)?
            .entries
            .iter()
            .find(|entry| entry.key == [abi::BOOT_CAP_ROOT_GROUP, 0, 0, 0])
            .ok_or(SysError::Unavailable)?
            .object_id;
        if authority != root {
            return Err(SysError::BadArgument);
        }
        let (claims, regions) = self.resource_claims.ok_or(SysError::Unavailable)?;
        let key = [
            args[2] as u64,
            args[3] as u64,
            args[4] as u64,
            args[5] as u64,
        ];
        let [resource, base, len, flags] = key;
        match resource {
            RES_MMIO if validate_mmio(base, len, flags, regions) => {}
            RES_IOPORT
                if flags == RES_R | RES_W && len != 0 && base < 65536 && len <= 65536 - base => {}
            RES_IRQ
                if len == 1
                    && flags == 0
                    && base < self.irq_route.ok_or(SysError::Unavailable)?.lines() as u64 => {}
            _ => return Err(SysError::BadArgument),
        }
        let mut entries = claims.entries.lock();
        let previous = entries.iter().position(|entry| entry.key == key);
        if let Some(index) = previous {
            let entry = &entries[index];
            if entry.owner != ctx.proc {
                return Err(SysError::BadArgument);
            }
            let live = self.procs.with_process_ref(ctx.proc, |process| {
                process
                    .owned_cap_raw(
                        cap_handle_type(entry.handle),
                        cap_handle_index(entry.handle),
                    )
                    .is_some_and(|(object, _)| object == entry.object)
            })?;
            if live {
                return Ok(entry.handle);
            }
        }
        if resource == RES_MMIO {
            let incompatible = entries.iter().any(|entry| {
                entry.key[0] == RES_MMIO
                    && base < entry.key[1] + entry.key[2]
                    && entry.key[1] < base + len
                    && flags & RES_CACHE_MASK != entry.key[3] & RES_CACHE_MASK
            });
            let boot_incompatible = self.boot.is_some_and(|table| {
                table.iter().any(|entry| {
                    matches!(entry.kind, RES_MMIO | RES_FB)
                        && base < entry.phys.saturating_add(entry.len)
                        && entry.phys < base + len
                        && flags & RES_CACHE_MASK != entry.flags & RES_CACHE_MASK
                })
            });
            if incompatible || boot_incompatible {
                return Err(SysError::BadArgument);
            }
        }
        let fresh = previous.is_none() && resource == RES_MMIO;
        let object = match previous {
            Some(index) => entries[index].object,
            None => match resource {
                RES_MMIO => self.frames.seed_mmio(
                    PhysicalAddress::new(base as usize),
                    len as usize / 4096,
                    CacheAttr::from_desc(flags),
                )?,
                RES_IOPORT => {
                    encode_object_id(IOPortKObj::OBJID, ((len as usize) << 16) | base as usize)
                }
                RES_IRQ => task_manager::notification::NotificationTable::<A>::irq_object_id(
                    system_types::traits::irq::IrqId::new(base as u32),
                ),
                _ => unreachable!(),
            },
        };
        let inserted = self.procs.with_process(ctx.proc, |process| {
            let data = CapabilityData::new(object);
            match resource {
                RES_MMIO => process
                    .insert_owned::<FrameRangeKObj>(data)
                    .map(|id| id.handle()),
                RES_IOPORT => process
                    .insert_owned::<IOPortKObj>(data)
                    .map(|id| id.handle()),
                RES_IRQ => process.insert_owned::<IRQKObj>(data).map(|id| id.handle()),
                _ => unreachable!(),
            }
        });
        let handle = match inserted {
            Ok(Ok(handle)) => handle,
            result => {
                if fresh {
                    let _ = self.frames.discard_seed(object);
                }
                return match result {
                    Ok(Err(error)) => Err(error.into()),
                    Err(error) => Err(error.into()),
                    _ => unreachable!(),
                };
            }
        };
        let entry = Claim {
            owner: ctx.proc,
            key,
            object,
            handle,
        };
        match previous {
            Some(index) => entries[index] = entry,
            None => entries.push(entry),
        }
        Ok(handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmio_claims_exclude_ram_and_reserved_memory() {
        let regions = [
            MemoryRegion { base: 0x1000, pages: 2, kind: REGION_USABLE },
            MemoryRegion { base: 0x9000, pages: 1, kind: REGION_RESERVED },
            MemoryRegion { base: 0xf000, pages: 2, kind: REGION_MMIO },
        ];
        let flags = RES_R | RES_W | RES_CACHE_UC;
        assert!(!validate_mmio(0x1000, 0x1000, flags, &regions));
        assert!(!validate_mmio(0x8000, 0x2000, flags, &regions));
        assert!(validate_mmio(0xf000, 0x2000, flags, &regions));
        assert!(!validate_mmio(0xf001, 0x1000, flags, &regions));
        assert!(!validate_mmio((1u64 << 52) - 0x1000, 0x2000, flags, &regions));
        assert!(!validate_mmio(0xf000, 0x1000, RES_R | RES_W, &regions));
    }
}
