//! Eager copies of loader-managed private memory for a suspended process.

use alloc::vec::Vec;
use system_types::anon::AnonOwner;
use system_types::capability::Rights;
use system_types::kobject::{AddressSpaceKObj, MemoryPoolKObj};
use system_types::reserve::{Reserve, ReserveMap};
use system_types::task::Process;
use system_types::task_group::TG_QUOTA_MEM;
use system_types::traits::arch::Arch;
use system_types::traits::vm::{MapError, MemoryFlags, PageSize, PhysicalAddress, VirtualAddress, VirtualMemory};

use crate::abi::CapKind;
use crate::dispatch::{Syscall, SyscallCtx};
use crate::mem::BREATH_PAGES;
use crate::syserr::SysError;
use task_manager::ReadyQueueOps;

const PAGE: usize = PageSize::Kb4.bytes();
// Bound the time spent holding a process lock and the kernel's scratch metadata.
const MAX_PAGES: usize = 16 * 1024;

impl<A: Arch> Syscall<'_, A> {
    pub(crate) fn as_snapshot(
        &self, ctx: &SyscallCtx<'_>, args: &[usize; 6], selected: bool, queue: &mut impl ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let [src, dst, pool, kind, start, end] = *args;
        if !start.is_multiple_of(PAGE) || !end.is_multiple_of(PAGE)
            || if selected { end <= start } else { end != 0 }
        {
            return Err(SysError::BadArgument);
        }
        let skip = if selected { 0 } else { start };
        let kind = CapKind::from_arg(kind).ok_or(SysError::BadArgument)?;
        // Only a loader holding both AS ownership caps can copy from
        // another process. In particular the child's own MAP reference
        // and a server's MAP reference for IPC windows confer no access.
        let src_obj = self.resolve_cap_object::<AddressSpaceKObj>(ctx, src, CapKind::Owned, Rights::CAPS)?;
        let dst_obj = self.resolve_cap_object::<AddressSpaceKObj>(ctx, dst, CapKind::Owned, Rights::CAPS)?;
        let src = self.spaces.owner_of(src_obj).ok_or(SysError::BadCapHandle(args[0]))?;
        let dst = self.spaces.owner_of(dst_obj).ok_or(SysError::BadCapHandle(args[1]))?;
        if src == dst || dst == ctx.proc {
            return Err(SysError::BadArgument);
        }
        let pool = self.resolve_cap_object::<MemoryPoolKObj>(ctx, pool, kind, Rights::ALLOC)?;
        let who = AnonOwner { pool, group: self.procs.with_process_ref(dst, |p| p.group())? };
        let pool_serial = self.pools.serial(pool).ok_or(SysError::BadCapHandle(args[2]))?;
        let runs = if selected {
            self.unmap.snapshot_runs(src_obj, start, end)
        } else {
            self.procs.with_process_ref(src, |p| {
                let mut runs = Vec::new();
                runs.try_reserve_exact(p.anon().extents()).map_err(|_| MapError::OutOfMemory)?;
                runs.extend(p.anon().pieces_iter(0, usize::MAX)
                    .map(|piece| (piece.va, piece.va + piece.len, 0)));
                Ok::<_, MapError>(runs)
            })??
        };
        let pages = runs.iter().try_fold(0usize, |total, (lo, hi, _)| {
            total.checked_add((hi - lo) / PAGE)
        }).filter(|pages| *pages <= MAX_PAGES).ok_or(SysError::Map(MapError::OutOfMemory))?;
        if pages == 0 && selected {
            return Ok(0);
        }
        let mut copied = Vec::new();
        let mut layout: Vec<(usize, Rights)> = Vec::new();
        copied.try_reserve_exact(pages).map_err(|_| SysError::Map(MapError::OutOfMemory))?;
        layout.try_reserve_exact(pages).map_err(|_| SysError::Map(MapError::OutOfMemory))?;
        self.pools.charge_pages(pool, pages).map_err(SysError::Pool)?;
        if let (Some(group), Some(groups)) = (who.group, self.groups)
            && let Err(e) = groups.charge(group, TG_QUOTA_MEM, pages as u64)
        {
            self.pools.refund_pages(pool, pages);
            return Err(SysError::TaskGroup(e));
        }

        let result = (|| {
            // The loader parks the caller in its synchronous request. A
            // second thread could still modify pages through its PTEs.
            let parked = |p: &Process<A>| {
                p.tasks_alive() <= 1 && (selected || p.anon().bytes() / PAGE == pages)
            };
            let reservations = self.procs.with_process_ref(src, |p| {
                if !parked(p) {
                    return Err(SysError::Unavailable);
                }
                let mut reservations = ReserveMap::new();
                if !selected {
                    for piece in p.reserves().pieces_iter(0, usize::MAX) {
                        if skip != 0 && (piece.va..piece.va + piece.len).contains(&skip) {
                            return Err(SysError::BadArgument);
                        }
                        let reserve = Reserve { owner: who, pool_serial, rights: piece.reserve.rights };
                        if !reservations.insert(piece.va, piece.len, reserve)? {
                            return Err(SysError::BadArgument);
                        }
                    }
                }
                Ok(reservations)
            })??;
            for &(lo, hi, source_frame) in &runs {
                let ram = if selected {
                    let (start, end) = self.frames.snapshot_ram(source_frame)
                        .ok_or(SysError::Map(MapError::PermissionDenied))?;
                    Some(start..end)
                } else {
                    None
                };
                // One copy of a run at a time: between two of them others
                // get the source's lock and this CPU its interrupts.
                for from in (lo..hi).step_by(BREATH_PAGES * PAGE) {
                    let to = hi.min(from + BREATH_PAGES * PAGE);
                    self.procs.with_process_ref(src, |p| {
                        if !parked(p) {
                            return Err(SysError::Unavailable);
                        }
                        if !selected && !p.anon_covers(from, to - from) {
                            return Err(SysError::Map(MapError::NotMapped));
                        }
                        for va in (from..to).step_by(PAGE) {
                            if skip != 0 && va == skip {
                                continue;
                            }
                            let (phys, flags) = p.vm().translate(VirtualAddress::new(va))
                                .ok_or(SysError::Map(MapError::NotMapped))?;
                            if let Some(ram) = &ram {
                                let forbidden = MemoryFlags::NO_CACHE | MemoryFlags::WRITE_COMBINE | MemoryFlags::SUPERVISOR;
                                if flags.intersects(forbidden) || !ram.contains(&phys.as_usize())
                                    || !self.unmap.snapshot_frame_is(src_obj, va, source_frame)
                                {
                                    return Err(SysError::Map(MapError::PermissionDenied));
                                }
                            }
                            let mut rights = Rights::READ;
                            if flags.allows_write() {
                                rights = rights.union(Rights::WRITE);
                            }
                            if flags.allows_exec() {
                                rights = rights.union(Rights::EXEC);
                            }
                            // Overwritten whole right here; nobody sees it
                            // before that, and a failed copy goes back.
                            let frame = self.pages.alloc_to_overwrite(0).map_err(SysError::Map)?;
                            copied.push((frame, who));
                            // SAFETY: anon accounting holds allocator-owned RAM
                            // live under the source lock. This frame is unpublished.
                            unsafe { A::copy_anon_page(phys, frame) }.map_err(SysError::Map)?;
                            layout.push((va, rights));
                        }
                        Ok(())
                    })??;
                    queue.breathe();
                }
            }

            self.procs.with_process(dst, |p| {
                if p.tasks_alive() != 0
                    || (!selected && (p.anon().bytes() != 0 || !p.reserves().is_empty()))
                {
                    return Err(SysError::BadArgument);
                }
                for (index, &(va, rights)) in layout.iter().enumerate() {
                    let phys = copied[index].0;
                    if let Err(error) = p.map_anon(VirtualAddress::new(va), &[phys], rights, who) {
                        let mut freed = Vec::<(PhysicalAddress, AnonOwner)>::new();
                        for &(mapped, _) in &layout[..index] {
                            freed.clear();
                            p.unmap_user_collect(VirtualAddress::new(mapped), PAGE, &mut freed)
                                .expect("snapshot mapped an anonymous 4 KiB leaf under this lock");
                        }
                        return Err(SysError::Map(error));
                    }
                }
                if !selected {
                    p.install_snapshot_reservations(reservations);
                }
                Ok(copied.len())
            })?
        })();

        let unused = pages - copied.len();
        if unused != 0 {
            self.pools.refund_pages(pool, unused);
            if let (Some(group), Some(groups)) = (who.group, self.groups) {
                groups.refund(group, TG_QUOTA_MEM, unused as u64);
            }
        }
        if result.is_err() && !copied.is_empty() {
            let fence = crate::flush_barrier();
            self.release_anon(&copied, fence);
        }
        result
    }
}
