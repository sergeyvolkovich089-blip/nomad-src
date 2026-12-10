    /// Page-table frames this VM took from the pool (diagnostics, tests).
    pub fn table_frames(&self) -> usize {
        self.tables.len()
    }

    /// Links the table under entry `i` of `table`, taking a frame from
    /// `fresh` when there is none yet. Returns the child table.
    ///
    /// # Safety
    /// `table` is a live table of this VM; `fresh` holds zeroed frames.
    unsafe fn descend(&mut self, table: usize, i: usize, fresh: &mut Vec<usize>) -> usize {
        // SAFETY: caller's contract.
        let e = unsafe { get(table, i) };
        if e & E_PRESENT != 0 {
            return (e & ADDR_4K) as usize;
        }
        let frame = fresh.pop().expect("map: the count pass undercounted tables");
        // SAFETY: as above; the frame is zeroed and ours.
        unsafe { set(table, i, frame as u64 | PARENT_FLAGS.bits()) };
        self.tables.push(PhysicalAddress::new(frame));
        frame
    }

    /// The PD for `va`, built from `fresh` where missing.
    ///
    /// # Safety
    /// As [`Self::descend`]; no 1 GiB leaf on the path (checked first).
    unsafe fn pd_for(&mut self, va: usize, fresh: &mut Vec<usize>) -> usize {
        // SAFETY: caller's contract.
        unsafe {
            let pdpt = self.descend(self.root, ix(va, 0), fresh);
            self.descend(pdpt, ix(va, 1), fresh)
        }
    }

    /// Maps `[virt, virt + len)` onto `phys..` with leaf attributes
    /// `pte` (a 4 KiB leaf's bits). Where the VA, the frame and the
    /// length line up on 2 MiB and the PD slot is empty, one 2 MiB leaf
    /// goes in place of a page table; elsewhere 4 KiB leaves.
    ///
    /// Three passes, so a failure changes nothing: check every target
    /// is free and count the tables to make; take that many frames
    /// (out of memory: hand them back, never linked); write.
    fn map_range(&mut self, virt: usize, phys: usize, len: usize, pte: u64, large: bool) -> Result<MapStats, MapError> {
        let end = virt + len;
        let eligible = |va: usize, next: usize| {
            large && va.is_multiple_of(LARGE) && next - va == LARGE && (phys + (va - virt)).is_multiple_of(LARGE)
        };
        // Pass 1: everything free, tables counted.
        let mut need = 0usize;
        let (mut last_pdpt, mut last_pd) = (usize::MAX, usize::MAX);
        let mut va = virt;
        while va < end {
            let next = chunk_end(va, end);
            // SAFETY: root is live; va < USER_VA_LIMIT (checked by `map`).
            match unsafe { chunk_at(self.root, va) } {
                Chunk::Giant => return Err(MapError::AlreadyMapped),
                Chunk::NoPd { pdpt_missing } => {
                    if pdpt_missing && last_pdpt != va >> 39 {
                        last_pdpt = va >> 39;
                        need += 1;
                    }
                    if last_pd != va >> 30 {
                        last_pd = va >> 30;
                        need += 1;
                    }
                    if !eligible(va, next) {
                        need += 1;
                    }
                }
                Chunk::Pd { pde, .. } if pde & E_PRESENT == 0 => {
                    if !eligible(va, next) {
                        need += 1;
                    }
                }
                Chunk::Pd { pde, .. } if pde & E_HUGE != 0 => return Err(MapError::AlreadyMapped),
                Chunk::Pd { pde, .. } => {
                    let pt = (pde & ADDR_4K) as usize;
                    for a in (va..next).step_by(SMALL) {
                        // SAFETY: the PT is live.
                        if unsafe { get(pt, ix(a, 3)) } != 0 {
                            return Err(MapError::AlreadyMapped);
                        }
                    }
                }
            }
            va = next;
        }
        // Pass 2: the frames, and room to account them.
        self.tables.try_reserve(need).map_err(|_| MapError::OutOfMemory)?;
        let mut fresh = take_frames(need)?;
        // Pass 3: write. Nothing here can fail.
        let mut stats = MapStats { tables: need, ..MapStats::default() };
        let mut va = virt;
        while va < end {
            let next = chunk_end(va, end);
            let pa = phys + (va - virt);
            // SAFETY: pass 1 saw no 1 GiB leaf; the tables are ours.
            unsafe {
                let pd = self.pd_for(va, &mut fresh);
                let i2 = ix(va, 2);
                if eligible(va, next) && get(pd, i2) & E_PRESENT == 0 {
                    set(pd, i2, pa as u64 | large_attrs(pte));
                    stats.large += 1;
                } else {
                    let pt = self.descend(pd, i2, &mut fresh);
                    let mut a = va;
                    while a < next {
                        set(pt, ix(a, 3), (pa + (a - va)) as u64 | pte);
                        a += SMALL;
                    }
                    stats.small += (next - va) / SMALL;
                }
            }
            va = next;
        }
        debug_assert!(fresh.is_empty(), "map: the count pass overcounted tables");
        Ok(stats)
    }

    /// Pass 1 of `unmap`/`protect`: every page of `[virt, end)` mapped,
    /// no 1 GiB leaf. Returns the 2 MiB leaves covered in part (each
    /// needs a page table to split into) and the first page's frame.
    fn covered(&self, virt: usize, end: usize) -> Result<(usize, usize), MapError> {
        let mut splits = 0;
        let mut first = None;
        let mut va = virt;
        while va < end {
            let next = chunk_end(va, end);
            // SAFETY: root is live; va < USER_VA_LIMIT (`user_range`).
            match unsafe { chunk_at(self.root, va) } {
                Chunk::NoPd { .. } => return Err(MapError::NotMapped),
                Chunk::Giant => return Err(MapError::UnsupportedSize),
                Chunk::Pd { pde, .. } if pde & E_PRESENT == 0 => return Err(MapError::NotMapped),
                Chunk::Pd { pde, .. } if pde & E_HUGE != 0 => {
                    if !(va.is_multiple_of(LARGE) && next - va == LARGE) {
                        splits += 1;
                    }
                    first.get_or_insert((pde & ADDR_2M) as usize + (va & (LARGE - 1)));
                }
                Chunk::Pd { pde, .. } => {
                    let pt = (pde & ADDR_4K) as usize;
                    for a in (va..next).step_by(SMALL) {
                        // SAFETY: the PT is live.
                        let e = unsafe { get(pt, ix(a, 3)) };
                        if e & E_PRESENT == 0 {
                            return Err(MapError::NotMapped);
                        }
                        first.get_or_insert((e & ADDR_4K) as usize);
                    }
                }
            }
            va = next;
        }
        Ok((splits, first.expect("range is non-empty")))
    }

    /// Replaces the 2 MiB leaf `pde` at entry `i2` of `pd` with the page
    /// table `frame` holding the same 512 translations, attributes and
    /// all. Every address keeps its translation, so a CPU still holding
    /// the 2 MiB entry and one walking the new table agree; the caller's
    /// flush of any address inside drops the large entry everywhere.
    ///
    /// # Safety
    /// `pd` is a live PD of this VM, `frame` a zeroed frame of the pool.
    unsafe fn split(&mut self, pd: usize, i2: usize, pde: u64, frame: usize) -> usize {
        let base = pde & ADDR_2M;
        let attrs = small_attrs(pde & !ADDR_2M);
        // SAFETY: caller's contract.
        unsafe {
            for i in 0..512usize {
                set(frame, i, (base + (i * SMALL) as u64) | attrs);
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            set(pd, i2, frame as u64 | PARENT_FLAGS.bits());
        }
        self.tables.push(PhysicalAddress::new(frame));
        frame
    }

    /// `unmap` proper; `partial` says what a 2 MiB leaf covered in part
    /// does when there is no frame to split it.
    fn unmap_range(&mut self, virt: VirtualAddress, len: usize, partial: Partial) -> Result<PhysicalAddress, MapError> {
        let end = user_range(virt, len)?;
        let virt = virt.as_usize();
        let (splits, first) = self.covered(virt, end)?;
        let mut fresh = match self.tables.try_reserve(splits).map_err(|_| MapError::OutOfMemory).and_then(|()| take_frames(splits)) {
            Ok(f) => f,
            Err(e) if partial == Partial::Refuse => return Err(e),
            Err(_) => Vec::new(),
        };
        let mut va = virt;
        while va < end {
            let next = chunk_end(va, end);
            // SAFETY: pass 1 walked this path; the tables are ours.
            unsafe {
                let Chunk::Pd { pd, pde } = chunk_at(self.root, va) else { unreachable!("checked") };
                let i2 = ix(va, 2);
                let pt = if pde & E_HUGE == 0 {
                    Some((pde & ADDR_4K) as usize)
                } else if va.is_multiple_of(LARGE) && next - va == LARGE {
                    None
                } else {
                    fresh.pop().map(|f| self.split(pd, i2, pde, f))
                };
                match pt {
                    Some(pt) => {
                        for a in (va..next).step_by(SMALL) {
                            set(pt, ix(a, 3), 0);
                        }
                    }
                    // The whole leaf goes (covered, or `Partial::Widen`).
                    None => set(pd, i2, 0),
                }
            }
            va = next;
        }
        Ok(PhysicalAddress::new(first))
    }

    /// Трансляция с признаком крупного листа. Внутренний механизм
    /// `translate` и тестов.
    fn probe(
        &self,
        virt: VirtualAddress,
    ) -> Result<(PhysicalAddress, MemoryFlags, bool), MapError> {
        // Неканонические адреса отсекаем ДО обхода (probe достигает
        // translate/userptr — user-controlled; P1-1).
        if virt.as_usize() >= USER_VA_LIMIT {
            return Err(MapError::OutOfRegion);
        }
        walk(self.root, virt)
    }
}

/// Translates a user-half address through the tables under `root`; the
/// third value says whether the leaf is a large page.
fn walk(root: usize, virt: VirtualAddress) -> Result<(PhysicalAddress, MemoryFlags, bool), MapError> {
    let va = virt.as_usize();
    if va >= USER_VA_LIMIT {
        return Err(MapError::OutOfRegion);
    }
    let attrs = |e: u64, mask: u64| from_pte_flags(PageTableFlags::from_bits_truncate(e & !mask));
    // SAFETY: root and the tables on the path are live frames.
    unsafe {
        let l4 = get(root, ix(va, 0));
        if l4 & E_PRESENT == 0 {
            return Err(MapError::NotMapped);
        }
        let l3 = get((l4 & ADDR_4K) as usize, ix(va, 1));
        if l3 & E_PRESENT == 0 {
            return Err(MapError::NotMapped);
        }
        if l3 & E_HUGE != 0 {
            let phys = (l3 & ADDR_1G) as usize + (va & ((1 << 30) - 1));
            return Ok((PhysicalAddress::new(phys), attrs(small_attrs(l3 & !ADDR_1G), 0), true));
        }
        let l2 = get((l3 & ADDR_4K) as usize, ix(va, 2));
        if l2 & E_PRESENT == 0 {
            return Err(MapError::NotMapped);
        }
        if l2 & E_HUGE != 0 {
            let phys = (l2 & ADDR_2M) as usize + (va & (LARGE - 1));
            return Ok((PhysicalAddress::new(phys), attrs(small_attrs(l2 & !ADDR_2M), 0), true));
        }
        let l1 = get((l2 & ADDR_4K) as usize, ix(va, 3));
        if l1 & E_PRESENT == 0 {
            return Err(MapError::NotMapped);
        }
        let phys = (l1 & ADDR_4K) as usize + (va & (SMALL - 1));
        Ok((PhysicalAddress::new(phys), attrs(l1, ADDR_4K), false))
    }
}

/// Large mappings traced at boot (the first few: the framebuffer and
/// the big buffers).
#[cfg(not(test))]
fn trace_large_map(virt: usize, len: usize, stats: &MapStats, cycles: u64) {
    use core::fmt::Write as _;
    use core::sync::atomic::{AtomicUsize, Ordering};
    static TRACED: AtomicUsize = AtomicUsize::new(0);
    if TRACED.fetch_add(1, Ordering::Relaxed) >= 16 {
        return;
    }
    let mut sink = crate::debug::SerialSink;
    let _ = writeln!(
        sink,
        "vm: map {:#x}+{:#x}: {} x 2M + {} x 4K leaves, +{} tables, {} cycles",
        virt, len, stats.large, stats.small, stats.tables, cycles
    );
}

/// # Safety
/// Мутации через HHDM-указатели; параллельность ограничена контрактом
/// владельца (см. модульную доку): мутации под локом процесса, TLB —
/// локальный, межъядерный shootdown — уровень задач.
unsafe impl VirtualMemory for X86Vm {
    /// `page` is the granule the caller works in (4 KiB only); the
    /// leaves may be larger where the range allows (see
    /// [`X86Vm::map_range`]).
    fn map(
        &mut self,
        virt: VirtualAddress,
        phys: PhysicalAddress,
        len: usize,
        page: PageSize,
        flags: MemoryFlags,
    ) -> Result<(), MapError> {
        if page != PageSize::Kb4 {
            return Err(MapError::UnsupportedSize);
        }
        if len == 0 || !len.is_multiple_of(SMALL) {
            return Err(MapError::InvalidLength);
        }
        if !virt.as_usize().is_multiple_of(SMALL) || !phys.as_usize().is_multiple_of(SMALL) {
            return Err(MapError::NotAligned);
        }
        let end = virt
            .as_usize()
            .checked_add(len)
            .ok_or(MapError::OutOfRegion)?;
        if end > USER_VA_LIMIT {
            return Err(MapError::OutOfRegion);
        }
        phys.as_usize().checked_add(len).ok_or(MapError::OutOfRegion)?;
        let large = LARGE_LEAVES.load(core::sync::atomic::Ordering::Relaxed);
        #[cfg(not(test))]
        let t0 = crate::apic::rdtsc_now();
        let stats = self.map_range(virt.as_usize(), phys.as_usize(), len, to_pte_flags(flags).bits(), large)?;
        #[cfg(not(test))]
        if len >= LARGE {
            trace_large_map(virt.as_usize(), len, &stats, crate::apic::rdtsc_now().wrapping_sub(t0));
        }
        let _ = stats;
        Ok(())
    }

    /// A 2 MiB leaf the range covers in part is split first (one page
    /// table each, at most two per call); without a frame for that the
    /// unmap refuses, `OutOfMemory`, and nothing changes.
    fn unmap(&mut self, virt: VirtualAddress, len: usize) -> Result<PhysicalAddress, MapError> {
        self.unmap_range(virt, len, Partial::Refuse)
    }

    /// Never refuses for want of a split frame: the leaf goes whole.
    fn unmap_covering(&mut self, virt: VirtualAddress, len: usize) -> Result<PhysicalAddress, MapError> {
        self.unmap_range(virt, len, Partial::Widen)
    }

    fn translate(&self, virt: VirtualAddress) -> Option<(PhysicalAddress, MemoryFlags)> {
        self.probe(virt).ok().map(|(phys, flags, _)| (phys, flags))
    }

    /// Шаг 15: flush — ПОЛНАЯ инвалидация: локальная + межпроцессорный
    /// shootdown (запрос в слот + IPI вектором [`crate::tlb::TLB_VECTOR`]
    /// ядрам с этим корнем; барьер подтверждений — отдельно, ВНЕ локов,
    /// см. `system_impl::FLUSH_BARRIER` и `crate::tlb::shootdown_barrier`).
    /// Локальную часть делает сам `broadcast_flush` (раньше здесь был
    /// второй, лишний проход invlpg). A 2 MiB leaf drops from the TLB on
    /// an `invlpg` of any address inside it, so the 4 KiB walk over the
    /// range covers large leaves too.
    fn flush(&mut self, virt: VirtualAddress, len: usize) {
        crate::tlb::broadcast_flush(self.root as u64, virt.as_usize(), len);
    }

    fn set_as_current(&self) {
        // SAFETY: корень принадлежит этому VM; переключение — точка свитча
        // диспетчера, другого исполняющегося AS на CPU в этот момент нет.
        unsafe { crate::regs::write_cr3(self.root) };
    }

    /// Шаг 24 (MEM_PROTECT, номер 35): смена прав НА МЕСТЕ. Предпроверка
    /// (весь диапазон жив, без мутаций), кадры под расщепление 2 МиБ-
    /// листов, задетых частично, затем переписывание флагов листов (адрес
    /// остаётся тем же — окно без отображения не возникает, соседний
    /// поток не фолит), затем инвалидация (`flush`); подтверждающий
    /// барьер — сисколл-слой, ВНЕ локов. The memory type stays the one
    /// the mapping was made with ([`reprotect`]).
    fn protect(
        &mut self,
        virt: VirtualAddress,
        len: usize,
        flags: MemoryFlags,
    ) -> Result<(), MapError> {
        let end = user_range(virt, len)?;
        let start = virt.as_usize();
        let (splits, _) = self.covered(start, end)?;
        self.tables.try_reserve(splits).map_err(|_| MapError::OutOfMemory)?;
        let mut fresh = take_frames(splits)?;
        let new = to_pte_flags(flags).bits();
        let mut va = start;
        while va < end {
            let next = chunk_end(va, end);
            // SAFETY: pass 1 walked this path; the tables are ours.
            unsafe {
                let Chunk::Pd { pd, pde } = chunk_at(self.root, va) else { unreachable!("checked") };
                let i2 = ix(va, 2);
                let pt = if pde & E_HUGE == 0 {
                    (pde & ADDR_4K) as usize
                } else if va.is_multiple_of(LARGE) && next - va == LARGE {
                    let old = small_attrs(pde & !ADDR_2M);
                    set(pd, i2, (pde & ADDR_2M) | large_attrs(reprotect(old, new)));
                    va = next;
                    continue;
                } else {
                    let f = fresh.pop().expect("protect: frames for every split");
                    self.split(pd, i2, pde, f)
                };
                for a in (va..next).step_by(SMALL) {
                    let i = ix(a, 3);
                    let e = get(pt, i);
                    set(pt, i, (e & ADDR_4K) | reprotect(e & !ADDR_4K, new));
                }
            }
            va = next;
        }
        self.flush(virt, len);
        Ok(())
    }

    /// п.10 (шаг 11): разрушение AS — учёт и возврат PT-кадров пулу
    /// (см. [`X86Vm::teardown`]).
    fn teardown(&mut self) -> usize {
        X86Vm::teardown(self)
    }
}
