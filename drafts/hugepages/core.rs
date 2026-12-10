// ---------- Сырые записи ----------
//
// The walker reads and writes entries as raw words: a 2 MiB leaf keeps
// its PAT bit at 12, where the `x86_64` crate's address accessor would
// count it as part of the frame.

/// Present.
const E_PRESENT: u64 = 1;
/// PS on a PDPT/PD entry: the entry is a leaf (1 GiB / 2 MiB).
const E_HUGE: u64 = 1 << 7;
/// PAT on a 4 KiB leaf (the same bit as PS one level up).
const E_PAT_4K: u64 = 1 << 7;
/// PAT on a 2 MiB / 1 GiB leaf.
const E_PAT_HUGE: u64 = 1 << 12;
/// The memory-type bits of a 4 KiB leaf: PWT, PCD, PAT.
const E_TYPE_4K: u64 = (1 << 3) | (1 << 4) | E_PAT_4K;
/// Frame of a table or a 4 KiB leaf.
const ADDR_4K: u64 = 0x000F_FFFF_FFFF_F000;
/// Frame of a 2 MiB leaf.
const ADDR_2M: u64 = 0x000F_FFFF_FFE0_0000;
/// Frame of a 1 GiB leaf.
const ADDR_1G: u64 = 0x000F_FFFF_C000_0000;

/// A 2 MiB leaf's span.
pub const LARGE: usize = 1 << 21;
const SMALL: usize = 1 << 12;

/// Whether `map` may use 2 MiB leaves. On by default; a switch so the
/// cost of the 4 KiB-only layout can be measured on the same build.
pub static LARGE_LEAVES: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

/// Index of `va` in the table of `level` (0 = PML4 .. 3 = PT).
const fn ix(va: usize, level: usize) -> usize {
    (va >> (39 - 9 * level)) & 511
}

/// The end of the 2 MiB chunk that holds `va`, capped at `end`.
fn chunk_end(va: usize, end: usize) -> usize {
    ((va | (LARGE - 1)) + 1).min(end)
}

/// Entry `i` of the table at `table`.
///
/// # Safety
/// `table` is a live table frame (see [`table_at`]).
unsafe fn get(table: usize, i: usize) -> u64 {
    // SAFETY: caller's contract; the index is < 512.
    unsafe { table_at(table).cast::<u64>().add(i).read_volatile() }
}

/// Writes entry `i` of the table at `table` (one 8-byte store: the MMU
/// never sees half an entry).
///
/// # Safety
/// `table` is a live table frame of this address space, written by its
/// owner (mutations run under the process lock).
unsafe fn set(table: usize, i: usize, value: u64) {
    // SAFETY: caller's contract; the index is < 512.
    unsafe { table_at(table).cast::<u64>().add(i).write_volatile(value) }
}

/// The attributes of a 4 KiB leaf (`attrs`: its non-address bits) on a
/// 2 MiB leaf: PS set, the PAT bit moved to bit 12.
const fn large_attrs(attrs: u64) -> u64 {
    let pat = if attrs & E_PAT_4K != 0 { E_PAT_HUGE } else { 0 };
    (attrs & !E_PAT_4K) | E_HUGE | pat
}

/// The inverse of [`large_attrs`]: a 2 MiB leaf's attributes as a
/// 4 KiB leaf's.
const fn small_attrs(attrs: u64) -> u64 {
    let pat = if attrs & E_PAT_HUGE != 0 { E_PAT_4K } else { 0 };
    (attrs & !(E_HUGE | E_PAT_HUGE)) | pat
}

/// A protect's new leaf attributes: rights from `new` (a 4 KiB leaf's
/// bits), the memory type kept from `old`. The type belongs to the
/// frame range and was settled at map time; a rights change never
/// makes registers cacheable.
const fn reprotect(old: u64, new: u64) -> u64 {
    (new & !E_TYPE_4K) | (old & E_TYPE_4K)
}

/// What sits at a 2 MiB chunk of the user half.
#[derive(Clone, Copy)]
enum Chunk {
    /// No PD on the path yet (`pdpt_missing`: no PDPT either).
    NoPd { pdpt_missing: bool },
    /// A 1 GiB leaf covers it.
    Giant,
    /// The PD at `pd`; its entry for the chunk is `pde`.
    Pd { pd: usize, pde: u64 },
}

/// Finds the PD entry for `va` under `root` without changing anything.
///
/// # Safety
/// `root` is a live root; `va` is below [`USER_VA_LIMIT`].
unsafe fn chunk_at(root: usize, va: usize) -> Chunk {
    // SAFETY: tables on the path are live frames (caller's contract).
    unsafe {
        let l4 = get(root, ix(va, 0));
        if l4 & E_PRESENT == 0 {
            return Chunk::NoPd { pdpt_missing: true };
        }
        let l3 = get((l4 & ADDR_4K) as usize, ix(va, 1));
        if l3 & E_PRESENT == 0 {
            return Chunk::NoPd { pdpt_missing: false };
        }
        if l3 & E_HUGE != 0 {
            return Chunk::Giant;
        }
        let pd = (l3 & ADDR_4K) as usize;
        Chunk::Pd { pd, pde: get(pd, ix(va, 2)) }
    }
}

/// What one `map` did (the boot trace of large mappings, tests).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapStats {
    /// 2 MiB leaves written.
    pub large: usize,
    /// 4 KiB leaves written.
    pub small: usize,
    /// Page-table frames the map took from the pool.
    pub tables: usize,
}

/// Validates a range for `unmap`/`protect`: 4 KiB granular, non-empty,
/// inside the user half. Returns its end.
fn user_range(virt: VirtualAddress, len: usize) -> Result<usize, MapError> {
    if len == 0 || !len.is_multiple_of(SMALL) {
        return Err(MapError::InvalidLength);
    }
    if !virt.as_usize().is_multiple_of(SMALL) {
        return Err(MapError::NotAligned);
    }
    let end = virt.as_usize().checked_add(len).ok_or(MapError::OutOfRegion)?;
    if end > USER_VA_LIMIT {
        return Err(MapError::OutOfRegion);
    }
    Ok(end)
}

/// Fresh zeroed table frames from the pool, `n` of them, all or none.
fn take_frames(n: usize) -> Result<Vec<usize>, MapError> {
    let mut frames = Vec::new();
    frames.try_reserve_exact(n).map_err(|_| MapError::OutOfMemory)?;
    for _ in 0..n {
        match state::get().page_alloc.alloc_range(0) {
            Ok(f) => {
                // SAFETY: the frame left the pool just now, HHDM covers it,
                // nobody else holds it.
                unsafe { (*table_at(f.as_usize())).zero() };
                frames.push(f.as_usize());
            }
            Err(_) => {
                for f in frames {
                    // Never linked: no walker can have cached it.
                    let _ = state::get().page_alloc.free_range(PhysicalAddress::new(f), 0);
                }
                return Err(MapError::OutOfMemory);
            }
        }
    }
    // The zeroing stores come before any store that links a frame.
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    Ok(frames)
}

/// How [`X86Vm::unmap_range`] treats a 2 MiB leaf it covers in part
/// and has no frame to split.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Partial {
    /// Refuse the whole unmap (`OutOfMemory`), nothing changed.
    Refuse,
    /// Drop the whole leaf: more goes than asked, never less.
    Widen,
}

// ---------- VM ----------

/// Адресное пространство x86-64.
///
/// `adopted = true` — корень усыновлён (bootloader / `vm_from_cr3`), ядро
/// не владеет им и teardown НЕ возвращает его (таблицы под ним — только
/// те, что выделил наш map — возвращаются); `false` — корень выделен из
/// аллокатора состояния. `Drop` намеренно нет (порядок разрушения —
/// kill-каскад п.7/п.10 через [`X86Vm::teardown`]): неявный Drop не умеет
/// ни «сначала уйти с этого CR3», ни отказа пулу при сбое.
pub struct X86Vm {
    root: usize,
    adopted: bool,
    /// Учёт PT-кадров (п.10): промежуточные таблицы, выделенные ИЗ ПУЛА
    /// этим VM (map, расщепление 2 МиБ-листа). Освобождаются только
    /// teardown'ом — неявного повторного входа нет (Drain) — double-free
    /// невозможен; unmap таблицы НЕ возвращает (пустые безвредны, запись
    /// в учёте остаётся).
    tables: Vec<PhysicalAddress>,
}
