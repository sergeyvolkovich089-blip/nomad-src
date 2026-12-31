use core::ops::{Index, IndexMut};

use bitflags::bitflags;

use crate::capability::Rights;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct VirtualAddress(usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct PhysicalAddress(usize);

impl VirtualAddress {
    pub const fn new(v: usize) -> Self {
        Self(v)
    }
    pub const fn as_usize(self) -> usize {
        self.0
    }
}
impl PhysicalAddress {
    pub const fn new(v: usize) -> Self {
        Self(v)
    }
    pub const fn as_usize(self) -> usize {
        self.0
    }
}

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct MemoryFlags: u16 {
        const READ_ONLY  = 1 << 0;
        const NO_EXEC    = 1 << 1;
        const SUPERVISOR = 1 << 2;
        /// Uncacheable: device registers, strong ordering.
        const NO_CACHE   = 1 << 3;
        /// Write-combining: uncached reads, writes buffered and merged
        /// (frame buffers, GPU apertures, streaming buffers). Never
        /// together with `NO_CACHE`; an implementation without a WC
        /// memory type maps it uncacheable.
        const WRITE_COMBINE = 1 << 4;
    }
}

impl MemoryFlags {
    /// Страница доступна на запись: в отрицательной кодировке — нет `READ_ONLY`.
    pub const fn allows_write(self) -> bool {
        !self.contains(Self::READ_ONLY)
    }

    /// Страница доступна на исполнение: в отрицательной кодировке — нет `NO_EXEC`.
    pub const fn allows_exec(self) -> bool {
        !self.contains(Self::NO_EXEC)
    }

    /// Единственная точка перевода прав капа во флаги страницы.
    ///
    /// Политика W^X: набор с `Rights::WRITE` и `Rights::EXEC` одновременно
    /// отвергается независимо от того, какие права несёт кап. `SUPERVISOR` и
    /// `NO_CACHE` не выставляются никогда — отображается кэшируемая память
    /// пользователя.
    ///
    /// Инвариант: `Ok` никогда не равен `MemoryFlags::empty()`. Пустые флаги в
    /// отрицательной кодировке означали бы «RWX для пользователя», а единственный
    /// путь к ним (WRITE снимает `READ_ONLY`, EXEC снимает `NO_EXEC`) закрыт
    /// проверкой W^X выше.
    ///
    /// Ограничение: W^X действует на одно отображение. Реестра прав по физическим
    /// кадрам нет, поэтому процесс может отобразить кадр RX, снять отображение и
    /// отобразить тот же кадр RW (remap-flip), либо держать один кадр W по одному
    /// виртуальному адресу и X по другому.
    pub fn for_rights(rights: Rights) -> Result<Self, MapError> {
        if rights.contains(Rights::WRITE) && rights.contains(Rights::EXEC) {
            return Err(MapError::PermissionDenied);
        }
        let mut flags = Self::READ_ONLY.union(Self::NO_EXEC);
        if rights.contains(Rights::WRITE) {
            flags.remove(Self::READ_ONLY);
        }
        if rights.contains(Rights::EXEC) {
            flags.remove(Self::NO_EXEC);
        }
        Ok(flags)
    }
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSize {
    Kb4,
    Kb8,
    Kb16,
    Mb1,
    Gb1,
}

impl PageSize {
    /// Размер страницы в байтах.
    pub const fn bytes(self) -> usize {
        match self {
            Self::Kb4 => 4 << 10,
            Self::Kb8 => 8 << 10,
            Self::Kb16 => 16 << 10,
            Self::Mb1 => 1 << 20,
            Self::Gb1 => 1 << 30,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    AlreadyMapped,
    OutOfMemory,
    NotAligned,
    UnsupportedSize,
    /// Нулевая длина или не кратная гранулярности.
    InvalidLength,
    /// Адрес вне управляемого диапазона.
    OutOfRegion,
    /// Отображение по адресу отсутствует.
    NotMapped,
    /// Запрещено политикой безопасности: W^X, запись в read-only страницу,
    /// supervisor-страница по user-указателю.
    PermissionDenied,
    /// Копирование user-памяти не удалось (фолт во время копии, гонка с unmap).
    /// Отличается от `NotMapped`: трансляция прошла, сбой — в самой копии.
    CopyFault,
    /// Source invalidation was not confirmed; the move was rolled back.
    ShootdownTimeout,
}

/// Одна запись таблицы (PTE/PDE/...).
///
/// # Safety
/// Реализация обязана возвращать согласованную пару адрес/флаги из
/// аппаратного формата записи: ядро строит обход таблиц и проверки W^X
/// на этих данных без повторной валидации.
pub unsafe trait PageEntry {
    fn address(&self) -> PhysicalAddress;
    fn flags(&self) -> MemoryFlags;
}

pub enum TableState<'a> {
    Table(&'a dyn PageTable<'a>),
    Entry(&'a dyn PageEntry),
}

/// Одна таблица (массив записей).
///
/// # Safety
/// Индексация обязана возвращать записи только живых таблиц данного
/// адресного пространства; обходчик пейджера трактует результат как
/// валидные физические ссылки.
pub unsafe trait PageTable<'a>:
    Index<usize, Output = Option<TableState<'a>>> + IndexMut<usize>
{
}

/// Вся виртуальная память: мутации отображений и трансляция.
///
/// Обход таблиц (`PageTable`/`TableState`) вынесен в отдельные трейты:
/// связка `Index<usize, Output = &'a dyn PageTable<'a>>` нереализуема —
/// из метода, заимствующего `self`, нельзя вернуть ссылку с временем 'a.
///
/// # Safety
/// Реализация обязана поддерживать контракт атомарности `map` (откат
/// промежуточных таблиц при ошибке) и согласованные `translate`/`flush`;
/// ядро строит W^X-проверки и usercopy поверх этих гарантий.
pub unsafe trait VirtualMemory {
    /// Check that a nonempty, 4 KiB-aligned user range has no mappings.
    /// Architectures with sparse page tables should skip empty subtrees.
    fn check_unmapped_user(&self, virt: VirtualAddress, len: usize) -> Result<(), MapError> {
        let page = PageSize::Kb4.bytes();
        let start = virt.as_usize();
        if len == 0 || !len.is_multiple_of(page) {
            return Err(MapError::InvalidLength);
        }
        if !start.is_multiple_of(page) {
            return Err(MapError::NotAligned);
        }
        let end = start.checked_add(len).ok_or(MapError::OutOfRegion)?;
        if (start..end).step_by(page).any(|va| self.translate(VirtualAddress::new(va)).is_some()) {
            return Err(MapError::AlreadyMapped);
        }
        Ok(())
    }

    /// Отобразить диапазон `[virt, virt + len)` на физический диапазон,
    /// начинающийся с `phys`, записями гранулярности `page`.
    ///
    /// Реализация обязана быть атомарной: при ошибке таблицы не изменяются.
    fn map(
        &mut self,
        virt: VirtualAddress,
        phys: PhysicalAddress,
        len: usize,
        page: PageSize,
        flags: MemoryFlags,
    ) -> Result<(), MapError>;

    /// Transfer a complete, non-overlapping range without copying its
    /// frames. `None` means another range in this same VM. All source
    /// leaves, destination holes and required page-table allocations
    /// must be checked/prepared before changing either VM. An error
    /// leaves both translations (including source rights) intact.
    /// On success, source TLB invalidation must be confirmed before
    /// publishing the destination leaves. On timeout, restore the
    /// source leaves without allocating; the destination stays empty.
    /// Only anonymous, writeback user memory is passed by the caller.
    fn move_pages(
        &mut self,
        _dst: Option<&mut Self>,
        _src_va: VirtualAddress,
        _dst_va: VirtualAddress,
        _len: usize,
        _flags: MemoryFlags,
    ) -> Result<(), MapError> where Self: Sized {
        Err(MapError::UnsupportedSize)
    }

    /// Разорвать отображение диапазона `[virt, virt + len)`.
    ///
    /// The leaves may be larger than the caller's granule (x86: 2 MiB
    /// leaves where `map` could use them). A range that covers such a
    /// leaf in part splits it first; with no memory for that, the unmap
    /// refuses (`OutOfMemory`) and changes nothing.
    fn unmap(&mut self, virt: VirtualAddress, len: usize) -> Result<PhysicalAddress, MapError>;

    /// [`Self::unmap`] that never refuses for want of memory: a large
    /// leaf the range covers in part goes whole when it cannot be split.
    /// More is unmapped than asked, never less: for teardown paths that
    /// must not leave a mapping behind (the revoke sweep, a rollback).
    /// The caller's flush of `[virt, virt + len)` drops such a leaf from
    /// every TLB (an invalidation of any address inside drops a large
    /// entry whole).
    fn unmap_covering(&mut self, virt: VirtualAddress, len: usize) -> Result<PhysicalAddress, MapError> {
        self.unmap(virt, len)
    }

    /// Трансляция виртуального адреса через таблицы страниц.
    fn translate(&self, virt: VirtualAddress) -> Option<(PhysicalAddress, MemoryFlags)>;

    /// Инвалидировать записи TLB для диапазона `[virt, virt + len)`.
    ///
    /// Вызывается менеджером памяти только после `unmap`: диапазон, выданный
    /// заново из пула, был инвалидом при его unmap, поэтому после `map` flush
    /// не требуется.
    ///
    /// Шаг 15: контракт ПОЛНОЙ инвалидации — включая межпроцессорный
    /// shootdown, если AS может быть загружен на других ядрах (чужой
    /// vspace при ревокации живому процессу, многопоточный MEM_UNMAP).
    /// Локальный invlpg внутри `flush` — под локом ячейки владельца —
    /// допустим; ожидание чужих ядер — НЕТ (дед-лок): X86Vm
    /// запрашивает широковещание, а ожидание подтверждающий барьер
    /// (`system_impl::flush_barrier`) вызывающий зовёт ВНЕ локов —
    /// перед возвратом кадров пулу / возвратом юзеру.
    fn flush(&mut self, virt: VirtualAddress, len: usize);

    /// Смена прав НА МЕСТЕ (шаг 24, `MEM_PROTECT`/№35): переписать PTE
    /// диапазона `[virt, virt + len)` на `flags` БЕЗ разрыва отображения.
    ///
    /// В отличие от «unmap + map», окно без отображения не возникает —
    /// соседний поток того же процесса не получает фолт посреди перехода
    /// (CoW-расщепление, W^X-переход). Требования к реализации:
    /// * весь диапазон обязан быть живым (иначе [`MapError::NotMapped`]) —
    ///   частичная смена прав не допускается (атомарность как у `map`);
    /// * меняются только права: тип памяти (WC/UC/WB) остаётся тем, с
    ///   которым диапазон отображён (он принадлежит кадрам, а не правам);
    /// * локальная инвалидация TLB внутри — как у `flush`: широковещательный
    ///   shootdown запрашивается, ожидающий барьер — ВНЕ локов, его зовёт
    ///   сисколл-слой (`system_impl::flush_barrier`).
    ///
    /// По умолчанию — «шов не поддержан пейджером»
    /// ([`MapError::UnsupportedSize`]): сисколл `MEM_PROTECT` честно
    /// отказывает, а не гонит опасный путь «unmap + map» (номер 35
    /// держался за этим швом с шага 14).
    fn protect(&mut self, _virt: VirtualAddress, _len: usize, _flags: MemoryFlags) -> Result<(), MapError> {
        Err(MapError::UnsupportedSize)
    }

    /// Like protect, but leave absent pages absent. Callers must establish
    /// that every hole is covered by a live reservation and authorize every
    /// present mapping. Errors must leave the entire range unchanged.
    fn protect_sparse(&mut self, _virt: VirtualAddress, _len: usize, _flags: MemoryFlags) -> Result<(), MapError> {
        Err(MapError::UnsupportedSize)
    }

    /// Переключить этот CPU в это адресное пространство (load CR3).
    /// Вызывается диспетчером при смене процесса; внутри одного AS
    /// свитч задачи кадрами (`TaskFrame::switch_to`) CR3 не трогает.
    fn set_as_current(&self);

    /// Разрушить AS: вернуть учтённые служебные кадры (таблицы страниц,
    /// корень) пулу, когда в AS никого не осталось. Вызывается
    /// kill-каскадом (последняя задача процесса умерла);
    ///
    /// Листовые кадры ДАННЫХ юзера здесь НЕ возвращаются — они
    /// принадлежат капам диапазонов (seL4-модель: снятие отображения
    /// кадр не освобождает).
    ///
    /// Возврат — число кадров, отданных пулу (диагностика kill-пути).
    /// По умолчанию — 0 (моки/AS без учёта кадров).
    fn teardown(&mut self) -> usize {
        0
    }
}

/// Глобальный пул физических кадров системы.
pub trait SystemPageAllocator: Send + Sync {
    /// Выделить непрерывный диапазон `2^order` кадров по 4К,
    /// выровненный на размер диапазона. The frames come zeroed — here and
    /// nowhere else: what the last owner left in them (CWE-226) goes when
    /// they are given out, so giving them back costs nothing.
    fn alloc_range(&self, order: usize) -> Result<PhysicalAddress, MapError>;

    /// The same frames with the last owner's data still in them: only for
    /// a caller that writes every byte before anybody else can read one.
    fn alloc_to_overwrite(&self, order: usize) -> Result<PhysicalAddress, MapError> {
        self.alloc_range(order)
    }

    /// Освободить диапазон `2^order` кадров, выровненный на его размер.
    fn free_range(&self, phys: PhysicalAddress, order: usize) -> Result<(), MapError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Все подмножества прав: `for_rights` либо отвергает набор, либо даёт флаги
    /// без RWX, не пустые, без `SUPERVISOR` и без `NO_CACHE`.
    #[test]
    fn for_rights_holds_invariants_over_all_right_subsets() {
        for bits in 0..=Rights::all().bits() {
            let Some(rights) = Rights::from_bits(bits) else {
                continue;
            };
            let Ok(flags) = MemoryFlags::for_rights(rights) else {
                continue;
            };
            assert!(
                !(flags.allows_write() && flags.allows_exec()),
                "права {rights:?} отобразились в RWX"
            );
            assert!(
                !flags.is_empty(),
                "права {rights:?} дали пустые флаги (= RWX для user)"
            );
            assert!(
                !flags.contains(MemoryFlags::SUPERVISOR),
                "права {rights:?} дали supervisor-отображение"
            );
            assert!(
                !flags.intersects(MemoryFlags::NO_CACHE | MemoryFlags::WRITE_COMBINE),
                "for_rights не должен выставлять тип памяти"
            );
        }
    }

    #[test]
    fn for_rights_refuses_write_with_exec() {
        let write_exec = Rights::WRITE.union(Rights::EXEC);
        assert_eq!(
            MemoryFlags::for_rights(write_exec),
            Err(MapError::PermissionDenied)
        );
        let full = write_exec
            .union(Rights::READ)
            .union(Rights::MAP)
            .union(Rights::MINT);
        assert_eq!(
            MemoryFlags::for_rights(full),
            Err(MapError::PermissionDenied),
            "дополнительные права не должны снимать запрет W^X"
        );
    }

    #[test]
    fn for_rights_truth_table() {
        assert_eq!(
            MemoryFlags::for_rights(Rights::READ).unwrap(),
            MemoryFlags::READ_ONLY.union(MemoryFlags::NO_EXEC)
        );
        assert_eq!(
            MemoryFlags::for_rights(Rights::READ.union(Rights::WRITE)).unwrap(),
            MemoryFlags::NO_EXEC
        );
        assert_eq!(
            MemoryFlags::for_rights(Rights::READ.union(Rights::EXEC)).unwrap(),
            MemoryFlags::READ_ONLY
        );
    }

    #[test]
    fn allows_helpers_read_negative_encoding() {
        assert!(
            MemoryFlags::empty().allows_write(),
            "нет READ_ONLY — значит запись разрешена"
        );
        assert!(
            MemoryFlags::empty().allows_exec(),
            "нет NO_EXEC — значит исполнение разрешено"
        );
        assert!(!MemoryFlags::READ_ONLY.allows_write());
        assert!(!MemoryFlags::NO_EXEC.allows_exec());
        assert!(MemoryFlags::READ_ONLY.allows_exec());
        assert!(MemoryFlags::NO_EXEC.allows_write());
    }
}

