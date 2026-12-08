//! Типизированная граница user-памяти.
//!
//! [`UserSlice`] — единственный способ донести user-адрес до [`UserCopy`]:
//! значение создаётся только через [`UserSlice::validate`], проверяющий каждую
//! страницу диапазона трансляцией. Непроверенный адрес не компилируется в вызов
//! копирования — это свойство типов, а не соглашение в doc-комментарии трейта.

use core::marker::PhantomData;

use crate::traits::{
    usercopy::UserCopy,
    vm::{MapError, MemoryFlags, PageSize, VirtualAddress, VirtualMemory},
};

mod sealed {
    pub trait Sealed {}
}

/// Режим доступа, под который валидирован диапазон.
///
/// Типизирует [`UserSlice`]: `copy_out` существует только для среза,
/// валидированного под [`Write`], поэтому запись через «читательский» срез
/// не компилируется.
pub trait UserAccess: sealed::Sealed {
    /// Нужно ли для доступа право записи на каждой странице диапазона.
    const NEEDS_WRITE: bool;
}

/// Доступ на чтение.
#[derive(Clone, Copy, Debug)]
pub struct Read;

/// Доступ на запись.
#[derive(Clone, Copy, Debug)]
pub struct Write;

impl sealed::Sealed for Read {}
impl sealed::Sealed for Write {}

impl UserAccess for Read {
    const NEEDS_WRITE: bool = false;
}

impl UserAccess for Write {
    const NEEDS_WRITE: bool = true;
}

/// Шаг обхода диапазона при валидации.
///
/// `translate` принимает один адрес, range-API у [`VirtualMemory`] нет. Шаг 4К
/// безопасен при любой грануле arch: более мелкий шаг, чем реальный размер
/// страницы, лишь перепроверяет ту же запись, тогда как более крупный пропустил
/// бы страницы. Цена — до 256 вызовов на 1 МиБ; реальные буферы сисколлов
/// (payload IPC, отладочный вывод) заметно меньше. Если профиль упрётся в обход,
/// range-проверку следует добавить в [`VirtualMemory`] provided-методом — это не
/// ломает существующие реализации.
const VALIDATE_STEP: usize = PageSize::Kb4.bytes();

/// Валидированный диапазон user-памяти.
///
/// Намеренно не `Clone`/`Copy`: методы выборки потребляют значение, поэтому
/// повторное чтение требует повторного [`UserSlice::validate`]. Это не защита от
/// TOCTOU (см. «Границы гарантии» у `validate`), а принуждение к форме «одна
/// валидация — одна копия — работаем только с кернельной копией».
#[derive(Debug)]
pub struct UserSlice<A: UserAccess> {
    va: VirtualAddress,
    len: usize,
    _access: PhantomData<fn() -> A>,
}

impl<A: UserAccess> UserSlice<A> {
    /// Проверить `[va, va + len)` трансляцией и создать срез.
    ///
    /// Отклоняет: пустой диапазон ([`MapError::InvalidLength`]), переполнение
    /// адреса ([`MapError::OutOfRegion`]), отсутствие отображения любой из
    /// покрытых страниц ([`MapError::NotMapped`]), supervisor-страницы и, для
    /// [`Write`], страницы без права записи ([`MapError::PermissionDenied`]).
    ///
    /// Supervisor-проверка обязательна: user-указатель не смеет адресовать память
    /// ядра. Это не теория — адресное пространство bootloader'а усыновляется как
    /// есть (`Arch::claim_current`), поэтому без проверки сисколл скопировал бы
    /// данные прямого маппинга ядра.
    ///
    /// Выравнивание `va` и `len` не требуется: буферы сисколлов невыровнены по
    /// природе, проверяется именно покрытый диапазон страниц.
    ///
    /// # Границы гарантии
    ///
    /// Валидация — политика, а не доказательство: между ней и копированием
    /// соседний поток того же процесса может снять отображение и создать новое.
    /// Авторитетен устойчивый к фолтам [`UserCopy`], чей `false` превращается в
    /// [`MapError::CopyFault`]. Хендлер обязан действовать только на кернельной
    /// копии и никогда не перечитывать user-память после принятия решения.
    pub fn validate(vm: &impl VirtualMemory, va: usize, len: usize) -> Result<Self, MapError> {
        if len == 0 {
            return Err(MapError::InvalidLength);
        }
        let end = va.checked_add(len).ok_or(MapError::OutOfRegion)?;

        let mut page = va & !(VALIDATE_STEP - 1);
        while page < end {
            let (_, flags) = vm
                .translate(VirtualAddress::new(page))
                .ok_or(MapError::NotMapped)?;
            if flags.contains(MemoryFlags::SUPERVISOR) {
                return Err(MapError::PermissionDenied);
            }
            if A::NEEDS_WRITE && !flags.allows_write() {
                return Err(MapError::PermissionDenied);
            }
            match page.checked_add(VALIDATE_STEP) {
                Some(next) => page = next,
                None => break,
            }
        }
        Ok(Self {
            va: VirtualAddress::new(va),
            len,
            _access: PhantomData,
        })
    }

    /// Начало диапазона.
    pub const fn addr(&self) -> VirtualAddress {
        self.va
    }

    /// Длина в байтах; всегда ненулевая (`validate` отклоняет `len == 0`).
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Срез никогда не пуст — см. [`Self::len`].
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Скопировать user-память в кернельный буфер.
    fn read_into(self, copy: &dyn UserCopy, dst: &mut [u8]) -> Result<(), MapError> {
        if dst.len() != self.len {
            return Err(MapError::InvalidLength);
        }
        copy.copy_from_user(self.va.as_usize(), dst)
            .then_some(())
            .ok_or(MapError::CopyFault)
    }
}

impl UserSlice<Read> {
    /// Скопировать user-память в кернельный буфер; срез потребляется.
    ///
    /// `dst` обязан быть ровно [`Self::len`] байт.
    pub fn copy_in(self, copy: &dyn UserCopy, dst: &mut [u8]) -> Result<(), MapError> {
        self.read_into(copy, dst)
    }
}

impl UserSlice<Write> {
    /// Скопировать user-память в кернельный буфер; срез потребляется.
    ///
    /// `dst` обязан быть ровно [`Self::len`] байт.
    pub fn copy_in(self, copy: &dyn UserCopy, dst: &mut [u8]) -> Result<(), MapError> {
        self.read_into(copy, dst)
    }

    /// Скопировать кернельный буфер в user-память; срез потребляется.
    ///
    /// Метод существует только для [`Write`]-среза: запись через срез,
    /// валидированный на чтение, не компилируется.
    pub fn copy_out(self, copy: &dyn UserCopy, src: &[u8]) -> Result<(), MapError> {
        if src.len() != self.len {
            return Err(MapError::InvalidLength);
        }
        copy.copy_to_user(self.va.as_usize(), src)
            .then_some(())
            .ok_or(MapError::CopyFault)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::Rights;
    use crate::mock::{MockUserCopy, MockVm, TestArch};
    use crate::task::Process;
    use crate::traits::vm::PhysicalAddress;

    const PAGE: usize = 4096;
    /// User-страница: запись разрешена, исполнение нет.
    const USER_RW: MemoryFlags = MemoryFlags::NO_EXEC;
    /// User-страница только для чтения.
    const USER_RO: MemoryFlags = MemoryFlags::READ_ONLY.union(MemoryFlags::NO_EXEC);

    fn map(vm: &mut MockVm, va: usize, len: usize, flags: MemoryFlags) {
        vm.map(
            VirtualAddress::new(va),
            PhysicalAddress::new(va),
            len,
            PageSize::Kb4,
            flags,
        )
        .unwrap();
    }

    #[test]
    fn supervisor_page_is_rejected() {
        let (mut vm, _) = MockVm::new(0);
        let kernel = MemoryFlags::READ_ONLY
            .union(MemoryFlags::NO_EXEC)
            .union(MemoryFlags::SUPERVISOR);
        map(&mut vm, 0x1000, PAGE, kernel);
        assert!(
            matches!(
                UserSlice::<Read>::validate(&vm, 0x1000, 16),
                Err(MapError::PermissionDenied)
            ),
            "user-указатель не смеет адресовать supervisor-страницу"
        );
    }

    #[test]
    fn write_access_requires_writable_page() {
        let (mut vm, _) = MockVm::new(0);
        map(&mut vm, 0x1000, PAGE, USER_RO);
        assert!(
            matches!(
                UserSlice::<Write>::validate(&vm, 0x1000, 16),
                Err(MapError::PermissionDenied)
            ),
            "запись в read-only страницу запрещена"
        );
        assert!(
            UserSlice::<Read>::validate(&vm, 0x1000, 16).is_ok(),
            "чтение read-only страницы разрешено"
        );
    }

    #[test]
    fn validate_walks_every_page_not_just_the_first() {
        let (mut vm, _) = MockVm::new(0);
        map(&mut vm, 0x1000, PAGE, USER_RW);
        map(&mut vm, 0x2000, PAGE, USER_RW);
        assert!(
            matches!(
                UserSlice::<Read>::validate(&vm, 0x1000, 3 * PAGE),
                Err(MapError::NotMapped)
            ),
            "неотображённая последняя страница обязана отклонить весь диапазон"
        );
        assert!(UserSlice::<Read>::validate(&vm, 0x1000, 2 * PAGE).is_ok());
    }

    #[test]
    fn unaligned_buffer_ends_are_allowed() {
        let (mut vm, _) = MockVm::new(0);
        map(&mut vm, 0x1000, 2 * PAGE, USER_RW);
        assert!(
            UserSlice::<Read>::validate(&vm, 0x1000 + 7, 2 * PAGE - 10).is_ok(),
            "буферы сисколлов невыровнены: проверяется покрытый диапазон страниц"
        );
        assert!(UserSlice::<Write>::validate(&vm, 0x1FFF, 2).is_ok());
    }

    #[test]
    fn validate_rejects_degenerate_ranges() {
        let (mut vm, _) = MockVm::new(0);
        map(&mut vm, 0x1000, PAGE, USER_RW);
        assert!(matches!(
            UserSlice::<Read>::validate(&vm, 0x1000, 0),
            Err(MapError::InvalidLength)
        ));
        assert!(
            matches!(
                UserSlice::<Read>::validate(&vm, usize::MAX, 2),
                Err(MapError::OutOfRegion)
            ),
            "переполнение адреса не должно выглядеть как NotMapped"
        );
        assert!(matches!(
            UserSlice::<Read>::validate(&vm, 0x9000, 16),
            Err(MapError::NotMapped)
        ));
    }

    #[test]
    fn copy_in_roundtrip_through_process_map_user() {
        let (vm, vm_state) = MockVm::new(0);
        let mut p: Process<TestArch> = Process::with_vm(vm);
        p.map_user(
            VirtualAddress::new(0x1000),
            PhysicalAddress::new(0x2000),
            PAGE,
            PageSize::Kb4,
            Rights::READ.union(Rights::WRITE).union(Rights::MAP),
        )
        .unwrap();

        let (copy, copy_state) = MockUserCopy::new();
        copy_state.lock().unwrap().regions.push((0x1000, vec![0xAB; PAGE]));

        let mut buf = [0u8; 16];
        UserSlice::<Write>::validate(p.vm(), 0x1000, buf.len())
            .unwrap()
            .copy_in(&copy, &mut buf)
            .unwrap();
        assert_eq!(buf, [0xAB; 16], "содержимое user-буфера скопировано");
        assert_eq!(copy_state.lock().unwrap().from_calls, 1);
        assert_eq!(
            vm_state.lock().unwrap().entries.len(),
            1,
            "choke point оставил ровно одно отображение"
        );
    }

    #[test]
    fn copy_out_writes_into_user_memory() {
        let (mut vm, _) = MockVm::new(0);
        map(&mut vm, 0x1000, PAGE, USER_RW);
        let (copy, copy_state) = MockUserCopy::new();
        copy_state.lock().unwrap().regions.push((0x1000, vec![0u8; 64]));

        UserSlice::<Write>::validate(&vm, 0x1000, 8)
            .unwrap()
            .copy_out(&copy, &[1, 2, 3, 4, 5, 6, 7, 8])
            .unwrap();
        let st = copy_state.lock().unwrap();
        assert_eq!(&st.regions[0].1[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(st.to_calls, 1);
    }

    #[test]
    fn copy_reports_fault_and_length_mismatch() {
        let (mut vm, _) = MockVm::new(0);
        map(&mut vm, 0x1000, PAGE, USER_RW);
        let (copy, copy_state) = MockUserCopy::new();
        copy_state.lock().unwrap().regions.push((0x1000, vec![7u8; 64]));

        let mut buf = [0u8; 16];
        assert!(
            matches!(
                UserSlice::<Read>::validate(&vm, 0x1000, 32)
                    .unwrap()
                    .copy_in(&copy, &mut buf),
                Err(MapError::InvalidLength)
            ),
            "несовпадение длины буфера — ошибка, а не частичная копия"
        );

        copy_state.lock().unwrap().fail = true;
        assert!(
            matches!(
                UserSlice::<Read>::validate(&vm, 0x1000, 16)
                    .unwrap()
                    .copy_in(&copy, &mut buf),
                Err(MapError::CopyFault)
            ),
            "фолт во время копии отличим от отсутствия отображения"
        );
    }

    #[test]
    fn revalidation_rechecks_current_permissions() {
        let (mut vm, state) = MockVm::new(0);
        map(&mut vm, 0x1000, PAGE, USER_RW);
        assert!(UserSlice::<Write>::validate(&vm, 0x1000, 16).is_ok());

        state.lock().unwrap().entries[0].3 = USER_RO;
        assert!(
            matches!(
                UserSlice::<Write>::validate(&vm, 0x1000, 16),
                Err(MapError::PermissionDenied)
            ),
            "повторная валидация обязана видеть изменившиеся права"
        );
    }

    // `UserSlice<Read>` не имеет `copy_out`: запись через срез, валидированный на
    // чтение, не компилируется. Тестом это не проверить — trybuild в workspace
    // нет; свойство гарантируется набором impl-блоков выше.
}

