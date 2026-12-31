//! v3 (п.19): сисколл `BOOT_INFO_QUERY` — init читает BootResourceTable
//! (те же дескрипторы, что позже уйдут по IPC: «один дескриптор, два
//! транспорта»).
//!
//! Семантика: копия дескрипторов в user-буфер через `UserSlice<Write>`
//! (контракт границы из `system_types::userptr`) — никакого парсинга
//! адресного пространства ядра. По бейджу — видовые записи, по индексу —
//! одна запись. `len=0` — размер выборки в байтах: двухфазный запрос
//! без аллокации.

use alloc::vec::Vec;

use system_types::boot::{badge, ResDesc};
use system_types::capability::CapError;
use system_types::task::{ProcessId, cap_handle_index, cap_handle_type};
use system_types::traits::arch::Arch;
use system_types::userptr::{UserSlice, Write as UserWrite};

use crate::dispatch::{Syscall, SyscallCtx};
use crate::syserr::SysError;

/// Граница селекторов: меньше — бейдж вида, больше-равно — индекс записи
/// (`selector - badge::COUNT`).
const SELECTOR_INDEX_BASE: usize = badge::COUNT;

/// Запись каталога фиксирует кап, фактически выданный на загрузке.
pub struct BootCapBinding {
    pub key: [usize; 4],
    pub handle: usize,
    pub object_id: usize,
}

pub struct BootCaps {
    pub owner: ProcessId,
    pub entries: Vec<BootCapBinding>,
}

impl<'a, A: Arch> Syscall<'a, A> {
    /// Найти собственный живой кап по ключу, записанному при выдаче.
    pub(crate) fn boot_cap_lookup(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let caps = self.boot_caps.ok_or(SysError::Unavailable)?;
        if caps.owner != ctx.proc {
            return Err(SysError::Cap(CapError::NotFound));
        }
        let entry = caps
            .entries
            .iter()
            .find(|entry| entry.key == args[..4])
            .ok_or(SysError::Cap(CapError::NotFound))?;
        self.procs.with_process_ref(ctx.proc, |p| {
            let object = p.owned_cap_raw(
                cap_handle_type(entry.handle),
                cap_handle_index(entry.handle),
            );
            match object {
                Some((object_id, _)) if object_id == entry.object_id => Ok(entry.handle),
                _ => Err(SysError::Cap(CapError::NotFound)),
            }
        })?
    }

    /// `BOOT_INFO_QUERY(selector, user_ptr, len) -> байт`.
    ///
    /// Возвращает скопированное число байт (кратно `size_of::<ResDesc>()`)
    /// или размер выборки в байтах при `len == 0`. Таблица — boot-данные:
    /// шов `boot` подключает ядро; без него — `Unavailable` (host-тесты
    /// без таблицы, платформа без v3).
    pub fn boot_info_query(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let table = self.boot.ok_or(SysError::Unavailable)?;
        let selector = args[0];
        let user_ptr = args[1];
        let len = args[2];

        // Выборка: бейдж-режим (все записи вида) либо индекс (одна запись).
        let matched: Vec<&ResDesc> = if selector < SELECTOR_INDEX_BASE {
            table
                .iter()
                .filter(|d| d.badge == selector as u64)
                .collect()
        } else {
            match table.get(selector - SELECTOR_INDEX_BASE) {
                Some(d) => Vec::from([d]),
                None => Vec::new(),
            }
        };
        let total_bytes = matched.len() * core::mem::size_of::<ResDesc>();

        // Двухфазность: len=0 — размер выборки в байтах (юзер аллоцирует
        // буфер вторым вызовом).
        if len == 0 {
            return Ok(total_bytes);
        }
        if len % core::mem::size_of::<ResDesc>() != 0 {
            return Err(SysError::BadArgument);
        }
        // Буфер больше выборки — копируем выборку (сколько есть).
        let copy_bytes = total_bytes.min(len);

        let usercopy = self.usercopy.ok_or(SysError::Unavailable)?;
        // PLAN 5.4: буфер в резерве — закоммитить ДО лока ячейки.
        self.commit_user(ctx.proc, user_ptr, copy_bytes, true);
        // Валидация и копия под ОДНИМ локом ячейки процесса: user-буфер
        // валиден для записи, кернельная копия уезжает в него. После
        // решения работаем только с копией (границы гарантии userptr).
        self.procs.with_process(ctx.proc, |p| {
            let slice =
                UserSlice::<UserWrite>::validate(p.vm(), user_ptr, copy_bytes).map_err(SysError::Map)?;
            // Кернельный буфер: little-endian раскладка repr(C) без unsafe —
            // поля u64 подряд, layout контролирует тест system_types.
            let mut bytes = Vec::with_capacity(matched.len() * core::mem::size_of::<ResDesc>());
            for d in &matched {
                for w in [d.kind, d.phys, d.len, d.flags, d.devid, d.badge] {
                    bytes.extend_from_slice(&w.to_le_bytes());
                }
            }
            slice.copy_out(usercopy, &bytes).map_err(SysError::Map)?;
            Ok::<usize, SysError>(copy_bytes)
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi;
    use crate::mock::{call, call_boot, setup_with, Ctx};
    use crate::syserr::{code, decode_error};
    use ksync::Mutex;
    use system_types::traits::usercopy::UserCopy;

    use system_types::boot::{RES_CACHE_UC, RES_MMIO, RES_R, RES_W};
    use system_types::traits::vm::MemoryFlags;

    use alloc::vec;

    /// UserCopy-мок: копию пишет в журнал (va, байты) — тест сверяет
    /// доехавшее в user-память побайтно.
    #[derive(Default)]
    struct RecordingUserCopy {
        to_user: Mutex<Vec<(usize, Vec<u8>)>>,
    }

    impl UserCopy for RecordingUserCopy {
        fn copy_from_user(&self, _va: usize, _dst: &mut [u8]) -> bool {
            true
        }

        fn copy_to_user(&self, va: usize, src: &[u8]) -> bool {
            self.to_user.lock().push((va, src.to_vec()));
            true
        }
    }

    /// Таблица-фикстура: 2 видовые (lapic/hpet) + 1 пер-устройственная.
    fn table() -> Vec<ResDesc> {
        vec![
            ResDesc {
                kind: RES_MMIO,
                phys: 0xFEE0_0000,
                len: 4096,
                flags: RES_R | RES_W | RES_CACHE_UC,
                devid: 0,
                badge: badge::LAPIC as u64,
            },
            ResDesc {
                kind: RES_MMIO,
                phys: 0xFED0_0000,
                len: 4096,
                flags: RES_R | RES_W | RES_CACHE_UC,
                devid: 0,
                badge: badge::HPET as u64,
            },
            ResDesc {
                kind: RES_MMIO,
                phys: 0xE110_0000,
                len: 0x1000,
                flags: RES_R | RES_W | RES_CACHE_UC,
                devid: 0x8000,
                badge: 0,
            },
        ]
    }

    const USER_PAGE: usize = 0x3000_0000;
    /// User-страница: запись разрешена, исполнение нет.
    const USER_RW: MemoryFlags = MemoryFlags::NO_EXEC;

    /// Замапить user-страницу в AS вызывающего (запись разрешена) —
    /// `UserSlice::validate` её найдёт трансляцией.
    fn map_user_page(c: &Ctx) {
        c.vm.lock().entries.push((USER_PAGE, 4096, USER_PAGE, USER_RW));
    }

    #[test]
    fn boot_cap_lookup_finds_only_live_caps_of_the_boot_owner() {
        use system_types::capability::{CapabilityData, KernelObjectIndex, encode_object_id};
        use system_types::kobject::IOPortKObj;

        let c = setup_with(4);
        let object_id = encode_object_id(IOPortKObj::OBJID, (8 << 16) | 0x6080);
        let cap = c.env.procs.with_process(c.pid, |p| {
            p.insert_owned::<IOPortKObj>(CapabilityData::new(object_id + 8)).unwrap();
            p.insert_owned::<IOPortKObj>(CapabilityData::new(object_id)).unwrap()
        }).unwrap();
        let key = [3, 0x20000, 0, 0x6080];
        let args = [key[0], key[1], key[2], key[3], 0, 0];
        let caps = BootCaps {
            owner: c.pid,
            entries: vec![BootCapBinding { key, handle: cap.handle(), object_id }],
        };
        let sc = c.env.syscall().with_boot_caps(&caps);
        assert_eq!(sc.boot_cap_lookup(&c.env.ctx(c.task, c.pid), &args).unwrap(), cap.handle());
        let foreign = c.env.ctx(c.task, ProcessId::default());
        assert!(matches!(sc.boot_cap_lookup(&foreign, &args), Err(SysError::Cap(CapError::NotFound))));

        c.env.procs.with_process(c.pid, |p| p.remove_owned_capability(cap)).unwrap().unwrap();
        assert!(matches!(
            sc.boot_cap_lookup(&c.env.ctx(c.task, c.pid), &args),
            Err(SysError::Cap(CapError::NotFound))
        ));
    }

    #[test]
    fn boot_info_query_len0_returns_selection_size() {
        let c = setup_with(4);
        let t = table();
        // Бейдж LAPIC: одна запись — 48 байт.
        let v = call_boot(
            &c,
            &t,
            None,
            abi::SYS_BOOT_INFO_QUERY,
            [badge::LAPIC, 0, 0, 0, 0, 0],
        );
        assert_eq!(v, 48);
        // Несуществующий бейдж — пустая выборка (нулевая длина).
        let v = call_boot(
            &c,
            &t,
            None,
            abi::SYS_BOOT_INFO_QUERY,
            [7, 0, 0, 0, 0, 0],
        );
        assert_eq!(v, 0);
        // Индексный селектор за границей — пустая выборка.
        let v = call_boot(
            &c,
            &t,
            None,
            abi::SYS_BOOT_INFO_QUERY,
            [badge::COUNT + 100, 0, 0, 0, 0, 0],
        );
        assert_eq!(v, 0);
    }

    #[test]
    fn boot_info_query_copies_descriptors_to_user() {
        let c = setup_with(4);
        map_user_page(&c);
        let t = table();
        let copy = RecordingUserCopy::default();
        // LAPIC: одна запись.
        let v = call_boot(
            &c,
            &t,
            Some(&copy),
            abi::SYS_BOOT_INFO_QUERY,
            [badge::LAPIC, USER_PAGE, 48, 0, 0, 0],
        );
        assert_eq!(decode_error(v), None, "копия в user-буфер обязана удаться");
        assert_eq!(v, 48);
        let (va, bytes) = copy.to_user.lock()[0].clone();
        assert_eq!(va, USER_PAGE);
        assert_eq!(bytes.len(), 48);
        // kind=RES_MMIO, phys=0xFEE0_0000 — первые 16 байт little-endian.
        assert_eq!(&bytes[0..8], &RES_MMIO.to_le_bytes());
        assert_eq!(&bytes[8..16], &0xFEE0_0000u64.to_le_bytes());
    }

    #[test]
    fn boot_info_query_index_mode_selects_one() {
        let c = setup_with(4);
        map_user_page(&c);
        let t = table();
        let copy = RecordingUserCopy::default();
        // selector = badge::COUNT + 2 -> запись №2 (пер-устройственная BAR).
        let v = call_boot(
            &c,
            &t,
            Some(&copy),
            abi::SYS_BOOT_INFO_QUERY,
            [badge::COUNT + 2, USER_PAGE, 48, 0, 0, 0],
        );
        assert_eq!(decode_error(v), None);
        assert_eq!(v, 48);
        let (_, bytes) = copy.to_user.lock()[0].clone();
        // devid = 0x8000 (BAR 00:01.0) — поле 5, офсет 32.
        assert_eq!(&bytes[32..40], &0x8000u64.to_le_bytes());
        // Флаги с UC-атрибутом — поле 4, офсет 24.
        assert_eq!(&bytes[24..32], &(RES_R | RES_W | RES_CACHE_UC).to_le_bytes());
    }

    #[test]
    fn boot_info_query_rejects_bad_len_and_ptr() {
        let c = setup_with(4);
        let t = table();
        // Некратная длина — BadArgument до всяких буферов.
        let v = call_boot(
            &c,
            &t,
            None,
            abi::SYS_BOOT_INFO_QUERY,
            [badge::LAPIC, 0, 7, 0, 0, 0],
        );
        assert_eq!(decode_error(v), Some(code::BAD_ARGUMENT));
        // Unmapped указатель — Map::NotMapped (userptr-контракт).
        let v = call_boot(
            &c,
            &t,
            Some(&RecordingUserCopy::default()),
            abi::SYS_BOOT_INFO_QUERY,
            [badge::LAPIC, USER_PAGE, 48, 0, 0, 0],
        );
        assert_eq!(decode_error(v), Some(code::MAP_NOT_MAPPED));
    }

    #[test]
    fn boot_info_query_without_seams_is_unavailable() {
        // Швы не подключены — честный Unavailable (и размер тоже из таблицы).
        let c = setup_with(4);
        let v = call(&c, abi::SYS_BOOT_INFO_QUERY, [0, 0, 0, 0, 0, 0]);
        assert_eq!(decode_error(v), Some(code::UNAVAILABLE));
    }
}
