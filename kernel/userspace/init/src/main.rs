//! init-пример юзерспейса nomad (фаза В, п.19/п.21).
//!
//! Поток:
//! 1. `BOOT_INFO_QUERY` по записям (индексные селекторы): двухфазно —
//!    размер, затем дескриптор в статический буфер .bss;
//! 2. сводка перечисления (видовые записи + BAR'ы с BDF) — экспорт
//!    `INIT_SUMMARY` для отладчика/смоука;
//! 3. `TIME_NOW`/`TIME_FREQ` — санитарная проверка швов (п.8);
//! 4. `TASK_EXIT(0)` — kill-путь п.7 (не возвращается).
//!
//! Пример нацелен на x86_64-unknown-none (свободностоящий ELF64 для
//! загрузчика nomad, PT_LOAD от 0x40000000). Раздача капов по IPC — это
//! п.21 (resproto + transport); здесь — перечисление и выход.

#![no_std]
#![no_main]

use libuserspace::boot::{self, ResDesc, RES_DESC_SIZE};
use libuserspace::time;
use libuserspace::task;

/// Максимальное число дескрипторов под перечисление (буфер в .bss —
/// статический: аллокатора в init нет).
const MAX_TABLE: usize = 48;

/// Таблица дескрипторов (заполняется BOOT_INFO_QUERY).
static mut TABLE: [ResDesc; MAX_TABLE] = [ResDesc::ZERO; MAX_TABLE];

/// Сводка перечисления — экспорт для отладчика/смоука.
#[unsafe(no_mangle)]
pub static mut INIT_SUMMARY: Summary = Summary::ZERO;

/// Итог перечисления устройств.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Summary {
    pub total: u64,
    pub mmio: u64,
    pub irq: u64,
    pub ioport: u64,
    pub fb: u64,
    pub devices: u64,
}

impl Summary {
    pub const ZERO: Summary = Summary {
        total: 0,
        mmio: 0,
        irq: 0,
        ioport: 0,
        fb: 0,
        devices: 0,
    };
}

/// Прочитать запись по индексному селектору (None — конец таблицы/отказ шва).
fn read_desc(index: usize) -> Option<ResDesc> {
    let sel = boot::index_selector(index);
    // Фаза 1: размер выборки (одна запись — 48 байт; 0 — таблица кончилась).
    if boot::query_size(sel).ok() != Some(RES_DESC_SIZE) {
        return None;
    }
    // Фаза 2: дескриптор в байтовый буфер, распаковка little-endian
    // (ядро кодирует поля u64 подряд — зеркало кодека).
    let mut bytes = [0u8; RES_DESC_SIZE];
    if boot::query_into(sel, &mut bytes).ok() != Some(RES_DESC_SIZE) {
        return None;
    }
    let mut w = [0u64; 6];
    for i in 0..6 {
        let chunk: [u8; 8] = bytes[i * 8..i * 8 + 8].try_into().unwrap();
        w[i] = u64::from_le_bytes(chunk);
    }
    if w[0] == 0 {
        return None; // пустая запись — конец
    }
    Some(ResDesc {
        kind: w[0],
        phys: w[1],
        len: w[2],
        flags: w[3],
        devid: w[4],
        badge: w[5],
    })
}

/// Перечислить таблицу в .bss; вернуть число прочитанных записей.
fn load_table() -> usize {
    let mut n = 0usize;
    // SAFETY: единственный поток init до старта каких-либо серверов;
    // статические буферы .bss, запись последовательная.
    let table = unsafe { &mut *core::ptr::addr_of_mut!(TABLE) };
    while n < MAX_TABLE {
        match read_desc(n) {
            Some(d) => table[n] = d,
            None => break,
        }
        n += 1;
    }
    n
}

/// Сводка по прочитанной таблице (устройства — уникальные BDF).
fn summarize(n: usize) -> Summary {
    // SAFETY: таблица заполнена до n; читаем только.
    let table = unsafe { &*core::ptr::addr_of!(TABLE) };
    let mut s = Summary::ZERO;
    s.total = n as u64;
    for d in &table[..n] {
        match d.kind {
            boot::RES_MMIO => s.mmio += 1,
            boot::RES_IRQ => s.irq += 1,
            boot::RES_IOPORT => s.ioport += 1,
            boot::RES_FB => s.fb += 1,
            _ => {}
        }
    }
    // Уникальные BDF (несколько BAR одного устройства — один девайс).
    for i in 0..n {
        let devid = table[i].devid;
        if devid == 0 {
            continue;
        }
        let first = (0..i).all(|j| table[j].devid != devid);
        if first {
            s.devices += 1;
        }
    }
    s
}

/// Точка входа (стек мапит загрузчик на USER_STACK_TOP).
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let n = load_table();
    let summary = summarize(n);
    // SAFETY: единственный поток; экспорт для отладчика.
    unsafe { *core::ptr::addr_of_mut!(INIT_SUMMARY) = summary };

    // Санитарные швы п.8: шкала времени живая (результат в отчёт).
    let now = time::time_now().unwrap_or(0);
    let freq = time::time_freq().unwrap_or(0);
    let _ = (now, freq);

    // Смоук-критерий v3: «init перечисляет устройства из BOOT_INFO_QUERY».
    task::task_exit(0)
}

/// panic-обработчик freestanding-бинарника: выход с кодом 1 (serial-вывода
/// из юзера в этой итерации нет — консоль появится с п.21/fb-сервером).
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    task::task_exit(1)
}
