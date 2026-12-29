//! XSAVE-кадр юзера (И11, шаг 11): контекст FPU/SSE/AVX пользовательских
//! задач.
//!
//! # Контракт «ядро без SSE» (И11) — фундамент схемы
//!
//! Бинарник ядра собирается под `x86_64-unknown-none` (soft-float): LLVM
//! не эмитит XMM-инструкций, поэтому на всём пути юзер → ядро → юзер
//! регистры XMM/YMM принадлежат ТОЛЬКО юзерской задаче — ни syscall-вход,
//! ни IRQ-стабы, ни Rust-код ядра их не портят. Отсюда дешёвая стратегия:
//! кадр трогаем ТОЛЬКО при переключении задач — ровно две точки в
//! диспетчере:
//!
//! * [`switch_out`] — уходящая задача: XSAVE в её кадр (ctx уходящей ещё
//!   в GS-слоте текущего CPU);
//! * [`switch_in`] — приходящая: XRSTOR из её кадра.
//!
//! Прямой syscall-путь (Returned) и IRQ-разворот без свитча кадр не
//! трогают: задача возвращается к своим же регистрам — портить нечего.
//! Первый вход: кадр выделяется обнулённым, XRSTOR из области с
//! XSTATE_BV=0 сам кладёт init-состояние компонентов — кроме MXCSR. Его он
//! берёт из памяти всегда (SDM, т. 1, 13.8.1), поэтому перед первым входом
//! слово пишет [`first_entry`]: ноль размаскировал бы все исключения SSE,
//! и первая же неточная операция убила бы задачу (#XM). Эмулятор TCG в этом
//! месте мягче процессора: там ошибка не видна.
//!
//! # Режимы ([`FpuMode`])
//!
//! * `Xsave` — CR4.OSFXSR + CR4.OSXSAVE, XCR0 = x87|SSE|AVX (если есть);
//!   размер кадра — CPUID.(0x0D, 0).EBX, читается ПОСЛЕ включения XCR0
//!   (EBX — размер под ТЕКУЩИЙ набор XCR0).
//! * `Fxsave` — легаси без XSAVE (FXSR входит в базу x86-64): кадр 512Б,
//!   «первый вход» — fninit + ldmxcsr (нулевая FXSAVE-область не является
//!   валидным состоянием — в отличие от заголовка XSAVE).
//! * `Off` — нет FXSR (на x86-64 недостижимо; страховка): кадры не
//!   выдаются, юзерский FPU-код ловит исключение и умирает по
//!   фолт-контракту п.6.
//!
//! # Пер-CPU часть
//!
//! CR4/XCR0 — per-CPU регистры: [`init_cpu`] зовёт КАЖДЫЙ CPU (BSP в
//! boot-цепочке, AP — в ap_init). Статические параметры (режим/размер/
//! маска компонентов) заполняет BSP (Once) — они архитектурно одинаковы
//! для всех CPU машины.
//!
//! # Безопасность данных
//!
//! Кадр — живые данные юзера в ядре; следующему он достанется
//! обнулённым: это делает выдача (CWE-226). Выравнивание кадра — страница (требование
//! XSAVE — 64Б, страница покрывает с запасом).

use spin::Once;

use crate::Context;

/// Конкретный тип CPUID-обёртки этого CPU (raw-cpuid 11: `CpuId<R>`).
type CpuIdNative = raw_cpuid::CpuId<raw_cpuid::CpuIdReaderNative>;

/// Режим FPU-контекста юзера (выбирает [`probe`] по CPUID).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum FpuMode {
    /// XSAVE/XRSTOR + XCR0 (x87|SSE|AVX).
    Xsave = 1,
    /// Легаси FXSAVE/FXRSTOR, кадр 512Б.
    Fxsave = 2,
    /// FPU юзеру недоступен (недостижимо на x86-64; страховка).
    Off = 0,
}

/// Компоненты XCR0: x87 и SSE обязательны, AVX — по наличию.
const XCR0_X87: u64 = 1 << 0;
const XCR0_SSE: u64 = 1 << 1;
const XCR0_AVX: u64 = 1 << 2;
/// AVX-512 state (2026-12-09): opmask k0-k7, the upper halves of
/// ZMM0-15, ZMM16-31. Enabled all three or none (xsetbv refuses a
/// partial set), and only on top of AVX. AMX is left off: its tile
/// data is 8 KiB per task and wants XFD-based lazy allocation.
const XCR0_AVX512: u64 = (1 << 5) | (1 << 6) | (1 << 7);

/// MXCSR init-состояние (все исключения замаскированы, округление
/// nearest-even) — для fninit-пути режима Fxsave. Слово в статике:
/// ldmxcsr принимает только операнд памяти.
static MXCSR_INIT_WORD: u32 = 0x1F80;

/// Init-состояние FPU напрямую в регистры (fninit + MXCSR): для первого
/// входа задачи в легаси-режиме (нулевая FXSAVE-область невалидна).
fn fpu_reset() {
    // SAFETY: fninit сбрасывает x87 без побочных эффектов вне FPU.
    unsafe {
        core::arch::asm!("fninit", options(nostack, preserves_flags));
    }
    // SAFETY: слово в статике, rip-относительное чтение — без стека.
    unsafe {
        core::arch::asm!(
            "ldmxcsr dword ptr [rip + {m}]",
            m = sym MXCSR_INIT_WORD,
            options(nostack, preserves_flags),
        );
    }
}

/// Минимальный XSAVE-кадр: legасy-часть 512Б + заголовок 64Б.
const XSAVE_MIN: usize = 576;

/// Глобальные параметры FPU (архитектурно едины для всех CPU).
struct FpuGlobals {
    mode: FpuMode,
    /// Размер кадра юзера в байтах (порядок аллокации — [`frame_order`]).
    area_bytes: usize,
    /// Маска компонентов для xsave/xrstor (EDX:EAX).
    components: u64,
    /// XSAVEOPT is available: the save skips components unchanged since
    /// the area's last XRSTOR and those in their init state.
    opt: bool,
}

static FPU: Once<FpuGlobals> = Once::new();

/// Запись глобального состояния (BSP).
fn publish(mode: FpuMode, area_bytes: usize, components: u64, opt: bool) -> &'static FpuGlobals {
    FPU.call_once(|| FpuGlobals {
        mode,
        area_bytes,
        components,
        opt,
    });
    FPU.get().expect("только что заполнили")
}

/// Инициализация CPU: включить CR4/XCR0 по CPUID и зафиксировать
/// глобальные параметры (BSP; AP повторяет только CR4/XCR0 — статик уже
/// заполнен). Вызывается boot-цепочкой ДО первого входа в юзер.
///
/// Глобальная часть заполняется ОДИН раз (BSP первым вызовом);
/// per-CPU часть (CR4/XCR0) выполняется каждым CPU.
pub fn init_cpu() -> FpuMode {
    let cpu = raw_cpuid::CpuId::new();
    let mode = probe_mode(&cpu);
    match mode {
        FpuMode::Xsave => {
            // XCR0-бит AVX включаем, только если CPUID его допускает
            // (иначе xsetbv даст #GP).
            let mut mask = XCR0_X87 | XCR0_SSE;
            let fi = cpu.get_feature_info();
            let has_avx = fi.is_some_and(|f| f.has_avx());
            let allowed = cpuid_0d_eax();
            if has_avx && allowed & XCR0_AVX != 0 {
                mask |= XCR0_AVX;
                let has_avx512 = cpu.get_extended_feature_info().is_some_and(|f| f.has_avx512f());
                if has_avx512 && allowed & XCR0_AVX512 == XCR0_AVX512 {
                    mask |= XCR0_AVX512;
                }
            }
            enable_cr4_osxsave();
            set_xcr0(mask);
            // Размер — под ТЕКУЩИЙ XCR0 (читать строго после xsetbv).
            let size = cpuid_0d_size().max(XSAVE_MIN);
            // Every run of a task starts with XRSTOR from its own area
            // (switch_in), and the kernel never writes an area between
            // its XRSTOR and the next save — XSAVEOPT's condition.
            let opt = raw_cpuid::native_cpuid::cpuid_count(0x0D, 1).eax & 1 != 0;
            publish(FpuMode::Xsave, size, mask, opt);
        }
        FpuMode::Fxsave => {
            enable_cr4_osfxsr();
            publish(FpuMode::Fxsave, 512, 0, false);
        }
        FpuMode::Off => {
            publish(FpuMode::Off, 0, 0, false);
        }
    }
    mode
}

/// Чистая часть [`init_cpu`] — выбор режима по CPUID (тестируется на
/// host без железа).
fn probe_mode(cpu: &CpuIdNative) -> FpuMode {
    let fi = cpu.get_feature_info();
    if fi.as_ref().is_some_and(|f| f.has_xsave()) {
        return FpuMode::Xsave;
    }
    if fi.as_ref().is_some_and(|f| f.has_fxsave_fxstor()) {
        return FpuMode::Fxsave;
    }
    FpuMode::Off
}

/// CPUID.(0x0D, 0).EAX — XCR0-биты, допускаемые процессором.
fn cpuid_0d_eax() -> u64 {
    raw_cpuid::native_cpuid::cpuid_count(0x0D, 0).eax as u64
}

/// CPUID.(0x0D, 0).EBX — размер кадра под текущий XCR0.
fn cpuid_0d_size() -> usize {
    raw_cpuid::native_cpuid::cpuid_count(0x0D, 0).ebx as usize
}

// ---------- регистры (тонкие asm-обёртки, стиль regs.rs) ----------

/// Прочитать CR4.
#[inline]
pub fn read_cr4() -> u64 {
    let v: u64;
    // SAFETY: mov cr4 — чтение привилегированного регистра, побочных
    // эффектов нет.
    unsafe {
        core::arch::asm!("mov {v}, cr4", v = out(reg) v, options(nomem, nostack, preserves_flags));
    }
    v
}

/// Записать CR4 (RMW делает вызывающий).
///
/// # Safety
/// Значение обязано сохранять зарезервированные биты (читай-меняй-пиши).
#[inline]
pub unsafe fn write_cr4(v: u64) {
    // SAFETY: контракт вызывающего (RMW, битовый набор).
    unsafe {
        core::arch::asm!("mov cr4, {v}", v = in(reg) v, options(nostack, preserves_flags));
    }
}

/// Установить биты CR4 (RMW: читай-или-пиши).
fn set_cr4_bits(bits: u64) {
    let v = read_cr4() | bits;
    // SAFETY: RMW поверх прочитанного значения — зарезервированные биты
    // сохранены (только добавляем OSFXSR/OSXSAVE).
    unsafe { write_cr4(v) }
}

/// CR4.OSFXSR (бит 9).
const CR4_OSFXSR: u64 = 1 << 9;
/// CR4.OSXSAVE (бит 18).
const CR4_OSXSAVE: u64 = 1 << 18;

fn enable_cr4_osfxsr() {
    set_cr4_bits(CR4_OSFXSR);
}

fn enable_cr4_osxsave() {
    set_cr4_bits(CR4_OSFXSR | CR4_OSXSAVE);
}

/// Записать XCR0 (индекс 0) — `xsetbv` (требует CR4.OSXSAVE).
fn set_xcr0(bits: u64) {
    // SAFETY: OSXSAVE только что включён; биты допускаются CPUID
    // (x87|SSE обязательны, AVX — по наличию) — #GP невозможен.
    unsafe {
        core::arch::asm!(
            "xsetbv",
            in("ecx") 0u32,
            in("rax") (bits & 0xFFFF_FFFF) as u32,
            in("rdx") (bits >> 32) as u32,
            options(nostack),
        );
    }
}

// ---------- параметры (после init) ----------

/// Режим (до [`init_cpu`] — Off).
pub fn mode() -> FpuMode {
    FPU.get().map(|g| g.mode).unwrap_or(FpuMode::Off)
}

/// FPU юзеру доступен (кадры выдаются).
pub fn enabled() -> bool {
    mode() != FpuMode::Off
}

/// The XCR0 components saved and restored per task (0 — not XSAVE).
pub fn components() -> u64 {
    FPU.get().map(|g| g.components).unwrap_or(0)
}

/// Размер XSAVE-кадра юзера в байтах (0 — FPU недоступен).
pub fn area_bytes() -> usize {
    FPU.get().map(|g| g.area_bytes).unwrap_or(0)
}

/// Порядок блока кадров под кадр FPU (log2 от числа 4К-кадров):
/// 0 — для XSAVE-кадра до 4К включительно (обычный случай), выше — для
/// больших наборов (AMX и проч.).
pub fn frame_order() -> u8 {
    let bytes = area_bytes();
    if bytes == 0 {
        return 0;
    }
    let frames = (bytes + 0xFFF) >> 12;
    frames.next_power_of_two().trailing_zeros() as u8
}

/// Число 4К-кадров под кадр (для трассировки).
pub fn frame_count() -> usize {
    1usize << frame_order()
}

// ---------- кадр: сохранение/восстановление ----------

/// XSAVE-кадр в кадре задачи Context: адрес обнулённой страницы HHDM
/// (или 0 — кадра нет: idle/заглушки/моки; FPU-свитч пропускается).
///
/// # Safety
/// Память кадра принадлежит задаче, выровнена на 64Б (гарантирует
/// страничная гранулярность выдачи) и живёт до конца задачи.
unsafe fn save_xsave(area: *mut u8, components: u64, opt: bool) {
    debug_assert_eq!(area as usize & 63, 0, "XSAVE-кадр не выровнен на 64Б");
    if opt {
        // SAFETY: as below; XSAVEOPT has the same operands.
        unsafe {
            core::arch::asm!(
                "xsaveopt64 [rdi]",
                in("rdi") area,
                in("rax") (components & 0xFFFF_FFFF) as u32,
                in("rdx") (components >> 32) as u32,
            );
        }
        return;
    }
    // SAFETY: контракт кадра; маска компонентов — из XCR0.
    unsafe {
        core::arch::asm!(
            "xsave64 [rdi]",
            in("rdi") area,
            in("rax") (components & 0xFFFF_FFFF) as u32,
            in("rdx") (components >> 32) as u32,
        );
    }
}

/// Смещение MXCSR в легаси-области кадра.
const MXCSR_OFFSET: usize = 24;

/// Готовит обнулённый кадр к первому XRSTOR (см. шапку модуля).
///
/// # Safety
/// Кадр выставлен задаче и ещё не загружался.
unsafe fn first_entry(area: *mut u8) {
    // SAFETY: слово лежит внутри кадра, кадр выровнен на 64Б.
    unsafe { area.add(MXCSR_OFFSET).cast::<u32>().write(MXCSR_INIT_WORD) };
}

/// XRSTOR из кадра: XSTATE_BV=0 в заголовке — процессор кладёт
/// init-состояние компонентов (кадр выдан обнулённым).
///
/// # Safety
/// Кадр задачи валиден (обнулён при выдаче или заполнен xsave).
unsafe fn restore_xsave(area: *const u8, components: u64) {
    debug_assert_eq!(area as usize & 63, 0, "XSAVE-кадр не выровнен на 64Б");
    // SAFETY: контракт кадра.
    unsafe {
        core::arch::asm!(
            "xrstor64 [rdi]",
            in("rdi") area,
            in("rax") (components & 0xFFFF_FFFF) as u32,
            in("rdx") (components >> 32) as u32,
        );
    }
}

/// FXSAVE в кадр (легаси-режим, 512Б).
///
/// # Safety
/// Кадр задачи валиден и выровнен (страница).
unsafe fn save_fxsave(area: *mut u8) {
    debug_assert_eq!(area as usize & 15, 0, "FXSAVE-кадр не выровнен на 16Б");
    // SAFETY: контракт кадра.
    unsafe {
        core::arch::asm!("fxsave64 [rdi]", in("rdi") area);
    }
}

/// FXRSTOR из кадра (легаси-режим).
///
/// # Safety
/// Кадр содержит валидное состояние (заполнялся fxsave).
unsafe fn restore_fxsave(area: *const u8) {
    debug_assert_eq!(area as usize & 15, 0, "FXSAVE-кадр не выровнен на 16Б");
    // SAFETY: контракт кадра.
    unsafe {
        core::arch::asm!("fxrstor64 [rdi]", in("rdi") area);
    }
}

/// Выгрузить FPU-состояние уходящей задачи в её кадр (И11).
///
/// Зовётся диспетчером ПЕРЕД переключением: регистры XMM в этот момент
/// всё ещё принадлежат уходящей задаче (ядро их не трогало — контракт
/// «ядро без SSE»). Кадр обязан быть выставлен spawn-клеем до enqueue.
///
/// # Safety
/// `ctx` — живой кадр уходящей задачи этого CPU; кадр (если выставлен)
/// валиден и никому больше не принадлежит.
pub unsafe fn switch_out(ctx: &mut Context) {
    let area = ctx.fpu_area as usize;
    if area == 0 {
        return; // кадра нет (idle/заглушки/моки) — FPU-свитч пропускается
    }
    match mode() {
        FpuMode::Xsave => {
            let g = FPU.get().expect("init_cpu обязан был заполнить");
            // SAFETY: контракт кадра уходящей задачи.
            unsafe { save_xsave(area as *mut u8, g.components, g.opt) };
        }
        FpuMode::Fxsave => {
            // SAFETY: контракт кадра уходящей задачи.
            unsafe { save_fxsave(area as *mut u8) };
        }
        FpuMode::Off => return,
    }
    // После xsave в кадре живое состояние: чистый кадр легитимно xrstor'ится.
    ctx.fpu_valid = 1;
}

/// Загрузить FPU-состояние входящей задачи из её кадра (И11).
///
/// XSAVE-режим: XRSTOR из кадра — обнулённый (XSTATE_BV=0) даёт
/// init-состояние, сохранённый — живое; до первого входа в кадр пишется
/// MXCSR ([`first_entry`]).
/// FXSAVE-режим: нулевой кадр невалиден — до первого сохранения вход
/// идёт через fninit+ldmxcsr.
///
/// # Safety
/// `ctx` — живой кадр входящей задачи этого CPU; кадр (если выставлен)
/// валиден и никому больше не принадлежит.
pub unsafe fn switch_in(ctx: &mut Context) {
    let area = ctx.fpu_area as usize;
    if area == 0 {
        return;
    }
    match mode() {
        FpuMode::Xsave => {
            let g = FPU.get().expect("init_cpu обязан был заполнить");
            if ctx.fpu_valid == 0 {
                // SAFETY: контракт кадра входящей задачи.
                unsafe { first_entry(area as *mut u8) };
            }
            // SAFETY: кадр обнулён при выдаче либо заполнен xsave.
            unsafe { restore_xsave(area as *const u8, g.components) };
        }
        FpuMode::Fxsave => {
            if ctx.fpu_valid != 0 {
                // SAFETY: кадр заполнен fxsave (задача уже исполнялась).
                unsafe { restore_fxsave(area as *const u8) };
            } else {
                fpu_reset();
            }
        }
        FpuMode::Off => return,
    }
    ctx.fpu_valid = 1;
}

// ---------- диагностика ----------

/// Режим для трассировки boot'а (BSP).
pub fn describe() -> &'static str {
    match mode() {
        FpuMode::Xsave if FPU.get().is_some_and(|g| g.opt) => "xsaveopt",
        FpuMode::Xsave => "xsave",
        FpuMode::Fxsave => "fxsave",
        FpuMode::Off => "off",
    }
}

// ---------- Тесты (host) ----------

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;

    /// Матрица выбора режима по CPUID-флагам (чистая логика probe).
    /// FakeCpuId в raw-cpuid 11 недоступен из коробки — проверяем решение
    /// через реальные флаги host'а: режим обязан соответствовать наличию
    /// XSAVE/FXSR (на любом x86-64 FXSR есть минимум в легаси-ветке).
    #[test]
    fn probe_mode_matches_host_cpuid() {
        let cpu = raw_cpuid::CpuId::new();
        let fi = cpu.get_feature_info().expect("leaf 1 есть всегда");
        let mode = probe_mode(&cpu);
        if fi.has_xsave() {
            assert_eq!(mode, FpuMode::Xsave);
        } else if fi.has_fxsave_fxstor() {
            assert_eq!(mode, FpuMode::Fxsave);
        } else {
            assert_eq!(mode, FpuMode::Off);
        }
    }

    /// frame_order: обычные размеры XSAVE (576..4К) — один кадр (порядок
    /// 0); >4К — следующая степень двойки. 0 — 0.
    #[test]
    fn frame_order_covers_big_areas() {
        // Локальная копия формулы (статик FPU на host-тестах не заполнен
        // реальным init_cpu — CR4 не трогаем из юнит-тестов).
        let order_of = |bytes: usize| -> u8 {
            if bytes == 0 {
                return 0;
            }
            let frames = (bytes + 0xFFF) >> 12;
            frames.next_power_of_two().trailing_zeros() as u8
        };
        assert_eq!(order_of(0), 0);
        assert_eq!(order_of(576), 0);
        assert_eq!(order_of(4096), 0);
        assert_eq!(order_of(4097), 1);
        assert_eq!(order_of(10_240), 2);
        assert_eq!(order_of(16_384), 2);
    }

    /// До init_cpu (в тестах — не звали) режим Off и кадры не выдаются:
    /// switch_out/switch_in на заглушке ctx с area=0 — полный no-op.
    #[test]
    fn switch_hooks_skip_without_frame() {
        let mut ctx = Context::default();
        assert_eq!(ctx.fpu_area, 0);
        // SAFETY: area=0 — выход до всяких инструкций.
        unsafe { super::switch_out(&mut ctx) };
        unsafe { super::switch_in(&mut ctx) };
        assert_eq!(ctx.fpu_valid, 0, "no-op не помечает кадр живым");
    }

    /// XSAVE-режим на host (OSXSAVE выставлен ОС): сохранение/восстановление
    /// xmm-регистров через кадр. Реальные инструкции — только если host
    /// умеет XSAVE, иначе тест честно пропускается.
    #[test]
    fn xsave_roundtrip_preserves_xmm() {
        if !std::arch::is_x86_feature_detected!("xsave") {
            return; // машина без XSAVE (legаси-ветка покрыта probe-тестом)
        }
        // Маска компонентов: включённые ОС биты x87|SSE|AVX (xrstor с
        // неподдерживаемыми битами — #GP).
        let mask = raw_cpuid::native_cpuid::cpuid_count(0x0D, 0).eax as u64 & 0b111;
        assert_ne!(mask, 0, "x87 обязателен");

        #[repr(align(64))]
        struct Area([u8; 4096]);
        let area = Box::leak(Box::new(Area([0u8; 4096])));
        let base = area.0.as_mut_ptr();
        const MARKER: u64 = 0xfeed_beef_cafe_f00d;
        // SAFETY: кадр выровнен на 64Б и принадлежит тесту; xmm-регистры
        // caller-saved — портить их в тесте безопасно.
        unsafe {
            // Значение «задачи» в xmm0.
            core::arch::asm!("movq xmm0, {v}", v = in(reg) MARKER, options(nostack));
            super::save_xsave(base, mask, false);
            // «Ядро» затирает xmm0 (в реальном ядре без SSE этого не
            // бывает — симуляция чужой задачи).
            core::arch::asm!("pxor xmm0, xmm0", options(nostack));
            super::restore_xsave(base, mask);
            let got: u64;
            core::arch::asm!("movq {got}, xmm0", got = out(reg) got, options(nostack));
            assert_eq!(got, MARKER, "xmm0 не пережил свитч");
        }
    }

    /// XSAVEOPT, as the switch uses it: xrstor from the area, a live
    /// register changed, xsaveopt, another task's value, xrstor — the
    /// change survives; an unchanged run (nothing modified since the
    /// xrstor) also restores the same value.
    #[test]
    fn xsaveopt_roundtrip_preserves_xmm() {
        if !std::arch::is_x86_feature_detected!("xsaveopt") {
            return;
        }
        let mask = raw_cpuid::native_cpuid::cpuid_count(0x0D, 0).eax as u64 & 0b111;
        #[repr(align(64))]
        struct Area([u8; 4096]);
        let area = Box::leak(Box::new(Area([0u8; 4096])));
        let base = area.0.as_mut_ptr();
        // SAFETY: as in the XSAVE test above.
        unsafe {
            super::first_entry(base);
            super::restore_xsave(base, mask); // the task's run begins
            core::arch::asm!("movq xmm0, {v}", v = in(reg) 0x1111u64, options(nostack));
            super::save_xsave(base, mask, true);
            core::arch::asm!("pxor xmm0, xmm0", options(nostack));
            super::restore_xsave(base, mask);
            super::save_xsave(base, mask, true); // nothing changed
            core::arch::asm!("pxor xmm0, xmm0", options(nostack));
            super::restore_xsave(base, mask);
            let got: u64;
            core::arch::asm!("movq {got}, xmm0", got = out(reg) got, options(nostack));
            assert_eq!(got, 0x1111, "xmm0 survives xsaveopt");
        }
    }

    /// A task's first entry leaves every SSE exception masked. Without
    /// `first_entry` XRSTOR loads MXCSR = 0 from the zeroed frame, whatever
    /// XSTATE_BV says, and the first inexact result is a #XM.
    #[test]
    fn the_first_entry_masks_sse_exceptions() {
        if !std::arch::is_x86_feature_detected!("xsave") {
            return;
        }
        let mask = raw_cpuid::native_cpuid::cpuid_count(0x0D, 0).eax as u64 & 0b111;
        #[repr(align(64))]
        struct Area([u8; 4096]);
        let area = Box::leak(Box::new(Area([0u8; 4096])));
        let mxcsr = || {
            let mut word = 0u32;
            // SAFETY: stmxcsr writes four bytes.
            unsafe { core::arch::asm!("stmxcsr dword ptr [{p}]", p = in(reg) &mut word, options(nostack)) };
            word
        };
        let mut ctx = Context::default();
        ctx.set_fpu_area(area.0.as_mut_ptr() as usize);
        assert_eq!(ctx.fpu_valid, 0);
        // SAFETY: the frame is this test's; xmm registers are caller-saved.
        unsafe {
            super::first_entry(ctx.fpu_area as *mut u8);
            super::restore_xsave(ctx.fpu_area as *const u8, mask);
        }
        assert_eq!(mxcsr(), 0x1F80);
        assert_eq!(core::hint::black_box(1.0f32) / core::hint::black_box(3.0f32), 1.0 / 3.0);
    }

    /// Обнулённый кадр (XSTATE_BV=0): XRSTOR кладёт init-состояние.
    /// xsave после него пишет легитимные данные: FCW=0x37F (init x87),
    /// XSTATE_BV=0 — «все компоненты в init»; после ГРЯЗНОГО xmm-регистра
    /// XSTATE_BV получает бит SSE — кадр несёт живое состояние. Это и есть
    /// контракт «первого входа» задачи: обнулённый кадр легален всегда.
    #[test]
    fn zeroed_area_xrstor_then_xsave_legalizes_frame() {
        if !std::arch::is_x86_feature_detected!("xsave") {
            return;
        }
        // x87|SSE: после xrstor (init) и записи в xmm — SSE-компонент
        // обязан засветиться в XSTATE_BV (бит 1).
        let mask = raw_cpuid::native_cpuid::cpuid_count(0x0D, 0).eax as u64 & 0b011;
        assert_ne!(mask, 0);

        #[repr(align(64))]
        struct Area([u8; 4096]);
        let area = Box::leak(Box::new(Area([0u8; 4096])));
        let base = area.0.as_ptr() as *mut u8;
        // XSTATE_BV — смещение 512 внутри кадра (заголовок XSAVE).
        let xstate_bv = |p: *const u8| unsafe { core::ptr::read_volatile(p.add(512) as *const u64) };
        let fcw = |p: *const u8| unsafe { core::ptr::read_volatile(p as *const u16) };
        assert_eq!(xstate_bv(base), 0, "новый кадр должен быть чистым");
        // SAFETY: кадр теста выровнен и обнулён.
        unsafe {
            super::first_entry(base);
            super::restore_xsave(base, mask); // init-состояние в регистры
            super::save_xsave(base, mask, false); // и обратно в кадр
        }
        assert_eq!(fcw(base), 0x037F, "init-FCW в легаси-области кадра");
        assert_eq!(xstate_bv(base), 0, "init-компоненты: XSTATE_BV=0");
        // Грязный xmm (компонент SSE покинул init) — XSTATE_BV ≠ 0.
        // SAFETY: кадр валиден; xmm-регистры caller-saved.
        unsafe {
            core::arch::asm!("movq xmm0, {v}", v = in(reg) 1u64, options(nostack));
            super::save_xsave(base, mask, false);
        }
        assert_ne!(xstate_bv(base), 0, "живое состояние обязано маркироваться");
    }
}
