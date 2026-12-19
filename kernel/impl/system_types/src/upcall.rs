//! Доставка исключений и толчков в поток (PLAN 5.3, 2026-12-11).
//!
//! Ядро не знает POSIX и не знает SEH: оно кладёт на пользовательский
//! стек потока кадр [`UpcallFrame`] и передаёт управление зарегистрированной
//! точке входа (`THREAD_UPCALL_SET`). Возврат — `UPCALL_RETURN(frame)`,
//! который восстанавливает регистры и блокировку из кадра (его можно править:
//! так делают `siglongjmp`, `SetThreadContext`, «починить и продолжить»).
//!
//! Этот модуль — чистая логика над [`UserRegs`] и [`UserCopy`]: её
//! гоняют host-тесты; три точки доставки в ядре (выход из сисколла,
//! таймерный тик, синхронный фолт) только переводят кадр архитектуры в
//! `UserRegs` и обратно.

use crate::traits::usercopy::UserCopy;

/// Сколько байт под rsp занимает red zone SysV ABI: листовая функция
/// держит там данные без сдвига rsp — кадр обязан лечь ниже.
pub const RED_ZONE: u64 = 128;
/// Верхняя граница канонической пользовательской половины адресов.
pub const USER_TOP: u64 = 1 << 47;
/// Биты RFLAGS, которые пользователь вправе задавать при возврате:
/// CF PF AF ZF SF DF OF. IOPL, NT, VM, TF, IF определяет ядро.
pub const USER_RFLAGS_MASK: u64 = 0x0CD5;
/// RFLAGS потока, входящего в обработчик: IF=1, бит 1 всегда 1, DF=0.
pub const ENTRY_RFLAGS: u64 = 0x202;

/// Полный пользовательский кадр регистров, не зависящий от архитектуры
/// ядра (x86-64 поля; другие архитектуры отображают свои).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserRegs {
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
}

/// Кадр upcall на пользовательском стеке. ABI: `nomad.h`
/// (`nomad_upcall_frame`), libposix строит на нём `ucontext`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpcallFrame {
    /// Причина: младшие 32 бита — вектор исключения (0xFFFF_FFFF —
    /// толчок `TASK_KICK`), старшие — код ошибки фолта.
    pub reason: u64,
    /// Адрес фолта (CR2 для #PF; иначе 0).
    pub fault_addr: u64,
    /// Блокировка ДО входа (0/1) — `UPCALL_RETURN` вернёт её.
    pub blocked: u64,
    /// Выравнивание кадра; нуль.
    pub reserved: u64,
    pub regs: UserRegs,
}

/// Размер кадра на стеке.
pub const UPCALL_FRAME_SIZE: usize = core::mem::size_of::<UpcallFrame>();
/// Слово причины толчка.
pub const REASON_KICK: u64 = 0xFFFF_FFFF;

/// Конфигурация upcall потока: точка входа и альтернативный стек.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpcallCfg {
    /// 0 — upcall не зарегистрирован.
    pub entry: u64,
    pub alt_base: u64,
    pub alt_len: u64,
}

/// Адрес, который можно отдать `iretq`/`sysretq` как rip или rsp:
/// пользовательская половина. Неканонический rip даёт #GP внутри самой
/// инструкции возврата, ещё в CPL0 (у `sysretq` на Intel — уже со
/// стеком пользователя, класс CVE-2012-0217).
pub fn canonical_user(addr: u64) -> bool {
    addr != 0 && addr < USER_TOP
}

impl UpcallCfg {
    /// Корректна ли конфигурация (вход — пользовательский адрес,
    /// альтернативный стек — целиком в пользовательской половине).
    pub fn valid(&self) -> bool {
        canonical_user(self.entry)
            && (self.alt_len == 0
                || (canonical_user(self.alt_base)
                    && self.alt_len >= 2 * UPCALL_FRAME_SIZE as u64
                    && self
                        .alt_base
                        .checked_add(self.alt_len)
                        .is_some_and(|end| end <= USER_TOP)))
    }

    fn on_alt_stack(&self, rsp: u64) -> bool {
        self.alt_len != 0 && rsp > self.alt_base && rsp <= self.alt_base + self.alt_len
    }
}

/// Результат сборки кадра.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivered {
    /// Регистры потока на входе в обработчик.
    pub regs: UserRegs,
    /// Адрес кадра на стеке (ровно тот, что в rsi обработчика).
    pub frame_addr: u64,
}

/// Собрать кадр на стеке потока и вернуть регистры входа в
/// обработчик. `None` — записать кадр не удалось (стек не отображён,
/// read-only, переполнен): вызывающий откатывается на прежний путь
/// (fault-bind/kill). Частичная запись безвредна — она ниже rsp.
/// После первой ошибки записи `prepare` получает точный диапазон
/// кадра и адреса возврата, чтобы закоммитить страницы перед повтором.
///
/// Соглашение входа: rdi = причина, rsi = адрес кадра, rdx = fault_addr;
/// rsp выровнен как при `call` (rsp % 16 == 8), по [rsp] — адрес
/// возврата 0: обработчик не возвращается, а зовёт `UPCALL_RETURN`.
pub fn build_frame(
    cfg: &UpcallCfg,
    regs: &UserRegs,
    fault_addr: u64,
    reason: u64,
    blocked: bool,
    uc: &dyn UserCopy,
    prepare: impl FnOnce(core::ops::Range<usize>),
) -> Option<Delivered> {
    if !cfg.valid() {
        return None;
    }
    // База стека: уже на альтернативном — продолжаем ниже (вложенность),
    // иначе при заданном altstack — его вершина; иначе стек потока.
    let top = if cfg.alt_len != 0 && !cfg.on_alt_stack(regs.rsp) {
        cfg.alt_base + cfg.alt_len
    } else {
        regs.rsp.checked_sub(RED_ZONE)?
    };
    let frame_addr = top.checked_sub(UPCALL_FRAME_SIZE as u64)? & !0xF;
    let sp = frame_addr.checked_sub(8)?;
    let end = frame_addr.checked_add(UPCALL_FRAME_SIZE as u64)?;
    let floor = if cfg.on_alt_stack(regs.rsp) { cfg.alt_base } else { 0 };
    if sp <= floor || !canonical_user(sp) || end > USER_TOP {
        return None;
    }
    let frame = UpcallFrame {
        reason,
        fault_addr,
        blocked: u64::from(blocked),
        reserved: 0,
        regs: *regs,
    };
    // SAFETY: UpcallFrame — repr(C) из u64-полей без padding.
    let bytes = unsafe {
        core::slice::from_raw_parts(&frame as *const UpcallFrame as *const u8, UPCALL_FRAME_SIZE)
    };
    let write = || {
        uc.copy_to_user(sp as usize, &0u64.to_le_bytes())
            && uc.copy_to_user(frame_addr as usize, bytes)
    };
    if !write() {
        prepare(sp as usize..end as usize);
        if !write() {
            return None;
        }
    }
    let mut out = *regs;
    out.rip = cfg.entry;
    out.rsp = sp;
    out.rflags = ENTRY_RFLAGS;
    out.rax = 0;
    out.rdi = reason;
    out.rsi = frame_addr;
    out.rdx = fault_addr;
    Some(Delivered { regs: out, frame_addr })
}

/// Прочитать и проверить кадр для `UPCALL_RETURN`. Возвращает
/// регистры (rflags очищен, rip/rsp каноничны) и прежнюю блокировку.
/// Пользователь может править кадр (адрес возврата, регистры), но не
/// может выйти за пользовательскую половину или поднять привилегии.
pub fn read_frame(addr: u64, uc: &dyn UserCopy) -> Option<(UserRegs, bool)> {
    if addr & 7 != 0 || !canonical_user(addr) || addr + UPCALL_FRAME_SIZE as u64 > USER_TOP {
        return None;
    }
    let mut frame = UpcallFrame::default();
    // SAFETY: UpcallFrame — repr(C) из u64-полей: любой набор байт валиден.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(&mut frame as *mut UpcallFrame as *mut u8, UPCALL_FRAME_SIZE)
    };
    if !uc.copy_from_user(addr as usize, bytes) {
        return None;
    }
    let mut r = frame.regs;
    if !canonical_user(r.rip) || !canonical_user(r.rsp) {
        return None;
    }
    r.rflags = (r.rflags & USER_RFLAGS_MASK) | ENTRY_RFLAGS;
    Some((r, frame.blocked != 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// Разреженная память: пишет куда угодно, кроме запрета (`fail`).
    struct MockUserCopy {
        mem: Mutex<BTreeMap<usize, u8>>,
        fail: bool,
    }
    impl MockUserCopy {
        fn new() -> Self {
            Self { mem: Mutex::new(BTreeMap::new()), fail: false }
        }
        fn failing() -> Self {
            Self { mem: Mutex::new(BTreeMap::new()), fail: true }
        }
    }
    impl UserCopy for MockUserCopy {
        fn copy_from_user(&self, va: usize, dst: &mut [u8]) -> bool {
            if self.fail {
                return false;
            }
            let m = self.mem.lock().unwrap();
            for (i, b) in dst.iter_mut().enumerate() {
                *b = *m.get(&(va + i)).unwrap_or(&0);
            }
            true
        }
        fn copy_to_user(&self, va: usize, src: &[u8]) -> bool {
            if self.fail {
                return false;
            }
            let mut m = self.mem.lock().unwrap();
            for (i, b) in src.iter().enumerate() {
                m.insert(va + i, *b);
            }
            true
        }
    }

    fn regs() -> UserRegs {
        UserRegs {
            rax: 1,
            rcx: 2,
            r11: 3,
            rip: 0x401_234,
            rsp: 0x7fff_0000,
            rflags: 0x246,
            ..Default::default()
        }
    }

    fn cfg() -> UpcallCfg {
        UpcallCfg { entry: 0x402_000, alt_base: 0, alt_len: 0 }
    }

    #[test]
    fn frame_skips_the_red_zone_and_aligns_like_a_call() {
        let uc = MockUserCopy::new();
        let d = build_frame(&cfg(), &regs(), 0xdead, 14, true, &uc, |_| {}).unwrap();
        assert!(d.frame_addr + UPCALL_FRAME_SIZE as u64 <= 0x7fff_0000 - RED_ZONE);
        assert_eq!(d.frame_addr & 0xF, 0);
        assert_eq!(d.regs.rsp % 16, 8);
        assert_eq!(d.regs.rsp, d.frame_addr - 8);
        assert_eq!((d.regs.rip, d.regs.rdi, d.regs.rsi, d.regs.rdx), (0x402_000, 14, d.frame_addr, 0xdead));
        assert_eq!(d.regs.rflags & 0x400, 0, "DF чист");
        assert_eq!(d.regs.rflags & 0x200, 0x200, "IF стоит");
        // Кадр на стеке — точная копия прерванного состояния.
        let (back, mask) = read_frame(d.frame_addr, &uc).unwrap();
        assert!(mask);
        assert_eq!((back.rip, back.rsp, back.rax, back.rcx, back.r11), (0x401_234, 0x7fff_0000, 1, 2, 3));
    }

    #[test]
    fn frame_retry_prepares_only_pages_that_the_frame_uses() {

        struct PagedCopy {
            mapped: Mutex<Vec<usize>>,
            copy: MockUserCopy,
        }

        impl UserCopy for PagedCopy {
            fn copy_from_user(&self, va: usize, dst: &mut [u8]) -> bool {
                self.copy.copy_from_user(va, dst)
            }

            fn copy_to_user(&self, va: usize, src: &[u8]) -> bool {
                let pages = self.mapped.lock().unwrap();
                (va..va + src.len()).all(|addr| pages.contains(&(addr & !4095)))
                    && self.copy.copy_to_user(va, src)
            }
        }

        let boundary = 0x8000;
        for (padding, budget) in [(16, 1), (0, 2)] {
            let mut regs = regs();
            regs.rsp = (boundary + UPCALL_FRAME_SIZE + padding) as u64 + RED_ZONE;
            let uc = PagedCopy { mapped: Mutex::new(Vec::new()), copy: MockUserCopy::new() };
            let delivered = build_frame(&cfg(), &regs, 0, 14, false, &uc, |range| {
                let first = range.start & !4095;
                let pages: Vec<_> = (first..range.end).step_by(4096).collect();
                assert_eq!(pages.len(), budget);
                *uc.mapped.lock().unwrap() = pages;
            }).unwrap();
            let expected_start = boundary + padding - 8;
            assert_eq!(delivered.regs.rsp, expected_start as u64);
            assert_eq!(uc.mapped.lock().unwrap().as_slice(), &if budget == 1 {
                vec![boundary]
            } else {
                vec![boundary - 4096, boundary]
            });
        }
    }

    #[test]
    fn the_alt_stack_is_used_once_and_nesting_continues_below() {
        let uc = MockUserCopy::new();
        let c = UpcallCfg { entry: 0x402_000, alt_base: 0x6000_0000, alt_len: 0x4000 };
        let d = build_frame(&c, &regs(), 0, 0, false, &uc, |_| {}).unwrap();
        assert!(d.frame_addr >= 0x6000_0000 && d.frame_addr < 0x6000_4000);
        // Вложенный сигнал внутри обработчика: уже на altstack — ниже.
        let d2 = build_frame(&c, &d.regs, 0, 0, false, &uc, |_| {}).unwrap();
        assert!(d2.frame_addr + (UPCALL_FRAME_SIZE as u64) <= d.regs.rsp - RED_ZONE);
        // Альтернативный стек исчерпан — отказ, а не запись мимо.
        let tiny = UpcallCfg { entry: 0x402_000, alt_base: 0x6000_0000, alt_len: 2 * UPCALL_FRAME_SIZE as u64 };
        let a = build_frame(&tiny, &regs(), 0, 0, false, &uc, |_| {}).unwrap();
        let b = build_frame(&tiny, &a.regs, 0, 0, false, &uc, |_| {});
        assert!(b.is_none(), "стек исчерпан");
    }

    #[test]
    fn an_unwritable_stack_or_bad_config_delivers_nothing() {
        let uc = MockUserCopy::failing();
        assert!(build_frame(&cfg(), &regs(), 0, 0, false, &uc, |_| {}).is_none());
        let ok = MockUserCopy::new();
        let mut bad = cfg();
        bad.entry = 0;
        assert!(build_frame(&bad, &regs(), 0, 0, false, &ok, |_| {}).is_none());
        bad.entry = 0xffff_8000_0000_0000; // в ядре
        assert!(build_frame(&bad, &regs(), 0, 0, false, &ok, |_| {}).is_none());
        let mut low = regs();
        low.rsp = 64; // под red zone
        assert!(build_frame(&cfg(), &low, 0, 0, false, &ok, |_| {}).is_none());
    }

    #[test]
    fn return_rejects_hostile_frames_and_cleans_rflags() {
        let uc = MockUserCopy::new();
        let d = build_frame(&cfg(), &regs(), 0, 0, false, &uc, |_| {}).unwrap();
        // Правим кадр на стеке: некаконичный rip, грязные флаги.
        let mut evil = UpcallFrame { regs: regs(), ..Default::default() };
        evil.regs.rip = 0xffff_8000_0000_0000;
        let raw = |f: &UpcallFrame| unsafe {
            core::slice::from_raw_parts(f as *const UpcallFrame as *const u8, UPCALL_FRAME_SIZE).to_vec()
        };
        assert!(uc.copy_to_user(d.frame_addr as usize, &raw(&evil)));
        assert!(read_frame(d.frame_addr, &uc).is_none(), "rip ядра");
        evil.regs.rip = 0x401_000;
        evil.regs.rflags = 0xFFFF_FFFF_FFFF_FFFF;
        assert!(uc.copy_to_user(d.frame_addr as usize, &raw(&evil)));
        let (r, _) = read_frame(d.frame_addr, &uc).unwrap();
        assert_eq!(r.rflags & !(USER_RFLAGS_MASK | ENTRY_RFLAGS), 0, "IOPL/NT/VM/TF сброшены");
        assert_eq!(r.rflags & 0x200, 0x200);
        assert!(read_frame(0, &uc).is_none());
        assert!(read_frame(d.frame_addr + 1, &uc).is_none(), "невыровненный адрес");
    }
}
