//! Доставка сигналов и исключений в поток (PLAN 5.3, 2026-12-11).
//!
//! Ядро не знает POSIX и не знает SEH: оно кладёт на пользовательский
//! стек потока кадр [`SigFrame`] и передаёт управление зарегистрированной
//! точке входа (`THREAD_UPCALL_SET`). Возврат — `UPCALL_RETURN(frame)`,
//! который восстанавливает регистры и маску из кадра (его можно править:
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

/// Номера «сигналов», которые ядро выбирает само для синхронных
/// исключений (нумерация POSIX; для SEH-бокса слово причины в кадре —
/// вектор и код ошибки — первичнее).
pub const SIG_ILL: u64 = 4;
pub const SIG_TRAP: u64 = 5;
pub const SIG_BUS: u64 = 7;
pub const SIG_FPE: u64 = 8;
pub const SIG_SEGV: u64 = 11;

/// Сигнал синхронного фолта по вектору исключения x86.
pub fn signo_for_vector(vector: u32) -> u64 {
    match vector {
        0 | 16 | 19 => SIG_FPE,
        1 | 3 => SIG_TRAP,
        6 => SIG_ILL,
        17 => SIG_BUS,
        _ => SIG_SEGV,
    }
}

/// Бит сигнала `signo` (1..=64) в масках; 0 — номер недопустим.
pub fn sig_bit(signo: u64) -> u64 {
    if (1..=64).contains(&signo) {
        1u64 << (signo - 1)
    } else {
        0
    }
}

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

/// Кадр сигнала на пользовательском стеке. ABI: `nomad.h`
/// (`nomad_sigframe`), libposix строит на нём `ucontext`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigFrame {
    /// Номер сигнала.
    pub signo: u64,
    /// Адрес фолта (CR2 для #PF; иначе 0).
    pub fault_addr: u64,
    /// Маска ДО входа в обработчик — `UPCALL_RETURN` вернёт её.
    pub old_mask: u64,
    /// Причина: младшие 32 бита — вектор исключения (0xFFFF_FFFF для
    /// асинхронного сигнала), старшие — код ошибки фолта.
    pub reason: u64,
    pub regs: UserRegs,
}

/// Размер кадра сигнала на стеке.
pub const SIGFRAME_SIZE: usize = core::mem::size_of::<SigFrame>();
/// Слово причины асинхронного сигнала.
pub const REASON_ASYNC: u64 = 0xFFFF_FFFF;

/// Конфигурация upcall потока: точка входа и альтернативный стек.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpcallCfg {
    /// 0 — upcall не зарегистрирован.
    pub entry: u64,
    pub alt_base: u64,
    pub alt_len: u64,
}

fn canonical_user(addr: u64) -> bool {
    addr != 0 && addr < USER_TOP
}

impl UpcallCfg {
    /// Корректна ли конфигурация (вход — пользовательский адрес,
    /// альтернативный стек — целиком в пользовательской половине).
    pub fn valid(&self) -> bool {
        canonical_user(self.entry)
            && self.entry & 0xF == 0
            && (self.alt_len == 0
                || (canonical_user(self.alt_base)
                    && self.alt_len >= 2 * SIGFRAME_SIZE as u64
                    && self
                        .alt_base
                        .checked_add(self.alt_len)
                        .is_some_and(|end| end <= USER_TOP)))
    }

    fn on_alt_stack(&self, rsp: u64) -> bool {
        self.alt_len != 0 && rsp > self.alt_base && rsp <= self.alt_base + self.alt_len
    }
}

/// Результат сборки кадра сигнала.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivered {
    /// Регистры потока на входе в обработчик.
    pub regs: UserRegs,
    /// Адрес кадра на стеке (ровно тот, что в rsi обработчика).
    pub frame_addr: u64,
}

/// Собрать кадр сигнала на стеке потока и вернуть регистры входа в
/// обработчик. `None` — записать кадр не удалось (стек не отображён,
/// read-only, переполнен): вызывающий откатывается на прежний путь
/// (fault-bind/kill). Частичная запись безвредна — она ниже rsp.
///
/// Соглашение входа: rdi = signo, rsi = адрес кадра, rdx = fault_addr;
/// rsp выровнен как при `call` (rsp % 16 == 8), по [rsp] — адрес
/// возврата 0: обработчик не возвращается, а зовёт `UPCALL_RETURN`.
pub fn build_frame(
    cfg: &UpcallCfg,
    regs: &UserRegs,
    signo: u64,
    fault_addr: u64,
    reason: u64,
    old_mask: u64,
    uc: &dyn UserCopy,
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
    let frame_addr = top.checked_sub(SIGFRAME_SIZE as u64)? & !0xF;
    let sp = frame_addr.checked_sub(8)?;
    let floor = if cfg.on_alt_stack(regs.rsp) { cfg.alt_base } else { 0 };
    if sp <= floor || !canonical_user(sp) || sp.checked_add(8 + SIGFRAME_SIZE as u64)? > USER_TOP {
        return None;
    }
    let frame = SigFrame {
        signo,
        fault_addr,
        old_mask,
        reason,
        regs: *regs,
    };
    // SAFETY: SigFrame — repr(C) из u64-полей без padding.
    let bytes = unsafe {
        core::slice::from_raw_parts(&frame as *const SigFrame as *const u8, SIGFRAME_SIZE)
    };
    if !uc.copy_to_user(sp as usize, &0u64.to_le_bytes()) {
        return None;
    }
    if !uc.copy_to_user(frame_addr as usize, bytes) {
        return None;
    }
    let mut out = *regs;
    out.rip = cfg.entry;
    out.rsp = sp;
    out.rflags = ENTRY_RFLAGS;
    out.rax = 0;
    out.rdi = signo;
    out.rsi = frame_addr;
    out.rdx = fault_addr;
    Some(Delivered { regs: out, frame_addr })
}

/// Прочитать и проверить кадр для `UPCALL_RETURN`. Возвращает
/// регистры (rflags очищен, rip/rsp каноничны) и маску для восстановления.
/// Пользователь может править кадр (адрес возврата, регистры), но не
/// может выйти за пользовательскую половину или поднять привилегии.
pub fn read_frame(addr: u64, uc: &dyn UserCopy) -> Option<(UserRegs, u64)> {
    if addr & 7 != 0 || !canonical_user(addr) || addr + SIGFRAME_SIZE as u64 > USER_TOP {
        return None;
    }
    let mut frame = SigFrame::default();
    // SAFETY: SigFrame — repr(C) из u64-полей: любой набор байт валиден.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(&mut frame as *mut SigFrame as *mut u8, SIGFRAME_SIZE)
    };
    if !uc.copy_from_user(addr as usize, bytes) {
        return None;
    }
    let mut r = frame.regs;
    if !canonical_user(r.rip) || !canonical_user(r.rsp) {
        return None;
    }
    r.rflags = (r.rflags & USER_RFLAGS_MASK) | ENTRY_RFLAGS;
    Some((r, frame.old_mask))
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
        let d = build_frame(&cfg(), &regs(), 11, 0xdead, 14, 0, &uc).unwrap();
        assert!(d.frame_addr + SIGFRAME_SIZE as u64 <= 0x7fff_0000 - RED_ZONE);
        assert_eq!(d.frame_addr & 0xF, 0);
        assert_eq!(d.regs.rsp % 16, 8);
        assert_eq!(d.regs.rsp, d.frame_addr - 8);
        assert_eq!((d.regs.rip, d.regs.rdi, d.regs.rsi, d.regs.rdx), (0x402_000, 11, d.frame_addr, 0xdead));
        assert_eq!(d.regs.rflags & 0x400, 0, "DF чист");
        assert_eq!(d.regs.rflags & 0x200, 0x200, "IF стоит");
        // Кадр на стеке — точная копия прерванного состояния.
        let (back, mask) = read_frame(d.frame_addr, &uc).unwrap();
        assert_eq!(mask, 0);
        assert_eq!((back.rip, back.rsp, back.rax, back.rcx, back.r11), (0x401_234, 0x7fff_0000, 1, 2, 3));
    }

    #[test]
    fn the_alt_stack_is_used_once_and_nesting_continues_below() {
        let uc = MockUserCopy::new();
        let c = UpcallCfg { entry: 0x402_000, alt_base: 0x6000_0000, alt_len: 0x4000 };
        let d = build_frame(&c, &regs(), 11, 0, 0, 0, &uc).unwrap();
        assert!(d.frame_addr >= 0x6000_0000 && d.frame_addr < 0x6000_4000);
        // Вложенный сигнал внутри обработчика: уже на altstack — ниже.
        let d2 = build_frame(&c, &d.regs, 4, 0, 0, 0, &uc).unwrap();
        assert!(d2.frame_addr + (SIGFRAME_SIZE as u64) <= d.regs.rsp - RED_ZONE);
        // Альтернативный стек исчерпан — отказ, а не запись мимо.
        let tiny = UpcallCfg { entry: 0x402_000, alt_base: 0x6000_0000, alt_len: 2 * SIGFRAME_SIZE as u64 };
        let a = build_frame(&tiny, &regs(), 11, 0, 0, 0, &uc).unwrap();
        let b = build_frame(&tiny, &a.regs, 11, 0, 0, 0, &uc);
        assert!(b.is_none(), "стек исчерпан");
    }

    #[test]
    fn an_unwritable_stack_or_bad_config_delivers_nothing() {
        let uc = MockUserCopy::failing();
        assert!(build_frame(&cfg(), &regs(), 11, 0, 0, 0, &uc).is_none());
        let ok = MockUserCopy::new();
        let mut bad = cfg();
        bad.entry = 0;
        assert!(build_frame(&bad, &regs(), 11, 0, 0, 0, &ok).is_none());
        bad.entry = 0x402_008; // не выровнен
        assert!(build_frame(&bad, &regs(), 11, 0, 0, 0, &ok).is_none());
        let mut low = regs();
        low.rsp = 64; // под red zone
        assert!(build_frame(&cfg(), &low, 11, 0, 0, 0, &ok).is_none());
    }

    #[test]
    fn return_rejects_hostile_frames_and_cleans_rflags() {
        let uc = MockUserCopy::new();
        let d = build_frame(&cfg(), &regs(), 11, 0, 0, 0xF0, &uc).unwrap();
        // Правим кадр на стеке: некаконичный rip, грязные флаги.
        let mut evil = SigFrame { regs: regs(), ..Default::default() };
        evil.regs.rip = 0xffff_8000_0000_0000;
        let raw = |f: &SigFrame| unsafe {
            core::slice::from_raw_parts(f as *const SigFrame as *const u8, SIGFRAME_SIZE).to_vec()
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

    #[test]
    fn vectors_map_to_signals() {
        assert_eq!(signo_for_vector(14), SIG_SEGV);
        assert_eq!(signo_for_vector(13), SIG_SEGV);
        assert_eq!(signo_for_vector(6), SIG_ILL);
        assert_eq!(signo_for_vector(0), SIG_FPE);
        assert_eq!(sig_bit(1), 1);
        assert_eq!(sig_bit(64), 1 << 63);
        assert_eq!(sig_bit(0), 0);
        assert_eq!(sig_bit(65), 0);
    }
}
