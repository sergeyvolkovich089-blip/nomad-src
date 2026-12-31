//! DRV.ACPI-POWER — драйвер роли `power` над блоком ACPI fixed hardware
//! (платформенный ID `NMD0001`: регистры FADT, а не устройство
//! namespace). Ядро драйвера — здесь, за швом [`Ports`], хост-тестируется;
//! бинарник связывает шов с окнами портов транша.
//!
//! Без AML: окна PM1a/PM1b_CNT, регистр сброса и значения `SLP_TYP`
//! состояния S5 пришли платформенными записями (загрузчик прочёл FADT и
//! нашёл `\_S5` в DSDT). Когда появится AML-сервер (uACPI), роль
//! `power` перейдёт к нему — клиенты не заметят.
//!
//! Выключение (ACPI 6.x §7.4.2.5 / §4.8.3.2.1): в PM1x_CNT записать
//! `SLP_TYP`, затем отдельной записью — `SLP_TYP | SLP_EN`; PM1a и PM1b
//! (если есть) — каждый своим `SLP_TYP`. Перезагрузка: байт сброса в
//! регистр сброса FADT.

#![no_std]

/// Поле `SLP_TYP` в PM1x_CNT (биты 10..12).
pub const SLP_TYP_SHIFT: u32 = 10;
pub const SLP_TYP_MASK: u32 = 0x7 << SLP_TYP_SHIFT;
/// `SLP_EN` (бит 13): запись с ним переводит машину в состояние.
pub const SLP_EN: u32 = 1 << 13;

/// Роль окна в доп. слове платформенной записи (младший байт без бита
/// `VALUE_VALID`) — зеркало `boot::plat::ROLE_*`.
pub const ROLE_PM1A_CNT: u16 = 0;
pub const ROLE_PM1B_CNT: u16 = 1;
pub const ROLE_RESET: u16 = 2;
pub const VALUE_VALID: u16 = 0x80;

/// Какое окно.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    Pm1a,
    Pm1b,
    Reset,
}

/// Доступ к окнам портов блока.
pub trait Ports {
    fn read(&mut self, w: Window, width: u8) -> Result<u32, ()>;
    fn write(&mut self, w: Window, value: u32, width: u8) -> Result<(), ()>;
}

/// Что блок умеет: из доп. слов записей.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Block {
    /// PM1a_CNT есть; `SLP_TYPa` для S5 (если найден).
    pub pm1a: Option<Option<u8>>,
    pub pm1b: Option<Option<u8>>,
    /// Байт сброса (если регистр сброса есть).
    pub reset: Option<u8>,
}

impl Block {
    /// Учесть одну запись: `aux` — доп. слово платформенной записи.
    /// Возвращает окно, к которому относится запись (`None` — роль
    /// незнакома: запись не наша, пропускается).
    pub fn note(&mut self, aux: u16) -> Option<Window> {
        let role = aux & 0x7F;
        let valid = aux & VALUE_VALID != 0;
        let value = (aux >> 8) as u8;
        match role {
            ROLE_PM1A_CNT => {
                self.pm1a = Some(valid.then_some(value));
                Some(Window::Pm1a)
            }
            ROLE_PM1B_CNT => {
                self.pm1b = Some(valid.then_some(value));
                Some(Window::Pm1b)
            }
            ROLE_RESET => {
                self.reset = valid.then_some(value);
                Some(Window::Reset)
            }
            _ => None,
        }
    }

    /// S5 доступен: PM1a есть и `SLP_TYP` известен (и для PM1b, если он
    /// есть).
    pub fn can_off(&self) -> bool {
        matches!(self.pm1a, Some(Some(_))) && !matches!(self.pm1b, Some(None))
    }
}

/// Почему операция не удалась (если машина ещё жива — удалась не она).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerError {
    /// Платформа не объявила нужного (нет `\_S5`, нет регистра сброса).
    Unsupported,
    /// Окно отказало.
    Io,
    /// Записи прошли, а машина работает.
    Failed,
}

impl PowerError {
    pub fn status(self) -> u64 {
        match self {
            PowerError::Unsupported => platabi::PLAT_E_UNSUPPORTED,
            PowerError::Io => platabi::PLAT_E_IO,
            PowerError::Failed => platabi::PLAT_E_FAILED,
        }
    }
}

/// Драйвер: шов + что умеет блок.
pub struct Power<P: Ports> {
    pub ports: P,
    pub block: Block,
}

impl<P: Ports> Power<P> {
    pub fn new(ports: P, block: Block) -> Self {
        Power { ports, block }
    }

    fn arm(&mut self, w: Window, typ: u8) -> Result<u32, PowerError> {
        let cur = self.ports.read(w, 2).map_err(|_| PowerError::Io)?;
        let v = (cur & !(SLP_TYP_MASK | SLP_EN)) | ((typ as u32 & 7) << SLP_TYP_SHIFT);
        self.ports.write(w, v, 2).map_err(|_| PowerError::Io)?;
        Ok(v)
    }

    /// ACPI S5. Возвращается только при отказе.
    pub fn power_off(&mut self) -> PowerError {
        let (Some(Some(a)), b) = (self.block.pm1a, self.block.pm1b) else {
            return PowerError::Unsupported;
        };
        if matches!(b, Some(None)) {
            return PowerError::Unsupported;
        }
        let va = match self.arm(Window::Pm1a, a) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let vb = match b {
            Some(Some(tb)) => match self.arm(Window::Pm1b, tb) {
                Ok(v) => Some(v),
                Err(e) => return e,
            },
            _ => None,
        };
        if self.ports.write(Window::Pm1a, va | SLP_EN, 2).is_err() {
            return PowerError::Io;
        }
        if let Some(vb) = vb {
            if self.ports.write(Window::Pm1b, vb | SLP_EN, 2).is_err() {
                return PowerError::Io;
            }
        }
        PowerError::Failed
    }

    /// Сброс через регистр FADT. Возвращается только при отказе.
    pub fn reboot(&mut self) -> PowerError {
        let Some(value) = self.block.reset else {
            return PowerError::Unsupported;
        };
        if self.ports.write(Window::Reset, value as u32, 1).is_err() {
            return PowerError::Io;
        }
        PowerError::Failed
    }

    /// Один запрос PLAT_ABI: статус (успех не возвращается).
    pub fn serve(&mut self, op: u64) -> u64 {
        match op {
            platabi::POWER_OP_OFF => self.power_off().status(),
            platabi::POWER_OP_REBOOT => self.reboot().status(),
            _ => platabi::PLAT_E_BAD_OPCODE,
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

    #[derive(Default)]
    struct FakePorts {
        pm1a: u32,
        pm1b: u32,
        log: Vec<(Window, u32, u8)>,
        broken: bool,
    }

    impl Ports for FakePorts {
        fn read(&mut self, w: Window, _width: u8) -> Result<u32, ()> {
            if self.broken {
                return Err(());
            }
            Ok(match w {
                Window::Pm1a => self.pm1a,
                Window::Pm1b => self.pm1b,
                Window::Reset => 0,
            })
        }
        fn write(&mut self, w: Window, value: u32, width: u8) -> Result<(), ()> {
            if self.broken {
                return Err(());
            }
            self.log.push((w, value, width));
            Ok(())
        }
    }

    fn block(aux: &[u16]) -> Block {
        let mut b = Block::default();
        for &a in aux {
            b.note(a);
        }
        b
    }

    #[test]
    fn the_records_extra_words_describe_the_block() {
        // q35: PM1a с SLP_TYP 0 (найден), сброс 0x0F.
        let b = block(&[0x0080, 0x0F82]);
        assert_eq!(b.pm1a, Some(Some(0)));
        assert_eq!(b.pm1b, None);
        assert_eq!(b.reset, Some(0x0F));
        assert!(b.can_off());
        // \_S5 не найден — выключать нечем.
        assert!(!block(&[0x0000]).can_off());
        // Чужая роль — не наша запись.
        assert_eq!(Block::default().note(0x0005), None);
    }

    #[test]
    fn s5_writes_slp_typ_then_slp_en_preserving_other_bits() {
        let ports = FakePorts { pm1a: 0x0001, ..Default::default() }; // SCI_EN
        let mut p = Power::new(ports, block(&[0x0580])); // SLP_TYPa = 5
        assert_eq!(p.power_off(), PowerError::Failed, "the fake machine keeps running");
        assert_eq!(
            p.ports.log,
            [(Window::Pm1a, 0x1401, 2), (Window::Pm1a, 0x3401, 2)],
            "SLP_TYP first, then SLP_EN; SCI_EN kept"
        );
    }

    #[test]
    fn pm1b_gets_its_own_slp_typ_and_both_arm_before_either_fires() {
        let mut p = Power::new(FakePorts::default(), block(&[0x0580, 0x0381]));
        p.power_off();
        let w: Vec<_> = p.ports.log.iter().map(|&(w, v, _)| (w, v)).collect();
        assert_eq!(
            w,
            [
                (Window::Pm1a, 5 << 10),
                (Window::Pm1b, 3 << 10),
                (Window::Pm1a, (5 << 10) | SLP_EN),
                (Window::Pm1b, (3 << 10) | SLP_EN),
            ]
        );
    }

    #[test]
    fn missing_pieces_are_unsupported_not_guessed() {
        let mut p = Power::new(FakePorts::default(), block(&[0x0000]));
        assert_eq!(p.serve(platabi::POWER_OP_OFF), platabi::PLAT_E_UNSUPPORTED);
        assert_eq!(p.serve(platabi::POWER_OP_REBOOT), platabi::PLAT_E_UNSUPPORTED);
        assert!(p.ports.log.is_empty(), "nothing written");
        // PM1b есть, а его SLP_TYP не найден — тоже нельзя.
        assert!(!block(&[0x0580, 0x0001]).can_off());
        assert_eq!(p.serve(42), platabi::PLAT_E_BAD_OPCODE);
    }

    #[test]
    fn reboot_writes_the_reset_byte_once() {
        let mut p = Power::new(FakePorts::default(), block(&[0x0F82]));
        assert_eq!(p.serve(platabi::POWER_OP_REBOOT), platabi::PLAT_E_FAILED);
        assert_eq!(p.ports.log, [(Window::Reset, 0x0F, 1)]);
    }

    #[test]
    fn a_refused_window_is_io() {
        let ports = FakePorts { broken: true, ..Default::default() };
        let mut p = Power::new(ports, block(&[0x0080, 0x0F82]));
        assert_eq!(p.power_off(), PowerError::Io);
        assert_eq!(p.reboot(), PowerError::Io);
    }
}
