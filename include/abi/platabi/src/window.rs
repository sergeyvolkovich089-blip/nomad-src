//! The firmware-window lane between `srv-acpi` and its supervisor.
//!
//! AML names ports, memory and PCI configuration space at run time, and
//! only the boot root group may register such resources
//! (`SYS_RESOURCE_CLAIM`). `srv-acpi` never holds that group: it asks
//! `srv-init` for one window at a time, and [`Policy::decide`] says
//! which it may have.
//!
//! The request is one word on the `ROLE_PARENT` lane with a reply sender
//! moved along; the reply is one word, with the window's cap moved along
//! when granted. Mirror: `libexec/servers/acpi/include/acpi_window.h`.
//!
//! ```text
//! bit 59          WINDOW_TAG (fault vectors are small, death words use
//!                 bits 60..62: the three never collide)
//! bits 56..58     the kind
//! MEM             [0..40) first page, [40..56) pages
//! PORTS           [0..16) first port, [16..32) count
//! CONFIG          [0..16) bus << 8 | device << 3 | function
//! IRQ             [0..16) the line (GSI)
//! RSDP, DTB       no argument; the reply word is the physical address (0: none)
//! POWER           [0..16) 0 off, 1 sync, 2 synced
//! ```

pub const WINDOW_TAG: u64 = 1 << 59;
const KIND_SHIFT: u32 = 56;

/// Reply words. A granted window's cap rides the reply.
pub const WINDOW_OK: u64 = 0;
/// Granted, mappable for reading only.
pub const WINDOW_OK_RO: u64 = 1;
pub const WINDOW_E_DENIED: u64 = 16;
pub const WINDOW_E_BUDGET: u64 = 17;
pub const WINDOW_E_BAD: u64 = 18;

const PAGE: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Mem { page: u64, pages: u64 },
    Ports { base: u32, count: u32 },
    Config { bdf: u16 },
    Irq { line: u32 },
    Rsdp,
    Dtb,
    /// Not a window: the power role's word to the root, which hands it to
    /// srv-acpi (`_PTS`, then S5).
    PowerOff,
    /// From whoever is about to stop the machine: every volume on its
    /// medium first. The moved cap is the reply sender: [`WINDOW_OK`] when
    /// it is done, a refusal when the file server could not be asked (ask
    /// again). The root has no clock here: the asker keeps the deadline.
    Sync,
    /// The file server's answer to the root.
    Synced,
    /// Not a window either: srv-acpi's command lane. The moved cap is a
    /// sender into a channel srv-acpi waits on; the root keeps it and puts
    /// there what the power role asks for. No reply.
    CmdLane,
}

impl Request {
    /// `None` — not a window request (a supervision word); `Some(None)` —
    /// a malformed one.
    pub fn decode(word: u64) -> Option<Option<Request>> {
        if word & (0xF << 60) != 0 || word & WINDOW_TAG == 0 {
            return None;
        }
        let low16 = word & 0xFFFF;
        Some(match word >> KIND_SHIFT & 7 {
            0 => match (word & 0xFF_FFFF_FFFF, word >> 40 & 0xFFFF) {
                (_, 0) => None,
                (page, pages) => Some(Request::Mem { page, pages }),
            },
            1 => match (low16 as u32, (word >> 16 & 0xFFFF) as u32) {
                (base, count) if count != 0 && base + count <= 0x1_0000 => Some(Request::Ports { base, count }),
                _ => None,
            },
            2 => Some(Request::Config { bdf: low16 as u16 }),
            3 => Some(Request::Irq { line: low16 as u32 }),
            4 => Some(Request::Rsdp),
            5 => Some(Request::Dtb),
            6 => match low16 {
                0 => Some(Request::PowerOff),
                1 => Some(Request::Sync),
                2 => Some(Request::Synced),
                _ => None,
            },
            7 => Some(Request::CmdLane),
            _ => None,
        })
    }

    pub fn encode(self) -> u64 {
        let (kind, arg) = match self {
            Request::Mem { page, pages } => (0, page | pages << 40),
            Request::Ports { base, count } => (1, u64::from(base) | u64::from(count) << 16),
            Request::Config { bdf } => (2, u64::from(bdf)),
            Request::Irq { line } => (3, u64::from(line)),
            Request::Rsdp => (4, 0),
            Request::Dtb => (5, 0),
            Request::PowerOff => (6, 0),
            Request::Sync => (6, 1),
            Request::Synced => (6, 2),
            Request::CmdLane => (7, 0),
        };
        WINDOW_TAG | kind << KIND_SHIFT | arg
    }
}

/// Where a granted window comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Cut out of the `i`-th firmware span (tables, NVS) at `offset`.
    Firmware { span: usize, offset: u64 },
    /// The `i`-th readable span, from `offset`, for reading only.
    ReadOnly { span: usize, offset: u64 },
    /// Registered with the kernel, which itself refuses RAM and its own
    /// devices.
    Claim,
    /// The function's configuration page: `offset` into the ECAM span.
    Config { offset: u64 },
    Denied,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub phys: u64,
    pub len: u64,
}

impl Span {
    pub const fn overlaps(&self, base: u64, len: u64) -> bool {
        base < self.phys.saturating_add(self.len) && self.phys < base.saturating_add(len)
    }
}

/// Ports AML may not touch: another driver owns them, or they are a road
/// around isolation (the ISA DMA controller) or into the kernel's
/// interrupt routing. First and last, inclusive.
///
/// Left open on purpose: 0x61, 0x62/0x66 (the embedded controller), 0x80
/// (POST codes), 0xB2 (SMI command: ACPI mode is switched on through it)
/// and 0xCF9 alone (the FADT reset register on most PCs).
const DENIED_PORTS: &[(u32, u32)] = &[
    (0x000, 0x01F), // ISA DMA controller 1
    (0x020, 0x021), // PIC
    (0x040, 0x043), // PIT
    (0x060, 0x060), // i8042 data (keystrokes)
    (0x064, 0x064), // i8042 command
    (0x070, 0x071), // CMOS index/data: drv-rtc
    (0x081, 0x08F), // ISA DMA pages
    (0x0A0, 0x0A1), // PIC
    (0x0C0, 0x0DF), // ISA DMA controller 2
    (0x3F8, 0x3FF), // COM1: the kernel log
    (0x4D0, 0x4D1), // ELCR: interrupt trigger modes
    (0xCF8, 0xCF8), // PCI configuration address
    (0xCFA, 0xCFF), // PCI configuration data
];

/// Whether any of `count` ports from `base` is one the firmware has no say
/// over (`base + count` may not overflow).
pub fn ports_denied(base: u32, count: u32) -> bool {
    let last = base + count - 1;
    DENIED_PORTS.iter().any(|&(lo, hi)| base <= hi && lo <= last)
        // 0xCF9 is also byte 1 of the configuration address.
        || (base <= 0xCF9 && 0xCF9 <= last && count != 1)
}

/// Local APIC / MSI doorbells: a write here is an interrupt.
pub const MSI_RANGE: Span = Span { phys: 0xFEE0_0000, len: 0x10_0000 };

/// What the machine has, as the supervisor knows it.
pub struct Policy<'a> {
    /// ACPI tables, ACPI NVS, the device tree: what the firmware left for
    /// this very server.
    pub firmware: &'a [Span],
    /// Others' devices AML may look at but not touch: the HPET, whose
    /// `_STA` reads it to see whether it is there.
    pub readable: &'a [Span],
    /// Device memory others own (APICs, ECAM, the framebuffer).
    pub denied: &'a [Span],
    /// The ECAM window and its first bus.
    pub ecam: Option<(Span, u8)>,
    /// Interrupt lines others own.
    pub denied_lines: &'a [u32],
    /// The line already granted: the SCI is the only one there is.
    pub line: Option<u32>,
}

impl Policy<'_> {
    pub fn decide(&self, request: Request) -> Verdict {
        match request {
            Request::Mem { page, pages } => {
                let (base, len) = (page * PAGE, pages * PAGE);
                if let Some(span) = self.firmware.iter().position(|s| {
                    s.phys % PAGE == 0 && base >= s.phys && base + len <= s.phys + s.len.next_multiple_of(PAGE)
                }) {
                    return Verdict::Firmware { span, offset: base - self.firmware[span].phys };
                }
                if let Some(span) =
                    self.readable.iter().position(|s| base >= s.phys && base + len <= s.phys + s.len)
                {
                    return Verdict::ReadOnly { span, offset: base - self.readable[span].phys };
                }
                // Page 0 is no device; and half of a firmware span would
                // be registered under another cache type.
                if page == 0
                    || MSI_RANGE.overlaps(base, len)
                    || self.denied.iter().chain(self.firmware).chain(self.readable).any(|s| s.overlaps(base, len))
                {
                    return Verdict::Denied;
                }
                Verdict::Claim
            }
            Request::Ports { base, count } => {
                if ports_denied(base, count) { Verdict::Denied } else { Verdict::Claim }
            }
            Request::Config { bdf } => match self.ecam {
                Some((ecam, first_bus)) => {
                    let bus = (bdf >> 8) as u8;
                    let Some(bus) = bus.checked_sub(first_bus) else { return Verdict::Denied };
                    let offset = u64::from(bus) << 20 | u64::from(bdf & 0xFF) << 12;
                    if offset + PAGE > ecam.len {
                        return Verdict::Denied;
                    }
                    Verdict::Config { offset }
                }
                None => Verdict::Denied,
            },
            Request::Irq { line } => {
                if self.denied_lines.contains(&line) || self.line.is_some_and(|l| l != line) {
                    return Verdict::Denied;
                }
                Verdict::Claim
            }
            Request::Rsdp | Request::Dtb => Verdict::Claim,
            Request::PowerOff | Request::Sync | Request::Synced | Request::CmdLane => Verdict::Denied,
        }
    }
}

/// Whether AML may write a function's configuration space, by its class
/// register (offset 8). Bridges only: an endpoint's BARs and bus
/// mastering belong to its driver.
pub const fn config_writable(class_rev: u32) -> bool {
    class_rev >> 24 == 0x06
}

#[cfg(test)]
mod tests {
    use super::*;

    const FW: &[Span] = &[Span { phys: 0xBF79_F000, len: 0x3000 }];
    const DENIED: &[Span] = &[Span { phys: 0xE000_0000, len: 0x1000_0000 }];

    fn policy() -> Policy<'static> {
        Policy {
            firmware: FW,
            readable: &[Span { phys: 0xFED0_0000, len: 0x1000 }],
            denied: DENIED,
            ecam: Some((DENIED[0], 0)),
            denied_lines: &[1, 2],
            line: None,
        }
    }

    fn mem(base: u64, len: u64) -> Request {
        Request::Mem { page: base >> 12, pages: len >> 12 }
    }

    fn ports(base: u32, count: u32) -> Request {
        Request::Ports { base, count }
    }

    #[test]
    fn requests_round_trip() {
        for r in [
            mem(0xFED4_0000, 0x5000),
            Request::Mem { page: (1 << 40) - 1, pages: 0xFFFF },
            ports(0xFFFF, 1),
            Request::Config { bdf: 0xFFFF },
            Request::Irq { line: 9 },
            Request::Rsdp,
            Request::PowerOff,
            Request::Sync,
            Request::Synced,
            Request::CmdLane,
        ] {
            assert_eq!(Request::decode(r.encode()), Some(Some(r)));
        }
    }

    #[test]
    fn supervision_words_are_not_requests() {
        for word in [0, 14, 1u64 << 60, 1 << 61 | WINDOW_TAG, 1 << 62 | 14] {
            assert_eq!(Request::decode(word), None);
        }
    }

    #[test]
    fn malformed_requests_are_named_as_such() {
        assert_eq!(Request::decode(WINDOW_TAG), Some(None), "no pages");
        assert_eq!(Request::decode(ports(0xFFFF, 2).encode()), Some(None), "past the port space");
    }

    #[test]
    fn firmware_memory_comes_from_its_span() {
        assert_eq!(policy().decide(mem(0xBF7A_0000, 0x2000)), Verdict::Firmware { span: 0, offset: 0x1000 });
        // Reaching past the span's end is neither firmware nor a device.
        assert_eq!(policy().decide(mem(0xBF7A_1000, 0x2000)), Verdict::Denied);
    }

    #[test]
    fn device_memory_of_others_is_refused() {
        let p = policy();
        assert_eq!(p.decide(mem(0xFED4_0000, 0x1000)), Verdict::Claim);
        assert_eq!(p.decide(mem(0xFEE0_0000, 0x1000)), Verdict::Denied, "local APIC");
        assert_eq!(p.decide(mem(0xFEDF_F000, 0x2000)), Verdict::Denied, "straddles the MSI range");
        assert_eq!(p.decide(mem(0xE800_0000, 0x1000)), Verdict::Denied, "ECAM");
        assert_eq!(p.decide(mem(0, 0x1000)), Verdict::Denied);
    }

    #[test]
    fn the_hpet_is_for_reading() {
        assert_eq!(policy().decide(mem(0xFED0_0000, 0x1000)), Verdict::ReadOnly { span: 0, offset: 0 });
        assert_eq!(policy().decide(mem(0xFED0_0000, 0x2000)), Verdict::Denied, "past it");
    }

    #[test]
    fn ports_of_others_are_refused() {
        let p = policy();
        for (base, count) in [(0x60, 1), (0x64, 1), (0x70, 2), (0xCF8, 8), (0xCF9, 2), (0x0, 0x100), (0x3F0, 0x10)] {
            assert_eq!(p.decide(ports(base, count)), Verdict::Denied, "{base:#x}+{count}");
        }
        for (base, count) in [(0x62, 1), (0x66, 1), (0x80, 1), (0xB2, 1), (0xCF9, 1), (0x604, 2), (0xFFFF, 1)] {
            assert_eq!(p.decide(ports(base, count)), Verdict::Claim, "{base:#x}+{count}");
        }
    }

    #[test]
    fn configuration_stays_inside_the_window() {
        let mut p = policy();
        assert_eq!(p.decide(Request::Config { bdf: 0x00F8 }), Verdict::Config { offset: 0xF8 << 12 });
        assert_eq!(p.decide(Request::Config { bdf: 0xFFFF }), Verdict::Config { offset: 0xFFF_F000 });
        p.ecam = Some((Span { phys: 0xE000_0000, len: 0x10_0000 }, 1));
        assert_eq!(p.decide(Request::Config { bdf: 0x0000 }), Verdict::Denied, "before the first bus");
        assert_eq!(p.decide(Request::Config { bdf: 0x0100 }), Verdict::Config { offset: 0 });
        assert_eq!(p.decide(Request::Config { bdf: 0x0200 }), Verdict::Denied, "past the last bus");
        p.ecam = None;
        assert_eq!(p.decide(Request::Config { bdf: 0 }), Verdict::Denied);
    }

    #[test]
    fn one_interrupt_line_only() {
        let mut p = policy();
        assert_eq!(p.decide(Request::Irq { line: 1 }), Verdict::Denied, "the keyboard's");
        assert_eq!(p.decide(Request::Irq { line: 9 }), Verdict::Claim);
        p.line = Some(9);
        assert_eq!(p.decide(Request::Irq { line: 9 }), Verdict::Claim, "a restarted server asks again");
        assert_eq!(p.decide(Request::Irq { line: 10 }), Verdict::Denied);
    }

    #[test]
    fn only_bridges_take_configuration_writes() {
        assert!(config_writable(0x0601_0000), "ISA bridge");
        assert!(!config_writable(0x0200_0003), "NIC");
        assert!(!config_writable(0xFFFF_FFFF), "absent");
    }
}
