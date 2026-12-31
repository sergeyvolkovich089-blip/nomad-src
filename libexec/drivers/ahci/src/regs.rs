//! Register offsets and bits (AHCI 1.3.1 §3) and the ATA commands used.

pub const CAP: u32 = 0x00;
pub const CAP_S64A: u32 = 1 << 31;
/// The number of ports minus one: what `PI` means when it reads 0.
pub const CAP_NP: u32 = 0x1f;
pub const GHC: u32 = 0x04;
pub const GHC_HR: u32 = 1;
pub const GHC_AE: u32 = 1 << 31;
pub const PI: u32 = 0x0c;
pub const CAP2: u32 = 0x24;
pub const CAP2_BOH: u32 = 1;
pub const BOHC: u32 = 0x28;
pub const BOHC_BOS: u32 = 1;
pub const BOHC_OOS: u32 = 1 << 1;
pub const BOHC_BB: u32 = 1 << 4;

pub const PORTS: u32 = 0x100;
pub const PORT_BYTES: u32 = 0x80;
pub const CLB: u32 = 0x00;
pub const CLBU: u32 = 0x04;
pub const FB: u32 = 0x08;
pub const FBU: u32 = 0x0c;
pub const IS: u32 = 0x10;
/// Task file, host bus (fatal, data), interface (fatal), overflow.
pub const IS_ERRORS: u32 = 1 << 30 | 1 << 29 | 1 << 28 | 1 << 27 | 1 << 24;
pub const IS_TFES: u32 = 1 << 30;
pub const IE: u32 = 0x14;
pub const CMD: u32 = 0x18;
pub const CMD_ST: u32 = 1;
pub const CMD_SUD: u32 = 1 << 1;
pub const CMD_POD: u32 = 1 << 2;
pub const CMD_FRE: u32 = 1 << 4;
pub const CMD_FR: u32 = 1 << 14;
pub const CMD_CR: u32 = 1 << 15;
pub const CMD_ICC: u32 = 0xf << 28;
pub const CMD_ICC_ACTIVE: u32 = 1 << 28;
pub const TFD: u32 = 0x20;
pub const TFD_ERR: u32 = 1;
pub const TFD_DRQ: u32 = 1 << 3;
pub const TFD_DF: u32 = 1 << 5;
pub const TFD_BSY: u32 = 1 << 7;
pub const SIG: u32 = 0x24;
pub const SIG_DISK: u32 = 0x0000_0101;
pub const SSTS: u32 = 0x28;
pub const SSTS_DET: u32 = 0xf;
pub const DET_NONE: u32 = 0;
pub const DET_UP: u32 = 3;
pub const SCTL: u32 = 0x2c;
pub const SCTL_RESET: u32 = 1;
/// No partial and no slumber: the link sleeps for nobody here.
pub const SCTL_AWAKE: u32 = 3 << 8;
pub const SERR: u32 = 0x30;
/// The link dropped, or a device said hello by itself.
pub const SERR_LINK: u32 = 1 << 26 | 1 << 16;
pub const CI: u32 = 0x38;

pub const ATA_READ: u8 = 0x25;
pub const ATA_WRITE: u8 = 0x35;
pub const ATA_FLUSH: u8 = 0xea;
pub const ATA_IDENTIFY: u8 = 0xec;
