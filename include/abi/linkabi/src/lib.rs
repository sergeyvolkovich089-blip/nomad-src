//! Stable status words used by the process spawners.

#![no_std]

pub const VOID_CAP: u64 = u64::MAX;
pub const LINK_E_NOT_FOUND: u64 = 2;
pub const LINK_E_BAD_HANDLE: u64 = 3;
pub const LINK_E_NO_AUTHORITY: u64 = 4;
pub const LINK_E_FORMAT: u64 = 5;
pub const LINK_E_VERIFY: u64 = 6;
pub const LINK_E_BOUNDS: u64 = 7;
pub const LINK_E_RESOURCES: u64 = 8;
