//! drv-net's library half: the OS seams the `virtio-drivers` core
//! injects, host-testable against the fake funnel.

#![no_std]
extern crate alloc;

pub mod adapter;
pub mod dispatch;
pub mod msix;
pub mod pcinic;
pub mod e1000;
pub mod rtl8168;
pub mod platform;
