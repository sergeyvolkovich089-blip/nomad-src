#![cfg_attr(not(test), no_std)]

pub mod anon;
pub mod aspace;
pub mod boot;
pub mod capability;
pub mod pcie;
pub mod channel;
pub mod device;
pub mod frames;
mod fallible;
pub mod gen_slots;
pub mod iova;
pub mod irq;
pub mod kobject;
pub mod objlock;
pub mod pool;
pub mod requesters;
pub mod room;
pub mod process_table;
pub mod reserve;
pub mod tcb;
pub mod task_group;
pub mod unmap;

pub mod task;
pub mod traits;
pub mod upcall;
pub mod userptr;

extern crate alloc;

#[cfg(test)]
pub(crate) mod mock;
