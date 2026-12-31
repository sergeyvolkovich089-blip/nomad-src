//! How far a change is, and the wish to stop it.

use alloc::boxed::Box;
use core::cell::Cell;

use crate::StoreError;

/// What a change is busy with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Phase {
    #[default]
    Idle = 0,
    /// The archives are being read.
    Read = 1,
    /// Signatures, hashes and dependencies.
    Check = 2,
    /// The packages are being written into the store.
    Store = 3,
    /// The new copies are being made beside the old ones.
    Stage = 4,
    /// The database is replaced and the copies change places.
    Switch = 5,
    /// What nobody needs is being deleted.
    Sweep = 6,
    /// What was left half done is being finished or undone.
    Undo = 7,
}

impl Phase {
    /// Nothing that counts has changed yet, so the work can still be dropped.
    pub const fn can_stop(self) -> bool {
        matches!(self, Self::Read | Self::Check | Self::Store | Self::Stage)
    }

    /// Programs in `/apps` may be missing for a moment.
    pub const fn moves_apps(self) -> bool {
        matches!(self, Self::Switch | Self::Undo)
    }

    pub const fn from_u8(n: u8) -> Self {
        match n {
            1 => Self::Read,
            2 => Self::Check,
            3 => Self::Store,
            4 => Self::Stage,
            5 => Self::Switch,
            6 => Self::Sweep,
            7 => Self::Undo,
            _ => Self::Idle,
        }
    }
}

/// Told how far a change is and asked whether it is still wanted.
pub trait Monitor {
    /// `done` of `total` units of `phase` are behind.
    fn at(&self, phase: Phase, done: u64, total: u64);
    /// Asked before every file, but only while the phase can stop.
    fn cancelled(&self) -> bool {
        false
    }
}

impl Monitor for () {
    fn at(&self, _: Phase, _: u64, _: u64) {}
}

/// Where the engine is. Kept in cells: a check of the store reports too.
pub(crate) struct Course {
    pub monitor: Box<dyn Monitor>,
    phase: Cell<Phase>,
    done: Cell<u64>,
    total: Cell<u64>,
}

impl Course {
    pub fn new() -> Self {
        Self {
            monitor: Box::new(()),
            phase: Cell::new(Phase::Idle),
            done: Cell::new(0),
            total: Cell::new(0),
        }
    }

    /// Goes over to `phase`, unless the work is to stop here.
    pub fn enter(&self, phase: Phase, total: u64) -> Result<(), StoreError> {
        self.wanted()?;
        self.set(phase, total);
        self.wanted()
    }

    /// The same where there is no way back.
    pub fn set(&self, phase: Phase, total: u64) {
        self.phase.set(phase);
        self.done.set(0);
        self.total.set(total);
        self.monitor.at(phase, 0, total);
    }

    pub fn step(&self, units: u64) -> Result<(), StoreError> {
        self.done.set(self.done.get() + units);
        self.monitor.at(self.phase.get(), self.done.get(), self.total.get());
        self.wanted()
    }

    fn wanted(&self) -> Result<(), StoreError> {
        if self.phase.get().can_stop() && self.monitor.cancelled() {
            return Err(StoreError::Cancelled);
        }
        Ok(())
    }
}
