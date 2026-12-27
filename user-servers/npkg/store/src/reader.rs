//! The store for those who only ask.

use core::ops::Deref;

use npkg_trust::TrustOracle;

use crate::engine::StoreEngine;
use crate::fs::PkgFs;
use crate::state::StoreState;

/// An engine that changes nothing: it has the `&self` methods only, over a copy
/// of the state its owner hands it after every change. So a second thread can
/// answer questions while the first one works.
pub struct StoreReader<F: PkgFs, T: TrustOracle>(StoreEngine<F, T>);

impl<F: PkgFs, T: TrustOracle> StoreReader<F, T> {
    pub fn new(fs: F, trust: T, state: StoreState) -> Self {
        let mut engine = StoreEngine::new(fs, trust);
        engine.adopt(state);
        Self(engine)
    }

    pub fn adopt(&mut self, state: StoreState) {
        self.0.adopt(state);
    }
}

impl<F: PkgFs, T: TrustOracle> Deref for StoreReader<F, T> {
    type Target = StoreEngine<F, T>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
