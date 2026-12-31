//! The DMA session (UDI's `udi_dma_prepare`/`udi_dma_buf_map`/`sync`/
//! `unmap` in Mimoza terms — docs/udi-digest.md, Дайджест 6 §9.2–3):
//! every effect rides the nomad DMA plane
//! (`DMA_ATTACH`/`DMA_MAP`/`DMA_ADDRESS`/`DMA_UNMAP` — the same
//! verbs the disk server's virtio Hal drives, see its `virtio.rs`),
//! and the session keeps the constraints honest.
//!
//! **Constraints** are the engine's addressable bits (a legacy
//! 32-bit engine must see every mapping below 4 GiB). The old kernel
//! let the driver *allocate* IOVAs from its own arena; nomad's plane
//! **assigns** them (`DMA_ADDRESS` answers the translation's own
//! address) — so the session's constraint check moved to the answer:
//! a mapping whose issued IOVA sits above the ceiling is refused and
//! unmapped on the spot, never handed to the engine.
//!
//! **Geometry rides the caller**: nomad's `CAP_INFO` exposes no frame
//! range shape (PORT.md's kernel gap), so the caller vouches the
//! mapped page count (the wire's own size — the GIO `count` contract)
//! and the books carry it.
//!
//! **The sync door is honest**: the old `SYS_DMA_SYNC` (cache
//! maintenance) has no nomad verb because the IOMMU plane is
//! coherent by construction — there is nothing to maintain. The
//! session keeps the door (the driver's ordering discipline and the
//! host fake's assertions), the real plane answers it vacuously and
//! says so.
//!
//! The session is **map-once**: rings and descriptors map at init and
//! live for the driver's life (UDI's prepare-at-bind advice); unmap
//! kills the translation (the map cap dies with it), the books retire
//! the entry. An identity-DMA world (no remapping IOMMU) with an
//! engine narrower than the frame's physical address needs a bounce
//! buffer, which needs a pool that can draw below a ceiling — future
//! work; the session documents rather than guesses.

use alloc::vec::Vec;

/// The mapping granularity every iova/offset math assumes.
pub const PAGE: u64 = 4096;

/// Why a map refused. The driver's own vocabulary — the kernel error
/// word, when one caused it, rides in [`DmaError::Kernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaError {
    /// The device did not attach (`DMA_ATTACH` refused).
    NoDevice,
    /// The request is empty or the vouched geometry breaks.
    Geometry,
    /// The frame is read-only and the permissions ask for a write
    /// (the kernel would refuse the translation — the session fails
    /// fast so the driver sees its own contract).
    ReadOnly,
    /// The kernel-issued IOVA sits above the engine's addressable
    /// ceiling (the mapping was unmapped; nothing leaks).
    Ceiling,
    /// The kernel refused the effect (the raw error word).
    Kernel(u64),
}

/// DMA transfer constraints — the narrowed chain end a driver
/// declares for its engine (the IOMMU absorbs everything beyond
/// these; what is left is addressability).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Constraints {
    /// The engine's addressable bits: every IOVA the session accepts is
    /// below `1 << addressable_bits`. 64 = unconstrained, 32 = the
    /// legacy ceiling.
    pub addressable_bits: u8,
}

impl Constraints {
    /// Unconstrained: 64-bit engine.
    pub const UNCONSTRAINED: Self = Self { addressable_bits: 64 };
    /// The legacy 32-bit ceiling.
    pub const LEGACY_32: Self = Self { addressable_bits: 32 };
}

/// One live mapping: the session's books — the kernel-issued IOVA the
/// device transacts through, the map cap that owns the translation,
/// and the vouched geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// The translation's device-visible address (the kernel's own
    /// assignment — `DMA_ADDRESS`'s answer, never the client's guess).
    pub iova: u64,
    /// The mapping's length in bytes (the caller's vouched pages).
    pub bytes: u64,
    /// The map cap (the translation's own handle — unmap's key).
    pub map: u64,
    /// The permissions the translation was installed with.
    pub perms: u64,
}

/// The DMA-plane seam (two implementations: the real one over the
/// nomad verbs — target only — and the host fake).
pub trait DmaSys {
    /// `DMA_ATTACH`: attach the registered device to its IOMMU
    /// domain → the attached handle.
    fn attach(&mut self, device: u64) -> Result<u64, u64>;
    /// The frame's rights bits (the read-only narrowing's oracle —
    /// `CAP_RIGHTS` on the real plane).
    fn frame_rights(&mut self, frame: u64) -> Result<u64, u64>;
    /// `DMA_MAP(frame, perms)` → the map cap; `DMA_ADDRESS(map)` →
    /// the kernel-issued IOVA.
    fn dma_map(&mut self, device: u64, frame: u64, perms: u64) -> Result<(u64, u64), u64>;
    /// `DMA_UNMAP(map)`: removes the translation.
    fn dma_unmap(&mut self, map: u64) -> Result<(), u64>;
    /// The sync door (see the module docs: the real plane is coherent
    /// by construction — the door is the session's ordering
    /// discipline; the real answer is vacuous and says so).
    fn dma_sync(&mut self, device: u64, iova: u64, bytes: u64, direction: u64)
        -> Result<(), u64>;
}

/// The real seam: the nomad DMA verbs. **Runs only on the nomad
/// target.**
pub struct RealDmaSys;

impl DmaSys for RealDmaSys {
    fn attach(&mut self, device: u64) -> Result<u64, u64> {
        match nomad::dma::dma_attach(nomad::cap::CapHandle(device as usize)) {
            nomad::SysResult::Ok(h) => Ok(h as u64),
            nomad::SysResult::Err(c) => Err(c as u64),
        }
    }

    fn frame_rights(&mut self, frame: u64) -> Result<u64, u64> {
        match nomad::cap::cap_rights(
            nomad::cap::CapHandle(frame as usize),
            nomad::cap::CapKind::Ref,
        ) {
            nomad::SysResult::Ok(b) => Ok(b as u64),
            nomad::SysResult::Err(c) => Err(c as u64),
        }
    }

    fn dma_map(&mut self, device: u64, frame: u64, perms: u64) -> Result<(u64, u64), u64> {
        let map = match nomad::dma::dma_map(
            nomad::cap::CapHandle(device as usize),
            nomad::cap::CapHandle(frame as usize),
            perms as usize,
        ) {
            nomad::SysResult::Ok(h) => h as u64,
            nomad::SysResult::Err(c) => return Err(c as u64),
        };
        // The iova is the kernel's own answer (an IOMMU plane owes no
        // identity mapping — the descriptor-visible address is the
        // truth, never the phys).
        match nomad::dma::dma_address(nomad::cap::CapHandle(map as usize)) {
            nomad::SysResult::Ok(iova) => Ok((map, iova as u64)),
            nomad::SysResult::Err(c) => {
                let _ = nomad::dma::dma_unmap(nomad::cap::CapHandle(map as usize));
                Err(c as u64)
            }
        }
    }

    fn dma_unmap(&mut self, map: u64) -> Result<(), u64> {
        match nomad::dma::dma_unmap(nomad::cap::CapHandle(map as usize)) {
            nomad::SysResult::Ok(_) => Ok(()),
            nomad::SysResult::Err(c) => Err(c as u64),
        }
    }

    fn dma_sync(&mut self, _device: u64, _iova: u64, _bytes: u64, _direction: u64) -> Result<(), u64> {
        // The nomad DMA plane is coherent by construction (the IOMMU's
        // own guarantee — there is no cache line to maintain): the
        // door is the session's ordering vocabulary, the real answer
        // is vacuous *and says so here* (not a kernel gap — the verb
        // does not exist because the plane needs none).
        Ok(())
    }
}

/// One prepared DMA session over one device: the constraints' gate
/// over the kernel-issued addresses, the live mappings' books.
/// Generic over the DMA-plane seam — the entry code instantiates it
/// over [`RealDmaSys`], the host tests over the fake.
pub struct Session<S: DmaSys> {
    sys: S,
    /// The attached device handle (the `DMA_ATTACH` answer).
    device: u64,
    constraints: Constraints,
    /// The live mappings (the books — `unmap` retires by them).
    books: Vec<Mapping>,
}

impl<S: DmaSys> Session<S> {
    /// Prepares a session for `device` (a registered DeviceKObj cap)
    /// with `constraints`. Fails when the device does not attach.
    pub fn new(
        mut sys: S,
        device: u64,
        constraints: Constraints,
    ) -> Result<Self, DmaError> {
        let device = sys.attach(device).map_err(DmaError::Kernel)?;
        Ok(Self { sys, device, constraints, books: Vec::new() })
    }

    /// Maps a frame capability into the device's address space: the
    /// permissions are narrowed by a read-only frame (the kernel
    /// enforces it too — the session fails fast so the driver sees
    /// its own contract), and the **kernel-issued** IOVA is checked
    /// against the addressable ceiling — a mapping above it is
    /// unmapped on the spot and refused, never handed to the engine.
    pub fn map(&mut self, frame: u64, pages: u64, perms: u64) -> Result<Mapping, DmaError> {
        const WRITE: u64 = 1 << 1;
        if pages == 0 {
            return Err(DmaError::Geometry);
        }
        let rights = self.sys.frame_rights(frame).map_err(DmaError::Kernel)?;
        if rights & WRITE == 0 && perms & WRITE != 0 {
            return Err(DmaError::ReadOnly);
        }
        let (map, iova) = self
            .sys
            .dma_map(self.device, frame, perms)
            .map_err(DmaError::Kernel)?;
        let bytes = pages.saturating_mul(PAGE);
        // The constraint gate — over the kernel's own answer.
        let bits = self.constraints.addressable_bits.min(63) as u64;
        let ceiling = 1u64 << bits;
        if iova.saturating_add(bytes) > ceiling {
            let _ = self.sys.dma_unmap(map);
            return Err(DmaError::Ceiling);
        }
        let m = Mapping { iova, bytes, map, perms };
        self.books.push(m);
        Ok(m)
    }

    /// The ordering door: `TO_DEVICE` before the engine reads what
    /// the CPU wrote, `FROM_DEVICE` after the engine wrote what the
    /// CPU is about to read (the whole mapping; the sub-range form is
    /// [`Session::sync_range`]).
    pub fn sync(&mut self, mapping: &Mapping, direction: u64) -> Result<(), DmaError> {
        self.sync_range(mapping, 0, mapping.bytes, direction)
    }

    /// The sub-range form (`offset`/`len` inside the mapping).
    pub fn sync_range(
        &mut self,
        mapping: &Mapping,
        offset: u64,
        len: u64,
        direction: u64,
    ) -> Result<(), DmaError> {
        if offset.checked_add(len).is_none_or(|end| end > mapping.bytes) {
            return Err(DmaError::Geometry);
        }
        self.sys
            .dma_sync(self.device, mapping.iova + offset, len, direction)
            .map_err(DmaError::Kernel)
    }

    /// Unmaps the translation (the map cap dies) and retires the
    /// books' entry.
    pub fn unmap(&mut self, mapping: Mapping) -> Result<(), DmaError> {
        let at = self
            .books
            .iter()
            .position(|m| *m == mapping)
            .ok_or(DmaError::Geometry)?;
        self.books.remove(at);
        self.sys.dma_unmap(mapping.map).map_err(DmaError::Kernel)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::prelude::rust_2024::*;

    /// The scripted DMA plane: attaches once, assigns issued iovas,
    /// records every verb.
    struct FakeSys {
        attaches: usize,
        maps: Vec<(u64, u64, u64)>, // (device, frame, perms)
        unmaps: Vec<u64>,           // map caps
        syncs: Vec<(u64, u64, u64)>, // (iova, bytes, direction)
        /// The next map cap.
        next_map: u64,
        /// The iovas the "kernel" issues per map, in order.
        issued: std::vec::Vec<u64>,
        /// The frames' rights words (cap → rights).
        rights: std::vec::Vec<(u64, u64)>,
        fail_attach: bool,
    }

    impl FakeSys {
        fn new() -> Self {
            Self {
                attaches: 0,
                maps: Vec::new(),
                unmaps: Vec::new(),
                syncs: Vec::new(),
                next_map: 0x9000,
                issued: Vec::new(),
                rights: Vec::new(),
                fail_attach: false,
            }
        }

        fn issue(&mut self, iova: u64) {
            self.issued.push(iova);
        }

        fn frame(&mut self, cap: u64, rights: u64) {
            self.rights.push((cap, rights));
        }
    }

    impl DmaSys for FakeSys {
        fn attach(&mut self, _device: u64) -> Result<u64, u64> {
            self.attaches += 1;
            if self.fail_attach {
                return Err(0x100);
            }
            Ok(0x8100)
        }

        fn frame_rights(&mut self, frame: u64) -> Result<u64, u64> {
            Ok(self.rights.iter().find(|(c, _)| *c == frame).map(|(_, r)| *r).unwrap_or(1 | 2))
        }

        fn dma_map(&mut self, device: u64, frame: u64, perms: u64) -> Result<(u64, u64), u64> {
            self.maps.push((device, frame, perms));
            let map = self.next_map;
            self.next_map += 1;
            let iova = self.issued.get(self.maps.len() - 1).copied().unwrap_or(0x1000);
            Ok((map, iova))
        }

        fn dma_unmap(&mut self, map: u64) -> Result<(), u64> {
            self.unmaps.push(map);
            Ok(())
        }

        fn dma_sync(&mut self, _device: u64, iova: u64, bytes: u64, direction: u64) -> Result<(), u64> {
            self.syncs.push((iova, bytes, direction));
            Ok(())
        }
    }

    #[test]
    fn a_map_records_the_kernel_issued_iova_and_the_books() {
        let mut sys = FakeSys::new();
        sys.issue(0x0050_0000); // the "kernel's" answer
        sys.frame(0x50, 1 | 2);
        let mut s = Session::new(sys, 0x31, Constraints::UNCONSTRAINED).expect("attaches");
        let m = s.map(0x50, 2, 1 | 2).expect("maps");
        assert_eq!(m.iova, 0x0050_0000, "the kernel-issued word, never a guess");
        assert_eq!(m.bytes, 2 * PAGE);
        assert_eq!(m.map, 0x9000);
        assert_eq!(s.sys.maps, alloc::vec![(0x8100, 0x50, 3)], "the attached device's handle");
        assert_eq!(s.books, alloc::vec![m], "the books carry the mapping");
    }

    #[test]
    fn the_ceiling_gate_refuses_and_unmaps_on_the_spot() {
        // A legacy 32-bit engine; the "kernel" issues an iova past the
        // ceiling — the session refuses, unmapping immediately.
        let mut sys = FakeSys::new();
        sys.issue(0xFFFF_0000_0000_0000);
        sys.frame(0x50, 1 | 2);
        let mut s = Session::new(sys, 0x31, Constraints::LEGACY_32).expect("attaches");
        assert_eq!(s.map(0x50, 1, 1 | 2), Err(DmaError::Ceiling));
        assert_eq!(s.sys.unmaps, alloc::vec![0x9000], "the refused translation died");
        assert!(s.books.is_empty(), "the books never saw it");
    }

    #[test]
    fn a_read_only_frame_narrows_the_permissions_fail_fast() {
        let mut sys = FakeSys::new();
        sys.frame(0x51, 1); // read-only
        let mut s = Session::new(sys, 0x31, Constraints::UNCONSTRAINED).expect("attaches");
        assert_eq!(s.map(0x51, 1, 1 | 2), Err(DmaError::ReadOnly));
        assert!(s.sys.maps.is_empty(), "the kernel never saw the ask");
        // ... and read-only permissions are fine (the second frame's
        // vouch under read-only perms maps cleanly).
        let mut sys2 = FakeSys::new();
        sys2.frame(0x52, 1);
        let mut s2 = Session::new(sys2, 0x31, Constraints::UNCONSTRAINED).unwrap();
        assert!(s2.map(0x52, 1, 1).is_ok());
    }

    #[test]
    fn an_empty_vouch_is_a_geometry_refusal() {
        let sys = FakeSys::new();
        let mut s = Session::new(sys, 0x31, Constraints::UNCONSTRAINED).expect("attaches");
        assert_eq!(s.map(0x50, 0, 1), Err(DmaError::Geometry));
    }

    #[test]
    fn the_attach_refusal_fails_the_session() {
        let mut sys = FakeSys::new();
        sys.fail_attach = true;
        assert_eq!(
            Session::new(sys, 0x31, Constraints::UNCONSTRAINED).err(),
            Some(DmaError::Kernel(0x100))
        );
    }

    #[test]
    fn sync_and_unmap_ride_the_mapping() {
        let mut sys = FakeSys::new();
        sys.issue(0x2000);
        sys.frame(0x50, 1 | 2);
        let mut s = Session::new(sys, 0x31, Constraints::UNCONSTRAINED).expect("attaches");
        let m = s.map(0x50, 1, 1 | 2).expect("maps");
        // The ordering door: the whole mapping, then a sub-range.
        s.sync(&m, 1).expect("syncs");
        s.sync_range(&m, 0x10, 0x20, 2).expect("syncs the range");
        assert_eq!(
            s.sys.syncs,
            alloc::vec![(0x2000, PAGE, 1), (0x2010, 0x20, 2)]
        );
        // A range past the mapping's end refuses.
        assert_eq!(s.sync_range(&m, PAGE, 1, 1), Err(DmaError::Geometry));
        // The unmap retires the books.
        s.unmap(m).expect("unmaps");
        assert_eq!(s.sys.unmaps, alloc::vec![m.map]);
        assert!(s.books.is_empty());
    }
}
