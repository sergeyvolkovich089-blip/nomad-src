//! The character-device metalanguage — the trait the serve loop
//! drives and every stream driver implements (the UDI
//! metalanguage's Mimoza shape; the serial driver is the first
//! speaker).
//!
//! Vendored from libdrv's `chardev` (the port's layout note in
//! `Cargo.toml`): the seam is pure — no kernel contact — so it
//! survives the port unchanged in shape; only its home moves, until
//! libdrv's own round lands and the shared home returns.
//!
//! The contract is deliberately poll-free and lock-free: the loop is
//! single-threaded, so the implementation's state is plain fields —
//! exactly the UDI region rule.

/// A character device's static description (the `INFO` reply's words).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CharInfo {
    /// The receive ring's capacity in bytes (the drain bound a caller
    /// can plan around; never zero — a device without a ring is not a
    /// stream server).
    pub rx_capacity: u32,
}

/// One character device: the whole hardware surface the runtime
/// knows. `read`/`write` move what the device *can* move (partial
/// transfers are legal and reported — the caller retries the tail);
/// `flush` drains the transmitter; `intr` is the interrupt branch's
/// whole body (the loop's poll and the demux worker's future lane
/// both funnel here).
pub trait CharDev {
    /// The device's description.
    fn info(&self) -> CharInfo;

    /// Drains up to `buf.len()` received bytes into `buf`; returns how
    /// many (zero is legal — nothing was pending).
    fn read(&mut self, buf: &mut [u8]) -> usize;

    /// Pushes up to `buf.len()` bytes to the transmitter; returns how
    /// many made it into the hardware (the transmitter's bound).
    fn write(&mut self, buf: &[u8]) -> usize;

    /// Drains the transmitter: `true` when the hardware is quiet,
    /// `false` when it refused (the reply's `E_IO`).
    fn flush(&mut self) -> bool;

    /// The interrupt branch: service the device (drain rings, advance
    /// machines); `line` is the GSI that fired. A still-asserted
    /// level fires again and coalesces, the controller's own rule —
    /// the caller owns the ack.
    fn intr(&mut self, line: u64);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scripted character device: the seam's own shape check (the
    /// metalanguage is the contract the serve loop's tests drive).
    struct ScriptDev {
        rx: [u8; 4],
        capacity: u32,
    }

    impl CharDev for ScriptDev {
        fn info(&self) -> CharInfo {
            CharInfo { rx_capacity: self.capacity }
        }
        fn read(&mut self, buf: &mut [u8]) -> usize {
            let n = buf.len().min(self.rx.len());
            buf[..n].copy_from_slice(&self.rx[..n]);
            n
        }
        fn write(&mut self, _buf: &[u8]) -> usize {
            0
        }
        fn flush(&mut self) -> bool {
            true
        }
        fn intr(&mut self, _line: u64) {}
    }

    #[test]
    fn the_metalanguage_shapes_are_the_udis() {
        let mut dev = ScriptDev { rx: [0u8; 4], capacity: 256 };
        assert_eq!(dev.info(), CharInfo { rx_capacity: 256 });
        let mut buf = [0u8; 2];
        assert_eq!(dev.read(&mut buf), 2);
        assert!(dev.flush());
        dev.intr(4);
    }
}
