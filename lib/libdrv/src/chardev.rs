//! The character-device metalanguage — the trait the serve loop
//! drives and every stream driver implements (the UDI
//! metalanguage's Mimoza shape; the serial driver is the first
//! speaker).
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
/// whole body (the runtime does the `SYS_IRQ_ACK`).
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
    /// machines); `line` is the GSI that fired. The runtime acks the
    /// line after this returns — a still-asserted level fires again
    /// and coalesces, the controller's own rule.
    fn intr(&mut self, line: u64);
}
