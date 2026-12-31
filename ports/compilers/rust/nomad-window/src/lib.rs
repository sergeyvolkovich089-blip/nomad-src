//! What cargo prints goes into the shell's window. A program with C++ in it
//! (rustc) has the same from `nomad-c`.
#![cfg(target_os = "nomad")]

/// Without a window everything stays as it was.
pub fn open() {
    let _ = nomad_pad::output::open();
}
