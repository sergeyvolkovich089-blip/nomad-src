//! The C ABI, driven from C (tests/e2e.c, compiled by build.rs).

use wayland_c as _;

unsafe extern "C" {
    fn wl_nomad_c_end_to_end() -> i32;
}

#[test]
fn c_end_to_end() {
    // SAFETY: a self-contained C test of this crate.
    assert_eq!(unsafe { wl_nomad_c_end_to_end() }, 0, "the C check with this number failed");
}
