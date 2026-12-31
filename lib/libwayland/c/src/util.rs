//! Logging through the program's `wl_log_set_handler_*` handlers
//! (kept by `wayland-c.c`, which can build a `va_list`).

use core::ffi::{c_char, c_int};

unsafe extern "C" {
    /// `wayland-c.c`: formats `"%.*s\n"` through the log handler.
    fn wl_nomad_log(len: usize, msg: *const c_char);
    fn wl_nomad_set_errno(value: c_int);
}

/// Returns a C error and updates the caller's thread-local errno.
pub fn error(code: c_int) -> c_int {
    // SAFETY: the C shim only assigns to the current thread's errno.
    unsafe { wl_nomad_set_errno(code) };
    -1
}

/// Logs a library message.
pub fn log(msg: &str) {
    // SAFETY: a pointer and length of a live str.
    unsafe { wl_nomad_log(msg.len(), msg.as_ptr().cast()) };
}

/// Logs a `wl_display.error` the client received.
pub fn log_protocol_error(object: u32, code: u32, message: &[u8]) {
    let mut buf = alloc::string::String::new();
    let _ = core::fmt::write(
        &mut buf,
        format_args!("protocol error {code} on object {object}: {}", alloc::string::String::from_utf8_lossy(message)),
    );
    log(&buf);
}
