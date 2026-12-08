//! Interface tables in libwayland's own C layout.
//!
//! [`Interface`] and [`Message`] are `#[repr(C)]` twins of
//! `struct wl_interface` and `struct wl_message` from `wayland-util.h`.
//! The Rust tables in [`crate::protocol`] are generated in this layout,
//! and the C ABI layer can accept tables emitted by the stock
//! `wayland-scanner` without conversion: one descriptor format for both
//! languages.
//!
//! Signature strings use libwayland's encoding: optional leading digits
//! give the `since` version, `?` marks the next argument nullable, and
//! the type letters are `i u f s o n a h`.

use core::ffi::{CStr, c_char};

/// `struct wl_message`.
#[repr(C)]
pub struct Message {
    /// The request or event name.
    pub name: *const c_char,
    /// The signature string (see the module docs).
    pub signature: *const c_char,
    /// One entry per argument: the interface of an `o`/`n` argument,
    /// `None` otherwise (and for an untyped `n`).
    pub types: *const Option<&'static Interface>,
}

/// `struct wl_interface`.
#[repr(C)]
pub struct Interface {
    /// The interface name, e.g. `wl_surface`.
    pub name: *const c_char,
    /// The highest version the table describes.
    pub version: i32,
    /// The number of requests.
    pub method_count: i32,
    /// The request table.
    pub methods: *const Message,
    /// The number of events.
    pub event_count: i32,
    /// The event table.
    pub events: *const Message,
}

// SAFETY: the tables are immutable statics (generated or scanner-made)
// and every pointer in them refers to other immutable statics.
unsafe impl Sync for Message {}
unsafe impl Sync for Interface {}

impl Message {
    /// The name as a Rust string.
    pub fn name(&self) -> &str {
        // SAFETY: a table entry points at a NUL-terminated static string.
        unsafe { CStr::from_ptr(self.name) }.to_str().unwrap_or("?")
    }

    /// The raw signature.
    pub fn signature(&self) -> &[u8] {
        // SAFETY: as above.
        unsafe { CStr::from_ptr(self.signature) }.to_bytes()
    }

    /// The interface of the `i`-th argument (`None` past the end too).
    pub fn arg_interface(&self, i: usize) -> Option<&'static Interface> {
        if self.types.is_null() || i >= self.arg_count() {
            return None;
        }
        // SAFETY: the types array has one entry per argument.
        unsafe { *self.types.add(i) }
    }

    /// The number of arguments.
    pub fn arg_count(&self) -> usize {
        crate::wire::Signature::new(self.signature()).count()
    }

    /// The version the message appeared in (1 when unmarked).
    pub fn since(&self) -> u32 {
        crate::wire::Signature::new(self.signature()).since()
    }
}

impl Interface {
    /// The name as a Rust string.
    pub fn name(&self) -> &str {
        // SAFETY: a table entry points at a NUL-terminated static string.
        unsafe { CStr::from_ptr(self.name) }.to_str().unwrap_or("?")
    }

    /// The request table.
    pub fn requests(&self) -> &[Message] {
        table(self.methods, self.method_count)
    }

    /// The event table.
    pub fn events(&self) -> &[Message] {
        table(self.events, self.event_count)
    }

    /// Identity check (tables are statics, so the address is the
    /// identity); falls back to the name for tables from another image.
    pub fn same(&self, other: &Interface) -> bool {
        core::ptr::eq(self, other) || self.name() == other.name()
    }
}

fn table<'a>(ptr: *const Message, count: i32) -> &'a [Message] {
    if ptr.is_null() || count <= 0 {
        return &[];
    }
    // SAFETY: the table holds `count` entries.
    unsafe { core::slice::from_raw_parts(ptr, count as usize) }
}

/// Equality is [`Interface::same`]: the same table, or a table of the
/// same name from another image.
impl PartialEq for Interface {
    fn eq(&self, other: &Self) -> bool {
        self.same(other)
    }
}
impl Eq for Interface {}

impl core::fmt::Debug for Interface {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}@v{}", self.name(), self.version)
    }
}
