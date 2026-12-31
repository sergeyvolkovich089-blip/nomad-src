//! Nomad-specific library loading.
//!
//! The loader is in the program itself (`nomad-dl`). It opens the files of
//! the folders that the program's manifest names (`<plugin dir="…"/>`). A
//! library's code stays in memory after `close`.
use crate::as_filename::AsFilename;
use crate::as_symbol_name::AsSymbolName;
use crate::error::DlError;
use crate::util::ensure_compatible_types;
use alloc::ffi::CString;
use core::ffi::{c_void, CStr};
use core::{fmt, marker, mem, ops, ptr};

/// Resolve the library's symbols only within it. The default.
pub const RTLD_LOCAL: i32 = 0;
/// Let the libraries opened later use this one's symbols.
pub const RTLD_GLOBAL: i32 = 0x100;

/// A platform-specific counterpart of the cross-platform [`Library`](crate::Library).
pub struct Library {
    /// 0: the program itself and what was opened with [`RTLD_GLOBAL`].
    handle: u64,
}

fn reason(text: &str) -> DlError {
    let text = CString::new(text.replace('\0', "")).unwrap_or_default();
    DlError(text)
}

impl Library {
    /// Find and load a library: an absolute path, or a bare file name for
    /// the folders of the program's manifest.
    ///
    /// # Safety
    ///
    /// The library's initialisation code runs. The caller answers for it.
    pub unsafe fn new(filename: impl AsFilename) -> Result<Library, crate::Error> {
        Library::open(Some(filename), RTLD_LOCAL)
    }

    /// The program itself, with what was opened with [`RTLD_GLOBAL`].
    pub fn this() -> Library {
        Library { handle: 0 }
    }

    /// [`Library::new`], with [`RTLD_LOCAL`] or [`RTLD_GLOBAL`]; without a
    /// name it is [`Library::this`].
    ///
    /// # Safety
    ///
    /// As for [`Library::new`].
    pub unsafe fn open<P: AsFilename>(filename: Option<P>, flags: i32) -> Result<Library, crate::Error> {
        let Some(filename) = filename else {
            return Ok(Library::this());
        };
        filename.posix_filename(|name| {
            let name = CStr::from_ptr(name);
            let opened = match name.to_str() {
                Ok(name) => nomad_dl::open(name, flags & RTLD_GLOBAL != 0),
                Err(_) => Err("the name of the library is not UTF-8".into()),
            };
            match opened {
                Ok(handle) => Ok(Library { handle }),
                Err(text) => Err(crate::Error::DlOpen { source: reason(&text) }),
            }
        })
    }

    /// Get a pointer to a function or static variable by symbol name.
    ///
    /// # Safety
    ///
    /// The type must be the symbol's own. Nothing checks it.
    pub unsafe fn get<T>(&self, symbol: impl AsSymbolName) -> Result<Symbol<T>, crate::Error> {
        ensure_compatible_types::<T, *mut c_void>()?;
        symbol.symbol_name(|name| {
            let name = CStr::from_ptr(name).to_str().unwrap_or("");
            match nomad_dl::symbol(self.handle, name) {
                Some(pointer) => Ok(Symbol { pointer, pd: marker::PhantomData }),
                None => Err(crate::Error::DlSym {
                    source: reason(&alloc::format!("no symbol `{name}`")),
                }),
            }
        })
    }

    /// The handle, which nobody closes now.
    pub fn into_raw(self) -> *mut c_void {
        let handle = self.handle as usize as *mut c_void;
        mem::forget(self);
        handle
    }

    /// Back from [`Library::into_raw`].
    ///
    /// # Safety
    ///
    /// The handle must be one that `into_raw` gave.
    pub unsafe fn from_raw(handle: *mut c_void) -> Library {
        Library { handle: handle as usize as u64 }
    }

    /// Gives the library back.
    pub fn close(self) -> Result<(), crate::Error> {
        let closed = self.handle == 0 || nomad_dl::close(self.handle);
        mem::forget(self);
        closed.then_some(()).ok_or(crate::Error::DlCloseUnknown)
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        if self.handle != 0 {
            nomad_dl::close(self.handle);
        }
    }
}

impl fmt::Debug for Library {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Library@{:#x}", self.handle)
    }
}

/// Symbol from a library.
///
/// A major difference compared to the cross-platform `Symbol` is that this does not ensure that
/// the `Symbol` does not outlive the `Library` it comes from.
pub struct Symbol<T> {
    pointer: *mut c_void,
    pd: marker::PhantomData<T>,
}

unsafe impl<T: Send> Send for Symbol<T> {}
unsafe impl<T: Sync> Sync for Symbol<T> {}

impl<T> Symbol<T> {
    /// Convert the loaded `Symbol` into a raw pointer.
    pub fn as_raw_ptr(self) -> *mut c_void {
        self.pointer
    }
}

impl<T> Symbol<Option<T>> {
    /// Lift Option out of the symbol.
    pub fn lift_option(self) -> Option<Symbol<T>> {
        (!self.pointer.is_null()).then_some(Symbol { pointer: self.pointer, pd: marker::PhantomData })
    }
}

impl<T> Clone for Symbol<T> {
    fn clone(&self) -> Symbol<T> {
        Symbol { ..*self }
    }
}

impl<T> ops::Deref for Symbol<T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: `get` checked that T is as big as a pointer.
        unsafe { &*ptr::addr_of!(self.pointer).cast::<T>() }
    }
}

impl<T> fmt::Debug for Symbol<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Symbol@{:p}", self.pointer)
    }
}
