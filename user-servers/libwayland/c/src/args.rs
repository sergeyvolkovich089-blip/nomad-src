//! Arguments between C (`union wl_argument`, listener calls) and the
//! core (`Arg`).

use alloc::vec::Vec;
use core::ffi::{c_char, c_void, CStr};

use wayland::iface::Message;
use wayland::wire::{Arg, ArgType, Fixed, Signature};

/// `struct wl_array`.
#[repr(C)]
pub struct WlArray {
    pub size: usize,
    pub alloc: usize,
    pub data: *mut c_void,
}

/// `union wl_argument`.
#[repr(C)]
#[derive(Clone, Copy)]
pub union WlArgument {
    pub i: i32,
    pub u: u32,
    pub s: *const c_char,
    pub o: *mut c_void,
    pub a: *mut WlArray,
    pub word: u64,
}

impl WlArgument {
    pub const ZERO: WlArgument = WlArgument { word: 0 };
}

/// `wl_dispatcher_func_t`.
pub type Dispatcher =
    unsafe extern "C" fn(user_data: *const c_void, target: *mut c_void, opcode: u32, msg: *const Message, args: *mut WlArgument) -> i32;

/// libwayland's `WL_CLOSURE_MAX_ARGS`.
pub const MAX_ARGS: usize = 20;

/// The C side of one incoming message: one 64-bit word per argument
/// (an int in the low 32 bits, a pointer whole), and the storage the
/// pointers among them point into, alive while the call runs.
pub struct CArgs {
    pub raw: Vec<u64>,
    _strings: Vec<Vec<u8>>,
    _arrays: Vec<WlArray>,
    _bytes: Vec<Vec<u8>>,
}

impl CArgs {
    /// Converts decoded arguments. `object` maps an id to the C object
    /// (null for an unknown id), `new_object` the id of a `new_id` to
    /// what the side passes (the new proxy on a client, the bare id on
    /// a server), `fd` files a capability as a descriptor.
    pub fn new(
        args: &mut [Arg],
        mut object: impl FnMut(u32) -> *mut c_void,
        mut new_object: impl FnMut(u32) -> u64,
        mut fd: impl FnMut(nomad::caps::Cap) -> i32,
    ) -> CArgs {
        let mut strings = Vec::new();
        // The arrays' bytes and headers are built before any address is
        // taken, and neither vector grows afterwards.
        let mut bytes: Vec<Vec<u8>> = Vec::new();
        for a in args.iter_mut() {
            if let Arg::Array(v) = a {
                bytes.push(core::mem::take(v));
            }
        }
        let mut arrays: Vec<WlArray> = bytes
            .iter_mut()
            .map(|b| WlArray { size: b.len(), alloc: b.capacity(), data: b.as_mut_ptr().cast() })
            .collect();
        let mut next_array = 0;
        let mut raw = Vec::with_capacity(args.len());
        for a in args.iter() {
            let w = match a {
                Arg::Int(v) => *v as u32 as u64,
                Arg::Uint(v) => *v as u64,
                Arg::Fixed(f) => f.0 as u32 as u64,
                Arg::Str(None) => 0,
                Arg::Str(Some(b)) => {
                    let mut z = b.clone();
                    z.push(0);
                    let p = z.as_ptr() as u64;
                    strings.push(z);
                    p
                }
                Arg::Object(0) => 0,
                Arg::Object(id) => object(*id) as u64,
                Arg::NewId(id) => new_object(*id),
                Arg::Array(_) => {
                    let p = &mut arrays[next_array] as *mut WlArray as u64;
                    next_array += 1;
                    p
                }
                Arg::Fd(cap) => fd(*cap) as u32 as u64,
            };
            raw.push(w);
        }
        CArgs { raw, _strings: strings, _arrays: arrays, _bytes: bytes }
    }

    /// The arguments as `union wl_argument`s (for dispatchers).
    pub fn unions(&self) -> Vec<WlArgument> {
        self.raw.iter().map(|&word| WlArgument { word }).collect()
    }
}

/// Why outgoing C arguments were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarshalError {
    /// A null where the signature does not allow one.
    Null,
    /// An `h` argument that names no descriptor.
    BadFd,
}

/// Converts outgoing C arguments by the message signature. `object_id`
/// reads the id of a C object pointer.
///
/// # Safety
///
/// `args` must hold one initialized entry per signature argument, with
/// valid strings and arrays.
pub unsafe fn from_c(msg: &Message, args: *const WlArgument, object_id: impl Fn(*mut c_void) -> u32) -> Result<Vec<Arg>, MarshalError> {
    let mut out = Vec::new();
    for (i, spec) in Signature::new(msg.signature()).enumerate() {
        // SAFETY: the caller's contract.
        let a = unsafe { *args.add(i) };
        // SAFETY: the signature says which field is live.
        let arg = unsafe {
            match spec.ty {
                ArgType::Int => Arg::Int(a.i),
                ArgType::Uint => Arg::Uint(a.u),
                ArgType::Fixed => Arg::Fixed(Fixed(a.i)),
                ArgType::Str if a.s.is_null() => {
                    if !spec.nullable {
                        return Err(MarshalError::Null);
                    }
                    Arg::Str(None)
                }
                ArgType::Str => Arg::Str(Some(CStr::from_ptr(a.s).to_bytes().to_vec())),
                ArgType::Object if a.o.is_null() => {
                    if !spec.nullable {
                        return Err(MarshalError::Null);
                    }
                    Arg::Object(0)
                }
                ArgType::Object => Arg::Object(object_id(a.o)),
                // The id is the library's to choose (client) or names a
                // resource made with wl_resource_create (server).
                ArgType::NewId => Arg::NewId(if a.o.is_null() { 0 } else { object_id(a.o) }),
                ArgType::Array if a.a.is_null() => Arg::Array(Vec::new()),
                ArgType::Array => {
                    let arr = &*a.a;
                    let bytes = if arr.size == 0 || arr.data.is_null() {
                        Vec::new()
                    } else {
                        core::slice::from_raw_parts(arr.data as *const u8, arr.size).to_vec()
                    };
                    Arg::Array(bytes)
                }
                ArgType::Fd => Arg::Fd(crate::fdtab::get(a.i).ok_or(MarshalError::BadFd)?),
            }
        };
        out.push(arg);
    }
    Ok(out)
}

/// Calls a listener or request handler: `f(a0, a1, args...)`, every
/// argument an integer-class word (x86-64 SysV: six in registers, the
/// rest on the stack, the callee reads the low 32 bits of an int). The
/// callee's real parameter list is a prefix of ours; the extra words
/// are caller-cleaned and ignored, which is how libffi-free dispatch
/// works for Wayland's all-integer signatures.
///
/// # Safety
///
/// `f` must be a C function whose parameters are two pointers followed
/// by at most [`MAX_ARGS`] integer or pointer parameters matching
/// `args`.
pub unsafe fn invoke(f: *const c_void, a0: *mut c_void, a1: *mut c_void, args: &[u64]) {
    type Trampoline = unsafe extern "C" fn(
        *mut c_void, *mut c_void,
        u64, u64, u64, u64, u64, u64, u64, u64, u64, u64,
        u64, u64, u64, u64, u64, u64, u64, u64, u64, u64,
    );
    let mut w = [0u64; MAX_ARGS];
    let n = args.len().min(MAX_ARGS);
    w[..n].copy_from_slice(&args[..n]);
    // SAFETY: the caller's contract; see the function docs for the ABI.
    unsafe {
        let f: Trampoline = core::mem::transmute(f);
        f(a0, a1, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15], w[16], w[17], w[18], w[19]);
    }
}
