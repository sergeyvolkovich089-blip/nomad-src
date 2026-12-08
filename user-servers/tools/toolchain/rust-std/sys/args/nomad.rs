pub use super::common::Args;
use crate::ffi::OsString;

pub fn args() -> Args {
    Args::new(
        nomad_rt::birth_args()
            .map(|arg| {
                // SAFETY: Nomad uses the byte-preserving OsString representation.
                unsafe { OsString::from_encoded_bytes_unchecked(arg.to_vec()) }
            })
            .collect(),
    )
}
