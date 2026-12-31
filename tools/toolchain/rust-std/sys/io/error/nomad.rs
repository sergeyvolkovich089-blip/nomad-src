use crate::{fmt, io::ErrorKind};

pub fn errno() -> i32 {
    // System operations return errors directly in Nomad.
    0
}

pub fn is_interrupted(_: i32) -> bool {
    false
}

pub fn decode_error_kind(code: i32) -> ErrorKind {
    if code == 0 {
        ErrorKind::Uncategorized
    } else {
        ErrorKind::Other
    }
}

pub fn format_error(code: i32, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Nomad error {code}")
}
