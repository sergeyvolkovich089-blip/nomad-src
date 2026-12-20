//! Mutable Rust environment, initialized from the common native birth rows.
pub use super::common::Env;
use crate::ffi::{OsStr, OsString};
use crate::io;
use crate::sync::Mutex;

type Rows = Vec<(OsString, OsString)>;
static ENV: Mutex<Option<Rows>> = Mutex::new(None);

fn from_bytes(bytes: &[u8]) -> OsString {
    // Nomad uses the byte-preserving OsString implementation.
    unsafe { OsString::from_encoded_bytes_unchecked(bytes.to_vec()) }
}
fn with_env<R>(f: impl FnOnce(&mut Rows) -> R) -> R {
    let mut slot = ENV.lock().unwrap();
    let env = slot.get_or_insert_with(|| {
        let mut rows: Rows = Vec::new();
        for row in nomad_rt::birth_env() {
            let Some(eq) = row.iter().position(|b| *b == b'=') else { continue };
            let key = from_bytes(&row[..eq]);
            if !rows.iter().any(|(k, _)| k == &key) {
                rows.push((key, from_bytes(&row[eq + 1..])));
            }
        }
        rows
    });
    f(env)
}
fn valid(key: &OsStr) -> bool {
    let k = key.as_encoded_bytes();
    !k.is_empty() && !k.contains(&0) && !k.contains(&b'=')
}
pub fn env() -> Env {
    Env::new(with_env(|rows| rows.clone()))
}
pub fn getenv(key: &OsStr) -> Option<OsString> {
    if !valid(key) { return None; }
    with_env(|rows| rows.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()))
}
pub unsafe fn setenv(key: &OsStr, val: &OsStr) -> io::Result<()> {
    if !valid(key) || val.as_encoded_bytes().contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    with_env(|rows| {
        if let Some((_, v)) = rows.iter_mut().find(|(k, _)| k == key) {
            *v = val.to_owned();
        } else {
            rows.push((key.to_owned(), val.to_owned()));
        }
    });
    Ok(())
}
pub unsafe fn unsetenv(key: &OsStr) -> io::Result<()> {
    if !valid(key) { return Err(io::ErrorKind::InvalidInput.into()); }
    with_env(|rows| rows.retain(|(k, _)| k != key));
    Ok(())
}
