use crate::{fmt, io};
use crate::io::{BorrowedCursor, IoSlice, IoSliceMut, Read};
use nomad_rt::pipe::{self as native, Error};

pub(crate) fn error(err: Error) -> io::Error {
    let k = match err {
        Error::Manager(e) => return crate::sys::process::nomad::native::error(e),
        Error::Broken => io::ErrorKind::BrokenPipe,
        Error::Invalid => io::ErrorKind::InvalidInput,
        Error::Resources => io::ErrorKind::OutOfMemory,
        Error::Transport => io::ErrorKind::Other,
    };
    io::Error::new(k, format!("Nomad pipe: {err:?}"))
}
#[unstable(feature = "nomad_pipe_internal", issue = "none")]
pub struct Pipe(pub(crate) native::Pipe);
pub fn pipe() -> io::Result<(Pipe, Pipe)> {
    let (r, w) = native::pipe().map_err(error)?;
    Ok((Pipe(r), Pipe(w)))
}
impl Pipe {
    pub(crate) fn try_clone(&self) -> io::Result<Self> { Ok(Self(self.0.clone())) }
    pub(crate) fn read(&self, bytes: &mut [u8]) -> io::Result<usize> { self.0.read(bytes).map_err(error) }
    pub(crate) fn read_buf(&self, cursor: BorrowedCursor<'_, u8>) -> io::Result<()> {
        io::default_read_buf(|b| self.read(b), cursor)
    }
    pub(crate) fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        match bufs.iter_mut().find(|b| !b.is_empty()) { Some(b) => self.read(b), None => Ok(0) }
    }
    pub(crate) fn is_read_vectored(&self) -> bool { false }
    pub(crate) fn read_to_end(&self, buf: &mut Vec<u8>) -> io::Result<usize> {
        let mut reader = self;
        Read::read_to_end(&mut reader, buf)
    }
    pub(crate) fn write(&self, bytes: &[u8]) -> io::Result<usize> { self.0.write(bytes).map_err(error) }
    pub(crate) fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        match bufs.iter().find(|b| !b.is_empty()) { Some(b) => self.write(b), None => Ok(0) }
    }
    pub(crate) fn is_write_vectored(&self) -> bool { false }
}
#[unstable(feature = "nomad_pipe_internal", issue = "none")]
impl Read for &Pipe {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> { Pipe::read(self, out) }
}
#[unstable(feature = "nomad_pipe_internal", issue = "none")]
impl fmt::Debug for Pipe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.0.fmt(f) }
}
