use crate::io::{self, Read, Write};
use crate::sys::pipe::nomad::error;
pub struct Stdin;
pub struct Stdout;
pub struct Stderr;
impl Stdin {
    pub const fn new() -> Self { Self }
}
impl Read for Stdin {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        nomad_rt::stdio::get(0).read(out).map_err(error)
    }
}
impl Stdout {
    pub const fn new() -> Self { Self }
}
impl Write for Stdout {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        nomad_rt::stdio::get(1).write(bytes).map_err(error)
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
impl Stderr {
    pub const fn new() -> Self { Self }
}
impl Write for Stderr {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        nomad_rt::stdio::get(2).write(bytes).map_err(error)
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
pub const STDIN_BUF_SIZE: usize = 8192;
pub fn is_ebadf(_: &io::Error) -> bool { false }
pub fn panic_output() -> Option<impl Write> { Some(Stderr::new()) }
