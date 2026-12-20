//! The errno row — musl 1.2.5's numbers (arch/generic/bits/errno.h),
//! verbatim: the C world's whole errno vocabulary a nomad program can
//! meet through this library. The FS row (`FS_E_*`) maps onto it in
//! [`from_fs`](Errno::from_fs); everything else this library reports
//! (`EBADF`, `EINVAL`, `EMFILE`, `ELOOP`, `ENAMETOOLONG`…) is born
//! here, client-side, exactly where musl would report it.

/// The errno word: `0` = success, else one of the musl numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Errno {
    /// Operation not permitted (`EPERM`, musl 1).
    Perm = 1,
    /// No such file or directory (`ENOENT`, musl 2).
    NoEnt = 2,
    /// No such process (`ESRCH`, musl 3) — `kill`'s own word for a
    /// pid this process never spawned.
    Srch = 3,
    /// Interrupted function (`EINTR`, musl 4) — the signal round's
    /// own word: a catch handler ran at the poll point, and the
    /// `EAGAIN` answer becomes this one instead.
    Intr = 4,
    /// I/O error (`EIO`, musl 5).
    Io = 5,
    /// `ENOEXEC`: not a launchable image (no manifest fork, a manifest
    /// that does not parse).
    NoExec = 8,
    /// Resource unavailable, try again (`EAGAIN`, musl 11) — the
    /// non-blocking v1's own word (the tty read and the pipe/socket
    /// planes' "nothing yet").
    Again = 11,
    /// No child process (`ECHILD`, musl 10) — `waitpid`'s own
    /// registry word.
    Child = 10,
    /// Bad file descriptor (`EBADF`, musl 9).
    BadF = 9,
    /// Out of memory (`ENOMEM`, musl 12).
    NoMem = 12,
    /// Permission denied (`EACCES`, musl 13).
    Acces = 13,
    /// Device or resource busy (`EBUSY`, musl 16) — the trylock row's
    /// own word.
    Busy = 16,
    /// File exists (`EEXIST`, musl 17).
    Exist = 17,
    /// Cross-device link (`EXDEV`, musl 18) — srv-fs's `FS_E_XDEV`.
    XDev = 18,
    /// No such device (`ENODEV`, musl 19).
    NoDev = 19,
    /// Not a directory (`ENOTDIR`, musl 20).
    NotDir = 20,
    /// Is a directory (`EISDIR`, musl 21).
    IsDir = 21,
    /// Invalid argument (`EINVAL`, musl 22).
    InVal = 22,
    /// Too many open files in the system (`ENFILE`, musl 23): srv-fs's
    /// whole handle budget is spent.
    NFile = 23,
    /// Too many open files in this process (`EMFILE`, musl 24).
    MFile = 24,
    /// Not a tty (`ENOTTY`, musl 25) — the isatty word's refusal.
    NoTTY = 25,
    /// No space left on device (`ENOSPC`, musl 28).
    /// `EFBIG`.
    FBig = 27,
    NoSpc = 28,
    /// Read-only file system (`EROFS`, musl 30).
    RoFs = 30,
    /// Illegal seek (`ESPIPE`, musl 29) — the console plane's own
    /// non-seekable word.
    SPipe = 29,
    /// Result too large (`ERANGE`, musl 34) — `getcwd`'s too-small
    /// buffer word.
    Range = 34,
    /// Resource deadlock avoided (`EDEADLK`, musl 35).
    DeadLk = 35,
    /// No lock entry left (`ENOLCK`, musl 37) — srv-fs's `FS_E_NOLCK`.
    NoLck = 37,
    /// Broken pipe (`EPIPE`, musl 32) — the pipe plane's no-reader
    /// word (no `SIGPIPE` exists to deliver — the refusal IS the
    /// word; no signal plane in nomad).
    Pipe = 32,
    /// File name too long (`ENAMETOOLONG`, musl 36).
    NameTooLong = 36,
    /// Function not implemented (`ENOSYS`, musl 38).
    NoSys = 38,
    /// Directory not empty (`ENOTEMPTY`, musl 39).
    NotEmpty = 39,
    /// Too many levels of symbolic links (`ELOOP`, musl 40).
    Loop = 40,
    /// No data available (`ENODATA`, musl 61) — the stdio read plane's
    /// honest "no console behind fd 0 yet" word, and the v4 attribute
    /// plane's own: a named attribute the node does not carry
    /// (getxattr/removexattr's missing-name word, XATTR_REPLACE's
    /// refusal — the FS_E_NOATTR row's errno).
    NoData = 61,
    /// The socket is not connected (`ENOTCONN`, musl 107).
    NoTConn = 107,
    /// The descriptor is not a socket (`ENOTSOCK`, musl 88).
    NotSock = 88,
    /// Message too long (`EMSGSIZE`, musl 90) — the datagram plane's
    /// size word.
    MsgSize = 90,
    /// Family not supported (`EAFNOSUPPORT`, musl 97).
    AfNoSup = 97,
    /// Protocol not supported (`EPROTONOSUPPORT`, musl 93).
    ProtoNoSup = 93,
    /// Operation not supported on socket (`EOPNOTSUPP`, musl 95) —
    /// the stream wing's mix wall (a stream verb on a datagram lane,
    /// a listen on a dialed lane).
    OpNotSup = 95,
    /// The time ran out (`ETIMEDOUT`, musl 110).
    TimedOut = 110,
    /// Connection refused (`ECONNREFUSED`, musl 111).
    ConnRefused = 111,
    /// The socket is already connected (`EISCONN`, musl 106).
    IsConn = 106,
    /// A connect is already in progress (`EALREADY`, musl 114).
    Already = 114,
    /// Address in use (`EADDRINUSE`, musl 112).
    AddrInUse = 112,
    /// Operation now in progress (`EINPROGRESS`, musl 115).
    InProgress = 115,
}

impl Errno {
    /// The musl number as `i32` (the C `errno` word's shape).
    pub fn code(self) -> i32 {
        self as u32 as i32
    }

    /// The FS row's translation (abi/fs's `FS_E_*` — the server's own
    /// vocabulary, mapped onto the C world's errno row 1:1 where the
    /// words name the same refusal, `EIO` where they do not).
    pub fn from_fs(e: u64) -> Self {
        match e {
            fs::FS_E_NOT_FOUND => Errno::NoEnt,
            fs::FS_E_BAD_HANDLE => Errno::BadF,
            fs::FS_E_BOUNDS => Errno::InVal,
            fs::FS_E_READ_ONLY => Errno::RoFs,
            fs::FS_E_IO => Errno::Io,
            fs::FS_E_NAME_TOO_LONG => Errno::NameTooLong,
            fs::FS_E_EXISTS => Errno::Exist,
            fs::FS_E_NOT_DIR => Errno::NotDir,
            fs::FS_E_NOT_FILE => Errno::IsDir,
            fs::FS_E_DIR_NOT_EMPTY => Errno::NotEmpty,
            fs::FS_E_BAD_PATH => Errno::InVal,
            fs::FS_E_PERM => Errno::Acces,
            fs::FS_E_UNSUPPORTED => Errno::NoSys,
            fs::FS_E_XDEV => Errno::XDev,
            // FS v12: another owner's lock is in the way (F_SETLK's
            // EAGAIN); the lock table is full.
            fs::FS_E_LOCKED => Errno::Again,
            fs::FS_E_NOLCK => Errno::NoLck,
            fs::FS_E_NOSPC => Errno::NoSpc,
            fs::FS_E_BUSY => Errno::Busy,
            fs::FS_E_NOATTR => Errno::NoData,
            // The handle budget's two walls (fs v7): the session's own
            // quota is the process's EMFILE, the server's whole budget
            // the system's ENFILE.
            fs::FS_E_HANDLES => Errno::MFile,
            fs::FS_E_NFILE => Errno::NFile,
            // The opcode row the client never speaks stays EIO — a
            // protocol-grade refusal is transport damage, not a name.
            _ => Errno::Io,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The musl numbers, frozen exactly where the tarball spells them
    /// (arch/generic/bits/errno.h — the x86_64 world shares the row).
    #[test]
    fn the_errno_row_is_musls_own_numbers() {
        assert_eq!(Errno::Perm.code(), 1);
        assert_eq!(Errno::NoEnt.code(), 2);
        assert_eq!(Errno::Srch.code(), 3);
        assert_eq!(Errno::Intr.code(), 4);
        assert_eq!(Errno::Again.code(), 11);
        assert_eq!(Errno::Busy.code(), 16, "the trylock word");
        assert_eq!(Errno::BadF.code(), 9);
        assert_eq!(Errno::Child.code(), 10);
        assert_eq!(Errno::Acces.code(), 13);
        assert_eq!(Errno::Exist.code(), 17);
        assert_eq!(Errno::NotDir.code(), 20);
        assert_eq!(Errno::IsDir.code(), 21);
        assert_eq!(Errno::InVal.code(), 22);
        assert_eq!(Errno::MFile.code(), 24);
        assert_eq!(Errno::NFile.code(), 23);
        assert_eq!(Errno::from_fs(fs::FS_E_HANDLES), Errno::MFile);
        assert_eq!(Errno::from_fs(fs::FS_E_NFILE), Errno::NFile);
        assert_eq!(Errno::XDev.code(), 18);
        assert_eq!(Errno::from_fs(fs::FS_E_XDEV), Errno::XDev);
        assert_eq!(Errno::NoTTY.code(), 25);
        assert_eq!(Errno::Pipe.code(), 32);
        assert_eq!(Errno::NoSpc.code(), 28);
        assert_eq!(Errno::RoFs.code(), 30);
        assert_eq!(Errno::SPipe.code(), 29);
        assert_eq!(Errno::Range.code(), 34);
        assert_eq!(Errno::NameTooLong.code(), 36);
        assert_eq!(Errno::NoSys.code(), 38);
        assert_eq!(Errno::NotEmpty.code(), 39);
        assert_eq!(Errno::Loop.code(), 40);
        assert_eq!(Errno::NoData.code(), 61);
        assert_eq!(Errno::NotSock.code(), 88);
        assert_eq!(Errno::NoTConn.code(), 107);
        assert_eq!(Errno::MsgSize.code(), 90);
        assert_eq!(Errno::AfNoSup.code(), 97);
        assert_eq!(Errno::OpNotSup.code(), 95);
        assert_eq!(Errno::ConnRefused.code(), 111);
        assert_eq!(Errno::AddrInUse.code(), 112);
    }

    /// The FS row's translation: every status the server speaks maps
    /// onto the errno row (the round trip a client trusts).
    #[test]
    fn every_fs_status_maps_onto_the_errno_row() {
        assert_eq!(Errno::from_fs(fs::FS_E_NOT_FOUND), Errno::NoEnt);
        assert_eq!(Errno::from_fs(fs::FS_E_EXISTS), Errno::Exist);
        assert_eq!(Errno::from_fs(fs::FS_E_NOT_DIR), Errno::NotDir);
        assert_eq!(Errno::from_fs(fs::FS_E_NOT_FILE), Errno::IsDir);
        assert_eq!(Errno::from_fs(fs::FS_E_DIR_NOT_EMPTY), Errno::NotEmpty);
        assert_eq!(Errno::from_fs(fs::FS_E_PERM), Errno::Acces);
        assert_eq!(Errno::from_fs(fs::FS_E_READ_ONLY), Errno::RoFs);
        assert_eq!(Errno::from_fs(fs::FS_E_NOSPC), Errno::NoSpc);
        assert_eq!(Errno::from_fs(999), Errno::Io);
    }
}
