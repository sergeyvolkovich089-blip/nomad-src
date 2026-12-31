//! FS_ABI — the file protocol of SRV.FS and SRV.Boot.ConstFS
//! (docs/servers.md §4; v2: docs/fs-abi-v2.md; v3: its §11), reshaped
//! for the register fast path the same way GIO is. ConstFS implements
//! the read-only half from day one; FS grows the write half with its
//! mode-2 disk backing. Clients cannot tell a ramdisk from a disk —
//! the reply shapes are one protocol.
//!
//! ## Sessions
//!
//! A client is its brand: the FS-endpoint cap the client holds was
//! minted (by SRV.Sys.Init) with the client's brand, and the handle
//! table is per-brand — clients are isolated from each other by
//! construction. A server acting *for* a client (SRV.Link reading a
//! driver image) CALLs with the *client's* transferred cap: the brand
//! rides along, the handle resolves in the caller's session, and the
//! server never widens its own authority.
//!
//! ## Message layout (the invocation convention: 4 data + 4 cap slots)
//!
//! ```text
//! OPEN:      data = [op, tag, path0, path1]    caps = [-, -, -, -]
//!            (paths > 15 bytes + NUL travel through OPEN_BUF,
//!             caps[0] = frame with the NUL-terminated path)
//!            reply: data = [tag, status, handle, size]
//! READ:      data = [op, tag, handle, offset]  caps = [frame, -, -, -]
//!            reply: data = [tag, status, bytes_read, 0]
//! WRITE:     data = [op, tag, handle, offset]  caps = [frame, -, -, -]
//!            reply: data = [tag, status, bytes_written, 0]
//! CLOSE:     data = [op, tag, handle, 0]       caps = [-, -, -, -]
//!            reply: data = [tag, status, 0, 0]
//! ```
//!
//! ## v2 — the walk plane (docs/fs-abi-v2.md)
//!
//! v2 grows the protocol additively: opcodes 1–5 and statuses 1–7 are
//! the v1 bytes, frozen; a v1-only server answers the new opcodes with
//! `FS_E_BAD_OPCODE` — which *is* the version story (there is no
//! handshake to negotiate: the degradation rule is the contract).
//!
//! ```text
//! WALK:        data = [op, tag, handle, 0]       caps = [name-frame, -, -, -]
//!              (ONE component, NUL-terminated in caps[0]'s frame; inside
//!               a BATCH entry the name rides the entry's own words)
//!              reply: data = [tag, status, new_handle, qid]
//! STAT:        data = [op, tag, handle, 0]       caps = [reply-frame, -, -, -]
//!              reply: data = [tag, status, stat_bytes, 0]   (Stat records)
//! READDIR:     data = [op, tag, handle, cookie]  caps = [reply-frame, -, -, -]
//!              reply: data = [tag, status, bytes, next_cookie]
//! CREATE:      data = [op, tag, dir_handle, kind] caps = [name-frame, -, -, -]
//!              reply: data = [tag, status, new_handle, qid] (born open — 9P
//!              TCreate semantics: the handle is ready for WRITE)
//! REMOVE:      data = [op, tag, handle, 0]       caps = [-, -, -, -]
//!              reply: data = [tag, status, 0, 0]
//! READ_WINDOW: data = [op, tag, handle, offset]  caps = [-, -, -, -]
//!              reply: data = [tag, status, window_len, 0]  caps = [window, -, -, -]
//! BATCH:       data = [op, tag, flags, 0]        caps = [batch-frame, completion?, -, -]
//!              (flags bit0 = async; async REQUIRES caps[1] = the client's
//!               completion endpoint — a raw slot this Request type does
//!               not model, the entry loop reads it from the payload)
//!              reply: data = [tag, status, entries_done, 0]
//! ```
//!
//! ## v3 — the POSIX primitives (docs/fs-abi-v2.md §11)
//!
//! v3 keeps the additive discipline: the v1/v2 bytes stay frozen, the
//! new opcodes land at 150+ (the gap below is the reserve for further
//! additive rounds, nothing else). Six register-frame ops and a third
//! file kind:
//!
//! ```text
//! OPENAT:      data = [op, tag, dir_handle, 0]   caps = [path-frame, -, -, -]
//!              (frame = NUL-terminated RELATIVE path, `/`-separated
//!               components, no leading `/`, no `.`/`..` — the walk
//!               boundary refuses them at the server, unchanged)
//!              reply: data = [tag, status, handle, size]   (OPEN's shape)
//! RENAME:      data = [op, tag, old_dir_h, new_dir_h]
//!              (the new parent rides the offset word; same-directory
//!               rename allowed — old_dir_h == new_dir_h)
//!              frame = old_name NUL new_name NUL (two components)
//!              reply: data = [tag, status, 0, 0]
//! TRUNCATE:    data = [op, tag, handle, new_size]  (register plane)
//!              reply: data = [tag, status, 0, 0]
//! DUP:         data = [op, tag, handle, 0]       (register plane)
//!              reply: data = [tag, status, new_handle, 0]
//!              (a second handle aliasing the same Fid — the open
//!               reference the node carries grows by one)
//! FSYNC:       data = [op, tag, handle, 0]       (register plane)
//!              reply: data = [tag, status, 0, 0]   (no-op by contract:
//!              RamFs is RAM, ConstFs immutable — always durable)
//! STATVFS:     data = [op, tag, handle, 0]       caps = [reply-frame, -, -, -]
//!              reply: data = [tag, status, 40, 0]  (one StatVfs record)
//! ```
//!
//! Symlinks: `FS_KIND_SYMLINK = 2` rides the CREATE kind slot and the
//! Stat kind byte; a symlink CREATE's frame is `name NUL target NUL`
//! (file/dir keep frame = name — the two-name decode is only tried
//! for kind 2). READ on a symlink is readlink (the target bytes);
//! WRITE refuses `FS_E_UNSUPPORTED`; stat reports kind 2 and size =
//! target length. Targets are single components relative to the
//! link's parent — resolution is transitive (depth-capped) and a
//! backing detail, not a wire one.
//!
//! The frame IS the transfer unit (the v1 rule, unchanged): one
//! capability, one page — the server checks the frame's coverage
//! against the transfer exactly like `SYS_DMA_MAP` does, one authority
//! rule all the way down (there is no count word: a bigger transfer is
//! more frame rides, and a BATCH entry count is frame coverage).
//! In mode 1 (ConstFS backing) the server may answer a `READ` — and
//! always answers a `READ_WINDOW` — with a *sub-window cap* in the
//! reply's caps[0] instead of filling the frame: the zero-copy path; a
//! client that cannot map window caps yet (no `SYS_FRAME_INFO`)
//! treats that reply as unsupported.
//!
//! ## v10 — the search plane and APPEND (2026-12-13)
//!
//! The disk era's own two words:
//!
//! ```text
//! APPEND:  data = [op, tag, handle, 0]     caps = [payload-frame, -, -, -]
//!          (WRITE's shape, but the SERVER anchors the offset at the
//!           file's current end — two sessions appending one log
//!           interleave instead of overwriting each other's cached
//!           sizes; the disk backing's tail path makes it cheap)
//!          reply: data = [tag, status, bytes_written, new_end]
//! APPEND_BUF: APPEND with WRITE_BUF's frame — an 8-byte LE length
//!          then exactly that many payload bytes (small log records
//!          do not pad a page).
//! SEARCH:  data = [op, tag, dir_handle, flags|limit]
//!          (caps[0] = query frame: whitespace/NUL-separated terms,
//!           UTF-8; caps[1] = the reply frame the rows pack into — a
//!           raw slot Request does not model, like BATCH's completion)
//!          (offset word: limit in the low 32 bits — 0 takes 16, the
//!           ceiling is FS_SEARCH_LIMIT_MAX — and flags above:
//!           FS_SEARCH_NAMES matches path tokens only)
//!          reply: data = [tag, status, rows_bytes, flags]
//!          (result1's bit0: FS_SEARCH_DEGRADED — the index hit its
//!           term budget; names still answer)
//! ```
//!
//! One SearchRow per hit (`/`-separated path RELATIVE to the search
//! root handle — the caller stitches its own namespace back), ranked
//! by the backing (name hit > content hit). A backing without an
//! index answers `FS_E_UNSUPPORTED` — the honest missing-feature word;
//! a v9 server answers both opcodes with `FS_E_BAD_OPCODE`, the
//! degradation rule as always.
//!
//! ## Status codes are the protocol's stable contract
//!
//! They ride in the reply (`status = 0` on success), not in `r0`: the
//! invocation itself succeeded. The values are part of the ABI — never
//! renumber (the same rule the kernel subsystem codes and GIO follow);
//! the row only grows, and v3 grew it to 14.

#![no_std]

mod proto;

/// Generated from `include/proto/fs.nidl`: the version, the statuses and the media
/// plane (opcodes, frame records, typed messages in [`msg`]).
pub use proto::*;

/// The protocol's transfer granularity — one frame, one page.
pub const FS_PAGE_SIZE: u64 = 4096;

/// Stable VirtIO Block media IDs are this prefix followed by the PCI BDF
/// (hand-written: the value is a shifted tag, which the nidl schema's
/// const grammar cannot express).
pub const FS_VIRTIO_MEDIA_PREFIX: u64 = (u32::from_le_bytes(*b"vblk") as u64) << 32;

/// Stable media IDs of SATA disks: this prefix, the port of the
/// controller above bit 16, the controller's PCI BDF below it.
pub const FS_SATA_MEDIA_PREFIX: u64 = (u32::from_le_bytes(*b"sata") as u64) << 32;

/// The disk that srv-fs keeps in memory (the boot pack's root volume).
pub const FS_MEMORY_MEDIA_ID: u64 = (u32::from_le_bytes(*b"mem\0") as u64) << 32;

/// Whether a media id names a place in the machine (a VirtIO Block
/// function, a SATA port) and so comes back when its driver is restarted.
/// The other providers count their media up.
pub const fn is_fixed_media(id: u64) -> bool {
    id & !0xffff == FS_VIRTIO_MEDIA_PREFIX || id & !0x1f_ffff == FS_SATA_MEDIA_PREFIX
}

/// The inline path capacity: two data slots, NUL-terminated
/// (15 path bytes + NUL; longer paths go through [`FS_OP_OPEN_BUF`]).
pub const FS_PATH_INLINE_MAX: usize = 15;

// ---------------------------------------------------------------------------
// Request opcodes (stable)
// ---------------------------------------------------------------------------

/// `OPEN`: open (or create — mode-2 policy) a file; `*handle*` and the
/// file's size come back.
pub const FS_OP_OPEN: u64 = 1;
/// `READ`: one page at `offset` into the frame.
pub const FS_OP_READ: u64 = 2;
/// `WRITE`: one page from the frame at `offset` (mode 2 only).
pub const FS_OP_WRITE: u64 = 3;
/// `CLOSE`: retire the handle (the server's session table entry).
pub const FS_OP_CLOSE: u64 = 4;
/// `OPEN_BUF`: like [`FS_OP_OPEN`], the path riding in caps[0]'s frame
/// (NUL-terminated, frame-coverage bounded).
pub const FS_OP_OPEN_BUF: u64 = 5;

// v2 (docs/fs-abi-v2.md) ----------------------------------------------------

/// `WALK`: one component down from a handle, crossing mounts (the
/// namespace's longest-prefix binding decides which backing owns the
/// step); the reply's new handle is born open, 9P-style.
pub const FS_OP_WALK: u64 = 6;
/// `STAT`: one [`Stat`] record into the reply frame — the full
/// identity (the 32-byte content `ident`), which the registers cannot
/// carry; WALK navigates, STAT identifies.
pub const FS_OP_STAT: u64 = 7;
/// `READDIR`: one page of [`Stat`] records from `cookie` on; the
/// cookie rides the offset slot, the next cookie comes back in the
/// reply's `result1` ([`FS_READDIR_END`] at the end).
pub const FS_OP_READDIR: u64 = 8;
/// `CREATE`: make a file/dir under the dir-handle (the name in
/// caps[0]'s frame, the kind in the offset slot); the new handle is
/// born open for write — 9P `TCreate` semantics.
pub const FS_OP_CREATE: u64 = 9;
/// `REMOVE`: unlink the handle's node (the namespace outranks the
/// backing: what a binding sits on refuses).
pub const FS_OP_REMOVE: u64 = 10;
/// `MOUNT` (2026-12-11): bind the open directory `handle` over the
/// existing directory whose absolute path (NUL-terminated) rides
/// caps[0]'s frame — in the caller's own namespace only (the first
/// MOUNT gives the session a private copy). Refuses `/` and the mount
/// table's own path.
pub const FS_OP_MOUNT: u64 = 22;
/// `UMOUNT`: undo a MOUNT of this session — the path rides caps[0]'s
/// frame. `E_NOT_FOUND` for a binding the session did not make,
/// `E_BUSY` while it holds a handle through that binding.
pub const FS_OP_UMOUNT: u64 = 23;
/// `LINK` (2026-12-11): a hard link. `handle` is the existing file,
/// `offset` the directory handle that gets the new name, the name rides
/// caps[0]'s frame (one NUL-terminated component). Same backing only
/// (`E_XDEV` across volumes — v9, `E_UNSUPPORTED` on backings without
/// links), a directory source is `E_NOT_FILE`.
pub const FS_OP_LINK: u64 = 24;
/// `APPEND` (v10, 2026-12-13): WRITE's frame shape, but the server
/// anchors the write at the file's CURRENT end — the offset the reply
/// reports in `result1`. Concurrency is the point: a client-side
/// `stat + write` races another appender's cached size and both write
/// over one offset; the server resolves the anchor under its own
/// serialization (per lane on the media data plane, on the single
/// front thread elsewhere). Requires `R_WRITE`; the whole frame is
/// the payload (WRITE's rule).
pub const FS_OP_APPEND: u64 = 25;
/// `APPEND_BUF` (v10): [`FS_OP_APPEND`] with [`FS_OP_WRITE_BUF`]'s
/// frame — an eight-byte little-endian byte count, then exactly that
/// many payload bytes. Small appends (a log's records) stay small;
/// the anchor and the reply are APPEND's own.
pub const FS_OP_APPEND_BUF: u64 = 26;
/// `READ_WINDOW`: the mmap plane — the reply's caps[0] carries a
/// read-only sub-window cap covering `[offset, offset+window_len)`
/// instead of copying bytes into a frame; `0` + `VOID_CAP` is EOF.
pub const FS_OP_READ_WINDOW: u64 = 11;
/// Return one immutable, zero-padded file page from the FS cache.
pub const FS_OP_CACHE_PAGE: u64 = 14;
/// `CONTENT` (v17): result0 = a name for the bytes the file holds now,
/// result1 = its size. The same name later means the same bytes; once they
/// change it is never given again, to this file or another, by this server
/// or the one started after it. Whoever read the whole file between two
/// answers with one name has it whole. `E_UNSUPPORTED`: this file has no
/// name (an old state), read it. Needs the right to read.
pub const FS_OP_CONTENT: u64 = 27;
/// Return a fresh read-only connection with the caller's namespace.
pub const FS_OP_CLONE_READ_SESSION: u64 = 15;
/// Return a fresh connection with the caller's user, rights and
/// namespace under a brand of its own (a spawned child's session: a
/// shared brand would share — and break — the parent's session ring).
/// Never widens: the clone holds exactly what the caller holds; it
/// lives until FS_OP_END_SESSION. caps[0] of the reply = the sender,
/// result0 = its brand.
pub const FS_OP_CLONE_SESSION: u64 = 17;
/// The folder of the POSIX runtime: `/` of the programs that ask for it.
pub const FS_POSIX_ROOT: &str = "/system/posix";

/// Offset flag for both clone operations. View [`FS_POSIX_ROOT`] as `/`
/// and bind the source session's `/home` at `/home` in the clone.
pub const FS_CLONE_POSIX: u64 = 1;
/// Clone live file handles with their existing numbers for a forked process.
/// Alone: the copy is the same program and holds the same rights.
pub const FS_CLONE_HANDLES: u64 = 2;
/// The clone may read old states and what was removed, and restore it (v14).
/// A clone that does not ask for a right does not get it, and none gets what
/// its source does not hold.
pub const FS_CLONE_HISTORY: u64 = 4;
/// The clone may destroy history as well; implies [`FS_CLONE_HISTORY`].
pub const FS_CLONE_PURGE: u64 = 8;
/// SRV.Auth only (the `fsau` brand): a fresh connection for a logged-on
/// user — user `u<uid>`, full rights, the one label `u<uid>` (the
/// user's home is labeled so; nobody else sees it). The handle word
/// carries the uid, the offset carries the auth session ID; caps[0] of the reply = the sender, result0 = its
/// brand. Like a clone, it lives until FS_OP_END_SESSION.
pub const FS_OP_USER_SESSION: u64 = 192;
/// Ends the caller's own link session (a clone or a user session): its
/// handles close and its brand is free. The session survives its
/// connections coming and going — this word, sent by the one who made
/// it (SRV.Exec at the program's death, the logon shell at logout),
/// ends it. A boot session refuses (`FS_E_PERM`).
pub const FS_OP_END_SESSION: u64 = 193;
/// The caller's own handle limits: result0 = the session's handle
/// quota (how many handles it may hold at once), result1 = how many it
/// holds now. Any rights; no handle, no frame. libposix reads it at
/// birth: `RLIMIT_NOFILE` is the quota less a few handles of its own.
pub const FS_OP_SESSION_LIMITS: u64 = 194;
/// Whose session the caller's is: result0 = 1 and result1 = the uid for
/// a logged-on user's session (USER_SESSION and every clone of it),
/// result0 = 0 for any other. SRV.Exec asks it of the session a launch
/// conveys. With handle 1, result0 is the auth session ID (0 for system sessions).
pub const FS_OP_SESSION_USER: u64 = 195;
/// Publish a POSIX open file description before cloning handles. The offset
/// argument is the current byte offset (or directory cookie). `GIVE` and the
/// session's clones carry it along.
pub const FS_OP_OFD_INIT: u64 = 201;
/// Claim the open file description and return its position and status flags.
pub const FS_OP_OFD_BEGIN: u64 = 202;
/// Commit the new position and release the description's claim.
pub const FS_OP_OFD_END: u64 = 203;
/// Set the status flags while this session holds the description's claim.
pub const FS_OP_OFD_FLAGS: u64 = 204;
/// `GIVE` (2026-12-17): `handle` = an open handle of the caller's
/// session, `offset` = the brand of a session cloned from it (the
/// `result0` of its `CLONE_SESSION`). The clone gets a copy of the
/// handle under the same number, an open reference of its own charged
/// to it. How srv-exec hands a launched child the files its
/// descriptors name, before the child runs.
pub const FS_OP_GIVE: u64 = 205;
/// `LOCK` (v12): an advisory byte-range lock on the handle's node. The
/// request frame holds one [`LockRec`]; `GET` writes the answer back
/// into it. Locks belong to the session (POSIX `fcntl` record locks:
/// the process); they never ride a CLOSE, only `UNLOCK_ALL`, the
/// session's end, or the node's last open reference. Or they belong to
/// the handle (v15) and end with it.
pub const FS_OP_LOCK: u64 = 206;
/// `LOCK_MOVE` (v12): the caller's locks become the session's whose
/// brand is `offset` (one cloned from the caller): an `execve` keeps
/// its locks across the new session.
pub const FS_OP_LOCK_MOVE: u64 = 207;
/// Move inherited locks to a fresh clone. Dropping that clone before
/// commit restores the locks to its source.
pub const FS_OP_LOCK_MOVE_PREPARE: u64 = 208;
/// Finalize the prepared lock move to the clone named by `offset`.
pub const FS_OP_LOCK_MOVE_COMMIT: u64 = 209;
/// `SCOPE_READ` (v13): `handle` = a directory of the caller's session,
/// `offset` = the brand of a session cloned from it, before it runs. The
/// clone sees that directory, to read only, and from the first such word
/// on nothing but the directories so named. The directories above one can
/// be walked and list only the way to it. What the clone is cloned into
/// sees no more. A handle handed over with [`FS_OP_GIVE`] keeps working.
pub const FS_OP_SCOPE_READ: u64 = 210;
/// `SCOPE_FULL` (v13): the same, with all the rights the caller has there.
pub const FS_OP_SCOPE_FULL: u64 = 211;

/// [`LockRec::cmd`]: take, change or drop the range.
pub const FS_LOCK_SET: u32 = 1;
/// [`LockRec::cmd`]: the first other owner's lock that would refuse the
/// range (`kind` = [`FS_LOCK_UNLOCK`] — none).
pub const FS_LOCK_GET: u32 = 2;
/// [`LockRec::cmd`]: drop every lock of the caller's on the node. The
/// answer's `pid` word is the number of locks the session still holds
/// on any node (`0`: a client may stop sending this word at closes).
pub const FS_LOCK_UNLOCK_ALL: u32 = 3;
/// [`LockRec::kind`]: shared (POSIX `F_RDLCK`).
pub const FS_LOCK_SHARED: u32 = 0;
/// [`LockRec::kind`]: exclusive (POSIX `F_WRLCK`).
pub const FS_LOCK_EXCLUSIVE: u32 = 1;
/// [`LockRec::kind`]: none (POSIX `F_UNLCK`).
pub const FS_LOCK_UNLOCK: u32 = 2;
/// [`LockRec::owner_kind`]: the session (POSIX `fcntl` record locks).
pub const FS_LOCK_OWNER_SESSION: u32 = 0;
/// [`LockRec::owner_kind`]: the handle the word came on (v15; Rust's
/// `File::lock`). Two handles exclude each other within one program too.
/// `LOCK_MOVE` leaves such a lock where it is. Not yet `flock`, whose
/// owner is shared with a `fork` child.
pub const FS_LOCK_OWNER_HANDLE: u32 = 1;
/// A [`LockRec`]'s bytes.
pub const FS_LOCK_REC_FIXED: usize = 40;

/// One LOCK record: the request, and GET's answer in the same frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LockRec {
    pub cmd: u32,
    pub kind: u32,
    pub owner_kind: u32,
    /// The first byte.
    pub start: u64,
    /// The last byte, inclusive (`u64::MAX`: to the end of any size).
    pub end: u64,
    /// The caller's process id (kept for GET's answer: POSIX `l_pid`).
    pub pid: u64,
}

impl LockRec {
    /// Encodes into `out`; `None` when it is short.
    pub fn encode_into(&self, out: &mut [u8]) -> Option<usize> {
        let out = out.get_mut(..FS_LOCK_REC_FIXED)?;
        out[0..4].copy_from_slice(&self.cmd.to_le_bytes());
        out[4..8].copy_from_slice(&self.kind.to_le_bytes());
        out[8..12].copy_from_slice(&self.owner_kind.to_le_bytes());
        out[12..16].fill(0);
        out[16..24].copy_from_slice(&self.start.to_le_bytes());
        out[24..32].copy_from_slice(&self.end.to_le_bytes());
        out[32..40].copy_from_slice(&self.pid.to_le_bytes());
        Some(FS_LOCK_REC_FIXED)
    }

    /// Decodes the record (`None`: short input).
    pub fn decode(bytes: &[u8]) -> Option<LockRec> {
        let b = bytes.get(..FS_LOCK_REC_FIXED)?;
        let w32 = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let w64 = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        Some(LockRec { cmd: w32(0), kind: w32(4), owner_kind: w32(8), start: w64(16), end: w64(24), pid: w64(32) })
    }
}

/// FS_OP_CLONE_SESSION's handle word: the clone's handle quota. `0`
/// takes the source's; a larger word than the source holds is cut to
/// the source's (a clone never widens).
pub const FS_CLONE_HANDLES_INHERIT: u64 = 0;
/// Return a cached file snapshot. result1 is the mapped page count when padded.
pub const FS_OP_IMAGE_WINDOW: u64 = 16;

/// Encode a file range into one page, optionally allowing execution.
pub fn cache_page_arg(offset: u64, prefix: u64, len: u64, execute: bool) -> Option<u64> {
    if offset >= (1 << 38) || prefix >= FS_PAGE_SIZE || len == 0 || len > FS_PAGE_SIZE - prefix {
        return None;
    }
    Some((offset << 26) | (prefix << 14) | (len << 1) | u64::from(execute))
}

pub fn decode_cache_page(arg: u64) -> Option<(u64, u64, u64, bool)> {
    let fields = (arg >> 26, (arg >> 14) & 0xfff, (arg >> 1) & 0x1fff, arg & 1 != 0);
    cache_page_arg(fields.0, fields.1, fields.2, fields.3).map(|_| fields)
}

/// `BATCH`: the io_uring-shaped register plane — a frame of
/// [`BatchOp`] entries (the count is the frame's coverage), one RTT
/// for a set; caps never serialize into frames, so cap-bearing replies
/// ride the async completion endpoint instead (docs/fs-abi-v2.md §7).
pub const FS_OP_BATCH: u64 = 12;

/// `WRITE_BUF`: same handle and offset as `WRITE`. The request frame starts
/// with an eight-byte little-endian byte count followed by exactly that many
/// payload bytes. Frame padding is outside the write.
pub const FS_OP_WRITE_BUF: u64 = 13;
pub const FS_WRITE_BUF_HEADER: usize = 8;

// Session data area (2026-12-09) ---------------------------------------------

/// `BIND_DATA`: caps[0] carries a frame the client keeps; the server
/// maps it once, pinned, as this connection's data area and answers its
/// byte length in `result0`. A second bind replaces the first. The area
/// lives until the connection ends. READ_DATA/WRITE_DATA then move file
/// bytes through it with no cap, map or TLB shootdown per call.
pub const FS_OP_BIND_DATA: u64 = 18;
/// `READ_DATA`: like [`FS_OP_READ`], into the data area from byte 0;
/// the handle word is [`data_arg`] (handle and byte count).
pub const FS_OP_READ_DATA: u64 = 19;
/// `WRITE_DATA`: like [`FS_OP_WRITE`], from the data area's first
/// bytes; the handle word is [`data_arg`].
pub const FS_OP_WRITE_DATA: u64 = 20;
/// `COPY`: the server copies file bytes from one open handle to
/// another at the same offset, without the bytes crossing IPC. The
/// handle word is [`copy_arg`] (source, destination); the offset word
/// is where both start. One call copies up to [`FS_COPY_MAX`] bytes and
/// answers the count (0 — the source's end): the client loops. To a disk
/// the bytes go on its worker, so a big copy holds up nobody else.
pub const FS_OP_COPY: u64 = 21;
/// The most one `COPY` moves.
pub const FS_COPY_MAX: u64 = 4 << 20;

/// The handle word of COPY: source in the low 32 bits, destination in
/// the high 32. None if either does not fit.
pub fn copy_arg(from: u64, to: u64) -> Option<u64> {
    (from >> 32 == 0 && to >> 32 == 0).then_some(from | to << 32)
}

/// [`copy_arg`] back into (source, destination).
pub fn decode_copy_arg(word: u64) -> (u64, u64) {
    (word & 0xFFFF_FFFF, word >> 32)
}

/// The largest data area a server maps (pages).
pub const FS_DATA_MAX_PAGES: u64 = 16;

/// The handle word of READ_DATA/WRITE_DATA: the handle in the low 32
/// bits, the byte count in the high 32. None if the handle does not fit.
pub fn data_arg(handle: u64, len: u32) -> Option<u64> {
    (handle >> 32 == 0).then_some(handle | (len as u64) << 32)
}

/// [`data_arg`] back into (handle, byte count).
pub fn decode_data_arg(word: u64) -> (u64, usize) {
    (word & 0xFFFF_FFFF, (word >> 32) as usize)
}

// v3 (docs/fs-abi-v2.md §11) — the POSIX primitives row ---------------
// The block opens at 150: the v2 rows are frozen where they stand, and
// the 14..=149 gap is reserve for further additive rounds — nothing
// hidden in it, just room to grow without ever renumbering.

/// `OPENAT`: open a relative path from a dir-handle — OPEN's reply
/// shape, WALK's step semantics (mount crossings re-root the walk the
/// same way). The path rides caps[0]'s frame, NUL-terminated, must
/// not start with `/` and carries no `.`/`..` components (the walk
/// plane's boundary rule, unchanged — the server refuses them, it
/// does not lexically normalize them).
pub const FS_OP_OPENAT: u64 = 150;
/// `RENAME`: move `old_name` from `old_dir_handle` to `new_name` under
/// the new parent (it rides the offset word); the frame carries
/// `old_name NUL new_name NUL`. POSIX semantics: a same-directory
/// rename is legal (old == new parent), the target may be replaced
/// (a non-empty dir refuses [`FS_E_DIR_NOT_EMPTY`]), and open handles
/// keep their payload through the move. Cross-backend renames refuse
/// [`FS_E_UNSUPPORTED`] — the namespace outranks the backing, the
/// same rule the CREATE/REMOVE mount guards encode.
pub const FS_OP_RENAME: u64 = 152;
/// `TRUNCATE`: resize the handle's file to the offset word's byte
/// count — down and up, growth zero-fills (the sparse-write rule).
/// Requires `R_WRITE`; a read-only backing refuses [`FS_E_READ_ONLY`].
/// Counts as a mutation: the version bumps, the ident recomputes.
pub const FS_OP_TRUNCATE: u64 = 154;
/// `DUP`: a second handle aliasing the same Fid — the node's open
/// reference grows by one, so an unlink keeps the payload alive until
/// the LAST aliasing handle closes (the unlinked-file discipline).
/// Requires `R_READ`: dup is a use of an already-open node, not an
/// authority grant — the alias rides the same session mask.
pub const FS_OP_DUP: u64 = 156;
/// `FSYNC`: the durability fence. No-op by contract today — RamFs
/// data is RAM (always durable), ConstFs is immutable (always
/// durable); the mode-2 disk backing is the op's real customer. Any
/// open handle may fsync, any rights.
pub const FS_OP_FSYNC: u64 = 158;
/// `STATVFS`: the backing's capacity facts — one fixed [`StatVfs`]
/// record into the reply frame (40 bytes). The handle may be any open
/// handle, the root included: a mount point answers its backing's
/// facts, which is how a client asks "how full is /net" without
/// knowing /net is a mount.
pub const FS_OP_STATVFS: u64 = 160;

// v4 (HLFS-spec-0.2.md ЗВ-5) — the attribute plane ---------------------
// The POSIX metadata round: the fixed attribute row (mode/uid/gid/
// nlink/three times), its set verbs, and the named attributes
// (xattrs). Every op is even-numbered in the 150-block, one shape per
// verb — the discipline the block grew with; the record shapes are
// fixed-length frames, codec-checked the same way Stat and StatVfs
// are.

/// `GETATTR`: the handle's whole fixed-attribute row — one 96-byte
/// [`AttrRow`] record into the reply frame (`result0` = 96; `result1`
/// is the server-local backing identity, nonzero on newer servers). One RTT
/// for the whole `struct stat` the client composes; the v3 `STAT`
/// (kind/size/mtime/ident) stays untouched for the walks and listings
/// that never needed the POSIX words.
pub const FS_OP_GETATTR: u64 = 162;
/// `SETATTR`: the mode/uid/gid row — one 24-byte [`AttrSet`] record in
/// the request frame (three words, each with an "unchanged" sentinel).
/// POSIX chmod and chown are the two halves of this one verb. Requires
/// `R_WRITE`; bumps ctime.
pub const FS_OP_SETATTR: u64 = 164;
/// `SETTIME`: the atime/mtime pair — one 32-byte [`TimeSet`] record in
/// the request frame (four words; per-field [`FS_UTIME_OMIT`]). POSIX
/// utimensat and futimens. Requires `R_WRITE`; bumps ctime.
pub const FS_OP_SETTIME: u64 = 166;
/// `XGET`: one named attribute — the NUL-terminated name in the request
/// frame, the value bytes in the reply frame (`result0` = the value
/// length). A missing name answers [`FS_E_NOATTR`].
pub const FS_OP_XGET: u64 = 168;
/// `XSET`: set one named attribute — the request frame is
/// `name NUL value`, the offset word carrying the flags in its low
/// half and the value's byte length in its high one ([`xattr_offset`])
/// (0 create-or-replace, 1 create-only → [`FS_E_EXISTS`],
/// 2 replace-only → [`FS_E_NOATTR`]). Requires `R_WRITE`.
pub const FS_OP_XSET: u64 = 170;
/// `XLIST`: the handle's attribute names — `name NUL name NUL …` packed
/// into the reply frame (`result0` = the total bytes). Any handle.
pub const FS_OP_XLIST: u64 = 172;
/// `XREMOVE`: remove one named attribute (the NUL-terminated name in
/// the request frame). A missing name answers [`FS_E_NOATTR`].
/// Requires `R_WRITE`.
pub const FS_OP_XREMOVE: u64 = 174;

// v5 (the event plane, HLFS-spec ЗВ-3, FS-UPGRADES.md §2/§14) ----------

/// `WATCH`: subscribe the handle's node — the reply's `result0` is the
/// watch handle (minted from the subscriber's own session counter, so
/// a `CLOSE` is never ambiguous: fids first, watches after, one space),
/// `result1` the subscription's start cursor (`0`: nothing has happened
/// yet). The `offset` word is the event mask; bits outside
/// [`FS_EVT_MASK_ALL`] refuse (the walk plane's fail-closed rule).
///
/// A directory subscription answers the structural events of its
/// children (CREATE/REMOVE/RENAME — the name rides the record); a file
/// subscription answers WRITE/TRUNCATE/ATTR of itself. The subscription
/// names the NODE (the Fid's own `(node, generation)` liveness pair),
/// not a path: a rename moves the node, the watch follows it for free.
/// GONE rides every mask (a dead watch must not look alive). Requires
/// `R_READ` — watching is an observation, the XLIST rule.
pub const FS_OP_WATCH: u64 = 176;
/// `EVENTS`: drain one page of records from `cursor` on — the records
/// pack greedily into the reply frame ([`EventRecord`], STAT's own
/// frame shape), `result0` the packed bytes, `result1` the next cursor
/// (the last packed record's `seq`; pass it back verbatim — a `0`-byte
/// page is "caught up"). The cursor is the queue's monotonic sequence
/// number; `0` reads from the subscription's birth. A drain is pure:
/// the same cursor answers the same page (a retry is never a loss).
pub const FS_OP_EVENTS: u64 = 178;

// v10 (2026-12-13) — the search plane ---------------------------------
// The FS-level term index's wire face: the disk backing's own answer
// (HLFS 0.4 §13), the honest E_UNSUPPORTED elsewhere. The block opens
// at 200: the media plane ends at 198 and the gap stays additive
// reserve, the same discipline as the 150 block.

/// `SEARCH`: the term index of the backing that `handle` lives on,
/// rooted at the handle's subtree. caps[0] carries the query frame
/// (UTF-8, terms separated by whitespace or NUL, ≤
/// [`FS_SEARCH_QUERY_MAX`] bytes used), caps[1] the reply frame the
/// [`SearchRow`] records pack into (BATCH's raw-slot rule — Request
/// models caps[0] only). The offset word: the answer limit in the
/// low 32 bits (`0` takes 16, above [`FS_SEARCH_LIMIT_MAX`] refuses),
/// flags above — [`FS_SEARCH_NAMES`] matches path tokens only.
/// Requires `R_READ` (searching is reading). The reply: `result0` =
/// the packed rows' bytes, `result1` = flags ([`FS_SEARCH_DEGRADED`]).
pub const FS_OP_SEARCH: u64 = 200;
/// SEARCH's offset-word flag (bit 32): match names only — no content
/// tokenization, the cheap row every backing could grow.
pub const FS_SEARCH_NAMES: u64 = 1 << 32;
/// SEARCH's answer ceiling (the offset word's low 32 bits; `0` is the
/// protocol's own default of 16).
pub const FS_SEARCH_LIMIT_MAX: u64 = 64;
/// SEARCH's default answer limit (offset word zero).
pub const FS_SEARCH_LIMIT_DEFAULT: u64 = 16;
/// The query frame's used bytes (the frame is a page; the ask is
/// bounded the same way a component is).
pub const FS_SEARCH_QUERY_MAX: usize = 256;
/// SEARCH reply flag (result1 bit 0): the index hit its term budget —
/// names still answer, content matches may be missing (the honest
/// degradation word, never a silent skip).
pub const FS_SEARCH_DEGRADED: u64 = 1;
/// The offset word whole: `None` when the limit runs past the ceiling
/// or a flag bit outside `FS_SEARCH_NAMES` is set (fail-closed).
pub fn search_arg(limit: u64, names_only: bool) -> Option<u64> {
    if limit > FS_SEARCH_LIMIT_MAX {
        return None;
    }
    Some(limit | if names_only { FS_SEARCH_NAMES } else { 0 })
}

/// [`search_arg`] back into (limit, names_only); a malformed word
/// reads as the honest zero row (the server refuses it first).
pub fn decode_search_arg(word: u64) -> (u64, bool) {
    (word & 0xFFFF_FFFF, word & FS_SEARCH_NAMES != 0)
}

/// One search hit, as it packs into SEARCH's reply frame — a 24-byte
/// head followed by the path bytes (relative to the search root:
/// `a/b/c`, no leading slash). `score` is the backing's ranking (a
/// name hit outweighs a content hit); ties break by path, and the
/// row order in the frame IS the rank order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchRow<'a> {
    /// The ranking weight (the backing's own scale — comparable within
    /// one reply, never across backings).
    pub score: u32,
    /// `FS_KIND_FILE` or `FS_KIND_DIR`.
    pub kind: u8,
    /// The hit's byte size (a directory: its entry count, Stat's rule).
    pub size: u64,
    /// mtime, unix ms.
    pub mtime_ms: u64,
    /// The path relative to the search root handle.
    pub path: &'a str,
}

impl SearchRow<'_> {
    /// The head's own extent (everything before the path bytes).
    pub const HEAD: usize = 24;

    /// The record's encoded extent (the head plus the path).
    pub const fn encoded_len(&self) -> usize {
        Self::HEAD + self.path.len()
    }

    /// Encodes into `out`, answering the bytes written; `None` — the
    /// record does not fit or the path is not a wire path (the frame's
    /// bound, an honest refusal).
    pub fn encode_into(&self, out: &mut [u8]) -> Option<usize> {
        let total = self.encoded_len();
        if out.len() < total
            || self.path.len() > u16::MAX as usize
            || self.path.as_bytes().first() == Some(&b'/')
        {
            return None;
        }
        out[..4].copy_from_slice(&self.score.to_le_bytes());
        out[4] = self.kind;
        out[5] = 0; // reserved
        out[6..8].copy_from_slice(&(self.path.len() as u16).to_le_bytes());
        out[8..16].copy_from_slice(&self.size.to_le_bytes());
        out[16..24].copy_from_slice(&self.mtime_ms.to_le_bytes());
        out[24..total].copy_from_slice(self.path.as_bytes());
        Some(total)
    }

    /// Decodes one record off the head of `bytes`, answering it and
    /// its extent; `None` — the head does not fit, the length runs
    /// past the frame, the reserved byte is set, the kind is outside
    /// the two or the path is not UTF-8 (fail-closed, the decoder's
    /// rule).
    pub fn decode<'a>(bytes: &'a [u8]) -> Option<(SearchRow<'a>, usize)> {
        if bytes.len() < Self::HEAD {
            return None;
        }
        let score = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let kind = bytes[4];
        if bytes[5] != 0 || !valid_kind(kind) {
            return None;
        }
        let path_len = u16::from_le_bytes([bytes[6], bytes[7]]) as usize;
        let total = Self::HEAD + path_len;
        if total > bytes.len() {
            return None;
        }
        let path = core::str::from_utf8(&bytes[Self::HEAD..total]).ok()?;
        if path.starts_with('/') {
            return None;
        }
        Some((
            SearchRow {
                score,
                kind,
                size: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
                mtime_ms: u64::from_le_bytes(bytes[16..24].try_into().ok()?),
                path,
            },
            total,
        ))
    }
}

/// The `IRQ` line of the root's word "the machine is about to stop": the
/// file server puts every volume on its medium and says so on its parent
/// lane (`platabi::window::Request::Synced`).
pub const FS_LINE_SYNC: u64 = 0xF6;

/// Media opcodes. Generated in `proto.rs`, listed here for the
/// dispatcher: every one of them needs the `FS_MEDIA_BRAND` badge.
pub const fn is_media_opcode(opcode: u64) -> bool {
    ops::known(opcode) && !is_history_opcode(opcode) && !is_install_opcode(opcode)
}

/// The installer's plane (v16): only the [`is_installer_brand`] badges.
pub const fn is_install_opcode(opcode: u64) -> bool {
    matches!(opcode, FS_OP_DISKS | FS_OP_INSTALL | FS_OP_INSTALLED)
}

/// An installer's badge: `fi` in the top 16 bits, the pid below.
pub const fn is_installer_brand(brand: u64) -> bool {
    brand >> 48 == FS_INSTALL_USER_TAG
}

/// The history plane (v14, HLFS 0.6), generated too: file words, under the
/// session's own rights.
pub const fn is_history_opcode(opcode: u64) -> bool {
    matches!(opcode, FS_OP_VERSIONS..=FS_OP_REMOVE_TREE)
}

const _: () = assert!(!is_media_opcode(FS_OP_WRITE_BUF));
const _: () = assert!(
    !is_media_opcode(FS_OP_BIND_DATA)
        && !is_media_opcode(FS_OP_READ_DATA)
        && !is_media_opcode(FS_OP_WRITE_DATA)
        && !is_media_opcode(FS_OP_COPY)
);

/// A badge of the utilities' media plane: `fm` in the top 16 bits, the
/// pid below (the process manager mints it for apps granted `media`).
pub const fn is_media_user_brand(brand: u64) -> bool {
    brand >> 48 == FS_MEDIA_USER_TAG
}

/// The media words such a badge may use: the listing, the check and the
/// format (the last two only on an unmounted volume). Arrival, removal,
/// partitioning, eject and mount stay the storage supervisor's.
pub const fn media_user_may(opcode: u64) -> bool {
    matches!(
        opcode,
        FS_OP_MEDIA_LIST | FS_OP_FSCK | FS_OP_FORMAT
    )
}

impl FormatFrame {
    /// The label up to its first NUL; `None` when empty or not UTF-8.
    pub fn label_text(&self) -> Option<&str> {
        let end = self.label.iter().position(|&b| b == 0).unwrap_or(self.label.len());
        core::str::from_utf8(&self.label[..end]).ok().filter(|text| !text.is_empty())
    }
}

impl PartitionFrame {
    /// `None` for no partitions or more than [`FS_PART_MAX`].
    pub fn new(disk: [u8; 16], parts: &[PartitionSpec]) -> Option<Self> {
        if parts.is_empty() || parts.len() > FS_PART_MAX {
            return None;
        }
        let mut frame = Self { disk, count: parts.len() as u32, ..Self::ZERO };
        frame.entries[..parts.len()].copy_from_slice(parts);
        Some(frame)
    }

    /// The partitions in use; empty when `count` is out of range.
    pub fn parts(&self) -> &[PartitionSpec] {
        self.entries_used().unwrap_or(&[])
    }
}

/// One named volume at the root. Keep synthetic and system names reserved.
pub fn valid_media_name(name: &str) -> bool {
    valid_component(name)
        && name.len() <= 64
        && !name.contains(':')
        && !name.chars().any(char::is_control)
        && !matches!(
            name,
            "dev" | "proc" | "system" | "releases" | "state" | "apps" | "drv" | "lib" | "tmp" | "home" | "etc"
        )
}

/// The node was written (a file subscription's own body).
pub const FS_EVT_WRITE: u16 = 1;
/// A child was born under the watched directory (the name rides).
pub const FS_EVT_CREATE: u16 = 2;
/// A child was unlinked from the watched directory (the name rides).
pub const FS_EVT_REMOVE: u16 = 3;
/// A child moved: the watched directory's half of the move (the record
/// carries `old NUL new` — the directory's own old name, the new one).
pub const FS_EVT_RENAME: u16 = 4;
/// The watched file was resized (up or down — growth zero-fills).
pub const FS_EVT_TRUNCATE: u16 = 5;
/// The watched node's attribute plane moved (SETATTR/SETTIME/XSET/
/// XREMOVE — one word, the row's own granularity).
pub const FS_EVT_ATTR: u16 = 6;
/// The watched node is gone (unlinked): delivered once regardless of
/// the mask, and the queue is inert after — empty pages until CLOSE,
/// never a resurrection. A watched node's payload may outlive the
/// event (open references pin it, the unlink discipline) — the ENTRY
/// is gone, which is what the watcher watches.
pub const FS_EVT_GONE: u16 = 7;
/// Records were dropped (the queue overflowed): everything the client
/// had not read up to this record's `seq` is lost — rescan, do not
/// guess. Never a silent skip: the drain's seq-gap test mints this
/// record, the queue's own bound ([`FS_EVT_QUEUE_CAP`]) is the cause.
pub const FS_EVT_OVERFLOW: u16 = 0;

/// The mask bits ([`FS_OP_WATCH`]'s offset word): one per record kind,
/// GONE excepted (it rides every mask).
pub const FS_EVT_MASK_WRITE: u64 = 1 << 0;
pub const FS_EVT_MASK_CREATE: u64 = 1 << 1;
pub const FS_EVT_MASK_REMOVE: u64 = 1 << 2;
pub const FS_EVT_MASK_RENAME: u64 = 1 << 3;
pub const FS_EVT_MASK_TRUNCATE: u64 = 1 << 4;
pub const FS_EVT_MASK_ATTR: u64 = 1 << 5;
/// Every mask bit there is.
pub const FS_EVT_MASK_ALL: u64 = 0x3F;

/// Records one subscription keeps before the oldest start dropping
/// (each drop is the OVERFLOW answer, never a silent skip). The bound
/// is the drop-detection horizon — a laggard client learns its loss on
/// the very next drain, not after an unbounded silence. A single record
/// never exceeds one frame (the name budget's own bound), so the
/// cursor pagination drains any queue a page at a time.
pub const FS_EVT_QUEUE_CAP: usize = 64;

/// One event record, as it packs into EVENTS's reply frame — a 12-byte
/// head followed by the name bytes. Node-subject events (WRITE/
/// TRUNCATE/ATTR/GONE) carry no name; the structural row carries the
/// child's name; RENAME carries `old NUL new` (the record's own length
/// delimits it — the embedded NUL is a separator, not a terminator).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventRecord<'a> {
    /// One of the [`FS_EVT_*`] kinds.
    pub kind: u16,
    /// The queue's monotonic sequence number — the cursor's word.
    pub seq: u64,
    /// The structural row's name bytes (empty for the node row).
    pub name: &'a str,
}

impl EventRecord<'_> {
    /// The head's own extent (everything before the name bytes).
    pub const HEAD: usize = 12;

    /// The record's encoded extent (the head plus the name).
    pub const fn encoded_len(&self) -> usize {
        Self::HEAD + self.name.len()
    }

    /// Encodes into `out`, answering the bytes written; `None` — the
    /// record does not fit (the frame's bound, an honest refusal).
    pub fn encode_into(&self, out: &mut [u8]) -> Option<usize> {
        let total = self.encoded_len();
        if out.len() < total || self.name.len() > u16::MAX as usize {
            return None;
        }
        out[..2].copy_from_slice(&self.kind.to_le_bytes());
        out[2..4].copy_from_slice(&(self.name.len() as u16).to_le_bytes());
        out[4..12].copy_from_slice(&self.seq.to_le_bytes());
        out[12..total].copy_from_slice(self.name.as_bytes());
        Some(total)
    }

    /// Decodes one record off the head of `bytes`, answering it and its
    /// extent; `None` — the head does not fit, the length runs past the
    /// frame, or the name is not UTF-8 (fail-closed, the decoder's rule).
    pub fn decode<'a>(bytes: &'a [u8]) -> Option<(EventRecord<'a>, usize)> {
        if bytes.len() < Self::HEAD {
            return None;
        }
        let kind = u16::from_le_bytes([bytes[0], bytes[1]]);
        let name_len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
        let seq = u64::from_le_bytes(bytes[4..12].try_into().ok()?);
        let total = Self::HEAD.checked_add(name_len)?;
        let name = core::str::from_utf8(bytes.get(12..total)?).ok()?;
        Some((EventRecord { kind, seq, name }, total))
    }
}

/// The named attributes' budgets: a name is a component
/// ([`FS_NAME_MAX`]), a value is one frame ([`FS_PAGE_SIZE`]) — the
/// wire's own quanta, no invented limits. A value that cannot ride
/// one frame answers [`FS_E_BOUNDS`] at the server, a count past
/// [`FS_XATTR_MAX_NAMES`] answers [`FS_E_NOSPC`] (the node's own
/// budget is spent — the same honesty word the volume's is).
pub const FS_XATTR_MAX_VALUE: usize = FS_PAGE_SIZE as usize;
pub const FS_XATTR_MAX_NAMES: usize = 64;

/// The service door's brand (the composition's mint word for the FS
/// door's sender refs — libposix's own `fses`, promoted to the ABI's
/// own constant this round: the composition, the library and the
/// tests all name the one word).
pub const FS_SERVICE_BRAND: u64 = u32::from_le_bytes(*b"fses") as u64;

/// SRV.Auth's own FS door (2026-12-10): a session in the global
/// namespace that holds the `auth` visibility label — the user store
/// lives in entries labeled so, invisible to every other session.
pub const FS_AUTH_BRAND: u64 = u32::from_le_bytes(*b"fsau") as u64;
/// SRV.Pkg's own FS door (2026-12-28): the one session that may change
/// `/apps`. Not `fses`: that one is shared by every server without a door of
/// its own.
pub const FS_PKG_BRAND: u64 = u32::from_le_bytes(*b"fspk") as u64;
/// SRV.Net's own FS door (2026-12-29): `/state/net` and nothing else of the
/// tree. The server parses what comes off the wire: broken into, it holds no
/// files of anybody.
pub const FS_NET_BRAND: u64 = u32::from_le_bytes(*b"fsnt") as u64;
/// The label SRV.Auth's store carries.
pub const FS_AUTH_LABEL: &str = "auth";
/// The label that holds every label (SRV.Auth's session: it labels the
/// users' homes).
pub const FS_LABEL_ALL: &str = "*";

/// A user's label: `u<uid>` into `out`; the length.
pub fn user_label(uid: u32, out: &mut [u8; 11]) -> usize {
    out[0] = b'u';
    let mut digits = [0u8; 10];
    let mut n = 0;
    let mut v = uid;
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for i in 0..n {
        out[1 + i] = digits[n - 1 - i];
    }
    n + 1
}

/// Whether a service badge is an FS session of the `fses` family: the
/// shared one, or a per-program/per-user clone (`fses | n << 32`).
pub const fn is_fs_service(badge: u64) -> bool {
    badge & 0xFFFF_FFFF == FS_SERVICE_BRAND
}

/// The fork naming an entry's visibility label: a session that does
/// not hold the label does not see the entry (nor anything under it).
pub const FS_LABEL_FORK: &str = "nomad.label";

/// The xattr flag row (XSET's offset word's low half; POSIX's
/// `XATTR_*`).
pub const FS_XATTR_NONE: u64 = 0;
pub const FS_XATTR_CREATE: u64 = 1;
pub const FS_XATTR_REPLACE: u64 = 2;

/// `XSET`'s offset word: the flags in the low half, the value's byte
/// length in the high one. The frame carries `name NUL value` and the
/// value is arbitrary bytes — a NUL cannot delimit it, and the frame's
/// coverage is page-rounded, so the extent rides the wire.
pub const fn xattr_offset(flags: u64, value_len: usize) -> u64 {
    (flags & 0xFFFF_FFFF) | ((value_len as u64) << 32)
}

/// `XSET`'s flags (the offset word's low half).
pub const fn xattr_flags(offset: u64) -> u64 {
    offset & 0xFFFF_FFFF
}

/// `XSET`'s value length (the offset word's high half).
pub const fn xattr_value_len(offset: u64) -> usize {
    (offset >> 32) as usize
}

/// musl's `UTIME_OMIT` ((1<<30)-2): a time word whose `nsec` carries
/// this sentinel leaves that time untouched (the per-field omit rule
/// `TimeSet` encodes).
pub const FS_UTIME_OMIT: u64 = (1 << 30) - 2;

// Reply status codes: generated from `include/proto/fs.nidl` (FS_OK, FS_E_*).

// ---------------------------------------------------------------------------
// v2: kinds and qids — the register-carried identity
// ---------------------------------------------------------------------------

/// File kind (the CREATE slot and the [`Stat`] kind byte).
pub const FS_KIND_FILE: u8 = 0;
/// Directory kind.
pub const FS_KIND_DIR: u8 = 1;

/// Symlink kind (v3, docs/fs-abi-v2.md §11): the third value of the
/// kind byte. READ on a symlink is readlink (the target bytes),
/// WRITE refuses [`FS_E_UNSUPPORTED`], stat reports kind 2 and size
/// = target length. A symlink CREATE's frame is `name NUL target
/// NUL` ([`decode_two_names`]); file/dir keep frame = name.
pub const FS_KIND_SYMLINK: u8 = 2;

/// Whether the kind byte is one the protocol speaks (the CREATE
/// slot's and Stat's fail-closed check — one rule, three values,
/// shared by the qid packer and the Stat codec).
pub fn valid_kind(kind: u8) -> bool {
    matches!(kind, FS_KIND_FILE | FS_KIND_DIR | FS_KIND_SYMLINK)
}

/// The version half's width: the packed qid is
/// `(version: u56 << 8) | kind: u8` — the two words a register reply
/// can spare. The full identity (the 32-byte `ident`) travels in
/// STAT's frame; WALK navigates, STAT identifies.
pub const FS_QID_VERSION_MASK: u64 = (1u64 << 56) - 1;

/// Packs kind+version into one word. `None` — a kind outside the
/// protocol's three, or a version beyond 56 bits (a mutation counter
/// that would wrap: the codec refuses to lie about identity).
pub fn pack_qid(kind: u8, version: u64) -> Option<u64> {
    if !valid_kind(kind) || version > FS_QID_VERSION_MASK {
        return None;
    }
    Some((version << 8) | kind as u64)
}

/// Unpacks the packed qid (the inverse of [`pack_qid`]).
pub fn unpack_qid(packed: u64) -> (u8, u64) {
    (packed as u8, packed >> 8)
}

// ---------------------------------------------------------------------------
// v2: component names — the WALK/CREATE wire shape (frames, not regs)
// ---------------------------------------------------------------------------

/// The component name cap (a single path step in a frame).
pub const FS_NAME_MAX: usize = 255;

/// A legal single component: non-empty, ≤ [`FS_NAME_MAX`], no `/`, no
/// embedded NUL, and neither `.` nor `..` (the walk/create plane
/// rejects them; OPEN's whole-path form applies the same rule per
/// component upstream). Note the difference from an `OPEN_BUF` *path*:
/// a path may contain `/`, a component may not.
pub fn valid_component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= FS_NAME_MAX
        && !name.contains('/')
        && !name.as_bytes().contains(&0)
        && name != "."
        && name != ".."
}

/// The symlink target's budget (a POSIX path's own word; the frame's
/// coverage is the wire's real ceiling).
pub const FS_TARGET_MAX: usize = 4096;

/// A WIRE path's shape (OPEN/MOUNT/UMOUNT's whole-path word): a
/// non-empty NUL-free string, ≤ [`FS_TARGET_MAX`], whose `/`-split
/// components each obey [`valid_component`] — an absolute path's
/// leading `/` is the only extra freedom, and `/` itself names the
/// root. `.`/`..` stay refused: the server never rewrites a wire path
/// (its no-TOCTOU rule); the resolution is the client's POSIX half.
/// A symlink BODY is the other shape — [`valid_symlink_body`].
pub fn valid_target(target: &str) -> bool {
    if target.is_empty() || target.len() > FS_TARGET_MAX || target.as_bytes().contains(&0) {
        return false;
    }
    if target == "/" {
        return true;
    }
    // The leading `/` of an absolute target (and any doubled separator,
    // the POSIX treat-as-one word) splits to empties — filtered, every
    // real component must still obey the component's own rule.
    target.split('/').filter(|c| !c.is_empty()).all(valid_component)
}

/// A symlink BODY's shape (B.1, 2026-12-12): [`valid_target`] plus the
/// `.`/`..` components — a body is a POSIX path the resolvers walk
/// PHYSICALLY (the client's `resolve_physical`, the backing's
/// `resolve_dir`), never a wire path, so the dots are legal here and
/// only here.
pub fn valid_symlink_body(target: &str) -> bool {
    if target.is_empty() || target.len() > FS_TARGET_MAX || target.as_bytes().contains(&0) {
        return false;
    }
    if target == "/" {
        return true;
    }
    target
        .split('/')
        .filter(|c| !c.is_empty())
        .all(|c| c == "." || c == ".." || valid_component(c))
}

/// Decodes `name NUL target NUL` (the v3.1 symlink CREATE frame): the
/// name obeys [`valid_component`], the target obeys
/// [`valid_symlink_body`] (the NUL-bounded decode caps it at
/// [`FS_TARGET_MAX`] bytes). `None` — a missing/illegal name or target.
pub fn decode_name_and_target(bytes: &[u8]) -> Option<(&str, &str)> {
    let first = decode_name(bytes)?;
    let rest = &bytes[first.len() + 1..];
    let limit = rest.len().min(FS_TARGET_MAX);
    let nul = rest[..limit].iter().position(|&b| b == 0)?;
    let target = core::str::from_utf8(&rest[..nul]).ok()?;
    if !valid_symlink_body(target) {
        return None;
    }
    Some((first, target))
}

/// Encodes a component NUL-terminated into `out`; `Some(len + 1)`.
/// `None` — illegal name, or the buffer cannot hold it.
pub fn encode_name(name: &str, out: &mut [u8]) -> Option<usize> {
    if !valid_component(name) {
        return None;
    }
    let n = name.len() + 1;
    if out.len() < n {
        return None;
    }
    out[..n - 1].copy_from_slice(name.as_bytes());
    out[n - 1] = 0;
    Some(n)
}

/// Decodes a NUL-terminated component from the head of `bytes` (the
/// name frame; the tail past the NUL is the frame's to waste). Refuses
/// unterminated, over-long, non-UTF8 or illegal names.
pub fn decode_name(bytes: &[u8]) -> Option<&str> {
    let limit = (FS_NAME_MAX + 1).min(bytes.len());
    let nul = bytes[..limit].iter().position(|&b| b == 0)?;
    let name = core::str::from_utf8(&bytes[..nul]).ok()?;
    if valid_component(name) {
        Some(name)
    } else {
        None
    }
}

/// Decodes two NUL-terminated components back to back —
/// `old_name NUL new_name NUL` (the RENAME frame) or `name NUL target
/// NUL` (the v3 symlink CREATE frame; file/dir CREATE keeps the
/// single-name frame, the two-name decode is only tried for kind 2).
/// Each name obeys [`valid_component`]; the tail past the second NUL
/// is the frame's to waste. `None` — either name missing,
/// unterminated, or illegal.
pub fn decode_two_names(bytes: &[u8]) -> Option<(&str, &str)> {
    let first = decode_name(bytes)?;
    let rest = &bytes[first.len() + 1..];
    let second = decode_name(rest)?;
    Some((first, second))
}

// ---------------------------------------------------------------------------
// v2: Stat — the metadata record (STAT's reply, READDIR's entries)
// ---------------------------------------------------------------------------

/// The fixed part of a [`Stat`] record: kind(1) + pad(7) + version(8)
/// + ident(32) + size(8) + mtime(8) — then the NUL-terminated name
/// padded to 8 (the root's name is `/`).
pub const FS_STAT_FIXED: usize = 64;

/// The ident field's width: SHA-256, the content-derived identity
/// (docs/fs-abi-v2.md §5 — files hash their content, directories hash
/// the sorted (name, child-ident) pairs: a Merkle root, so any change
/// at any depth changes the root).
pub const FS_IDENT_SIZE: usize = 32;

/// One Stat record. `name` borrows the frame it was decoded from —
/// the codec stays `core`-only; owners re-borrow at the seam.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat<'a> {
    /// [`FS_KIND_FILE`] or [`FS_KIND_DIR`].
    pub kind: u8,
    /// The mutation counter (the qid's version half).
    pub version: u64,
    /// The content identity — the backend's to derive, the ABI's to
    /// carry: a stable cache key locally (identity survives restarts),
    /// a self-verifying address on the network face.
    pub ident: [u8; FS_IDENT_SIZE],
    /// File: the byte size. Directory: the entry count.
    pub size: u64,
    pub mtime_ms: u64,
    pub name: &'a str,
}

impl Stat<'_> {
    /// The record's total frame size: the fixed part plus the
    /// NUL-terminated name padded to 8.
    pub fn encoded_len(name_len: usize) -> usize {
        FS_STAT_FIXED + ((name_len + 1 + 7) & !7)
    }

    /// Encodes into `out`; `Some(total)` on success. Refuses: a kind
    /// outside the three, an empty or over-long name, an embedded NUL, a
    /// buffer that cannot hold the padded record. The pads are written
    /// zero — decode requires that (fail-closed).
    pub fn encode_into(&self, out: &mut [u8]) -> Option<usize> {
        if !valid_kind(self.kind) {
            return None;
        }
        let name = self.name.as_bytes();
        if name.is_empty() || name.len() > FS_NAME_MAX || name.contains(&0) {
            return None;
        }
        let total = Self::encoded_len(name.len());
        if out.len() < total {
            return None;
        }
        out[0] = self.kind;
        out[1..8].fill(0);
        out[8..16].copy_from_slice(&self.version.to_le_bytes());
        out[16..16 + FS_IDENT_SIZE].copy_from_slice(&self.ident);
        out[48..56].copy_from_slice(&self.size.to_le_bytes());
        out[56..64].copy_from_slice(&self.mtime_ms.to_le_bytes());
        out[64..64 + name.len()].copy_from_slice(name);
        out[64 + name.len()] = 0;
        out[65 + name.len()..total].fill(0);
        Some(total)
    }

    /// Decodes one record from the head of `bytes`; `Some((stat,
    /// total))` — `total` is where the next record starts (READDIR's
    /// stream is these, back to back). Refuses: short input, unknown
    /// kind, nonzero pads, a missing NUL within 255+1 bytes of name,
    /// non-UTF8, an empty name.
    pub fn decode(bytes: &[u8]) -> Option<(Stat<'_>, usize)> {
        if bytes.len() < FS_STAT_FIXED {
            return None;
        }
        let kind = bytes[0];
        if !valid_kind(kind) {
            return None;
        }
        if bytes[1..8].iter().any(|&b| b != 0) {
            return None;
        }
        let version = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        let mut ident = [0u8; FS_IDENT_SIZE];
        ident.copy_from_slice(&bytes[16..16 + FS_IDENT_SIZE]);
        let size = u64::from_le_bytes(bytes[48..56].try_into().ok()?);
        let mtime_ms = u64::from_le_bytes(bytes[56..64].try_into().ok()?);
        let tail = &bytes[FS_STAT_FIXED..];
        let limit = (FS_NAME_MAX + 1).min(tail.len());
        let nul = tail[..limit].iter().position(|&b| b == 0)?;
        if nul == 0 {
            return None;
        }
        let name = core::str::from_utf8(&tail[..nul]).ok()?;
        let total = Self::encoded_len(nul);
        if bytes.len() < total {
            return None;
        }
        if tail[nul + 1..total - FS_STAT_FIXED].iter().any(|&b| b != 0) {
            return None;
        }
        Some((Stat { kind, version, ident, size, mtime_ms, name }, total))
    }
}

/// The READDIR "no more entries" cookie: the reply's next-cookie when
/// the page emptied the directory; an empty page plus this sentinel is
/// the end. (A directory that *shrank* mid-walk also reads as end —
/// the client's discipline is to compare the directory's version via
/// STAT around the pagination; the cookie is an offset, not a promise
/// the entries behind it still exist.)
pub const FS_READDIR_END: u64 = u64::MAX;

// ---------------------------------------------------------------------------
// v3: StatVfs — the backing's capacity record (STATVFS's reply)
// ---------------------------------------------------------------------------

/// The fixed [`StatVfs`] record: five `u64` fields, 40 bytes,
/// little-endian — the whole frame STATVFS answers (`result0` = this
/// word). No name, no pads: the record is register-shaped in spirit,
/// it merely needs more than two words, so it rides a frame like Stat
/// does.
pub const FS_STATVFS_FIXED: usize = 40;

/// One StatVfs record — the POSIX fstatvfs fields the wire carries,
/// in frame order:
///
/// * `block_size` — the transfer-efficient unit (the frame page here);
/// * `blocks_total` / `blocks_free` — the backing's block budget (a
///   backing that cannot account blocks answers zero/zero, which
///   reads "unaccounted", never "full" — documented per backing);
/// * `nodes_total` / `nodes_free` — the node (inode) budget in the
///   same spirit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatVfs {
    pub block_size: u64,
    pub blocks_total: u64,
    pub blocks_free: u64,
    pub nodes_total: u64,
    pub nodes_free: u64,
}

impl StatVfs {
    /// The record's whole frame size (the reply's `result0`).
    pub const fn encoded_len() -> usize {
        FS_STATVFS_FIXED
    }

    /// Encodes into `out`; `Some(40)` on success, `None` — the buffer
    /// cannot hold the fixed record.
    pub fn encode_into(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < FS_STATVFS_FIXED {
            return None;
        }
        let fields = [
            self.block_size,
            self.blocks_total,
            self.blocks_free,
            self.nodes_total,
            self.nodes_free,
        ];
        for (i, f) in fields.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&f.to_le_bytes());
        }
        Some(FS_STATVFS_FIXED)
    }

    /// Decodes the fixed record from the head of `bytes`; `Some((record,
    /// 40))`. `None` — short input (the frame's coverage is the
    /// contract, a partial record is a bounds failure upstream).
    pub fn decode(bytes: &[u8]) -> Option<(StatVfs, usize)> {
        if bytes.len() < FS_STATVFS_FIXED {
            return None;
        }
        let mut w = [0u64; 5];
        for (i, v) in w.iter_mut().enumerate() {
            *v = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().ok()?);
        }
        Some((
            StatVfs {
                block_size: w[0],
                blocks_total: w[1],
                blocks_free: w[2],
                nodes_total: w[3],
                nodes_free: w[4],
            },
            FS_STATVFS_FIXED,
        ))
    }
}

// ---------------------------------------------------------------------------
// v4: the attribute records (GETATTR's reply, SETATTR/SETTIME's request)
// ---------------------------------------------------------------------------

/// The fixed [`AttrRow`] record: twelve `u64` words, 96 bytes,
/// little-endian — the whole POSIX `struct stat` metadata half in one
/// frame. Field order is the wire's (and the codec's):
/// mode, uid, gid, nlink, atime_sec, atime_nsec, mtime_sec,
/// mtime_nsec, ctime_sec, ctime_nsec, size, ino. No pads, no name —
/// the kind bits live inside `mode` (the `S_IF*` half), the same
/// st_mode word the client's `struct stat` carries.
pub const FS_ATTR_ROW_FIXED: usize = 96;

/// One attribute row — the fixed metadata a GETATTR answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttrRow {
    /// The full st_mode word: the kind's `S_IF*` bits OR the permission
    /// bits (the server composes both halves — SETATTR's mode word
    /// carries the permission half only, the kind half is the node's
    /// own and never settable).
    pub mode: u64,
    pub uid: u64,
    pub gid: u64,
    /// The node's link count (files: 1; dirs: 2 + immediate subdirs,
    /// the `.`/`..`-shaped truth of a tree with no `.`/`..` entries).
    pub nlink: u64,
    /// Last access, seconds + nanoseconds.
    pub atime_sec: u64,
    pub atime_nsec: u64,
    /// Last mutation.
    pub mtime_sec: u64,
    pub mtime_nsec: u64,
    /// Last metadata change (chmod/chown/utimens bump it).
    pub ctime_sec: u64,
    pub ctime_nsec: u64,
    /// The byte size (a dir's entry count — the STAT contract).
    pub size: u64,
    /// The node identity within its backing (the `st_ino` half).
    pub ino: u64,
}

impl AttrRow {
    /// The record's whole frame size (the reply's `result0`).
    pub const fn encoded_len() -> usize {
        FS_ATTR_ROW_FIXED
    }

    /// Encodes into `out`; `Some(96)` on success, `None` — the buffer
    /// cannot hold the fixed record.
    pub fn encode_into(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < FS_ATTR_ROW_FIXED {
            return None;
        }
        let words = [
            self.mode,
            self.uid,
            self.gid,
            self.nlink,
            self.atime_sec,
            self.atime_nsec,
            self.mtime_sec,
            self.mtime_nsec,
            self.ctime_sec,
            self.ctime_nsec,
            self.size,
            self.ino,
        ];
        for (i, w) in words.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        Some(FS_ATTR_ROW_FIXED)
    }

    /// Decodes the fixed record from the head of `bytes`;
    /// `Some((row, 96))`. `None` — short input.
    pub fn decode(bytes: &[u8]) -> Option<(AttrRow, usize)> {
        if bytes.len() < FS_ATTR_ROW_FIXED {
            return None;
        }
        let mut w = [0u64; 12];
        for (i, v) in w.iter_mut().enumerate() {
            *v = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().ok()?);
        }
        Some((
            AttrRow {
                mode: w[0],
                uid: w[1],
                gid: w[2],
                nlink: w[3],
                atime_sec: w[4],
                atime_nsec: w[5],
                mtime_sec: w[6],
                mtime_nsec: w[7],
                ctime_sec: w[8],
                ctime_nsec: w[9],
                size: w[10],
                ino: w[11],
            },
            FS_ATTR_ROW_FIXED,
        ))
    }
}

/// The fixed [`AttrSet`] record: three `u64` words, 24 bytes — the
/// settable half of the row (mode/uid/gid), each word either its value
/// or [`FS_ATTR_UNSET`] ("leave unchanged" — POSIX chown's `-1` and
/// chmod's one-field discipline collapse into one verb).
pub const FS_ATTR_SET_FIXED: usize = 24;

/// The "leave this field unchanged" sentinel (POSIX `(uid_t)-1`'s own
/// wire word; u64::MAX is never a uid/gid/mode this protocol speaks).
pub const FS_ATTR_UNSET: u64 = u64::MAX;

/// One SETATTR request record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttrSet {
    /// The permission half (0..0o7777); the kind half is the node's
    /// own — `None` leaves the word untouched.
    pub mode: Option<u64>,
    pub uid: Option<u64>,
    pub gid: Option<u64>,
}

impl AttrSet {
    /// Encodes into `out`; `Some(24)` on success.
    pub fn encode_into(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < FS_ATTR_SET_FIXED {
            return None;
        }
        let words = [
            self.mode.unwrap_or(FS_ATTR_UNSET),
            self.uid.unwrap_or(FS_ATTR_UNSET),
            self.gid.unwrap_or(FS_ATTR_UNSET),
        ];
        for (i, w) in words.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        Some(FS_ATTR_SET_FIXED)
    }

    /// Decodes the fixed record (`None` — short input, or an out-of-range
    /// mode word — the permission half never exceeds 0o7777; the kind
    /// half is not settable and a record that carries it is a malformed
    /// word, refused fail-closed).
    pub fn decode(bytes: &[u8]) -> Option<AttrSet> {
        if bytes.len() < FS_ATTR_SET_FIXED {
            return None;
        }
        let mut w = [0u64; 3];
        for (i, v) in w.iter_mut().enumerate() {
            *v = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().ok()?);
        }
        let mode = if w[0] == FS_ATTR_UNSET {
            None
        } else {
            if w[0] > 0o7777 {
                return None;
            }
            Some(w[0])
        };
        Some(AttrSet {
            mode,
            uid: (w[1] != FS_ATTR_UNSET).then_some(w[1]),
            gid: (w[2] != FS_ATTR_UNSET).then_some(w[2]),
        })
    }
}

/// The fixed [`TimeSet`] record: four `u64` words, 32 bytes — the
/// (atime, mtime) pair SETTIME writes, each field
/// (sec, nsec); a nsec of [`FS_UTIME_OMIT`] leaves that field untouched
/// (musl's own sentinel, verbatim on the wire).
pub const FS_TIME_SET_FIXED: usize = 32;

/// One SETTIME request record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeSet {
    pub atime_sec: u64,
    pub atime_nsec: u64,
    pub mtime_sec: u64,
    pub mtime_nsec: u64,
}

impl TimeSet {
    /// Encodes into `out`; `Some(32)` on success.
    pub fn encode_into(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < FS_TIME_SET_FIXED {
            return None;
        }
        let words = [self.atime_sec, self.atime_nsec, self.mtime_sec, self.mtime_nsec];
        for (i, w) in words.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        Some(FS_TIME_SET_FIXED)
    }

    /// Decodes the fixed record (`None` — short input, or a nsec word
    /// neither a legal time (< 1e9) nor the omit sentinel).
    pub fn decode(bytes: &[u8]) -> Option<TimeSet> {
        if bytes.len() < FS_TIME_SET_FIXED {
            return None;
        }
        let mut w = [0u64; 4];
        for (i, v) in w.iter_mut().enumerate() {
            *v = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().ok()?);
        }
        for nsec in [w[1], w[3]] {
            if nsec >= 1_000_000_000 && nsec != FS_UTIME_OMIT {
                return None;
            }
        }
        Some(TimeSet {
            atime_sec: w[0],
            atime_nsec: w[1],
            mtime_sec: w[2],
            mtime_nsec: w[3],
        })
    }
}

/// Packs an inline path into the two path slots: NUL-terminated,
/// ≤ [`FS_PATH_INLINE_MAX`] path bytes. `None` — too long (the server
/// would answer `E_NAME_TOO_LONG`; the client switches to `OPEN_BUF`).
pub fn encode_path(path: &str) -> Option<[u64; 2]> {
    let b = path.as_bytes();
    if b.len() > FS_PATH_INLINE_MAX {
        return None;
    }
    let mut lo = [0u8; 8];
    let mut hi = [0u8; 8];
    let (lo_len, hi_len) = (b.len().min(8), b.len().saturating_sub(8));
    lo[..lo_len].copy_from_slice(&b[..lo_len]);
    if hi_len > 0 {
        hi[..hi_len].copy_from_slice(&b[8..]);
    }
    // The NUL rides right after the path bytes (never past slot 1).
    let nul_at = b.len();
    if nul_at < 8 {
        lo[nul_at] = 0;
    } else {
        hi[nul_at - 8] = 0;
    }
    Some([
        u64::from_le_bytes(lo),
        u64::from_le_bytes(hi),
    ])
}

/// Decodes the two path slots into `buf` and returns the NUL-terminated
/// path as `&str` over it (server side; a missing NUL inside the 16
/// bytes refuses — an unterminated path is a malformed request, not a
/// read overrun).
pub fn decode_path(lo: u64, hi: u64, buf: &mut [u8; 16]) -> Option<&str> {
    buf[..8].copy_from_slice(&lo.to_le_bytes());
    buf[8..].copy_from_slice(&hi.to_le_bytes());
    let nul = buf.iter().position(|&b| b == 0)?;
    core::str::from_utf8(&buf[..nul]).ok()
}

/// One decoded request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub opcode: u64,
    /// The caller's correlation id (echoed in the reply).
    pub tag: u64,
    /// The session handle (`READ`/`WRITE`/`CLOSE`/`WALK`/`STAT`/
    /// `READDIR`/`REMOVE`/`READ_WINDOW`/`DUP`/`FSYNC`/`STATVFS`/
    /// `OPENAT`'s dir handle/`TRUNCATE`/`RENAME`'s old parent).
    /// `OPEN`: zero — the path rides the data words. `BATCH`: the flags word
    /// ([`FS_BATCH_FLAG_ASYNC`] is the one defined bit).
    pub handle: u64,
    /// `READ`/`WRITE`/`READ_WINDOW`: the file offset. `READDIR`: the
    /// cookie. `CREATE`: the kind (`FS_KIND_FILE`/`FS_KIND_DIR`/
    /// [`FS_KIND_SYMLINK`]). `TRUNCATE`: the new byte size.
    /// `RENAME`: the new parent handle. `OPEN`/`BATCH`: zero — the
    /// path/flags ride the data words.
    pub offset: u64,
    /// The inline path's two slots (`OPEN`).
    pub path: [u64; 2],
    /// The frame (`READ`/`WRITE`: the transfer; `OPEN_BUF`: the path;
    /// `WALK`/`CREATE`: the name — for a symlink CREATE,
    /// `name NUL target NUL`; `RENAME`: the two names;
    /// `OPENAT`: the relative path; `STAT`/`READDIR`/`STATVFS`: the
    /// reply destination; `BATCH`: the entry array). `VOID_CAP`
    /// elsewhere. (BATCH's async completion endpoint rides caps[1] — a
    /// raw slot this type does not model; the entry loop reads it from
    /// the invocation payload directly.)
    pub frame_cap: u64,
}

impl Request {
    /// Encodes the request into the invocation payload.
    pub fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]) {
        *data = [self.opcode, self.tag, self.handle, self.offset];
        *caps = [self.frame_cap, VOID_CAP, VOID_CAP, VOID_CAP];
        if self.opcode == FS_OP_OPEN {
            data[2] = self.path[0];
            data[3] = self.path[1];
        }
    }

    /// Decodes the request from an invocation payload. The frame cap is
    /// normalized: anything the caller left as zero becomes `VOID_CAP`.
    pub fn decode(data: &[u64; 4], caps: &[u64; 4]) -> Self {
        let (opcode, tag, a, b) = (data[0], data[1], data[2], data[3]);
        Self {
            opcode,
            tag,
            handle: if opcode == FS_OP_OPEN { 0 } else { a },
            offset: if opcode == FS_OP_OPEN { 0 } else { b },
            path: if opcode == FS_OP_OPEN { [a, b] } else { [0, 0] },
            frame_cap: match caps[0] {
                0 => VOID_CAP,
                cap => cap,
            },
        }
    }

    /// Whether the opcode is one this protocol defines.
    pub const fn known_opcode(&self) -> bool {
        ops::known(self.opcode) || matches!(
            self.opcode,
            FS_OP_OPEN | FS_OP_READ | FS_OP_WRITE | FS_OP_WRITE_BUF | FS_OP_CLOSE | FS_OP_OPEN_BUF
                | FS_OP_WALK | FS_OP_STAT | FS_OP_READDIR | FS_OP_CREATE | FS_OP_REMOVE | FS_OP_MOUNT | FS_OP_UMOUNT | FS_OP_LINK | FS_OP_APPEND | FS_OP_APPEND_BUF
                | FS_OP_READ_WINDOW | FS_OP_IMAGE_WINDOW | FS_OP_CACHE_PAGE | FS_OP_CLONE_READ_SESSION | FS_OP_CLONE_SESSION | FS_OP_USER_SESSION | FS_OP_END_SESSION | FS_OP_SESSION_LIMITS | FS_OP_SESSION_USER | FS_OP_BATCH
                | FS_OP_OPENAT | FS_OP_RENAME | FS_OP_TRUNCATE | FS_OP_DUP
                | FS_OP_FSYNC | FS_OP_STATVFS
                | FS_OP_GETATTR | FS_OP_SETATTR | FS_OP_SETTIME
                | FS_OP_XGET | FS_OP_XSET | FS_OP_XLIST | FS_OP_XREMOVE
                | FS_OP_WATCH | FS_OP_EVENTS
                | FS_OP_BIND_DATA | FS_OP_READ_DATA | FS_OP_WRITE_DATA | FS_OP_COPY
                | FS_OP_SEARCH | FS_OP_OFD_INIT | FS_OP_OFD_BEGIN | FS_OP_OFD_END | FS_OP_OFD_FLAGS | FS_OP_GIVE
                | FS_OP_LOCK | FS_OP_LOCK_MOVE | FS_OP_LOCK_MOVE_PREPARE | FS_OP_LOCK_MOVE_COMMIT
                | FS_OP_SCOPE_READ | FS_OP_SCOPE_FULL | FS_OP_CONTENT
        )
    }

    /// The request-word semantics check the server performs before
    /// touching the backing: known opcode, frame present for the
    /// frame-carrying ops, inline path terminated for `OPEN`, CREATE
    /// kind within the three, no reserved BATCH flag bits. Frame
    /// coverage is the server's job (it holds the capability's range).
    pub fn validate(&self) -> Result<(), u64> {
        if !self.known_opcode() {
            return Err(FS_E_BAD_OPCODE);
        }
        match self.opcode {
            FS_OP_READ | FS_OP_WRITE | FS_OP_WRITE_BUF | FS_OP_OPEN_BUF | FS_OP_BIND_DATA
                | FS_OP_APPEND | FS_OP_APPEND_BUF => {
                if self.frame_cap == VOID_CAP {
                    return Err(FS_E_BOUNDS);
                }
                Ok(())
            }
            FS_OP_OPEN => {
                let mut buf = [0u8; 16];
                if decode_path(self.path[0], self.path[1], &mut buf).is_none() {
                    return Err(FS_E_NAME_TOO_LONG);
                }
                Ok(())
            }
            // v2: the frame-carrying walk-plane ops. v3 adds the
            // frame-carrying POSIX row: OPENAT's relative path, RENAME's
            // two names, STATVFS's reply destination.
            FS_OP_WALK | FS_OP_STAT | FS_OP_READDIR | FS_OP_CREATE | FS_OP_BATCH
                | FS_OP_OPENAT | FS_OP_RENAME | FS_OP_STATVFS => {
                if self.frame_cap == VOID_CAP {
                    return Err(FS_E_BOUNDS);
                }
                if self.opcode == FS_OP_CREATE && !valid_kind(self.offset as u8) {
                    return Err(FS_E_BAD_PATH);
                }
                if self.opcode == FS_OP_BATCH && self.handle & !FS_BATCH_FLAG_ASYNC != 0 {
                    return Err(FS_E_BAD_PATH);
                }
                Ok(())
            }
            // v4: the attribute plane — every verb is frame-carrying
            // (GETATTR/XGET/XLIST: the reply destination; SETATTR/
            // SETTIME: the request record; XSET/XREMOVE: the name in
            // the request frame). XSET's offset word carries the flags
            // (the three the protocol speaks) and the value's length.
            FS_OP_GETATTR | FS_OP_SETATTR | FS_OP_SETTIME | FS_OP_XGET | FS_OP_XSET
                | FS_OP_XLIST | FS_OP_XREMOVE => {
                if self.frame_cap == VOID_CAP {
                    return Err(FS_E_BOUNDS);
                }
                if self.opcode == FS_OP_XSET {
                    if xattr_flags(self.offset) > FS_XATTR_REPLACE {
                        return Err(FS_E_BAD_PATH);
                    }
                    if xattr_value_len(self.offset) > FS_XATTR_MAX_VALUE {
                        return Err(FS_E_BOUNDS);
                    }
                }
                Ok(())
            }
            // v5: the event plane — WATCH is register-only (its mask
            // rides the offset word, the DUP shape); EVENTS carries
            // its reply's destination frame (STAT's own rule). An
            // unknown mask bit is a word-level shape failure, the
            // walk plane's fail-closed rule.
            FS_OP_WATCH => {
                if self.offset & !FS_EVT_MASK_ALL != 0 {
                    return Err(FS_E_BAD_PATH);
                }
                Ok(())
            }
            FS_OP_EVENTS | FS_OP_MOUNT | FS_OP_UMOUNT | FS_OP_LINK | FS_OP_LOCK => {
                if self.frame_cap == VOID_CAP {
                    return Err(FS_E_BOUNDS);
                }
                Ok(())
            }
            // v10: the search plane — the query rides caps[0] (the
            // reply frame is caps[1], a raw slot Request does not
            // model); the offset word is the limit|flags pair, and a
            // limit past the ceiling or an unknown flag bit is a
            // word-level shape failure (fail-closed).
            FS_OP_SEARCH => {
                if self.frame_cap == VOID_CAP {
                    return Err(FS_E_BOUNDS);
                }
                let (limit, names_only) = decode_search_arg(self.offset);
                if search_arg(limit, names_only).is_none()
                    || self.offset & !(FS_SEARCH_NAMES | 0xFFFF_FFFF) != 0
                {
                    return Err(FS_E_BAD_PATH);
                }
                Ok(())
            }
            // v2 register-plane ops, joined by v3's TRUNCATE (its new
            // size rides the offset word), DUP and FSYNC (register-only
            // by shape — no frame, no path).
            FS_OP_MEDIA_ARRIVE | FS_OP_MEDIA_REMOVE | FS_OP_MEDIA_EJECT
                | FS_OP_FORMAT | FS_OP_MEDIA_MOUNT | FS_OP_PARTITION
                | FS_OP_MEDIA_LIST | FS_OP_FSCK => Ok(()),
            // v14: the history plane. The frames that may be absent (KEEP's
            // label, RESTORE's other place) are the server's to look at.
            FS_OP_VERSIONS | FS_OP_TRASH if self.frame_cap == VOID_CAP => Err(FS_E_BOUNDS),
            FS_OP_HISTORY if self.offset > FS_HISTORY_INHERIT => Err(FS_E_BAD_PATH),
            FS_OP_VERSIONS | FS_OP_KEEP | FS_OP_DROP | FS_OP_TRASH | FS_OP_RESTORE | FS_OP_PURGE | FS_OP_HISTORY
                | FS_OP_REMOVE_TREE => Ok(()),
            FS_OP_CACHE_PAGE if decode_cache_page(self.offset).is_none() => Err(FS_E_BOUNDS),
            FS_OP_CLOSE | FS_OP_REMOVE | FS_OP_READ_WINDOW | FS_OP_IMAGE_WINDOW | FS_OP_CACHE_PAGE
                | FS_OP_CLONE_READ_SESSION | FS_OP_CLONE_SESSION | FS_OP_USER_SESSION | FS_OP_END_SESSION | FS_OP_SESSION_LIMITS | FS_OP_SESSION_USER | FS_OP_TRUNCATE | FS_OP_DUP
                | FS_OP_FSYNC | FS_OP_OFD_INIT | FS_OP_OFD_BEGIN | FS_OP_OFD_END | FS_OP_OFD_FLAGS | FS_OP_GIVE
                | FS_OP_LOCK_MOVE | FS_OP_LOCK_MOVE_PREPARE | FS_OP_LOCK_MOVE_COMMIT
                | FS_OP_SCOPE_READ | FS_OP_SCOPE_FULL | FS_OP_CONTENT => Ok(()),
            // The byte count is the server's check (the area's size).
            FS_OP_READ_DATA | FS_OP_WRITE_DATA | FS_OP_COPY => Ok(()),
            _ => Err(FS_E_BAD_OPCODE), // unreachable past known_opcode
        }
    }
}

/// One reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The echoed request tag.
    pub tag: u64,
    /// `FS_OK` or one of the `FS_E_*` codes.
    pub status: u64,
    /// `OPEN`: the session handle. `READ`/`WRITE`: the transferred byte
    /// count (`READ`: ≤ one page; `0` — the offset sits at/after EOF).
    /// `WALK`/`CREATE`: the new, born-open handle. `STAT`: the stat
    /// record bytes. `READDIR`: the page bytes. `READ_WINDOW`: the
    /// window's length (`0` — EOF). `BATCH`: the entries executed.
    pub result0: u64,
    /// `OPEN`: the file's size. `WALK`/`CREATE`: the packed qid
    /// ([`pack_qid`]). `READDIR`: the next cookie ([`FS_READDIR_END`]
    /// at the end). Else zero.
    pub result1: u64,
    /// `READ` in mode 1 and `READ_WINDOW` always: the zero-copy
    /// sub-window cap (else `VOID_CAP`).
    pub window_cap: u64,
}

impl Reply {
    /// A success reply (`window_cap` void — the frame was filled).
    pub const fn ok(tag: u64, result0: u64, result1: u64) -> Self {
        Self { tag, status: FS_OK, result0, result1, window_cap: VOID_CAP }
    }

    /// A failure reply (results void).
    pub const fn err(tag: u64, status: u64) -> Self {
        Self { tag, status, result0: 0, result1: 0, window_cap: VOID_CAP }
    }

    /// The `OPEN` success reply.
    pub const fn opened(tag: u64, handle: u64, size: u64) -> Self {
        Self::ok(tag, handle, size)
    }

    /// Encodes the reply into the return payload.
    pub fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]) {
        *data = [self.tag, self.status, self.result0, self.result1];
        *caps = [self.window_cap, VOID_CAP, VOID_CAP, VOID_CAP];
    }

    /// Decodes a reply.
    pub fn decode(data: &[u64; 4], caps: &[u64; 4]) -> Self {
        Self {
            tag: data[0],
            status: data[1],
            result0: data[2],
            result1: data[3],
            window_cap: match caps[0] {
                0 => VOID_CAP,
                cap => cap,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// v2: BATCH — the register-plane composite (one RTT for a set)
// ---------------------------------------------------------------------------

/// Words per BATCH entry: the 4 data + 4 cap slots of a mini-request.
pub const FS_BATCH_ENTRY_WORDS: usize = 8;
/// Bytes per BATCH entry.
pub const FS_BATCH_ENTRY_SIZE: usize = FS_BATCH_ENTRY_WORDS * 8;

/// The async flag (BATCH's data[2]). Send the batch as a notification
/// with a dedicated completion channel sender in caps[1]. Arm orphan
/// close on the channel and transfer its last sender so a refusal or
/// abandoned batch is observable as end of stream. Each completed entry
/// has the standard reply shape, including its optional capability.
pub const FS_BATCH_FLAG_ASYNC: u64 = 1 << 0;

/// Entries a frame of `coverage` bytes holds (the frame is the quantum
/// and there is no count word — coverage *is* the count).
pub fn batch_entries(coverage: u64) -> u64 {
    coverage / FS_BATCH_ENTRY_SIZE as u64
}

/// One BATCH entry — a register-plane mini-request. The words mean
/// what the opcode says (the same convention the top-level layout
/// follows): `OPEN` carries its inline path in the data words; `WALK`,
/// `CREATE` and `OPENAT` carry their inline name/path in the entry's
/// cap words (15 bytes + NUL, the [`encode_path`] shape — caps cannot
/// ride a frame, so those slots moonlight as data).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchOp {
    pub opcode: u64,
    pub tag: u64,
    /// `WALK`/`CREATE`/`CLOSE`/`REMOVE`/`READ_WINDOW`/`OPENAT`/`DUP`/
    /// `FSYNC`/`TRUNCATE`: the source handle (`OPENAT`: the dir
    /// handle). `OPEN`: zero.
    pub handle: u64,
    /// `CREATE`: the kind. `READ_WINDOW`: the offset. `TRUNCATE`:
    /// the new size. Else zero.
    pub arg: u64,
    /// `OPEN`: the inline path (data words). `WALK`/`CREATE`/`OPENAT`:
    /// the inline name/path (cap words). Else unused.
    pub name: [u64; 2],
}

impl BatchOp {
    /// Whether this op may ride a batch: the register-plane ops always;
    /// [`FS_OP_READ_WINDOW`] only async (its reply is a capability, and
    /// capabilities never ride frames — the completion endpoint is the
    /// only road home). The frame-carrying ops (READ/WRITE/STAT/
    /// READDIR/OPEN_BUF, and v3's RENAME/STATVFS whose words alone do
    /// not carry their payloads) refuse — the whole batch fails closed
    /// before any entry runs: a validation failure, not a per-entry
    /// runtime one. v3 joins the register plane: OPENAT (its relative
    /// path rides the entry's cap words, the WALK/CREATE trick), DUP,
    /// FSYNC, and TRUNCATE (the new size rides the `arg` word) — an
    /// OPENAT whose path needs a frame is a frame op and stays out,
    /// but the batch entry never carries frames anyway.
    pub fn batchable(&self, async_mode: bool) -> bool {
        match self.opcode {
            FS_OP_OPEN | FS_OP_WALK | FS_OP_CLOSE | FS_OP_CREATE | FS_OP_REMOVE
                | FS_OP_OPENAT | FS_OP_DUP | FS_OP_FSYNC | FS_OP_TRUNCATE => true,
            FS_OP_READ_WINDOW => async_mode,
            _ => false,
        }
    }

    /// Encodes into the entry's eight words.
    pub fn encode(&self, words: &mut [u64; FS_BATCH_ENTRY_WORDS]) {
        let (mut w2, mut w3) = (self.handle, self.arg);
        let (mut w4, mut w5) = (0u64, 0u64);
        match self.opcode {
            FS_OP_OPEN => {
                w2 = self.name[0];
                w3 = self.name[1];
            }
            FS_OP_WALK | FS_OP_CREATE | FS_OP_OPENAT => {
                w4 = self.name[0];
                w5 = self.name[1];
            }
            _ => {}
        }
        *words = [self.opcode, self.tag, w2, w3, w4, w5, 0, 0];
    }

    /// Decodes the entry's eight words.
    pub fn decode(words: &[u64; FS_BATCH_ENTRY_WORDS]) -> Self {
        let (opcode, tag, a, b) = (words[0], words[1], words[2], words[3]);
        let (name, handle, arg) = match opcode {
            FS_OP_OPEN => ([a, b], 0, 0),
            FS_OP_WALK | FS_OP_OPENAT => ([words[4], words[5]], a, 0),
            FS_OP_CREATE => ([words[4], words[5]], a, b),
            _ => ([0, 0], a, b),
        };
        Self { opcode, tag, handle, arg, name }
    }

    /// The entry's inline path/name as `&str` over `buf` (the two
    /// words, NUL-terminated). `None` — absent or malformed.
    pub fn name_str<'a>(&self, buf: &'a mut [u8; 16]) -> Option<&'a str> {
        decode_path(self.name[0], self.name[1], buf)
    }

    /// Builds an entry from an inline path/name (`None` — too long
    /// for the two words; a standalone WALK/CREATE frame carries the
    /// 255-byte names instead).
    pub fn with_name(opcode: u64, tag: u64, handle: u64, arg: u64, name: &str) -> Option<Self> {
        let path = encode_path(name)?;
        Some(Self { opcode, tag, handle, arg, name: path })
    }
}

/// Reads entry `index` of a batch frame as eight words (`None` — out
/// of the frame's bounds).
pub fn batch_read_entry(frame: &[u8], index: usize) -> Option<[u64; FS_BATCH_ENTRY_WORDS]> {
    let base = index.checked_mul(FS_BATCH_ENTRY_SIZE)?;
    let end = base.checked_add(FS_BATCH_ENTRY_SIZE)?;
    if end > frame.len() {
        return None;
    }
    let mut words = [0u64; FS_BATCH_ENTRY_WORDS];
    for (i, w) in words.iter_mut().enumerate() {
        let off = base + i * 8;
        *w = u64::from_le_bytes(frame[off..off + 8].try_into().ok()?);
    }
    Some(words)
}

/// Writes entry `index` of a batch frame (false — out of bounds; the
/// entry loop fails the request closed rather than panicking).
pub fn batch_write_entry(frame: &mut [u8], index: usize, words: &[u64; FS_BATCH_ENTRY_WORDS]) -> bool {
    let Some(base) = index.checked_mul(FS_BATCH_ENTRY_SIZE) else { return false };
    let Some(end) = base.checked_add(FS_BATCH_ENTRY_SIZE) else { return false };
    if end > frame.len() {
        return false;
    }
    for (i, w) in words.iter().enumerate() {
        frame[base + i * 8..base + i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    true
}

/// Writes a reply over entry `index`: the standard reply shape
/// (`[tag, status, result0, result1]` + void cap words — caps never
/// ride frames). The tag survives in place; that is the client's
/// correlation.
pub fn batch_write_reply(frame: &mut [u8], index: usize, reply: &Reply) -> bool {
    let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
    reply.encode(&mut data, &mut caps);
    let mut words = [0u64; FS_BATCH_ENTRY_WORDS];
    words[..4].copy_from_slice(&data);
    words[4..].copy_from_slice(&caps);
    batch_write_entry(frame, index, &words)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_utilities_media_badge_reaches_only_its_own_words() {
        let brand = FS_MEDIA_USER_TAG << 48 | 0x1234;
        assert!(is_media_user_brand(brand));
        assert!(!is_media_user_brand(FS_MEDIA_BRAND));
        assert!(!is_media_user_brand(0x1234));
        for op in [FS_OP_MEDIA_LIST, FS_OP_FSCK, FS_OP_FORMAT] {
            assert!(media_user_may(op) && is_media_opcode(op));
        }
        for op in [FS_OP_MEDIA_ARRIVE, FS_OP_MEDIA_REMOVE, FS_OP_PARTITION, FS_OP_MEDIA_EJECT, FS_OP_MEDIA_MOUNT] {
            assert!(!media_user_may(op) && is_media_opcode(op));
        }
        // The new words pass the request check like their siblings.
        let list = Request { opcode: FS_OP_MEDIA_LIST, tag: 1, handle: 0, offset: 0, path: [0, 0], frame_cap: 9 };
        assert!(list.known_opcode() && list.validate().is_ok());
        assert_eq!(FS_OP_MEDIA_LIST, 196);
        assert_eq!(FS_OP_FSCK, 198);
    }

    extern crate std;

    use super::*;
    use std::format;

    #[test]
    fn request_round_trips_through_the_invocation_payload() {
        let req = Request {
            opcode: FS_OP_READ,
            tag: 0xDEAD,
            handle: 7,
            offset: 0x2000,
            path: [0, 0],
            frame_cap: 42,
        };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(data, [FS_OP_READ, 0xDEAD, 7, 0x2000]);
        assert_eq!(caps[0], 42);
        assert_eq!(Request::decode(&data, &caps), req);
    }

    #[test]
    fn open_carries_the_inline_path() {
        let req = Request {
            opcode: FS_OP_OPEN,
            tag: 1,
            handle: 0,
            offset: 0,
            path: encode_path("/drv/xhci.elf").unwrap(),
            frame_cap: VOID_CAP,
        };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(data[0], FS_OP_OPEN);
        let mut buf = [0u8; 16];
        assert_eq!(
            decode_path(data[2], data[3], &mut buf).unwrap(),
            "/drv/xhci.elf",
            "the path survives the register round trip"
        );
        assert_eq!(Request::decode(&data, &caps), req);
    }

    #[test]
    fn paths_refuse_or_pad_honestly() {
        // 15 bytes + NUL: exactly the two slots.
        assert!(encode_path("/drv/virtio.elf").is_some());
        // 16 bytes: no room for the NUL inline.
        assert!(encode_path("/drv/virtio-blk.elf").is_none());
        // A path missing its NUL refuses to decode (malformed request):
        // both slots fully non-zero — no terminator anywhere.
        let mut buf = [0u8; 16];
        let no_nul = u64::from_le_bytes(*b"abcdefgh");
        assert!(decode_path(no_nul, u64::MAX, &mut buf).is_none(), "no NUL in 16 bytes");
        // Non-UTF8 bytes refuse too.
        let bad = u64::from_le_bytes([0xFF, 0, 0, 0, 0, 0, 0, 0]);
        assert!(decode_path(bad, 0, &mut buf).is_none());
    }

    #[test]
    fn validation_rejects_what_the_words_alone_decide() {
        // Unknown opcode.
        assert_eq!(
            Request { opcode: 99, tag: 0, handle: 0, offset: 0, path: [0, 0], frame_cap: 1 }.validate(),
            Err(FS_E_BAD_OPCODE)
        );
        // A frame-carrying op without a frame.
        assert_eq!(
            Request { opcode: FS_OP_READ, tag: 0, handle: 1, offset: 0, path: [0, 0], frame_cap: VOID_CAP }
                .validate(),
            Err(FS_E_BOUNDS)
        );
        // An unterminated inline path.
        assert_eq!(
            Request {
                opcode: FS_OP_OPEN,
                tag: 0,
                handle: 0,
                offset: 0,
                path: [u64::from_le_bytes(*b"abcdefgh"), u64::MAX],
                frame_cap: VOID_CAP
            }
            .validate(),
            Err(FS_E_NAME_TOO_LONG)
        );
        // A well-formed open.
        assert_eq!(
            Request {
                opcode: FS_OP_OPEN,
                tag: 0,
                handle: 0,
                offset: 0,
                path: encode_path("/drv").unwrap(),
                frame_cap: VOID_CAP
            }
            .validate(),
            Ok(())
        );
    }

    #[test]
    fn reply_encodes_and_decodes() {
        let reply = Reply::opened(0xAB, 7, 0x3000);
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        reply.encode(&mut data, &mut caps);
        assert_eq!(data, [0xAB, FS_OK, 7, 0x3000]);
        assert_eq!(caps[0], VOID_CAP);
        assert_eq!(Reply::decode(&data, &caps), reply);

        // The mode-1 zero-copy shape: the window cap rides in caps[0].
        let zero = Reply { window_cap: 9, ..Reply::ok(1, 0x1000, 0) };
        zero.encode(&mut data, &mut caps);
        assert_eq!(caps[0], 9);
        assert_eq!(Reply::decode(&data, &caps), zero);

        let err = Reply::err(1, FS_E_IO);
        err.encode(&mut data, &mut caps);
        assert_eq!(Reply::decode(&data, &caps).status, FS_E_IO);
        assert_eq!(format!("{}", err.status), "6", "the stable code is the payload, not a name");
    }

    #[test]
    fn status_codes_are_stable() {
        assert_eq!(FS_OK, 0);
        assert_eq!(FS_E_BAD_OPCODE, 1);
        assert_eq!(FS_E_NOT_FOUND, 2);
        assert_eq!(FS_E_BAD_HANDLE, 3);
        assert_eq!(FS_E_BOUNDS, 4);
        assert_eq!(FS_E_READ_ONLY, 5);
        assert_eq!(FS_E_IO, 6);
        assert_eq!(FS_E_NAME_TOO_LONG, 7);
        // v2 only appended.
        assert_eq!(FS_E_EXISTS, 8);
        assert_eq!(FS_E_NOT_DIR, 9);
        assert_eq!(FS_E_NOT_FILE, 10);
        assert_eq!(FS_E_DIR_NOT_EMPTY, 11);
        assert_eq!(FS_E_BAD_PATH, 12);
        assert_eq!(FS_E_PERM, 13);
        // v3 only appended.
        assert_eq!(FS_E_UNSUPPORTED, 14);
        // The disk era's honesty row appends again, same rule.
        assert_eq!(FS_E_NOSPC, 15);
        assert_eq!(FS_E_BUSY, 16);
        // v4 (the attribute plane) appends at 17.
        assert_eq!(FS_E_NOATTR, 17);
    }

    #[test]
    fn version_is_five_and_the_rows_only_grew() {
        // v2 was additive over v1; v3 is additive over v2; v4 over v3;
        // v5 over v4: opcodes 1–5 and statuses 1–7 are the v1 bytes
        // frozen, 6–12 and 8–13 the v2 bytes frozen, 150+ the v3/v4
        // planes, 176+ the v5 plane — a v4-only server answers 176+
        // with FS_E_BAD_OPCODE, which is the whole negotiation there
        // ever was. v7 (the handle budget) adds statuses 18-19 and
        // opcode 194. v9 adds status 20 (E_XDEV — LINK across volumes).
        // v10 adds APPEND (25) and the search plane (SEARCH 200).
        // v11 adds SESSION_USER (195).
        // v12 adds the advisory locks (LOCK 206, LOCK_MOVE 207,
        // statuses 21-22).
        // v13 adds the scoped clones (SCOPE_READ 210, SCOPE_FULL 211), v14
        // the history plane, v15 the locks of one handle, v16 the installer's
        // plane, v17 the names of contents.
        assert_eq!((FS_VERSION, FS_OP_SESSION_USER, FS_OP_CONTENT), (17, 195, 27));
        assert_eq!((FS_OP_SCOPE_READ, FS_OP_SCOPE_FULL), (210, 211));
        assert_eq!((FS_OP_LOCK, FS_OP_LOCK_MOVE, FS_E_LOCKED, FS_E_NOLCK), (206, 207, 21, 22));
        let rec = LockRec { cmd: 1, kind: 1, owner_kind: 0, start: 5, end: u64::MAX, pid: 9 };
        let mut b = [0u8; FS_LOCK_REC_FIXED];
        assert_eq!(rec.encode_into(&mut b), Some(FS_LOCK_REC_FIXED));
        assert_eq!(LockRec::decode(&b), Some(rec));
        assert_eq!((FS_E_HANDLES, FS_E_NFILE, FS_OP_SESSION_LIMITS), (18, 19, 194));
        assert_eq!(FS_E_XDEV, 20);
        assert_eq!((FS_OP_APPEND, FS_OP_APPEND_BUF, FS_OP_SEARCH), (25, 26, 200));
        assert_eq!(
            (FS_OP_OPEN, FS_OP_READ, FS_OP_WRITE, FS_OP_CLOSE, FS_OP_OPEN_BUF),
            (1, 2, 3, 4, 5)
        );
        assert_eq!(
            (
                FS_OP_WALK,
                FS_OP_STAT,
                FS_OP_READDIR,
                FS_OP_CREATE,
                FS_OP_REMOVE,
                FS_OP_READ_WINDOW,
                FS_OP_BATCH
            ),
            (6, 7, 8, 9, 10, 11, 12)
        );
        // v3: the POSIX row, pinned byte-for-byte (the 150 base leaves
        // the 13..=149 gap as additive reserve — documented, not magic).
        assert_eq!(
            (
                FS_OP_OPENAT,
                FS_OP_RENAME,
                FS_OP_TRUNCATE,
                FS_OP_DUP,
                FS_OP_FSYNC,
                FS_OP_STATVFS
            ),
            (150, 152, 154, 156, 158, 160)
        );
        // v4: the attribute plane's seven verbs, pinned the same way
        // (the even-word discipline the 150-block grew with).
        assert_eq!(
            (
                FS_OP_GETATTR,
                FS_OP_SETATTR,
                FS_OP_SETTIME,
                FS_OP_XGET,
                FS_OP_XSET,
                FS_OP_XLIST,
                FS_OP_XREMOVE
            ),
            (162, 164, 166, 168, 170, 172, 174)
        );
        // v5: the event plane's two verbs, pinned the same way (the
        // even-word discipline).
        assert_eq!((FS_OP_WATCH, FS_OP_EVENTS), (176, 178));
        // musl's UTIME_OMIT, verbatim on the wire.
        assert_eq!(FS_UTIME_OMIT, (1 << 30) - 2);
    }

    #[test]
    fn the_search_rows_round_trip() {
        let row = SearchRow {
            score: 24,
            kind: FS_KIND_FILE,
            size: 4096,
            mtime_ms: 1_764_000_000_000,
            path: "docs/readme.txt",
        };
        let mut buf = [0u8; 64];
        let n = row.encode_into(&mut buf).expect("fits");
        assert_eq!(n, SearchRow::HEAD + "docs/readme.txt".len());
        let (back, used) = SearchRow::decode(&buf[..n]).expect("decodes");
        assert_eq!((back, used), (row, n));

        // Аbsolute paths are not the wire's shape (the caller stitches
        // its own root); a short buffer is an honest refusal.
        let abs = SearchRow { path: "/etc", ..row };
        assert!(abs.encode_into(&mut buf).is_none());
        assert!(row.encode_into(&mut [0u8; 8]).is_none());
        // Fail-closed: a set reserved byte or a lying length refuses.
        let mut bad = [0u8; 64];
        row.encode_into(&mut bad).unwrap();
        bad[5] = 1;
        assert!(SearchRow::decode(&bad).is_none());
        bad[5] = 0;
        bad[6] = 0xFF;
        bad[7] = 0xFF;
        assert!(SearchRow::decode(&bad).is_none());
    }

    #[test]
    fn the_search_words_validate() {
        // The limit|flags pair: honest packing, ceiling refusal.
        assert_eq!(search_arg(0, false), Some(0));
        assert_eq!(search_arg(16, true), Some(16 | FS_SEARCH_NAMES));
        assert_eq!(decode_search_arg(16 | FS_SEARCH_NAMES), (16, true));
        assert_eq!(search_arg(FS_SEARCH_LIMIT_MAX, false), Some(FS_SEARCH_LIMIT_MAX));
        assert_eq!(search_arg(FS_SEARCH_LIMIT_MAX + 1, false), None);

        let shape = |opcode: u64, handle: u64, offset: u64, frame: u64| {
            let mut caps = [frame, VOID_CAP, VOID_CAP, VOID_CAP];
            Request::decode(&[opcode, 1, handle, offset], &caps).validate()
        };
        let frame = 0x10;
        assert_eq!(shape(FS_OP_SEARCH, 0, 8, frame), Ok(()));
        assert_eq!(shape(FS_OP_SEARCH, 0, 8 | FS_SEARCH_NAMES, frame), Ok(()));
        assert_eq!(shape(FS_OP_SEARCH, 0, 8, VOID_CAP), Err(FS_E_BOUNDS));
        assert_eq!(shape(FS_OP_SEARCH, 0, 65, frame), Err(FS_E_BAD_PATH));
        assert_eq!(shape(FS_OP_SEARCH, 0, 8 | 1 << 33, frame), Err(FS_E_BAD_PATH));
        // APPEND: WRITE's own frame rule.
        assert_eq!(shape(FS_OP_APPEND, 3, 0, frame), Ok(()));
        assert_eq!(shape(FS_OP_APPEND, 3, 0, VOID_CAP), Err(FS_E_BOUNDS));
    }

    #[test]
    fn the_attribute_rows_round_trip() {
        let row = AttrRow {
            mode: 0o100644,
            uid: 1000,
            gid: 1000,
            nlink: 2,
            atime_sec: 1_700_000_000,
            atime_nsec: 5,
            mtime_sec: 1_700_000_001,
            mtime_nsec: 6,
            ctime_sec: 1_700_000_002,
            ctime_nsec: 7,
            size: 0x1234,
            ino: 9,
        };
        let mut buf = [0u8; FS_ATTR_ROW_FIXED];
        assert_eq!(row.encode_into(&mut buf), Some(FS_ATTR_ROW_FIXED));
        let (back, used) = AttrRow::decode(&buf).unwrap();
        assert_eq!(back, row);
        assert_eq!(used, 96);
        // Short input refuses.
        assert!(AttrRow::decode(&buf[..95]).is_none());
    }

    #[test]
    fn the_set_records_round_trip_and_refuse_lies() {
        // The unset sentinel rides as u64::MAX per field.
        let set = AttrSet { mode: Some(0o644), uid: None, gid: Some(7) };
        let mut buf = [0u8; FS_ATTR_SET_FIXED];
        set.encode_into(&mut buf).unwrap();
        assert_eq!(AttrSet::decode(&buf).unwrap(), set);
        assert_eq!(buf, {
            let mut b = [0u8; 24];
            b[..8].copy_from_slice(&0o644u64.to_le_bytes());
            b[8..16].copy_from_slice(&FS_ATTR_UNSET.to_le_bytes());
            b[16..].copy_from_slice(&7u64.to_le_bytes());
            b
        });
        // A mode word carrying the kind half is a malformed record —
        // the permission half is the only settable shape.
        let mut bad = [0u8; 24];
        bad[..8].copy_from_slice(&(0o100644u64).to_le_bytes());
        assert!(AttrSet::decode(&bad).is_none(), "kind bits are not settable");
        // The times: the omit sentinel survives, an out-of-range nsec
        // refuses.
        let ts = TimeSet {
            atime_sec: 1,
            atime_nsec: FS_UTIME_OMIT,
            mtime_sec: 2,
            mtime_nsec: 3,
        };
        let mut tbuf = [0u8; FS_TIME_SET_FIXED];
        ts.encode_into(&mut tbuf).unwrap();
        assert_eq!(TimeSet::decode(&tbuf).unwrap(), ts);
        let mut lying = tbuf;
        lying[12..20].copy_from_slice(&1_000_000_001u64.to_le_bytes());
        assert!(TimeSet::decode(&lying).is_none(), "nsec past a second is a lie");
    }

    #[test]
    fn the_history_ops_are_file_words_with_their_shapes() {
        let request = |opcode, offset, frame_cap| Request { opcode, tag: 0, handle: 1, offset, path: [0, 0], frame_cap };
        let ask = |opcode, offset, frame_cap| request(opcode, offset, frame_cap).validate();
        for op in FS_OP_VERSIONS..=FS_OP_REMOVE_TREE {
            assert!(request(op, 0, 1).known_opcode() && is_history_opcode(op) && !is_media_opcode(op), "{op}");
            assert_eq!(ask(op, 0, 1), Ok(()), "{op}");
            let listed = matches!(op, FS_OP_VERSIONS | FS_OP_TRASH);
            assert_eq!(ask(op, 0, VOID_CAP), if listed { Err(FS_E_BOUNDS) } else { Ok(()) }, "{op}");
        }
        for op in [FS_OP_VERSIONS - 1, FS_OP_REMOVE_TREE + 1] {
            assert!(!is_history_opcode(op), "{op}");
        }
        assert_eq!(ask(FS_OP_HISTORY, FS_HISTORY_INHERIT, VOID_CAP), Ok(()));
        assert_eq!(ask(FS_OP_HISTORY, FS_HISTORY_INHERIT + 1, VOID_CAP), Err(FS_E_BAD_PATH));
        // The clone's bits do not run into each other.
        let bits = [FS_CLONE_POSIX, FS_CLONE_HANDLES, FS_CLONE_HISTORY, FS_CLONE_PURGE];
        assert_eq!(bits.iter().fold(0, |all, bit| all ^ bit).count_ones(), 4);
    }

    #[test]
    fn the_attribute_ops_validate_their_words() {
        // Every verb demands its frame (the reply destination or the
        // request record — one frame, both directions, the READ
        // discipline).
        for op in [FS_OP_GETATTR, FS_OP_XGET, FS_OP_XLIST, FS_OP_SETATTR, FS_OP_XREMOVE] {
            assert_eq!(
                Request { opcode: op, tag: 0, handle: 1, offset: 0, path: [0, 0], frame_cap: VOID_CAP }
                    .validate(),
                Err(FS_E_BOUNDS),
                "op {op} demands its frame"
            );
            assert_eq!(
                Request { opcode: op, tag: 0, handle: 1, offset: 0, path: [0, 0], frame_cap: 1 }
                    .validate(),
                Ok(())
            );
        }
        // XSET's offset word: the three flags the protocol speaks,
        // nothing beyond, and a value length within one frame.
        for flags in [FS_XATTR_NONE, FS_XATTR_CREATE, FS_XATTR_REPLACE] {
            assert_eq!(
                Request {
                    opcode: FS_OP_XSET, tag: 0, handle: 1,
                    offset: xattr_offset(flags, 12), path: [0, 0], frame_cap: 1
                }
                .validate(),
                Ok(())
            );
        }
        assert_eq!(
            Request {
                opcode: FS_OP_XSET, tag: 0, handle: 1,
                offset: xattr_offset(3, 0), path: [0, 0], frame_cap: 1
            }
            .validate(),
            Err(FS_E_BAD_PATH),
            "a flags word past REPLACE is reserved bits"
        );
        assert_eq!(
            Request {
                opcode: FS_OP_XSET, tag: 0, handle: 1,
                offset: xattr_offset(0, FS_XATTR_MAX_VALUE + 1), path: [0, 0], frame_cap: 1
            }
            .validate(),
            Err(FS_E_BOUNDS),
            "a value past one frame is the bounds word"
        );
    }

    #[test]
    fn qid_round_trips_and_refuses_overflow() {
        let v = 0x0102_0304_0506_07u64; // fits the 56-bit half
        let q = pack_qid(FS_KIND_DIR, v).unwrap();
        assert_eq!(q, (v << 8) | FS_KIND_DIR as u64);
        assert_eq!(unpack_qid(q), (FS_KIND_DIR, v));
        assert_eq!(unpack_qid(pack_qid(FS_KIND_FILE, 0).unwrap()), (FS_KIND_FILE, 0));
        // A version beyond the 56-bit half refuses.
        assert!(pack_qid(FS_KIND_FILE, FS_QID_VERSION_MASK + 1).is_none());
        // Kinds outside the protocol's three refuse (v3 grew the two to
        // three: the symlink rides the same byte).
        assert!(pack_qid(3, 0).is_none());
        assert_eq!(unpack_qid(pack_qid(FS_KIND_SYMLINK, 4).unwrap()), (FS_KIND_SYMLINK, 4));
    }

    #[test]
    fn v3_validation_follows_the_frame_rules() {
        // The v3 frame-carrying ops refuse without their frame (OPENAT's
        // path, RENAME's two names, STATVFS's reply destination).
        for op in [FS_OP_OPENAT, FS_OP_RENAME, FS_OP_STATVFS] {
            let req = Request {
                opcode: op,
                tag: 0,
                handle: 1,
                offset: 0,
                path: [0, 0],
                frame_cap: VOID_CAP,
            };
            assert_eq!(req.validate(), Err(FS_E_BOUNDS));
            let framed = Request { frame_cap: 3, ..req };
            assert_eq!(framed.validate(), Ok(()));
        }
        // The v3 register-plane ops need none: TRUNCATE's new size and
        // RENAME's new parent ride the offset word, DUP/FSYNC ride bare.
        for op in [FS_OP_TRUNCATE, FS_OP_DUP, FS_OP_FSYNC] {
            let req = Request {
                opcode: op,
                tag: 0,
                handle: 1,
                offset: 0,
                path: [0, 0],
                frame_cap: VOID_CAP,
            };
            assert_eq!(req.validate(), Ok(()));
        }
        // CREATE grew the third kind: symlink passes the word check
        // (the backing's own refusal — UNSUPPORTED on ConstFs — is a
        // runtime word, not a malformed one), 3 and up still refuse.
        let link = Request {
            opcode: FS_OP_CREATE,
            tag: 0,
            handle: 1,
            offset: FS_KIND_SYMLINK as u64,
            path: [0, 0],
            frame_cap: 3,
        };
        assert_eq!(link.validate(), Ok(()));
        let bad_kind = Request { offset: 3, ..link };
        assert_eq!(bad_kind.validate(), Err(FS_E_BAD_PATH));
        // The garbage opcode still refuses.
        assert_eq!(
            Request { opcode: 149, tag: 0, handle: 0, offset: 0, path: [0, 0], frame_cap: 1 }
                .validate(),
            Err(FS_E_BAD_OPCODE)
        );
    }

    #[test]
    fn v3_requests_round_trip_through_the_invocation_payload() {
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);

        // OPENAT: the dir handle in data[2], the path rides the frame.
        let openat = Request {
            opcode: FS_OP_OPENAT,
            tag: 7,
            handle: 5,
            offset: 0,
            path: [0, 0],
            frame_cap: 0x42,
        };
        openat.encode(&mut data, &mut caps);
        assert_eq!(data, [FS_OP_OPENAT, 7, 5, 0]);
        assert_eq!(caps[0], 0x42);
        assert_eq!(Request::decode(&data, &caps), openat);

        // RENAME: the new parent rides the offset word.
        let rename = Request {
            opcode: FS_OP_RENAME,
            tag: 8,
            handle: 3,
            offset: 9,
            path: [0, 0],
            frame_cap: 0x43,
        };
        rename.encode(&mut data, &mut caps);
        assert_eq!(data, [FS_OP_RENAME, 8, 3, 9]);
        assert_eq!(Request::decode(&data, &caps), rename);

        // TRUNCATE: the new size rides the offset word, no frame.
        let trunc = Request {
            opcode: FS_OP_TRUNCATE,
            tag: 9,
            handle: 3,
            offset: 4096,
            path: [0, 0],
            frame_cap: VOID_CAP,
        };
        trunc.encode(&mut data, &mut caps);
        assert_eq!(data, [FS_OP_TRUNCATE, 9, 3, 4096]);
        assert_eq!(caps[0], VOID_CAP);
        assert_eq!(Request::decode(&data, &caps), trunc);

        // DUP and FSYNC: bare register shapes.
        for (op, tag) in [(FS_OP_DUP, 10), (FS_OP_FSYNC, 11)] {
            let req = Request { opcode: op, tag, handle: 4, offset: 0, path: [0, 0], frame_cap: VOID_CAP };
            req.encode(&mut data, &mut caps);
            assert_eq!(data, [op, tag, 4, 0]);
            assert_eq!(Request::decode(&data, &caps), req);
        }
    }

    #[test]
    fn statvfs_record_round_trips_fixed() {
        assert_eq!(FS_STATVFS_FIXED, 40);
        assert_eq!(StatVfs::encoded_len(), 40);
        let sv = StatVfs {
            block_size: 4096,
            blocks_total: 128,
            blocks_free: 64,
            nodes_total: 16,
            nodes_free: 8,
        };
        let mut buf = [0xAAu8; 64];
        let n = sv.encode_into(&mut buf).unwrap();
        assert_eq!(n, 40);
        // Little-endian, field order pinned.
        assert_eq!(&buf[..8], &4096u64.to_le_bytes());
        let (back, total) = StatVfs::decode(&buf).unwrap();
        assert_eq!(back, sv);
        assert_eq!(total, 40);
        // The tail past the record is the frame's to waste.
        let (back, total) = StatVfs::decode(&buf[..48]).unwrap();
        assert_eq!(back, sv);
        assert_eq!(total, 40);
        // Short input refuses (a partial record is a bounds failure).
        assert!(StatVfs::decode(&buf[..39]).is_none());
        let mut small = [0u8; 32];
        assert!(sv.encode_into(&mut small).is_none());
    }

    #[test]
    fn two_names_serve_rename_and_symlink_create() {
        let mut buf = [0u8; 256];
        // RENAME's frame: old NUL new NUL.
        let n = encode_name("old.txt", &mut buf).unwrap();
        let mut rest = [0u8; 256];
        let m = encode_name("new.txt", &mut rest).unwrap();
        buf[n..n + m].copy_from_slice(&rest[..m]);
        assert_eq!(decode_two_names(&buf).unwrap(), ("old.txt", "new.txt"));
        // The frame's tail past the second NUL is the frame's to waste.
        buf[n + m] = 0xAA;
        buf[n + m + 1] = 0xBB;
        assert_eq!(decode_two_names(&buf).unwrap(), ("old.txt", "new.txt"));
        // A symlink CREATE's frame: name NUL target NUL.
        let mut frame = [0u8; 256];
        let a = encode_name("link", &mut frame).unwrap();
        let b = encode_name("target.txt", &mut rest).unwrap();
        frame[a..a + b].copy_from_slice(&rest[..b]);
        assert_eq!(decode_two_names(&frame).unwrap(), ("link", "target.txt"));
        // A missing second name refuses.
        let n = encode_name("only", &mut frame).unwrap();
        assert!(decode_two_names(&frame[..n]).is_none());
        // An illegal second name refuses (dot components are the walk
        // plane's refusal, even mid-frame).
        let n = encode_name("link", &mut frame).unwrap();
        frame[n] = b'.';
        frame[n + 1] = b'.';
        frame[n + 2] = 0;
        assert!(decode_two_names(&frame[..n + 3]).is_none());
        // The first name must still be a single component (a path shape
        // rides OPENAT's frame, never this one).
        let mut path_frame = [0u8; 256];
        path_frame[..8].copy_from_slice(b"a/b\0cde\0");
        assert!(decode_two_names(&path_frame).is_none());
    }

    #[test]
    fn symlink_kind_rides_stat_and_name_frames() {
        let st = Stat {
            kind: FS_KIND_SYMLINK,
            version: 2,
            ident: [9u8; FS_IDENT_SIZE],
            size: 11,
            mtime_ms: 0,
            name: "link",
        };
        let mut buf = [0u8; 320];
        let n = st.encode_into(&mut buf).unwrap();
        let (back, _) = Stat::decode(&buf[..n]).unwrap();
        assert_eq!(back, st, "the third kind survives the record round trip");
        // A kind outside the three still refuses.
        let bad = Stat { kind: 7, ..st };
        assert!(bad.encode_into(&mut buf).is_none());
        buf[0] = 7;
        assert!(Stat::decode(&buf[..n]).is_none());
        assert!(valid_kind(FS_KIND_SYMLINK));
        assert!(!valid_kind(3));
    }

    #[test]
    fn v3_batch_ops_ride_the_register_plane() {
        // OPENAT: the dir handle in the data word, the relative path in
        // the cap words (the WALK trick — caps cannot ride frames).
        let openat = BatchOp::with_name(FS_OP_OPENAT, 21, 4, 0, "sub/f.txt").unwrap();
        let dup = BatchOp { opcode: FS_OP_DUP, tag: 22, handle: 4, arg: 0, name: [0; 2] };
        let fsync = BatchOp { opcode: FS_OP_FSYNC, tag: 23, handle: 4, arg: 0, name: [0; 2] };
        // TRUNCATE: the new size rides the arg word.
        let trunc = BatchOp { opcode: FS_OP_TRUNCATE, tag: 24, handle: 4, arg: 4096, name: [0; 2] };
        for op in [&openat, &dup, &fsync, &trunc] {
            let mut words = [0u64; FS_BATCH_ENTRY_WORDS];
            op.encode(&mut words);
            assert_eq!(&BatchOp::decode(&words), op);
        }
        let mut words = [0u64; FS_BATCH_ENTRY_WORDS];
        trunc.encode(&mut words);
        assert_eq!(words[3], 4096, "the new size rides the arg word");
        openat.encode(&mut words);
        assert_eq!(words[2], 4, "the dir handle rides the data word");
        let mut buf = [0u8; 16];
        assert_eq!(openat.name_str(&mut buf).unwrap(), "sub/f.txt");

        // Batchability: the v3 register ops ride; the frame ops stay out.
        assert!(openat.batchable(false) && dup.batchable(false));
        assert!(fsync.batchable(false) && trunc.batchable(false));
        let rename = BatchOp { opcode: FS_OP_RENAME, tag: 1, handle: 1, arg: 2, name: [0; 2] };
        let statvfs = BatchOp { opcode: FS_OP_STATVFS, tag: 1, handle: 1, arg: 0, name: [0; 2] };
        assert!(!rename.batchable(false), "RENAME's two names ride a frame");
        assert!(!statvfs.batchable(false), "STATVFS's record rides a frame");
    }

    #[test]
    fn stat_round_trips_with_the_name() {
        let ident = [7u8; FS_IDENT_SIZE];
        let st = Stat {
            kind: FS_KIND_DIR,
            version: 9,
            ident,
            size: 4,
            mtime_ms: 0x1000,
            name: "xhci.elf",
        };
        let mut buf = [0u8; 320];
        let n = st.encode_into(&mut buf).unwrap();
        assert_eq!(n, Stat::encoded_len("xhci.elf".len()));
        assert_eq!(n, 80); // 64 fixed + 9 (name + NUL) padded to 16
        let (back, total) = Stat::decode(&buf[..n]).unwrap();
        assert_eq!(back, st);
        assert_eq!(total, n);
        // The root's name rides too.
        let root = Stat {
            kind: FS_KIND_DIR,
            version: 0,
            ident: [0; FS_IDENT_SIZE],
            size: 0,
            mtime_ms: 0,
            name: "/",
        };
        let n = root.encode_into(&mut buf).unwrap();
        let (back, _) = Stat::decode(&buf[..n]).unwrap();
        assert_eq!(back.name, "/");
    }

    #[test]
    fn stat_refuses_what_does_not_decode() {
        let st = Stat {
            kind: FS_KIND_FILE,
            version: 1,
            ident: [0; FS_IDENT_SIZE],
            size: 0,
            mtime_ms: 0,
            name: "f",
        };
        // A buffer that cannot hold the padded record.
        let mut small = [0u8; 70];
        assert!(st.encode_into(&mut small).is_none());
        // A kind outside the protocol's two.
        let bad = Stat { kind: 7, ..st };
        let mut buf = [0u8; 320];
        assert!(bad.encode_into(&mut buf).is_none());
        // Truncated input.
        assert!(Stat::decode(&[0u8; 63]).is_none());
        // Nonzero tail pad.
        let n = st.encode_into(&mut buf).unwrap();
        buf[n - 1] = 1;
        assert!(Stat::decode(&buf[..n]).is_none());
        // Nonzero head pad.
        let n = st.encode_into(&mut buf).unwrap();
        buf[3] = 1;
        assert!(Stat::decode(&buf[..n]).is_none());
        // A missing NUL within 255 bytes of name.
        st.encode_into(&mut buf).unwrap();
        for b in buf[64..320].iter_mut() {
            *b = 1;
        }
        assert!(Stat::decode(&buf).is_none());
        // Non-UTF8 name.
        let n = st.encode_into(&mut buf).unwrap();
        buf[64] = 0xFF;
        assert!(Stat::decode(&buf[..n]).is_none());
        // An empty name refuses (the root's name is "/").
        let empty = Stat { name: "", ..st };
        assert!(empty.encode_into(&mut buf).is_none());
    }

    #[test]
    fn names_validate_and_round_trip() {
        assert!(valid_component("a"));
        assert!(valid_component("xhci.elf"));
        assert!(valid_component(&"x".repeat(255)));
        for bad in ["", ".", "..", "a/b", "a\0b"] {
            assert!(!valid_component(bad), "{:?} must not be a component", bad);
        }
        assert!(!valid_component(&"x".repeat(256)));

        let mut buf = [0u8; 256];
        let n = encode_name("drv-net.elf", &mut buf).unwrap();
        assert_eq!(n, 12);
        assert_eq!(decode_name(&buf).unwrap(), "drv-net.elf");
        // The frame tail past the NUL is the frame's to waste.
        for b in buf[n..].iter_mut() {
            *b = 0xAA;
        }
        assert_eq!(decode_name(&buf).unwrap(), "drv-net.elf");
        // Unterminated refuses.
        let noterm = [b'x'; 256];
        assert!(decode_name(&noterm).is_none());
    }

    #[test]
    fn batch_entries_follow_the_coverage() {
        assert_eq!(batch_entries(4096), 64);
        assert_eq!(batch_entries(63), 0);
        assert_eq!(batch_entries(128), 2);
    }

    #[test]
    fn batch_ops_round_trip_every_shape() {
        // OPEN: the path rides the data words.
        let open = BatchOp::with_name(FS_OP_OPEN, 5, 0, 0, "/drv/xhci.elf").unwrap();
        // WALK: the handle in data, the name in the cap words.
        let walk = BatchOp::with_name(FS_OP_WALK, 6, 7, 0, "xhci.elf").unwrap();
        // CREATE: handle + kind in data, the name in the cap words.
        let create = BatchOp::with_name(FS_OP_CREATE, 7, 7, FS_KIND_DIR as u64, "drv").unwrap();
        // The register-plane plain shapes.
        let close = BatchOp { opcode: FS_OP_CLOSE, tag: 8, handle: 7, arg: 0, name: [0, 0] };
        let remove = BatchOp { opcode: FS_OP_REMOVE, tag: 9, handle: 7, arg: 0, name: [0, 0] };
        let window = BatchOp { opcode: FS_OP_READ_WINDOW, tag: 10, handle: 7, arg: 0x2000, name: [0, 0] };

        for op in [&open, &walk, &create, &close, &remove, &window] {
            let mut words = [0u64; FS_BATCH_ENTRY_WORDS];
            op.encode(&mut words);
            assert_eq!(&BatchOp::decode(&words), op);
        }
        // The words land where the layout says they do.
        let mut words = [0u64; FS_BATCH_ENTRY_WORDS];
        walk.encode(&mut words);
        assert_eq!(words[2], 7); // the handle
        let mut buf16 = [0u8; 16];
        assert_eq!(walk.name_str(&mut buf16).unwrap(), "xhci.elf");
        open.encode(&mut words);
        assert_eq!(words[2], open.name[0]); // the path occupies the data words
        assert_eq!(open.name_str(&mut buf16).unwrap(), "/drv/xhci.elf");

        // Batchability: the register plane sync, READ_WINDOW only async.
        assert!(open.batchable(false) && walk.batchable(false));
        assert!(close.batchable(false) && remove.batchable(false) && create.batchable(false));
        assert!(!window.batchable(false));
        assert!(window.batchable(true));
        // The frame-carrying ops refuse outright.
        let read = BatchOp { opcode: FS_OP_READ, tag: 1, handle: 1, arg: 0, name: [0, 0] };
        assert!(!read.batchable(true));
        let stat = BatchOp { opcode: FS_OP_STAT, tag: 1, handle: 1, arg: 0, name: [0, 0] };
        assert!(!stat.batchable(true));
        // A name too long for the two words never boards.
        assert!(BatchOp::with_name(FS_OP_WALK, 1, 1, 0, "abcdefghijklmnop").is_none());
    }

    #[test]
    fn batch_frames_step_entries_and_replies() {
        // 4 KiB = 64 entries; the words round-trip through the frame.
        let mut frame = [0u8; 4096];
        let walk = BatchOp::with_name(FS_OP_WALK, 6, 7, 0, "xhci.elf").unwrap();
        let mut words = [0u64; FS_BATCH_ENTRY_WORDS];
        walk.encode(&mut words);
        assert!(batch_write_entry(&mut frame, 3, &words));
        assert_eq!(batch_read_entry(&frame, 3).unwrap(), words);
        // Out of bounds refuses (no panics on the server path).
        assert!(batch_read_entry(&frame, 64).is_none());
        assert!(!batch_write_entry(&mut frame, 64, &words));
        assert!(batch_read_entry(&frame, usize::MAX).is_none());

        // The reply overwrites the entry in place — the tag survives.
        assert!(batch_write_reply(&mut frame, 3, &Reply::opened(6, 9, 0x3000)));
        let words = batch_read_entry(&frame, 3).unwrap();
        assert_eq!(words[0], 6); // tag
        assert_eq!(words[1], FS_OK); // status
        assert_eq!(words[2], 9); // handle
        assert_eq!(words[3], 0x3000); // size
        // The cap words ride as void — caps never ride frames.
        assert_eq!(words[4..], [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP]);
        // The error shape overwrites equally.
        assert!(batch_write_reply(&mut frame, 3, &Reply::err(6, FS_E_NOT_FOUND)));
        let words = batch_read_entry(&frame, 3).unwrap();
        assert_eq!(words[1], FS_E_NOT_FOUND);
    }

    #[test]
    fn v2_validation_follows_the_frame_rules() {
        // The frame-carrying v2 ops refuse without their frame.
        for op in [FS_OP_WALK, FS_OP_STAT, FS_OP_READDIR, FS_OP_CREATE, FS_OP_BATCH] {
            let req = Request {
                opcode: op,
                tag: 0,
                handle: 1,
                offset: 0,
                path: [0, 0],
                frame_cap: VOID_CAP,
            };
            assert_eq!(req.validate(), Err(FS_E_BOUNDS));
        }
        // The register-plane ops need none.
        for op in [FS_OP_CLOSE, FS_OP_REMOVE, FS_OP_READ_WINDOW] {
            let req = Request {
                opcode: op,
                tag: 0,
                handle: 1,
                offset: 0,
                path: [0, 0],
                frame_cap: VOID_CAP,
            };
            assert_eq!(req.validate(), Ok(()));
        }
        // With a frame they pass — except the word-level policies:
        let fr = Request {
            opcode: FS_OP_WALK,
            tag: 0,
            handle: 1,
            offset: 0,
            path: [0, 0],
            frame_cap: 3,
        };
        assert_eq!(fr.validate(), Ok(()));
        // CREATE with a kind outside the protocol's two.
        let bad_kind = Request {
            opcode: FS_OP_CREATE,
            tag: 0,
            handle: 1,
            offset: 5,
            path: [0, 0],
            frame_cap: 3,
        };
        assert_eq!(bad_kind.validate(), Err(FS_E_BAD_PATH));
        // BATCH with an unknown flag bit (fail-closed on reserved bits).
        let bad_flags = Request {
            opcode: FS_OP_BATCH,
            tag: 0,
            handle: 1 << 1,
            offset: 0,
            path: [0, 0],
            frame_cap: 3,
        };
        assert_eq!(bad_flags.validate(), Err(FS_E_BAD_PATH));
        let good_flags = Request {
            opcode: FS_OP_BATCH,
            tag: 0,
            handle: FS_BATCH_FLAG_ASYNC,
            offset: 0,
            path: [0, 0],
            frame_cap: 3,
        };
        assert_eq!(good_flags.validate(), Ok(()));
    }

    #[test]
    fn read_window_and_readdir_ride_the_offset_slot() {
        // READ_WINDOW: register-only, the offset in data[3].
        let req = Request {
            opcode: FS_OP_READ_WINDOW,
            tag: 3,
            handle: 7,
            offset: 0x2000,
            path: [0, 0],
            frame_cap: VOID_CAP,
        };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(data, [FS_OP_READ_WINDOW, 3, 7, 0x2000]);
        assert_eq!(caps, [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(Request::decode(&data, &caps), req);

        // READDIR: the cookie in data[3], the reply frame in caps[0].
        let req = Request {
            opcode: FS_OP_READDIR,
            tag: 3,
            handle: 7,
            offset: 12,
            path: [0, 0],
            frame_cap: 5,
        };
        req.encode(&mut data, &mut caps);
        assert_eq!(data, [FS_OP_READDIR, 3, 7, 12]);
        assert_eq!(Request::decode(&data, &caps), req);
        // The readdir end sentinel.
        assert_eq!(FS_READDIR_END, u64::MAX);
    }

    #[test]
    fn event_records_round_trip_their_frames() {
        // The node row: no name, the head alone.
        let plain = EventRecord { kind: FS_EVT_WRITE, seq: 7, name: "" };
        let mut buf = [0u8; 64];
        let n = plain.encode_into(&mut buf).unwrap();
        assert_eq!(n, EventRecord::HEAD);
        assert_eq!(EventRecord::decode(&buf[..n]).unwrap(), (plain, n));

        // The structural row: the child's name rides.
        let born = EventRecord { kind: FS_EVT_CREATE, seq: 8, name: "note.txt" };
        let n = born.encode_into(&mut buf).unwrap();
        assert_eq!(n, EventRecord::HEAD + 8);
        assert_eq!(EventRecord::decode(&buf[..n]).unwrap(), (born, n));

        // RENAME's embedded NUL — a separator, not a terminator: the
        // record's own length delimits the pair.
        let moved = EventRecord { kind: FS_EVT_RENAME, seq: 9, name: "old.log\0new.log" };
        let n = moved.encode_into(&mut buf).unwrap();
        assert_eq!(n, EventRecord::HEAD + 15);
        let (back, len) = EventRecord::decode(&buf[..n]).unwrap();
        assert_eq!(back.name, "old.log\0new.log");
        assert_eq!(len, n);

        // A record that does not fit refuses — never a silent cut.
        assert!(moved.encode_into(&mut [0u8; 8]).is_none());
        // A short head, a length past the buffer, a non-UTF-8 name:
        // the decoder refuses them all (fail-closed).
        assert!(EventRecord::decode(&[0u8; 4]).is_none());
        let mut torn = [0u8; EventRecord::HEAD + 2];
        torn[..2].copy_from_slice(&FS_EVT_CREATE.to_le_bytes());
        torn[2..4].copy_from_slice(&5u16.to_le_bytes()); // name_len 5, only 2 bytes
        assert!(EventRecord::decode(&torn).is_none());
    }

    #[test]
    fn watch_and_events_validate_their_word_shapes() {
        // WATCH: register-only; unknown mask bits refuse (the walk
        // plane's fail-closed rule), every known bit passes.
        let watch = |mask: u64| Request {
            opcode: FS_OP_WATCH,
            tag: 1,
            handle: 4,
            offset: mask,
            path: [0, 0],
            frame_cap: VOID_CAP,
        };
        assert!(watch(FS_EVT_MASK_ALL).validate().is_ok());
        assert!(watch(0).validate().is_ok());
        assert_eq!(watch(FS_EVT_MASK_ALL + 1).validate(), Err(FS_E_BAD_PATH));
        assert!(watch(FS_EVT_MASK_ALL | (1 << 6)).validate().is_err());
        assert!(watch(0x8000_0000_0000_0000).validate().is_err());

        // EVENTS: the reply's destination frame is mandatory.
        let events = Request {
            opcode: FS_OP_EVENTS,
            tag: 2,
            handle: 5,
            offset: 12,
            path: [0, 0],
            frame_cap: VOID_CAP,
        };
        assert_eq!(events.validate(), Err(FS_E_BOUNDS));
        let events = Request { frame_cap: 9, ..events };
        assert!(events.validate().is_ok());

        // The masks are one bit per kind, ALL their sum.
        assert_eq!(
            FS_EVT_MASK_ALL,
            FS_EVT_MASK_WRITE
                | FS_EVT_MASK_CREATE
                | FS_EVT_MASK_REMOVE
                | FS_EVT_MASK_RENAME
                | FS_EVT_MASK_TRUNCATE
                | FS_EVT_MASK_ATTR
        );
        // One record never refuses a whole frame: the worst extent
        // (RENAME's two names, the name budget's own bound) fits a
        // page — the cursor pagination is never stuck on a record.
        assert!(
            EventRecord::HEAD + 2 * FS_NAME_MAX + 1 <= FS_PAGE_SIZE as usize,
            "the worst record must fit one frame"
        );
        // The queue bound: the drop-detection horizon, in records.
        assert_eq!(FS_EVT_QUEUE_CAP, 64);    }
}
