/*
 * The file plane of the FS protocol used by the C runtime and native utilities
 * (C mirror of include/abi/fs/src/lib.rs). The status codes (NM_FS_OK,
 * NM_FS_E_*) come from the generated <nomad/proto/fs.h>.
 * tools/ring-mirror/check_ring_mirror.py checks every number here.
 *
 * A request is one session call: r[1] = opcode, r[2] = tag,
 * r[3] = handle, r[4] = offset; a path or name rides a scratch frame in
 * caps[0], NUL-terminated. The reply: r[1] = tag, r[2] = status,
 * r[3] = result0, r[4] = result1; caps[0] may carry a read-only window.
 */
#ifndef NOMAD_FSFILE_H
#define NOMAD_FSFILE_H

#include <stdint.h>

/* The service brand: a ROLE_SERVICE tranche entry's badge. tag("fses") */
#define NM_FS_SERVICE_BRAND UINT64_C(0x73657366)

#define NM_FS_OP_READ     UINT64_C(2)   /* handle, offset -> n bytes (one page) */
#define NM_FS_OP_WRITE    UINT64_C(3)   /* handle, offset, frame -> n bytes */
#define NM_FS_OP_CLOSE    UINT64_C(4)   /* handle */
#define NM_FS_OP_OPEN_BUF UINT64_C(5)   /* frame: absolute path -> handle, size */
#define NM_FS_OP_WALK     UINT64_C(6)   /* dir handle, frame: name -> child handle */
#define NM_FS_OP_STAT     UINT64_C(7)   /* handle -> one stat record in the frame */
#define NM_FS_OP_READDIR  UINT64_C(8)   /* handle, cookie -> bytes, next cookie */
#define NM_FS_OP_CREATE   UINT64_C(9)   /* dir handle, kind, frame: name -> handle */
#define NM_FS_OP_REMOVE   UINT64_C(10)  /* handle (retired by the call) */
#define NM_FS_OP_MOUNT    UINT64_C(22)  /* dir handle, frame: absolute target path (session namespace) */
#define NM_FS_OP_UMOUNT   UINT64_C(23)  /* frame: absolute target path (own bindings only) */
#define NM_FS_OP_LINK     UINT64_C(24)  /* file handle, dir handle, frame: name (same backing; E_XDEV across) */
#define NM_FS_OP_WRITE_BUF UINT64_C(13) /* handle, offset, frame: u64 count + data */
#define NM_FS_OP_RENAME   UINT64_C(152) /* old dir, new dir, frame: old NUL new NUL */
#define NM_FS_OP_TRUNCATE UINT64_C(154) /* handle, length */
#define NM_FS_OP_GETATTR UINT64_C(162)
#define NM_FS_OP_SETATTR UINT64_C(164)
#define NM_FS_OP_SETTIME UINT64_C(166)
#define NM_FS_OP_STATVFS  UINT64_C(160) /* handle -> five u64 capacity fields */
#define NM_FS_OP_BIND_DATA  UINT64_C(18) /* frame kept as the session's data area -> bytes */
#define NM_FS_OP_READ_DATA  UINT64_C(19) /* handle | count << 32, offset -> n bytes into the area */
#define NM_FS_OP_WRITE_DATA UINT64_C(20) /* handle | count << 32, offset -> n bytes from the area */
/* The named forks (xattrs) of a file — the name NUL-terminated in the
 * frame; XSET's frame is `name NUL value`, its offset word the flags
 * (low half: 0 set, 1 create-only, 2 replace-only) | value length << 32. */
#define NM_FS_OP_XGET       UINT64_C(168) /* -> value in the frame, result0 = length */
#define NM_FS_OP_XSET       UINT64_C(170)
#define NM_FS_OP_XLIST      UINT64_C(172) /* -> `name NUL name NUL ...`, result0 = bytes */
#define NM_FS_OP_XREMOVE    UINT64_C(174)
#define NM_FS_OP_COPY       UINT64_C(21) /* from | to << 32, offset -> n bytes copied in the server */
#define NM_FS_DATA_MAX_PAGES 16
#define NM_FS_WRITE_BUF_HEADER 8
#define NM_FS_STATVFS_FIXED    40
#define NM_FS_READDIR_END      UINT64_MAX

#define NM_FS_KIND_FILE    0
#define NM_FS_KIND_DIR     1
#define NM_FS_KIND_SYMLINK 2

/* The stat record: kind at byte 0, size at byte 48. */
#define NM_FS_STAT_FIXED       64
#define NM_FS_STAT_KIND_OFFSET 0
#define NM_FS_STAT_SIZE_OFFSET 48

#define NM_FS_NAME_MAX 255

#endif /* NOMAD_FSFILE_H */
