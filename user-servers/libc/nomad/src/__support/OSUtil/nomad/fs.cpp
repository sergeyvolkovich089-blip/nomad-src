//===-- nomad system layer: the FS client ----------------------*- C++ -*-===//
//
// The session transport (libnomad/src/session.rs, client half) and the
// FS file calls (libposix's RealVfs, the subset ISO C needs), in C++.
// The wire numbers come from <nomad/ring.h> and <nomad/fsfile.h>, which
// tools/ring-mirror checks against the Rust sources.
//
//===----------------------------------------------------------------------===//

#include "fs.h"
#include "sys.h"

#include "hdr/errno_macros.h"
#include "src/__support/CPP/mutex.h"
#include "src/__support/macros/config.h"
#include "src/__support/threads/mutex.h"

#include <nomad/fsfile.h>
#include <nomad/proto/fs.h>
#include <nomad/ring.h>

namespace LIBC_NAMESPACE_DECL {
namespace nomad_os {

namespace {

// ---------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------

struct Session {
  bool tried;     // a connect was attempted
  int error;      // its outcome (0: up)
  uint64_t doorbell;
  uint64_t reply;
  uint64_t scratch; // the request frame (owned), mapped at SCRATCH_VA
  uint64_t seq;
  uint64_t tag;
};

Session session = {false, 0, 0, 0, 0, 0, 1};
Mutex fs_lock(false, false, false, false);

struct Reply {
  uint64_t status, result0, result1, window;
};

bool failed(int64_t r) { return r < 0; }

nm_ring_header *ring() { return reinterpret_cast<nm_ring_header *>(ring_va()); }
unsigned char *scratch() { return reinterpret_cast<unsigned char *>(scratch_va()); }

int64_t alloc_frame(uint64_t order) {
  return nomad_syscall3(NOMAD_SYS_MEM_ALLOC, boot.pool, NOMAD_CAP_REF, order);
}

int64_t map_rw(uint64_t frame, uint64_t va) {
  return nomad_mem_map(frame, NOMAD_CAP_OWNED, boot.self_as, NOMAD_CAP_REF, va,
                       NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE);
}

void unmap(uint64_t va, uint64_t len) {
  (void)nomad_syscall4(NOMAD_SYS_MEM_UNMAP, boot.self_as, NOMAD_CAP_REF, va,
                       len);
}

int connect_once() {
  if (boot.fs_service == 0 || boot.pool == 0 || boot.self_as == 0)
    return ENOSYS;

  int64_t ring_frame = alloc_frame(NM_RING_ORDER);
  if (failed(ring_frame))
    return ENOMEM;
  if (failed(map_rw(ring_frame, ring_va()))) {
    nomad_cap_destroy_owned(ring_frame);
    return EIO;
  }
  nm_ring_header *h = ring();
  h->magic = NM_RING_MAGIC;
  h->slots = NM_RING_SLOTS;
  h->slot_bytes = NM_RING_SLOT_BYTES;
  __atomic_store_n(&h->head, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&h->tail, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&h->publish_lock, 0, __ATOMIC_RELEASE);

  int64_t scratch_frame = alloc_frame(0);
  int64_t reply = failed(scratch_frame) ? scratch_frame
                                        : nomad_ipc_channel_create(16);
  int64_t sender = failed(reply)
                       ? reply
                       : nomad_cap_mint(reply, NOMAD_CAP_OWNED,
                                        NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER,
                                        0);
  if (!failed(sender) && failed(map_rw(scratch_frame, scratch_va()))) {
    nomad_cap_destroy(sender);
    sender = -1;
  }
  uint64_t conn = 0;
  bool own_door = false;
  bool connected = false;
  if (!failed(sender)) {
    // CONNECT on the service door: the reply sender (moved). The
    // server answers ACCEPT on that lane with the connection's own
    // sender; the ring (a copy: the server maps it, it stays ours)
    // then rides CONNECT_REPLY on that sender.
    if (!failed(nomad_ipc_send_cap(
            boot.fs_service, NOMAD_CAP_REF,
            nm_doorbell(NM_DOOR_CONNECT, 1, 0, 0), sender, NOMAD_CAP_REF, 0))) {
      uint64_t capbuf[5] = {};
      uint64_t badge = 0;
      int64_t word = -1;
      do {
        capbuf[0] = 0;
        word = nomad_ipc_recv_buf(reply, NOMAD_CAP_OWNED,
                                  reinterpret_cast<uint64_t>(capbuf), 5,
                                  &badge);
      } while (!failed(word) &&
               nm_doorbell_kind(static_cast<uint64_t>(word)) == NM_DOOR_PROBE);
      if (!failed(word) &&
          nm_doorbell_kind(static_cast<uint64_t>(word)) == NM_DOOR_ACCEPT &&
          (static_cast<uint64_t>(word) & 0xFFFFFFFFu) == 0) {
        own_door =
            nm_doorbell_caps(static_cast<uint64_t>(word)) >= 1 && capbuf[0] >= 1;
        conn = own_door ? capbuf[1] : boot.fs_service;
        if (!failed(nomad_ipc_send_cap(
                conn, NOMAD_CAP_REF,
                nm_doorbell(NM_DOOR_CONNECT_REPLY, 1, 0, NM_RING_PAGES),
                ring_frame, NOMAD_CAP_OWNED, 1))) {
          connected = true;
        } else {
          (void)nomad_ipc_send(conn, NOMAD_CAP_REF,
                               nm_doorbell(NM_DOOR_BYE, 0, 0, 0));
          if (own_door)
            nomad_cap_destroy(conn);
        }
      }
    } else {
      nomad_cap_destroy(sender);
    }
  }
  if (!connected) {
    unmap(scratch_va(), PAGE);
    unmap(ring_va(), NM_RING_PAGES * PAGE);
    if (!failed(reply))
      nomad_cap_destroy_owned(reply);
    if (!failed(scratch_frame))
      nomad_cap_destroy_owned(scratch_frame);
    nomad_cap_destroy_owned(ring_frame);
    return EIO;
  }
  session.doorbell = conn;
  session.reply = reply;
  session.scratch = scratch_frame;
  return 0;
}

int ensure_session() {
  if (!session.tried) {
    session.tried = true;
    session.error = connect_once();
  }
  return session.error;
}

// One synchronous call: the frame into a ring slot, the doorbell (with
// `cap` moved along when it is not NM_VOID_CAP), the DONE word back and
// the reply read out of the same slot. `*reply_cap` gets the first cap
// the server sent back (NM_VOID_CAP when none).
int call(uint64_t regs[10], uint64_t cap, uint64_t *reply_cap) {
  *reply_cap = NM_VOID_CAP;
  nm_ring_header *h = ring();
  uint64_t expected = 0;
  if (!__atomic_compare_exchange_n(&h->publish_lock, &expected, 1, false,
                                   __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
    return EIO;
  uint64_t tail = __atomic_load_n(&h->tail, __ATOMIC_RELAXED);
  if (tail - __atomic_load_n(&h->head, __ATOMIC_ACQUIRE) >= NM_RING_SLOTS) {
    __atomic_store_n(&h->publish_lock, 0, __ATOMIC_RELEASE);
    return EIO;
  }
  uint64_t seq = session.seq;
  uint64_t *slot = reinterpret_cast<uint64_t *>(
      ring_va() + NM_RING_HEADER_BYTES +
      (tail & (NM_RING_SLOTS - 1)) * NM_RING_SLOT_BYTES);
  slot[0] = seq & 0xFFFFFFFFu; // flags 0: a reply is wanted
  slot[1] = NM_DOOR_REQ;
  for (int i = 0; i < 10; ++i)
    slot[2 + i] = regs[i];
  for (int i = 0; i < 4; ++i)
    slot[12 + i] = NM_VOID_CAP;
  __atomic_store_n(&h->tail, tail + 1, __ATOMIC_RELEASE);
  __atomic_store_n(&h->publish_lock, 0, __ATOMIC_RELEASE);
  session.seq = (seq + 1) & 0xFFFF;

  uint64_t aux = tail & 0xFFFFFFFFu;
  int64_t sent =
      cap != NM_VOID_CAP
          ? nomad_ipc_send_cap(session.doorbell, NOMAD_CAP_REF,
                               nm_doorbell(NM_DOOR_REQ, 1, seq, aux), cap,
                               NOMAD_CAP_REF, 0)
          : nomad_ipc_send(session.doorbell, NOMAD_CAP_REF,
                           nm_doorbell(NM_DOOR_REQ, 0, seq, aux));
  if (failed(sent))
    return EIO;

  uint64_t capbuf[5] = {};
  uint64_t badge;
  int64_t word;
  do {
    capbuf[0] = 0;
    word = nomad_ipc_recv_buf(session.reply, NOMAD_CAP_OWNED,
                              reinterpret_cast<uint64_t>(capbuf), 5, &badge);
  } while (!failed(word) &&
           nm_doorbell_kind(static_cast<uint64_t>(word)) == NM_DOOR_PROBE);
  if (failed(word) ||
      nm_doorbell_kind(static_cast<uint64_t>(word)) != NM_DOOR_DONE)
    return EIO;
  // The first reply cap rides the DONE word; any others come as TRAIN
  // words. This client wants at most one; the rest are dropped.
  uint64_t announced = nm_doorbell_caps(static_cast<uint64_t>(word));
  uint64_t got = capbuf[0] < announced ? capbuf[0] : announced;
  if (got > 4)
    got = 4;
  for (uint64_t i = 0; i < got; ++i) {
    if (i == 0)
      *reply_cap = capbuf[1];
    else
      nomad_cap_destroy(capbuf[1 + i]);
  }
  for (uint64_t i = got; i < announced; ++i) {
    capbuf[0] = 0;
    int64_t train = nomad_ipc_recv_buf(session.reply, NOMAD_CAP_OWNED,
                                       reinterpret_cast<uint64_t>(capbuf), 5,
                                       &badge);
    if (failed(train) || capbuf[0] < 1)
      return EIO;
    if (i == 0)
      *reply_cap = capbuf[1];
    else
      nomad_cap_destroy(capbuf[1]);
  }
  __atomic_thread_fence(__ATOMIC_ACQUIRE);
  for (int i = 0; i < 10; ++i)
    regs[i] = slot[2 + i];
  return 0;
}

int status_errno(uint64_t status) {
  switch (status) {
  case NM_FS_E_NOT_FOUND:
    return ENOENT;
  case NM_FS_E_BAD_HANDLE:
    return EBADF;
  case NM_FS_E_BOUNDS:
  case NM_FS_E_BAD_PATH:
  case NM_FS_E_BAD_OPCODE:
    return EINVAL;
  case NM_FS_E_READ_ONLY:
    return EROFS;
  case NM_FS_E_NAME_TOO_LONG:
    return ENAMETOOLONG;
  case NM_FS_E_EXISTS:
    return EEXIST;
  case NM_FS_E_NOT_DIR:
    return ENOTDIR;
  case NM_FS_E_NOT_FILE:
    return EISDIR;
  case NM_FS_E_DIR_NOT_EMPTY:
    return ENOTEMPTY;
  case NM_FS_E_PERM:
    return EACCES;
  case NM_FS_E_UNSUPPORTED:
    return ENOTSUP;
  case NM_FS_E_XDEV:
    return EXDEV;
  case NM_FS_E_NOSPC:
    return ENOSPC;
  case NM_FS_E_BUSY:
    return EBUSY;
  case NM_FS_E_HANDLES:
    return EMFILE;
  case NM_FS_E_NFILE:
    return ENFILE;
  default:
    return EIO;
  }
}

// One FS request. `frame`: the scratch page rides along (a fresh
// reference each time: the server consumes what it is given).
int dialogue(uint64_t op, uint64_t handle, uint64_t offset, bool frame,
             Reply *out) {
  int err = ensure_session();
  if (err)
    return err;
  uint64_t tag = session.tag++;
  uint64_t regs[10] = {0, op, tag, handle, offset, 0, 0, 0, 0, 0};
  uint64_t cap = NM_VOID_CAP;
  if (frame) {
    int64_t minted = nomad_cap_mint(
        session.scratch, NOMAD_CAP_OWNED,
        NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE | NOMAD_RIGHT_MAP |
            NOMAD_RIGHT_TRANSFER,
        0);
    if (failed(minted))
      return EIO;
    cap = static_cast<uint64_t>(minted);
  }
  uint64_t window;
  if (call(regs, cap, &window)) {
    // A refused send hands the moved reference back; destroying a
    // reference that already left is harmless.
    if (cap != NM_VOID_CAP)
      nomad_cap_destroy(cap);
    return EIO;
  }
  if (regs[1] != tag) {
    if (window != NM_VOID_CAP)
      nomad_cap_destroy(window);
    return EIO;
  }
  out->status = regs[2];
  out->result0 = regs[3];
  out->result1 = regs[4];
  out->window = window;
  if (out->status != NM_FS_OK) {
    if (window != NM_VOID_CAP)
      nomad_cap_destroy(window);
    return status_errno(out->status);
  }
  return 0;
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

// Static so the callers' stacks stay small; all under fs_lock.
char path_a[PAGE];
char path_b[PAGE];
char link_buf[PAGE];
char base_buf[PAGE];
char name_buf[NM_FS_NAME_MAX + 1];

// out = the absolute, lexically normalized form of `path` taken from
// `base` (the root when null or when `path` is absolute).
int normalize(const char *base, const char *path, char *out) {
  size_t len = 0;
  out[len++] = '/';
  out[len] = '\0';
  const char *parts[2] = {path[0] == '/' || base == nullptr ? "" : base, path};
  for (const char *p : parts) {
    while (*p) {
      while (*p == '/')
        ++p;
      const char *start = p;
      while (*p && *p != '/')
        ++p;
      size_t n = static_cast<size_t>(p - start);
      if (n == 0 || (n == 1 && start[0] == '.'))
        continue;
      if (n == 2 && start[0] == '.' && start[1] == '.') {
        while (len > 1 && out[len - 1] != '/')
          --len;
        if (len > 1)
          --len; // drop the separator, keep the root
        out[len] = '\0';
        continue;
      }
      if (n > NM_FS_NAME_MAX)
        return ENAMETOOLONG;
      size_t need = (len > 1 ? 1 : 0) + n;
      if (len + need >= PAGE)
        return ENAMETOOLONG;
      if (len > 1)
        out[len++] = '/';
      __builtin_memcpy(out + len, start, n);
      len += n;
      out[len] = '\0';
    }
  }
  return 0;
}

// Cuts an absolute path to its parent in place; returns where the last
// component started (0 for the root, which has none).
size_t cut_to_parent(char *abs) {
  size_t len = __builtin_strlen(abs);
  if (len <= 1)
    return 0;
  size_t slash = len;
  while (abs[slash - 1] != '/')
    --slash;
  abs[slash > 1 ? slash - 1 : 1] = '\0';
  return slash;
}

// Splits an absolute path in place: `abs` becomes the parent, the last
// component goes to name_buf. The root has no name: EBUSY.
int split_parent(char *abs) {
  size_t len = __builtin_strlen(abs);
  if (len <= 1)
    return EBUSY;
  size_t slash = len;
  while (abs[slash - 1] != '/')
    --slash;
  __builtin_memcpy(name_buf, abs + slash, len - slash + 1);
  cut_to_parent(abs);
  return 0;
}

// The path or name into the request frame (the session first: the
// frame is mapped when the session connects).
int put_string(const char *s) {
  if (int err = ensure_session())
    return err;
  size_t n = __builtin_strlen(s);
  if (n >= PAGE)
    return ENAMETOOLONG;
  __builtin_memcpy(scratch(), s, n + 1);
  return 0;
}

uint64_t le64(const unsigned char *p) {
  uint64_t v;
  __builtin_memcpy(&v, p, 8);
  return v;
}

int stat_handle(uint64_t handle, uint8_t *kind, uint64_t *size) {
  Reply r;
  int err = dialogue(NM_FS_OP_STAT, handle, 0, true, &r);
  if (err)
    return err;
  *kind = scratch()[NM_FS_STAT_KIND_OFFSET];
  *size = le64(scratch() + NM_FS_STAT_SIZE_OFFSET);
  return 0;
}

void close_handle(uint64_t handle) {
  Reply r;
  (void)dialogue(NM_FS_OP_CLOSE, handle, 0, false, &r);
}

// The final component unfollowed (the server's rule): open + stat.
int open_exact(const char *abs, uint64_t *handle, uint8_t *kind,
               uint64_t *size) {
  int err = put_string(abs);
  if (err)
    return err;
  Reply r;
  err = dialogue(NM_FS_OP_OPEN_BUF, 0, 0, true, &r);
  if (err)
    return err;
  *handle = r.result0;
  err = stat_handle(*handle, kind, size);
  if (err)
    close_handle(*handle);
  return err;
}

int read_unlocked(uint64_t handle, uint64_t offset, void *buf, size_t n,
                  size_t *got);

// Opens `abs`, following a final symbolic link; `abs` is rewritten to
// the path that was opened (or that was missing).
int open_follow(char *abs, uint64_t *handle, uint8_t *kind, uint64_t *size) {
  constexpr int HOPS = 8;
  for (int hop = 0;; ++hop) {
    int err = open_exact(abs, handle, kind, size);
    if (err || *kind != NM_FS_KIND_SYMLINK)
      return err;
    size_t n = 0;
    err = hop == HOPS ? ELOOP
                      : read_unlocked(*handle, 0, link_buf, PAGE - 1, &n);
    close_handle(*handle);
    if (err)
      return err;
    link_buf[n] = '\0';
    __builtin_memcpy(base_buf, abs, __builtin_strlen(abs) + 1);
    cut_to_parent(base_buf);
    err = normalize(base_buf, link_buf, abs);
    if (err)
      return err;
  }
}

int read_unlocked(uint64_t handle, uint64_t offset, void *buf, size_t n,
                  size_t *got) {
  unsigned char *out = static_cast<unsigned char *>(buf);
  size_t done = 0;
  while (done < n) {
    size_t want = n - done < PAGE ? n - done : PAGE;
    Reply r;
    int err = dialogue(NM_FS_OP_READ, handle, offset + done, true, &r);
    if (err) {
      *got = done;
      return err;
    }
    size_t k = r.result0 < want ? static_cast<size_t>(r.result0) : want;
    if (r.window != NM_VOID_CAP) {
      // The zero-copy reply: a read-only view of the page.
      if (k > 0) {
        if (failed(nomad_mem_map(r.window, NOMAD_CAP_REF, boot.self_as,
                                 NOMAD_CAP_REF, window_va(),
                                 NOMAD_RIGHT_READ))) {
          nomad_cap_destroy(r.window);
          *got = done;
          return EIO;
        }
        __builtin_memcpy(out + done, reinterpret_cast<const void *>(window_va()),
                         k);
        unmap(window_va(), PAGE);
      }
      nomad_cap_destroy(r.window);
    } else {
      __builtin_memcpy(out + done, scratch(), k);
    }
    done += k;
    if (k == 0)
      break;
  }
  *got = done;
  return 0;
}

} // namespace

// ---------------------------------------------------------------------------
// The calls
// ---------------------------------------------------------------------------

int fs_open(const char *path, OpenHow how, uint64_t *handle, uint64_t *size) {
  cpp::lock_guard guard(fs_lock);
  // Two rounds: a create that loses a race to another creator opens
  // what that creator made.
  for (int round = 0;; ++round) {
    int err = normalize(nullptr, path, path_a);
    if (err)
      return err;
    uint8_t kind;
    err = open_follow(path_a, handle, &kind, size);
    if (err == ENOENT && how.create) {
      // Create under the parent (itself followed if it is a link).
      if ((err = split_parent(path_a)) != 0)
        return err;
      uint64_t dir, dir_size;
      if ((err = open_follow(path_a, &dir, &kind, &dir_size)) != 0)
        return err;
      if (kind != NM_FS_KIND_DIR) {
        close_handle(dir);
        return ENOTDIR;
      }
      Reply r;
      err = put_string(name_buf);
      if (!err)
        err = dialogue(NM_FS_OP_CREATE, dir, NM_FS_KIND_FILE, true, &r);
      close_handle(dir);
      if (err == EEXIST && !how.exclusive && round == 0)
        continue;
      if (err)
        return err;
      *handle = r.result0;
      *size = 0;
      return 0;
    }
    if (err)
      return err;
    if (kind == NM_FS_KIND_DIR) {
      close_handle(*handle);
      return EISDIR;
    }
    if (how.create && how.exclusive) {
      close_handle(*handle);
      return EEXIST;
    }
    if (how.truncate && *size > 0) {
      Reply r;
      err = dialogue(NM_FS_OP_TRUNCATE, *handle, 0, false, &r);
      if (err) {
        close_handle(*handle);
        return err;
      }
      *size = 0;
    }
    return 0;
  }
}

int fs_read(uint64_t handle, uint64_t offset, void *buf, size_t n,
            size_t *got) {
  cpp::lock_guard guard(fs_lock);
  return read_unlocked(handle, offset, buf, n, got);
}

int fs_write(uint64_t handle, uint64_t offset, const void *buf, size_t n,
             size_t *put) {
  cpp::lock_guard guard(fs_lock);
  const unsigned char *in = static_cast<const unsigned char *>(buf);
  size_t done = 0;
  int err = ensure_session(); // the frame is mapped by the connect
  while (!err && done < n) {
    constexpr size_t max_payload = PAGE - NM_FS_WRITE_BUF_HEADER;
    size_t chunk = n - done < max_payload ? n - done : max_payload;
    uint64_t count = chunk;
    __builtin_memcpy(scratch(), &count, sizeof(count));
    __builtin_memcpy(scratch() + NM_FS_WRITE_BUF_HEADER, in + done, chunk);
    Reply r;
    err = dialogue(NM_FS_OP_WRITE_BUF, handle, offset + done, true, &r);
    if (err)
      break;
    if (r.result0 == 0) {
      err = EIO;
      break;
    }
    done += r.result0 < chunk ? static_cast<size_t>(r.result0) : chunk;
  }
  *put = done;
  return err;
}

int fs_size(uint64_t handle, uint64_t *size) {
  cpp::lock_guard guard(fs_lock);
  uint8_t kind;
  return stat_handle(handle, &kind, size);
}

int fs_close(uint64_t handle) {
  cpp::lock_guard guard(fs_lock);
  Reply r;
  return dialogue(NM_FS_OP_CLOSE, handle, 0, false, &r);
}

int fs_remove(const char *path, bool allow_directory) {
  cpp::lock_guard guard(fs_lock);
  int err = normalize(nullptr, path, path_a);
  if (err)
    return err;
  if (path_a[1] == '\0')
    return allow_directory ? EBUSY : EISDIR;
  uint64_t handle, size;
  uint8_t kind;
  // A link is removed itself, never its target.
  if ((err = open_exact(path_a, &handle, &kind, &size)) != 0)
    return err;
  if (!allow_directory && kind == NM_FS_KIND_DIR) {
    close_handle(handle);
    return EISDIR;
  }
  Reply r;
  return dialogue(NM_FS_OP_REMOVE, handle, 0, false, &r);
}

int fs_rename(const char *from, const char *to) {
  cpp::lock_guard guard(fs_lock);
  int err = normalize(nullptr, from, path_a);
  if (!err)
    err = normalize(nullptr, to, path_b);
  if (err)
    return err;
  // Both names, back to back: "old NUL new NUL".
  char names[2 * (NM_FS_NAME_MAX + 1)];
  if ((err = split_parent(path_a)) != 0)
    return err;
  size_t old_len = __builtin_strlen(name_buf);
  __builtin_memcpy(names, name_buf, old_len + 1);
  if ((err = split_parent(path_b)) != 0)
    return err;
  size_t new_len = __builtin_strlen(name_buf);
  __builtin_memcpy(names + old_len + 1, name_buf, new_len + 1);

  uint64_t old_dir, new_dir, size;
  uint8_t kind;
  if ((err = open_follow(path_a, &old_dir, &kind, &size)) != 0)
    return err;
  if (kind != NM_FS_KIND_DIR) {
    close_handle(old_dir);
    return ENOTDIR;
  }
  if ((err = open_follow(path_b, &new_dir, &kind, &size)) != 0) {
    close_handle(old_dir);
    return err;
  }
  if (kind != NM_FS_KIND_DIR)
    err = ENOTDIR;
  if (!err) {
    __builtin_memcpy(scratch(), names, old_len + new_len + 2);
    Reply r;
    err = dialogue(NM_FS_OP_RENAME, old_dir, new_dir, true, &r);
  }
  close_handle(new_dir);
  close_handle(old_dir);
  return err;
}

} // namespace nomad_os
} // namespace LIBC_NAMESPACE_DECL
