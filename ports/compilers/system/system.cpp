// The descriptor calls of include/, over Nomad's native file and process
// interface. LLVM keeps offsets in its descriptors and treats 0, 1 and 2 as
// the standard streams; the file server knows handles without a position.
// The table between the two is here, private to the program.
#include "include/dirent.h"
#include "include/fcntl.h"
#include "include/pthread.h"
#include <string.h>
#include "include/sys/resource.h"
#include "include/sys/stat.h"
#include "include/sys/statvfs.h"
#include "include/sys/utsname.h"
#include "include/unistd.h"

#include <nomad.h>
#include <nomad/fsfile.h>
#include <nomad/native-fs.h>
#include <nomad/native-process.h>
#include <nomad/pad.h>
#include <nomad/padconsole.h>

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

extern "C" void __nomad_c_sleep_ns(uint64_t);
extern "C" uintptr_t __nomad_cxx_thread_spawn(void* (*)(void*), void*, size_t stack);
extern "C" uintptr_t __nomad_c_thread_id(uintptr_t);
extern "C" int __nomad_c_thread_join(uintptr_t);
extern "C" void __nomad_c_thread_detach(uintptr_t);
extern "C" char*** __nomad_environ_slot(); // libc's getenv reads it

namespace {

int fail(int error) {
  errno = error;
  return -1;
}
int result(int error) { return error ? fail(error) : 0; }

// --- open files --------------------------------------------------------------

// What dup shares: the handle and the position.
struct Open {
  uint64_t handle;
  off_t at = 0;
  bool append;
  std::mutex lock; // of `at`
  Open(uint64_t h, bool a) : handle(h), append(a) {}
  ~Open() { __nomad_fs_close(handle); }
};
using File = std::shared_ptr<Open>;

constexpr int first_file = 3;
std::mutex files_lock;
// Descriptor n is files[n - first_file]; free places are empty.
std::vector<File>& files() {
  static auto* list = new std::vector<File>; // outlives every destructor
  return *list;
}

int add(File file) {
  std::lock_guard guard(files_lock);
  auto& list = files();
  size_t i = 0;
  while (i < list.size() && list[i])
    ++i;
  if (i == list.size())
    list.emplace_back();
  list[i] = std::move(file);
  return static_cast<int>(i) + first_file;
}

File get(int fd) {
  std::lock_guard guard(files_lock);
  auto& list = files();
  const size_t i = static_cast<size_t>(fd - first_file);
  return fd >= first_file && i < list.size() ? list[i] : nullptr;
}

bool standard(int fd) { return fd >= 0 && fd < first_file; }

int size_of(const Open& file, off_t* size) {
  nm_native_attr a;
  if (int e = __nomad_fs_attr(file.handle, &a))
    return e;
  *size = static_cast<off_t>(a.size);
  return 0;
}

// --- the console -------------------------------------------------------------

// Clear of the windows of the C library, the loader and the heap.
constexpr uint64_t pad_ring = UINT64_C(0x630000000000);

// A program the launcher gave no pipe writes into the shell's window: lines,
// not bytes. Without a window its words go to the system's log.
class Console {
  std::mutex lock;
  pad out{};
  std::string line;
  enum { unknown, window, log } where = unknown;

  void show() {
    pad_text(&out, PAD_NORMAL, "%s", line.c_str());
    line.clear();
  }

public:
  int write(int slot, const char* text, size_t n) {
    std::lock_guard guard(lock);
    if (where == unknown) {
      where = pad_console_open(&out, pad_ring) == 0 ? window : log;
      if (where == window)
        atexit([] { console().end(); });
    }
    if (where == log) {
      int error = 0;
      for (size_t done = 0; done < n;) {
        const ptrdiff_t put = __nomad_native_stdio_write(slot, text + done, n - done, &error);
        if (put <= 0)
          return error ? error : EIO;
        done += static_cast<size_t>(put);
      }
      return 0;
    }
    for (size_t i = 0; i < n; ++i) {
      if (text[i] == '\n')
        show();
      else if (text[i] == '\t')
        line.append(8 - line.size() % 8, ' ');
      else if (text[i] != '\r')
        line.push_back(text[i]);
    }
    return 0;
  }
  void flush() {
    std::lock_guard guard(lock);
    if (where == window && !line.empty())
      show();
  }
  void end() {
    flush();
    std::lock_guard guard(lock);
    if (where != window)
      return;
    pad_close(&out);
    pad_console_close(&out);
    where = log;
  }
  static Console& console() {
    static auto* one = new Console;
    return *one;
  }
};

// The Rust half of rustc writes into the same window.
extern "C" void __nomad_sys_show(const char* text, size_t n) { Console::console().write(2, text, n); }
extern "C" void __nomad_sys_show_end() { Console::console().end(); }

ssize_t write_standard(int slot, const void* data, size_t n) {
  if (slot == 0)
    return fail(EBADF);
  int error = 0;
  if (__nomad_native_stdio_kind(slot) == NM_NATIVE_CONSOLE)
    error = Console::console().write(slot, static_cast<const char*>(data), n);
  else {
    const ptrdiff_t put = __nomad_native_stdio_write(slot, data, n, &error);
    if (put >= 0)
      return put;
  }
  return error ? fail(error) : static_cast<ssize_t>(n);
}

// --- attributes ----------------------------------------------------------------

timespec moment(uint64_t sec, uint64_t nsec) { return {static_cast<time_t>(sec), static_cast<long>(nsec)}; }

int fill(uint64_t handle, struct stat* out) {
  nm_native_attr a;
  if (int e = __nomad_fs_attr(handle, &a))
    return e;
  *out = {};
  out->st_dev = a.dev;
  out->st_ino = a.ino;
  out->st_nlink = a.nlink;
  out->st_mode = static_cast<mode_t>(a.mode);
  out->st_uid = static_cast<uid_t>(a.uid);
  out->st_gid = static_cast<gid_t>(a.gid);
  out->st_size = static_cast<off_t>(a.size);
  out->st_blksize = 65536; // what one call to srv-fs carries
  out->st_blocks = static_cast<long>((a.size + 511) / 512);
  out->st_atim = moment(a.atime_sec, a.atime_nsec);
  out->st_mtim = moment(a.mtime_sec, a.mtime_nsec);
  out->st_ctim = moment(a.ctime_sec, a.ctime_nsec);
  return 0;
}

// Runs `work` on the node a path names.
template <class F> int at(const char* path, bool follow, F work) {
  uint64_t h;
  int e = __nomad_fs_lookup(path, follow, &h);
  if (!e) {
    e = work(h);
    __nomad_fs_close(h);
  }
  return result(e);
}

int space(uint64_t handle, struct statvfs* out) {
  nm_native_space s;
  if (int e = __nomad_fs_space(handle, &s))
    return e;
  *out = {};
  out->f_bsize = out->f_frsize = s.block_size;
  out->f_blocks = s.total;
  out->f_bfree = out->f_bavail = s.free;
  out->f_files = s.nodes;
  out->f_ffree = out->f_favail = s.nodes_free;
  out->f_flag = out->f_flags = MNT_LOCAL;
  return 0;
}

// HLFS keeps no mode and answers EROFS to one. A compiler sets modes to
// make its output runnable, and here the manifest does that.
int kept(int e) { return e == EROFS ? 0 : e; }

} // namespace

struct nomad_dir {
  uint64_t handle, cookie = 0;
  size_t at = 0, len = 0;
  dirent entry;
  alignas(8) unsigned char page[4096];
};

extern "C" {

// --- descriptors -----------------------------------------------------------------

// A new file or directory gets no mode: see kept().
int open(const char* path, int flags, ...) {
  const unsigned how = (flags & O_CREAT ? NM_NATIVE_CREATE : 0) | (flags & O_EXCL ? NM_NATIVE_NEW : 0) |
                       (flags & O_TRUNC ? NM_NATIVE_EMPTY : 0);
  uint64_t handle;
  if (int e = __nomad_fs_open_how(path, how, UINT64_MAX, &handle))
    return fail(e);
  return add(std::make_shared<Open>(handle, (flags & O_APPEND) != 0));
}

int close(int fd) {
  if (standard(fd)) // stays: the next file must not become a standard stream
    return 0;
  File last;
  std::lock_guard guard(files_lock);
  auto& list = files();
  const size_t i = static_cast<size_t>(fd - first_file);
  if (fd < 0 || i >= list.size() || !list[i])
    return fail(EBADF);
  last = std::move(list[i]);
  list[i] = nullptr;
  return 0;
}

int dup(int fd) {
  File file = get(fd);
  return file ? add(std::move(file)) : fail(EBADF);
}

int dup2(int from, int to) {
  if (from == to)
    return to;
  File file = get(from);
  if (!file || to < first_file)
    return fail(EBADF);
  std::lock_guard guard(files_lock);
  auto& list = files();
  const size_t i = static_cast<size_t>(to - first_file);
  if (i >= list.size())
    list.resize(i + 1);
  list[i] = std::move(file);
  return to;
}

ssize_t pread(int fd, void* buf, size_t n, off_t offset) {
  File file = get(fd);
  if (!file)
    return fail(standard(fd) ? ESPIPE : EBADF);
  if (offset < 0)
    return fail(EINVAL);
  size_t done = 0;
  const int e = __nomad_fs_read(file->handle, static_cast<uint64_t>(offset), buf, n, &done);
  return e && !done ? fail(e) : static_cast<ssize_t>(done);
}

ssize_t read(int fd, void* buf, size_t n) {
  if (fd == 0) {
    int error = 0;
    const ptrdiff_t got = __nomad_native_stdio_read(0, buf, n, &error);
    return got < 0 ? fail(error) : got;
  }
  File file = get(fd);
  if (!file)
    return fail(EBADF);
  std::lock_guard guard(file->lock);
  const ssize_t got = pread(fd, buf, n, file->at);
  if (got > 0)
    file->at += got;
  return got;
}

ssize_t write(int fd, const void* data, size_t n) {
  if (standard(fd))
    return write_standard(fd, data, n);
  File file = get(fd);
  if (!file)
    return fail(EBADF);
  std::lock_guard guard(file->lock);
  if (file->append)
    if (int e = size_of(*file, &file->at))
      return fail(e);
  size_t done = 0;
  const int e = __nomad_fs_write(file->handle, static_cast<uint64_t>(file->at), data, n, &done);
  file->at += static_cast<off_t>(done);
  return e && !done ? fail(e) : static_cast<ssize_t>(done);
}

off_t lseek(int fd, off_t offset, int from) {
  File file = get(fd);
  if (!file)
    return fail(standard(fd) ? ESPIPE : EBADF);
  std::lock_guard guard(file->lock);
  off_t base = 0;
  if (from == SEEK_CUR)
    base = file->at;
  else if (from == SEEK_END) {
    if (int e = size_of(*file, &base))
      return fail(e);
  } else if (from != SEEK_SET)
    return fail(EINVAL);
  if (__builtin_add_overflow(base, offset, &base) || base < 0)
    return fail(EINVAL);
  return file->at = base;
}

int ftruncate(int fd, off_t size) {
  File file = get(fd);
  if (!file)
    return fail(EBADF);
  return size < 0 ? fail(EINVAL) : result(__nomad_fs_resize(file->handle, static_cast<uint64_t>(size)));
}

int fsync(int fd) { return standard(fd) || get(fd) ? 0 : fail(EBADF); }

// A window shows records: no escape codes, no columns to ask for.
int isatty(int) {
  errno = ENOTTY;
  return 0;
}

// Locks serve caches that several compilers share; there are none.
int fcntl(int, int, ...) { return fail(ENOTSUP); }

int fstat(int fd, struct stat* out) {
  if (standard(fd)) {
    *out = {};
    out->st_mode = S_IFCHR | 0600;
    return 0;
  }
  File file = get(fd);
  return file ? result(fill(file->handle, out)) : fail(EBADF);
}

int fchmod(int fd, mode_t mode) {
  File file = get(fd);
  return file ? result(kept(__nomad_fs_mode(file->handle, mode))) : fail(EBADF);
}

int futimens(int fd, const struct timespec t[2]) {
  File file = get(fd);
  if (!file)
    return fail(EBADF);
  const uint64_t row[4] = {static_cast<uint64_t>(t[0].tv_sec), static_cast<uint64_t>(t[0].tv_nsec),
                           static_cast<uint64_t>(t[1].tv_sec), static_cast<uint64_t>(t[1].tv_nsec)};
  return result(__nomad_fs_times(file->handle, row));
}

int fchown(int, uid_t, gid_t) { return fail(EPERM); }

int fstatvfs(int fd, struct statvfs* out) {
  File file = get(fd);
  return file ? result(space(file->handle, out)) : fail(EBADF);
}

// --- names -------------------------------------------------------------------------

int stat(const char* path, struct stat* out) {
  return at(path, true, [&](uint64_t h) { return fill(h, out); });
}
int lstat(const char* path, struct stat* out) {
  return at(path, false, [&](uint64_t h) { return fill(h, out); });
}
int statvfs(const char* path, struct statvfs* out) {
  return at(path, true, [&](uint64_t h) { return space(h, out); });
}
int chmod(const char* path, mode_t mode) {
  return at(path, true, [&](uint64_t h) { return kept(__nomad_fs_mode(h, mode)); });
}
// What may run is the word of its manifest, not of a mode bit.
int access(const char* path, int) {
  return at(path, true, [](uint64_t) { return 0; });
}
int mkdir(const char* path, mode_t) {
  return result(__nomad_fs_create(path, NM_FS_KIND_DIR, nullptr, UINT64_MAX));
}
int unlink(const char* path) { return result(__nomad_fs_remove(path, 0)); }
int rmdir(const char* path) { return result(__nomad_fs_remove(path, 1)); }
int link(const char* from, const char* to) { return result(__nomad_fs_link(from, to)); }
int symlink(const char* target, const char* path) {
  return result(__nomad_fs_create(path, NM_FS_KIND_SYMLINK, target, 0777));
}
ssize_t readlink(const char* path, char* buf, size_t n) {
  size_t got = 0;
  const int e = __nomad_fs_readlink(path, buf, n, &got);
  return e ? fail(e) : static_cast<ssize_t>(got);
}
int chdir(const char* path) { return result(__nomad_fs_chdir(path)); }
char* getcwd(char* out, size_t n) { return result(__nomad_fs_getcwd(out, n)) ? nullptr : out; }
char* realpath(const char* path, char* out) {
  char* to = out ? out : static_cast<char*>(malloc(PATH_MAX));
  if (!to)
    return errno = ENOMEM, nullptr;
  if (int e = __nomad_fs_canonical(path, to, PATH_MAX)) {
    if (!out)
      free(to);
    return errno = e, nullptr;
  }
  return to;
}
// Files are made with the bits a launcher elsewhere would leave them.
mode_t umask(mode_t) { return 022; }

DIR* opendir(const char* path) {
  uint64_t h;
  if (int e = __nomad_fs_lookup(path, 1, &h))
    return errno = e, nullptr;
  nm_native_attr a;
  int e = __nomad_fs_attr(h, &a);
  if (!e && !S_ISDIR(a.mode))
    e = ENOTDIR;
  if (!e) {
    auto* dir = new nomad_dir;
    dir->handle = h;
    return dir;
  }
  __nomad_fs_close(h);
  return errno = e, nullptr;
}

struct dirent* readdir(DIR* dir) {
  while (dir->at == dir->len) {
    if (dir->cookie == NM_FS_READDIR_END)
      return nullptr;
    dir->at = 0;
    dir->len = sizeof dir->page;
    if (int e = __nomad_fs_readdir(dir->handle, dir->cookie, dir->page, &dir->len, &dir->cookie)) {
      dir->len = 0;
      dir->cookie = NM_FS_READDIR_END;
      return errno = e, nullptr;
    }
  }
  // A stat record, then the name with its NUL, padded to eight bytes.
  const unsigned char* row = dir->page + dir->at;
  const size_t left = dir->len - dir->at;
  const size_t room = left > NM_FS_STAT_FIXED ? left - NM_FS_STAT_FIXED : 0;
  const char* name = reinterpret_cast<const char*>(row) + NM_FS_STAT_FIXED;
  const void* end = room ? memchr(name, 0, room) : nullptr;
  const size_t n = end ? static_cast<size_t>(static_cast<const char*>(end) - name) : 0;
  const size_t record = NM_FS_STAT_FIXED + ((n + 8) & ~size_t(7));
  if (!n || n > NM_FS_NAME_MAX || record > left)
    return errno = EIO, nullptr;
  dir->at += record;
  const mode_t type = row[0] == NM_FS_KIND_FILE      ? S_IFREG
                      : row[0] == NM_FS_KIND_DIR     ? S_IFDIR
                      : row[0] == NM_FS_KIND_SYMLINK ? S_IFLNK
                                                     : 0;
  dir->entry.d_type = static_cast<unsigned char>(type >> 12);
  memcpy(dir->entry.d_name, name, n + 1);
  return &dir->entry;
}

int closedir(DIR* dir) {
  const int e = __nomad_fs_close(dir->handle);
  delete dir;
  return result(e);
}

// --- the process ----------------------------------------------------------------------

pid_t getpid() { return static_cast<pid_t>(__nomad_rt_pid()); }
uid_t getuid() { return 0; }
int getpagesize() { return 4096; }
long sysconf(int what) {
  switch (what) {
  case _SC_PAGE_SIZE:
    return 4096;
  case _SC_NPROCESSORS_ONLN: {
    uint64_t idle;
    const auto n = nomad_cpu_stats(UINT64_MAX, &idle);
    return n > 0 ? static_cast<long>(n) : 1;
  }
  }
  return fail(EINVAL);
}
int gethostname(char* out, size_t n) {
  static const char name[] = "nomad";
  if (n < sizeof name)
    return fail(ENAMETOOLONG);
  memcpy(out, name, sizeof name);
  return 0;
}
int getrusage(int, struct rusage* out) {
  const clock_t used = clock();
  *out = {};
  if (used != static_cast<clock_t>(-1))
    out->ru_utime = {static_cast<time_t>(used / CLOCKS_PER_SEC),
                     static_cast<long>(used % CLOCKS_PER_SEC * (1000000 / CLOCKS_PER_SEC))};
  return 0;
}
int uname(struct utsname* out) {
  *out = {"Nomad", "nomad", "0", "0", "x86_64"};
  return 0;
}
int usleep(unsigned us) { return __nomad_c_sleep_ns(us * UINT64_C(1000)), 0; }
unsigned sleep(unsigned s) { return __nomad_c_sleep_ns(s * UINT64_C(1000000000)), 0; }
char** nomad_sys_environ() {
  static char* none[] = {nullptr};
  char** rows = *__nomad_environ_slot();
  return rows ? rows : none;
}
void nomad_sys_flush() { Console::console().flush(); }

size_t strnlen(const char* text, size_t most) {
  const void* end = memchr(text, 0, most);
  return end ? static_cast<size_t>(static_cast<const char*>(end) - text) : most;
}
char* strtok_r(char* text, const char* breaks, char** next) {
  char* p = text ? text : *next;
  p += strspn(p, breaks);
  if (!*p)
    return *next = p, nullptr;
  char* end = p + strcspn(p, breaks);
  *next = *end ? end + 1 : end;
  *end = 0;
  return p;
}
}

// --- threads -----------------------------------------------------------------

// A joinable thread owns its block until the join; a detached one has
// given it to the thread itself.
struct nm_thread {
  void* (*start)(void*);
  void* argument;
  void* result = nullptr;
  uintptr_t native = 0;
  std::atomic<bool> shared = true; // by the thread and its handle
  void drop() {
    if (!shared.exchange(false))
      delete this;
  }
};

namespace {
constexpr size_t default_stack = 8 << 20, most_stack = 16 << 20;

void* enter(void* block) {
  auto* self = static_cast<nm_thread*>(block);
  self->result = self->start(self->argument);
  self->drop();
  return nullptr;
}
} // namespace

int pthread_attr_init(pthread_attr_t* a) {
  a->stack = default_stack;
  return 0;
}
int pthread_attr_destroy(pthread_attr_t*) { return 0; }
int pthread_attr_setstacksize(pthread_attr_t* a, size_t size) {
  a->stack = std::min(size, most_stack);
  return 0;
}

int pthread_create(pthread_t* out, const pthread_attr_t* a, void* (*start)(void*), void* argument) {
  auto* made = new nm_thread{start, argument};
  made->native = __nomad_cxx_thread_spawn(enter, made, a ? a->stack : default_stack);
  if (!made->native) {
    delete made;
    return EAGAIN;
  }
  *out = made;
  return 0;
}

int pthread_join(pthread_t t, void** result) {
  if (int error = __nomad_c_thread_join(t->native))
    return error;
  if (result)
    *result = t->result;
  delete t;
  return 0;
}

int pthread_detach(pthread_t t) {
  __nomad_c_thread_detach(t->native);
  t->drop();
  return 0;
}

int pthread_getunique_np(pthread_t* t, pthread_id_np_t* id) {
  *id = __nomad_c_thread_id((*t)->native);
  return 0;
}
pthread_id_np_t pthread_getthreadid_np() { return std::__libcpp_thread_get_current_id(); }
