//===-- ABI bridge for the freestanding Zig runtime ---------------*- C++ -*-===//

#include "src/__support/OSUtil/nomad/fs.h"
#include "src/__support/OSUtil/nomad/sys.h"

namespace os = LIBC_NAMESPACE::nomad_os;

extern "C" {

int __nomad_zig_open(const char *path, bool create, bool exclusive,
                     bool truncate, uint64_t *handle) {
  uint64_t size;
  return os::fs_open(path, {create, exclusive, truncate}, handle, &size);
}

int __nomad_zig_read(uint64_t handle, uint64_t offset, void *buffer, size_t size,
                     size_t *count) {
  return os::fs_read(handle, offset, buffer, size, count);
}

int __nomad_zig_write(uint64_t handle, uint64_t offset, const void *buffer,
                      size_t size, size_t *count) {
  return os::fs_write(handle, offset, buffer, size, count);
}

int __nomad_zig_size(uint64_t handle, uint64_t *size) {
  return os::fs_size(handle, size);
}

void __nomad_zig_close(uint64_t handle) { os::fs_close(handle); }

int __nomad_zig_remove(const char *path) { return os::fs_remove(path, false); }

void __nomad_zig_log(const char *data, size_t size) {
  os::log_write(data, size);
}

int64_t __nomad_zig_ticks() { return nomad_time_now(); }
int64_t __nomad_zig_frequency() { return nomad_time_freq(); }
int64_t __nomad_zig_realtime() { return nomad_time_realtime(); }

bool __nomad_zig_random(void *buffer, size_t size) {
  auto *bytes = static_cast<unsigned char *>(buffer);
  while (size != 0) {
    size_t chunk = size < 256 ? size : 256;
    if (nomad_random(bytes, chunk) != static_cast<int64_t>(chunk))
      return false;
    bytes += chunk;
    size -= chunk;
  }
  return true;
}

[[noreturn]] void __nomad_zig_abort() { nomad_task_exit(134); }

} // extern "C"
