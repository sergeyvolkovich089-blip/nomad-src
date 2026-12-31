#pragma once
// libc++ selects the handle-to-handle copy route through this private header;
// it's implemented by the native FS COPY verb, not the Darwin API.
#include "adapter.h"
using copyfile_state_t = void*;
#define COPYFILE_DATA 1
static inline copyfile_state_t copyfile_state_alloc() { return nullptr; }
static inline void copyfile_state_free(copyfile_state_t) {}
static inline int fcopyfile(int from, int to, copyfile_state_t, unsigned) {
  nm_native_attr a;
  int e = __nomad_fs_attr(from,&a);
  if (!e) e = __nomad_fs_copy(from,to,a.size);
  return nm_result(e);
}
