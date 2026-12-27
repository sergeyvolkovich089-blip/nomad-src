#pragma once
#include "../nomad-sys.h"
struct statvfs {
  unsigned long f_bsize, f_frsize, f_blocks, f_bfree, f_bavail, f_files, f_ffree, f_favail, f_flag, f_flags;
};
#define MNT_LOCAL 1
NM_SYS_BEGIN
int statvfs(const char *, struct statvfs *) NM_SYS(statvfs);
int fstatvfs(int, struct statvfs *) NM_SYS(fstatvfs);
NM_SYS_END
