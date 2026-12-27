/* A native program has no list of the users: `~name` stays as it is, and
 * the home directory is $HOME. */
#pragma once
#include "nomad-sys.h"
struct passwd {
  char *pw_name, *pw_dir;
  uid_t pw_uid;
  gid_t pw_gid;
};
static inline int getpwnam_r(const char *name, struct passwd *row, char *buf, size_t n, struct passwd **out) {
  (void)name, (void)row, (void)buf, (void)n;
  *out = NULL;
  return 0;
}
static inline int getpwuid_r(uid_t uid, struct passwd *row, char *buf, size_t n, struct passwd **out) {
  (void)uid, (void)row, (void)buf, (void)n;
  *out = NULL;
  return 0;
}
