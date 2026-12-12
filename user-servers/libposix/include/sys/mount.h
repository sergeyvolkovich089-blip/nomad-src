/* The box model's mount plane (2026-12-12): bind-only, per-session.
 * mount() binds the existing directory `source` over the existing
 * directory `target` in the calling session's own namespace (the first
 * mount gives the session a private copy of the tree); umount() undoes
 * a bind of this session. There is no fstype/data word here — the
 * backing is whatever the namespace already names — and the only flag
 * spoken is MS_BIND (0 stands for it); any other flag refuses EINVAL.
 * EBUSY while a handle lives through the binding; ENOENT for a binding
 * the session did not make. */
#ifndef NOMAD_SYS_MOUNT_H
#define NOMAD_SYS_MOUNT_H

#define MS_BIND 4096

int mount(const char *source, const char *target, const char *filesystemtype,
          unsigned long mountflags, const void *data);
int umount(const char *target);

#endif /* NOMAD_SYS_MOUNT_H */