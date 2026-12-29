#ifndef _NOMAD_POSIX_PATHS_H
#define _NOMAD_POSIX_PATHS_H
/* A program sees /system/posix/bin where it asks for /bin (exec.c). */
#define _PATH_DEFPATH "/system/posix/bin:/system/binaries"
#define _PATH_STDPATH _PATH_DEFPATH
#define _PATH_BSHELL "/bin/sh"
#define _PATH_DEVNULL "/dev/null"
#define _PATH_TTY "/dev/tty"
#define _PATH_TMP "/tmp/"
#endif
