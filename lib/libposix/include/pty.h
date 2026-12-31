#ifndef _NOMAD_POSIX_PTY_H
#define _NOMAD_POSIX_PTY_H
/* openpty(3): a PTY's master and slave at once (libposix's pty.rs).
 * forkpty is absent: start the child with posix_spawn (POSIX_SPAWN_SETSID
 * and the slave on 0, 1, 2) — it takes the slave as its controlling
 * terminal at birth. */
#include <sys/ioctl.h>
#include <termios.h>
int openpty(int *master, int *slave, char *name, const struct termios *t, const struct winsize *w);
#endif
