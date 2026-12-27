#pragma once
#include "nomad-sys.h"
#define STDIN_FILENO 0
#define STDOUT_FILENO 1
#define STDERR_FILENO 2
#define F_OK 0
#define X_OK 1
#define W_OK 2
#define R_OK 4
#ifndef SEEK_SET
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#endif
#define _SC_PAGE_SIZE 1
#define _SC_PAGESIZE 1
#define _SC_GETPW_R_SIZE_MAX 2
#define _SC_NPROCESSORS_ONLN 3
#define _SC_ARG_MAX 4
NM_SYS_BEGIN
ssize_t read(int, void *, size_t) NM_SYS(read);
ssize_t write(int, const void *, size_t) NM_SYS(write);
ssize_t pread(int, void *, size_t, off_t) NM_SYS(pread);
off_t lseek(int, off_t, int) NM_SYS(lseek);
int close(int) NM_SYS(close);
int dup(int) NM_SYS(dup);
int dup2(int, int) NM_SYS(dup2);
int ftruncate(int, off_t) NM_SYS(ftruncate);
int fsync(int) NM_SYS(fsync);
int isatty(int) NM_SYS(isatty);
int access(const char *, int) NM_SYS(access);
int unlink(const char *) NM_SYS(unlink);
int rmdir(const char *) NM_SYS(rmdir);
int link(const char *, const char *) NM_SYS(link);
int symlink(const char *, const char *) NM_SYS(symlink);
ssize_t readlink(const char *, char *, size_t) NM_SYS(readlink);
int chdir(const char *) NM_SYS(chdir);
char *getcwd(char *, size_t) NM_SYS(getcwd);
char *realpath(const char *, char *) NM_SYS(realpath);
int fchown(int, uid_t, gid_t) NM_SYS(fchown);
int gethostname(char *, size_t) NM_SYS(gethostname);
long sysconf(int) NM_SYS(sysconf);
int getpagesize(void) NM_SYS(getpagesize);
pid_t getpid(void) NM_SYS(getpid);
uid_t getuid(void) NM_SYS(getuid);
int usleep(unsigned) NM_SYS(usleep);
unsigned sleep(unsigned) NM_SYS(sleep);
char **nomad_sys_environ(void) NM_SYS(environ);
/* Shows an unfinished line; for an end without atexit's functions. */
void nomad_sys_flush(void) NM_SYS(flush);
NM_SYS_END
#define environ (nomad_sys_environ())
