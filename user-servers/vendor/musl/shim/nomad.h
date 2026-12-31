/* What musl's sources take from inside musl, over libposix. Included
 * before each of them (build/configure.py). */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#define hidden __attribute__((__visibility__("hidden")))
#define weak_alias(old, new) extern __typeof(old) new __attribute__((__weak__, __alias__(#old)))
#define __strchrnul strchrnul
#define __lctrans_cur(text) (text)
#define LCTRANS_CUR(text) (text)
#define FLOCK(file) ((void)(file))
#define FUNLOCK(file) ((void)(file))
#define pthread_setcancelstate(state, old) ((void)(old))
extern int __optpos, __optreset;
hidden void __getopt_msg(const char *, const char *, const char *, __SIZE_TYPE__);
