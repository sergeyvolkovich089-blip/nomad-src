#ifndef _NOMAD_POSIX_DLFCN_H
#define _NOMAD_POSIX_DLFCN_H
/* dlopen over libshared's in-process loader (Windows model, eager
 * binding). Values are musl's/glibc's. Works in a dynamic program (one
 * linked against a shared library); a static program's dlopen answers
 * NULL with a dlerror. A plugin resolves its imports in itself, its
 * DT_NEEDED, the executable (link it with --export-dynamic), then the
 * RTLD_GLOBAL objects. dlclose keeps the object resident (musl).
 * Objects with thread-local storage are refused for now. */

#define RTLD_LAZY 1
#define RTLD_NOW 2
#define RTLD_NOLOAD 4
#define RTLD_NODELETE 4096
#define RTLD_GLOBAL 256
#define RTLD_LOCAL 0

#define RTLD_NEXT ((void *)-1)
#define RTLD_DEFAULT ((void *)0)

#ifdef __cplusplus
extern "C" {
#endif

void *dlopen(const char *file, int mode);
int dlclose(void *handle);
char *dlerror(void);
void *dlsym(void *__restrict handle, const char *__restrict name);

typedef struct {
    const char *dli_fname;
    void *dli_fbase;
    const char *dli_sname;
    void *dli_saddr;
} Dl_info;

int dladdr(const void *addr, Dl_info *info);

#ifdef __cplusplus
}
#endif

#endif
