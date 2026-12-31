#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <nomad.h>
#include <pthread.h>
#include <stdio.h>
#include <stdint.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int check_posix_sdk(void) {
    nomad_log("posix-root: SDK declarations");
    if (getpagesize() != 4096 || getdtablesize() <= 3 ||
        strcmp(getprogname(), "posix-root-smoke") != 0)
        return 7;
    void *aligned = NULL;
    if (posix_memalign(&aligned, 64, 16) != 0 || aligned == NULL || ((uintptr_t)aligned & 63) != 0)
        return 8;
    free(aligned);
    void *untouched = &aligned;
    if (posix_memalign(&untouched, 3, 16) != EINVAL || untouched != &aligned)
        return 8;
    nomad_log("posix-root: pipe and write buffer");
    int ends[2];
    if (pipe(ends) != 0)
        return 9;
    if (fcntl(ends[0], F_SETFL, O_NONBLOCK) != 0) {
        close(ends[0]);
        close(ends[1]);
        return 9;
    }
    FILE *writer = fdopen(ends[1], "w");
    char byte;
    int pipe_ok = writer && fputc('y', writer) == 'y' && __fpending(writer) == 1;
    if (pipe_ok) {
        __fpurge(writer);
        pipe_ok = __fpending(writer) == 0 && fputc('x', writer) == 'x';
    }
    int closed = writer ? fclose(writer) : close(ends[1]);
    pipe_ok = pipe_ok && closed == 0 && read(ends[0], &byte, 1) == 1 && byte == 'x';
    close(ends[0]);
    if (!pipe_ok)
        return 10;

    nomad_log("posix-root: seek and read buffer");
    int fd = open("/home/posix-root-smoke.txt", O_RDONLY);
    if (fd < 0)
        return 11;
    FILE *stream = fdopen(fd, "r");
    if (!stream) {
        close(fd);
        return 11;
    }
    if (!__freading(stream) || fgetc(stream) != 'h' || ftello(stream) != 1)
        return 12;
    size_t size;
    const char *ahead = __freadptr(stream, &size);
    if (!ahead || size != 4 || __freadahead(stream) != size || *ahead != 'o')
        return 13;
    __freadptrinc(stream, 1);
    if (fgetc(stream) != 'm' || fseeko(stream, 0, SEEK_SET) != 0 || fgetc(stream) != 'h')
        return 14;
    __fpurge(stream);
    __fseterr(stream);
    if (__freadahead(stream) != 0 || __fpending(stream) != 0 || !ferror(stream))
        return 15;
    clearerr(stream);
    return fclose(stream) == 0 ? 0 : 16;
}

/* The plugin calls back here: it needs --export-dynamic. */
int dl_host_bump(int value) {
    return value + 2;
}

static void *visit_from_a_thread(void *visit) {
    int (*plug_visit)(void) = (int (*)(void))visit;
    plug_visit();
    return (void *)(intptr_t)plug_visit();
}

/* The plugin's thread-local count starts anew in every thread. */
static int check_late_tls(void *plug) {
    int (*visit)(void) = (int (*)(void))dlsym(plug, "plug_visit");
    if (!visit || visit() != 41 || visit() != 42 || visit() != 43)
        return 40;
    /* Twice: the second thread may get the first one's place. */
    for (int i = 0; i < 2; i++) {
        pthread_t thread;
        void *count = NULL;
        if (pthread_create(&thread, NULL, visit_from_a_thread, (void *)visit) != 0 ||
            pthread_join(thread, &count) != 0)
            return 41;
        if ((intptr_t)count != 42)
            return 42;
    }
    if (visit() != 44)
        return 43;
    puts("posix-root: tls of a plugin ok");
    return 0;
}

/* A library in Rust: its std works over this program's heap, files and
 * threads. */
static int check_rust_plugin(void) {
    void *plug = dlopen("librustplug.so", RTLD_NOW | RTLD_LOCAL);
    if (!plug) {
        printf("posix-root: dlopen librustplug.so: %s\n", dlerror());
        return 50;
    }
    int (*visit)(void) = (int (*)(void))dlsym(plug, "rustplug_visit");
    int (*threads)(void) = (int (*)(void))dlsym(plug, "rustplug_threads");
    int64_t (*size)(const char *) = (int64_t (*)(const char *))dlsym(plug, "rustplug_read");
    void (*say)(void) = (void (*)(void))dlsym(plug, "rustplug_say");
    if (!visit || !threads || !size || !say)
        return 51;
    if (visit() != 41 || visit() != 42)
        return 52;
    pthread_t thread;
    void *count = NULL;
    if (pthread_create(&thread, NULL, visit_from_a_thread, (void *)visit) != 0 ||
        pthread_join(thread, &count) != 0 || (intptr_t)count != 42)
        return 53;
    if (threads() != 0)
        return 54;
    if (size("/home/posix-root-smoke.txt") < 4 || size("/home/missing") != -1)
        return 55;
    say();
    puts("posix-root: a plugin in Rust ok");
    return 0;
}

static int check_dlopen(void) {
    nomad_log("posix-root: dlopen");
    void *self = dlopen(NULL, RTLD_NOW);
    if (!self || dlsym(self, "dl_host_bump") != (void *)dl_host_bump)
        return 30;
    if (dlopen("libmissing.so", RTLD_NOW) != NULL || dlerror() == NULL || dlerror() != NULL)
        return 31;
    void *plug = dlopen("libplug.so", RTLD_NOW | RTLD_LOCAL);
    if (!plug) {
        printf("posix-root: dlopen libplug.so: %s\n", dlerror());
        return 32;
    }
    if (dlopen("/lib/plug/libplug.so", RTLD_LAZY) != plug || dlopen("libplug.so", RTLD_NOLOAD) != plug)
        return 33;
    int (*answer)(void) = (int (*)(void))dlsym(plug, "plug_answer");
    if (!answer)
        return 34;
    if (answer() != 42)
        return 35;
    Dl_info info;
    if (!dladdr((void *)answer, &info) || strcmp(info.dli_fname, "/lib/plug/libplug.so") != 0 ||
        !info.dli_sname || strcmp(info.dli_sname, "plug_answer") != 0 || info.dli_saddr != (void *)answer)
        return 36;
    if (dlsym(RTLD_DEFAULT, "plug_answer") != NULL)
        return 37;
    int tls = check_late_tls(plug);
    if (tls != 0)
        return tls;
    int rust = check_rust_plugin();
    if (rust != 0)
        return rust;
    if (dlclose(plug) != 0 || dlclose(plug) != 0 || answer() != 42)
        return 38;
    if (dlopen("/home/posix-root-smoke.txt", RTLD_NOW) != NULL)
        return 39;
    puts("posix-root: dlopen ok");
    return 0;
}

int main(void) {
    int home = open("/home/posix-root-smoke.txt", O_RDONLY);
    if (home < 0)
        return 1;
    char bytes[4];
    ssize_t count = read(home, bytes, sizeof(bytes));
    close(home);
    if (count != sizeof(bytes) || memcmp(bytes, "home", sizeof(bytes)) != 0)
        return 2;

    int lib = open("/lib/libposix.so", O_RDONLY);
    if (lib < 0)
        return 3;
    close(lib);

    if (chdir("/home") != 0 || chdir("../..") != 0)
        return 4;
    char cwd[16];
    if (getcwd(cwd, sizeof(cwd)) == NULL || strcmp(cwd, "/") != 0)
        return 5;
    if (open("/system/bin/dyn-smoke", O_RDONLY) >= 0 || errno != ENOENT)
        return 6;

    int result = check_posix_sdk();
    if (result != 0)
        return result;
    result = check_dlopen();
    if (result != 0)
        return result;
    pid_t parent = getpid();
    pid_t child = fork();
    if (child == 0)
        _exit(getppid() == parent && getpagesize() == 4096 ? 23 : 24);
    int status = 0;
    if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 23) {
        printf("posix-root: fork failed pid=%ld errno=%d status=%d\n", (long)child, errno, status);
        return 17;
    }
    puts("posix-root: dynamic fork ok");
    puts("POSIX-ROOT-SMOKE-OK");
    return 0;
}
