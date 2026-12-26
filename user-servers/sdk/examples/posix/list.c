/* A POSIX program (nomad-cc): what is in the given directories. */
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static int list(const char *path) {
    DIR *dir = opendir(path);
    if (!dir) {
        fprintf(stderr, "%s: %s\n", path, strerror(errno));
        return 1;
    }
    for (struct dirent *entry; (entry = readdir(dir));) {
        char name[PATH_MAX];
        struct stat st;
        if (snprintf(name, sizeof name, "%s/%s", path, entry->d_name) >= (int)sizeof name || lstat(name, &st) != 0)
            continue;
        printf("%10lld  %s%s\n", (long long)st.st_size, entry->d_name, S_ISDIR(st.st_mode) ? "/" : "");
    }
    closedir(dir);
    return 0;
}

int main(int argc, char **argv) {
    int failed = 0;
    for (int i = 1; i < argc; i++)
        failed |= list(argv[i]);
    return argc > 1 ? failed : list(".");
}
