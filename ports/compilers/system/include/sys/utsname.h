#pragma once

struct utsname {
    char sysname[16];
    char nodename[16];
    char release[16];
    char version[16];
    char machine[16];
};

#ifdef __cplusplus
extern "C" {
#endif
int uname(struct utsname *out) __asm__("__nomad_sys_uname");
#ifdef __cplusplus
}
#endif
