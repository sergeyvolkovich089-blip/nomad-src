#ifndef _NOMAD_UNWIND_LINK_H
#define _NOMAD_UNWIND_LINK_H
#include <elf.h>
#include <stddef.h>
#define ElfW(type) Elf64_##type
struct dl_phdr_info {
    Elf64_Addr dlpi_addr;
    const char *dlpi_name;
    const Elf64_Phdr *dlpi_phdr;
    Elf64_Half dlpi_phnum;
    unsigned long long dlpi_adds;
    unsigned long long dlpi_subs;
    size_t dlpi_tls_modid;
    void *dlpi_tls_data;
};
/* For libunwind's eyes only, so not among libposix's headers: the
 * startup program and libraries (libshared); static fallback in support.cpp. */
#define dl_iterate_phdr __nomad_iterate_phdr
#ifdef __cplusplus
extern "C"
#endif
int dl_iterate_phdr(int (*visit)(struct dl_phdr_info *info, size_t size, void *data), void *data);
#endif
