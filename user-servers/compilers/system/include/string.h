#pragma once
#include_next <string.h>

#include "nomad-sys.h"

NM_SYS_BEGIN
size_t strnlen(const char *, size_t) NM_SYS(strnlen);
char *strtok_r(char *, const char *, char **) NM_SYS(strtok_r);
NM_SYS_END
