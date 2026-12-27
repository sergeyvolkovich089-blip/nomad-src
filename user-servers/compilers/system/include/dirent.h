#pragma once
#include "sys/stat.h"
struct dirent {
  ino_t d_ino;
  unsigned char d_type; /* the file type bits of st_mode, shifted */
  char d_name[256];
};
#define DTTOIF(type) ((mode_t)(type) << 12)
typedef struct nomad_dir DIR;
NM_SYS_BEGIN
DIR *opendir(const char *) NM_SYS(opendir);
struct dirent *readdir(DIR *) NM_SYS(readdir);
int closedir(DIR *) NM_SYS(closedir);
NM_SYS_END
