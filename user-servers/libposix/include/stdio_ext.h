#ifndef _NOMAD_POSIX_STDIO_EXT_H
#define _NOMAD_POSIX_STDIO_EXT_H
#include <stdio.h>

size_t __fpending(FILE *stream);
int __freading(FILE *stream);
void __fpurge(FILE *stream);
size_t __freadahead(FILE *stream);
/* Serialize access to the stream while using or advancing this pointer. */
const char *__freadptr(FILE *stream, size_t *size);
void __freadptrinc(FILE *stream, size_t count);
void __fseterr(FILE *stream);
#endif
