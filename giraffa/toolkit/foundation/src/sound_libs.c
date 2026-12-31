/* The decoders of others, in one place (extern/dr_libs, extern/stb). */

/* Their assertions are off in every build: a broken file is no reason to stop
 * the program that opens it. */
#ifndef NDEBUG
#define NDEBUG
#endif
#include <assert.h>

#define DR_MP3_IMPLEMENTATION
#define DR_MP3_NO_STDIO
#include "dr_mp3.h"

#define DR_FLAC_IMPLEMENTATION
#define DR_FLAC_NO_STDIO
#define DR_FLAC_NO_OGG
#include "dr_flac.h"

#if !defined(__linux__) && !defined(alloca)
#define alloca __builtin_alloca
#endif
#define STB_VORBIS_NO_PUSHDATA_API
#include "stb_vorbis.c"
