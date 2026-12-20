#pragma once
#include <stddef.h>
extern "C" int __nomad_cxx_getentropy(void*, size_t);
#define getentropy __nomad_cxx_getentropy
