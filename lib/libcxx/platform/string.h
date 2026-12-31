#pragma once
#include_next <string.h>
#include <stddef.h>
extern "C" int __nomad_cxx_strerror_r(int,char*,size_t);
#define strerror_r __nomad_cxx_strerror_r
