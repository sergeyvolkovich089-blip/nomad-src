//===-- UTF-8 <-> wchar_t conversion for nomad ------------------*- C++ -*-===//
//
// Upstream's source: its countl_one(char8_t) has no matching overload
// with our compiler (char8_t is not in the list of unsigned types).

#include "src/__support/CPP/bit.h"

#include <stdint.h>

#define countl_one(byte) countl_one(static_cast<uint8_t>(byte))
#include "../../../../../../contrib/llvm-libc/src/__support/wchar/character_converter.cpp"
