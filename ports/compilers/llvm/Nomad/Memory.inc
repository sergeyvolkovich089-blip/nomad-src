//===- Nomad/Memory.inc - Whole pages on Nomad ------------------*- C++ -*-===//
//
// Pages are writable or executable, never both, and no page turns from one
// into the other: nothing here for a JIT, and the compilers do not use one.
// What is left is zeroed pages to write: lld puts its output together in them.
//
//===----------------------------------------------------------------------===//

#include "Unix/Unix.h"
#include "llvm/Support/Errc.h"
#include "llvm/Support/MathExtras.h"
#include <cstdlib>
#include <cstring>

namespace llvm {
namespace sys {

MemoryBlock Memory::allocateMappedMemory(size_t NumBytes,
                                         const MemoryBlock *const,
                                         unsigned PFlags, std::error_code &EC) {
  EC = std::error_code();
  if (NumBytes == 0)
    return MemoryBlock();
  if (PFlags & MF_EXEC) {
    EC = make_error_code(errc::function_not_supported);
    return MemoryBlock();
  }
  constexpr size_t Page = 4096;
  const size_t Size = NumBytes <= SIZE_MAX - Page ? alignTo(NumBytes, Page) : 0;
  void *Pages = Size ? std::aligned_alloc(Page, Size) : nullptr;
  if (!Pages) {
    EC = make_error_code(errc::not_enough_memory);
    return MemoryBlock();
  }
  std::memset(Pages, 0, Size);
  MemoryBlock Result(Pages, Size);
  Result.Flags = PFlags;
  return Result;
}

std::error_code Memory::releaseMappedMemory(MemoryBlock &M) {
  std::free(M.Address);
  M.Address = nullptr;
  M.AllocatedSize = 0;
  return std::error_code();
}

std::error_code Memory::protectMappedMemory(const MemoryBlock &, unsigned) {
  return make_error_code(errc::function_not_supported);
}

void Memory::InvalidateInstructionCache(const void *, size_t) {}

} // namespace sys
} // namespace llvm
