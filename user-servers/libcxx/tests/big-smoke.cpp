// A program the size of a compiler: does the system launch it, and does it
// get the memory a compiler needs? big-smoke [heap MiB, 320 by default]
//
// The image is some 100 MiB: bytes nobody reads twice, and 300 000 words
// the loader has to relocate, as in the tables of LLVM.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <vector>

asm(R"(
    .section .rodata.big,"a",@progbits
    .balign 4096
big_bytes:
    .fill 96 << 20, 1, 0x5a
big_bytes_end:
    .section .data.rel.ro.big,"aw",@progbits
    .balign 8
big_words:
    .rept 300000
    .quad big_bytes
    .endr
big_words_end:
    .text
)");
extern "C" __attribute__((visibility("hidden"))) const unsigned char big_bytes[], big_bytes_end[];
extern "C" __attribute__((visibility("hidden"))) const unsigned char* const big_words[];
extern "C" __attribute__((visibility("hidden"))) const unsigned char* const big_words_end[];

namespace {
constexpr size_t page = 4096, piece = 1 << 20;

// Templates and nested expressions: a compiler's recursion is the main
// stack's. A frame here is a little over 1 KiB.
[[gnu::noinline]] unsigned deep(unsigned n) {
  volatile unsigned char frame[1024];
  frame[n % sizeof frame] = static_cast<unsigned char>(n);
  return n ? deep(n - 1) + frame[n % sizeof frame] : frame[0];
}
} // namespace

int main(int argc, char** argv) {
  size_t bytes = 0, words = 0;
  for (const unsigned char* p = big_bytes; p < big_bytes_end; p += page)
    bytes += *p == 0x5a;
  for (auto p = big_words; p < big_words_end; ++p)
    words += *p == big_bytes;
  printf("big-smoke: image %zu of %zu pages, %zu of %zu words\n", bytes,
         static_cast<size_t>(big_bytes_end - big_bytes) / page, words, static_cast<size_t>(big_words_end - big_words));
  fflush(stdout);

  unsigned sum = deep(6000); // over 6 MiB
  printf("big-smoke: stack ok (%u)\n", sum);
  fflush(stdout);

  const size_t want = argc > 1 ? strtoul(argv[1], nullptr, 10) : 320;
  std::vector<std::unique_ptr<unsigned char[]>> heap;
  while (heap.size() < want) {
    std::unique_ptr<unsigned char[]> p(new (std::nothrow) unsigned char[piece]);
    if (!p)
      break;
    for (size_t i = 0; i < piece; i += page)
      p[i] = static_cast<unsigned char>(heap.size());
    heap.push_back(std::move(p));
  }
  printf("big-smoke: heap %zu of %zu MiB\n", heap.size(), want);
  const bool ok = heap.size() == want && words == static_cast<size_t>(big_words_end - big_words) &&
                  bytes == static_cast<size_t>(big_bytes_end - big_bytes) / page;
  printf("big-smoke: %s\n", ok ? "ok" : "FAILED");
  return !ok;
}
