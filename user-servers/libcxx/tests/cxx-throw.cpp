// The other translation unit of cxx-smoke: the thrower.
#include <stdexcept>
#include <string>

struct Cleanup {
  int* left;
  ~Cleanup() { --*left; }
};

[[gnu::noinline]] void throw_from_afar(int depth, int* left) {
  ++*left;
  Cleanup cleanup{left};
  if (depth == 0)
    throw std::out_of_range("from afar " + std::to_string(2.5));
  throw_from_afar(depth - 1, left);
}
