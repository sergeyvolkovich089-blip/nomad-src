// say.c in C++ (lib/libc/tests/say.c).
#include <iostream>

int main() {
  std::cout << "say-cxx: stdout" << std::endl;
  std::cerr << "say-cxx: stderr\n";
  std::cout << "say-cxx: no end";
}
