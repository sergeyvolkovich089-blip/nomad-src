// A native C++20 program: the SDK's libc++, exceptions included.
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

int main(int argc, char **argv) {
  std::vector<std::string> words(argv + (argc > 0), argv + argc);
  try {
    if (words.empty()) {
      throw std::invalid_argument("give me words to sort");
    }
    std::ranges::sort(words);
    for (const auto &word : words) {
      std::cout << word << '\n';
    }
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 2;
  }
}
