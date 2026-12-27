#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

static const std::string ready = std::string(4, '4') + "2";
static std::mutex lock;
static int shared;
thread_local std::string last;
thread_local int calls;

extern "C" int probe_ready() { return ready == "44442" ? 42 : 0; }

extern "C" int probe_call(int n) {
  errno = n + 1;
  {
    std::lock_guard<std::mutex> hold(lock);
    ++shared;
  }
  // Each thread has its own: the Rust side counts the calls of one.
  if (calls++ && last.empty()) return -1;
  last = std::to_string(n) + " with enough text to be on the heap";
  std::vector<std::string> many(16, last);
  try {
    throw std::runtime_error(many[n & 15]);
  } catch (const std::exception &e) {
    if (last != e.what()) return -2;
  }
  return errno == n + 1 ? std::atoi(last.c_str()) : -3;
}

extern "C" int probe_threads() {
  std::atomic<int> wrong = 0;
  std::vector<std::thread> threads;
  for (int n = 0; n < 8; ++n)
    threads.emplace_back([n, &wrong] {
      for (int i = 0; i < 200; ++i) wrong += probe_call(n * 1000 + i) != n * 1000 + i;
    });
  for (auto &t : threads) t.join();
  return wrong;
}

extern "C" char *probe_text() {
  auto *p = static_cast<char *>(std::malloc(9));
  std::memcpy(p, "from C++", 9);
  return p;
}

extern "C" int probe_file(const char *path) {
  FILE *f = std::fopen(path, "w");
  if (!f) return errno;
  std::fputs("written by C++\n", f);
  return std::fclose(f);
}

extern "C" void probe_exit(int code) { std::thread([code] { std::exit(code); }).detach(); }
