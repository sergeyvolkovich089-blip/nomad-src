// cxx-smoke: the stand's check of C++ (lib/libcxx/README.md): exceptions
// across objects, RTTI, streams, threads and timed waits, thread_local
// and static destructors, files, random numbers, terminate.
// Exit 64 is success, reached only through every static destructor.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cwctype>
#include <ctime>
#if _LIBCPP_HAS_FILESYSTEM
#include <filesystem>
#endif
#include <format>
#include <fstream>
#include <future>
#include <iostream>
#include <locale>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <span>
#include <sstream>
#include <string>
#include <thread>
#include <typeinfo>
#include <variant>
#include <vector>

void throw_from_afar(int depth, int* left);

namespace {

#define CHECK(expr)                                                                                                    \
  do {                                                                                                                 \
    if (!(expr)) {                                                                                                     \
      std::printf("cxx-smoke: line %d: %s\n", __LINE__, #expr);                                                        \
      std::exit(1);                                                                                                    \
    }                                                                                                                  \
  } while (0)

struct Last {
  std::string name;
  Last() : name("static destructors") { std::cout << "cxx-smoke: static constructors ok" << std::endl; }
  ~Last() {
    std::cout << "cxx-smoke: " << name << " ok" << std::endl;
  }
} last;

struct Shape {
  virtual ~Shape() = default;
};
struct Circle : Shape {};
struct Square : Shape {};

void exceptions() {
  int left = 0;
  bool caught = false;
  try {
    throw_from_afar(20, &left);
  } catch (const std::logic_error& e) {
    caught = std::string(e.what()) == "from afar 2.500000";
  }
  CHECK(caught && left == 0);
  std::unique_ptr<Shape> s = std::make_unique<Circle>();
  CHECK(dynamic_cast<Circle*>(s.get()) && !dynamic_cast<Square*>(s.get()));
  const Shape& r = *s;
  CHECK(typeid(r) == typeid(Circle));
  caught = false;
  try {
    (void)dynamic_cast<const Square&>(r);
  } catch (const std::bad_cast&) {
    caught = true;
  }
  CHECK(caught);
  std::puts("cxx-smoke: exceptions ok");
}

void streams() {
  std::ostringstream out;
  out << 42 << ' ' << 1.5 << ' ' << std::hex << 255 << " привіт";
  CHECK(out.str() == "42 1.5 ff привіт");
  std::istringstream in("17 2.25 word");
  int i;
  double d;
  std::string w;
  in >> i >> d >> w;
  CHECK(in && i == 17 && d == 2.25 && w == "word");
  CHECK(std::format("{:>5}|{:.2f}", 7, 3.14159) == "    7|3.14");
  CHECK(std::locale::classic().name() == "C");
  CHECK(std::use_facet<std::ctype<char>>(std::locale("")).toupper('x') == 'X');
  bool refused = false;
  try {
    std::locale uk("uk_UA.UTF-8");
  } catch (const std::runtime_error&) {
    refused = true;
  }
  CHECK(refused);
  CHECK(std::to_wstring(0.5) == L"0.500000" && std::iswalpha(L'x') && std::towupper(L'x') == L'X');
  std::wcout << L"cxx-smoke: Широкі символи" << std::endl;
  std::puts("cxx-smoke: streams ok");
}

std::atomic<int> gone;
struct PerThread {
  int value = 7;
  ~PerThread() { ++gone; }
};
thread_local PerThread per_thread;

void threads() {
  using namespace std::chrono_literals;
  // Early boot may precede the RTC publication. Do not ask libc++'s
  // noexcept system_clock::now() for UTC until the kernel has it.
  timespec realtime{};
  const auto until = std::chrono::steady_clock::now() + 10s;
  while (std::timespec_get(&realtime, TIME_UTC) != TIME_UTC) {
    CHECK(std::chrono::steady_clock::now() < until);
    std::this_thread::sleep_for(10ms);
  }
  std::puts("cxx-smoke: UTC ready");
  std::mutex m;
  std::condition_variable cv;
  int sum = 0, ready = 0;
  std::vector<std::thread> pool;
  for (int t = 0; t < 4; ++t)
    pool.emplace_back([&, t] {
      per_thread.value += t;
      std::puts("cxx-smoke: worker entered");
      for (int i = 0; i < 1000; ++i) {
        std::lock_guard lock(m);
        ++sum;
      }
      std::lock_guard lock(m);
      ++ready;
      std::puts("cxx-smoke: worker ready");
      cv.notify_one();
    });
  std::puts("cxx-smoke: workers started");
  {
    std::unique_lock lock(m);
    CHECK(cv.wait_for(lock, 20s, [&] { return ready == 4; }));
  }
  std::puts("cxx-smoke: workers ready");
  for (auto& t : pool)
    t.join();
  CHECK(sum == 4000 && gone == 4 && per_thread.value == 7);

  std::puts("cxx-smoke: workers joined");
  std::unique_lock lock(m);
  auto start = std::chrono::steady_clock::now();
  CHECK(cv.wait_for(lock, 50ms) == std::cv_status::timeout);
  auto waited = std::chrono::steady_clock::now() - start;
  CHECK(waited >= 45ms && waited < 10s && lock.owns_lock());
  CHECK(cv.wait_until(lock, std::chrono::system_clock::now() - 1s) == std::cv_status::timeout);

  std::puts("cxx-smoke: timed waits ok");
  auto answer = std::async(std::launch::async, []() -> int { throw std::runtime_error("from a thread"); });
  bool caught = false;
  try {
    (void)answer.get();
  } catch (const std::runtime_error&) {
    caught = true;
  }
  CHECK(caught && std::thread::hardware_concurrency() >= 1);
  std::puts("cxx-smoke: threads ok");
}

void files() {
#if _LIBCPP_HAS_FILESYSTEM
  namespace fs = std::filesystem;
#ifdef NOMAD_CXX_SHARED_SMOKE
  const fs::path root = "/tmp/cxx-shared-smoke";
#else
  const fs::path root = "/tmp/cxx-smoke";
#endif
  fs::remove_all(root);
  CHECK(fs::create_directories(root / "a/b"));
  {
    std::ofstream f(root / "a/b/text");
    f << "one\ntwo\n";
    CHECK(f.good());
  }
  std::ifstream f(root / "a/b/text");
  std::string one, two;
  CHECK(std::getline(f, one) && std::getline(f, two) && one == "one" && two == "two");
  CHECK(fs::file_size(root / "a/b/text") == 8);
  CHECK(fs::canonical(root / "a/../a/b") == root / "a/b");
  CHECK(fs::copy_file(root / "a/b/text", root / "copy") && fs::file_size(root / "copy") == 8);
  fs::rename(root / "copy", root / "a/moved");
  int seen = 0;
  for (const auto& entry : fs::recursive_directory_iterator(root))
    seen += entry.is_regular_file();
  CHECK(seen == 2);
  fs::resize_file(root / "a/moved", 3);
  CHECK(fs::file_size(root / "a/moved") == 3);
  std::error_code ec;
  CHECK(!fs::exists(root / "none") && fs::file_size(root / "none", ec) == static_cast<std::uintmax_t>(-1));
  CHECK(ec == std::errc::no_such_file_or_directory && !ec.message().empty());
  // A native symlink traversal must happen before parent cancellation.
  fs::create_directory_symlink("a/b", root / "jump");
  CHECK(fs::is_symlink(fs::symlink_status(root / "jump")));
  CHECK(fs::is_directory(root / "jump") && fs::read_symlink(root / "jump") == "a/b");
  CHECK(fs::canonical(root / "jump/..") == root / "a");
  CHECK(fs::equivalent(root / "jump/text", root / "a/b/text"));
  fs::create_hard_link(root / "a/b/text", root / "hard");
  CHECK(fs::equivalent(root / "hard", root / "a/b/text"));
  CHECK(fs::hard_link_count(root / "hard") == 2);
  CHECK(fs::remove(root / "hard") && fs::remove(root / "jump"));
  fs::create_symlink("loop", root / "loop");
  CHECK(fs::status(root / "loop", ec).type() == fs::file_type::none);
  CHECK(ec == std::errc::too_many_symbolic_link_levels);
  CHECK(fs::remove(root / "loop"));
  fs::create_symlink("missing-target", root / "dangling");
  { std::ofstream via_link(root / "dangling"); via_link << "target"; CHECK(via_link.good()); }
  CHECK(fs::is_symlink(fs::symlink_status(root / "dangling")));
  CHECK(fs::file_size(root / "missing-target") == 6);
  CHECK(fs::remove(root / "dangling") && fs::remove(root / "missing-target"));
  auto old_cwd = fs::current_path();
  fs::current_path(root / "a/b");
  CHECK(fs::current_path() == root / "a/b");
  CHECK(fs::file_size("text") == 8);
  { std::ifstream relative("text"); std::string line;
    CHECK(std::getline(relative, line) && line == "one"); }
  fs::current_path(old_cwd);
  auto stamp = fs::last_write_time(root / "a/b/text");
  auto changed = stamp + std::chrono::seconds(2);
  fs::last_write_time(root / "a/b/text", changed, ec);
  CHECK(!ec && fs::last_write_time(root / "a/b/text") == changed);
  fs::permissions(root / "a/b/text", fs::perms::owner_read, fs::perm_options::replace, ec);
  CHECK(!ec && fs::status(root / "a/b/text").permissions() == fs::perms::owner_read);
  auto info = fs::space(root, ec);
  CHECK(!ec && info.capacity >= info.free);
  { std::ofstream empty(root / "empty"); CHECK(empty.good()); }
  CHECK(fs::copy_file(root / "empty", root / "empty-copy") && fs::is_empty(root / "empty-copy"));
  CHECK(!fs::equivalent(root / "empty", root / "empty-copy"));
  CHECK(!fs::copy_file(root / "empty", root / "empty-copy", fs::copy_options::skip_existing, ec) && !ec);
  CHECK(fs::copy_file(root / "a/b/text", root / "empty-copy", fs::copy_options::overwrite_existing));
  CHECK(fs::file_size(root / "empty-copy") == 8);
  CHECK(fs::remove(root / "empty") && fs::remove(root / "empty-copy"));
  CHECK(fs::remove_all(root) == 5 && !fs::exists(root));

  // More than one READDIR page; deletion must not skip the shifted indices.
  CHECK(fs::create_directory(root));
  for (int i = 0; i < 70; ++i) {
    std::ofstream page_file(root / ("entry-" + std::to_string(i)));
    CHECK(page_file.good());
  }
  unsigned entries = 0;
  for (const auto& entry : fs::directory_iterator(root))
    entries += entry.is_regular_file();
  CHECK(entries == 70);
  CHECK(fs::remove_all(root) == 71 && !fs::exists(root));
  std::puts("cxx-smoke: filesystem ok");
#else
  // C++ streams over native ISO C FILE; paths are strings.
  const char* path = "/tmp/cxx-smoke.txt";
  {
    std::ofstream f(path);
    f << "one\ntwo\n";
    CHECK(f.good());
  }
  {
    std::ifstream f(path);
    std::string one, two;
    CHECK(std::getline(f,one) && std::getline(f,two) && one=="one" && two=="two");
    f.seekg(0);
    CHECK(f.tellg()==0 && std::getline(f,one) && one=="one");
  }
  CHECK(std::remove(path)==0);
#endif
  std::puts("cxx-smoke: files ok");
}

void the_rest() {
  std::random_device device;
  CHECK(device() != device() || device() != device());
  std::map<std::string, std::variant<int, std::string>> m{{"a", 1}, {"b", "two"}};
  CHECK(std::get<std::string>(m["b"]) == "two");
  std::vector<int> v(100);
  std::generate(v.begin(), v.end(), std::mt19937(device()));
  std::ranges::sort(v);
  CHECK(std::ranges::is_sorted(std::span(v)));

  // A process-termination check belongs in a separate, natively launched
  // program; this smoke must not depend on fork/wait from the POSIX box.
}

} // namespace

int main(int argc, char **argv) {
  if (argc == 2 && std::string(argv[1]) == "pipe-child") {
    std::cout << "CXX-NATIVE-PIPE-OUT" << std::endl;
    std::cerr << "CXX-NATIVE-PIPE-ERR" << std::endl;
    return 0;
  }
#if _LIBCPP_HAS_FILESYSTEM
  if (argc > 1) {
    CHECK(argc == 2 && std::string(argv[1]) == "birth-test");
    CHECK(std::getenv("NOMAD_SMOKE_CONTEXT") && std::string(std::getenv("NOMAD_SMOKE_CONTEXT")) == "from-launcher");
    CHECK(std::getenv("EMPTY") && std::string(std::getenv("EMPTY")).empty());
    CHECK(std::getenv("RAW") && static_cast<unsigned char>(std::getenv("RAW")[0]) == 255);
    CHECK(std::filesystem::current_path() == "/tmp");
    CHECK(std::filesystem::is_directory("."));
    std::puts("CXX-BIRTH-OK");
  }
#endif
  exceptions();
  streams();
  threads();
  files();
  the_rest();
#ifdef NOMAD_CXX_SHARED_SMOKE
  std::cout << "CXX-SHARED-SMOKE-OK\n";
#endif
  std::cout << "cxx-smoke: CXX-SMOKE-OK\n";
  return 64;
}
