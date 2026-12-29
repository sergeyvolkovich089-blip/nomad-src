#include <foundation/log.hxx>

#include <array>
#include <atomic>
#include <cstdio>
#include <mutex>

namespace foundation::log {

namespace {

std::atomic<Level> g_Level{Level::Info};
std::mutex g_Mutex;
std::function<void(Level, const std::string &)> g_Sink;

} // namespace

void set_level(Level level) { g_Level = level; }

void set_sink(std::function<void(Level, const std::string &)> sink) {
  std::lock_guard lock(g_Mutex);
  g_Sink = std::move(sink);
}

void write(Level level, std::string_view part, std::string_view text) {
  if (level < g_Level) return;
  constexpr std::array<std::string_view, 4> kMarks{"debug: ", "", "warning: ", "error: "};
  std::string line = "[" + std::string(part) + "] " + std::string(kMarks[static_cast<std::size_t>(level)]);
  // One call is one line, whatever a file's name or an answer had in it.
  for (const char c : text) line += static_cast<unsigned char>(c) < 0x20 && c != '\t' ? ' ' : c;
  std::lock_guard lock(g_Mutex);
  if (g_Sink) {
    g_Sink(level, line);
    return;
  }
  line += '\n';
  (void)std::fwrite(line.data(), 1, line.size(), stderr);
  (void)std::fflush(stderr);
}

} // namespace foundation::log
