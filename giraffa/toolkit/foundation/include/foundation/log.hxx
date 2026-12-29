#pragma once

#include <functional>
#include <string>
#include <string_view>

/// Lines for whoever looks into what a program does. They go to stderr: into
/// the shell's window, or into the system log for a program without one.
namespace foundation::log {

enum class Level { Debug, Info, Warning, Error };

void write(Level level, std::string_view part, std::string_view text);
inline void debug(std::string_view part, std::string_view text) { write(Level::Debug, part, text); }
inline void info(std::string_view part, std::string_view text) { write(Level::Info, part, text); }
inline void warning(std::string_view part, std::string_view text) { write(Level::Warning, part, text); }
inline void error(std::string_view part, std::string_view text) { write(Level::Error, part, text); }

/// Below it nothing is written; Info to begin with.
void set_level(Level level);
/// Takes the lines instead of stderr; an empty one gives them back.
void set_sink(std::function<void(Level, const std::string &)> sink);

} // namespace foundation::log
