#pragma once

#include <foundation/result.hxx>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace foundation {

/// Another program. On Nomad it runs in the same user's session, with no more
/// services than this one has, and needs a manifest of its own.
class Process {
public:
  struct Start {
    std::string program; ///< its path
    std::vector<std::string> arguments;
    /// "NAME=value". On Nomad it is all the program gets.
    std::vector<std::string> environment;
  };

  [[nodiscard]] static Result<Process> start(const Start &what);

  [[nodiscard]] std::uint64_t id() const noexcept { return m_Id; }
  /// How it ended; nothing while it runs. 0: well.
  [[nodiscard]] std::optional<int> ended();
  /// Asks it to stop.
  Result<void> stop();

private:
  explicit Process(std::uint64_t id) : m_Id(id) {}

  std::uint64_t m_Id = 0;
  std::optional<int> m_Ended;
};

} // namespace foundation
