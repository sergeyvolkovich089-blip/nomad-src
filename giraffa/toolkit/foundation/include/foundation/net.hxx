#pragma once

#include <foundation/result.hxx>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>

namespace foundation {

/// Set from any thread; whoever works looks at it.
class CancelFlag {
public:
  void cancel() noexcept { m_Set = true; }
  [[nodiscard]] bool cancelled() const noexcept { return m_Set; }

private:
  std::atomic<bool> m_Set{false};
};

/// A TCP connection, one thread's at a time. Calls wait up to `timeout`.
class Connection {
public:
  virtual ~Connection() = default;

  [[nodiscard]] virtual Result<void> send(std::span<const std::uint8_t> bytes) = 0;
  /// Bytes given; 0: the other side has said all.
  [[nodiscard]] virtual Result<std::size_t> receive(std::span<std::uint8_t> into) = 0;

  /// On Nomad the program needs the service `net` in its manifest.
  [[nodiscard]] static Result<std::unique_ptr<Connection>>
  open(const std::string &host, std::uint16_t port,
       std::chrono::milliseconds timeout = std::chrono::seconds(15),
       std::shared_ptr<const CancelFlag> cancel = nullptr);
};

} // namespace foundation
