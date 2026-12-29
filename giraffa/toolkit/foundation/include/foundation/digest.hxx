#pragma once

#include <foundation/result.hxx>

#include <array>
#include <cstdint>
#include <span>
#include <string>

namespace foundation {

/// SHA-256 of what is given piece by piece.
class Sha256 {
public:
  Sha256() noexcept;
  Sha256 &add(std::span<const std::uint8_t> bytes) noexcept;
  /// 64 hexadecimal digits. Nothing is to be added afterwards.
  [[nodiscard]] std::string finish() noexcept;

  [[nodiscard]] static std::string of(std::span<const std::uint8_t> bytes) { return Sha256().add(bytes).finish(); }
  [[nodiscard]] static Result<std::string> of_file(const std::string &path);

private:
  void block(const std::uint8_t *bytes) noexcept;

  std::array<std::uint32_t, 8> m_State;
  std::array<std::uint8_t, 64> m_Rest{};
  std::uint64_t m_Length = 0;
};

} // namespace foundation
