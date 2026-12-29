#pragma once

#include <foundation/result.hxx>

#include <chrono>
#include <compare>
#include <cstdint>
#include <string>
#include <string_view>

namespace foundation {

using Duration = std::chrono::nanoseconds;

/// The calendar's view of a moment, in some time zone.
struct DateParts {
  int year = 1970, month = 1, day = 1;
  int hour = 0, minute = 0, second = 0;
  int weekday = 4; ///< 0 = Sunday
};

/// A moment: nanoseconds since 1970-01-01 00:00 UTC.
class Date {
public:
  constexpr Date() = default;
  constexpr explicit Date(std::int64_t unix_ns) : m_Ns(unix_ns) {}

  [[nodiscard]] static Date now();
  [[nodiscard]] static constexpr Date from_seconds(std::int64_t s) { return Date(s * 1'000'000'000); }
  /// `offset_minutes`: how far the zone of `parts` is ahead of UTC.
  [[nodiscard]] static Date from_parts(const DateParts &parts, int offset_minutes = 0);
  /// "2026-12-29", "2026-12-29T10:15:30Z", "...+02:00", with a fraction or not.
  [[nodiscard]] static Result<Date> parse_iso(std::string_view text);

  [[nodiscard]] constexpr std::int64_t unix_ns() const { return m_Ns; }
  [[nodiscard]] constexpr std::int64_t unix_seconds() const {
    return m_Ns / 1'000'000'000 - (m_Ns % 1'000'000'000 < 0 ? 1 : 0);
  }
  [[nodiscard]] DateParts parts(int offset_minutes = 0) const;
  /// UTC: "2026-12-29T10:15:30Z"; a fraction only if there is one.
  [[nodiscard]] std::string iso() const;

  constexpr auto operator<=>(const Date &) const = default;
  constexpr Date operator+(Duration d) const { return Date(m_Ns + d.count()); }
  constexpr Duration operator-(Date other) const { return Duration(m_Ns - other.m_Ns); }

private:
  std::int64_t m_Ns = 0;
};

} // namespace foundation
