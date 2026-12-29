#pragma once

#include <foundation/date.hxx>

#include <cstdint>
#include <string>
#include <string_view>

namespace foundation {

/// How a language writes dates, numbers and sizes. English, Ukrainian, Russian,
/// German, French, Spanish and Polish are known; others get ISO dates and
/// English numbers.
class Locale {
public:
  /// A tag such as "uk-UA"; empty is "en-US".
  explicit Locale(std::string_view tag = {});
  /// The language and the time zone the user chose in Settings.
  [[nodiscard]] static Locale current();

  [[nodiscard]] const std::string &language() const noexcept { return m_Language; }
  [[nodiscard]] const std::string &region() const noexcept { return m_Region; }
  /// Minutes ahead of UTC, for the dates below.
  int utc_offset = 0;

  enum class DateStyle { Short, Long }; ///< "29.12.2026", "29 грудня 2026"
  [[nodiscard]] std::string date(Date d, DateStyle style = DateStyle::Short) const;
  [[nodiscard]] std::string time(Date d) const; ///< "10:15", "10:15 AM" in the US
  [[nodiscard]] std::string number(std::int64_t n) const;
  [[nodiscard]] std::string number(double n, int digits) const;
  [[nodiscard]] std::string bytes(std::uint64_t n) const; ///< "12.4 MB", in thousands
  [[nodiscard]] std::string percent(double part) const;   ///< 0.25 -> "25%"
  /// Which of a language's plural forms goes with `n`: 0 = one, 1 = few, 2 = many
  /// (English has 0 and 2).
  [[nodiscard]] int plural(std::int64_t n) const;

private:
  std::string m_Language = "en";
  std::string m_Region = "US";
};

} // namespace foundation
