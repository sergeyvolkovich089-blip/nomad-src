#include <foundation/date.hxx>

#include <cstdio>

namespace foundation {

namespace {

constexpr std::int64_t kNs = 1'000'000'000;
constexpr std::int64_t kDay = 86'400;

/// Digits of a fixed width at `at`; moves on, or answers false.
bool digits(std::string_view text, std::size_t &at, int width, int &out) {
  if (text.size() - at < static_cast<std::size_t>(width)) return false;
  out = 0;
  for (int i = 0; i < width; ++i, ++at) {
    if (text[at] < '0' || text[at] > '9') return false;
    out = out * 10 + (text[at] - '0');
  }
  return true;
}

} // namespace

Date Date::now() {
  return Date(std::chrono::duration_cast<std::chrono::nanoseconds>(
                  std::chrono::system_clock::now().time_since_epoch())
                  .count());
}

Date Date::from_parts(const DateParts &p, int offset_minutes) {
  using namespace std::chrono;
  const sys_days days = year(p.year) / month(static_cast<unsigned>(p.month)) / day(static_cast<unsigned>(p.day));
  const std::int64_t seconds = days.time_since_epoch().count() * kDay + p.hour * 3600 + p.minute * 60 +
                               p.second - offset_minutes * 60;
  return from_seconds(seconds);
}

DateParts Date::parts(int offset_minutes) const {
  using namespace std::chrono;
  const std::int64_t s = unix_seconds() + offset_minutes * 60;
  std::int64_t whole = s / kDay, rest = s % kDay;
  if (rest < 0) {
    rest += kDay;
    --whole;
  }
  const sys_days date{days(whole)};
  const year_month_day ymd(date);
  DateParts p;
  p.year = static_cast<int>(ymd.year());
  p.month = static_cast<int>(static_cast<unsigned>(ymd.month()));
  p.day = static_cast<int>(static_cast<unsigned>(ymd.day()));
  p.hour = static_cast<int>(rest / 3600);
  p.minute = static_cast<int>(rest / 60 % 60);
  p.second = static_cast<int>(rest % 60);
  p.weekday = static_cast<int>(weekday(date).c_encoding());
  return p;
}

std::string Date::iso() const {
  const DateParts p = parts();
  char buf[48];
  std::snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02d", p.year, p.month, p.day, p.hour, p.minute,
                p.second);
  std::string out = buf;
  if (const std::int64_t fraction = m_Ns - unix_seconds() * kNs; fraction != 0) {
    std::snprintf(buf, sizeof buf, ".%09lld", static_cast<long long>(fraction));
    out += buf;
    while (out.back() == '0') out.pop_back();
  }
  return out + "Z";
}

Result<Date> Date::parse_iso(std::string_view text) {
  const auto bad = [&] { return Error{Error::Kind::BadData, "not an ISO 8601 date", std::string(text)}; };
  const auto next = [&](std::size_t at, char c) { return at < text.size() && text[at] == c; };
  DateParts p;
  std::size_t at = 0;
  if (!digits(text, at, 4, p.year) || !next(at, '-') || !digits(text, ++at, 2, p.month) || !next(at, '-') ||
      !digits(text, ++at, 2, p.day)) {
    return bad();
  }
  const std::chrono::year_month_day ymd(std::chrono::year(p.year),
                                        std::chrono::month(static_cast<unsigned>(p.month)),
                                        std::chrono::day(static_cast<unsigned>(p.day)));
  if (!ymd.ok()) return bad();
  if (at == text.size()) return from_parts(p);
  if (text[at] != 'T' && text[at] != 't' && text[at] != ' ') return bad();
  if (!digits(text, ++at, 2, p.hour) || !next(at, ':') || !digits(text, ++at, 2, p.minute)) return bad();
  if (next(at, ':') && !digits(text, ++at, 2, p.second)) return bad();
  if (p.hour > 23 || p.minute > 59 || p.second > 60) return bad(); // 60: a leap second
  std::int64_t fraction = 0;
  if (next(at, '.')) {
    std::int64_t unit = kNs;
    const std::size_t first = ++at;
    for (; at < text.size() && text[at] >= '0' && text[at] <= '9'; ++at) {
      unit /= 10;
      fraction += (text[at] - '0') * unit;
    }
    if (at == first) return bad();
  }
  int offset = 0;
  if (next(at, 'Z') || next(at, 'z')) {
    ++at;
  } else if (next(at, '+') || next(at, '-')) {
    const int sign = text[at] == '-' ? -1 : 1;
    int hours = 0, minutes = 0;
    if (!digits(text, ++at, 2, hours)) return bad();
    if (next(at, ':')) ++at;
    if (at < text.size() && !digits(text, at, 2, minutes)) return bad();
    if (hours > 14 || minutes > 59) return bad();
    offset = sign * (hours * 60 + minutes);
  }
  if (at != text.size()) return bad();
  return Date(from_parts(p, offset).unix_ns() + fraction);
}

} // namespace foundation
