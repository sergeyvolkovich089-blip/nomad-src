#include <foundation/locale.hxx>

#include <foundation/preferences.hxx>

#include <array>
#include <cmath>
#include <cstdio>
#include <ctime>

namespace foundation {

namespace {

struct Language {
  std::string_view tag;
  std::string_view decimal, group;
  std::string_view short_date; ///< d, m, y stand for the numbers
  std::string_view long_date;  ///< M for the month's name
  std::array<std::string_view, 12> months;
  std::array<std::string_view, 5> units; ///< B kB MB GB TB
};

constexpr std::string_view kThin = "\u202F"; // a narrow space that does not break
constexpr std::array<std::string_view, 5> kLatinUnits{"B", "kB", "MB", "GB", "TB"};

constexpr Language kLanguages[] = {
    {"en", ".", ",", "m/d/y", "M d, y",
     {"January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
      "November", "December"},
     kLatinUnits},
    {"uk", ",", kThin, "d.m.y", "d M y",
     {"січня", "лютого", "березня", "квітня", "травня", "червня", "липня", "серпня", "вересня", "жовтня",
      "листопада", "грудня"},
     {"Б", "кБ", "МБ", "ГБ", "ТБ"}},
    {"ru", ",", kThin, "d.m.y", "d M y",
     {"января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа", "сентября", "октября",
      "ноября", "декабря"},
     {"Б", "кБ", "МБ", "ГБ", "ТБ"}},
    {"de", ",", ".", "d.m.y", "d. M y",
     {"Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober",
      "November", "Dezember"},
     kLatinUnits},
    {"fr", ",", kThin, "d/m/y", "d M y",
     {"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre",
      "novembre", "décembre"},
     {"o", "ko", "Mo", "Go", "To"}},
    {"es", ",", ".", "d/m/y", "d de M de y",
     {"enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre",
      "noviembre", "diciembre"},
     kLatinUnits},
    {"pl", ",", kThin, "d.m.y", "d M y",
     {"stycznia", "lutego", "marca", "kwietnia", "maja", "czerwca", "lipca", "sierpnia", "września",
      "października", "listopada", "grudnia"},
     kLatinUnits},
};

const Language *known(std::string_view language) {
  for (const auto &l : kLanguages) {
    if (l.tag == language) return &l;
  }
  return nullptr;
}

std::string two(int n) {
  char buf[16];
  std::snprintf(buf, sizeof buf, "%02d", n);
  return buf;
}

/// "de" and "de" in a Spanish date are words, not a day: only letters that
/// stand alone are parts.
std::string fill(std::string_view pattern, const DateParts &p, std::string_view month, bool pad) {
  const auto letter = [&](std::size_t i) {
    return i < pattern.size() && ((pattern[i] >= 'a' && pattern[i] <= 'z') || pattern[i] == 'M');
  };
  std::string out;
  for (std::size_t i = 0; i < pattern.size(); ++i) {
    const bool alone = letter(i) && !letter(i + 1) && (i == 0 || !letter(i - 1));
    if (alone && pattern[i] == 'd') out += pad ? two(p.day) : std::to_string(p.day);
    else if (alone && pattern[i] == 'm') out += pad ? two(p.month) : std::to_string(p.month);
    else if (alone && pattern[i] == 'y') out += std::to_string(p.year);
    else if (alone && pattern[i] == 'M') out += month;
    else out += pattern[i];
  }
  return out;
}

int system_offset() {
#if defined(__nomad__)
  return 0; // its clock runs in UTC and knows no zones
#else
  const std::time_t now = std::time(nullptr);
  std::tm local{};
  localtime_r(&now, &local);
  return static_cast<int>(local.tm_gmtoff / 60);
#endif
}

} // namespace

Locale::Locale(std::string_view tag) {
  if (tag.empty()) return;
  const auto cut = tag.find_first_of("-_");
  m_Language = std::string(tag.substr(0, cut));
  m_Region.clear();
  if (cut != std::string_view::npos) {
    m_Region = std::string(tag.substr(cut + 1, tag.find('.', cut) - cut - 1));
  }
}

Locale Locale::current() {
  const Preferences shell("shell");
  Locale out(shell.get("session.locale", ""));
  const std::string zone = shell.get("session.utc_offset", "");
  out.utc_offset = zone.empty() ? system_offset() : shell.get<int>("session.utc_offset", 0);
  return out;
}

std::string Locale::date(Date d, DateStyle style) const {
  const DateParts p = d.parts(utc_offset);
  const Language *l = known(m_Language);
  if (l == nullptr) return d.iso().substr(0, 10);
  const std::string_view month = l->months[static_cast<std::size_t>(p.month - 1)];
  if (style == DateStyle::Long) return fill(l->long_date, p, month, false);
  // Of those who speak English only Americans begin with the month.
  if (l->tag == "en" && m_Region != "US") return fill("d/m/y", p, month, true);
  return fill(l->short_date, p, month, l->tag != "en");
}

std::string Locale::time(Date d) const {
  const DateParts p = d.parts(utc_offset);
  if (m_Language == "en" && m_Region == "US") {
    const int hour = p.hour % 12 == 0 ? 12 : p.hour % 12;
    return std::to_string(hour) + ":" + two(p.minute) + (p.hour < 12 ? " AM" : " PM");
  }
  return two(p.hour) + ":" + two(p.minute);
}

std::string Locale::number(std::int64_t n) const {
  const Language *l = known(m_Language);
  const std::string_view group = l != nullptr ? l->group : kLanguages[0].group;
  std::string digits = std::to_string(n);
  const std::size_t first = n < 0 ? 1 : 0;
  // Four digits stay together where a space parts the groups: "1234", "12 345".
  if (digits.size() - first <= 4 && group == kThin) return digits;
  for (std::size_t at = digits.size(); at > first + 3;) {
    at -= 3;
    digits.insert(at, group);
  }
  return digits;
}

std::string Locale::number(double n, int digits) const {
  const Language *l = known(m_Language);
  char buf[64];
  std::snprintf(buf, sizeof buf, "%.*f", digits, n);
  std::string text = buf;
  const auto dot = text.find('.');
  const std::string rest = dot == std::string::npos ? "" : text.substr(dot + 1);
  text.resize(std::min(dot, text.size()));
  if (std::fabs(n) < 9e18) {
    const bool minus = text.starts_with('-');
    text = number(static_cast<std::int64_t>(std::strtoll(text.c_str() + (minus ? 1 : 0), nullptr, 10)));
    if (minus) text.insert(0, "-");
  }
  return rest.empty() ? text : text + std::string(l != nullptr ? l->decimal : ".") + rest;
}

std::string Locale::bytes(std::uint64_t n) const {
  const Language *l = known(m_Language);
  const auto &units = l != nullptr ? l->units : kLatinUnits;
  double value = static_cast<double>(n);
  std::size_t unit = 0;
  while (unit + 1 < units.size() && value >= 999.95) {
    value /= 1000;
    ++unit;
  }
  return number(value, unit == 0 || value >= 99.95 ? 0 : 1) + " " + std::string(units[unit]);
}

std::string Locale::percent(double part) const {
  const std::string n = number(static_cast<std::int64_t>(std::lround(part * 100)));
  const bool space = m_Language == "de" || m_Language == "fr" || m_Language == "es" || m_Language == "ru";
  return space ? n + "\u00A0%" : n + "%";
}

int Locale::plural(std::int64_t n) const {
  const std::uint64_t k = n < 0 ? 0 - static_cast<std::uint64_t>(n) : static_cast<std::uint64_t>(n);
  const auto ten = k % 10, hundred = k % 100;
  const bool few = ten >= 2 && ten <= 4 && (hundred < 12 || hundred > 14);
  if (m_Language == "uk" || m_Language == "ru") {
    return ten == 1 && hundred != 11 ? 0 : few ? 1 : 2;
  }
  if (m_Language == "pl") return k == 1 ? 0 : few ? 1 : 2;
  if (m_Language == "fr") return k <= 1 ? 0 : 2;
  return k == 1 ? 0 : 2;
}

} // namespace foundation
