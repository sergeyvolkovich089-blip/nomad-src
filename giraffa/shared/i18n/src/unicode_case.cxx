#include "unicode_case.hxx"

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <span>

namespace giraffa::i18n {
namespace {

struct CaseRun {
  std::uint32_t first;
  std::uint32_t last;
  std::uint32_t step;
  std::int32_t delta;
};

#include "unicode_case_table.inc"

const CaseRun *find_run(std::span<const CaseRun> runs, std::uint32_t cp) {
  const auto it = std::lower_bound(
      runs.begin(), runs.end(), cp,
      [](const CaseRun &run, std::uint32_t c) { return run.last < c; });
  if (it == runs.end() || cp < it->first || (cp - it->first) % it->step != 0) {
    return nullptr;
  }
  return &*it;
}

std::uint32_t map(std::span<const CaseRun> runs, std::uint32_t cp) {
  const CaseRun *run = find_run(runs, cp);
  return run != nullptr ? cp + static_cast<std::uint32_t>(run->delta) : cp;
}

/// The length of the character at the start of `s`, 0 when it is not UTF-8.
std::size_t decode(std::string_view s, std::uint32_t &cp) {
  const auto at = [&](std::size_t i) { return static_cast<unsigned char>(s[i]); };
  const unsigned char lead = at(0);
  std::size_t len = 0;
  std::uint32_t least = 0;
  if (lead < 0x80) {
    cp = lead;
    return 1;
  }
  if ((lead & 0xE0U) == 0xC0U) {
    len = 2, least = 0x80, cp = lead & 0x1FU;
  } else if ((lead & 0xF0U) == 0xE0U) {
    len = 3, least = 0x800, cp = lead & 0x0FU;
  } else if ((lead & 0xF8U) == 0xF0U) {
    len = 4, least = 0x10000, cp = lead & 0x07U;
  }
  if (len == 0 || s.size() < len) {
    return 0;
  }
  for (std::size_t i = 1; i < len; ++i) {
    if ((at(i) & 0xC0U) != 0x80U) {
      return 0;
    }
    cp = cp << 6U | (at(i) & 0x3FU);
  }
  return cp < least || cp > 0x10FFFF || (cp >= 0xD800 && cp < 0xE000) ? 0 : len;
}

void append(std::string &out, std::uint32_t cp) {
  if (cp < 0x80) {
    out.push_back(static_cast<char>(cp));
    return;
  }
  const int tail = cp < 0x800 ? 1 : cp < 0x10000 ? 2 : 3;
  constexpr unsigned kLead[] = {0, 0xC0, 0xE0, 0xF0};
  out.push_back(static_cast<char>(kLead[tail] | cp >> (6 * tail)));
  for (int i = tail - 1; i >= 0; --i) {
    out.push_back(static_cast<char>(0x80U | (cp >> (6 * i) & 0x3FU)));
  }
}

template <typename Convert>
std::string each(std::string_view utf8, Convert convert) {
  std::string out;
  out.reserve(utf8.size());
  while (!utf8.empty()) {
    std::uint32_t cp = 0;
    const std::size_t len = decode(utf8, cp);
    if (len == 0) {
      out.push_back(utf8.front());
      utf8.remove_prefix(1);
      continue;
    }
    append(out, convert(cp));
    utf8.remove_prefix(len);
  }
  return out;
}

bool is_letter(std::uint32_t cp) {
  return find_run(kUpper, cp) != nullptr || find_run(kLower, cp) != nullptr;
}

} // namespace

std::string unicode_to_upper(std::string_view utf8) {
  return each(utf8, [](std::uint32_t cp) { return map(kUpper, cp); });
}

std::string unicode_to_lower(std::string_view utf8) {
  return each(utf8, [](std::uint32_t cp) { return map(kLower, cp); });
}

std::string unicode_to_title(std::string_view utf8) {
  bool inside = false;
  return each(utf8, [&inside](std::uint32_t cp) {
    // An apostrophe does not end a word: "м'ята" is one.
    if (!is_letter(cp)) {
      inside = inside && (cp == '\'' || cp == 0x2019 || cp == 0x02BC);
      return cp;
    }
    const std::uint32_t to = inside ? map(kLower, cp) : map(kUpper, cp);
    inside = true;
    return to;
  });
}

} // namespace giraffa::i18n
