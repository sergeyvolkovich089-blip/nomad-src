#include <giraffa/i18n/translator.hxx>

#if defined(GIRAFFA_HAS_BOOST_LOCALE)
#include <boost/locale.hpp>
#else
#include "unicode_case.hxx"
#endif

#include <algorithm>
#include <cctype>
#include <cstring>

namespace giraffa::i18n {

namespace {

std::string to_lower_ascii(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (unsigned char c : sv) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::string to_upper_ascii(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (unsigned char c : sv) {
    out.push_back(static_cast<char>(std::toupper(c)));
  }
  return out;
}

std::string_view trim_ws(std::string_view sv) {
  while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
    sv.remove_suffix(1);
  }
  return sv;
}

bool is_rtl_language(std::string_view lang_lower) noexcept {
  return lang_lower == "ar" || lang_lower == "he" || lang_lower == "fa" ||
         lang_lower == "ur" || lang_lower == "yi";
}

std::uint32_t read_u32(const std::uint8_t *p, bool big_endian) noexcept {
  if (big_endian) {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) |
           static_cast<std::uint32_t>(p[3]);
  }
  return static_cast<std::uint32_t>(p[0]) |
         (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) |
         (static_cast<std::uint32_t>(p[3]) << 24);
}

std::string normalize_lang_key(std::string_view tag) {
  std::string out;
  out.reserve(tag.size());
  for (char c : tag) {
    if (c == '_') {
      out.push_back('-');
    } else if (c == '.') {
      break;
    } else {
      out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
  }
  return out;
}

} // namespace

// ============================================================================
// LocaleId
// ============================================================================

std::string LocaleId::tag() const {
  if (region.empty()) {
    return language;
  }
  return language + "-" + region;
}

std::string LocaleId::posix_name() const {
  if (region.empty()) {
    return language + ".UTF-8";
  }
  return language + "_" + region + ".UTF-8";
}

LocaleId LocaleId::from_tag(std::string_view tag) {
  LocaleId id;
  const auto dot = tag.find('.');
  if (dot != std::string_view::npos) {
    tag = tag.substr(0, dot);
  }
  const auto sep = tag.find_first_of("-_");
  if (sep == std::string_view::npos) {
    id.language = to_lower_ascii(tag);
    id.region.clear();
  } else {
    id.language = to_lower_ascii(tag.substr(0, sep));
    id.region = to_upper_ascii(tag.substr(sep + 1));
  }
  if (id.language.empty()) {
    id.language = "en";
  }
  id.direction = is_rtl_language(id.language) ? protocol::TextDirection::Rtl
                                              : protocol::TextDirection::Ltr;
  return id;
}

// ============================================================================
// TranslationCatalog
// ============================================================================

std::string TranslationCatalog::make_lookup_key(std::string_view context,
                                                std::string_view key) {
  if (context.empty()) {
    return std::string(key);
  }
  std::string out;
  out.reserve(context.size() + 1 + key.size());
  out.append(context);
  out.push_back('\x04');
  out.append(key);
  return out;
}

bool TranslationCatalog::load_from_memory(std::span<const std::uint8_t> bytes) {
  if (bytes.size() >= 4) {
    const std::uint32_t magic_le = read_u32(bytes.data(), false);
    if (magic_le == 0x950412deU || magic_le == 0xde120495U) {
      return load_mo(bytes);
    }
  }
  return load_kv(std::string_view(reinterpret_cast<const char *>(bytes.data()),
                                  bytes.size()));
}

bool TranslationCatalog::load_mo(std::span<const std::uint8_t> bytes) {
  if (bytes.size() < 28) {
    return false;
  }
  const std::uint32_t magic_le = read_u32(bytes.data(), false);
  bool big_endian = false;
  if (magic_le == 0x950412deU) {
    big_endian = false;
  } else if (magic_le == 0xde120495U) {
    big_endian = true;
  } else {
    return false;
  }

  const std::uint32_t count = read_u32(bytes.data() + 8, big_endian);
  const std::uint32_t orig_off = read_u32(bytes.data() + 12, big_endian);
  const std::uint32_t trans_off = read_u32(bytes.data() + 16, big_endian);

  const std::size_t table_bytes = static_cast<std::size_t>(count) * 8U;
  if (orig_off + table_bytes > bytes.size() ||
      trans_off + table_bytes > bytes.size()) {
    return false;
  }

  for (std::uint32_t i = 0; i < count; ++i) {
    const std::size_t oi = orig_off + static_cast<std::size_t>(i) * 8U;
    const std::size_t ti = trans_off + static_cast<std::size_t>(i) * 8U;

    const std::uint32_t olen = read_u32(bytes.data() + oi, big_endian);
    const std::uint32_t ooff = read_u32(bytes.data() + oi + 4, big_endian);
    const std::uint32_t tlen = read_u32(bytes.data() + ti, big_endian);
    const std::uint32_t toff = read_u32(bytes.data() + ti + 4, big_endian);

    if (static_cast<std::size_t>(ooff) + olen > bytes.size() ||
        static_cast<std::size_t>(toff) + tlen > bytes.size()) {
      return false;
    }

    if (olen == 0) {
      continue; // Skip GNU .mo metadata header entry (empty msgid)
    }

    std::string_view orig(reinterpret_cast<const char *>(bytes.data() + ooff),
                          olen);
    std::string_view trans(reinterpret_cast<const char *>(bytes.data() + toff),
                           tlen);
    // For plural entries separated by NUL, take singular form as default key/value.
    if (const auto nul = orig.find('\0'); nul != std::string_view::npos) {
      orig = orig.substr(0, nul);
    }
    if (const auto nul = trans.find('\0'); nul != std::string_view::npos) {
      trans = trans.substr(0, nul);
    }
    m_Entries[std::string(orig)] = std::string(trans);
  }
  return true;
}

bool TranslationCatalog::load_kv(std::string_view text) {
  std::string current_ctx;
  std::size_t pos = 0;
  while (pos <= text.size()) {
    const std::size_t nl = text.find('\n', pos);
    std::string_view line = (nl == std::string_view::npos)
                                ? text.substr(pos)
                                : text.substr(pos, nl - pos);
    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1);
    }
    line = trim_ws(line);

    if (!line.empty() && line.front() != '#' && line.front() != ';') {
      if (line.front() == '[' && line.back() == ']') {
        current_ctx = std::string(trim_ws(line.substr(1, line.size() - 2)));
      } else if (const auto eq = line.find('='); eq != std::string_view::npos) {
        const std::string_view key = trim_ws(line.substr(0, eq));
        const std::string_view val = trim_ws(line.substr(eq + 1));
        if (!key.empty()) {
          set_entry(key, val, current_ctx);
        }
      }
    }

    if (nl == std::string_view::npos) {
      break;
    }
    pos = nl + 1;
  }
  return true;
}

void TranslationCatalog::set_entry(std::string_view key, std::string_view value,
                                   std::string_view context) {
  m_Entries[make_lookup_key(context, key)] = std::string(value);
}

const std::string *
TranslationCatalog::find(std::string_view key,
                         std::string_view context) const noexcept {
  if (!context.empty()) {
    if (auto it = m_Entries.find(make_lookup_key(context, key));
        it != m_Entries.end()) {
      return &it->second;
    }
  }
  if (auto it = m_Entries.find(std::string(key)); it != m_Entries.end()) {
    return &it->second;
  }
  return nullptr;
}

// ============================================================================
// Translator
// ============================================================================

Translator::Translator() { rebuild_boost_locale(); }

Translator::Translator(LocaleId locale) : m_Locale(std::move(locale)) {
  rebuild_boost_locale();
}

void Translator::set_locale(LocaleId locale) {
  m_Locale = std::move(locale);
  rebuild_boost_locale();
}

void Translator::rebuild_boost_locale() {
#if defined(GIRAFFA_HAS_BOOST_LOCALE)
  try {
    boost::locale::generator gen;
    // Try exact requested UTF-8 locale first, then C.UTF-8 / en_US.UTF-8 fallback.
    try {
      m_StdLocale = gen(m_Locale.posix_name());
      return;
    } catch (...) {
    }
    try {
      m_StdLocale = gen("C.UTF-8");
      return;
    } catch (...) {
    }
    m_StdLocale = gen("en_US.UTF-8");
  } catch (...) {
    m_StdLocale = std::locale::classic();
  }
#endif
}

bool Translator::register_catalog_memory(std::string_view language_tag,
                                         std::span<const std::uint8_t> bytes) {
  TranslationCatalog cat;
  if (!cat.load_from_memory(bytes)) {
    return false;
  }
  const std::string key = normalize_lang_key(language_tag);
  if (key.empty()) {
    return false;
  }
  m_Catalogs[key] = std::move(cat);
  return true;
}

void Translator::register_catalog(std::string_view language_tag,
                                  TranslationCatalog catalog) {
  const std::string key = normalize_lang_key(language_tag);
  if (!key.empty()) {
    m_Catalogs[key] = std::move(catalog);
  }
}

std::string Translator::translate(std::string_view key,
                                  std::string_view fallback,
                                  std::string_view context) const {
  auto try_tag = [&](std::string_view raw_tag) -> const std::string * {
    const std::string norm = normalize_lang_key(raw_tag);
    if (norm.empty()) {
      return nullptr;
    }
    if (auto it = m_Catalogs.find(norm); it != m_Catalogs.end()) {
      if (const auto *found = it->second.find(key, context)) {
        return found;
      }
    }
    // Also try base language if tag has region ("uk-ua" -> "uk")
    if (const auto dash = norm.find('-'); dash != std::string::npos) {
      const std::string base = norm.substr(0, dash);
      if (auto it = m_Catalogs.find(base); it != m_Catalogs.end()) {
        if (const auto *found = it->second.find(key, context)) {
          return found;
        }
      }
    }
    return nullptr;
  };

  if (const auto *hit = try_tag(m_Locale.tag())) {
    return *hit;
  }
  for (const auto &fb : m_Locale.fallbacks) {
    if (const auto *hit = try_tag(fb)) {
      return *hit;
    }
  }
  if (!fallback.empty()) {
    return std::string(fallback);
  }
  return std::string(key);
}

std::string Translator::to_upper(std::string_view utf8) const {
#if defined(GIRAFFA_HAS_BOOST_LOCALE)
  return boost::locale::to_upper(std::string(utf8), m_StdLocale);
#else
  return unicode_to_upper(utf8);
#endif
}

std::string Translator::to_lower(std::string_view utf8) const {
#if defined(GIRAFFA_HAS_BOOST_LOCALE)
  return boost::locale::to_lower(std::string(utf8), m_StdLocale);
#else
  return unicode_to_lower(utf8);
#endif
}

std::string Translator::to_title(std::string_view utf8) const {
#if defined(GIRAFFA_HAS_BOOST_LOCALE)
  return boost::locale::to_title(std::string(utf8), m_StdLocale);
#else
  return unicode_to_title(utf8);
#endif
}

} // namespace giraffa::i18n
