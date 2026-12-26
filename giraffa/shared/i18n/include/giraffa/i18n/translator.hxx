#pragma once

#include <giraffa/protocol/common_generated.h>

#include <cstdint>
#include <locale>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace giraffa::i18n {

struct LocaleId {
  std::string language = "en";
  std::string region = "US";
  protocol::TextDirection direction = protocol::TextDirection::Ltr;
  std::vector<std::string> fallbacks;

  /// BCP-47 style tag, e.g. "uk-UA" or "en".
  [[nodiscard]] std::string tag() const;

  /// POSIX style tag, e.g. "uk_UA.UTF-8".
  [[nodiscard]] std::string posix_name() const;

  [[nodiscard]] static LocaleId from_tag(std::string_view tag);
};

/// In-memory translation catalog (OS-agnostic, zero filesystem required).
/// Supports both GNU gettext binary `.mo` format and simple UTF-8 `key = value`
/// catalogs (optional `[context]` lines and `#` comments).
class TranslationCatalog {
public:
  TranslationCatalog() = default;

  /// Auto-detects format (GNU `.mo` magic vs UTF-8 key=value text) and loads from memory.
  bool load_from_memory(std::span<const std::uint8_t> bytes);

  bool load_mo(std::span<const std::uint8_t> bytes);
  bool load_kv(std::string_view text);

  void set_entry(std::string_view key, std::string_view value,
                 std::string_view context = {});

  [[nodiscard]] const std::string *
  find(std::string_view key, std::string_view context = {}) const noexcept;

  [[nodiscard]] std::size_t size() const noexcept { return m_Entries.size(); }
  [[nodiscard]] bool empty() const noexcept { return m_Entries.empty(); }

private:
  static std::string make_lookup_key(std::string_view context,
                                     std::string_view key);

  std::unordered_map<std::string, std::string> m_Entries;
};

/// Manages the active locale, registered catalogs (per language tag),
/// fallback lookup, and Unicode case conversion powered by Boost.Locale.
class Translator {
public:
  Translator();
  explicit Translator(LocaleId locale);

  void set_locale(LocaleId locale);
  [[nodiscard]] const LocaleId &locale() const noexcept { return m_Locale; }

  /// Registers or merges a catalog for `language_tag` (e.g. "uk", "uk-UA", "ru").
  bool register_catalog_memory(std::string_view language_tag,
                               std::span<const std::uint8_t> bytes);

  void register_catalog(std::string_view language_tag,
                        TranslationCatalog catalog);

  void clear_catalogs() noexcept { m_Catalogs.clear(); }

  /// Translates `key` using active locale + fallback chain.
  /// Returns `fallback` (or `key` if fallback is empty) when not found.
  [[nodiscard]] std::string translate(std::string_view key,
                                      std::string_view fallback = {},
                                      std::string_view context = {}) const;

  // Unicode-aware UTF-8 case transforms backed by Boost.Locale.
  [[nodiscard]] std::string to_upper(std::string_view utf8) const;
  [[nodiscard]] std::string to_lower(std::string_view utf8) const;
  [[nodiscard]] std::string to_title(std::string_view utf8) const;

private:
  void rebuild_boost_locale();

  LocaleId m_Locale;
  std::locale m_StdLocale;
  std::unordered_map<std::string, TranslationCatalog> m_Catalogs;
};

} // namespace giraffa::i18n
