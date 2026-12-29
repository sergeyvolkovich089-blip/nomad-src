#pragma once

#include <foundation/result.hxx>
#include <foundation/value.hxx>

#include <giraffa/i18n/translator.hxx>

#include <string>
#include <string_view>
#include <vector>

namespace foundation {

/// A program with what came with it: `<root>/bin/<program>`, `<root>/res/...`,
/// as npkg lays out `/apps/<name>`.
class Bundle {
public:
  Bundle(std::string id, std::string root);
  /// The running program's: `argv0` is what `main` was given.
  [[nodiscard]] static Bundle of_program(std::string id, std::string_view argv0);

  [[nodiscard]] const std::string &id() const noexcept { return m_Id; }
  [[nodiscard]] const std::string &root() const noexcept { return m_Root; }

  /// The path of `res/<language>/<name>`, else of `res/<name>`; "" if neither is there.
  [[nodiscard]] std::string resource(std::string_view name) const;
  [[nodiscard]] Result<Data> read(std::string_view name) const;

  /// The text of `res/<language>/strings` (lines `key = text`) for the user's
  /// language, else `fallback`, else the key itself.
  [[nodiscard]] std::string text(std::string_view key, std::string_view fallback = {}) const;
  void set_language(std::string_view tag);

private:
  std::string m_Id;
  std::string m_Root;
  std::vector<std::string> m_Languages; ///< "uk-UA", "uk"
  std::vector<giraffa::i18n::TranslationCatalog> m_Texts;
};

} // namespace foundation
