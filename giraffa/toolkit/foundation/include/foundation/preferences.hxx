#pragma once

#include <foundation/result.hxx>
#include <foundation/value.hxx>

#include <giraffa/config/config_document.hxx>

#include <string>
#include <string_view>

namespace foundation {

/// A program's settings, kept between its runs: the same file the Settings app
/// writes for the page the program declares (`<id>.giraffa-settings`).
///
/// A key is "section.name"; without a section it is in "general".
class Preferences {
public:
  /// `domain`: the program's id; "shell" is the desktop's own, which can only
  /// be read. `path`: another file, for tests.
  explicit Preferences(std::string domain, std::string path = {});

  /// What `get` answers for a key nobody has set.
  void set_defaults(Dict defaults) { m_Defaults = std::move(defaults); }

  template <class T> [[nodiscard]] T get(std::string_view key, T other = T()) const {
    return Convert<T>::from(read(key, Convert<T>::to(other))).value_or(std::move(other));
  }
  [[nodiscard]] std::string get(std::string_view key, const char *other) const {
    return get<std::string>(key, other);
  }
  [[nodiscard]] bool has(std::string_view key) const;

  /// Texts, numbers, yes or no, and lists of texts. Written at once, over
  /// what is in the file by then: other keys stay as another program left them.
  Result<void> set(std::string_view key, const Value &value);

  /// Reads the file again (the Settings app says when it changed).
  void reload();
  [[nodiscard]] const std::string &path() const noexcept { return m_Path; }

private:
  /// `like`: a value of the type that is asked for; the file itself has none.
  [[nodiscard]] Value read(std::string_view key, const Value &like) const;

  std::string m_Path; ///< empty: not a valid id
  bool m_Shell = false;
  Dict m_Defaults;
  giraffa::config::ConfigDocument m_File;
};

} // namespace foundation
