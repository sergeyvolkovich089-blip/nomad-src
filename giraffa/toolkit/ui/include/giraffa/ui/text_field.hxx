#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

/// Text the user types into a page an app draws as HTML (Mode 2). The app
/// passes on clicks, keys and text and draws again when something changed; the
/// look is `.g-input` of the kit (themes/base/kit.css).
namespace giraffa::ui {

enum class Key : std::uint8_t {
  Other, Up, Down, Left, Right, Home, End, Enter, Escape, Backspace, Delete, Tab, BackTab,
};

/// The key of a KeyEvent: its HID code and modifiers (giraffa::input).
[[nodiscard]] Key key_of(std::uint32_t hid, std::uint32_t modifiers) noexcept;

/// Safe as text and as the value of an attribute.
[[nodiscard]] std::string escape_html(std::string_view text);

/// One line of text and the place in it where the next letter goes.
class TextField {
public:
  struct Options {
    std::string placeholder;
    std::size_t limit = 255; ///< bytes
    bool secret = false;     ///< a password: drawn as dots
  };

  TextField() = default;
  explicit TextField(Options options) : m_Options(std::move(options)) {}

  [[nodiscard]] const std::string &text() const noexcept { return m_Text; }
  /// The caret goes to the end.
  void set_text(std::string text);
  void set_placeholder(std::string text) { m_Options.placeholder = std::move(text); }

  /// Whether the text or the caret changed. Text with control characters is
  /// refused, and what would not fit is refused as a whole.
  bool type(std::string_view utf8);
  bool key(Key key);

  /// `state`: classes beside `g-input`, such as "bad".
  [[nodiscard]] std::string html(std::string_view id, bool focused, std::string_view state = {}) const;

private:
  Options m_Options;
  std::string m_Text;
  std::size_t m_Caret = 0; ///< a byte offset, always between two characters
};

/// The fields of a page, one of which may have the keyboard. Tab goes through
/// them in the order they were added.
class Form {
public:
  TextField &add(std::string id, TextField::Options options = {});
  void clear() noexcept;
  [[nodiscard]] TextField &operator[](std::string_view id);
  [[nodiscard]] const TextField &operator[](std::string_view id) const;

  [[nodiscard]] bool has(std::string_view id) const noexcept;
  /// The id of the field with the keyboard, or "".
  [[nodiscard]] std::string_view focused() const noexcept;
  /// "": none.
  void focus(std::string_view id) noexcept;

  /// All three: whether to draw again. A click takes the keyboard to the field
  /// it hit, or away from all.
  bool click(std::string_view target);
  bool key(Key key);
  bool type(std::string_view utf8);

  [[nodiscard]] std::string html(std::string_view id, std::string_view state = {}) const;

private:
  [[nodiscard]] std::size_t find(std::string_view id) const noexcept;

  std::vector<std::pair<std::string, TextField>> m_Fields;
  std::optional<std::size_t> m_Focus;
};

} // namespace giraffa::ui
