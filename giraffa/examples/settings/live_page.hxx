#pragma once

#include <giraffa/ui/text_field.hxx>

#include <string>
#include <string_view>

namespace giraffa::settings {

/// A page that is no file of values: it shows what a server of the system says
/// and asks it to change. The window draws it between its title and the note,
/// and passes on everything that is not the sidebar's.
class ILivePage {
public:
  virtual ~ILivePage() = default;

  [[nodiscard]] virtual std::string html() const = 0;

  /// Asks the system again; called now and then while the page is shown.
  virtual bool refresh() = 0;
  /// All of these: whether to draw again.
  virtual bool click(std::string_view target) = 0;
  virtual bool key(ui::Key) { return false; }
  virtual bool type(std::string_view) { return false; }
};

/// A line of a group: what it is on the left, `control` (HTML) on the right.
[[nodiscard]] inline std::string row(std::string_view label, std::string_view hint, const std::string &control,
                                     bool last = false) {
  std::string out = "<div class=\"set-row";
  if (last) out += " last";
  out += "\"><div class=\"set-text\"><div class=\"set-label\">" + ui::escape_html(label) + "</div>";
  if (!hint.empty()) out += "<div class=\"set-hint\">" + ui::escape_html(hint) + "</div>";
  return out + "</div><div class=\"set-ctl\">" + control + "</div></div>";
}

/// What the last action came to; "" for nothing.
[[nodiscard]] inline std::string note_html(std::string_view text, bool bad) {
  if (text.empty()) return {};
  return std::string("<div class=\"set-note") + (bad ? " bad" : "") + "\">" + ui::escape_html(text) + "</div>";
}

} // namespace giraffa::settings
