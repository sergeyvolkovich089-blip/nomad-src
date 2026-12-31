#pragma once

#include "installer.hxx"

#include <giraffa/ui/text_field.hxx>

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace giraffa::installer {

/// What a click asks of the program.
struct Command {
  enum class Kind {
    None,
    Redraw,
    Look,
    Install, ///< to the place number `id`, with `by_default`
    Stop,
    Close,
  };
  Kind kind = Kind::None;
  unsigned id = 0;
  bool by_default = true;
};

/// What the pages look like and what is chosen on them. It changes nothing
/// itself. What is lost is named on a page of its own, and only a tick there
/// lets the button work.
class InstallerView {
public:
  [[nodiscard]] static std::string_view css();
  [[nodiscard]] std::string html(const State &state) const;
  /// Changes with the page: the scroll position belongs to it.
  [[nodiscard]] std::string key(const State &state) const;

  Command click(const State &state, std::string_view target);
  Command press(const State &state, ui::Key key);

private:
  struct Drawing;
  /// The index of the chosen place; none when it is no longer what it was.
  [[nodiscard]] std::optional<std::size_t> chosen(const State &state) const;

  void choice(Drawing &d) const;
  void check(Drawing &d, std::size_t place) const;

  unsigned m_Place = 0; ///< the number of the chosen one; 0: nothing is chosen
  bool m_Check = false;   ///< the second page
  bool m_Agreed = false;
  bool m_ByDefault = true;
};

} // namespace giraffa::installer
