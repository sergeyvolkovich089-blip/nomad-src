#pragma once

#include "store.hxx"

#include <foundation/locale.hxx>
#include <giraffa/ui/text_field.hxx>

#include <string>
#include <string_view>
#include <vector>

namespace giraffa::store {

/// What a click asks of the program.
struct Command {
  enum class Kind {
    None,
    Redraw,
    Install, ///< `names`
    Remove,  ///< `what`: a package
    Cancel,
    Open,  ///< `what`: an app
    Place, ///< `what`: a widget
    Themes,
    Ask, ///< `what`: a repository's address
    Accept,
    Drop,
    Forget, ///< `what`: a repository's key
    Refresh,
  };
  Kind kind = Kind::None;
  std::string what;
  std::vector<std::string> names;
};

/// Where the user is and what the pages look like. It changes nothing itself.
class StoreView {
public:
  StoreView();

  [[nodiscard]] static std::string_view css();
  /// The whole page. `wanted`: entries whose pictures it would show.
  [[nodiscard]] std::string html(const State &state, Catalog::Entries &wanted) const;
  /// Changes with the page: the scroll position belongs to it.
  [[nodiscard]] std::string key() const;

  Command click(const State &state, std::string_view target);
  Command press(const State &state, ui::Key key);
  Command type(std::string_view utf8);

private:
  enum class Page { Discover, Category, Search, Package, Updates, Installed, Repositories };
  struct Place {
    Page page = Page::Discover;
    std::string what; ///< a category or a package
    bool operator==(const Place &) const = default;
  };
  struct Drawing;

  void go(Place place);
  void back();
  [[nodiscard]] std::string title_of(const State &state, const Place &place) const;

  void side(Drawing &d) const;
  void discover(Drawing &d) const;
  void category(Drawing &d) const;
  void search(Drawing &d) const;
  void package(Drawing &d) const;
  void updates(Drawing &d) const;
  void installed(Drawing &d) const;
  void repositories(Drawing &d) const;

  Place m_Place;
  std::vector<Place> m_History;
  ui::Form m_Form;
  std::string m_Doubt; ///< what is taken away with the next click on it
  foundation::Locale m_Locale = foundation::Locale::current();
};

} // namespace giraffa::store
