#include "store_view.hxx"

#include <foundation/date.hxx>

#include <algorithm>
#include <cstdint>
#include <sstream>
#include <utility>

namespace giraffa::store {

using ui::escape_html;
using Kind = Command::Kind;

namespace {

constexpr std::string_view kFind = "find", kAddress = "address";
constexpr std::size_t kRowsOnFront = 3; ///< of a category

constexpr std::string_view kCss = R"(
.st-side { position: fixed; left: 0; top: 0; width: 208px; height: 100%; padding: 12px 10px; gap: 2px; }
.st-side .g-input { min-width: 100px; margin-bottom: 8px; background: var(--giraffa-surface-low); }
.st-head { font-size: var(--giraffa-text-tiny, 10px); font-weight: 700; letter-spacing: 1px; color: var(--giraffa-muted); padding: 14px 10px 4px 10px; }
.st-nav { display: flex; flex-direction: row; align-items: center; gap: 9px; padding: 6px 10px; border-radius: var(--giraffa-radius-control, 5px); font-size: var(--giraffa-text-body, 12.5px); color: var(--giraffa-fg); }
.st-nav:hover { background: var(--giraffa-surface-hover); }
.st-nav.active { background: var(--giraffa-surface-active); font-weight: 700; }
.st-nav-name { flex-grow: 1; }
.st-count { min-width: 9px; padding: 1px 5px; border-radius: 9px; font-size: var(--giraffa-text-tiny, 10px); font-weight: 700; text-align: center; background: var(--giraffa-win-primary); color: var(--giraffa-on-win-primary); }
.st-main { display: flex; flex-direction: column; margin-left: 208px; padding: 20px 28px 32px 28px; gap: 18px; }
.st-title { font-size: 24px; font-weight: 700; color: var(--giraffa-fg); }
.st-bar { display: flex; flex-direction: row; align-items: center; justify-content: space-between; gap: 12px; }
.st-back { font-size: var(--giraffa-text-body, 12px); font-weight: 700; color: var(--giraffa-win-accent-text); padding: 2px 0; }
.st-back:hover { color: var(--giraffa-fg); }
.st-more { font-size: var(--giraffa-text-small, 11px); font-weight: 700; color: var(--giraffa-win-accent-text); }
.st-more:hover { color: var(--giraffa-fg); }
.st-sub { font-size: 16px; font-weight: 700; color: var(--giraffa-fg); }
.st-text { font-size: var(--giraffa-text-body, 12.5px); line-height: 1.5; color: var(--giraffa-fg); }
.st-soft { font-size: var(--giraffa-text-body, 12px); color: var(--giraffa-muted); line-height: 1.45; }
.st-note { padding: 9px 12px; border-radius: var(--giraffa-radius-control, 5px); background: var(--giraffa-surface-low); border: 1px solid var(--giraffa-border); font-size: var(--giraffa-text-body, 12px); color: var(--giraffa-fg); }
.st-note.bad { background: var(--giraffa-danger-subtle); border-color: var(--giraffa-danger-bg); color: var(--giraffa-danger-text); }

.st-hero { display: flex; flex-direction: row; align-items: center; gap: 26px; min-height: 150px; padding: 26px 30px; border-radius: 12px; background: linear-gradient(115deg, var(--giraffa-win-primary), var(--giraffa-accent)); }
.st-hero-text { display: flex; flex-direction: column; flex-grow: 1; gap: 5px; }
.st-hero-over { font-size: var(--giraffa-text-tiny, 10px); font-weight: 700; letter-spacing: 1.2px; color: var(--giraffa-on-win-primary); opacity: 0.8; }
.st-hero-name { font-size: 27px; font-weight: 700; color: var(--giraffa-on-win-primary); }
.st-hero-sum { font-size: 13.5px; color: var(--giraffa-on-win-primary); padding-bottom: 10px; }
.st-duo { display: flex; flex-direction: row; gap: 14px; }
.st-tile { display: flex; flex-direction: row; align-items: center; gap: 14px; width: 50%; padding: 16px; border-radius: 10px; background: var(--giraffa-surface-elevated); border: 1px solid var(--giraffa-border); }
.st-tile:hover { border-color: var(--giraffa-border-strong); }

.st-columns { display: flex; flex-direction: row; flex-wrap: wrap; justify-content: space-between; gap: 22px 0; }
.st-column { width: 48%; }
.st-rows { display: flex; flex-direction: row; flex-wrap: wrap; justify-content: space-between; }
.st-row { display: flex; flex-direction: row; align-items: center; gap: 12px; padding: 10px 6px; border-bottom: 1px solid var(--giraffa-border); border-radius: 0; }
.st-row.half { width: 48%; }
.st-row.whole { width: 100%; }
.st-row:hover { background: var(--giraffa-surface-hover); }
.st-words { display: flex; flex-direction: column; flex-grow: 1; gap: 2px; width: 60px; overflow: hidden; }
.st-name { font-size: 13px; font-weight: 700; color: var(--giraffa-fg); white-space: nowrap; }
.st-sum { font-size: var(--giraffa-text-small, 11.5px); color: var(--giraffa-muted); }

.st-pic { flex-shrink: 0; }
.st-letter { flex-shrink: 0; text-align: center; font-weight: 700; color: #FFFFFF; }
.st-act { display: flex; flex-direction: row; align-items: center; justify-content: flex-end; flex-shrink: 0; gap: 8px; }
.st-pill { min-width: 34px; padding: 5px 15px; border-radius: 14px; text-align: center; font-size: var(--giraffa-text-small, 11.5px); font-weight: 700; background: var(--giraffa-surface-active); color: var(--giraffa-win-accent-text); }
.st-pill:hover { background: var(--giraffa-win-primary); color: var(--giraffa-on-win-primary); }
.st-pill.main { background: var(--giraffa-win-primary); color: var(--giraffa-on-win-primary); }
.st-pill.main:hover { opacity: 0.9; }
.st-pill.light, .st-pill.light:hover { background: #FFFFFF; color: #1D2430; }
.st-pill.plain { background: transparent; color: var(--giraffa-muted); }
.st-pill.plain:hover { background: var(--giraffa-surface-hover); color: var(--giraffa-fg); }
.st-pill.danger, .st-pill.danger:hover { background: var(--giraffa-danger-bg); color: var(--giraffa-danger-fg); }
.st-pill.off, .st-pill.off:hover { background: var(--giraffa-surface-low); color: var(--giraffa-muted); opacity: 0.6; }
.st-work { display: flex; flex-direction: column; gap: 4px; width: 92px; }
.st-work-name { font-size: var(--giraffa-text-tiny, 10px); color: var(--giraffa-muted); }
.st-hero .st-work-name { color: var(--giraffa-on-win-primary); }

.st-top { display: flex; flex-direction: row; align-items: center; gap: 22px; }
.st-top-words { display: flex; flex-direction: column; flex-grow: 1; gap: 4px; }
.st-top-name { font-size: 25px; font-weight: 700; color: var(--giraffa-fg); }
.st-facts { display: flex; flex-direction: row; border-top: 1px solid var(--giraffa-border); border-bottom: 1px solid var(--giraffa-border); padding: 11px 0; }
.st-fact { display: flex; flex-direction: column; align-items: center; gap: 3px; width: 25%; border-right: 1px solid var(--giraffa-border); }
.st-fact.last { border-right: 0; }
.st-fact-name { font-size: var(--giraffa-text-tiny, 9.5px); font-weight: 700; letter-spacing: 0.8px; color: var(--giraffa-muted); }
.st-fact-value { font-size: 14px; font-weight: 700; color: var(--giraffa-fg); }
.st-group { display: flex; flex-direction: column; border-radius: var(--giraffa-radius-card, 6px); background: var(--giraffa-surface-elevated); border: 1px solid var(--giraffa-border); }
.st-item { display: flex; flex-direction: row; align-items: center; gap: 14px; padding: 10px 14px; border-bottom: 1px solid var(--giraffa-border); }
.st-item.last { border-bottom: 0; }
.st-item-value { font-size: var(--giraffa-text-body, 12px); color: var(--giraffa-muted); }
.st-dot { width: 8px; height: 8px; border-radius: 4px; background: var(--giraffa-win-primary); flex-shrink: 0; }
.st-dot.care { background: var(--giraffa-danger-bg); }
.st-empty { display: flex; flex-direction: column; align-items: center; gap: 10px; padding: 70px 60px; text-align: center; }
.st-offer { display: flex; flex-direction: column; gap: 10px; padding: 18px; border-radius: 10px; background: var(--giraffa-surface-elevated); border: 1px solid var(--giraffa-win-primary); }
.st-print { padding: 10px 12px; border-radius: var(--giraffa-radius-control, 5px); background: var(--giraffa-surface-low); font-family: var(--giraffa-font-mono, monospace); font-size: 15px; color: var(--giraffa-fg); }
.st-print-small { font-family: var(--giraffa-font-mono, monospace); font-size: var(--giraffa-text-tiny, 10px); color: var(--giraffa-muted); }
.st-line { display: flex; flex-direction: row; align-items: center; gap: 8px; }
.st-line .g-input { flex-grow: 1; }
)";

struct Right {
  std::uint64_t bit; ///< of the services' dictionary, npkg/format/src/manifest.rs
  std::string_view name, hint;
  bool care;
};
constexpr Right kRights[] = {
    {64, "Show windows", "Draws on the screen and hears the keyboard while its window is in front", false},
    {1, "Your files", "Reads and changes files in your home", false},
    {2, "The network", "Talks to other computers", false},
    {128, "The list of programs", "Sees what is installed", false},
    {16, "Disks", "Reads and writes disks past their files", true},
    {32, "Devices", "Talks to the devices of this computer", true},
    {256, "Installing a system", "Rewrites whole disks, where the system lets it", true},
    {512, "Network settings", "Changes the address of this computer", true},
    {1024, "Accounts", "Proposes changes to who may log in", true},
    {8, "Logging in", "Checks passwords", true},
};

std::string_view kind_name(std::string_view kind) {
  if (kind == "app") return "Program";
  if (kind == "widget") return "Widget";
  if (kind == "theme") return "Theme";
  if (kind == "datatype") return "File type";
  if (kind == "library") return "Library";
  return kind;
}

/// A picture for those that have none: a letter on a colour of its own.
std::string letter(std::string_view name, std::string_view title, int size) {
  constexpr std::string_view kColors[] = {"#4F63D9", "#2E8B57", "#C2577A", "#2F7F8F", "#8A6F4E", "#7A4FC2", "#C06A2B", "#5B6B80"};
  std::uint32_t sum = 0;
  for (const char c : name) sum = sum * 31 + static_cast<unsigned char>(c);
  std::size_t first = 1; // a whole character of UTF-8
  while (first < title.size() && (static_cast<unsigned char>(title[first]) & 0xC0U) == 0x80U) ++first;
  std::string text(title.substr(0, first));
  if (text.size() == 1 && text[0] >= 'a' && text[0] <= 'z') text[0] = static_cast<char>(text[0] - 32);
  std::ostringstream h;
  h << "<div class=\"st-letter\" style=\"width:" << size << "px;height:" << size << "px;line-height:" << size
    << "px;font-size:" << size / 2 << "px;border-radius:" << size * 9 / 40 << "px;background:"
    << kColors[sum % std::size(kColors)] << "\">" << escape_html(text) << "</div>";
  return h.str();
}

std::string pill(std::string_view id, std::string_view text, std::string_view look) {
  return "<div id=\"" + escape_html(id) + "\" class=\"st-pill " + std::string(look) + "\">" + escape_html(text) + "</div>";
}

std::string percent_bar(double part) {
  const int percent = part < 0 ? 0 : static_cast<int>(std::clamp(part, 0.0, 1.0) * 100);
  return "<div class=\"g-progress\"><div class=\"g-progress-fill\" style=\"width:" + std::to_string(percent) + "%\"></div></div>";
}

} // namespace

/// What a page is written with.
struct StoreView::Drawing {
  const State &state;
  Catalog::Entries &wanted;
  std::ostringstream h;

  void picture(const Entry &e, int size) {
    wanted.push_back(&e);
    if (const auto uri = picture_address(e); state.pictures.contains(uri)) {
      h << "<img class=\"st-pic\" src=\"" << escape_html(uri) << "\" width=\"" << size << "\" height=\"" << size
        << "\" style=\"width:" << size << "px;height:" << size << "px\">";
    } else {
      h << letter(e.name, e.title, size);
    }
  }

  /// What can be done with a package now, or how the work on it goes.
  void action(const std::string &name, std::string_view kind, bool on_page, std::string_view look = "") {
    h << "<div class=\"st-act\">";
    const bool may = state.may == IPackages::May::Change;
    if (const auto task = state.tasks.find(name); task != state.tasks.end()) {
      using Phase = Task::Phase;
      const auto phase = task->second.phase;
      h << "<div class=\"st-work\"><div class=\"st-work-name\">"
        << (phase == Phase::Waiting ? "Waiting" : phase == Phase::Download ? "Downloading" : phase == Phase::Install ? "Installing" : "Removing")
        << "</div>" << percent_bar(task->second.part) << "</div>";
      if (phase == Phase::Waiting || phase == Phase::Download) h << pill("stop-" + name, "Stop", "plain");
    } else if (const auto here = state.installed.find(name); here == state.installed.end()) {
      h << pill("get-" + name, "Get", may ? look : "off");
    } else {
      const auto *e = state.catalog.find(name);
      const auto window = state.windows.find(name);
      if (e != nullptr && compare_versions(here->second.version, e->version) < 0) {
        h << pill("get-" + name, "Update", may ? look : "off");
      } else if (window != state.windows.end()) {
        h << (kind == "widget" ? pill("place-" + window->second, "Place", look) : pill("open-" + window->second, "Open", look));
      } else if (kind == "theme") {
        h << pill("themes", "Choose", look);
      } else if (!on_page) {
        h << "<div class=\"st-sum\">Installed</div>";
      }
    }
    h << "</div>";
  }

  void row(const Entry &e, std::string_view width) {
    h << "<div id=\"pkg-" << escape_html(e.name) << "\" class=\"st-row " << width << "\">";
    picture(e, 44);
    h << "<div class=\"st-words\"><div class=\"st-name\">" << escape_html(e.title) << "</div><div class=\"st-sum\">"
      << escape_html(e.summary.empty() ? kind_name(e.kind) : std::string_view(e.summary)) << "</div></div>";
    action(e.name, e.kind, false);
    h << "</div>";
  }

  void rows(const Catalog::Entries &entries) {
    h << "<div class=\"st-rows\">";
    for (const auto *e : entries) row(*e, "half");
    h << "</div>";
  }

  void title(std::string_view text) { h << "<div class=\"st-title\">" << escape_html(text) << "</div>"; }

  void note() {
    if (!state.note.empty()) {
      h << "<div class=\"st-note" << (state.note_bad ? " bad" : "") << "\">" << escape_html(state.note) << "</div>";
    }
  }

  void empty(std::string_view head, std::string_view text, std::string_view button = {}, std::string_view id = {}) {
    h << "<div class=\"st-empty\"><div class=\"st-sub\">" << escape_html(head) << "</div><div class=\"st-soft\">"
      << escape_html(text) << "</div>";
    if (!button.empty()) h << pill(id, button, "main");
    h << "</div>";
  }

  void fact(std::string_view name, std::string_view value, bool last = false) {
    h << "<div class=\"st-fact" << (last ? " last" : "") << "\"><div class=\"st-fact-name\">" << name
      << "</div><div class=\"st-fact-value\">" << escape_html(value) << "</div></div>";
  }
};

StoreView::StoreView() {
  m_Form.add(std::string(kFind), {.placeholder = "Search", .limit = 80});
  m_Form.add(std::string(kAddress), {.placeholder = "http://example.org/packages", .limit = 300});
}

std::string_view StoreView::css() { return kCss; }

std::string StoreView::key() const { return std::to_string(static_cast<int>(m_Place.page)) + m_Place.what; }

void StoreView::go(Place place) {
  if (place == m_Place) return;
  // A page of the side column begins anew: only what is opened from a page
  // has a way back.
  if (place.page == Page::Package || place.page == Page::Category) m_History.push_back(m_Place);
  else m_History.clear();
  m_Place = std::move(place);
}

void StoreView::back() {
  m_Place = m_History.empty() ? Place{} : std::move(m_History.back());
  if (!m_History.empty()) m_History.pop_back();
}

std::string StoreView::title_of(const State &state, const Place &place) const {
  switch (place.page) {
  case Page::Discover: return "Discover";
  case Page::Category: return place.what;
  case Page::Search: return "Search";
  case Page::Updates: return "Updates";
  case Page::Installed: return "Installed";
  case Page::Repositories: return "Repositories";
  case Page::Package: break;
  }
  const auto *e = state.catalog.find(place.what);
  return e != nullptr ? e->title : place.what;
}

std::string StoreView::html(const State &state, Catalog::Entries &wanted) const {
  Drawing d{state, wanted, {}};
  d.h << "<!DOCTYPE html><html><body><div class=\"g-app\">";
  side(d);
  d.h << "<div class=\"st-main\">";
  if (!m_History.empty()) {
    d.h << "<div class=\"st-bar\"><div id=\"back\" class=\"st-back\">\u2039 " << escape_html(title_of(state, m_History.back()))
        << "</div></div>";
  }
  if (state.may == IPackages::May::Nothing) {
    d.empty("There is no package manager here", "This account may not see the programs of this system.");
  } else {
    switch (m_Place.page) {
    case Page::Discover: discover(d); break;
    case Page::Category: category(d); break;
    case Page::Search: search(d); break;
    case Page::Package: package(d); break;
    case Page::Updates: updates(d); break;
    case Page::Installed: installed(d); break;
    case Page::Repositories: repositories(d); break;
    }
  }
  d.h << "</div></div></body></html>";
  return std::move(d.h).str();
}

void StoreView::side(Drawing &d) const {
  auto &h = d.h;
  // A page that was opened from another one is a part of it.
  const Place &at = m_History.empty() ? m_Place : m_History.front();
  const auto nav = [&](std::string_view id, std::string_view name, bool active, std::size_t count = 0) {
    h << "<div id=\"" << id << "\" class=\"st-nav" << (active ? " active" : "") << "\"><div class=\"st-nav-name\">"
      << escape_html(name) << "</div>";
    if (count != 0) h << "<div class=\"st-count\">" << count << "</div>";
    h << "</div>";
  };
  h << "<div class=\"g-side st-side\">" << m_Form.html(kFind);
  nav("nav-discover", "Discover", at.page == Page::Discover && m_Place.page != Page::Category);
  if (const auto all = d.state.catalog.categories(); !all.empty()) {
    h << "<div class=\"st-head\">CATEGORIES</div>";
    for (std::size_t i = 0; i < all.size(); ++i) {
      nav("cat-" + std::to_string(i), all[i], m_Place.page == Page::Category && m_Place.what == all[i]);
    }
  }
  h << "<div class=\"st-head\">THIS COMPUTER</div>";
  nav("nav-updates", "Updates", at.page == Page::Updates, d.state.updates().size());
  nav("nav-installed", "Installed", at.page == Page::Installed);
  nav("nav-sources", "Repositories", at.page == Page::Repositories);
  h << "</div>";
}

void StoreView::discover(Drawing &d) const {
  auto &h = d.h;
  const auto all = d.state.catalog.shown();
  d.title("Discover");
  d.note();
  if (all.empty()) {
    if (!d.state.known) {
      if (d.state.note.empty()) d.empty("One moment", "The lists of packages are being read.");
    } else if (d.state.repositories.empty()) {
      d.empty("No repositories yet",
              "Programs come from repositories: lists that somebody keeps and signs. Add one to see what it offers.",
              "Add a repository", "nav-sources");
    } else {
      d.empty("Nothing here", "The repositories have no packages yet.");
    }
    return;
  }

  const auto featured = d.state.catalog.featured();
  if (!featured.empty()) {
    const auto &e = *featured.front();
    h << "<div id=\"pkg-" << escape_html(e.name) << "\" class=\"st-hero\"><div class=\"st-hero-text\"><div class=\"st-hero-over\">FEATURED</div>"
      << "<div class=\"st-hero-name\">" << escape_html(e.title) << "</div><div class=\"st-hero-sum\">" << escape_html(e.summary) << "</div>"
      << "<div class=\"st-line\">";
    d.action(e.name, e.kind, false, "light");
    h << "</div></div>";
    d.picture(e, 104);
    h << "</div>";
  }
  if (featured.size() > 2) {
    h << "<div class=\"st-duo\">";
    for (std::size_t i = 1; i < 3; ++i) {
      const auto &e = *featured[i];
      h << "<div id=\"pkg-" << escape_html(e.name) << "\" class=\"st-tile\">";
      d.picture(e, 60);
      h << "<div class=\"st-words\"><div class=\"st-name\">" << escape_html(e.title) << "</div><div class=\"st-sum\">"
        << escape_html(e.summary) << "</div></div>";
      d.action(e.name, e.kind, false);
      h << "</div>";
    }
    h << "</div>";
  }

  const auto categories = d.state.catalog.categories();
  if (!categories.empty()) h << "<div class=\"st-columns\">";
  for (std::size_t i = 0; i < categories.size(); ++i) {
    const auto entries = d.state.catalog.in(categories[i]);
    h << "<div class=\"st-column\"><div class=\"st-bar\"><div class=\"st-sub\">" << escape_html(categories[i]) << "</div>";
    if (entries.size() > kRowsOnFront) h << "<div id=\"cat-" << i << "\" class=\"st-more\">See all " << entries.size() << "</div>";
    h << "</div>";
    for (std::size_t n = 0; n < std::min(kRowsOnFront, entries.size()); ++n) d.row(*entries[n], "whole");
    h << "</div>";
  }
  if (!categories.empty()) h << "</div>";
  if (const auto others = d.state.catalog.in(""); !others.empty()) {
    if (!categories.empty()) h << "<div class=\"st-sub\">Other</div>";
    d.rows(others);
  }
}

void StoreView::category(Drawing &d) const {
  d.title(m_Place.what);
  d.note();
  d.rows(d.state.catalog.in(m_Place.what));
}

void StoreView::search(Drawing &d) const {
  const auto found = d.state.catalog.search(m_Form[kFind].text());
  d.title("Search");
  d.note();
  if (found.empty()) {
    d.empty("Nothing found", "Try another word, or fewer of them.");
  } else {
    d.rows(found);
  }
}

void StoreView::package(Drawing &d) const {
  auto &h = d.h;
  const auto &state = d.state;
  const auto *e = state.catalog.find(m_Place.what);
  const auto here = state.installed.find(m_Place.what);
  if (e == nullptr) {
    // Installed from a file, or its repository was removed.
    d.title(m_Place.what);
    d.note();
    d.empty("No repository has it", here != state.installed.end() ? "It is installed, and no updates come for it." : "It may have been removed.");
    return;
  }
  d.note();
  h << "<div class=\"st-top\">";
  d.picture(*e, 100);
  h << "<div class=\"st-top-words\"><div class=\"st-top-name\">" << escape_html(e->title) << "</div><div class=\"st-soft\">"
    << escape_html(e->summary) << "</div><div class=\"st-line\" style=\"padding-top:9px\">";
  d.action(e->name, e->kind, true, "main");
  if (here != state.installed.end() && !state.tasks.contains(e->name)) {
    if (state.windows.empty() || !state.windows.contains(e->name)) h << "<div class=\"st-soft\">Installed</div>";
    if (state.may == IPackages::May::Change) {
      const auto id = "del-" + e->name;
      h << pill(id, m_Doubt == id ? "Remove it?" : "Remove", m_Doubt == id ? "danger" : "plain");
    }
  }
  h << "</div></div></div>";

  h << "<div class=\"st-facts\">";
  d.fact("VERSION", e->version);
  d.fact("SIZE", m_Locale.bytes(e->size));
  d.fact("KIND", kind_name(e->kind));
  d.fact("DEVELOPER", e->developer.empty() ? "\u2013" : std::string_view(e->developer), true);
  h << "</div>";

  if (!e->description.empty()) {
    h << "<div class=\"st-text\">";
    std::string_view text = e->description;
    while (!text.empty()) {
      const auto end = std::min(text.find('\n'), text.size());
      h << "<div" << (end == 0 ? " style=\"height:8px\"" : "") << ">" << escape_html(text.substr(0, end)) << "</div>";
      text.remove_prefix(std::min(end + 1, text.size()));
    }
    h << "</div>";
  }

  // A command has no page of its own to say how it is used.
  if (e->kind == "app" && here != state.installed.end() && !state.windows.contains(e->name)) {
    h << "<div class=\"st-note\">It has no window. In the Terminal: <b>npkg run " << escape_html(e->name) << "</b></div>";
  }

  h << "<div class=\"g-section\"><div class=\"st-sub\">What it may do</div><div class=\"st-group\">";
  std::vector<const Right *> rights;
  for (const auto &right : kRights) {
    if ((e->grants & right.bit) != 0) rights.push_back(&right);
  }
  if (rights.empty()) {
    h << "<div class=\"st-item last\"><div class=\"st-dot\"></div><div class=\"st-words\"><div class=\"st-name\">Nothing outside itself</div><div class=\"st-sum\">"
      << (e->kind == "theme" ? "It is only a look: colours, shapes and pictures" : "It asks for no service of the system") << "</div></div></div>";
  }
  for (std::size_t i = 0; i < rights.size(); ++i) {
    h << "<div class=\"st-item" << (i + 1 == rights.size() ? " last" : "") << "\"><div class=\"st-dot" << (rights[i]->care ? " care" : "")
      << "\"></div><div class=\"st-words\"><div class=\"st-name\">" << rights[i]->name << "</div><div class=\"st-sum\">" << rights[i]->hint
      << "</div></div></div>";
  }
  h << "</div></div>";

  h << "<div class=\"g-section\"><div class=\"st-sub\">Information</div><div class=\"st-group\">";
  const auto item = [&](std::string_view name, std::string_view value, bool last = false) {
    h << "<div class=\"st-item" << (last ? " last" : "") << "\"><div class=\"st-words\"><div class=\"st-text\">" << name
      << "</div></div><div class=\"st-item-value\">" << escape_html(value) << "</div></div>";
  };
  if (!e->category.empty()) item("Category", e->category);
  if (here != state.installed.end()) item("Installed version", here->second.version);
  std::string needs;
  for (const auto &need : e->needs) needs += (needs.empty() ? "" : ", ") + need;
  if (!needs.empty()) item("Brings with it", needs);
  item("Package", e->name);
  const auto *from = state.repository(e->repository);
  item("Repository", from != nullptr ? std::string_view(from->name) : "", true);
  h << "</div></div>";
}

void StoreView::updates(Drawing &d) const {
  auto &h = d.h;
  const auto all = d.state.updates();
  const bool may = d.state.may == IPackages::May::Change;
  h << "<div class=\"st-bar\"><div class=\"st-title\">Updates</div><div class=\"st-line\">";
  if (may) h << pill("src-refresh", d.state.refreshing ? "Looking\u2026" : "Look for updates", "plain");
  if (all.size() > 1) h << pill("update-all", "Update all", may ? "main" : "off");
  h << "</div></div>";
  d.note();
  if (all.empty()) {
    d.empty("Everything is up to date", d.state.repositories.empty() ? "Updates come from repositories, and there are none yet." : "New versions appear here.");
    return;
  }
  h << "<div class=\"st-rows\">";
  for (const auto *e : all) {
    h << "<div id=\"pkg-" << escape_html(e->name) << "\" class=\"st-row whole\">";
    d.picture(*e, 44);
    h << "<div class=\"st-words\"><div class=\"st-name\">" << escape_html(e->title) << "</div><div class=\"st-sum\">"
      << escape_html(d.state.installed.at(e->name).version) << " to " << escape_html(e->version) << " \u00b7 "
      << m_Locale.bytes(e->size) << "</div></div>";
    d.action(e->name, e->kind, false);
    h << "</div>";
  }
  h << "</div>";
}

void StoreView::installed(Drawing &d) const {
  auto &h = d.h;
  d.title("Installed");
  d.note();
  bool any = false;
  h << "<div class=\"st-rows\">";
  for (const auto &[name, what] : d.state.installed) {
    if (what.kind == "library") continue;
    any = true;
    const auto *e = d.state.catalog.find(name);
    h << "<div id=\"pkg-" << escape_html(name) << "\" class=\"st-row whole\">";
    if (e != nullptr) d.picture(*e, 44);
    else h << letter(name, name, 44);
    h << "<div class=\"st-words\"><div class=\"st-name\">" << escape_html(e != nullptr ? e->title : name) << "</div><div class=\"st-sum\">"
      << kind_name(what.kind) << " \u00b7 " << escape_html(what.version) << "</div></div>";
    d.action(name, what.kind, false);
    const auto id = "del-" + name;
    if (d.state.may == IPackages::May::Change && !d.state.tasks.contains(name)) {
      h << pill(id, m_Doubt == id ? "Remove it?" : "Remove", m_Doubt == id ? "danger" : "plain");
    }
    h << "</div>";
  }
  h << "</div>";
  if (!any) d.empty("Nothing is installed", "The programs that came with the system are not listed: they are updated with it.");
}

void StoreView::repositories(Drawing &d) const {
  auto &h = d.h;
  const auto &state = d.state;
  const bool may = state.may == IPackages::May::Change;
  h << "<div class=\"st-bar\"><div class=\"st-title\">Repositories</div>";
  if (may && !state.repositories.empty()) h << pill("src-refresh", state.refreshing ? "Refreshing\u2026" : "Refresh", "plain");
  h << "</div>";
  h << "<div class=\"st-soft\">A repository is a list of packages that somebody keeps and signs. It says what there is; "
       "whether a program is let in depends on its author's own signature.</div>";
  d.note();

  if (may) {
    h << "<div class=\"st-line\">" << m_Form.html(kAddress) << pill("src-look", state.looking ? "Looking\u2026" : "Look at it", state.looking ? "off" : "main")
      << "</div>";
  } else {
    h << "<div class=\"st-note\">Repositories are kept by an administrator of this computer.</div>";
  }

  if (state.offer) {
    const auto &index = state.offer->index;
    h << "<div class=\"st-offer\"><div class=\"st-sub\">" << escape_html(index.name.empty() ? state.offer->url : index.name) << "</div>";
    if (!index.about.empty()) h << "<div class=\"st-text\">" << escape_html(index.about) << "</div>";
    h << "<div class=\"st-soft\">" << escape_html(state.offer->url) << " \u00b7 " << index.entries.size() << " packages</div>"
      << "<div class=\"st-text\">Compare the fingerprint of its key with the one its keeper gives, on their page or by voice. "
         "From now on only lists signed with this key are taken.</div>"
      << "<div class=\"st-print\">" << fingerprint(index.key) << "</div><div class=\"st-line\">"
      << pill("src-add", "It is the same, add", state.looking ? "off" : "main") << pill("src-drop", "Cancel", "plain") << "</div></div>";
  }

  if (state.repositories.empty()) return;
  h << "<div class=\"st-group\">";
  for (std::size_t i = 0; i < state.repositories.size(); ++i) {
    const auto &r = state.repositories[i];
    h << "<div class=\"st-item" << (i + 1 == state.repositories.size() ? " last" : "") << "\">" << letter(r.key, r.name, 38)
      << "<div class=\"st-words\"><div class=\"st-name\">" << escape_html(r.name) << "</div><div class=\"st-sum\">" << escape_html(r.url)
      << " \u00b7 " << r.packages << " packages \u00b7 list of "
      << escape_html(m_Locale.date(foundation::Date::from_seconds(static_cast<std::int64_t>(r.made)))) << "</div><div class=\"st-print-small\">"
      << fingerprint(r.key) << "</div></div>";
    if (may) {
      const auto id = "src-del-" + std::to_string(i);
      h << pill(id, m_Doubt == id ? "Remove it?" : "Remove", m_Doubt == id ? "danger" : "plain");
    }
    h << "</div>";
  }
  h << "</div>";
}

// ---- What the user does --------------------------------------------------------

Command StoreView::click(const State &state, std::string_view target) {
  const bool form = m_Form.click(target);
  const Command seen{form ? Kind::Redraw : Kind::None, {}, {}};
  const auto doubt = std::exchange(m_Doubt, {});
  const auto rest = [&](std::string_view head) { return std::string(target.substr(head.size())); };
  const auto number = [&](std::string_view head) {
    std::size_t n = 0;
    for (const char c : target.substr(head.size())) n = n * 10 + static_cast<std::size_t>(c - '0');
    return n;
  };
  const Command redraw{Kind::Redraw, {}, {}};

  if (target == "back") return back(), redraw;
  if (target == "nav-discover") return go({}), redraw;
  if (target == "nav-updates") return go({Page::Updates, {}}), redraw;
  if (target == "nav-installed") return go({Page::Installed, {}}), redraw;
  if (target == "nav-sources") return go({Page::Repositories, {}}), redraw;
  if (target.starts_with("cat-")) {
    const auto all = state.catalog.categories();
    const auto i = number("cat-");
    if (i >= all.size()) return seen;
    m_History.clear();
    go({Page::Category, all[i]});
    // From the side column it stands on its own.
    m_History.clear();
    return redraw;
  }
  if (target.starts_with("pkg-")) return go({Page::Package, rest("pkg-")}), redraw;
  if (target.starts_with("get-")) return {Kind::Install, {}, {rest("get-")}};
  if (target.starts_with("stop-")) return {Kind::Cancel, rest("stop-"), {}};
  if (target.starts_with("open-")) return {Kind::Open, rest("open-"), {}};
  if (target.starts_with("place-")) return {Kind::Place, rest("place-"), {}};
  if (target == "themes") return {Kind::Themes, {}, {}};
  if (target == "update-all") {
    Command all{Kind::Install, {}, {}};
    for (const auto *e : state.updates()) all.names.push_back(e->name);
    return all;
  }
  if (target == "src-look") return state.looking ? seen : Command{Kind::Ask, m_Form[kAddress].text(), {}};
  if (target == "src-add") return {Kind::Accept, {}, {}};
  if (target == "src-drop") return {Kind::Drop, {}, {}};
  if (target == "src-refresh") return {Kind::Refresh, {}, {}};
  if (target.starts_with("del-") || target.starts_with("src-del-")) {
    if (doubt != target) return m_Doubt = target, redraw; // the same place again
    if (target.starts_with("del-")) return {Kind::Remove, rest("del-"), {}};
    const auto i = number("src-del-");
    return i < state.repositories.size() ? Command{Kind::Forget, state.repositories[i].key, {}} : seen;
  }
  return doubt.empty() ? seen : redraw;
}

Command StoreView::press(const State &state, ui::Key key) {
  if (key == ui::Key::Enter && m_Form.focused() == kAddress) return state.looking ? Command{} : Command{Kind::Ask, m_Form[kAddress].text(), {}};
  if (key == ui::Key::Escape && m_Form.focused() == kFind && !m_Form[kFind].text().empty()) {
    m_Form[kFind].set_text({});
    if (m_Place.page == Page::Search) go({});
    return {Kind::Redraw, {}, {}};
  }
  if (key == ui::Key::Escape && m_Form.focused().empty() && !m_History.empty()) return back(), Command{Kind::Redraw, {}, {}};
  const bool changed = m_Form.key(key);
  if (changed && m_Form.focused() == kFind) {
    if (m_Form[kFind].text().empty()) {
      if (m_Place.page == Page::Search) go({});
    } else if (key == ui::Key::Backspace || key == ui::Key::Delete) {
      go({Page::Search, {}});
    }
  }
  return {changed ? Kind::Redraw : Kind::None, {}, {}};
}

Command StoreView::type(std::string_view utf8) {
  // On a page without a field in use the letters begin a search.
  if (m_Form.focused().empty() && !utf8.empty() && utf8 != " " && m_Place.page != Page::Repositories) m_Form.focus(kFind);
  if (!m_Form.type(utf8)) return {};
  if (m_Form.focused() == kFind) go({Page::Search, {}});
  return {Kind::Redraw, {}, {}};
}

} // namespace giraffa::store
