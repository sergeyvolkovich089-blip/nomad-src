#include "apps_view.hxx"

#include <algorithm>
#include <charconv>
#include <map>
#include <optional>
#include <sstream>

namespace giraffa::filer {
namespace {

std::string escape_html(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (char c : s) {
    switch (c) {
    case '&': out += "&amp;"; break;
    case '<': out += "&lt;"; break;
    case '>': out += "&gt;"; break;
    case '"': out += "&quot;"; break;
    default: out.push_back(c); break;
    }
  }
  return out;
}

std::string lower_ascii(std::string_view s) {
  std::string out(s);
  for (char &c : out) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
  }
  return out;
}

std::string display_name(const apps::AppManifest &app) {
  return app.name.empty() ? app.id : app.name;
}

bool contains(const std::vector<std::string> &v, std::string_view id) {
  return std::find(v.begin(), v.end(), id) != v.end();
}

void add_unique(std::vector<std::string> &v, std::string_view id) {
  if (!contains(v, id)) {
    v.emplace_back(id);
  }
}

std::optional<std::size_t> parse_index(std::string_view sv) {
  std::size_t idx = 0;
  const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), idx);
  if (ec == std::errc{} && ptr == sv.data() + sv.size()) {
    return idx;
  }
  return std::nullopt;
}

bool matches_query(const apps::AppManifest &app, std::string_view q_lower) {
  if (q_lower.empty()) {
    return true;
  }
  return lower_ascii(display_name(app)).find(q_lower) != std::string::npos ||
         lower_ascii(app.id).find(q_lower) != std::string::npos ||
         lower_ascii(apps_category_of(app)).find(q_lower) != std::string::npos;
}

/// Apps passing tab and query, before the category chip (chip counts use this).
std::vector<const apps::AppManifest *>
searchable(const std::vector<apps::AppManifest> &all, const AppsViewState &st) {
  const std::string q = lower_ascii(st.query);
  std::vector<const apps::AppManifest *> out;
  for (const auto &app : all) {
    if (matches_query(app, q)) {
      out.push_back(&app);
    }
  }
  return out;
}

const apps::AppManifest *find_app(const std::vector<apps::AppManifest> &all,
                                  std::string_view id) {
  for (const auto &a : all) {
    if (a.id == id) {
      return &a;
    }
  }
  return nullptr;
}

/// Default action for a card: widgets are added, apps are launched;
/// with Alt the card is pinned to the desktop instead.
AppsCommand activate(AppsViewState &st, const apps::AppManifest &app,
                     std::uint32_t modifiers) {
  if ((modifiers & kAppsModAlt) != 0) {
    st.note = "Pinned " + display_name(app) + " to desktop";
    return {AppsCommandKind::Pin, app.id};
  }
  if (app.is_widget) {
    st.note = "Added widget " + display_name(app);
    return {AppsCommandKind::AddWidget, app.id};
  }
  st.note = "Launched " + display_name(app);
  return {AppsCommandKind::Launch, app.id};
}

void emit_status(std::ostringstream &h, const apps::AppManifest &app,
                 const AppsContext &ctx) {
  if (ctx.is_running(app.id)) {
    h << "<span class=\"g-status-pill running\"><span class=\"g-dot g-dot-running\">"
         "</span>Running</span>";
  } else if (ctx.is_on_desktop(app.id)) {
    h << "<span class=\"g-status-pill desktop\"><span class=\"g-dot g-dot-desktop\">"
         "</span>On desktop</span>";
  }
}

void emit_icon(std::ostringstream &h, const apps::AppManifest &app,
               const char *cls, int size) {
  if (app.id.starts_with("shell.")) {
    // Built-in shell widget: no app bundle, draw a monogram tile.
    h << "<div class=\"" << cls << " builtin-icon\">"
      << escape_html(app.name.substr(0, 1)) << "</div>";
    return;
  }
  h << "<img class=\"" << cls << "\" src=\"app://" << escape_html(app.id)
    << "/icon/idle?size=" << size << "\" />";
}

const char *slot_button_label(std::string_view slot) {
  return slot == "desktop" ? "To desktop" : "To panel";
}

void emit_drag_attrs(std::ostringstream &h, const apps::AppManifest &app) {
  h << " data-obj-type=\"" << (app.is_widget ? "giraffa/widget" : "giraffa/app")
    << "\" data-obj-ref=\"app://" << escape_html(app.id)
    << "\" data-obj-label=\"" << escape_html(display_name(app)) << "\"";
}

constexpr std::string_view kAppsCss = R"(
.apps-head { display: flex; flex-direction: column; gap: 10px; padding: 12px 14px 0 14px; }
.apps-search { padding: 8px 12px; font-size: var(--giraffa-text-body, 13px); }
.apps-caret { color: var(--giraffa-win-primary); font-weight: 700; }
.apps-tabsrow { display: flex; flex-direction: row; align-items: center; justify-content: space-between; gap: 8px; }
.apps-chips { display: flex; flex-direction: row; flex-wrap: wrap; gap: 6px; }
.apps-chip-count { color: var(--giraffa-muted); font-family: var(--giraffa-font-mono, monospace); margin-left: 5px; }
.apps-body { display: flex; flex-direction: column; gap: 14px; padding: 12px 14px; flex-grow: 1; }
.app-grid { display: flex; flex-direction: row; flex-wrap: wrap; gap: 10px; }
.app-card { display: flex; flex-direction: column; gap: 10px; width: 170px; padding: 11px 12px; }
.app-card-top { display: flex; flex-direction: row; align-items: center; justify-content: space-between; }
.app-card-icon { width: 32px; height: 32px; border-radius: 6px; }
.app-card-name { font-size: var(--giraffa-text-body, 13px); font-weight: 700; color: var(--giraffa-fg); }
.app-card-add { width: 170px; min-height: 84px; font-size: var(--giraffa-text-body, 12px); font-weight: 700; }
.recent-card { display: flex; flex-direction: row; align-items: center; gap: 9px; width: 170px; padding: 8px 10px; }
.recent-icon { width: 24px; height: 24px; border-radius: 5px; }
.app-row { display: flex; flex-direction: row; align-items: center; gap: 10px; padding: 7px 10px; }
.app-row-icon { width: 24px; height: 24px; border-radius: 5px; }
.app-row-main { display: flex; flex-direction: column; flex-grow: 1; gap: 1px; }
.app-row-id { font-family: var(--giraffa-font-mono, monospace); font-size: var(--giraffa-text-tiny, 10px); color: var(--giraffa-muted); }
.app-list { display: flex; flex-direction: column; gap: 6px; }
.apps-empty { display: flex; flex-direction: column; align-items: center; gap: 8px; padding: 36px 16px; color: var(--giraffa-muted); }
.apps-hints { display: flex; flex-direction: row; align-items: center; gap: 12px; }
.builtin-icon { display: flex; align-items: center; justify-content: center; font-weight: 700; color: var(--giraffa-win-primary); background: var(--giraffa-surface-low); border: 1px solid var(--giraffa-border); }
.slot-caption { font-size: var(--giraffa-text-tiny, 10px); color: var(--giraffa-muted); }
)";

} // namespace

// ---------------------------------------------------------------------------

std::vector<apps::AppManifest> builtin_widget_manifests() {
  auto make = [](const char *id, const char *name) {
    apps::AppManifest m;
    m.id = id;
    m.name = name;
    m.category = "Widgets";
    m.is_widget = true;
    m.slots = {"desktop"};
    m.size = "medium";
    return m;
  };
  return {make("shell.filer-sync", "Filer sync")};
}

std::vector<std::string> placeable_slots(const apps::AppManifest &app) {
  std::vector<std::string> out;
  for (const auto &s : app.slots) {
    if ((s == "rail" || s == "desktop") &&
        std::find(out.begin(), out.end(), s) == out.end()) {
      out.push_back(s);
    }
  }
  if (out.empty() && app.slots.empty()) {
    out = {"rail", "desktop"};
  }
  return out;
}

bool AppsContext::parse_arg(std::string_view arg) {
  std::vector<std::string> *target = nullptr;
  std::string_view value;
  for (auto [prefix, vec] :
       {std::pair<std::string_view, std::vector<std::string> *>{"--running=", &running},
        {"--on-desktop=", &on_desktop},
        {"--recent=", &recent}}) {
    if (arg.starts_with(prefix)) {
      target = vec;
      value = arg.substr(prefix.size());
      break;
    }
  }
  if (target == nullptr) {
    return false;
  }
  target->clear();
  while (!value.empty()) {
    const auto comma = value.find(',');
    const auto item = value.substr(0, comma);
    if (!item.empty()) {
      add_unique(*target, item);
    }
    if (comma == std::string_view::npos) {
      break;
    }
    value.remove_prefix(comma + 1);
  }
  return true;
}

bool AppsContext::is_running(std::string_view id) const {
  return contains(running, id);
}

bool AppsContext::is_on_desktop(std::string_view id) const {
  return contains(on_desktop, id);
}

std::string apps_category_of(const apps::AppManifest &app) {
  if (app.is_widget) {
    return "Widgets";
  }
  return app.category.empty() ? "Utilities" : app.category;
}

std::vector<const apps::AppManifest *>
visible_apps(const std::vector<apps::AppManifest> &all,
             const AppsViewState &st, const AppsContext &ctx) {
  auto out = searchable(all, st);
  if (!st.category.empty()) {
    std::erase_if(out, [&](const apps::AppManifest *a) {
      return apps_category_of(*a) != st.category;
    });
  }
  auto by_name = [](const apps::AppManifest *a, const apps::AppManifest *b) {
    return lower_ascii(display_name(*a)) < lower_ascii(display_name(*b));
  };
  switch (st.sort) {
  case AppsSort::Name:
    std::stable_sort(out.begin(), out.end(), by_name);
    break;
  case AppsSort::Category:
    std::stable_sort(out.begin(), out.end(),
                     [&](const apps::AppManifest *a, const apps::AppManifest *b) {
                       const auto ca = apps_category_of(*a);
                       const auto cb = apps_category_of(*b);
                       return ca != cb ? ca < cb : by_name(a, b);
                     });
    break;
  case AppsSort::Recent: {
    // Recently used first (in recency order), then running, then by name.
    auto rank = [&](const apps::AppManifest *a) -> std::size_t {
      const auto it = std::find(ctx.recent.begin(), ctx.recent.end(), a->id);
      if (it != ctx.recent.end()) {
        return static_cast<std::size_t>(it - ctx.recent.begin());
      }
      return ctx.is_running(a->id) ? ctx.recent.size() : ctx.recent.size() + 1;
    };
    std::stable_sort(out.begin(), out.end(),
                     [&](const apps::AppManifest *a, const apps::AppManifest *b) {
                       const auto ra = rank(a);
                       const auto rb = rank(b);
                       return ra != rb ? ra < rb : by_name(a, b);
                     });
    break;
  }
  }
  return out;
}

std::string_view apps_css() { return kAppsCss; }

AppsRender build_apps_html(const std::vector<apps::AppManifest> &all,
                           const AppsViewState &st, const AppsContext &ctx) {
  AppsRender r;

  // Chips: categories with counts over the current search.
  const auto found = searchable(all, st);
  std::map<std::string, std::size_t> counts;
  for (const auto *a : found) {
    ++counts[apps_category_of(*a)];
  }
  std::map<std::string, bool> all_classes;
  for (const auto &a : all) {
    all_classes[apps_category_of(a)] = true;
  }
  for (const auto &[cat, _] : all_classes) {
    r.categories.push_back(cat);
  }

  const auto shown = visible_apps(all, st, ctx);
  for (const auto *a : shown) {
    r.app_ids.push_back(a->id);
  }
  const std::size_t selected =
      shown.empty() ? 0 : std::min(st.selected, shown.size() - 1);

  const char *sort_label = st.sort == AppsSort::Recent
                               ? "Recent"
                               : (st.sort == AppsSort::Name ? "Name" : "Category");
  const bool grid = st.layout == AppsLayout::Grid && st.tab == AppsTab::Apps;

  std::ostringstream h;
  h << "<!DOCTYPE html><html><body><div id=\"filer-root\" class=\"g-app\">";

  // ---- Search + tabs + chips ----
  h << "<div class=\"apps-head\">"
    << "<div id=\"apps-search\" class=\"g-search apps-search active\">"
    << "<span class=\"g-row-sm\">";
  if (st.query.empty()) {
    h << "<span class=\"apps-caret\">|</span>"
      << "<span class=\"g-search-placeholder\">Search apps and widgets</span>";
  } else {
    h << "<span>" << escape_html(st.query) << "</span>"
      << "<span class=\"apps-caret\">|</span>";
  }
  h << "</span>";
  if (st.query.empty()) {
    h << "<span class=\"g-kbd-hint\">type to search</span>";
  } else {
    h << "<span id=\"apps-search-clear\" class=\"g-kbd-hint\"><span class=\"g-kbd\">Esc"
         "</span>clear</span>";
  }
  h << "</div>";

  h << "<div class=\"apps-tabsrow\"><div class=\"g-tabs\">"
    << "<div id=\"btn-mode-apps\" class=\"g-tab"
    << (st.tab == AppsTab::Apps ? " active" : "") << "\">Apps</div>"
    << "<div id=\"btn-mode-files\" class=\"g-tab\">Files</div>"
    << "<div id=\"btn-mode-installed\" class=\"g-tab"
    << (st.tab == AppsTab::Installed ? " active" : "") << "\">Installed</div>"
    << "</div><div class=\"g-row-sm\">"
    << "<div id=\"apps-sort\" class=\"g-chip\">Sort: " << sort_label << "</div>";
  if (st.tab == AppsTab::Apps) {
    h << "<div id=\"apps-view-grid\" class=\"g-chip"
      << (st.layout == AppsLayout::Grid ? " active" : "") << "\">Grid</div>"
      << "<div id=\"apps-view-list\" class=\"g-chip"
      << (st.layout == AppsLayout::List ? " active" : "") << "\">List</div>";
  }
  h << "</div></div>";

  h << "<div class=\"apps-chips\">"
    << "<div id=\"cat-all\" class=\"g-chip" << (st.category.empty() ? " active" : "")
    << "\">All<span class=\"apps-chip-count\">" << found.size() << "</span></div>";
  for (std::size_t ci = 0; ci < r.categories.size(); ++ci) {
    const auto &cat = r.categories[ci];
    const auto it = counts.find(cat);
    h << "<div id=\"cat-" << ci << "\" class=\"g-chip"
      << (st.category == cat ? " active" : "") << "\">" << escape_html(cat)
      << "<span class=\"apps-chip-count\">" << (it == counts.end() ? 0 : it->second)
      << "</span></div>";
  }
  h << "</div></div>";

  h << "<div class=\"apps-body\">";

  // ---- Recent (Apps tab, no search / filter) ----
  if (st.tab == AppsTab::Apps && st.query.empty() && st.category.empty()) {
    std::vector<const apps::AppManifest *> recent;
    for (const auto &id : ctx.recent) {
      if (const auto *a = find_app(all, id); a != nullptr && recent.size() < 3) {
        recent.push_back(a);
      }
    }
    if (!recent.empty()) {
      h << "<div class=\"g-section\"><div class=\"g-section-head\">"
        << "<span class=\"g-section-title\">RECENT</span></div>"
        << "<div class=\"app-grid\">";
      for (const auto *a : recent) {
        const std::size_t idx = r.recent_ids.size();
        r.recent_ids.push_back(a->id);
        h << "<div id=\"recent-" << idx << "\" class=\"recent-card g-card-interactive\"";
        emit_drag_attrs(h, *a);
        h << ">";
        emit_icon(h, *a, "recent-icon", 24);
        h << "<div class=\"g-stack-sm\"><div class=\"g-label\">"
          << escape_html(display_name(*a)) << "</div><span class=\"g-caption\">"
          << (ctx.is_running(a->id) ? "Running" : escape_html(apps_category_of(*a)))
          << "</span></div></div>";
      }
      h << "</div></div>";
    }
  }

  // ---- All apps / Installed ----
  h << "<div class=\"g-section\"><div class=\"g-section-head\">"
    << "<span class=\"g-section-title\">"
    << (st.tab == AppsTab::Installed ? "INSTALLED" : "ALL APPS")
    << "</span><span class=\"g-caption g-mono\">" << shown.size() << "</span></div>";

  if (shown.empty()) {
    h << "<div class=\"apps-empty\"><span class=\"g-label\">"
      << (st.query.empty() ? "Nothing in this class" : "No apps match")
      << "</span>";
    if (!st.query.empty() || !st.category.empty()) {
      h << "<div id=\"apps-reset\" class=\"g-btn g-btn-sm\">Show all</div>";
    }
    h << "</div>";
  } else if (grid) {
    h << "<div class=\"app-grid\">";
    for (std::size_t i = 0; i < shown.size(); ++i) {
      const auto &a = *shown[i];
      h << "<div id=\"app-" << i << "\" class=\"app-card g-card-interactive"
        << (i == selected ? " g-card-selected" : "") << "\"";
      emit_drag_attrs(h, a);
      h << "><div class=\"app-card-top\">";
      emit_icon(h, a, "app-card-icon", 32);
      emit_status(h, a, ctx);
      h << "</div><div class=\"g-stack-sm\"><div class=\"app-card-name\">"
        << escape_html(display_name(a)) << "</div><span class=\"g-caption\">"
        << escape_html(apps_category_of(a)) << "</span></div></div>";
    }
    h << "<div id=\"apps-add\" class=\"g-card-dashed app-card-add\">"
      << "<span class=\"g-title\">+</span><span>Add app or widget</span></div>";
    h << "</div>";
  } else {
    h << "<div class=\"app-list\">";
    for (std::size_t i = 0; i < shown.size(); ++i) {
      const auto &a = *shown[i];
      h << "<div id=\"app-" << i << "\" class=\"app-row g-card-interactive"
        << (i == selected ? " g-card-selected" : "") << "\"";
      emit_drag_attrs(h, a);
      h << ">";
      emit_icon(h, a, "app-row-icon", 24);
      h << "<div class=\"app-row-main\"><div class=\"g-label\">"
        << escape_html(display_name(a)) << "</div><span class=\"app-row-id\">"
        << escape_html(a.id) << " · " << escape_html(apps_category_of(a))
        << "</span></div>";
      emit_status(h, a, ctx);
      if (st.tab == AppsTab::Installed) {
        if (a.is_widget) {
          // One button per slot the widget may live in.
          for (const auto &slot : placeable_slots(a)) {
            h << "<div id=\"widget-" << i << "-" << slot << "\" class=\"g-btn g-btn-sm\">"
              << slot_button_label(slot) << "</div>";
          }
        }
        if (!ctx.is_on_desktop(a.id)) {
          h << "<div id=\"pin-" << i << "\" class=\"g-btn g-btn-sm g-btn-ghost\">"
               "Pin to desktop</div>";
        }
      }
      h << "</div>";
    }
    h << "</div>";
  }
  h << "</div></div>";

  // ---- Footer: counts + key hints ----
  h << "<div class=\"g-statusbar\"><span class=\"g-caption\">" << all.size()
    << " apps · " << r.categories.size() << " classes";
  if (!st.note.empty()) {
    h << " · " << escape_html(st.note);
  }
  h << "</span><span class=\"apps-hints\">"
    << "<span class=\"g-kbd-hint\"><span class=\"g-kbd\">↑↓</span>navigate</span>"
    << "<span class=\"g-kbd-hint\"><span class=\"g-kbd\">Enter</span>open</span>"
    << "<span class=\"g-kbd-hint\"><span class=\"g-kbd\">Alt Enter</span>pin</span>"
    << "</span></div></div></body></html>";

  r.html = h.str();
  return r;
}

AppsCommand apps_handle_key(AppsViewState &st,
                            const std::vector<apps::AppManifest> &all,
                            const AppsContext &ctx, AppsKey key,
                            std::uint32_t modifiers) {
  const auto shown = visible_apps(all, st, ctx);
  const std::size_t n = shown.size();
  if (n > 0 && st.selected >= n) {
    st.selected = n - 1;
  }
  const std::size_t row =
      (st.layout == AppsLayout::Grid && st.tab == AppsTab::Apps) ? kAppsGridColumns : 1;

  switch (key) {
  case AppsKey::Up:
    if (n == 0 || st.selected < row) return {};
    st.selected -= row;
    return {AppsCommandKind::Redraw, {}};
  case AppsKey::Down:
    if (n == 0 || st.selected + row >= n) {
      if (n == 0 || st.selected == n - 1) return {};
      st.selected = n - 1;
      return {AppsCommandKind::Redraw, {}};
    }
    st.selected += row;
    return {AppsCommandKind::Redraw, {}};
  case AppsKey::Left:
    if (row == 1 || n == 0 || st.selected == 0) return {};
    --st.selected;
    return {AppsCommandKind::Redraw, {}};
  case AppsKey::Right:
    if (row == 1 || n == 0 || st.selected + 1 >= n) return {};
    ++st.selected;
    return {AppsCommandKind::Redraw, {}};
  case AppsKey::Home:
    if (n == 0 || st.selected == 0) return {};
    st.selected = 0;
    return {AppsCommandKind::Redraw, {}};
  case AppsKey::End:
    if (n == 0 || st.selected == n - 1) return {};
    st.selected = n - 1;
    return {AppsCommandKind::Redraw, {}};
  case AppsKey::Enter:
    if (n == 0) return {};
    return activate(st, *shown[st.selected], modifiers);
  case AppsKey::Escape:
    if (!st.query.empty()) {
      st.query.clear();
      st.selected = 0;
      return {AppsCommandKind::Redraw, {}};
    }
    return {AppsCommandKind::Close, {}};
  case AppsKey::Backspace: {
    if (st.query.empty()) return {};
    // Drop one UTF-8 code point.
    std::size_t len = st.query.size() - 1;
    while (len > 0 && (static_cast<unsigned char>(st.query[len]) & 0xC0U) == 0x80U) {
      --len;
    }
    st.query.resize(len);
    st.selected = 0;
    return {AppsCommandKind::Redraw, {}};
  }
  case AppsKey::Other:
  default:
    return {};
  }
}

AppsCommand apps_handle_text(AppsViewState &st, std::string_view utf8) {
  std::string clean;
  for (char c : utf8) {
    const auto u = static_cast<unsigned char>(c);
    if (u >= 0x20U && u != 0x7FU) {
      clean.push_back(c);
    }
  }
  if (clean.empty()) {
    return {};
  }
  st.query += clean;
  st.selected = 0;
  return {AppsCommandKind::Redraw, {}};
}

AppsCommand apps_handle_click(AppsViewState &st, const AppsRender &render,
                              const std::vector<apps::AppManifest> &all,
                              const AppsContext &ctx, std::string_view tid,
                              std::uint32_t modifiers) {
  (void)ctx;
  auto indexed = [&](std::string_view prefix,
                     const std::vector<std::string> &ids) -> const apps::AppManifest * {
    if (!tid.starts_with(prefix)) {
      return nullptr;
    }
    const auto idx = parse_index(tid.substr(prefix.size()));
    if (!idx || *idx >= ids.size()) {
      return nullptr;
    }
    return find_app(all, ids[*idx]);
  };

  if (tid == "btn-mode-files") {
    return {AppsCommandKind::ShowFiles, {}};
  }
  if (tid == "btn-mode-apps" || tid == "btn-mode-installed") {
    const auto tab = tid == "btn-mode-apps" ? AppsTab::Apps : AppsTab::Installed;
    if (st.tab == tab) return {};
    st.tab = tab;
    st.selected = 0;
    return {AppsCommandKind::Redraw, {}};
  }
  if (tid == "apps-add") {
    // Installing is choosing from the installed manifests: show the list,
    // where widgets have "Add widget" and everything has "Pin to desktop".
    st.tab = AppsTab::Installed;
    st.category = "Widgets";
    st.selected = 0;
    return {AppsCommandKind::Redraw, {}};
  }
  if (tid == "apps-sort") {
    st.sort = st.sort == AppsSort::Recent
                  ? AppsSort::Name
                  : (st.sort == AppsSort::Name ? AppsSort::Category : AppsSort::Recent);
    st.selected = 0;
    return {AppsCommandKind::Redraw, {}};
  }
  if (tid == "apps-view-grid" || tid == "apps-view-list") {
    const auto layout = tid == "apps-view-grid" ? AppsLayout::Grid : AppsLayout::List;
    if (st.layout == layout) return {};
    st.layout = layout;
    return {AppsCommandKind::Redraw, {}};
  }
  if (tid == "apps-search-clear" || tid == "apps-reset") {
    st.query.clear();
    st.category.clear();
    st.selected = 0;
    return {AppsCommandKind::Redraw, {}};
  }
  if (tid == "cat-all") {
    st.category.clear();
    st.selected = 0;
    return {AppsCommandKind::Redraw, {}};
  }
  if (tid.starts_with("cat-")) {
    if (const auto idx = parse_index(tid.substr(4));
        idx && *idx < render.categories.size()) {
      st.category = render.categories[*idx];
      st.selected = 0;
      return {AppsCommandKind::Redraw, {}};
    }
    return {};
  }
  if (const auto *a = indexed("app-", render.app_ids)) {
    const auto it = std::find(render.app_ids.begin(), render.app_ids.end(), a->id);
    st.selected = static_cast<std::size_t>(it - render.app_ids.begin());
    return activate(st, *a, modifiers);
  }
  if (const auto *a = indexed("recent-", render.recent_ids)) {
    return activate(st, *a, modifiers);
  }
  if (tid.starts_with("widget-")) {
    // "widget-<i>-<slot>" (or plain "widget-<i>": default slot).
    const auto rest = tid.substr(7);
    const auto dash = rest.find('-');
    const auto idx = parse_index(rest.substr(0, dash));
    if (idx && *idx < render.app_ids.size()) {
      if (const auto *a = find_app(all, render.app_ids[*idx])) {
        AppsCommand cmd = activate(st, *a, 0);
        if (dash != std::string_view::npos) {
          cmd.slot = std::string(rest.substr(dash + 1));
          st.note = "Added widget " + display_name(*a) +
                    (cmd.slot == "desktop" ? " to desktop" : " to panel");
        }
        return cmd;
      }
    }
    return {};
  }
  if (const auto *a = indexed("pin-", render.app_ids)) {
    return activate(st, *a, kAppsModAlt);
  }
  return {};
}

} // namespace giraffa::filer
