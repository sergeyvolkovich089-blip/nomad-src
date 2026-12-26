// Apps window of giraffa-filer: filtering, sorting, keyboard and click commands.
#include "apps_view.hxx"

#include <giraffa/input/events.hxx>

#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

using namespace giraffa;
using filer::AppsCommandKind;
using filer::AppsKey;

void require(bool cond, const char *expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] line " << line << ": " << expr << '\n';
    std::exit(1);
  }
}
#define CHECK(expr) require((expr), #expr, __LINE__)

// The client-side mapping must agree with the compositor's logical key codes.
static_assert(filer::apps_key_from_hid(static_cast<std::uint16_t>(input::KeyCode::Up)) == AppsKey::Up);
static_assert(filer::apps_key_from_hid(static_cast<std::uint16_t>(input::KeyCode::Down)) == AppsKey::Down);
static_assert(filer::apps_key_from_hid(static_cast<std::uint16_t>(input::KeyCode::Left)) == AppsKey::Left);
static_assert(filer::apps_key_from_hid(static_cast<std::uint16_t>(input::KeyCode::Right)) == AppsKey::Right);
static_assert(filer::apps_key_from_hid(static_cast<std::uint16_t>(input::KeyCode::Enter)) == AppsKey::Enter);
static_assert(filer::apps_key_from_hid(static_cast<std::uint16_t>(input::KeyCode::Escape)) == AppsKey::Escape);
static_assert(filer::apps_key_from_hid(static_cast<std::uint16_t>(input::KeyCode::Backspace)) == AppsKey::Backspace);
static_assert(filer::apps_key_from_hid(static_cast<std::uint16_t>(input::KeyCode::Home)) == AppsKey::Home);
static_assert(filer::apps_key_from_hid(static_cast<std::uint16_t>(input::KeyCode::End)) == AppsKey::End);
static_assert(filer::kAppsModAlt == input::ModAlt);

apps::AppManifest app(std::string id, std::string name, std::string cat,
                      bool widget = false) {
  apps::AppManifest m;
  m.id = std::move(id);
  m.name = std::move(name);
  m.category = std::move(cat);
  m.is_widget = widget;
  return m;
}

std::vector<apps::AppManifest> catalog() {
  return {app("giraffa-build", "Build", "Development"),
          app("giraffa-demo-editor", "Live Notes", "Office"),
          app("giraffa-filer", "Filer", "System"),
          app("giraffa-widget-clock", "Clock", "Widgets", true),
          app("giraffa-widget-sysmon", "System Monitor", "Widgets", true)};
}

void test_context_args() {
  filer::AppsContext ctx;
  CHECK(ctx.parse_arg("--running=giraffa-build,giraffa-filer"));
  CHECK(ctx.parse_arg("--on-desktop=giraffa-widget-clock"));
  CHECK(ctx.parse_arg("--recent=giraffa-filer,,giraffa-build,giraffa-filer"));
  CHECK(!ctx.parse_arg("--apps"));
  CHECK(ctx.is_running("giraffa-build"));
  CHECK(!ctx.is_running("giraffa-demo-editor"));
  CHECK(ctx.is_on_desktop("giraffa-widget-clock"));
  CHECK(ctx.recent.size() == 2 && ctx.recent[0] == "giraffa-filer");
  CHECK(ctx.parse_arg("--running="));
  CHECK(ctx.running.empty());
}

void test_sort_search_and_render() {
  const auto all = catalog();
  filer::AppsContext ctx;
  (void)ctx.parse_arg("--recent=giraffa-demo-editor");
  (void)ctx.parse_arg("--running=giraffa-filer");
  (void)ctx.parse_arg("--on-desktop=giraffa-widget-clock");

  filer::AppsViewState st;
  auto v = filer::visible_apps(all, st, ctx);
  CHECK(v.size() == 5);
  CHECK(v[0]->id == "giraffa-demo-editor"); // recent first
  CHECK(v[1]->id == "giraffa-filer");       // then running

  st.sort = filer::AppsSort::Name;
  v = filer::visible_apps(all, st, ctx);
  CHECK(v[0]->id == "giraffa-build" && v[4]->id == "giraffa-widget-sysmon");

  const auto r = filer::build_apps_html(all, st, ctx);
  CHECK(r.categories.size() == 4); // Development, Office, System, Widgets
  CHECK(r.app_ids.size() == 5);
  CHECK(r.recent_ids.size() == 1);
  CHECK(r.html.find("RECENT") != std::string::npos);
  CHECK(r.html.find("Installed") != std::string::npos);
  CHECK(r.html.find("Add app or widget") != std::string::npos);
  CHECK(r.html.find(">Running<") != std::string::npos);
  CHECK(r.html.find(">On desktop<") != std::string::npos);
  CHECK(r.html.find("Alt Enter") != std::string::npos);

  // Typing filters by name/id/category; Recent hides while searching.
  CHECK(filer::apps_handle_text(st, "wid").kind == AppsCommandKind::Redraw);
  v = filer::visible_apps(all, st, ctx);
  CHECK(v.size() == 2 && v[0]->is_widget && v[1]->is_widget);
  const auto rs = filer::build_apps_html(all, st, ctx);
  CHECK(rs.recent_ids.empty());
  CHECK(filer::apps_handle_text(st, "\x01").kind == AppsCommandKind::None);

  // Backspace and Esc edit the query; Esc on an empty query closes.
  CHECK(filer::apps_handle_key(st, all, ctx, AppsKey::Backspace, 0).kind ==
        AppsCommandKind::Redraw);
  CHECK(st.query == "wi");
  CHECK(filer::apps_handle_key(st, all, ctx, AppsKey::Escape, 0).kind ==
        AppsCommandKind::Redraw);
  CHECK(st.query.empty());
  CHECK(filer::apps_handle_key(st, all, ctx, AppsKey::Escape, 0).kind ==
        AppsCommandKind::Close);
}

void test_keyboard_and_clicks() {
  const auto all = catalog();
  filer::AppsContext ctx;
  filer::AppsViewState st;
  st.sort = filer::AppsSort::Name; // Build, Clock, Filer, Live Notes, System Monitor

  // Grid: Down jumps a row of 3, Right moves by one, edges stop.
  CHECK(filer::apps_handle_key(st, all, ctx, AppsKey::Up, 0).kind == AppsCommandKind::None);
  CHECK(filer::apps_handle_key(st, all, ctx, AppsKey::Down, 0).kind == AppsCommandKind::Redraw);
  CHECK(st.selected == 3);
  CHECK(filer::apps_handle_key(st, all, ctx, AppsKey::Right, 0).kind == AppsCommandKind::Redraw);
  CHECK(st.selected == 4);
  CHECK(filer::apps_handle_key(st, all, ctx, AppsKey::Right, 0).kind == AppsCommandKind::None);

  // Enter on an app launches, on a widget adds it, Alt+Enter pins.
  st.selected = 0;
  auto c = filer::apps_handle_key(st, all, ctx, AppsKey::Enter, 0);
  CHECK(c.kind == AppsCommandKind::Launch && c.app_id == "giraffa-build");
  st.selected = 1;
  c = filer::apps_handle_key(st, all, ctx, AppsKey::Enter, 0);
  CHECK(c.kind == AppsCommandKind::AddWidget && c.app_id == "giraffa-widget-clock");
  c = filer::apps_handle_key(st, all, ctx, AppsKey::Enter, filer::kAppsModAlt);
  CHECK(c.kind == AppsCommandKind::Pin && c.app_id == "giraffa-widget-clock");

  // List layout moves by one row.
  st.layout = filer::AppsLayout::List;
  st.selected = 0;
  (void)filer::apps_handle_key(st, all, ctx, AppsKey::Down, 0);
  CHECK(st.selected == 1);

  // Clicks: chips, tabs, sort, add card, cards.
  auto r = filer::build_apps_html(all, st, ctx);
  CHECK(filer::apps_handle_click(st, r, all, ctx, "cat-3", 0).kind == AppsCommandKind::Redraw);
  CHECK(st.category == "Widgets");
  CHECK(filer::visible_apps(all, st, ctx).size() == 2);
  CHECK(filer::apps_handle_click(st, r, all, ctx, "cat-all", 0).kind == AppsCommandKind::Redraw);
  CHECK(st.category.empty());
  CHECK(filer::apps_handle_click(st, r, all, ctx, "btn-mode-files", 0).kind ==
        AppsCommandKind::ShowFiles);
  CHECK(filer::apps_handle_click(st, r, all, ctx, "apps-sort", 0).kind == AppsCommandKind::Redraw);
  CHECK(st.sort == filer::AppsSort::Category);
  CHECK(filer::apps_handle_click(st, r, all, ctx, "apps-add", 0).kind == AppsCommandKind::Redraw);
  CHECK(st.tab == filer::AppsTab::Installed && st.category == "Widgets");

  r = filer::build_apps_html(all, st, ctx);
  // Widgets offer one button per slot (no manifest slots: panel + desktop).
  CHECK(r.html.find("id=\"widget-0-rail\"") != std::string::npos);
  CHECK(r.html.find("id=\"widget-0-desktop\"") != std::string::npos);
  CHECK(r.html.find("To desktop") != std::string::npos);
  CHECK(r.html.find("Pin to desktop") != std::string::npos);
  c = filer::apps_handle_click(st, r, all, ctx, "pin-0", 0);
  CHECK(c.kind == AppsCommandKind::Pin && c.app_id == r.app_ids[0]);
  c = filer::apps_handle_click(st, r, all, ctx, "widget-1", 0);
  CHECK(c.kind == AppsCommandKind::AddWidget && c.app_id == r.app_ids[1] && c.slot.empty());
  c = filer::apps_handle_click(st, r, all, ctx, "widget-1-desktop", 0);
  CHECK(c.kind == AppsCommandKind::AddWidget && c.app_id == r.app_ids[1] &&
        c.slot == "desktop");
  CHECK(filer::apps_handle_click(st, r, all, ctx, "widget-9-desktop", 0).kind ==
        AppsCommandKind::None);

  // The shell's built-in widgets are listed too, desktop-only, with a monogram.
  auto with_builtins = all;
  for (auto &b : filer::builtin_widget_manifests()) with_builtins.push_back(b);
  r = filer::build_apps_html(with_builtins, st, ctx);
  CHECK(r.html.find("Filer sync") != std::string::npos);
  CHECK(r.html.find("Clock (shell)") == std::string::npos); // the shell has no clock widget
  CHECK(r.html.find("app://shell.filer-sync/icon") == std::string::npos); // no broken icon
  CHECK(r.html.find("builtin-icon") != std::string::npos);
  const auto builtins = filer::builtin_widget_manifests();
  CHECK(filer::placeable_slots(builtins[0]) == std::vector<std::string>{"desktop"});
  auto small = app("w", "W", "Widgets", true);
  small.slots = {"tray", "desktop", "rail", "desktop"};
  CHECK((filer::placeable_slots(small) == std::vector<std::string>{"desktop", "rail"}));
  CHECK(filer::apps_handle_click(st, r, all, ctx, "app-99", 0).kind == AppsCommandKind::None);
  CHECK(filer::apps_handle_click(st, r, all, ctx, "recent-0", 0).kind == AppsCommandKind::None);
}

} // namespace

int main() {
  test_context_args();
  test_sort_search_and_render();
  test_keyboard_and_clicks();
  std::cout << "[apps_view_test] All checks passed!\n";
  return 0;
}
