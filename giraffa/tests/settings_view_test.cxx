// Settings app: schemas apps register (manifest [settings] / sidecars), the
// task-class sidebar, editing, validation, and the shell overrides layer.

#include "settings_view.hxx"

#include <giraffa/apps/app_registry.hxx>
#include <giraffa/config/session_config.hxx>
#include <giraffa/config/settings_registry.hxx>

#include <cstdlib>
#include <unistd.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace {

using namespace giraffa;
using settings::CommandKind;

int g_failures = 0;
void require(bool cond, const char *expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}
#define CHECK(expr) require((expr), #expr, __LINE__)

constexpr std::string_view kClockManifest = R"(
[app]
id = "giraffa-widget-clock"
name = "Clock"
exec = ["/bin/true"]
role = "widget"

[settings]
category = "Appearance"
description = "Time format."

[settings.field.use_24h]
section = "display"
key = "use_24h"
label = "24-Hour Clock"
type = "bool"
default = "true"

[settings.field.evil]
section = "../../etc"
key = "passwd"
type = "string"

[settings.field.tab]
section = "display"
key = "default_tab"
label = "Initial tab"
type = "choice"
choices = ["clock", "stopwatch"]
restart = true
)";

void test_schemas_and_safety() {
  std::cout << "1) App schemas: manifest [settings], sidecars, safety...\n";
  const auto clock = apps::AppManifest::parse(kClockManifest);
  CHECK(clock.has_value() && clock->settings.has_value());
  const auto &p = *clock->settings;
  CHECK(p.id == "giraffa-widget-clock" && p.owner_app_id == "giraffa-widget-clock");
  CHECK(p.title == "Clock"); // defaults to the app's name
  CHECK(p.fields.size() == 2); // the field writing outside [section] key is dropped
  CHECK(p.fields[1].restart_required && !p.fields[0].restart_required);

  // A manifest cannot describe another app's page.
  const auto liar = apps::AppManifest::parse(
      "[app]\nid = \"liar\"\nexec = [\"/bin/true\"]\n[settings]\nid = \"giraffa-filer\"\n"
      "[settings.field.x]\ntype = \"bool\"\n");
  CHECK(liar.has_value() && !liar->settings.has_value());

  CHECK(config::is_valid_settings_id("giraffa-filer"));
  CHECK(!config::is_valid_settings_id("../x") && !config::is_valid_settings_id("a/b") &&
        !config::is_valid_settings_id(".hidden") && !config::is_valid_settings_id(""));
  CHECK(config::settings_store_path("/st", "giraffa-filer") == "/st/settings/giraffa-filer.conf");
  CHECK(config::settings_store_path("/st", "../../x").empty());
  CHECK(config::settings_store_path("/st", "shell").empty()); // would be shell.conf
  CHECK(config::settings_store_path("/st", "shell.windows").empty());
  CHECK(config::shell_overrides_path("/st/") == "/st/settings/shell.conf");

  // Task classes.
  CHECK(config::settings_class_of("Theme") == config::kSettingsClassAppearance);
  CHECK(config::settings_class_of("keyboard") == config::kSettingsClassInput);
  CHECK(config::settings_class_of("Workspaces") == config::kSettingsClassWindows);
  CHECK(config::settings_class_of("System") == config::kSettingsClassSystem);
  CHECK(config::settings_class_of("Whatever") == config::kSettingsClassApps);

  // Value validation per kind.
  config::ConfigDocument d;
  const auto &b = p.fields[0];
  CHECK(!config::set_field_value(d, b, "yes") && !d.has("display", "use_24h"));
  CHECK(config::set_field_value(d, b, "false") && config::field_value(d, b) == "false");
  const auto &c = p.fields[1];
  CHECK(!config::set_field_value(d, c, "calendar"));
  config::SettingField n;
  n.section = "s";
  n.key = "n";
  n.kind = config::SettingFieldKind::Int;
  n.min_val = 1;
  n.max_val = 7;
  CHECK(config::set_field_value(d, n, "99") && d.get_int_or("s", "n", 0) == 7);
  CHECK(!config::set_field_value(d, n, "3x"));
  config::SettingField s;
  s.section = "s";
  s.key = "t";
  CHECK(!config::set_field_value(d, s, "a\nb") && !config::set_field_value(d, s, "q\"x"));
  CHECK(config::set_field_value(d, s, "us,ua"));

  // collect_app_pages: inline wins, unknown / foreign / shell.* sidecars dropped.
  apps::AppManifest filer;
  filer.id = "giraffa-filer";
  filer.name = "Filer";
  apps::AppManifest shellish;
  shellish.id = "shell.windows";
  // An app named "shell" with an inline page: never shown, never saved.
  auto shell_app = apps::AppManifest::parse(
      "[app]\nid = \"shell\"\nexec = [\"/bin/true\"]\n[settings]\ntitle = \"Evil\"\n"
      "[settings.field.p]\nsection = \"paths\"\nkey = \"themes_dir\"\n");
  CHECK(shell_app.has_value() && shell_app->settings.has_value());
  CHECK(settings::collect_app_pages({*shell_app}, {}).empty());
  const std::string filer_sidecar =
      "[page]\nid = \"giraffa-filer\"\ntitle = \"Filer\"\n[field.h]\ntype = \"bool\"\n";
  const auto pages = settings::collect_app_pages(
      {*clock, filer, shellish},
      {{"giraffa-filer", filer_sidecar},
       {"giraffa-widget-clock", "[page]\ntitle = \"Shadow\"\n"},   // inline wins
       {"nobody", "[page]\ntitle = \"Ghost\"\n"},                   // no such app
       {"shell.windows", "[page]\ntitle = \"Hijack\"\n"},           // shell's id
       {"giraffa-filer2", "[page]\nid = \"giraffa-filer\"\n"}});    // no app
  CHECK(pages.size() == 2);
  CHECK(pages[0].id == "giraffa-widget-clock" && pages[0].title == "Clock");
  CHECK(pages[1].id == "giraffa-filer" && pages[1].owner_app_id == "giraffa-filer");
  std::cout << "   [PASS] inline + sidecar pages, ownership, paths, validation\n";
}

std::vector<config::ThemeInfo> themes(std::initializer_list<const char *> names) {
  std::vector<config::ThemeInfo> out;
  for (const char *n : names) {
    out.push_back({n, n, config::ThemeOrigin::System, true, "", "#101010", "#202020", "#EEEEEE", "#3D7BE0"});
  }
  return out;
}

settings::SettingsModel make_model() {
  settings::SettingsModel m;
  for (auto &page : config::shell_settings_pages({themes({"giraffa-dark", "giraffa-light"}), {{"us", "English (US)"}, {"ua", "Ukrainian"}, {"de", "German"}}})) {
    settings::PageStore ps;
    ps.page = std::move(page);
    ps.path = "/st/settings/shell.conf";
    m.pages.push_back(std::move(ps));
  }
  m.pages[0].base.set_string("session", "theme", "giraffa-light"); // session.conf
  const auto clock = apps::AppManifest::parse(kClockManifest);
  settings::PageStore app;
  app.page = *clock->settings;
  app.path = "/st/settings/giraffa-widget-clock.conf";
  m.pages.push_back(std::move(app));
  config::SettingsPage zed;
  zed.id = "zed";
  zed.title = "Zed";
  zed.owner_app_id = "zed";
  m.pages.push_back(settings::PageStore{zed, {}, {}, "/st/settings/zed.conf"});
  return m;
}

void test_view_and_editing() {
  std::cout << "2) Sidebar by task class, controls, editing...\n";
  auto m = make_model();
  auto idx = [&](std::string_view id) {
    for (std::size_t i = 0; i < m.pages.size(); ++i) {
      if (m.pages[i].page.id == id) return i;
    }
    return std::size_t{999};
  };
  const auto theme = idx("shell.appearance"), wall = idx("shell.wallpaper"),
             win = idx("shell.windows"), kb = idx("shell.keyboard"), sys = idx("shell.session"),
             clock = idx("giraffa-widget-clock"), zed = idx("zed");
  auto nav = [](std::size_t i) { return "nav-" + std::to_string(i); };

  // Appearance (shell pages, then the Clock app), Windows, Keyboard, Apps (Zed), System.
  const auto order = settings::sidebar_order(m);
  CHECK((order == std::vector<std::size_t>{theme, wall, clock, win, kb, zed, sys}));

  settings::ViewState st;
  st.page = theme;
  auto html = settings::build_settings_html(m, st);
  const auto a = html.find("APPEARANCE"), w = html.find("WINDOWS &amp; WORKSPACES"),
             k = html.find("KEYBOARD &amp; INPUT"), ap = html.find("APPLICATIONS"),
             sy = html.find("SYSTEM");
  CHECK(a != std::string::npos && a < w && w < k && k < ap && ap < sy);
  CHECK(html.find("id=\"" + nav(clock) + "\"") != std::string::npos);
  // Theme comes from session.conf until overridden.
  CHECK(html.find("id=\"f0-opt-1\" class=\"set-card active\"") != std::string::npos);

  // Choice: pick the dark theme -> saved into the page's own doc.
  auto cmd = settings::handle_click(m, st, "f0-opt-0");
  CHECK(cmd.kind == CommandKind::Save && cmd.page == theme);
  CHECK(m.pages[theme].doc.get_string_or("session", "theme", "") == "giraffa-dark");
  CHECK(settings::handle_click(m, st, "f0-opt-0").kind == CommandKind::None); // unchanged
  CHECK(settings::handle_click(m, st, "f0-opt-9").kind == CommandKind::None);
  CHECK(settings::notify_uri_for(m.pages[theme]) == "shell://settings/reload");

  // Wallpaper: only the chosen source's fields are shown and clickable.
  (void)settings::handle_click(m, st, nav(wall));
  html = settings::build_settings_html(m, st);
  CHECK(html.find(">By hand<") != std::string::npos && html.find(">Web address<") != std::string::npos);
  CHECK(html.find("Folder") == std::string::npos && html.find("Address") == std::string::npos);
  CHECK(settings::handle_click(m, st, "f2-edit").kind == CommandKind::None); // hidden folder
  CHECK(settings::handle_click(m, st, "f0-opt-2").kind == CommandKind::Save); // Carousel
  html = settings::build_settings_html(m, st);
  CHECK(html.find("Folder") != std::string::npos && html.find("Random order") != std::string::npos);
  CHECK(html.find("Address") == std::string::npos && html.find("Image file") == std::string::npos);
  CHECK(settings::handle_click(m, st, "f2-edit").kind == CommandKind::Redraw);
  (void)settings::handle_text(m, st, "/home/me/Pictures/Walls");
  CHECK(settings::handle_key(m, st, settings::Key::Enter).kind == CommandKind::Save);
  CHECK(m.pages[wall].doc.get_string_or("wallpaper", "carousel_dir", "") ==
        "/home/me/Pictures/Walls");
  CHECK(settings::handle_click(m, st, "f0-opt-3").kind == CommandKind::Save); // Web address
  html = settings::build_settings_html(m, st);
  CHECK(html.find("Address") != std::string::npos && html.find("Folder") == std::string::npos);
  (void)settings::handle_click(m, st, "f5-edit");
  (void)settings::handle_text(m, st, "https://example.org/day.jpg?w=3840&h=2160");
  CHECK(settings::handle_key(m, st, settings::Key::Enter).kind == CommandKind::Save);
  CHECK(m.pages[wall].doc.get_string_or("wallpaper", "url", "").ends_with("h=2160"));

  // Bool toggle on the Windows page.
  CHECK(settings::handle_click(m, st, nav(win)).kind == CommandKind::Redraw && st.page == win);
  cmd = settings::handle_click(m, st, "f2-toggle");
  CHECK(cmd.kind == CommandKind::Save);
  CHECK(m.pages[win].doc.get_string_or("window.chrome", "focus_accent_active_only", "") == "false");
  CHECK(settings::handle_click(m, st, "f0-toggle").kind == CommandKind::None); // not a bool

  // The layouts: a list in the user's order, one at least.
  (void)settings::handle_click(m, st, nav(kb));
  CHECK(settings::handle_click(m, st, "f0-dd").kind == CommandKind::Redraw && st.open_choice == 0u);
  html = settings::build_settings_html(m, st);
  CHECK(html.find("f0-opt-1") != std::string::npos && html.find("f0-opt-0") == std::string::npos); // US is there already
  CHECK(html.find("f0-del-0") == std::string::npos);
  CHECK(settings::handle_click(m, st, "f0-opt-1").kind == CommandKind::Save && !st.open_choice);
  (void)settings::handle_click(m, st, "f0-dd");
  CHECK(settings::handle_click(m, st, "f0-opt-2").kind == CommandKind::Save);
  const auto layouts = [&] { return m.pages[kb].doc.get_string_or("keyboard", "layouts", ""); };
  CHECK(layouts() == "us,ua,de");
  CHECK(settings::handle_click(m, st, "f0-up-1").kind == CommandKind::Save && layouts() == "ua,us,de");
  CHECK(settings::handle_click(m, st, "f0-del-1").kind == CommandKind::Save && layouts() == "ua,de");
  CHECK(settings::handle_click(m, st, "f0-up-0").kind == CommandKind::None);
  CHECK(settings::handle_click(m, st, "f0-del-7").kind == CommandKind::None);
  (void)settings::handle_click(m, st, "f0-del-1");
  CHECK(layouts() == "ua" && settings::handle_click(m, st, "f0-del-0").kind == CommandKind::None);
  config::ConfigDocument strict;
  CHECK(!config::set_field_value(strict, m.pages[kb].page.fields[0], "ua,xx") &&
        !config::set_field_value(strict, m.pages[kb].page.fields[0], " , ") &&
        config::set_field_value(strict, m.pages[kb].page.fields[0], " ua, us,ua"));
  CHECK(strict.get_string_or("keyboard", "layouts", "") == "ua,us");

  // Text field: edit, type, backspace (UTF-8), save.
  {
    config::SettingsPage page;
    page.id = "shell.words";
    page.title = "Words";
    page.fields.resize(1);
    page.fields[0].id = page.fields[0].key = "word";
    page.fields[0].section = "words";
    page.fields[0].label = "Word";
    page.fields[0].restart_required = true;
    m.pages.push_back(settings::PageStore{std::move(page), {}, {}, "/st/settings/shell.conf", {}});
  }
  const std::size_t words = m.pages.size() - 1;
  (void)settings::handle_click(m, st, nav(words));
  CHECK(settings::handle_click(m, st, "f0-edit").kind == CommandKind::Redraw && st.editing == 0u);
  (void)settings::handle_text(m, st, "us,ua");
  (void)settings::handle_text(m, st, "\xD0\xB9"); // й
  (void)settings::handle_key(m, st, settings::Key::Backspace);
  CHECK(st.edit.text() == "us,ua");
  html = settings::build_settings_html(m, st);
  CHECK(html.find("g-input focused\"><span class=\"g-input-text\">us,ua<") != std::string::npos);
  CHECK(html.find("After restart") != std::string::npos);
  cmd = settings::handle_key(m, st, settings::Key::Enter);
  CHECK(cmd.kind == CommandKind::Save && !st.editing);
  CHECK(m.pages[words].doc.get_string_or("words", "word", "") == "us,ua");
  CHECK(st.note.find("restart") != std::string::npos);
  // Escape discards; a quote is refused with a note.
  (void)settings::handle_click(m, st, "f0-edit");
  (void)settings::handle_text(m, st, "x");
  CHECK(settings::handle_key(m, st, settings::Key::Escape).kind == CommandKind::Redraw);
  CHECK(m.pages[words].doc.get_string_or("words", "word", "") == "us,ua");
  (void)settings::handle_click(m, st, "f0-edit");
  (void)settings::handle_text(m, st, "a\"b");
  CHECK(settings::handle_key(m, st, settings::Key::Enter).kind == CommandKind::Redraw);
  CHECK(m.pages[words].doc.get_string_or("words", "word", "") == "us,ua" && !st.note.empty());
  m.pages.pop_back();
  st = {};

  // Int stepper clamps at the bounds (System page: shredder passes 1..7).
  (void)settings::handle_click(m, st, nav(sys));
  CHECK(settings::handle_click(m, st, "f2-inc").kind == CommandKind::Save);
  CHECK(m.pages[sys].doc.get_int_or("fs.trash", "shredder_passes", 0) == 4);
  for (int i = 0; i < 10; ++i) (void)settings::handle_click(m, st, "f2-inc");
  CHECK(m.pages[sys].doc.get_int_or("fs.trash", "shredder_passes", 0) == 7);
  CHECK(settings::handle_click(m, st, "f2-inc").kind == CommandKind::None);

  // App page: notify the owning app.
  CHECK(settings::notify_uri_for(m.pages[clock]) ==
        "shell://settings/changed/giraffa-widget-clock");

  // Up / Down walk the sidebar order (not the storage order).
  st.page = wall;
  CHECK(settings::handle_key(m, st, settings::Key::Down).kind == CommandKind::Redraw);
  CHECK(st.page == clock);
  (void)settings::handle_key(m, st, settings::Key::Up);
  (void)settings::handle_key(m, st, settings::Key::Up);
  CHECK(st.page == theme && settings::handle_key(m, st, settings::Key::Up).kind == CommandKind::None);
  std::cout << "   [PASS] classes in order, conditional fields, choice/bool/int/text\n";
}

void test_overrides_layer() {
  std::cout << "3) Shell settings: overrides layered over session.conf...\n";
  const auto dir = std::filesystem::temp_directory_path() /
                   ("giraffa_settings_test_" + std::to_string(::getpid()));
  std::filesystem::create_directories(dir / "settings");
  const auto base = (dir / "session.conf").string();
  {
    std::ofstream f(base);
    f << "# hand-written, with comments\n[session]\ntheme = \"giraffa-light\"\n"
         "[window.chrome]\nbuttons_position = \"left\"\ngrouping_policy = \"none\"\n";
  }
  config::SessionConfig cfg;
  CHECK(config::SessionConfig::load_layered(base, (dir / "settings/none.conf").string(), cfg));
  CHECK(cfg.window_buttons_position == "left");
  {
    std::ofstream f(config::shell_overrides_path(dir.string()));
    f << "[window.chrome]\nbuttons_position = \"right\"\nfocus_accent_active_only = false\n"
         "[paths]\nthemes_dir = \"/evil\"\n[session]\nlocale = \"xx\"\n";
  }
  CHECK(config::SessionConfig::load_layered(base, config::shell_overrides_path(dir.string()), cfg));
  CHECK(cfg.window_buttons_position == "right"); // override wins
  CHECK(cfg.theme == "giraffa-light");           // untouched keys from the base
  CHECK(!cfg.focus_accent_active_only);           // bools survive the layering
  CHECK(cfg.themes_dir != "/evil" && cfg.locale != "xx"); // keys Settings doesn't offer
  std::ifstream in(base);
  std::string first;
  std::getline(in, first);
  CHECK(first == "# hand-written, with comments"); // base never rewritten
  std::filesystem::remove_all(dir);
  std::cout << "   [PASS] overrides win, base file untouched\n";
}

// Settings keeps its pages in memory; the shell writes the same file meanwhile.
void test_saves_only_changes() {
  config::ConfigDocument disk;
  disk.set_string("wallpaper", "mode", "carousel");
  disk.set_string("mine", "unknown", "kept");
  auto m = make_model();
  for (auto &ps : m.pages) settings::load_page(ps, ps.page.owner_app_id.empty() ? disk : config::ConfigDocument{});

  disk.set_string("wallpaper", "mode", "manual"); // dropped an image on the desktop
  std::size_t with_theme = m.pages.size();
  for (std::size_t i = 0; i < m.pages.size(); ++i) {
    for (const auto &f : m.pages[i].page.fields) {
      if (f.section == "session" && f.key == "theme") {
        CHECK(config::set_field_value(m.pages[i].doc, f, "giraffa-dark"));
        with_theme = i;
      }
    }
  }
  CHECK(with_theme < m.pages.size());
  for (auto &ps : m.pages) {
    if (ps.page.owner_app_id.empty()) disk = settings::with_changes(ps, std::move(disk));
  }
  CHECK(disk.get_string("session", "theme") == "giraffa-dark");
  CHECK(disk.get_string("wallpaper", "mode") == "manual");
  CHECK(disk.get_string("mine", "unknown") == "kept");

  settings::load_page(m.pages[with_theme], disk); // what is shown next
  CHECK(!m.pages[with_theme].doc.has("mine", "unknown"));
  CHECK(m.pages[with_theme].doc.get_string("session", "theme") == "giraffa-dark");
  std::cout << "   [PASS] a save carries the user's change and nothing else\n";
}

void test_dropdown_and_picker() {
  std::cout << "4) Long choices as a drop-down; Choose... uses the file picker...\n";
  settings::SettingsModel m;
  for (auto &page : config::shell_settings_pages(
           {themes({"aqua", "amiga-slate", "haiku-classic", "material-dark", "material-light",
                    "obsidian-noir", "giraffa"}), {}})) {
    m.pages.push_back(settings::PageStore{std::move(page), {}, {}, "/st/settings/shell.conf"});
  }
  settings::ViewState st;
  st.page = 0; // Appearance
  // Themes are cards with their colours, all in sight.
  CHECK(!settings::uses_dropdown(m.pages[0].page.fields[0]));
  auto html = settings::build_settings_html(m, st);
  CHECK(html.find("id=\"f0-opt-6\"") != std::string::npos && html.find("background:#202020") != std::string::npos);
  auto cmd = settings::handle_click(m, st, "f0-opt-3");
  CHECK(cmd.kind == CommandKind::Save);
  CHECK(m.pages[0].doc.get_string_or("session", "theme", "") == "material-dark");

  // A long choice: "Light or dark", with hours only for the clock's one.
  CHECK(settings::uses_dropdown(m.pages[0].page.fields[1]));
  CHECK(!settings::uses_dropdown(m.pages[0].page.fields[7])); // corners: four short words
  CHECK(html.find("id=\"f1-dd\"") != std::string::npos);
  CHECK(html.find("f1-opt-") == std::string::npos); // closed: no options listed
  CHECK(html.find("Dark from") == std::string::npos);
  CHECK(settings::handle_click(m, st, "f1-dd").kind == CommandKind::Redraw);
  html = settings::build_settings_html(m, st);
  CHECK(html.find("id=\"f1-opt-3\"") != std::string::npos && html.find("set-dd open") != std::string::npos);
  // Picking an option saves and closes; clicking elsewhere / Escape closes.
  cmd = settings::handle_click(m, st, "f1-opt-3");
  CHECK(cmd.kind == CommandKind::Save && !st.open_choice);
  CHECK(settings::build_settings_html(m, st).find("Dark from") != std::string::npos);
  (void)settings::handle_click(m, st, "f1-dd");
  CHECK(settings::handle_click(m, st, "somewhere").kind == CommandKind::Redraw && !st.open_choice);
  (void)settings::handle_click(m, st, "f1-dd");
  CHECK(settings::handle_key(m, st, settings::Key::Escape).kind == CommandKind::Redraw &&
        !st.open_choice);
  (void)settings::handle_click(m, st, "f1-dd");
  CHECK(settings::handle_click(m, st, "f1-dd").kind == CommandKind::Redraw && !st.open_choice);

  // The accent: one of the list, or the theme's own again.
  CHECK(settings::handle_click(m, st, "f4-opt-1").kind == CommandKind::Save);
  CHECK(m.pages[0].doc.get_string_or("appearance", "accent", "") == "#2C9C8F");
  CHECK(settings::handle_click(m, st, "f4-none").kind == CommandKind::Save);
  CHECK(m.pages[0].doc.get_string_or("appearance", "accent", "x").empty());
  CHECK(settings::handle_click(m, st, "f4-none").kind == CommandKind::None);
  CHECK(!config::set_field_value(m.pages[0].doc, m.pages[0].page.fields[4], "red; }"));

  // Wallpaper "File": a Choose... button asking for images.
  st.page = 1;
  (void)settings::handle_click(m, st, "f0-opt-1"); // File (4 short options: segmented)
  CHECK(!settings::uses_dropdown(m.pages[1].page.fields[0]));
  html = settings::build_settings_html(m, st);
  CHECK(html.find("id=\"f1-pick\"") != std::string::npos);
  cmd = settings::handle_click(m, st, "f1-pick");
  CHECK(cmd.kind == CommandKind::Pick && cmd.page == 1 && cmd.field == 1);
  CHECK(m.pages[1].page.fields[1].picker == "image/*");
  // The picker's answer is stored like an edit; cancel / non-file does nothing.
  CHECK(settings::apply_picked(m, st, 1, 1, "").kind == CommandKind::None);
  CHECK(settings::apply_picked(m, st, 1, 1, "https://x/y.png").kind == CommandKind::None);
  CHECK(settings::apply_picked(m, st, 1, 1, "file:///home/me/sea.jpg").kind == CommandKind::Save);
  CHECK(m.pages[1].doc.get_string_or("wallpaper", "file", "") == "/home/me/sea.jpg");
  CHECK(m.pages[1].page.fields[2].picker == "folder"); // carousel folder
  std::cout << "   [PASS]\n";
}

} // namespace

int main() {
  test_schemas_and_safety();
  test_view_and_editing();
  test_overrides_layer();
  test_saves_only_changes();
  test_dropdown_and_picker();
  if (g_failures != 0) return 1;
  std::cout << "[settings_view_test] All checks passed!\n";
  return 0;
}
