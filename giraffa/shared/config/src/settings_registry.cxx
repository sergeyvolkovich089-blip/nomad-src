#include <giraffa/config/settings_registry.hxx>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <unordered_set>

namespace giraffa::config {
namespace {

std::string to_lower_ascii(std::string_view sv) {
  std::string out(sv);
  for (char &ch : out) {
    ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  }
  return out;
}

SettingFieldKind parse_kind(std::string_view s) {
  const std::string low = to_lower_ascii(s);
  if (low == "bool" || low == "boolean" || low == "toggle") {
    return SettingFieldKind::Bool;
  }
  if (low == "choice" || low == "enum" || low == "select") {
    return SettingFieldKind::Choice;
  }
  if (low == "color" || low == "colour") {
    return SettingFieldKind::Color;
  }
  if (low == "list") {
    return SettingFieldKind::List;
  }
  if (low == "int" || low == "integer" || low == "number") {
    return SettingFieldKind::Int;
  }
  return SettingFieldKind::String;
}

} // namespace

bool parse_settings_schema(const ConfigDocument &doc,
                           std::string_view default_id,
                           std::string_view default_config_path,
                           SettingsPage &out) {
  // Manifest form ([settings] / [settings.field.x]) or sidecar ([page] / [field.x]).
  const bool inline_form = !doc.keys("settings").empty();
  const std::string page_sec = inline_form ? "settings" : "page";
  const std::string_view kPrefix = inline_form ? "settings.field." : "field.";
  if (inline_form || !doc.keys("page").empty()) {
    // fallthrough: a page section exists
  } else if (default_id.empty()) {
    return false;
  }
  SettingsPage page;
  page.id = doc.get_string_or(page_sec, "id", default_id);
  page.title = doc.get_string_or(page_sec, "title", page.id);
  page.category = doc.get_string_or(page_sec, "category", "Applications");
  page.description = doc.get_string_or(page_sec, "description", "");
  page.config_path =
      doc.get_string_or(page_sec, "config_path", default_config_path);
  page.reload_uri = doc.get_string_or(page_sec, "reload_uri", "");

  if (!is_valid_settings_id(page.id)) {
    return false;
  }
  if (page.category.empty()) {
    page.category = "Applications";
  }

  for (const auto &sec : doc.sections()) {
    if (sec.size() <= kPrefix.size() || !sec.starts_with(kPrefix)) {
      continue;
    }
    const std::string fid = sec.substr(kPrefix.size());
    SettingField f;
    f.id = fid;
    f.section = doc.get_string_or(sec, "section", "settings");
    f.key = doc.get_string_or(sec, "key", fid);
    f.label = doc.get_string_or(sec, "label", f.key);
    f.description = doc.get_string_or(sec, "description", "");
    f.kind = parse_kind(doc.get_string_or(sec, "type", "string"));
    f.default_value = doc.get_string_or(sec, "default", "");
    f.choices = doc.get_string_list(sec, "choices");
    f.min_val = doc.get_int_or(sec, "min", 0);
    f.max_val = doc.get_int_or(sec, "max", 100);
    f.step = std::max<std::int64_t>(1, doc.get_int_or(sec, "step", 1));
    if (f.max_val < f.min_val) {
      std::swap(f.min_val, f.max_val);
    }
    f.restart_required = doc.get_bool_or(sec, "restart", false);
    if (const auto cond = doc.get_string_or(sec, "show_if", ""); !cond.empty()) {
      if (const auto eq = cond.find('='); eq != std::string::npos) {
        auto trim_sv = [](std::string_view sv) {
          while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) sv.remove_prefix(1);
          while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) sv.remove_suffix(1);
          return std::string(sv);
        };
        f.show_if_key = trim_sv(std::string_view(cond).substr(0, eq));
        f.show_if_value = trim_sv(std::string_view(cond).substr(eq + 1));
      }
    }
    f.choice_labels = doc.get_string_list(sec, "labels");
    f.picker = doc.get_string_or(sec, "pick", "");
    if (f.choice_labels.size() != f.choices.size()) f.choice_labels.clear();
    if (!is_valid_settings_key(f.section) || !is_valid_settings_key(f.key)) {
      continue; // never write outside plain `[section] key = value`
    }

    if (f.kind == SettingFieldKind::Bool && f.default_value.empty()) {
      f.default_value = "false";
    } else if (f.kind == SettingFieldKind::Choice) {
      if (f.choices.empty() && !f.default_value.empty()) {
        f.choices.push_back(f.default_value);
      }
      if (f.default_value.empty() && !f.choices.empty()) {
        f.default_value = f.choices.front();
      }
    } else if (f.kind == SettingFieldKind::Int && f.default_value.empty()) {
      f.default_value = std::to_string(f.min_val);
    }

    page.fields.push_back(std::move(f));
  }

  if (page.fields.empty() && !doc.has(page_sec, "title") &&
      !doc.has(page_sec, "id")) {
    return false;
  }

  out = std::move(page);
  return true;
}

bool parse_settings_schema_text(std::string_view text,
                                std::string_view default_id,
                                std::string_view default_config_path,
                                SettingsPage &out) {
  ConfigDocument doc;
  if (!doc.parse(text)) {
    return false;
  }
  return parse_settings_schema(doc, default_id, default_config_path, out);
}

void SettingsRegistry::add_provider(
    std::unique_ptr<ISettingsProvider> provider) {
  if (provider) {
    m_Providers.push_back(std::move(provider));
  }
}

void SettingsRegistry::add_page(SettingsPage page) {
  if (!page.id.empty()) {
    m_StaticPages.push_back(std::move(page));
  }
}

void SettingsRegistry::clear() noexcept {
  m_StaticPages.clear();
  m_Providers.clear();
}

std::vector<SettingsPage> SettingsRegistry::all_pages() const {
  std::vector<SettingsPage> result;
  std::unordered_set<std::string> seen;

  auto append = [&](SettingsPage page) {
    if (page.id.empty()) {
      return;
    }
    if (seen.insert(page.id).second) {
      result.push_back(std::move(page));
    }
  };

  for (const auto &p : m_StaticPages) {
    append(p);
  }
  for (const auto &prov : m_Providers) {
    for (auto &p : prov->load_pages()) {
      append(std::move(p));
    }
  }
  return result;
}

std::optional<SettingsPage>
SettingsRegistry::find_page(std::string_view id) const {
  for (auto &p : all_pages()) {
    if (p.id == id) {
      return p;
    }
  }
  return std::nullopt;
}

} // namespace giraffa::config

namespace giraffa::config {
namespace {

bool contains_ci(std::string_view hay, std::string_view needle) {
  if (needle.size() > hay.size()) return false;
  for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i) {
    bool ok = true;
    for (std::size_t k = 0; k < needle.size(); ++k) {
      if (std::tolower(static_cast<unsigned char>(hay[i + k])) != needle[k]) {
        ok = false;
        break;
      }
    }
    if (ok) return true;
  }
  return false;
}

std::string join_path(std::string_view dir, std::string_view rest) {
  std::string out(dir.empty() ? std::string_view(".") : dir);
  if (out.back() != '/') out.push_back('/');
  out += rest;
  return out;
}

SettingField make_field(std::string section, std::string key, std::string label,
                        std::string description, SettingFieldKind kind,
                        std::string def, std::vector<std::string> choices = {},
                        bool restart = false) {
  SettingField f;
  f.id = section + "." + key;
  f.section = std::move(section);
  f.key = std::move(key);
  f.label = std::move(label);
  f.description = std::move(description);
  f.kind = kind;
  f.default_value = std::move(def);
  f.choices = std::move(choices);
  f.restart_required = restart;
  return f;
}

} // namespace

const std::vector<std::string_view> &settings_classes() {
  static const std::vector<std::string_view> k{
      kSettingsClassAppearance, kSettingsClassWindows, kSettingsClassInput,
      kSettingsClassApps, kSettingsClassSystem};
  return k;
}

std::string_view settings_class_of(std::string_view c) noexcept {
  if (contains_ci(c, "appear") || contains_ci(c, "theme") || contains_ci(c, "look") ||
      contains_ci(c, "wallpaper")) {
    return kSettingsClassAppearance;
  }
  if (contains_ci(c, "window") || contains_ci(c, "workspace") ||
      contains_ci(c, "desktop") || contains_ci(c, "multitask")) {
    return kSettingsClassWindows;
  }
  if (contains_ci(c, "input") || contains_ci(c, "keyboard") || contains_ci(c, "mouse") ||
      contains_ci(c, "pointer") || contains_ci(c, "touch")) {
    return kSettingsClassInput;
  }
  if (contains_ci(c, "system") || contains_ci(c, "session") || contains_ci(c, "privacy") ||
      contains_ci(c, "power") || contains_ci(c, "storage")) {
    return kSettingsClassSystem;
  }
  return kSettingsClassApps;
}

bool is_valid_settings_id(std::string_view id) noexcept {
  if (id.empty() || id.size() > 64 || id.front() == '.' ||
      id.find("..") != std::string_view::npos) {
    return false;
  }
  return std::all_of(id.begin(), id.end(), [](char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' ||
           ch == '_' || ch == '-';
  });
}

bool is_valid_settings_key(std::string_view key) noexcept {
  if (key.empty() || key.size() > 64) return false;
  return std::all_of(key.begin(), key.end(), [](char ch) {
    return std::isalnum(static_cast<unsigned char>(ch)) != 0 || ch == '.' ||
           ch == '_' || ch == '-';
  });
}

std::string settings_store_path(std::string_view state_dir, std::string_view page_id) {
  // "shell" / "shell.*" are the shell's own: an app page there could write
  // the overrides file (shell.conf) that the session layers over its config.
  if (!is_valid_settings_id(page_id) || page_id == "shell" || page_id.starts_with("shell.")) {
    return {};
  }
  return join_path(state_dir, "settings/" + std::string(page_id) + ".conf");
}

std::string shell_overrides_path(std::string_view state_dir) {
  return join_path(state_dir, "settings/shell.conf");
}

std::string app_settings_path(std::string_view app_id) {
  const char *env = std::getenv("GIRAFFA_STATE_DIR");
  return settings_store_path(env != nullptr && env[0] != '\0' ? env : ".giraffa_state",
                             app_id);
}

std::string field_value(const ConfigDocument &doc, const SettingField &f) {
  return doc.get_string_or(f.section, f.key, f.default_value);
}

bool set_field_value(ConfigDocument &doc, const SettingField &f, std::string_view value) {
  switch (f.kind) {
  case SettingFieldKind::Bool:
    if (value != "true" && value != "false") return false;
    doc.set_bool(f.section, f.key, value == "true");
    return true;
  case SettingFieldKind::Choice:
    if (std::find(f.choices.begin(), f.choices.end(), value) == f.choices.end()) {
      return false;
    }
    doc.set_string(f.section, f.key, value);
    return true;
  case SettingFieldKind::Int: {
    if (value.empty()) return false;
    std::int64_t v = 0;
    std::size_t i = 0;
    const bool neg = value.front() == '-';
    if (neg) i = 1;
    if (i == value.size()) return false;
    for (; i < value.size(); ++i) {
      if (value[i] < '0' || value[i] > '9' || v > 1'000'000'000) return false;
      v = v * 10 + (value[i] - '0');
    }
    doc.set_int(f.section, f.key, std::clamp(neg ? -v : v, f.min_val, f.max_val));
    return true;
  }
  case SettingFieldKind::String:
    if (value.size() > 2048 || value.find_first_of("\r\n\"") != std::string_view::npos) {
      return false;
    }
    doc.set_string(f.section, f.key, value);
    return true;
  case SettingFieldKind::Color:
    if (!value.empty() && !parse_color(value)) return false;
    doc.set_string(f.section, f.key, value.empty() ? std::string() : to_hex(*parse_color(value)));
    return true;
  case SettingFieldKind::List: {
    std::string joined;
    for (const auto &item : list_items(value)) {
      if (std::find(f.choices.begin(), f.choices.end(), item) == f.choices.end()) return false;
      joined += (joined.empty() ? "" : ",") + item;
    }
    if (joined.empty()) return false;
    doc.set_string(f.section, f.key, joined);
    return true;
  }
  }
  return false;
}

std::vector<std::string> list_items(std::string_view value) {
  std::vector<std::string> out;
  while (!value.empty()) {
    const auto comma = value.find(',');
    std::string_view item = value.substr(0, comma);
    value = comma == std::string_view::npos ? std::string_view{} : value.substr(comma + 1);
    while (item.starts_with(' ')) item.remove_prefix(1);
    while (item.ends_with(' ')) item.remove_suffix(1);
    if (!item.empty() && std::find(out.begin(), out.end(), item) == out.end()) out.emplace_back(item);
  }
  return out;
}

std::vector<SettingsPage> shell_settings_pages(const ShellChoices &offered) {
  const auto &themes = offered.themes;
  using K = SettingFieldKind;
  std::vector<SettingsPage> pages;

  SettingsPage look;
  look.id = "shell.appearance";
  look.title = "Appearance";
  look.category = std::string(kSettingsClassAppearance);
  look.description = "The theme of the desktop, and what you change about it.";
  SettingField theme = make_field("session", "theme", "Theme", "", K::Choice,
                                  themes.empty() ? "" : themes.front().id);
  for (const auto &t : themes) {
    theme.choices.push_back(t.id);
    theme.choice_labels.push_back(t.title);
    theme.choice_pictures.push_back({t.shell, t.surface, t.ink, t.accent});
  }
  look.fields.push_back(std::move(theme));
  const auto choice = [](const char *key, const char *label, const char *hint,
                         std::vector<std::string> values, std::vector<std::string> names) {
    SettingField f = make_field("appearance", key, label, hint, K::Choice, "theme", std::move(values));
    f.choice_labels = std::move(names);
    return f;
  };
  look.fields.push_back(choice("scheme", "Light or dark",
                               "For themes that have a partner. \"By the clock\" is dark in the evening.",
                               {"theme", "light", "dark", "auto"}, {"As the theme", "Light", "Dark", "By the clock"}));
  const auto hour = [&](const char *key, const char *label, const char *value) {
    SettingField f = make_field("appearance", key, label, "", K::Int, value);
    f.min_val = 0;
    f.max_val = 23;
    f.show_if_key = "scheme";
    f.show_if_value = "auto";
    return f;
  };
  look.fields.push_back(hour("dark_from", "Dark from (hour)", "20"));
  look.fields.push_back(hour("light_from", "Light from (hour)", "7"));
  look.fields.push_back(make_field("appearance", "accent", "Accent colour",
                                   "Buttons, marks and links. The first is the theme's own.", K::Color, "",
                                   {"#3D7BE0", "#2C9C8F", "#4E9F4A", "#C9942B", "#DB6B2C", "#D0495B", "#B4509E",
                                    "#7B61D1", "#6C7A89"}));
  SettingField size = make_field("appearance", "text_size", "Size of text",
                                 "In windows, in pixels. 0: the theme's.", K::Int, "0");
  size.min_val = 0;
  size.max_val = 18;
  look.fields.push_back(std::move(size));
  look.fields.push_back(choice("density", "Distances", "How close rows and buttons stand.",
                               {"theme", "compact", "normal", "roomy"}, {"As the theme", "Compact", "Normal", "Roomy"}));
  look.fields.push_back(choice("corners", "Corners", "", {"theme", "square", "soft", "round"},
                               {"As the theme", "Square", "Soft", "Round"}));
  look.fields.push_back(choice("header", "Title bar", "It can run into the window or stay a bar of its own.",
                               {"theme", "flow", "bar"}, {"As the theme", "Flows into the window", "A bar"}));
  look.fields.push_back(make_field("appearance", "transparency", "Transparency",
                                   "Of the themes made of glass.", K::Bool, "true"));
  pages.push_back(std::move(look));

  // Wallpaper: one source at a time; fields of other sources stay hidden.
  SettingsPage wp;
  wp.id = "shell.wallpaper";
  wp.title = "Wallpaper";
  wp.category = std::string(kSettingsClassAppearance);
  wp.description = "Where the desktop picture comes from. A wallpaper set on one "
                   "workspace by hand still wins there.";
  SettingField mode = make_field("wallpaper", "mode", "Source", "", K::Choice, "manual",
                                 {"manual", "file", "carousel", "url"});
  mode.choice_labels = {"By hand", "File", "Carousel", "Web address"};
  wp.fields.push_back(std::move(mode));
  auto when = [](SettingField f, const char *value) {
    f.show_if_key = "mode";
    f.show_if_value = value;
    return f;
  };
  SettingField wfile = make_field("wallpaper", "file", "Image file",
                                  "PNG, JPEG, WebP or SVG.", K::String, "");
  wfile.picker = "image/*";
  wp.fields.push_back(when(std::move(wfile), "file"));
  SettingField wdir = make_field("wallpaper", "carousel_dir", "Folder",
                                 "Every image in this folder takes a turn.", K::String, "");
  wdir.picker = "folder";
  wp.fields.push_back(when(std::move(wdir), "carousel"));
  SettingField every = make_field("wallpaper", "interval_min", "Change every (minutes)", "",
                                  K::Int, "15");
  every.min_val = 1;
  every.max_val = 1440;
  every.step = 5;
  wp.fields.push_back(when(std::move(every), "carousel"));
  wp.fields.push_back(when(make_field("wallpaper", "shuffle", "Random order", "", K::Bool,
                                      "false"),
                           "carousel"));
  wp.fields.push_back(when(make_field("wallpaper", "url", "Address",
                                      "http(s) link to an image; it is downloaded and kept "
                                      "for offline use.",
                                      K::String, ""),
                           "url"));
  SettingField refresh = make_field("wallpaper", "url_refresh_hours", "Download again every (hours)",
                                    "0 downloads it once.", K::Int, "0");
  refresh.min_val = 0;
  refresh.max_val = 168;
  wp.fields.push_back(when(std::move(refresh), "url"));
  SettingField fit = make_field("session", "wallpaper_fit", "Fit",
                                "How the picture fills the screen.", K::Choice, "cover",
                                {"cover", "contain", "stretch"});
  fit.choice_labels = {"Fill", "Fit", "Stretch"};
  wp.fields.push_back(std::move(fit));
  pages.push_back(std::move(wp));

  SettingsPage win;
  win.id = "shell.windows";
  win.title = "Windows";
  win.category = std::string(kSettingsClassWindows);
  win.description = "Window frames, grouping and maximized windows.";
  win.fields.push_back(make_field("window.chrome", "buttons_position", "Title bar buttons",
                                  "Side of the title bar with close / minimize / maximize.",
                                  K::Choice, "left", {"left", "right"}));
  win.fields.push_back(make_field("window.chrome", "grouping_policy", "Automatic grouping",
                                  "Tabs are made by hand: drop a window's row on another "
                                  "one, or Shift+drag the window. This can also make "
                                  "them automatically.",
                                  K::Choice, "none", {"none", "same_app", "all"}));
  win.fields.push_back(make_field("window.chrome", "focus_accent_active_only",
                                  "Accent only the active window",
                                  "Inactive windows get a neutral title bar.", K::Bool,
                                  "true"));
  SettingField layout = make_field("panel", "layout", "Panel",
                                   "One column over the whole height, or a top bar "
                                   "joined with a side panel.",
                                   K::Choice, "column", {"column", "corner"});
  layout.choice_labels = {"One column", "Top bar and side panel"};
  win.fields.push_back(std::move(layout));
  auto with = [](SettingField f, const char *value) {
    f.show_if_key = "layout";
    f.show_if_value = value;
    return f;
  };
  SettingField side = make_field("panel", "side", "Side of the column", "", K::Choice,
                                 "left", {"left", "right"});
  side.choice_labels = {"Left", "Right"};
  win.fields.push_back(with(std::move(side), "column"));
  win.fields.push_back(with(make_field("panel", "merge_maximized_header",
                                       "Merge maximized title bar into the top panel", "",
                                       K::Bool, "true"),
                            "corner"));
  win.fields.push_back(with(make_field("panel", "merged_header_align",
                                       "Merged title alignment", "", K::Choice, "left",
                                       {"left", "center"}),
                            "corner"));
  win.fields.push_back(with(make_field("panel", "auto_collapse_widgets_on_max",
                                       "Collapse the side panel for maximized windows",
                                       "", K::Bool, "true"),
                            "corner"));
  pages.push_back(std::move(win));

  SettingsPage kb;
  kb.id = "shell.keyboard";
  kb.title = "Keyboard";
  kb.category = std::string(kSettingsClassInput);
  kb.description = "Layouts, and how keys behave.";
  SettingField layouts = make_field("keyboard", "layouts", "Layouts",
                                    "In the order the switch goes through them. The first one is there when the "
                                    "desktop starts, and shortcuts are read in the first Latin one.",
                                    K::List, "us");
  for (const auto &[id, name] : offered.layouts) {
    layouts.choices.push_back(id);
    layouts.choice_labels.push_back(name);
  }
  kb.fields.push_back(std::move(layouts));
  SettingField next = make_field("keyboard", "switch", "Next layout",
                                 "Two keys together count when you let go of them, so shortcuts with them still work.",
                                 K::Choice, "alt_shift", {"alt_shift", "ctrl_shift", "super_space", "caps", "none"});
  next.choice_labels = {"Alt + Shift", "Ctrl + Shift", "Super + Space", "Caps Lock", "Only the panel"};
  kb.fields.push_back(std::move(next));
  kb.fields.push_back(make_field("keyboard", "per_window", "A layout for each window",
                                 "A window comes back with the layout you left it with.", K::Bool, "false"));
  SettingField delay = make_field("keyboard", "repeat_delay", "Repeat a held key after, ms",
                                  "0: a held key does not repeat.", K::Int, "600");
  delay.min_val = 0;
  delay.max_val = 2000;
  delay.step = 100;
  kb.fields.push_back(std::move(delay));
  SettingField rate = make_field("keyboard", "repeat_rate", "Then times a second", "", K::Int, "25");
  rate.min_val = 1;
  rate.max_val = 60;
  rate.step = 5;
  kb.fields.push_back(std::move(rate));
  pages.push_back(std::move(kb));

  SettingsPage sys;
  sys.id = "shell.session";
  sys.title = "Session & Files";
  sys.category = std::string(kSettingsClassSystem);
  sys.description = "What the session keeps and how files are deleted.";
  sys.fields.push_back(make_field("session", "live_desktop_memory", "Remember open windows",
                                  "Restore windows of a workspace when you return to it.",
                                  K::Bool, "true", {}, true));
  sys.fields.push_back(make_field("fs.trash", "policy", "Trash method",
                                  "How deleted files are tracked.", K::Choice, "suffix",
                                  {"suffix", "xattr", "vault"}, true));
  SettingField passes = make_field("fs.trash", "shredder_passes", "Shredder passes",
                                   "Overwrites before a file is destroyed for good.",
                                   K::Int, "3", {}, true);
  passes.min_val = 1;
  passes.max_val = 7;
  sys.fields.push_back(std::move(passes));
  pages.push_back(std::move(sys));
  return pages;
}

} // namespace giraffa::config
