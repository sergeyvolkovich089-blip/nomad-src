#include <giraffa/config/session_config.hxx>
#include <giraffa/config/settings_registry.hxx>

#include <algorithm>

namespace giraffa::config {

namespace {

AppHeaderColors parse_app_colors(const ConfigDocument &doc,
                                 std::string_view sec,
                                 const AppHeaderColors &fallback) {
  AppHeaderColors c = fallback;
  c.primary_bg = doc.get_string_or(sec, "primary_bg", c.primary_bg);
  c.primary_fg = doc.get_string_or(sec, "primary_fg", c.primary_fg);
  c.slash_bg = doc.get_string_or(sec, "slash_bg", c.slash_bg);
  c.secondary_bg = doc.get_string_or(sec, "secondary_bg", c.secondary_bg);
  c.secondary_fg = doc.get_string_or(sec, "secondary_fg", c.secondary_fg);
  return c;
}

} // namespace

const AppHeaderColors &
ThemeTokens::colors_for_app(std::string_view app_id) const noexcept {
  if (!app_id.empty()) {
    if (auto it = app_colors.find(std::string(app_id)); it != app_colors.end()) {
      return it->second;
    }
    if (!role_palette.empty()) {
      std::uint64_t h = 14695981039346656037ULL;
      for (unsigned char c : app_id) {
        h ^= c;
        h *= 1099511628211ULL;
      }
      return role_palette[static_cast<std::size_t>(h % role_palette.size())];
    }
  }
  return default_app_colors;
}

ThemeTokens ThemeTokens::from_document(const ConfigDocument &doc) {
  ThemeTokens t;
  t.name = doc.get_string_or("theme", "name", "");
  t.shell_bg = doc.get_string_or("colors", "shell_bg", "");
  t.canvas_bg = doc.get_string_or("colors", "canvas_bg", "");
  t.card_bg = doc.get_string_or("colors", "card_bg", "");
  t.surface_low_bg = doc.get_string_or("colors", "surface_low_bg", t.card_bg);
  t.fg = doc.get_string_or("colors", "fg", "");
  t.muted_fg = doc.get_string_or("colors", "muted_fg", "");
  t.border = doc.get_string_or("colors", "border", "");
  t.accent = doc.get_string_or("colors", "accent", "");
  t.btn_minimize_bg = doc.get_string_or("colors", "btn_minimize_bg", "");
  t.btn_minimize_fg = doc.get_string_or("colors", "btn_minimize_fg", "");
  t.btn_maximize_bg = doc.get_string_or("colors", "btn_maximize_bg", "");
  t.btn_maximize_fg = doc.get_string_or("colors", "btn_maximize_fg", "");
  t.btn_close_bg = doc.get_string_or("colors", "btn_close_bg", "");
  t.btn_close_fg = doc.get_string_or("colors", "btn_close_fg", "");
  t.inner_corner_radius = static_cast<std::uint32_t>(std::clamp<std::int64_t>(
      doc.get_int_or("metrics", "inner_corner_radius", 24), 0, 48));
  t.default_header_height = static_cast<std::uint32_t>(std::clamp<std::int64_t>(
      doc.get_int_or("metrics", "header_height", 30), 22, 56));
  t.window_radius = static_cast<std::uint32_t>(std::clamp<std::int64_t>(
      doc.get_int_or("metrics", "window_radius", 12), 0, 24));
  t.buttons_style = doc.get_string_or("style", "buttons_style", "flat");
  if (t.buttons_style != "flat" && t.buttons_style != "aqua" &&
      t.buttons_style != "dots") {
    t.buttons_style = "flat";
  }
  t.glossy_chrome = doc.get_bool_or("style", "glossy_chrome", false);

  t.glass_shell = doc.get_string_or("glass", "shell", "");
  t.glass_sheet = doc.get_string_or("glass", "sheet", t.glass_shell);
  t.glass_pop = doc.get_string_or("glass", "pop", t.glass_sheet);
  for (std::size_t i = 0; i < t.glass_wall.size(); ++i) {
    t.glass_wall[i] =
        doc.get_string_or("glass", "wall" + std::to_string(i + 1), t.canvas_bg);
  }

  t.default_app_colors = parse_app_colors(doc, "app.default", {});
  for (const auto &sec : doc.sections()) {
    if (sec.starts_with("app.") && sec != "app.default" && sec.size() > 4) {
      const std::string app_id = sec.substr(4);
      t.app_colors[app_id] = parse_app_colors(doc, sec, t.default_app_colors);
    } else if (sec.starts_with("role.") && sec.size() > 5) {
      t.role_palette.push_back(parse_app_colors(doc, sec, t.default_app_colors));
    }
  }
  return t;
}

bool ThemeTokens::load_file(std::string_view path, ThemeTokens &out) {
  ConfigDocument doc;
  if (!doc.load_file(path)) {
    return false;
  }
  out = from_document(doc);
  return !out.shell_bg.empty() && !out.card_bg.empty();
}

SessionConfig SessionConfig::from_document(const ConfigDocument &doc) {
  SessionConfig cfg;

  cfg.themes_dir = doc.get_string_or("paths", "themes_dir", "");
  cfg.font_path = doc.get_string_or("paths", "font_path", "");
  cfg.trash_vault_dir = doc.get_string_or("paths", "trash_vault_dir", "");
  cfg.launch_memory_path = doc.get_string_or("paths", "launch_memory_path", "");
  cfg.projects_dir = doc.get_string_or("paths", "projects_dir", "");
  cfg.apps_dir = doc.get_string_or("paths", "apps_dir", "");

  cfg.theme = doc.get_string_or("session", "theme", "");
  cfg.locale = doc.get_string_or("session", "locale", "en-US");
  cfg.wallpaper = doc.get_string_or("session", "wallpaper", "");
  cfg.wallpaper_fit = doc.get_string_or("session", "wallpaper_fit", "cover");
  if (cfg.wallpaper_fit != "cover" && cfg.wallpaper_fit != "contain" &&
      cfg.wallpaper_fit != "stretch") {
    cfg.wallpaper_fit = "cover";
  }
  cfg.wallpaper_mode = doc.get_string_or("wallpaper", "mode", "manual");
  if (cfg.wallpaper_mode != "manual" && cfg.wallpaper_mode != "file" &&
      cfg.wallpaper_mode != "carousel" && cfg.wallpaper_mode != "url") {
    cfg.wallpaper_mode = "manual";
  }
  cfg.wallpaper_file = doc.get_string_or("wallpaper", "file", "");
  cfg.wallpaper_carousel_dir = doc.get_string_or("wallpaper", "carousel_dir", "");
  cfg.wallpaper_carousel_files = doc.get_string_list("wallpaper", "carousel_files");
  cfg.wallpaper_interval_min = static_cast<std::uint32_t>(
      std::clamp<std::int64_t>(doc.get_int_or("wallpaper", "interval_min", 15), 1, 1440));
  cfg.wallpaper_shuffle = doc.get_bool_or("wallpaper", "shuffle", false);
  cfg.wallpaper_url = doc.get_string_or("wallpaper", "url", "");
  cfg.wallpaper_url_refresh_hours = static_cast<std::uint32_t>(
      std::clamp<std::int64_t>(doc.get_int_or("wallpaper", "url_refresh_hours", 0), 0, 168));
  cfg.live_desktop_memory =
      doc.get_bool_or("session", "live_desktop_memory", true);

  // Load ordered board definitions (`[board.<id>]`)
  for (const auto &sec : doc.sections()) {
    if (sec.starts_with("board.") && sec.size() > 6) {
      BoardConfig b;
      b.id = sec.substr(6);
      b.name = doc.get_string_or(sec, "name", b.id);
      b.locked = doc.get_bool_or(sec, "locked", false);
      b.accent_color = doc.get_string_or(sec, "accent", "");
      b.wallpaper = doc.get_string_or(sec, "wallpaper", "");
      b.services = doc.get_string_list(sec, "services");
      cfg.boards.push_back(std::move(b));
    }
  }

  cfg.panel_layout = doc.get_string_or("panel", "layout", "column");
  if (cfg.panel_layout != "corner") {
    cfg.panel_layout = "column";
  }
  cfg.panel_side = doc.get_string_or("panel", "side", "left");
  if (cfg.panel_side != "right") {
    cfg.panel_side = "left";
  }
  cfg.panel_top_height = static_cast<std::uint32_t>(std::clamp<std::int64_t>(
      doc.get_int_or("panel", "top_height", 40), 26, 64));
  cfg.panel_right_width = static_cast<std::uint32_t>(std::clamp<std::int64_t>(
      doc.get_int_or("panel", "right_width", 236), 140, 420));
  cfg.panel_inner_corner_radius =
      static_cast<std::uint32_t>(std::clamp<std::int64_t>(
          doc.get_int_or("panel", "inner_corner_radius", 24), 0, 48));
  cfg.panel_right_collapsed =
      doc.get_bool_or("panel", "right_collapsed", true);
  cfg.merge_maximized_header =
      doc.get_bool_or("panel", "merge_maximized_header", true);
  cfg.merged_header_align =
      doc.get_string_or("panel", "merged_header_align", "left");
  if (cfg.merged_header_align != "left" &&
      cfg.merged_header_align != "center") {
    cfg.merged_header_align = "left";
  }
  cfg.auto_collapse_widgets_on_max =
      doc.get_bool_or("panel", "auto_collapse_widgets_on_max", true);
  cfg.panel_widgets = doc.get_string_list("panel", "widgets");

  cfg.window_header_height =
      static_cast<std::uint32_t>(std::clamp<std::int64_t>(
          doc.get_int_or("window.chrome", "header_height", 30), 22, 56));
  cfg.focus_accent_active_only =
      doc.get_bool_or("window.chrome", "focus_accent_active_only", true);
  cfg.window_buttons_position =
      doc.get_string_or("window.chrome", "buttons_position", "left");
  if (cfg.window_buttons_position != "left" &&
      cfg.window_buttons_position != "right") {
    cfg.window_buttons_position = "left";
  }
  cfg.window_grouping_policy =
      doc.get_string_or("window.chrome", "grouping_policy", "none");

  cfg.keyboard_layout = doc.get_string_or("keyboard", "layout", "");
  cfg.keyboard_variant = doc.get_string_or("keyboard", "variant", "");
  cfg.keyboard_options = doc.get_string_or("keyboard", "options", "");

  cfg.trash_policy = doc.get_string_or("fs.trash", "policy", "suffix");
  cfg.shredder_hold_ms = static_cast<std::uint32_t>(std::clamp<std::int64_t>(
      doc.get_int_or("fs.trash", "shredder_hold_ms", 450), 0, 3000));
  cfg.shredder_passes = static_cast<std::uint32_t>(std::clamp<std::int64_t>(
      doc.get_int_or("fs.trash", "shredder_passes", 3), 1, 7));

  return cfg;
}

ConfigDocument SessionConfig::to_document() const {
  ConfigDocument doc;
  doc.set_string("paths", "themes_dir", themes_dir);
  doc.set_string("paths", "font_path", font_path);
  doc.set_string("paths", "trash_vault_dir", trash_vault_dir);
  doc.set_string("paths", "launch_memory_path", launch_memory_path);
  doc.set_string("paths", "projects_dir", projects_dir);
  if (!apps_dir.empty()) {
    doc.set_string("paths", "apps_dir", apps_dir);
  }

  doc.set_string("session", "theme", theme);
  doc.set_string("session", "locale", locale);
  if (!wallpaper.empty()) {
    doc.set_string("session", "wallpaper", wallpaper);
  }
  doc.set_string("session", "wallpaper_fit", wallpaper_fit);
  doc.set_string("wallpaper", "mode", wallpaper_mode);
  if (!wallpaper_file.empty()) doc.set_string("wallpaper", "file", wallpaper_file);
  if (!wallpaper_carousel_dir.empty()) {
    doc.set_string("wallpaper", "carousel_dir", wallpaper_carousel_dir);
  }
  if (!wallpaper_carousel_files.empty()) {
    doc.set_string_list("wallpaper", "carousel_files", wallpaper_carousel_files);
  }
  doc.set_int("wallpaper", "interval_min", wallpaper_interval_min);
  doc.set_bool("wallpaper", "shuffle", wallpaper_shuffle);
  if (!wallpaper_url.empty()) doc.set_string("wallpaper", "url", wallpaper_url);
  doc.set_int("wallpaper", "url_refresh_hours", wallpaper_url_refresh_hours);
  doc.set_bool("session", "live_desktop_memory", live_desktop_memory);

  for (const auto &b : boards) {
    const std::string sec = "board." + b.id;
    doc.set_string(sec, "name", b.name);
    doc.set_bool(sec, "locked", b.locked);
    if (!b.accent_color.empty()) {
      doc.set_string(sec, "accent", b.accent_color);
    }
    if (!b.wallpaper.empty()) {
      doc.set_string(sec, "wallpaper", b.wallpaper);
    }
    if (!b.services.empty()) {
      doc.set_string_list(sec, "services", b.services);
    }
  }

  doc.set_string("panel", "layout", panel_layout);
  doc.set_string("panel", "side", panel_side);
  doc.set_int("panel", "top_height", panel_top_height);
  doc.set_int("panel", "right_width", panel_right_width);
  doc.set_int("panel", "inner_corner_radius", panel_inner_corner_radius);
  doc.set_bool("panel", "right_collapsed", panel_right_collapsed);
  doc.set_bool("panel", "merge_maximized_header", merge_maximized_header);
  doc.set_string("panel", "merged_header_align", merged_header_align);
  doc.set_bool("panel", "auto_collapse_widgets_on_max",
               auto_collapse_widgets_on_max);
  doc.set_string_list("panel", "widgets", panel_widgets);

  doc.set_int("window.chrome", "header_height", window_header_height);
  doc.set_bool("window.chrome", "focus_accent_active_only",
               focus_accent_active_only);
  doc.set_string("window.chrome", "buttons_position", window_buttons_position);
  doc.set_string("window.chrome", "grouping_policy", window_grouping_policy);
  if (!keyboard_layout.empty()) doc.set_string("keyboard", "layout", keyboard_layout);
  if (!keyboard_variant.empty()) doc.set_string("keyboard", "variant", keyboard_variant);
  if (!keyboard_options.empty()) doc.set_string("keyboard", "options", keyboard_options);

  doc.set_string("fs.trash", "policy", trash_policy);
  doc.set_int("fs.trash", "shredder_hold_ms", shredder_hold_ms);
  doc.set_int("fs.trash", "shredder_passes", shredder_passes);
  return doc;
}

bool SessionConfig::load_file(std::string_view path, SessionConfig &out) {
  ConfigDocument doc;
  if (path.empty() || !doc.load_file(path)) {
    return false;
  }
  out = from_document(doc);
  return true;
}

bool SessionConfig::load_layered(std::string_view path, std::string_view overrides_path,
                                 SessionConfig &out) {
  ConfigDocument doc;
  if (path.empty() || !doc.load_file(path)) {
    return false;
  }
  if (!overrides_path.empty()) {
    ConfigDocument over;
    if (over.load_file(overrides_path)) {
      // Only keys the Settings app offers (shell_settings_pages): a stray or
      // tampered file cannot redirect [paths] or anything else.
      ConfigDocument allowed;
      for (const auto &page : shell_settings_pages({})) {
        for (const auto &f : page.fields) {
          if (const auto v = over.get_string(f.section, f.key)) {
            allowed.set_string(f.section, f.key, *v);
          }
        }
      }
      doc.merge_from(allowed);
    }
  }
  out = from_document(doc);
  return true;
}

bool SessionConfig::save(std::string_view path) const {
  return to_document().save_file(path);
}

} // namespace giraffa::config
