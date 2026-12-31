#include <giraffa/config/session_config.hxx>
#include <giraffa/config/settings_registry.hxx>

#include <algorithm>

namespace giraffa::config {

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

SessionConfig SessionConfig::from_document(const ConfigDocument &doc) {
  SessionConfig cfg;

  cfg.themes_dir = doc.get_string_or("paths", "themes_dir", "");
  cfg.font_path = doc.get_string_or("paths", "font_path", "");
  cfg.trash_vault_dir = doc.get_string_or("paths", "trash_vault_dir", "");
  cfg.launch_memory_path = doc.get_string_or("paths", "launch_memory_path", "");
  cfg.projects_dir = doc.get_string_or("paths", "projects_dir", "");
  cfg.apps_dir = doc.get_string_or("paths", "apps_dir", "");

  cfg.theme = doc.get_string_or("session", "theme", "");
  cfg.look = ThemeLook::from_document(doc);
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

  if (const auto h = doc.get_int_or("window.chrome", "header_height", 0); h > 0) {
    cfg.window_header_height = static_cast<std::uint32_t>(std::clamp<std::int64_t>(h, 22, 56));
  }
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

  auto &kb = cfg.keyboard;
  kb.layouts = doc.get_string_or("keyboard", "layouts", doc.get_string_or("keyboard", "layout", kb.layouts));
  if (kb.layouts.empty()) kb.layouts = "us";
  kb.switch_by = doc.get_string_or("keyboard", "switch", kb.switch_by);
  kb.per_window = doc.get_bool_or("keyboard", "per_window", kb.per_window);
  kb.repeat_delay_ms = static_cast<int>(std::clamp<std::int64_t>(doc.get_int_or("keyboard", "repeat_delay", kb.repeat_delay_ms), 0, 2000));
  kb.repeat_rate = static_cast<int>(std::clamp<std::int64_t>(doc.get_int_or("keyboard", "repeat_rate", kb.repeat_rate), 1, 60));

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
  look.to_document(doc);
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
  doc.set_string("keyboard", "layouts", keyboard.layouts);
  doc.set_string("keyboard", "switch", keyboard.switch_by);
  doc.set_bool("keyboard", "per_window", keyboard.per_window);
  doc.set_int("keyboard", "repeat_delay", keyboard.repeat_delay_ms);
  doc.set_int("keyboard", "repeat_rate", keyboard.repeat_rate);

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
