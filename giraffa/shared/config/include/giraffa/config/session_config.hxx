#pragma once

#include <giraffa/config/config_document.hxx>
#include <giraffa/config/theme_look.hxx>

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace giraffa::config {

/// Declarative board definition loaded from `session.conf` (`[board.<id>]`).
/// System boards set `locked = true` so users cannot delete OS service boards.
struct BoardConfig {
  std::string id;
  std::string name;
  bool locked = false;
  std::string accent_color;
  std::string wallpaper; // Optional per-workspace wallpaper path override
  std::vector<std::string> services; // OS service ids when locked == true
};

/// Declarative per-app header color pair loaded from `theme.conf` or `session.conf`.
struct AppHeaderColors {
  std::string primary_bg;
  std::string primary_fg;
  std::string slash_bg;
  std::string secondary_bg;
  std::string secondary_fg;
};

/// Data-driven theme token pack loaded from `themes/<name>/theme.conf`.
/// What everything is drawn with: a theme with nothing missing, made by
/// resolve_theme (theme_engine.hxx). Colours are "#RRGGBB".
struct ThemeTokens {
  std::string name;  ///< its directory
  std::string title; ///< for people
  bool dark = true;

  std::string shell_bg;
  std::string canvas_bg;
  std::string card_bg;
  std::string surface_low_bg;
  std::string fg;
  std::string muted_fg;
  std::string border;
  std::string accent;
  std::string btn_minimize_bg;
  std::string btn_minimize_fg;
  std::string btn_maximize_bg;
  std::string btn_maximize_fg;
  std::string btn_close_bg;
  std::string btn_close_fg;

  /// Inside a window: the page, what is sunk into it, what lies on it, and the
  /// same under the pointer and pressed; hairlines.
  std::string surface, surface_sunk, surface_elevated, surface_hover, surface_active;
  std::string line, line_strong;
  /// Good, careful, bad and neutral news: a field and a readable ink.
  std::string ok, ok_text, warn, warn_text, danger, danger_text, info, info_text;

  std::uint32_t inner_corner_radius = 24;
  std::uint32_t default_header_height = 30;
  std::uint32_t window_radius = 8;
  std::uint32_t card_radius = 7, control_radius = 6, badge_radius = 5;

  std::string buttons_style = "flat"; ///< flat | aqua | dots
  bool glossy_chrome = false;
  /// bar: the title bar is a strip of its own; flow: it runs into the window.
  std::string header_style = "bar";

  std::uint32_t text_size = 12; ///< px, of plain text in windows
  std::string font_sans = "Roboto, sans-serif";
  std::string font_mono = "monospace, Roboto, sans-serif";
  std::uint32_t density = 100; ///< percent of the usual distances

  /// Of a window: px, px, percent. An inactive one has half of it.
  std::uint32_t shadow_blur = 20, shadow_drop = 6, shadow_strength = 36;

  /// Glass: tints (#RRGGBBAA) through which the wallpaper shows, and the
  /// gradient that stands in for a missing wallpaper. The plain colours above
  /// stay the fallback. Empty: the theme is opaque.
  std::string glass_shell, glass_sheet, glass_pop;
  std::array<std::string, 4> glass_wall;

  AppHeaderColors default_app_colors;
  std::unordered_map<std::string, AppHeaderColors> app_colors;
  /// Colours of the apps the theme does not name, one for each by its id.
  std::vector<AppHeaderColors> role_palette;

  [[nodiscard]] const AppHeaderColors &
  colors_for_app(std::string_view app_id) const noexcept;
};

/// [keyboard] of the session.
struct KeyboardConfig {
  std::string layouts = "us";          // ids of nomad/keymap.h with commas, the first at login
  std::string switch_by = "alt_shift"; // alt_shift, ctrl_shift, super_space, caps, none
  bool per_window = false;             // each window keeps the layout it was left with
  int repeat_delay_ms = 600;           // until a held key repeats; 0: it does not
  int repeat_rate = 25;                // then so many a second
  bool operator==(const KeyboardConfig &) const = default;
};

/// Fully data-driven GiraffaOS desktop session configuration (`session.conf`).
struct SessionConfig {
  // [paths]
  std::string themes_dir;
  std::string font_path;
  std::string trash_vault_dir;
  std::string launch_memory_path;
  std::string projects_dir;
  /// Trusted `.giraffa-app` manifest directory (empty = build/install default).
  std::string apps_dir;

  // [session]
  std::string theme;
  ThemeLook look; ///< what the user changed about it, `[appearance]`
  std::string locale;
  std::string wallpaper;               // Default wallpaper path (empty = solid canvas)
  std::string wallpaper_fit = "cover"; // cover | contain | stretch
  bool live_desktop_memory = true;
  std::vector<BoardConfig> boards;

  // [wallpaper] Where the desktop-wide wallpaper comes from (Settings app).
  //   manual   - set by hand: drop on the desktop, "Set as Wallpaper", panel button
  //   file     - one image file (`file`)
  //   carousel - images from `carousel_dir` and/or `carousel_files`, changed
  //              every `interval_min` minutes, optionally shuffled
  //   url      - an image downloaded from `url` (http/https), cached, and
  //              re-downloaded every `url_refresh_hours` (0 = once)
  // Per-workspace wallpapers set by hand still win on their workspace.
  std::string wallpaper_mode = "manual";
  std::string wallpaper_file;
  std::string wallpaper_carousel_dir;
  std::vector<std::string> wallpaper_carousel_files;
  std::uint32_t wallpaper_interval_min = 15;
  bool wallpaper_shuffle = false;
  std::string wallpaper_url;
  std::uint32_t wallpaper_url_refresh_hours = 0;

  // [panel]
  /// "column": one panel over the whole height of `panel_side`; windows reach
  /// the top of the screen and keep their own title bars, maximized ones too.
  /// "corner": the older `┐`, a top bar joined with a panel on the right.
  std::string panel_layout = "column";
  std::string panel_side = "left"; // left | right (column only)
  [[nodiscard]] bool column_panel() const noexcept {
    return panel_layout != "corner";
  }
  [[nodiscard]] bool panel_on_left() const noexcept {
    return column_panel() && panel_side != "right";
  }
  std::uint32_t panel_top_height = 40;
  std::uint32_t panel_right_width = 236;
  std::uint32_t panel_inner_corner_radius = 24;
  bool panel_right_collapsed = true;
  /// The collapsed side panel is exactly as thick as the top bar: the two read
  /// as one frame, so there is deliberately no separate setting for it.
  [[nodiscard]] std::uint32_t panel_right_collapsed_width() const noexcept {
    return panel_top_height;
  }
  bool merge_maximized_header = true;
  /// There is no top bar to merge into next to a column.
  [[nodiscard]] bool merges_maximized_header() const noexcept {
    return merge_maximized_header && !column_panel();
  }
  std::string merged_header_align = "left"; // left | center
  bool auto_collapse_widgets_on_max = true;
  /// The column names the windows, so it stays as wide as the user left it.
  [[nodiscard]] bool collapses_panel_on_max() const noexcept {
    return auto_collapse_widgets_on_max && !column_panel();
  }
  std::vector<std::string> panel_widgets;

  // [window.chrome]
  std::uint32_t window_header_height = 0; ///< px, 0: as high as the theme says
  bool focus_accent_active_only = true;
  std::string window_buttons_position = "left"; // left | right
  std::string window_grouping_policy = "none";   // all | same_app | none

  // [keyboard]
  KeyboardConfig keyboard;

  // [fs.trash]
  std::string trash_policy; // suffix | xattr | vault
  std::uint32_t shredder_hold_ms = 450;
  std::uint32_t shredder_passes = 3;

  [[nodiscard]] static SessionConfig from_document(const ConfigDocument &doc);
  [[nodiscard]] ConfigDocument to_document() const;

  [[nodiscard]] static bool load_file(std::string_view path,
                                      SessionConfig &out);
  bool save(std::string_view path) const;
  /// Loads `path`, then layers `overrides_path` (written by the Settings app)
  /// over it when that file exists, taking only the keys the Settings app
  /// offers (config::shell_settings_pages). The base file is never rewritten.
  [[nodiscard]] static bool load_layered(std::string_view path,
                                         std::string_view overrides_path,
                                         SessionConfig &out);
};

} // namespace giraffa::config
