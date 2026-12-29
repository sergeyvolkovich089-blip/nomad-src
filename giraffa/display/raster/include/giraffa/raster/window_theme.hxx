#pragma once

#include <giraffa/config/theme_pack.hxx>
#include <giraffa/objects/presentations.hxx>
#include <giraffa/raster/canvas.hxx>
#include <giraffa/raster/document_surface.hxx>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace giraffa::raster {

/// Which side of the titlebar hosts the window control buttons (close/min/max).
enum class WindowButtonsPosition : std::uint8_t {
  Left = 0,
  Right = 1,
};

/// Single tab entry displayed in a window's titlebar when multiple windows are
/// grouped together (Haiku Stack & Tile style).
struct WindowTabInfo {
  std::uint64_t surface_id = 0;
  std::string title;
  std::string app_id;
  bool active = false;
  std::optional<config::AppHeaderColors> color_override;
};

/// Quiet tabs: only the active tab spells out its title, the others are an icon
/// on their app's colour. Two tabs of one app look the same that way, so those
/// keep their titles. `Tabs` elements need `active` and `app_id`.
template <class Tabs>
[[nodiscard]] bool tab_shows_title(const Tabs &tabs, std::size_t i) {
  if (tabs.size() < 2 || tabs[i].active) return true;
  std::size_t same = 0;
  for (const auto &t : tabs) {
    if (t.app_id == tabs[i].app_id) ++same;
  }
  return same > 1;
}

/// Visual/WM state flags exposed as CSS classes on `#wm-window` in HTML+CSS themes.
struct WindowFrameState {
  std::string_view title;
  std::string_view app_id;
  bool focused = true;
  bool maximized = false;
  bool is_wayland_client = false;
  std::optional<config::AppHeaderColors> color_override;
  /// When non-empty, renders these per-app colored tabs in the titlebar.
  std::span<const WindowTabInfo> tabs;
  /// The content is a document: with a flowing title bar the window's own
  /// ground is seen under it.
  bool document = false;
};

/// Resolved geometry computed by laying out the full-window HTML+CSS theme.
/// Any ISurfaceContent (Wayland wl_surface, Giraffa Mode 1, or Mode 2) is clipped
/// and composited directly inside `client_viewport`.
struct ChromeLayout {
  RectF client_viewport;
  Radii client_radius;
};

enum class ChromeLayoutKind : std::uint8_t {
  TopBar = 0,  // horizontal titlebar above the client viewport
  SideBar = 1, // vertical titlebar on the left
};

/// Theme of the WM-drawn window frame (DecorationMode::Themed). The frame is
/// drawn natively (see WindowChrome); a theme only supplies tokens/metrics:
/// colors (per-app header pairs), titlebar height, corner radius and layout kind.
/// `app_tokens_css` is the only CSS left: tokens injected into Mode 2 app documents.
struct WindowTheme {
  std::uint32_t titlebar_height = 36;
  Radii client_clip_radius{0.0f, 0.0f, 6.0f, 6.0f};
  float frame_radius = 6.0f;
  float sidebar_width = 120.0f;
  ChromeLayoutKind layout = ChromeLayoutKind::TopBar;
  /// Placement of close/minimize/maximize buttons (`Left` = very front of titlebar).
  WindowButtonsPosition buttons_position = WindowButtonsPosition::Left;
  /// When true, unfocused windows drop their colored Neo-Haiku tab fill to a
  /// quiet neutral tone with only a subtle accent bar.
  bool focus_accent_active_only = true;

  /// The title bar and the content are one surface (`header = "flow"`).
  [[nodiscard]] bool flows() const noexcept {
    return layout == ChromeLayoutKind::TopBar && tokens.header_style == "flow";
  }

  /// Colors / per-app header pairs (empty fields fall back to the dark palette).
  config::ThemeTokens tokens;
  /// Shared CSS custom properties / theme tokens + UI kit injected into Mode 2 app documents.
  std::string app_tokens_css;
  /// Shared Mode 2 component stylesheet (`themes/base/kit.css`).
  std::string kit_css;

  /// Generates per-window CSS custom properties including elevated interior contrast
  /// and smooth window color-flow tokens (`--giraffa-win-primary`, `--giraffa-win-secondary`,
  /// `--giraffa-win-tint`) for `app_id` or an explicit per-window color override.
  [[nodiscard]] std::string app_tokens_css_for(
      std::string_view app_id,
      const config::AppHeaderColors *color_override = nullptr) const;

  [[nodiscard]] static WindowTheme default_theme();
  [[nodiscard]] static WindowTheme sidebar_theme();

  /// Builds a WindowTheme from an external `ThemePack` (`themes/<name>/theme.conf`).
  [[nodiscard]] static WindowTheme
  from_theme_pack(const config::ThemePack &pack,
                  std::uint32_t header_height_override = 0,
                  std::string_view app_id = {});
};

} // namespace giraffa::raster
