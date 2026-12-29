#pragma once

#include <giraffa/i18n/translator.hxx>
#include <giraffa/objects/presentations.hxx>
#include <giraffa/protocol/common_generated.h>
#include <giraffa/raster/canvas.hxx>
#include <giraffa/raster/font_engine.hxx>
#include <giraffa/raster/resource_store.hxx>
#include <giraffa/raster/window_theme.hxx>

#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace giraffa::raster {

/// Natively drawn WM window frame (titlebar, app handle, Live Widgets, ⤢/✕),
/// replacing the former HTML+CSS chrome document. Layout, painting and the
/// hit-testable PresentationSnapshot all come from one pass (`relayout`).
class WindowChrome {
public:
  explicit WindowChrome(FontEngine &fonts,
                        ResourceStore *shared_resources = nullptr);
  ~WindowChrome();

  WindowChrome(const WindowChrome &) = delete;
  WindowChrome &operator=(const WindowChrome &) = delete;

  void set_locale(const i18n::LocaleId &locale);
  bool register_catalog(std::string_view uri, std::span<const std::uint8_t> bytes);
  bool update_presentation_state(std::string_view object_uri, bool stale,
                                 std::string_view new_label);

  /// Recomputes all rects for a `width x height` window frame.
  ChromeLayout relayout(const WindowTheme &theme, const WindowFrameState &state,
                        std::span<const objects::LiveWidget> widgets,
                        std::uint32_t width, std::uint32_t height);

  /// Paints the exterior drop shadow outside the window frame (call before
  /// clipping to window geometry).
  /// See ISurfaceContent::edge_color; before each paint.
  void set_content_edge(std::optional<Color> edge) noexcept { m_Edge = edge; }

  void paint_shadow(ICanvas2D &canvas) const;
  /// `screen` is the whole screen in frame coordinates, for glass themes.
  void paint(ICanvas2D &canvas, std::optional<RectF> screen = std::nullopt) const;
  /// Paints the crisp 1px outer frame outline on top of client content.
  void paint_border(ICanvas2D &canvas) const;

  /// Updates hover/pressed state for chrome controls and titlebar widgets.
  /// Returns true when visual highlight state changed.
  bool on_pointer_move(float x, float y);
  bool on_pointer_button(bool pressed, float x, float y);
  bool on_pointer_leave();

  /// Named rects: "wm-app-handle", "wm-btn-minimize", "wm-btn-maximize",
  /// "wm-btn-close", "wm-titlebar", "client-viewport", "wm-widget-<id>",
  /// "wm-tab-<index>". Empty if unknown.
  [[nodiscard]] RectF element_rect(std::string_view id) const;

  /// Returns `(tab_index, surface_id)` if `(x, y)` lies inside a titlebar tab.
  [[nodiscard]] std::optional<std::pair<std::size_t, std::uint64_t>>
  hit_test_tab(float x, float y) const noexcept;

  [[nodiscard]] std::shared_ptr<const objects::PresentationSnapshot>
  presentation_snapshot() const noexcept {
    return m_Snapshot;
  }

  /// Translated widget label as drawn ("" when no such widget).
  [[nodiscard]] std::string widget_text(std::string_view widget_id) const;
  /// Space separated state flags: focused/inactive/maximized/wayland-client/app-<id>.
  [[nodiscard]] const std::string &state_classes() const noexcept {
    return m_Classes;
  }

private:
  struct WidgetBox {
    objects::LiveWidget w;
    std::string text;
    RectF rect;
    bool stale = false;
  };

  struct TabBox {
    WindowTabInfo info;
    RectF rect;
    RectF icon_rect;
    float title_x = 0.0f;
    float title_max_w = 0.0f;
  };

  [[nodiscard]] FontId resolve_cached_font(float size, int weight) const;
  [[nodiscard]] std::string hit_test_control(float x, float y) const;
  [[nodiscard]] float text_w(std::string_view t, float size, int weight) const;
  void draw_text(ICanvas2D &c, float x, float cy, std::string_view t, float size,
                 Color col, int weight, float max_w, bool strike = false) const;
  void build_snapshot();
  void rerun_layout();

  FontEngine &m_Fonts;
  ResourceStore *m_SharedResources = nullptr;
  i18n::Translator m_Translator;

  // layout results
  WindowTheme m_Theme;
  std::optional<Color> m_Edge;
  WindowFrameState m_State; // title views point into m_Title/m_AppId below
  std::string m_Title, m_AppId, m_Classes;
  float m_W = 0, m_H = 0;
  RectF m_Titlebar, m_Handle, m_Min, m_Max, m_Close, m_Client;
  float m_PrimaryW = 0;
  float m_TitleX = 0;
  float m_TitleMaxW = 0;
  std::string m_HoverId;
  std::string m_PressedId;
  mutable std::unordered_map<int, FontId> m_FontCache;
  std::vector<WidgetBox> m_Widgets;
  std::vector<objects::LiveWidget> m_SrcWidgets;
  std::vector<TabBox> m_Tabs;
  std::vector<WindowTabInfo> m_SrcTabs;
  std::shared_ptr<objects::PresentationSnapshot> m_Snapshot;
  std::uint64_t m_Gen = 0;
};

} // namespace giraffa::raster
