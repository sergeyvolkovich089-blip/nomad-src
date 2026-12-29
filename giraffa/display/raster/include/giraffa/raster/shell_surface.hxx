#pragma once

#include <giraffa/objects/presentations.hxx>
#include <giraffa/config/session_config.hxx>
#include <giraffa/raster/font_engine.hxx>
#include <giraffa/raster/resource_store.hxx>
#include <giraffa/raster/surface_content.hxx>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace giraffa::raster {

/// Resolved native colors for the session shell. Comes from `ThemeTokens`
/// (theme.conf) — themes only supply tokens, geometry and drawing are native.
struct ShellStyle {
  Color shell_bg, canvas_bg, card_bg, surface_low_bg;
  Color fg, muted_fg, border, accent;
  Color min_bg, min_fg, max_bg, max_fg, close_bg, close_fg;
  float inner_radius = 24.0f;
  float header_height = 30.0f;
  bool aqua_buttons = false; // coloured dots at the window's corner
  bool flat_dots = false;    // ... without the shine
  bool glossy_chrome = false;
  /// Themes with a [glass] section (see Glass).
  bool glass = false;
  Color glass_shell, glass_sheet, glass_pop;
  std::array<Color, 4> wall{};

  [[nodiscard]] static ShellStyle from_tokens(const config::ThemeTokens &t);
};

/// Parses "#RRGGBB" / "#RRGGBBAA" / "#RGB"; returns `fallback` on failure.
[[nodiscard]] Color parse_hex_color(std::string_view s, Color fallback = {});

struct ShellBoard {
  std::string id;
  std::string name;
  bool locked = false;
  bool active = false;
  Color accent;
  bool editing = false;
  std::string edit_text;
  std::uint32_t window_count = 0;
  /// A window here wants the user to look (only for other workspaces).
  bool attention = false;
  /// Empty and never named: the column offers one of these as "New space" and
  /// leaves the others out (`hidden`).
  bool fresh = false;
  bool hidden = false;
};

struct ShellInfoCard {
  std::string title;
  std::string kind;
  std::string detail;
  std::string action_id;
  std::string action_label;
};

struct ShellDockItem {
  std::uint64_t surface_id = 0;
  std::string title;
  std::string app_id;
  bool focused = false;
  bool minimized = false;
  /// The panel lists only windows of the active workspace.
  bool on_active_board = true;
  /// Tab group (id of its first tab), 0 when the window stands alone.
  std::uint64_t group = 0;
  bool active_tab = true;
  bool attention = false; // wants the user to look
  std::size_t board = 0;  // index into ShellModel::boards
};

struct ShellAppLauncher {
  std::string app_id;
  std::string name;
  /// Optional target URI (e.g. "file:///...") for pinned files/folders.
  /// When empty, launches `app_id`.
  std::string uri;
  bool is_dir = false;
};

struct ShellWidgetCatalogItem {
  std::string app_id;
  std::string name;
  bool added = false;
};

enum class RailCardKind : std::uint8_t { Morphed, Info, Shelf, Transformer };

struct RailCard {
  RailCardKind kind = RailCardKind::Info;
  std::string id;       // click / drop target id ("popout-7", "shelf-drop"...)
  std::string title;
  std::string badge;
  std::string mini_tag; // text of the 32px miniature
  std::vector<std::string> lines;
  std::vector<std::string> chips;
  std::string hint;     // empty-state hint of drop cards
  /// Reserved height for a live docked client surface inside a Morphed card.
  float live_body_height = 0.0f;
  /// True when this docked card hosts a native `SurfaceRole::Widget` (shows Board + ✕).
  bool is_native_widget = false;
  std::uint64_t surface_id = 0;
  std::string app_id;
  Color header_bg;
  Color header_fg;
  // Live Presentation (drop targets):
  std::string obj_type, obj_ref, obj_label;
  std::vector<std::string> accepts;
};

struct ShellTab {
  std::uint64_t surface_id = 0;
  std::string title;
  std::string app_id;
  bool active = false;
  Color color;
};

/// Header merged into the top branch of the `┐` panel while a window is maximized.
struct MergedHeader {
  bool active = false;
  bool buttons_left = true;
  bool align_left = true;
  std::string title;
  Color primary_bg, primary_fg, slash_bg, secondary_bg, secondary_fg;
  /// Tabs of the maximized window; empty = one tab with `title`.
  std::vector<ShellTab> tabs;
  /// The maximized window's own titlebar widgets.
  std::uint64_t surface_id = 0;
  std::vector<objects::LiveWidget> widgets;
};

/// The shell's own Quick Settings state. Only toggles the shell really
/// implements live here; device state (network, sound, battery) belongs to
/// providers that publish tray / Quick Settings items.
struct ShellQuickSettings {
  bool focus_mode = false;     // hides the notification badge
  bool night_light = false;    // warm screen overlay
  int brightness_percent = 100; // 15..100, software dimming overlay
};

struct ShellNotification {
  std::uint64_t id = 0;
  std::string title;
  std::string body;
  std::string time_label;
  std::string app_id;
};

struct ShellSearchResult {
  std::string id;
  std::string title;
  std::string subtitle;
  std::string badge; // "APP", "WIDGET", "SPACE", "ACTION"
  std::string app_id;
  bool is_widget = false;
  bool running = false;
  bool on_desktop = false;
};

/// With an empty query the launcher is a grid of programs this many wide.
inline constexpr std::size_t kLauncherColumns = 5;

struct ShellDesktopPin {
  std::string app_id;
  std::string name;
  std::string category;
  bool is_widget = false;
  bool running = false;
};

struct ShellFilerSyncWidget {
  std::string folder_label = "GiraffaDesktop";
  std::string status_line = "VFS indexed · Ready";
  std::string last_sync_time = "Just now";
  std::uint64_t sync_epoch = 1;
};

struct ShellHitInfo {
  RectF rect;
  std::string id;
  std::string aria_label;
  bool pressed = false;
};

/// Immutable description of the whole shell, built by the session on any change.
/// An app-published tray chip or Quick Settings tile (PublishShellItem).
/// The shell owns the look; the app only supplies data. `hit_id` is the
/// element id the click comes back with ("ext-item:<n>").
struct ShellExternalItem {
  std::string hit_id;
  std::string icon;
  std::string label;
  std::string value;
  bool active = false;
};

struct ShellModel {
  ShellStyle style;
  std::string theme_name;
  std::string status_text;
  std::string stage_header;
  std::string wallpaper_uri;
  std::string wallpaper_fit = "cover";
  bool has_wallpaper_picker = false;
  bool has_theme_picker = false;
  bool overview_active = false;
  bool tiling_active = false;
  float top_height = 40.0f;
  float rail_width = 252.0f;
  bool rail_collapsed = false;
  /// One panel over the whole height instead of a top bar and a side panel.
  bool column = false;
  bool panel_left = false;
  std::vector<ShellBoard> boards;
  std::vector<ShellInfoCard> info_cards;
  std::vector<ShellAppLauncher> launchers;
  std::vector<ShellDockItem> dock;
  std::vector<RailCard> rail;
  std::vector<ShellWidgetCatalogItem> widget_catalog;
  bool widget_picker_open = false;
  MergedHeader merged;

  // Quick Settings, Sliders, Notification Center & Rail Clock
  ShellQuickSettings quick;
  /// App items, in publish order. The painter shows as many as fit.
  std::vector<ShellExternalItem> tray_items;
  std::vector<ShellExternalItem> quick_items;
  std::vector<ShellNotification> notifications;
  /// The keyboard's layout, "UA" and "Ukrainian". Empty: there is one only.
  std::string keyboard_label;
  std::string keyboard_name;

  // Desktop stage widgets (Clock, Filer Sync, Pinned Desktop shortcuts)
  /// Built-in desktop widgets to paint, in order ("shell.filer-sync").
  std::vector<std::string> desktop_widgets;
  ShellFilerSyncWidget filer_sync;
  std::vector<ShellDesktopPin> desktop_pins;

  // Global Search & Command Launcher (Ctrl+K)
  bool search_open = false;
  std::string search_query;
  std::size_t search_selected = 0;
  std::vector<ShellSearchResult> search_results;

  // ---- Where the panel is on a screen `w` wide
  [[nodiscard]] float panel_top() const noexcept { return column ? 0.0f : top_height; }
  [[nodiscard]] bool on_left() const noexcept { return column && panel_left; }
  [[nodiscard]] float panel_x(float w) const noexcept {
    return on_left() ? 0.0f : w - rail_width;
  }
  /// Whether (x, y) is over the panel, were it `width` wide.
  [[nodiscard]] bool over_panel(float x, float y, float w, float width) const noexcept {
    return y >= panel_top() && (on_left() ? x < width : x >= w - width);
  }
  [[nodiscard]] bool over_panel(float x, float y, float w) const noexcept {
    return over_panel(x, y, w, rail_width);
  }
};

/// Native (non-HTML) renderer + hit-tester for the monolithic `┐` session shell.
/// All drawing goes straight to ICanvas2D; the model is swapped atomically from
/// any thread, painting/input happen on the compositor thread.
class ShellSurfaceContent final : public ISurfaceContent {
public:
  explicit ShellSurfaceContent(FontEngine &fonts,
                               ResourceStore *shared_resources = nullptr);
  ~ShellSurfaceContent() override;

  void set_model(std::shared_ptr<const ShellModel> model);

  [[nodiscard]] ContentKind kind() const noexcept override {
    return ContentKind::Native;
  }

  void set_viewport(std::uint32_t w, std::uint32_t h, float scale) override;
  void set_locale(const i18n::LocaleId &) override {}
  void set_theme_css(std::string_view) override {}
  void update_presentation_state(std::string_view, bool,
                                 std::string_view) override {}
  [[nodiscard]] std::shared_ptr<const objects::PresentationSnapshot>
  presentation_snapshot() override;

  void paint(ICanvas2D &canvas, RectF dst, Radii clip_radius = {}) override;

  /// Paints topmost session overlays (Night Light warm filter, Brightness dim,
  /// and the Ctrl+K Global Search modal overlay) above all workspace windows.
  void paint_topmost_overlay(ICanvas2D &canvas);

  /// True while a topmost modal shell overlay (e.g. Ctrl+K search) is open.
  [[nodiscard]] bool has_modal_overlay() const;

  /// True where the shell paints above the windows and wants the pointer: the
  /// launcher, an item menu, and the panel while it peeks out.
  [[nodiscard]] bool overlay_captures(float x, float y) const;

  /// How long the pointer rests on the collapsed panel before names slide out.
  void set_peek_delay(std::chrono::milliseconds d) noexcept { m_PeekDelay = d; }

  /// Width of the side panel in this frame, while it opens or closes. Both of
  /// its looks move with the edge and fade into each other.
  void set_panel_width(float w) noexcept { m_PanelWidth = w; }

  /// A window is dragged by its titlebar over (x, y): returns the workspace
  /// number under the pointer and highlights it. `dragging` false ends it.
  std::optional<std::size_t> window_drag_over(float x, float y, bool dragging);

  /// Exposes painted hit targets with accessible `aria_label` and `pressed` state.
  [[nodiscard]] std::vector<ShellHitInfo> hits() const;

  std::vector<SemanticUiEvent> on_pointer_move(float x, float y,
                                               std::uint32_t mods) override;
  std::vector<SemanticUiEvent> on_pointer_button(std::uint32_t button,
                                                 bool pressed, float x, float y,
                                                 std::uint32_t mods) override;
  std::vector<SemanticUiEvent> on_pointer_leave() override;

private:
  using Hit = ShellHitInfo;
  struct Painter;

  [[nodiscard]] const Hit *hit_at(float x, float y) const;

  FontEngine &m_Fonts;
  ResourceStore *m_SharedResources = nullptr;
  std::unordered_map<int, FontId> m_FontCache;
  mutable std::mutex m_ModelMutex;
  std::shared_ptr<const ShellModel> m_Model;
  float m_W = 1280.0f, m_H = 720.0f;

  std::vector<Hit> m_BaseHits;    // rebuilt on paint()
  std::vector<Hit> m_OverlayHits; // rebuilt on paint_topmost_overlay()
  std::vector<Hit> m_Hits;        // combined (overlay topmost last)
  std::shared_ptr<objects::PresentationSnapshot> m_Snapshot;
  std::uint64_t m_SnapGen = 0;
  std::string m_Hover;
  /// Hovered item's label; shown by paint_topmost_overlay().
  std::optional<std::pair<RectF, std::string>> m_Tooltip;
  std::string m_Pressed;

  struct ItemMenu {
    float x = 0.0f, y = 0.0f;
    std::vector<std::pair<std::string, std::string>> items; // id, label
    bool on_launcher = false; // opened from one of its tiles
  };
  void open_item_menu(const std::string &row_id, float x, float y);
  void track_rail_hover(bool inside);
  void update_peek(bool rail_collapsed);

  std::optional<ItemMenu> m_Menu;
  std::chrono::milliseconds m_PeekDelay{300};
  std::chrono::steady_clock::time_point m_RailHoverChanged{};
  bool m_RailHover = false;
  bool m_Peek = false;
  std::chrono::steady_clock::time_point m_PeekSince{};
  std::optional<float> m_PanelWidth;
  float m_OpenWidth = 0.0f; // of the open panel, when last seen
  bool m_WindowDrag = false; // a dragged window is over the panel
  std::optional<std::size_t> m_DropBoard;
  int m_LastSliderPct = -1;
};

} // namespace giraffa::raster
