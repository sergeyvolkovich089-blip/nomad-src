#pragma once

#include <giraffa/i18n/translator.hxx>
#include <giraffa/input/events.hxx>
#include <giraffa/objects/action_registry.hxx>
#include <giraffa/objects/presentations.hxx>
#include <giraffa/protocol/common_generated.h>
#include <giraffa/raster/canvas.hxx>
#include <giraffa/raster/document_surface.hxx>
#include <giraffa/raster/font_engine.hxx>
#include <giraffa/raster/resource_store.hxx>
#include <giraffa/raster/surface_content.hxx>
#include <giraffa/raster/window_chrome.hxx>
#include <giraffa/raster/window_theme.hxx>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <variant>
#include <vector>

namespace giraffa::raster {

using SurfaceId = std::uint64_t;
using BufferId = std::uint64_t;
using TransferId = std::uint64_t;

/// Identifies which protocol/subsystem owns a Window in CompositorScene.
enum class ClientOrigin : std::uint8_t {
  Giraffa = 0,
  Wayland = 1,
  InternalWorker = 2,
};

struct WindowCreateParams {
  SurfaceId id = 0;
  ClientOrigin origin = ClientOrigin::Giraffa;
  protocol::SurfaceRole role = protocol::SurfaceRole::Toplevel;
  protocol::DecorationMode decoration = protocol::DecorationMode::Themed;
  SurfaceId parent_id = 0;
  std::string title;
  std::string app_id;
  /// Optional per-window color override; flows smoothly from chrome into app tokens.
  std::optional<config::AppHeaderColors> color_override;
  RectF geometry{0.0f, 0.0f, 800.0f, 600.0f};
  float scale_factor = 1.0f;
  bool want_raw_input = false;
};

/// Protocol-agnostic Window combining WM state, full-window HTML+CSS themed
/// chrome (`[data-slot="client-viewport"]`), titlebar Live Widgets, and any
/// pluggable ISurfaceContent (Wayland Pixel, Giraffa Mode 1/2, Desktop Worker).
struct Window {
  SurfaceId id = 0;
  ClientOrigin origin = ClientOrigin::Giraffa;
  protocol::SurfaceRole role = protocol::SurfaceRole::Toplevel;
  protocol::DecorationMode decoration = protocol::DecorationMode::Themed;
  SurfaceId parent_id = 0;

  std::string title;
  std::string app_id;
  /// Optional per-window color override; flows smoothly from chrome into app tokens.
  std::optional<config::AppHeaderColors> color_override;
  RectF geometry{0.0f, 0.0f, 800.0f, 600.0f};
  float scale_factor = 1.0f;
  bool focused = true;
  bool maximized = false;
  bool minimized = false;
  /// True while the window is docked as a live responsive widget in the ┐-panel.
  bool morphed_widget = false;
  /// True while the window is an inactive tab inside a tabbed window group.
  bool grouped_hidden = false;
  /// When false (e.g. morphed into a collapsed 32px rail pill), skipped during render & hit_test.
  bool visible = true;
  /// When false (e.g. window belongs to an inactive workspace), hit_test skips it
  /// while animations may still render it during workspace slide transitions.
  bool interactive = true;
  /// When true, Mode 2 surfaces also receive raw pointer/keyboard events in addition
  /// to semantic UiEvents (Mode 1 Pixel surfaces always receive raw input).
  bool want_raw_input = false;
  /// The app itself decides about closing (it may ask "Save changes?"): the WM
  /// only asks it, and the window goes when the app takes it away.
  bool closes_itself = false;

  std::shared_ptr<ISurfaceContent> content;

  /// Natively drawn WM frame (non-null when role == Toplevel && decoration == Themed).
  std::unique_ptr<WindowChrome> chrome;
  ChromeLayout chrome_layout;
  std::vector<objects::LiveWidget> titlebar_widgets;
  std::vector<WindowTabInfo> tabs;

  [[nodiscard]] RectF content_rect_local() const noexcept {
    if (chrome && !chrome_layout.client_viewport.empty()) {
      return chrome_layout.client_viewport;
    }
    return RectF{0.0f, 0.0f, geometry.width, geometry.height};
  }

  [[nodiscard]] RectF content_rect_screen() const noexcept {
    const RectF local = content_rect_local();
    return RectF{geometry.x + local.x, geometry.y + local.y, local.width,
                 local.height};
  }
};

struct InputExpectation {
  SurfaceId surface_id = 0;
  std::uint64_t expectation_id = 0;
  std::vector<std::string> accepted_types;
  std::string prompt;

  [[nodiscard]] bool active() const noexcept {
    return surface_id != 0 && expectation_id != 0 && !accepted_types.empty();
  }
};

struct CompositorHighlight {
  SurfaceId surface_id = 0;
  std::string element_id;
  RectF screen_rect;
  std::string badge_text;
  bool is_drop_target = false;
};

struct ActiveDragSession {
  SurfaceId source_surface_id = 0;
  std::string source_widget_id;
  objects::LivePresentation object;
  float pointer_x = 0.0f;
  float pointer_y = 0.0f;
};

// ============================================================================
// Protocol-neutral events emitted by CompositorScene's OS-agnostic Input Pipeline
// ============================================================================

struct SceneUiEvent {
  SurfaceId surface_id = 0;
  SemanticUiEvent event;
};

struct SceneTitlebarWidgetActivated {
  SurfaceId surface_id = 0;
  std::string widget_id;
};

struct ScenePresentationPicked {
  SurfaceId target_surface_id = 0;
  std::uint64_t expectation_id = 0;
  SurfaceId source_surface_id = 0;
  objects::LivePresentation object;
  std::string translated_from_type;
};

struct ScenePresentationDrop {
  SurfaceId target_surface_id = 0;
  std::string target_element_id;
  SurfaceId source_surface_id = 0;
  objects::LivePresentation object;
  float local_x = 0.0f;
  float local_y = 0.0f;
};

/// Raw normalized input forwarded to Mode 1 (Wayland/Pixel) or opt-in Mode 2 windows.
/// Pointer/scroll coordinates are already converted to `client-viewport` local space.
struct SceneRawInputEvent {
  SurfaceId surface_id = 0;
  input::InputEvent event;
};

/// Emitted when interactive resize/maximize/focus changes a window's configuration.
struct SceneWindowConfigured {
  SurfaceId surface_id = 0;
  std::uint32_t content_width = 0;
  std::uint32_t content_height = 0;
  float scale_factor = 1.0f;
  bool focused = false;
  bool maximized = false;
};

struct SceneFocusChanged {
  SurfaceId surface_id = 0;
  bool focused = false;
};

enum class WindowChromeAction : std::uint8_t {
  Close = 0,
  ToggleMaximize = 1,
  CloseTab = 2,
  MorphToWidget = 3,
  Minimize = 4,
  SelectTab = 5,
  DetachTab = 6,
};

struct SceneWindowAction {
  SurfaceId surface_id = 0;
  WindowChromeAction action = WindowChromeAction::Close;
};

struct SceneActionInvoked {
  std::uint64_t owner_client_id = 0;
  std::string action_id;
  objects::LivePresentation object;
  SurfaceId source_surface_id = 0;
};

using SceneEvent =
    std::variant<SceneUiEvent, SceneTitlebarWidgetActivated,
                 ScenePresentationPicked, ScenePresentationDrop,
                 SceneRawInputEvent, SceneWindowConfigured, SceneFocusChanged,
                 SceneWindowAction, SceneActionInvoked>;

/// Protocol-agnostic Compositor Scene, Window Manager, and Input Grab Router.
/// Consumes normalized `giraffa::input::InputEvent`s from any OS input HAL.
class CompositorScene {
public:
  static constexpr float kDragThresholdPx = 6.0f;
  static constexpr float kResizeBorderPx = 5.0f;
  static constexpr float kMinWindowWidth = 160.0f;
  static constexpr float kMinWindowHeight = 100.0f;

  CompositorScene();
  ~CompositorScene() = default;

  CompositorScene(const CompositorScene &) = delete;
  CompositorScene &operator=(const CompositorScene &) = delete;

  [[nodiscard]] FontEngine &fonts() noexcept { return m_Fonts; }
  [[nodiscard]] const FontEngine &fonts() const noexcept { return m_Fonts; }
  [[nodiscard]] ResourceStore &shared_resources() noexcept {
    return m_SharedResources;
  }
  [[nodiscard]] objects::TypeRegistry &types() noexcept { return m_Types; }
  [[nodiscard]] const objects::TypeRegistry &types() const noexcept {
    return m_Types;
  }

  /// Pluggable Genera-style semantic verb registry.
  [[nodiscard]] objects::IActionRegistry &actions() noexcept { return *m_Actions; }
  [[nodiscard]] const objects::IActionRegistry &actions() const noexcept {
    return *m_Actions;
  }
  void set_action_registry(std::unique_ptr<objects::IActionRegistry> registry);

  /// Genera-style mouse-documentation line ("Who-Line") for the hovered live object.
  [[nodiscard]] const std::string &who_line() const noexcept { return m_WhoLine; }

  /// Native compositor RMB context menu for a Live Presentation.
  struct ContextMenuState {
    bool open = false;
    float x = 0.0f;
    float y = 0.0f;
    SurfaceId source_surface_id = 0;
    objects::LivePresentation object;
    std::vector<objects::ResolvedObjectAction> items;
    int hovered_index = -1;
  };
  [[nodiscard]] const ContextMenuState &context_menu() const noexcept {
    return m_ContextMenu;
  }
  void close_context_menu() noexcept {
    m_ContextMenu.open = false;
    m_ContextMenu.hovered_index = -1;
  }
  void paint_context_menu(ICanvas2D &canvas, RectF bounds = {}) const;

  // ---- System theme & locale ----
  void set_window_theme(WindowTheme theme);
  [[nodiscard]] const WindowTheme &window_theme() const noexcept {
    return m_Theme;
  }

  void set_system_locale(const i18n::LocaleId &locale);
  [[nodiscard]] const i18n::LocaleId &system_locale() const noexcept {
    return m_SystemLocale;
  }

  // ---- Window lifecycle (protocol-agnostic!) ----
  Window *create_window(const WindowCreateParams &params,
                        std::shared_ptr<ISurfaceContent> content);
  void destroy_window(SurfaceId id);

  [[nodiscard]] Window *find_window(SurfaceId id) noexcept;
  /// Topmost window under a screen point, nullptr if none.
  [[nodiscard]] Window *hit_test(float x, float y) noexcept;
  /// Windows are drawn only inside this area and take the pointer only there:
  /// a part that reaches under the panel is the panel's. Empty = everywhere.
  void set_window_area(RectF area) noexcept { m_WindowArea = area; }
  [[nodiscard]] const Window *find_window(SurfaceId id) const noexcept;
  [[nodiscard]] const std::vector<SurfaceId> &z_order() const noexcept {
    return m_ZOrder;
  }
  [[nodiscard]] SurfaceId focused_window() const noexcept {
    return m_FocusedWindow;
  }

  bool set_window_content(SurfaceId id,
                          std::shared_ptr<ISurfaceContent> content);
  bool set_window_geometry(SurfaceId id, RectF geometry);
  bool set_window_title(SurfaceId id, std::string title);
  bool set_window_decoration(SurfaceId id, protocol::DecorationMode mode);
  bool set_window_maximized(SurfaceId id, bool maximized);
  bool set_window_minimized(SurfaceId id, bool minimized);
  bool set_window_focused(SurfaceId id);
  /// No window has the keyboard (the workspace on screen is empty).
  void clear_window_focus();
  bool raise_window(SurfaceId id);
  bool set_window_locale(SurfaceId id, const i18n::LocaleId &locale);
  bool set_window_color_override(SurfaceId id,
                                 std::optional<config::AppHeaderColors> colors);
  bool set_window_titlebar_widgets(SurfaceId id,
                                   std::vector<objects::LiveWidget> widgets);
  bool set_window_tabs(SurfaceId id, std::vector<WindowTabInfo> tabs);

  // ---- Genera Live Presentations & Context Sensitivity ----
  void set_input_expectation(InputExpectation expectation);
  void clear_input_expectation() noexcept;
  void update_presentation_state(std::string_view object_uri, bool stale,
                                 std::string_view new_label = {});

  // ---- Unified OS-agnostic Input Pipeline ----
  /// Processes a single normalized OS-agnostic InputEvent through the Grab state
  /// machine, WM interactive move/resize, Click-vs-Drag promotion, and content routing.
  std::vector<SceneEvent> process_input(const input::InputEvent &event);

  /// Convenience wrappers forwarding to process_input().
  std::vector<SceneEvent> dispatch_pointer_move(float x, float y,
                                                std::uint32_t modifiers = 0);
  std::vector<SceneEvent> dispatch_pointer_button(std::uint32_t button,
                                                  bool pressed, float x,
                                                  float y,
                                                  std::uint32_t modifiers = 0);

  [[nodiscard]] input::CursorShape effective_cursor() const noexcept {
    return m_EffectiveCursor;
  }

  // ---- Explicit Live Drag API (also triggered automatically by PendingDragGrab >= 6px) ----
  bool begin_drag_from_titlebar_widget(SurfaceId source_surface_id,
                                       std::string_view widget_id);
  bool begin_drag_at(float x, float y);
  void update_drag(float x, float y);
  std::optional<ScenePresentationDrop> drop_drag(float x, float y);
  void cancel_drag() noexcept;
  void cancel_active_grab() noexcept;

  [[nodiscard]] bool is_dragging() const noexcept {
    return m_ActiveDrag.has_value();
  }
  [[nodiscard]] const std::optional<ActiveDragSession> &
  active_drag() const noexcept {
    return m_ActiveDrag;
  }
  [[nodiscard]] std::optional<SurfaceId> moving_window() const noexcept {
    if (const auto *mg = std::get_if<WindowMoveGrab>(&m_Grab)) {
      return mg->window_id;
    }
    return std::nullopt;
  }
  [[nodiscard]] std::optional<SurfaceId> resizing_window() const noexcept {
    if (const auto *rg = std::get_if<WindowResizeGrab>(&m_Grab)) {
      return rg->window_id;
    }
    return std::nullopt;
  }
  [[nodiscard]] const std::optional<CompositorHighlight> &
  current_highlight() const noexcept {
    return m_Highlight;
  }
  [[nodiscard]] const InputExpectation &active_expectation() const noexcept {
    return m_ActiveExpectation;
  }

  // ---- Compositing ----
  /// `screen`: the whole screen in scene coordinates when the canvas is moved
  /// or scaled for an animation, so that glass stays where the wallpaper is.
  void paint_window(SurfaceId id, ICanvas2D &canvas,
                    std::optional<RectF> screen = std::nullopt);
  void paint_all(ICanvas2D &canvas);

  [[nodiscard]] ImageId allocate_pixel_image_id() noexcept {
    return m_NextPixelImageId++;
  }

private:
  struct GrabNone {};
  struct PendingDragGrab {
    SurfaceId source_surface_id = 0;
    std::string widget_id;
    std::optional<objects::LivePresentation> presentation;
    float start_x = 0.0f;
    float start_y = 0.0f;
    bool from_chrome = false;
  };
  struct LiveDragGrab {};
  struct WindowMoveGrab {
    SurfaceId window_id = 0;
    float grab_offset_x = 0.0f;
    float grab_offset_y = 0.0f;
  };
  struct WindowResizeGrab {
    SurfaceId window_id = 0;
    std::uint8_t edges = input::EdgeNone;
    float start_x = 0.0f;
    float start_y = 0.0f;
    RectF start_geometry;
  };
  struct ClientButtonGrab {
    SurfaceId window_id = 0;
    std::uint32_t button = 0;
  };

  using ActiveGrab =
      std::variant<GrabNone, PendingDragGrab, LiveDragGrab, WindowMoveGrab,
                   WindowResizeGrab, ClientButtonGrab>;

  [[nodiscard]] bool uses_themed_chrome(const Window &w) const noexcept;
  [[nodiscard]] std::uint8_t detect_resize_edges(const Window &w, float wx,
                                                 float wy) const noexcept;
  void rebuild_chrome(Window &w);
  void sync_content_viewport(Window &w);
  void update_cursor_for_hover(const Window *hit, float wx, float wy) noexcept;
  void handle_pointer_move(const input::PointerMoveEvent &ev,
                           std::vector<SceneEvent> &out);
  void handle_pointer_button(const input::PointerButtonEvent &ev,
                             std::vector<SceneEvent> &out);
  void handle_pointer_scroll(const input::PointerScrollEvent &ev,
                             std::vector<SceneEvent> &out);
  void handle_key_event(const input::KeyInputEvent &ev,
                        std::vector<SceneEvent> &out);
  void handle_text_input(const input::TextInputEvent &ev,
                         std::vector<SceneEvent> &out);

  mutable FontEngine m_Fonts; // painting measures text with it
  ResourceStore m_SharedResources;
  objects::TypeRegistry m_Types;
  std::unique_ptr<objects::IActionRegistry> m_Actions;
  ContextMenuState m_ContextMenu;
  std::string m_WhoLine;
  WindowTheme m_Theme;
  i18n::LocaleId m_SystemLocale;

  std::unordered_map<SurfaceId, std::unique_ptr<Window>> m_Windows;
  std::vector<SurfaceId> m_ZOrder;
  SurfaceId m_FocusedWindow = 0;
  SurfaceId m_HoveredWindow = 0;
  SurfaceId m_HoveredContent = 0; // the pointer is over its content, not its frame

  ActiveGrab m_Grab;
  InputExpectation m_ActiveExpectation;
  RectF m_WindowArea{};
  std::optional<ActiveDragSession> m_ActiveDrag;
  std::optional<CompositorHighlight> m_Highlight;
  input::CursorShape m_EffectiveCursor = input::CursorShape::Default;

  ImageId m_NextPixelImageId = 0x10000000ULL;

  // Double-click detection on window titlebars (toggle maximize)
  SurfaceId m_LastTitlebarClickWin = 0;
  std::uint64_t m_LastTitlebarClickNs = 0;
  float m_LastTitlebarClickX = 0.0f;
  float m_LastTitlebarClickY = 0.0f;
};

} // namespace giraffa::raster
