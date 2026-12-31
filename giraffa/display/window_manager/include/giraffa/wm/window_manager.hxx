#pragma once

#include <giraffa/input/events.hxx>
#include <giraffa/raster/canvas.hxx>
#include <giraffa/raster/scene.hxx>
#include <giraffa/wm/animation.hxx>
#include <giraffa/wm/grouping_policy.hxx>
#include <giraffa/wm/layout.hxx>
#include <giraffa/wm/workspace.hxx>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <unordered_map>
#include <vector>

namespace giraffa::wm {

/// Typed compositor-to-session shell hook (replaces synthetic broadcast UiEvents).
enum class ShellHookKind : std::uint8_t {
  ToggleMaximize = 0,
  MorphToWidget = 1,
  Minimize = 2,
  TabActivated = 3,
  WorkspaceSwitched = 4,
  OverviewChanged = 5,
  FocusChanged = 6,
  WindowMovedWorkspace = 7,
  /// The maximized active tab closed and `surface_id` (the next tab) took its
  /// place, still maximized: the session must treat it as the maximized window.
  MaximizedHandoff = 8,
  /// A tab group changed: `surface_id` is its active tab, `members` all tabs in
  /// order. Fewer than two members: that window is not in a group any more.
  TabGroupChanged = 9,
  /// The app replaced its titlebar widgets (`widgets`, labels translated).
  TitlebarWidgetsChanged = 10,
  /// A maximized window was snapped or tiled out of maximized state by the WM.
  MaximizedCleared = 11,
  /// The WM took the window off the scene (closed, or its app gave no answer).
  WindowClosed = 12,
  /// A window's row of the panel was dropped on the desktop, at (x, y).
  RowPulledOut = 13,
};

struct ShellHookEvent {
  ShellHookKind kind = ShellHookKind::ToggleMaximize;
  raster::SurfaceId surface_id = 0;
  WorkspaceId workspace_id = 0;
  std::vector<raster::SurfaceId> members{};
  std::vector<objects::LiveWidget> widgets{};
  float x = 0.0f;
  float y = 0.0f;
};

/// OS-agnostic Window Manager operating over a CompositorScene.
/// Manages workspaces, Floating/Snap/Tiling/Overview layouts, critically-damped
/// spring animations, tactile Live Drag Ghost, Drop Confirmation Pulse, and
/// default Live Widgets for Wayland windows.
class WindowManager {
public:
  explicit WindowManager(
      raster::CompositorScene &scene,
      raster::RectF workarea = raster::RectF{0.0f, 0.0f, 1280.0f, 720.0f},
      std::uint32_t workspace_count = 4);

  [[nodiscard]] raster::CompositorScene &scene() noexcept { return m_Scene; }
  [[nodiscard]] const raster::CompositorScene &scene() const noexcept {
    return m_Scene;
  }
  [[nodiscard]] WorkspaceManager &workspaces() noexcept { return m_Workspaces; }
  [[nodiscard]] const WorkspaceManager &workspaces() const noexcept {
    return m_Workspaces;
  }

  /// Windows settle into the new area at once; on screen its edge, the side
  /// panel beyond it and maximized windows glide there together.
  void set_workarea(raster::RectF workarea);
  [[nodiscard]] raster::RectF workarea() const noexcept { return m_Workarea; }
  void set_layout_config(LayoutConfig cfg);
  [[nodiscard]] const LayoutConfig &layout_config() const noexcept {
    return m_LayoutCfg;
  }

  // ---- Window lifecycle hooks ----
  /// Registers an existing window from CompositorScene into WM tracking,
  /// starts its spring open animation, and applies layout/Wayland rules.
  void manage_window(raster::SurfaceId id,
                     std::optional<WorkspaceId> workspace = std::nullopt);

  /// The user asked to close a window. An app that decides for itself
  /// (Window::closes_itself) is only asked, see take_close_questions(): it may
  /// show "Save changes?" first. Any other window is closed at once.
  void request_close_window(raster::SurfaceId id);

  /// Fades the window out and removes it from the scene once settled.
  void close_window_now(raster::SurfaceId id);

  /// Windows whose apps are to be asked to close, since the last call.
  [[nodiscard]] std::vector<raster::SurfaceId> take_close_questions();

  /// The app is alive: no more waiting for it, whatever it decided.
  void app_answered(raster::SurfaceId id);

  /// Windows the user closed although their apps did not answer, since the
  /// last call. Those apps are to be disconnected.
  [[nodiscard]] std::vector<raster::SurfaceId> take_abandoned_windows();

  /// "Not responding" over a window whose app did not answer in time.
  struct NoAnswerCard {
    raster::RectF rect, wait, close;
  };
  [[nodiscard]] std::optional<NoAnswerCard>
  no_answer_card(raster::SurfaceId id) const;

  /// Minimizes a window (hides from stage and focuses next visible window).
  void minimize_window(raster::SurfaceId id);

  /// Restores a minimized/hidden window with a spring pop-in and focuses it.
  void restore_window(raster::SurfaceId id);

  /// Records the window's current geometry as its saved floating rect (if not maximized).
  void save_floating_rect(raster::SurfaceId id);
  /// A snapped window that was moved or resized by hand is an ordinary one again.
  void unsnap_if_moved(raster::SurfaceId id);

  /// Returns the saved floating rect for `id`, if recorded.
  [[nodiscard]] std::optional<raster::RectF>
  saved_floating_rect(raster::SurfaceId id) const noexcept;

  /// Synchronizes `m_Visuals[id].rect` with the window's current scene geometry
  /// (and optionally updates `m_SavedFloatingRects` when floating).
  void sync_window_visual(raster::SurfaceId id, bool snap = false,
                          bool update_saved_floating = false);

  /// Clamps a window rect so its titlebar stays reachable inside `m_Workarea`.
  [[nodiscard]] raster::RectF
  clamp_to_workarea(raster::RectF r, bool full_fit = false) const noexcept;

  /// Immediately unmanages a window already destroyed in CompositorScene.
  void unmanage_window(raster::SurfaceId id);

  /// Attaches standard GiraffaOS Live Widgets (e.g. draggable window snapshot)
  /// to a Wayland client window when it uses Themed decorations.
  void attach_default_wayland_widgets(raster::SurfaceId id);

  // ---- Pluggable Tabbed Window Grouping ----
  void set_grouping_policy(std::unique_ptr<IWindowGroupingPolicy> policy);
  [[nodiscard]] const IWindowGroupingPolicy *grouping_policy() const noexcept {
    return m_GroupingPolicy.get();
  }
  bool group_window_into(raster::SurfaceId incoming, raster::SurfaceId target,
                         bool activate = true);
  bool activate_tab(raster::SurfaceId id);
  /// Makes `id` the tab right behind `after`, or moves it there within their
  /// group. A window that joins is brought up, minimized or not.
  bool group_window_after(raster::SurfaceId id, raster::SurfaceId after);
  bool detach_tab(raster::SurfaceId id,
                  std::optional<std::pair<float, float>> at = std::nullopt);
  /// Fills the workarea, or goes back to where the window was before.
  bool toggle_maximized(raster::SurfaceId id);
  void refresh_group_tabs(raster::SurfaceId any_member);
  [[nodiscard]] bool is_window_grouped(raster::SurfaceId id) const noexcept;
  [[nodiscard]] std::optional<raster::RectF>
  group_rect_of(raster::SurfaceId id) const noexcept;
  [[nodiscard]] std::vector<raster::SurfaceId>
  group_members_of(raster::SurfaceId id) const;

  // ---- Layout & Workspace policies ----
  void set_workspace_layout(WorkspaceId ws_id, LayoutMode mode);
  void toggle_tiling();
  void toggle_overview();
  [[nodiscard]] bool in_overview() const noexcept { return m_OverviewActive; }

  /// One workspace card of the overview strip. `windows` are live previews:
  /// each window's real geometry mapped into `stage`, back-to-front.
  struct OverviewCard {
    WorkspaceId workspace = 0;
    raster::RectF card;
    raster::RectF stage;
    struct Item {
      raster::SurfaceId id = 0;
      raster::RectF rect;
    };
    std::vector<Item> windows;
    std::size_t window_count = 0; // toplevels incl. minimized (label)
  };
  /// Strip layout shared by painting and hit-testing. Empty outside overview.
  [[nodiscard]] std::vector<OverviewCard> overview_cards() const;
  /// Window being dragged in overview (past the drag threshold), if any.
  [[nodiscard]] std::optional<raster::SurfaceId> overview_drag_window() const noexcept;
  /// Workspace card under the dragged window that would receive it, if any.
  [[nodiscard]] std::optional<WorkspaceId> overview_drop_target() const noexcept;

  /// The window used last there gets the keyboard, unless the caller is about to
  /// focus one itself (`refocus` = false).
  bool switch_workspace(WorkspaceId ws_id, bool refocus = true);
  bool cycle_workspace(bool forward = true);
  /// Moves `id` (with all tabs of its group) to `ws_id` and queues a
  /// `WindowMovedWorkspace` shell hook for each moved window.
  bool move_window_to_workspace(raster::SurfaceId id, WorkspaceId ws_id);
  void cycle_focus(bool forward = true);

  /// Optional topmost shell overlay callback (e.g. Ctrl+K launcher, Night Light filter).
  void set_topmost_overlay(std::function<void(raster::ICanvas2D &)> fn) {
    m_TopmostOverlay = std::move(fn);
  }

  /// Pointer events at points `captures` accepts go straight to the native
  /// content of `surface`, past any window in between. For shell overlays,
  /// which are painted above the windows but belong to the desktop surface.
  void set_overlay_input(raster::SurfaceId surface,
                         std::function<bool(float, float)> captures) {
    m_OverlaySurface = surface;
    m_OverlayCaptures = std::move(captures);
  }

  /// Asked while a window is moved (`dragging`) and once when it is let go:
  /// which workspace number is under the pointer?
  void set_workspace_drop(
      std::function<std::optional<WorkspaceId>(float, float, bool)> fn) {
    m_WorkspaceDrop = std::move(fn);
  }

  /// Told before every frame how wide the side panel is on screen right now.
  void set_panel_width_listener(std::function<void(float)> fn) {
    m_PanelWidth = std::move(fn);
  }

  /// Tells the session which titlebar widgets `id` has now.
  void report_titlebar_widgets(raster::SurfaceId id);

  /// The layout menu under a window's maximize button, if open.
  [[nodiscard]] std::optional<raster::RectF> snap_menu_rect() const noexcept;

  /// Drains WM-initiated shell hooks (workspace switch via Super+Tab/gesture, focus, overview).
  [[nodiscard]] std::vector<ShellHookEvent> drain_shell_hooks();

  /// Applies current workspace layout (Tiling or Overview) smoothly via springs.
  /// In Floating mode, saved rects are restored only when `restore_floating` is true.
  void relayout_workspace(WorkspaceId ws_id, bool restore_floating = false);

  // ---- Effects ----
  /// Spawns an expanding confirmation ring around `target_rect` (e.g. on TransferFinished::Ok).
  void trigger_drop_pulse(raster::RectF target_rect,
                          raster::Color color = raster::Color{34, 197, 94, 255});

  // ---- Input & Simulation Tick ----
  /// Intercepts WM hotkeys, magnetic Snap Preview, Live Drag Ghost velocity tilt,
  /// and forwards remaining input to CompositorScene.
  std::vector<raster::SceneEvent> process_input(const input::InputEvent &event);

  /// Advances all spring animations, drag-at-edge workspace portals, and effects.
  /// Returns true if any animation is still active (requests another frame).
  bool tick(float dt_sec);

  /// Renders the full composited desktop + animated windows + shadows + Snap Preview
  /// + Genera spotlight + tilted Live Drag Ghost + Drop Confirmation Pulses.
  void render_frame(raster::ICanvas2D &canvas);

  // ---- Inspection (useful for UI/debugging/tests) ----
  [[nodiscard]] const WindowVisualState *
  visual_state(raster::SurfaceId id) const noexcept;
  [[nodiscard]] SnapZone active_snap_preview() const noexcept {
    return m_SnapPreviewZone;
  }
  /// While a window is Shift-dragged: the window it would join as a tab.
  [[nodiscard]] raster::SurfaceId group_drop_target() const noexcept {
    return m_GroupDropTarget;
  }
  [[nodiscard]] const DragGhostEffect &drag_ghost() const noexcept {
    return m_DragGhost;
  }
  [[nodiscard]] std::size_t active_drop_pulse_count() const noexcept {
    return m_DropPulses.size();
  }
  [[nodiscard]] bool is_animating() const noexcept { return m_Animating; }
  [[nodiscard]] bool switcher_active() const noexcept { return m_SwitcherActive; }
  /// Alt+Tab: the window that gets the focus when Alt is let go (0: none).
  [[nodiscard]] raster::SurfaceId switcher_selection() const noexcept {
    return m_SwitcherActive && m_SwitcherIndex < m_SwitcherOrder.size()
               ? m_SwitcherOrder[m_SwitcherIndex]
               : 0;
  }
  /// Card of the i-th window in the switcher; empty when scrolled out of view.
  [[nodiscard]] raster::RectF switcher_card(std::size_t i) const;

  /// Syncs workspace interactivity (hides/disables windows on inactive boards).
  void sync_workspace_interactivity();

  /// Workspaces the panel does not show (bit per index): the keyboard, the wheel
  /// and gestures step over them, and Super+digit counts only what is shown.
  void set_hidden_workspaces(std::uint32_t mask) noexcept { m_HiddenSpaces = mask; }
  [[nodiscard]] std::vector<WorkspaceId> shown_workspaces() const;

  /// Its place and size are its own: not maximized, snapped or tiled.
  [[nodiscard]] bool is_floating(raster::SurfaceId id) const;

  /// An app asks to maximize / restore or to minimize its window (a button in
  /// its own header): the same as the buttons of the title bar.
  void ask_maximized(raster::SurfaceId id, bool maximized);
  void ask_minimized(raster::SurfaceId id);

  /// The panel is a column over the whole height: no top bar above the windows.
  [[nodiscard]] bool beside_column() const noexcept { return m_Workarea.y < 0.5f; }

private:
  /// The keyboard goes with what is on screen: if the focused window went out of
  /// sight, the last used one of the active workspace takes over, or nobody.
  void refocus_shown();
  /// `id` stands in a tiled workspace, which places it.
  [[nodiscard]] bool is_tiled(raster::SurfaceId id) const;
  void relayout_if_tiled(raster::SurfaceId id);
  /// Tabs share one place: the side they are snapped to and the size to return to.
  void copy_placement(raster::SurfaceId from, raster::SurfaceId to);
  void apply_snap(raster::SurfaceId id, SnapZone zone);
  void render_switcher_hud(raster::ICanvas2D &canvas);
  void open_switcher();
  void close_switcher(bool pick);
  /// Hover and click on the switcher's cards. True: the event was for them.
  bool handle_switcher_pointer(const input::InputEvent &event);
  bool handle_no_answer_card(const input::InputEvent &event);
  void render_no_answer_cards(raster::ICanvas2D &canvas);
  void draw_label(raster::ICanvas2D &canvas, raster::RectF r, std::string text,
                  float size, int weight, raster::Color color, bool centered);
  /// Keeps m_FocusOrder in step with the scene, whoever moved the focus.
  void note_focus();
  /// `leaving` had the focus and goes away: the window used before it gets it.
  void pass_focus_on(raster::SurfaceId leaving);
  void render_overview_strip(raster::ICanvas2D &canvas);
  void render_overview_drag_ghost(raster::ICanvas2D &canvas);
  /// Overview click / drag-to-workspace. Returns true if the event was consumed.
  bool handle_overview_pointer(const input::InputEvent &event);
  struct OverviewHit {
    std::optional<WorkspaceId> workspace; // card under the pointer
    raster::SurfaceId window = 0;         // preview (in a card) or expose window
  };
  [[nodiscard]] OverviewHit overview_hit(float x, float y) const;
  bool handle_wm_shortcut(const input::KeyInputEvent &key,
                          std::vector<raster::SceneEvent> &out_events);
  bool handle_touchpad_gesture(const input::TouchpadSwipeEvent &ev);

  [[nodiscard]] WorkspaceId next_workspace(bool forward) const;
  std::uint32_t m_HiddenSpaces = 0;

  struct TabGroup {
    std::vector<raster::SurfaceId> members;
    raster::SurfaceId active = 0;
  };
  [[nodiscard]] TabGroup *find_tab_group(raster::SurfaceId id) noexcept;
  [[nodiscard]] const TabGroup *find_tab_group(raster::SurfaceId id) const noexcept;
  void remove_from_tab_group(raster::SurfaceId id);
  void sync_group_chrome(const TabGroup &group);

  raster::CompositorScene &m_Scene;
  /// A resized screen is followed at once, without the glide.
  void follow_screen_size();

  raster::RectF m_Workarea;
  SpringRect m_WorkareaShown; // what is painted while m_Workarea changes
  float m_ScreenW = 0.0f, m_ScreenH = 0.0f;
  std::function<void(float)> m_PanelWidth;
  LayoutConfig m_LayoutCfg;
  WorkspaceManager m_Workspaces;
  std::unique_ptr<IWindowGroupingPolicy> m_GroupingPolicy;
  std::vector<TabGroup> m_TabGroups;

  std::unordered_map<raster::SurfaceId, WindowVisualState> m_Visuals;
  std::unordered_map<raster::SurfaceId, raster::RectF> m_SavedFloatingRects;
  std::unordered_map<raster::SurfaceId, SnapZone> m_SnappedZones;
  std::vector<ShellHookEvent> m_PendingShellHooks;
  std::vector<raster::SurfaceId> m_FocusOrder; // most recently used first

  struct CloseQuestion {
    float waited = 0.0f; // seconds
    bool no_answer = false;
  };
  std::unordered_map<raster::SurfaceId, CloseQuestion> m_CloseQuestions;
  std::vector<raster::SurfaceId> m_CloseQuestionsToSend;
  std::vector<raster::SurfaceId> m_AbandonedWindows;
  std::function<void(raster::ICanvas2D &)> m_TopmostOverlay;
  raster::SurfaceId m_OverlaySurface = 0;
  std::function<bool(float, float)> m_OverlayCaptures;
  std::function<std::optional<WorkspaceId>(float, float, bool)> m_WorkspaceDrop;

  /// Opens after the pointer rests on a maximize button: halves, quarters, full.
  struct SnapMenu {
    raster::SurfaceId window = 0;
    float rest = 0.0f; // seconds on the button
    bool open = false;
    raster::RectF button;
    raster::RectF rect;
    int hovered = -1;
  };
  SnapMenu m_SnapMenu;
  /// True when the event belongs to the menu. May append a maximize action.
  bool handle_snap_menu(const input::InputEvent &event,
                        std::vector<raster::SceneEvent> &out);
  void render_snap_menu(raster::ICanvas2D &canvas);
  bool m_OverlayHover = false; // last pointer event went to the overlay
  bool m_OverlayPress = false; // a press went there: so does its release
  /// Nullopt: not an overlay event, route it normally.
  std::optional<std::vector<raster::SceneEvent>>
  route_overlay_input(const input::InputEvent &event);

  bool m_OverviewActive = false;
  bool m_Animating = false;

  // Overview: press on a window, drag it onto another workspace card.
  struct OverviewDrag {
    raster::SurfaceId window = 0;
    WorkspaceId from_workspace = 0;
    bool from_strip = false; // pressed on a card preview, not the expose grid
    float press_x = 0.0f;
    float press_y = 0.0f;
    bool dragging = false;
    std::optional<WorkspaceId> hover;
  };
  std::optional<OverviewDrag> m_OverviewDrag;
  void end_overview_drag();

  // Touchpad swipe & Super+Scroll workspace gesture state
  float m_GestureDx = 0.0f;
  float m_GestureDy = 0.0f;
  bool m_GestureTriggered = false;
  float m_ScrollWsAccum = 0.0f;

  // Visual Alt+Tab window switcher HUD
  bool m_SwitcherActive = false;
  std::vector<raster::SurfaceId> m_SwitcherOrder; // most recently used first
  std::size_t m_SwitcherIndex = 0;
  bool m_SwallowRelease = false; // of a press a card or the switcher took
  std::vector<input::KeyCode> m_ConsumedShortcutKeys;

  // Magnetic edge snap state while interactively moving a window
  raster::SurfaceId m_TrackedMoveWin = 0;
  // Shift + drag a window onto another one: they become a tab group.
  raster::SurfaceId m_GroupDropTarget = 0;
  [[nodiscard]] raster::SurfaceId group_target_at(float x, float y,
                                                  raster::SurfaceId moving) const;
  void render_group_drop_target(raster::ICanvas2D &canvas);
  [[nodiscard]] raster::SceneEvent configured_event(raster::SurfaceId id) const;
  SnapZone m_SnapPreviewZone = SnapZone::None;
  raster::RectF m_SnapPreviewRect;
  SpringFloat m_SnapPreviewAlpha{0.0f, 260.0f, 26.0f, 0.01f};

  // Tactile drag ghost & confirmation pulses
  DragGhostEffect m_DragGhost;
  std::vector<DropPulseEffect> m_DropPulses;
  float m_LastPointerX = 0.0f;
  float m_LastPointerY = 0.0f;
};

} // namespace giraffa::wm
