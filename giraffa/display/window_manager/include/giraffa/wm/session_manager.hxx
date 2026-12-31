#pragma once

#include <giraffa/config/session_config.hxx>
#include <giraffa/config/theme_engine.hxx>
#include <giraffa/input/events.hxx>
#include <giraffa/protocol/common_generated.h>
#include <giraffa/raster/canvas.hxx>
#include <giraffa/raster/rail_layout.hxx>
#include <giraffa/raster/shell_surface.hxx>
#include <giraffa/raster/window_theme.hxx>
#include <giraffa/vfs/launch_memory.hxx>
#include <giraffa/wm/widget_registry.hxx>
#include <giraffa/wm/wm_thread.hxx>
#include <giraffa/wm/workspace.hxx>

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace giraffa::raster {
class RasterEngine;
}

namespace giraffa::wm {

class WindowManager;

/// Tracked client window metadata kept by the session shell.
struct SessionWindowInfo {
  raster::SurfaceId id = 0;
  std::string title;
  std::string app_id;
  bool is_widget = false;
  bool minimized = false;
  bool focused = false;
  WorkspaceId workspace = 0;
  bool attention = false; // asked the user to look, not looked at yet
  bool was_maximized = false;
};

/// Filer: the file manager, also the system's Powerbox file picker.
inline constexpr std::string_view kFilerAppId = "giraffa-filer";

/// The Settings app (examples/settings), opened from the top bar and Ctrl+K.
inline constexpr std::string_view kSettingsAppId = "giraffa-settings";

struct SessionAppEntry {
  std::string app_id;
  std::string name;
  std::string category;
  bool is_widget = false;
  /// Widgets: manifest `[widget] slots` / `size` (see WidgetRegistry).
  std::vector<std::string> slots;
  std::string size;
};

/// Which apps are running, on the desktop, and recently used: what the Apps
/// window shows on its cards.
struct AppStatusSnapshot {
  std::vector<std::string> running;
  std::vector<std::string> on_desktop;
  std::vector<std::string> recent; // most recent first
  bool operator==(const AppStatusSnapshot &) const = default;
};

// ---- Typed actions emitted by SessionManager for the WM thread / host ----

struct SessionActionSwitchBoard {
  WorkspaceId workspace = 0;
};

struct SessionActionSetWorkarea {
  raster::RectF workarea;
};

struct SessionActionSetWindowTheme {
  raster::WindowTheme theme;
};

/// Pushes app status to a surface that asked for it (`want_app_status`).
struct SessionActionNotifyAppStatus {
  raster::SurfaceId surface_id = 0;
  AppStatusSnapshot status;
};

/// The user clicked an app-published tray / Quick Settings item: tell the
/// owning connection (and only it).
struct SessionActionActivateShellItem {
  std::uint64_t client = 0;
  std::string item_id;
};

/// Powerbox answer for connection `client`'s RequestFilePick.
struct SessionActionFilePicked {
  std::uint64_t client = 0;
  std::uint64_t request_id = 0;
  std::string uri; // file://..., empty = cancelled
};

/// Settings saved for an app's page: tell that app's connections.
struct SessionActionNotifySettingsChanged {
  std::vector<std::uint64_t> clients;
  std::string page_id;
};

struct SessionActionNotifyPresentationMode {
  raster::SurfaceId surface_id = 0;
  protocol::SurfacePresentationMode mode =
      protocol::SurfacePresentationMode::Window;
};

struct SessionActionSetWindowMaximized {
  raster::SurfaceId surface_id = 0;
  bool maximized = false;
  bool merge_header = true;
  raster::RectF workarea;
};

struct SessionActionCloseWindow {
  raster::SurfaceId surface_id = 0;
};

struct SessionActionMinimizeWindow {
  raster::SurfaceId surface_id = 0;
};

struct SessionActionSetWindowVisibility {
  raster::SurfaceId surface_id = 0;
  bool visible = true;
  bool focus = false;
};

/// Docks a live client surface framelessly inside its `┐`-panel widget slot.
struct SessionActionDockWidget {
  raster::SurfaceId surface_id = 0;
  raster::RectF slot_rect;
  bool visible = true;
};

/// Restores a morphed widget back to a framed floating window.
struct SessionActionUndockWidget {
  raster::SurfaceId surface_id = 0;
  raster::RectF restore_rect{80.0f, 60.0f, 560.0f, 420.0f};
};

struct SessionActionResizeDesktop {
  std::uint32_t width = 0;
  std::uint32_t height = 0;
};

struct SessionActionSaveProject {
  WorkspaceId workspace = 0;
  std::string board_id;
  vfs::ProjectSnapshot base_snapshot;
};

struct SessionActionOpenProjectFile {
  std::string filename;
};

struct SessionActionFocusWindow {
  raster::SurfaceId surface_id = 0;
};

/// Moves a window (with its whole tab group) to another workspace.
struct SessionActionMoveWindow {
  raster::SurfaceId surface_id = 0;
  WorkspaceId workspace = 0;
};

/// Makes a window a tab right behind `after` (or moves it there within the group).
struct SessionActionGroupWindow {
  raster::SurfaceId surface_id = 0;
  raster::SurfaceId after = 0;
};

/// Takes a tab out of its group as a window of its own, `at` a point if given.
struct SessionActionDetachTab {
  raster::SurfaceId surface_id = 0;
  std::optional<std::pair<float, float>> at;
};

struct SessionActionLaunchApp {
  std::string app_id;
  std::vector<std::string> extra_args;
  /// Extra environment for this launch only (secrets go here, not in argv,
  /// which every local process can read).
  std::vector<std::pair<std::string, std::string>> extra_env;
  /// Set for a Powerbox picker launch: if the launch fails, the pick is
  /// cancelled so the asking app is not left waiting.
  std::string pick_token;
};

struct SessionActionOpenUri {
  std::string uri;
  std::string mime_type;
  bool is_dir = false;
};

struct SessionActionConfigureBoards {
  std::vector<config::BoardConfig> boards;
};

/// Moves a native `SurfaceRole::Widget` from the right rail onto the active Project Board.
struct SessionActionPinWidgetToBoard {
  raster::SurfaceId surface_id = 0;
  raster::RectF board_rect;
};

struct SessionActionToggleOverview {};

struct SessionActionToggleTiling {};

/// The keyboard goes to its next layout.
struct SessionActionNextLayout {};

using SessionAction = std::variant<
    SessionActionGroupWindow, SessionActionDetachTab,
    SessionActionSwitchBoard, SessionActionSetWorkarea,
    SessionActionSetWindowTheme, SessionActionNotifyPresentationMode,
    SessionActionSetWindowMaximized, SessionActionCloseWindow,
    SessionActionMinimizeWindow, SessionActionSetWindowVisibility, SessionActionDockWidget,
    SessionActionUndockWidget, SessionActionPinWidgetToBoard,
    SessionActionResizeDesktop, SessionActionSaveProject,
    SessionActionOpenProjectFile, SessionActionFocusWindow,
    SessionActionLaunchApp, SessionActionOpenUri, SessionActionConfigureBoards,
    SessionActionToggleOverview, SessionActionToggleTiling, SessionActionNextLayout,
    SessionActionNotifyAppStatus,
    SessionActionActivateShellItem, SessionActionNotifySettingsChanged,
    SessionActionFilePicked, SessionActionMoveWindow>;

/// Pure, OS- and transport-agnostic state machine for the GiraffaOS desktop
/// session shell (boards, monolithic `┐`-panel, themes, maximized header merge,
/// morphed widgets, Flow Shelf, and `.giraffa-project` triggers).
///
/// Produces immutable `ShellModel` snapshots for `ShellSurfaceContent` and
/// typed `SessionAction`s to execute on `WindowManager` / host services.
class SessionManager {
public:
  SessionManager(config::SessionConfig cfg, config::ThemePack theme,
                 config::ThemeLibrary themes,
                 bool native_libinput = false);

  [[nodiscard]] const config::SessionConfig &config() const noexcept {
    return m_Config;
  }
  [[nodiscard]] const config::ThemePack &theme() const noexcept {
    return m_Theme;
  }
  /// The frames of all windows, by the theme and the user's settings.
  [[nodiscard]] raster::WindowTheme window_theme() const;
  /// Tells the hour of the local time: with `scheme = "auto"` the desktop
  /// turns dark in the evening. Cheap to call often.
  [[nodiscard]] std::vector<SessionAction> set_hour(int hour);
  /// The layout in front, for the panel; empty when there is only one. True
  /// when the panel has to be drawn anew.
  bool set_keyboard_layout(std::string label, std::string name);
  /// The window that has the keyboard, 0: none.
  [[nodiscard]] raster::SurfaceId focused_window() const noexcept;
  [[nodiscard]] std::uint32_t viewport_width() const noexcept {
    return m_ViewportW;
  }
  [[nodiscard]] std::uint32_t viewport_height() const noexcept {
    return m_ViewportH;
  }
  [[nodiscard]] std::size_t active_board_index() const noexcept {
    return m_ActiveBoardIndex;
  }
  [[nodiscard]] bool rail_collapsed() const noexcept { return m_RailCollapsed; }
  /// What the user last chose with the panel toggle. Automatic changes (a
  /// maximized window, an arriving widget) do not count; main persists this.
  [[nodiscard]] bool rail_collapsed_choice() const noexcept {
    return m_RailCollapsedChoice;
  }
  /// Restores the saved choice at startup, before any window exists.
  /// Names the user gave to workspaces, by index; empty = never named.
  [[nodiscard]] std::vector<std::string> space_names() const;
  void restore_space_names(const std::vector<std::string> &names);
  /// What the panel calls a workspace: its own name, or the first program that
  /// was opened there, or "New space".
  [[nodiscard]] std::string space_title(std::size_t index) const;
  /// Bit per empty unnamed workspace beyond the one the column offers.
  [[nodiscard]] std::uint32_t hidden_spaces() const noexcept;
  void restore_rail_collapsed(bool collapsed) noexcept {
    m_RailCollapsed = collapsed;
    m_RailCollapsedChoice = collapsed;
  }
  [[nodiscard]] raster::SurfaceId maximized_surface() const noexcept {
    return m_MaximizedSurface;
  }
  [[nodiscard]] const std::string &status_text() const noexcept {
    return m_StatusText;
  }
  [[nodiscard]] const std::vector<std::string> &shelf_items() const noexcept {
    return m_ShelfItems;
  }
  [[nodiscard]] const std::vector<SessionWindowInfo> &windows() const noexcept {
    return m_Windows;
  }

  /// Active workarea (viewport minus top bar and right `┐`-panel rail).
  [[nodiscard]] raster::RectF compute_workarea() const noexcept;

  /// Screen-space live viewport rect for the `index`-th morphed widget in the `┐`-panel.
  [[nodiscard]] raster::RectF
  compute_morphed_widget_slot(std::size_t index) const noexcept;

  /// Builds an immutable `ShellModel` snapshot for `ShellSurfaceContent`.
  [[nodiscard]] std::shared_ptr<const raster::ShellModel>
  build_shell_model() const;

  // ---- Viewport & Window lifecycle ----

  std::vector<SessionAction> set_viewport(std::uint32_t width,
                                          std::uint32_t height);
  std::vector<SessionAction> on_window_created(raster::SurfaceId id,
                                               std::string title,
                                               std::string app_id = {},
                                               bool is_widget = false);
  void on_window_title_changed(raster::SurfaceId id, std::string title);
  /// The app wants the user to look at `id` (or no longer does). Ignored for a
  /// window that is in front already. Returns true if the panel changed.
  bool set_attention(raster::SurfaceId id, bool active);
  std::vector<SessionAction> on_window_destroyed(raster::SurfaceId id);

  // ---- Shell UI & WM Hooks ----

  /// Handles a semantic click on the native `┐`-panel shell surface.
  std::vector<SessionAction> handle_shell_click(std::string_view target_id,
                                                std::uint32_t modifiers = 0);

  /// Handles a typed WM/chrome hook (`ToggleMaximize`, `MorphToWidget`, `WorkspaceSwitched`, etc.).
  std::vector<SessionAction> handle_shell_hook(ShellHookEvent ev);

  // ---- Global Search & Command Launcher (Ctrl+K) ----

  [[nodiscard]] bool is_search_open() const noexcept { return m_SearchOpen; }
  [[nodiscard]] const std::string &search_query() const noexcept {
    return m_SearchQuery;
  }
  [[nodiscard]] std::size_t search_selected() const noexcept {
    return m_SearchSelected;
  }
  void open_search();
  void close_search() noexcept;
  void toggle_search();
  [[nodiscard]] std::vector<raster::ShellSearchResult>
  compute_search_results() const;

  /// Intercepts global session shortcuts (`Ctrl+K`) and consumes keyboard/text
  /// input while Global Search or Workspace Renaming is active.
  bool handle_global_input(const input::InputEvent &ev,
                           std::vector<SessionAction> &out_actions);

  // ---- Inline Workspace Renaming ----

  [[nodiscard]] bool is_renaming_workspace() const noexcept {
    return m_RenamingBoardIndex.has_value();
  }
  bool begin_rename_workspace(std::size_t index);
  std::vector<SessionAction> commit_rename_workspace();
  void cancel_rename_workspace() noexcept;
  /// Consumes keyboard/text events while inline workspace renaming is active.
  /// Returns true if the event was consumed by the rename editor.
  bool handle_rename_input(const input::InputEvent &ev,
                           std::vector<SessionAction> &out_actions);

  // ---- Project & Flow Shelf updates ----

  /// Switches to the first non-locked board matching `board_name`.
  std::optional<WorkspaceId> select_board_by_name(std::string_view board_name);

  void on_project_save_finished(bool ok, std::string_view file_name);
  void on_flow_transfer_finished(std::uint64_t transfer_id,
                                 std::string_view target_id);
  void on_flow_item_received(std::string item_label, std::string status_note);

  void set_launchers(std::vector<raster::ShellAppLauncher> launchers) {
    m_Launchers = std::move(launchers);
  }
  [[nodiscard]] const std::vector<raster::ShellAppLauncher> &
  launchers() const noexcept {
    return m_Launchers;
  }
  /// Pins (or moves, if already pinned) a launcher in the side panel.
  /// Returns true if the launcher list changed.
  bool pin_launcher(raster::ShellAppLauncher item,
                    std::optional<std::size_t> insert_index = std::nullopt);
  bool unpin_launcher(std::size_t index);
  bool unpin_launcher_by_ref(std::string_view ref);
  bool move_launcher(std::size_t from, std::size_t to);
  [[nodiscard]] std::optional<std::size_t>
  find_launcher_by_ref(std::string_view ref) const noexcept;
  /// Pin position for a drop at `local_y` (desktop surface coordinates).
  [[nodiscard]] std::size_t compute_pin_insert_index(float local_y) const;

  /// Reorders a docked morphed/native widget inside the right `┐`-panel rail.
  std::vector<SessionAction> reorder_morphed_widget(raster::SurfaceId sid,
                                                    std::size_t target_index);
  /// Pins a native widget (or pops out a morphed window) at desktop `(x, y)`.
  std::vector<SessionAction> pin_widget_at(raster::SurfaceId sid, float x,
                                           float y);
  [[nodiscard]] std::size_t
  compute_rail_insert_index(float local_y) const noexcept;

  std::vector<SessionAction> move_window_to_board(raster::SurfaceId sid,
                                                  std::size_t board_index);
  /// A window's row dropped in the column: onto another row ("rail-tab-<id>",
  /// it becomes a tab right behind that one), between rows ("rail-gap-<id>",
  /// "rail-gap-end": a window of its own, listed there) or onto a workspace
  /// ("board-drop-<index>"). A row is one window, so a tab moves alone; in the
  /// collapsed panel an icon stands for all its tabs, and they move together.
  [[nodiscard]] std::vector<SessionAction>
  drop_window_row(std::string_view target, raster::SurfaceId id);
  [[nodiscard]] std::string app_id_of(raster::SurfaceId sid) const;

  /// Geometry of the panel as it is now (`expanded_rail_layout`: as it would
  /// be when open, which is where widget slots live).
  [[nodiscard]] raster::RailLayout rail_layout() const noexcept;
  [[nodiscard]] raster::RailLayout expanded_rail_layout() const noexcept;

private:
  static constexpr std::size_t kMaxBoards = 9; // one per Super+digit

  [[nodiscard]] bool is_space_empty(std::size_t index) const noexcept;
  [[nodiscard]] bool is_space_named(std::size_t index) const noexcept;
  void name_spaces();
  [[nodiscard]] std::string program_name(std::string_view app_id) const;

public:
  void set_widget_catalog(std::vector<raster::ShellWidgetCatalogItem> catalog) {
    m_WidgetCatalog = std::move(catalog);
  }
  /// Installed manifests; widget entries also become External providers in
  /// the widget registry.
  void set_installed_apps(std::vector<SessionAppEntry> apps);

  // ---- Widgets: slots and providers ----
  [[nodiscard]] const WidgetRegistry &widgets() const noexcept { return m_Widgets; }
  /// Puts widget `id` into `slot`. Built-ins change shell state; external
  /// widgets are launched (and dock on arrival). Unknown ids or slots the
  /// widget does not support are refused with a status message.
  std::vector<SessionAction> place_widget(std::string_view id, WidgetSlot slot);
  /// Removes a built-in widget from `slot`. Returns false if it was not there.
  bool remove_widget(std::string_view id, WidgetSlot slot);
  /// Size of a widget card on the desktop for the manifest's `size`.
  [[nodiscard]] static raster::RectF desktop_widget_size(WidgetSize size) noexcept;
  /// Where the next desktop widget of `size` goes: a grid left of the
  /// built-in widget column, top to bottom, not overlapping other widgets.
  [[nodiscard]] raster::RectF next_desktop_widget_rect(WidgetSize size) const;
  [[nodiscard]] bool is_widget_placed(std::string_view id,
                                      WidgetSlot slot) const noexcept;
  [[nodiscard]] const std::vector<SessionAppEntry> &
  installed_apps() const noexcept {
    return m_InstalledApps;
  }

  // ---- Quick Settings, Tray & Notification Center ----
  [[nodiscard]] const raster::ShellQuickSettings &
  quick_settings() const noexcept {
    return m_Quick;
  }
  void push_notification(std::string title, std::string body,
                         std::string app_id = {});
  void clear_notifications() noexcept { m_Notifications.clear(); }
  [[nodiscard]] const std::vector<raster::ShellNotification> &
  notifications() const noexcept {
    return m_Notifications;
  }

  // ---- Desktop Stage Widgets & Pins ----
  /// Handles a `shell://` request from a client (OpenObject), e.g. the Apps
  /// window: `shell://pin/<app_id>`, `shell://unpin/<app_id>`,
  /// `shell://widget/<app_id>`. Only installed app ids are accepted.
  /// Returns nullopt when `uri` is not a recognised shell request.
  std::optional<std::vector<SessionAction>> handle_shell_uri(std::string_view uri);

  // ---- Powerbox file picker ----
  /// Connection `client` asks the user to choose a file / folder. Launches
  /// Filer in pick mode with the one-time `token`; a pending pick of the same
  /// connection is cancelled first.
  [[nodiscard]] std::vector<SessionAction>
  begin_file_pick(std::uint64_t client, std::uint64_t request_id, std::string title,
                  std::vector<std::string> accept, bool folder, std::string token);
  /// The picker reports the choice for `token` (empty uri = cancelled). Only
  /// file:// URIs are passed on; unknown tokens do nothing.
  [[nodiscard]] std::vector<SessionAction> complete_file_pick(std::string_view token,
                                                              std::string uri);
  /// A file for the program `app_id` that is there already: it gets the file as
  /// one it had asked for, with the request 0, and its window comes to the
  /// front. Nothing when it has no window.
  [[nodiscard]] std::vector<SessionAction> hand_over_file(std::string_view app_id, std::string_view uri);
  /// The connection went away: forget its picks.
  void forget_client_file_picks(std::uint64_t client);
  [[nodiscard]] std::size_t pending_file_picks() const noexcept { return m_FilePicks.size(); }

  /// Applies settings saved by the Settings app that work without a restart
  /// (theme, window buttons, grouping, focus accent, merged header, wallpaper
  /// fit). Paths, keyboard and file settings keep their startup values.
  [[nodiscard]] std::vector<SessionAction> apply_settings(const config::SessionConfig &next);

  /// Arguments for `giraffa-filer --apps`: running / on-desktop / recent app ids
  /// at launch time (live updates follow via `AppStatusChanged`).
  [[nodiscard]] std::vector<std::string> apps_window_args() const;

  [[nodiscard]] AppStatusSnapshot app_status() const;

  /// `surface` was created with `want_app_status`: it gets the current status
  /// on the next take_app_status_updates() and every change after that.
  void subscribe_app_status(raster::SurfaceId surface);

  /// Notify actions for subscribers: everyone when the status changed since the
  /// last call, plus new subscribers. Call after any state change.
  [[nodiscard]] std::vector<SessionAction> take_app_status_updates();

  static constexpr std::size_t kMaxRecentApps = 6;

  /// Items one connection may publish (tray + Quick Settings together).
  static constexpr std::size_t kMaxShellItemsPerClient = 4;

  /// Applies an app's PublishShellItem. Items are keyed by (client, item_id),
  /// so a client can only change or remove its own. Returns false when the
  /// item was refused (per-client limit) or a removal matched nothing.
  bool apply_shell_item(const raster::ShellItemUpdate &update);

  /// Drops every item of a disconnected client.
  void remove_client_shell_items(std::uint64_t client);

  /// Number of app-published items, for tests and diagnostics.
  [[nodiscard]] std::size_t shell_item_count() const noexcept {
    return m_ShellItems.size();
  }

  /// Records that `app_id` was used, for the Apps window's "Recent" row.
  void note_app_used(std::string_view app_id);
  [[nodiscard]] const std::vector<std::string> &recent_apps() const noexcept {
    return m_RecentApps;
  }
  /// Seeds Recent from persisted launch memory (most recent first).
  void set_recent_apps(std::vector<std::string> ids);
  /// Bumped by every note_app_used(); the host persists Recent when it changes.
  [[nodiscard]] std::uint64_t recent_epoch() const noexcept {
    return m_RecentEpoch;
  }

  bool pin_to_desktop(raster::ShellDesktopPin item);
  bool unpin_from_desktop(std::string_view app_id);
  [[nodiscard]] bool is_on_desktop(std::string_view app_id) const noexcept;
  [[nodiscard]] bool is_app_running(std::string_view app_id) const noexcept;
  [[nodiscard]] const std::vector<raster::ShellDesktopPin> &
  desktop_pins() const noexcept {
    return m_DesktopPins;
  }
  void set_desktop_pins(std::vector<raster::ShellDesktopPin> pins) {
    m_DesktopPins = std::move(pins);
  }
  void set_available_wallpapers(std::vector<std::string> paths) {
    m_AvailableWallpapers = std::move(paths);
  }
  /// Appends a wallpaper path/URI to the cycler list if not already present.
  void add_available_wallpaper(std::string path);
  /// Sets wallpaper path globally or for the active workspace only (empty = solid).
  void set_wallpaper(std::string path, bool current_workspace_only = false);
  /// Restores a persisted wallpaper for a specific board id (or global when empty).
  /// For a workspace that is not there yet it waits until that one is added.
  void set_board_wallpaper(std::string_view board_id, std::string path);
  /// Wallpapers of workspaces that have not been added yet (board id -> path).
  [[nodiscard]] const std::map<std::string, std::string> &saved_wallpapers() const noexcept {
    return m_SavedWallpapers;
  }
  /// The image the wallpaper source (file / carousel / url) shows now. Kept
  /// apart from the user's own choice, which "manual" goes back to.
  void set_source_wallpaper(std::string path) { m_SourceWallpaper = std::move(path); }
  /// The active workspace's wallpaper. While a wallpaper source other than
  /// "manual" is configured (file / carousel / url), it wins on every
  /// workspace; hand-picked per-workspace images are kept for "manual".
  [[nodiscard]] std::string active_wallpaper() const;
  void set_wallpaper_mode(std::string mode) { m_Config.wallpaper_mode = std::move(mode); }
  [[nodiscard]] bool widget_picker_open() const noexcept {
    return m_WidgetPickerOpen;
  }
  /// Rolls back a pending widget launch if the app failed to start.
  void cancel_pending_widget_launch(std::string_view app_id);
  /// Returns true if a widget with `app_id` is currently active or being launched.
  [[nodiscard]] bool is_widget_active(std::string_view app_id) const noexcept;
  void set_status(std::string text) { m_StatusText = std::move(text); }
  void set_frame_counter(std::uint64_t frames) noexcept {
    m_FrameCounter = frames;
  }

private:
  void append_redock_actions(std::vector<SessionAction> &actions) const;
  /// The window comes to the front, wherever it was: from its board, from
  /// being minimized, maximized again when it had been.
  std::vector<SessionAction> bring_to_front(raster::SurfaceId id);
  /// Another tab of the maximized group takes over the merged header.
  void claim_merged_header(raster::SurfaceId id);
  std::vector<SessionAction>
  execute_search_result(const raster::ShellSearchResult &res, bool pin_only);
  [[nodiscard]] const SessionWindowInfo *
  find_window(raster::SurfaceId id) const noexcept;
  [[nodiscard]] raster::ShellInfoCard
  os_service_info(std::string_view service_id) const;

  config::SessionConfig m_Config;
  config::ThemePack m_Theme;
  config::ThemeLibrary m_Themes;
  std::vector<config::ThemeInfo> m_AvailableThemes;
  bool m_Night = false;
  bool m_NativeLibinput = false;

  std::uint32_t m_ViewportW = 1280;
  std::uint32_t m_ViewportH = 720;
  std::size_t m_ActiveBoardIndex = 0;
  std::optional<std::size_t> m_RenamingBoardIndex;
  std::string m_RenameBuffer;
  std::string m_SourceWallpaper;
  std::string m_KeyboardLabel;
  std::string m_KeyboardName;
  std::map<std::string, std::string> m_SavedWallpapers;
  struct TabGroupInfo {
    std::vector<raster::SurfaceId> members;
    raster::SurfaceId active = 0;
  };
  bool handle_shell_input(const input::InputEvent &ev,
                          std::vector<SessionAction> &out_actions);
  std::vector<input::KeyCode> m_ConsumedKeys; // held, and their press was ours
  /// In front of the user: focused, not minimized, on the active workspace.
  [[nodiscard]] bool is_seen(const SessionWindowInfo &w) const noexcept;
  /// Windows looked at since the last event no longer ask for attention.
  void settle_attention() noexcept;
  std::map<raster::SurfaceId, std::vector<objects::LiveWidget>> m_TitlebarWidgets;
  std::vector<TabGroupInfo> m_TabGroups; // mirrors the WM (TabGroupChanged)
  [[nodiscard]] const TabGroupInfo *tab_group_of(raster::SurfaceId id) const noexcept;
  /// Windows as the panel lists them: tabs together, in their order.
  [[nodiscard]] std::vector<const SessionWindowInfo *> listed_windows() const;
  void place_window(raster::SurfaceId id, raster::SurfaceId next_to, bool behind);
  void forget_tab(raster::SurfaceId id);
  config::BoardConfig &append_board();
  /// Keeps one empty workspace at the end once the last one is used.
  void ensure_spare_board(std::vector<SessionAction> &actions);
  bool m_RailCollapsed = true;
  bool m_RailCollapsedChoice = true;
  bool m_RailCollapsedBeforeMax = false;
  bool m_OverviewActive = false;
  bool m_TilingActive = false;
  raster::SurfaceId m_MaximizedSurface = 0;
  std::unordered_map<std::string, std::string> m_AutoSpaceNames; // by board id
  std::string m_StatusText;
  std::vector<std::string> m_ShelfItems;
  std::vector<raster::ShellAppLauncher> m_Launchers;
  std::vector<raster::ShellWidgetCatalogItem> m_WidgetCatalog;
  std::vector<SessionAppEntry> m_InstalledApps;
  /// Widgets being launched, and the slot each will land in when its
  /// surface arrives (Rail: docked into the panel, Desktop: pinned on it).
  std::unordered_map<std::string, WidgetSlot> m_PendingWidgetLaunches;
  /// External widget windows on the desktop and the rect given to each.
  std::unordered_map<raster::SurfaceId, raster::RectF> m_DesktopWidgetRects;
  struct PendingFilePick {
    std::uint64_t client = 0;
    std::uint64_t request_id = 0;
    std::string token;
  };
  std::vector<PendingFilePick> m_FilePicks;
  std::vector<std::string> m_AvailableWallpapers;
  bool m_WidgetPickerOpen = false;
  std::size_t m_BoardWidgetCount = 0;
  std::vector<SessionWindowInfo> m_Windows;
  std::vector<std::pair<raster::SurfaceId, std::string>> m_MorphedWidgets;
  std::uint64_t m_FrameCounter = 0;

  // Quick Settings, Notifications, Desktop Widgets & Ctrl+K Search
  raster::ShellQuickSettings m_Quick;
  std::vector<raster::ShellNotification> m_Notifications;
  std::uint64_t m_NextNotifId = 1;
  WidgetRegistry m_Widgets = WidgetRegistry::with_builtins();
  /// Built-in widgets on the desktop, in display order.
  std::vector<std::string> m_DesktopBuiltins;
  std::vector<raster::ShellDesktopPin> m_DesktopPins;
  bool m_SearchOpen = false;
  std::string m_SearchQuery;
  std::size_t m_SearchSelected = 0;
  std::vector<std::string> m_RecentApps; // most recent first
  std::uint64_t m_RecentEpoch = 0;
  std::vector<raster::SurfaceId> m_AppStatusSubscribers;

  struct ShellItem {
    std::uint64_t serial = 0; // stable hit id "ext-item:<serial>"
    raster::ShellItemUpdate data;
  };
  std::vector<ShellItem> m_ShellItems; // publish order
  std::uint64_t m_NextShellItemSerial = 1;
  std::vector<raster::SurfaceId> m_AppStatusNewSubscribers;
  AppStatusSnapshot m_LastAppStatus;
};

/// Executes a WM/Scene-targeted `SessionAction` on the WM thread.
/// Returns true if handled; returns false for host-level actions
/// (`SessionActionSaveProject`, `SessionActionOpenProjectFile`).
bool apply_wm_action(const SessionAction &action, raster::RasterEngine &engine,
                     WindowManager &wm, raster::SurfaceId desktop_surface_id);

} // namespace giraffa::wm
