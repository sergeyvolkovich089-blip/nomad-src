#include <giraffa/wm/session_manager.hxx>

#include <giraffa/config/settings_registry.hxx>
#include <giraffa/raster/raster_engine.hxx>
#include <giraffa/wm/window_manager.hxx>

#include <algorithm>
#include <utility>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>

namespace giraffa::wm {
namespace {


std::string current_hhmm() {
  const auto now = std::chrono::system_clock::now();
  const std::time_t tt = std::chrono::system_clock::to_time_t(now);
  std::tm tm{};
  localtime_r(&tt, &tm);
  char buf[16];
  std::snprintf(buf, sizeof(buf), "%02d:%02d", tm.tm_hour, tm.tm_min);
  return std::string(buf);
}

std::string to_lower_copy(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (unsigned char c : sv) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

raster::Color color_or(const std::string &hex, raster::Color fb = {}) {
  return raster::parse_hex_color(hex, fb);
}

std::optional<std::uint64_t> parse_u64(std::string_view sv) noexcept {
  if (sv.empty()) {
    return std::nullopt;
  }
  std::uint64_t val = 0;
  const auto *begin = sv.data();
  const auto *end = sv.data() + sv.size();
  const auto [ptr, ec] = std::from_chars(begin, end, val);
  if (ec != std::errc{} || ptr != end) {
    return std::nullopt;
  }
  return val;
}

} // namespace

SessionManager::SessionManager(config::SessionConfig cfg,
                               config::ThemePack theme, config::ThemeLibrary themes,
                               bool native_libinput)
    : m_Config(std::move(cfg)), m_Theme(std::move(theme)),
      m_Themes(std::move(themes)), m_AvailableThemes(m_Themes.list()),
      m_NativeLibinput(native_libinput),
      m_RailCollapsed(m_Config.panel_right_collapsed),
      m_RailCollapsedChoice(m_Config.panel_right_collapsed) {
  for (std::size_t i = 0; i < m_Config.boards.size(); ++i) {
    if (!m_Config.boards[i].locked) {
      m_ActiveBoardIndex = i;
      break;
    }
  }
  m_StatusText = "Loaded " + m_Theme.tokens.title + " (" +
                 std::to_string(window_theme().titlebar_height) + "px header)";
  m_FilerSync.last_sync_time = current_hhmm();
}

const SessionWindowInfo *
SessionManager::find_window(raster::SurfaceId id) const noexcept {
  for (const auto &w : m_Windows) {
    if (w.id == id) {
      return &w;
    }
  }
  return nullptr;
}

bool SessionManager::is_widget_active(std::string_view app_id) const noexcept {
  if (app_id.empty()) {
    return false;
  }
  if (m_PendingWidgetLaunches.find(std::string(app_id)) !=
      m_PendingWidgetLaunches.end()) {
    return true;
  }
  return std::any_of(m_Windows.begin(), m_Windows.end(),
                     [app_id](const SessionWindowInfo &w) {
                       return w.is_widget && w.app_id == app_id;
                     });
}

raster::ShellInfoCard
SessionManager::os_service_info(std::string_view service_id) const {
  std::string title(service_id);
  std::string kind = "OS Service";
  std::string detail = "active";
  std::string action_id;
  std::string action_label;

  if (service_id == "compositor") {
    title = "Giraffa Compositor";
    kind = "Vulkan / Mode 1+2";
    detail = "Frames: " + std::to_string(m_FrameCounter);
  } else if (service_id == "input_hal") {
    title = "Input HAL";
    kind = "libinput / evdev";
    detail = m_NativeLibinput ? "native libinput" : "host wayland input";
  } else if (service_id == "powerbox") {
    title = "Powerbox Broker";
    kind = "OsHandle IPC";
    detail = "Windows: " + std::to_string(m_Windows.size()) +
             " | Shelf: " + std::to_string(m_ShelfItems.size());
    if (!m_ShelfItems.empty()) {
      action_id = "sys-clear-shelf";
      action_label = "Clear Shelf";
    }
  } else if (service_id == "vfs_trash") {
    title = "VFS & Trash Policy";
    kind = "ITrashPolicy";
    detail = "policy: " + m_Config.trash_policy +
             " | shred: " + std::to_string(m_Config.shredder_passes) + "x";
    action_id = "sys-cycle-trash";
    action_label = "Cycle Policy";
  } else if (service_id == "theme_engine") {
    title = "Theme Engine";
    kind = "HTML+CSS Pack";
    detail = m_Theme.tokens.title + " (" +
             std::to_string(m_AvailableThemes.size()) + " installed)";
    if (m_AvailableThemes.size() > 1) {
      action_id = "btn-cycle-theme";
      action_label = "Next Theme";
    }
  }

  return raster::ShellInfoCard{title, kind, detail, action_id, action_label};
}

raster::RectF SessionManager::compute_workarea() const noexcept {
  const float rail_w = static_cast<float>(
      m_RailCollapsed ? m_Config.panel_right_collapsed_width()
                      : m_Config.panel_right_width);
  const float top_h =
      m_Config.column_panel() ? 0.0f : static_cast<float>(m_Config.panel_top_height);
  return raster::RectF{
      m_Config.panel_on_left() ? rail_w : 0.0f, top_h,
      std::max(100.0f, static_cast<float>(m_ViewportW) - rail_w),
      std::max(100.0f, static_cast<float>(m_ViewportH) - top_h)};
}

raster::RectF
SessionManager::compute_morphed_widget_slot(std::size_t index) const noexcept {
  // Slots belong to the open panel; a collapsed panel hides its widgets
  // (append_redock_actions) without resizing them.
  const raster::RectF card = expanded_rail_layout().widget_rect(index);
  return raster::RectF{card.x + 1.0f,
                       card.y + raster::RailLayout::kWidgetHeaderH,
                       std::max(32.0f, card.width - 2.0f),
                       raster::RailLayout::kWidgetBodyH};
}

raster::RailLayout SessionManager::expanded_rail_layout() const noexcept {
  const float w = static_cast<float>(m_Config.panel_right_width);
  const float bar = static_cast<float>(m_Config.panel_top_height);
  raster::RailLayout g;
  g.x = m_Config.panel_on_left() ? 0.0f : static_cast<float>(m_ViewportW) - w;
  g.top = m_Config.column_panel() ? 0.0f : bar;
  g.width = w;
  g.bottom = static_cast<float>(m_ViewportH);
  g.collapsed = false;
  g.boards = m_Config.boards.size();
  g.widgets = m_MorphedWidgets.size();
  g.column = m_Config.column_panel();
  g.bar = bar;
  g.active = m_ActiveBoardIndex;
  g.hidden = hidden_spaces();
  g.keyboard = !m_KeyboardLabel.empty();
  return g;
}

bool SessionManager::set_keyboard_layout(std::string label, std::string name) {
  if (label == m_KeyboardLabel && name == m_KeyboardName) return false;
  m_KeyboardLabel = std::move(label);
  m_KeyboardName = std::move(name);
  return true;
}

raster::SurfaceId SessionManager::focused_window() const noexcept {
  for (const auto &w : m_Windows) {
    if (w.focused) return w.id;
  }
  return 0;
}

bool SessionManager::is_space_empty(std::size_t index) const noexcept {
  return std::none_of(m_Windows.begin(), m_Windows.end(),
                      [index](const SessionWindowInfo &w) {
                        return !w.is_widget &&
                               w.workspace == static_cast<WorkspaceId>(index);
                      });
}

bool SessionManager::is_space_named(std::size_t index) const noexcept {
  // "Workspace 3" is what an unnamed one is called.
  constexpr std::string_view kDefault = "Workspace ";
  const std::string_view name = m_Config.boards[index].name;
  return !name.starts_with(kDefault) || name.size() == kDefault.size() ||
         name.find_first_not_of("0123456789", kDefault.size()) != name.npos;
}

std::string SessionManager::space_title(std::size_t index) const {
  const auto &b = m_Config.boards[index];
  if (!m_Config.column_panel() || b.locked || is_space_named(index)) {
    return b.name;
  }
  const auto it = m_AutoSpaceNames.find(b.id);
  return it != m_AutoSpaceNames.end() ? it->second : "New space";
}

std::uint32_t SessionManager::hidden_spaces() const noexcept {
  if (!m_Config.column_panel()) {
    return 0;
  }
  auto fresh = [this](std::size_t i) {
    return !m_Config.boards[i].locked && !is_space_named(i) && is_space_empty(i);
  };
  const std::size_t n = std::min<std::size_t>(m_Config.boards.size(), 32);
  bool offered = m_ActiveBoardIndex < n && fresh(m_ActiveBoardIndex);
  std::uint32_t hidden = 0;
  for (std::size_t i = 0; i < n; ++i) {
    if (i == m_ActiveBoardIndex || !fresh(i)) continue;
    if (offered) hidden |= 1U << i;
    offered = true;
  }
  return hidden;
}

void SessionManager::name_spaces() {
  for (std::size_t i = 0; i < m_Config.boards.size(); ++i) {
    const auto &id = m_Config.boards[i].id;
    const auto first = std::find_if(
        m_Windows.begin(), m_Windows.end(), [i](const SessionWindowInfo &w) {
          return !w.is_widget && w.workspace == static_cast<WorkspaceId>(i);
        });
    if (first == m_Windows.end()) {
      m_AutoSpaceNames.erase(id);
      continue;
    }
    if (m_AutoSpaceNames.contains(id)) {
      continue; // named after its first program for as long as it is in use
    }
    std::string name = program_name(first->app_id);
    if (name.empty()) name = first->title;
    if (!name.empty()) m_AutoSpaceNames.emplace(id, std::move(name));
  }
}

std::string SessionManager::program_name(std::string_view app_id) const {
  for (const auto &app : m_InstalledApps) {
    if (app.app_id == app_id && !app.name.empty()) return app.name;
  }
  // "org.mozilla.firefox" -> "Firefox"
  std::string name(app_id.substr(app_id.rfind('.') + 1));
  if (!name.empty()) {
    name[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(name[0])));
  }
  return name;
}

std::vector<std::string> SessionManager::space_names() const {
  std::vector<std::string> names;
  for (std::size_t i = 0; i < m_Config.boards.size(); ++i) {
    const auto &b = m_Config.boards[i];
    names.push_back(!b.locked && is_space_named(i) ? b.name : std::string{});
  }
  while (!names.empty() && names.back().empty()) names.pop_back();
  return names;
}

void SessionManager::restore_space_names(const std::vector<std::string> &names) {
  for (std::size_t i = 0; i < std::min(names.size(), kMaxBoards); ++i) {
    while (m_Config.boards.size() <= i) (void)append_board();
    if (!names[i].empty() && !m_Config.boards[i].locked) {
      m_Config.boards[i].name = names[i];
    }
  }
  if (!names.empty()) {
    std::vector<SessionAction> unused; // the caller configures the boards itself
    ensure_spare_board(unused);
  }
}

raster::RailLayout SessionManager::rail_layout() const noexcept {
  raster::RailLayout g = expanded_rail_layout();
  if (m_RailCollapsed) {
    g.collapsed = true;
    g.width = static_cast<float>(m_Config.panel_right_collapsed_width());
    g.x = m_Config.panel_on_left() ? 0.0f : static_cast<float>(m_ViewportW) - g.width;
  }
  return g;
}

void SessionManager::append_redock_actions(
    std::vector<SessionAction> &actions) const {
  for (std::size_t i = 0; i < m_MorphedWidgets.size(); ++i) {
    actions.push_back(SessionActionDockWidget{m_MorphedWidgets[i].first,
                                              compute_morphed_widget_slot(i),
                                              rail_layout().widget_visible(i)});
  }
}

std::shared_ptr<const raster::ShellModel>
SessionManager::build_shell_model() const {
  using namespace raster;
  auto m = std::make_shared<ShellModel>();
  m->style = ShellStyle::from_tokens(m_Theme.tokens);
  m->style.inner_radius =
      static_cast<float>(m_Config.panel_inner_corner_radius);
  if (m_Config.window_header_height != 0) {
    m->style.header_height = static_cast<float>(m_Config.window_header_height);
  }
  m->theme_name = m_Theme.tokens.name;
  m->status_text = m_StatusText;
  const std::string wp = active_wallpaper();
  if (!wp.empty()) {
    m->wallpaper_uri =
        (wp.find("://") != std::string::npos) ? wp : ("file://" + wp);
  }
  m->wallpaper_fit = m_Config.wallpaper_fit;
  m->has_wallpaper_picker = !m_AvailableWallpapers.empty();
  m->has_theme_picker = m_AvailableThemes.size() > 1;
  m->keyboard_label = m_KeyboardLabel;
  m->keyboard_name = m_KeyboardName;
  m->overview_active = m_OverviewActive;
  m->tiling_active = m_TilingActive;
  m->top_height = static_cast<float>(m_Config.panel_top_height);
  m->rail_collapsed = m_RailCollapsed;
  m->column = m_Config.column_panel();
  m->panel_left = m_Config.panel_on_left();
  m->rail_width = static_cast<float>(
      m_RailCollapsed ? m_Config.panel_right_collapsed_width()
                      : m_Config.panel_right_width);

  const std::uint32_t hidden = hidden_spaces();
  for (std::size_t i = 0; i < m_Config.boards.size(); ++i) {
    const auto &b = m_Config.boards[i];
    const bool editing =
        m_RenamingBoardIndex.has_value() && *m_RenamingBoardIndex == i;
    std::uint32_t win_cnt = 0;
    for (const auto &w : m_Windows) {
      if (!w.is_widget && w.workspace == static_cast<WorkspaceId>(i)) {
        ++win_cnt;
      }
    }
    m->boards.push_back(ShellBoard{b.id, space_title(i), b.locked,
                                   i == m_ActiveBoardIndex,
                                   color_or(b.accent_color, m->style.accent),
                                   editing, editing ? m_RenameBuffer : "",
                                   win_cnt});
    m->boards.back().fresh =
        m->column && !b.locked && win_cnt == 0 && !is_space_named(i);
    m->boards.back().hidden = i < 32 && (hidden >> i & 1U) != 0;
  }

  if (m_ActiveBoardIndex < m_Config.boards.size()) {
    const auto &ab = m_Config.boards[m_ActiveBoardIndex];
    if (ab.locked) {
      m->stage_header =
          "Immutable OS Board: " + ab.name + " (protected system services)";
      for (const auto &svc : ab.services) {
        m->info_cards.push_back(os_service_info(svc));
      }
    } else {
      m->stage_header =
          "Workspace: " + ab.name + " | Theme: " + m_Theme.tokens.title;
    }
  }

  m->launchers = m_Launchers;
  m->widget_catalog = m_WidgetCatalog;
  for (auto &wc : m->widget_catalog) {
    wc.added = is_widget_active(wc.app_id);
  }
  m->widget_picker_open = m_WidgetPickerOpen;
  for (const auto *win : listed_windows()) {
    const auto &w = *win;
    ShellDockItem item{w.id, w.title, w.app_id, w.focused, w.minimized,
                       w.workspace == static_cast<WorkspaceId>(m_ActiveBoardIndex)};
    if (const auto *g = tab_group_of(w.id)) {
      item.group = g->members.front();
      item.active_tab = g->active == w.id;
    }
    item.board = static_cast<std::size_t>(w.workspace);
    item.attention = w.attention && !is_seen(w);
    if (item.attention && !item.on_active_board && w.workspace < m->boards.size()) {
      m->boards[w.workspace].attention = true;
    }
    m->dock.push_back(std::move(item));
  }

  for (const auto &[sid, title] : m_MorphedWidgets) {
    const auto *win = find_window(sid);
    const std::string app_id = win ? win->app_id : std::string{};
    const auto &ac = m_Theme.tokens.colors_for_app(app_id);
    RailCard rc;
    rc.kind = RailCardKind::Morphed;
    rc.id = "popout-" + std::to_string(sid);
    rc.surface_id = sid;
    rc.app_id = app_id;
    rc.header_bg = color_or(ac.primary_bg, m->style.card_bg);
    rc.header_fg = color_or(ac.primary_fg, m->style.fg);
    rc.is_native_widget = (win != nullptr && win->is_widget);
    rc.title = title.empty() ? "Win #" + std::to_string(sid) : title;
    rc.mini_tag = title.empty() ? "W" : title.substr(0, 2);
    rc.live_body_height = RailLayout::kWidgetBodyH;
    m->rail.push_back(std::move(rc));
  }

  for (const auto &w : m_Config.panel_widgets) {
    RailCard rc;
    rc.id = w + "-card";
    rc.mini_tag = w.empty() ? "?" : w.substr(0, 2);
    if (w == "telemetry") {
      rc.id = "telemetry";
      rc.title = "System";
      rc.badge = std::to_string(m_Windows.size()) + " win";
      rc.lines = {"Theme: " + m_Theme.tokens.title,
                  "Trash: " + m_Config.trash_policy};
    } else if (w == "shelf") {
      rc.kind = RailCardKind::Shelf;
      rc.id = "shelf-drop";
      rc.title = "Flow Shelf";
      rc.badge = std::to_string(m_ShelfItems.size());
      rc.mini_tag = std::to_string(m_ShelfItems.size());
      rc.chips = m_ShelfItems;
      rc.hint = "Drop live objects here";
      rc.obj_type = "giraffa/fs.dir";
      rc.obj_ref = "giraffa://session/shelf";
      rc.obj_label = "Flow Shelf";
      rc.accepts = {"giraffa/export.save-source", "giraffa/fs.file",
                    "giraffa/project.snapshot", "text/*"};
    } else if (w == "transformer") {
      rc.kind = RailCardKind::Transformer;
      rc.id = "transformer-drop";
      rc.title = "Transformer";
      rc.badge = "Drop";
      rc.hint = "Drop object to export onto Shelf";
      rc.obj_type = "giraffa/flow.transformer";
      rc.obj_ref = "giraffa://session/transformer";
      rc.obj_label = "Transformer";
      rc.accepts = {"giraffa/export.save-source", "giraffa/fs.file", "text/*"};
    } else {
      rc.title = w;
    }
    m->rail.push_back(std::move(rc));
  }

  if (m_MaximizedSurface != 0 && m_Config.merges_maximized_header()) {
    const auto *max_w = find_window(m_MaximizedSurface);
    const bool on_active_board =
        (max_w == nullptr) ||
        (max_w->workspace == static_cast<WorkspaceId>(m_ActiveBoardIndex));
    if (on_active_board) {
    std::string title = "Window #" + std::to_string(m_MaximizedSurface);
    std::string app_id;
    if (max_w != nullptr) {
      if (!max_w->title.empty()) {
        title = max_w->title;
      }
      app_id = max_w->app_id;
    }
    const auto &ac = m_Theme.tokens.colors_for_app(app_id);
    m->merged.active = true;
    m->merged.buttons_left = (m_Config.window_buttons_position != "right");
    m->merged.align_left = (m_Config.merged_header_align != "center");
    m->merged.title = title;
    m->merged.surface_id = m_MaximizedSurface;
    if (const auto it = m_TitlebarWidgets.find(m_MaximizedSurface);
        it != m_TitlebarWidgets.end()) {
      m->merged.widgets = it->second;
    }
    m->merged.primary_bg = color_or(ac.primary_bg);
    m->merged.primary_fg = color_or(ac.primary_fg);
    m->merged.slash_bg = color_or(ac.slash_bg);
    m->merged.secondary_bg = color_or(ac.secondary_bg);
    m->merged.secondary_fg = color_or(ac.secondary_fg);
    std::vector<raster::SurfaceId> tab_ids{m_MaximizedSurface};
    if (const auto *g = tab_group_of(m_MaximizedSurface)) {
      tab_ids = g->members;
    }
    for (const auto id : tab_ids) {
      const auto *w = find_window(id);
      const std::string tab_app = w != nullptr ? w->app_id : std::string{};
      m->merged.tabs.push_back(ShellTab{
          id,
          w != nullptr && !w->title.empty() ? w->title
                                            : "Window #" + std::to_string(id),
          tab_app, id == m_MaximizedSurface,
          color_or(m_Theme.tokens.colors_for_app(tab_app).primary_bg,
                   m->style.accent)});
    }
    }
  }

  m->quick = m_Quick;
  m->notifications = m_Notifications;
  m->desktop_widgets = m_DesktopBuiltins;
  for (const auto &si : m_ShellItems) {
    raster::ShellExternalItem it;
    it.hit_id = "ext-item:" + std::to_string(si.serial);
    it.icon = si.data.icon;
    it.label = si.data.label;
    it.value = si.data.value;
    it.active = si.data.active;
    (si.data.quick_settings ? m->quick_items : m->tray_items).push_back(std::move(it));
  }
  m->filer_sync = m_FilerSync;
  m->desktop_pins = m_DesktopPins;
  for (auto &dp : m->desktop_pins) {
    dp.running = is_app_running(dp.app_id);
  }

  m->search_open = m_SearchOpen;
  m->search_query = m_SearchQuery;
  if (m_SearchOpen) {
    m->search_results = compute_search_results();
    m->search_selected =
        m->search_results.empty()
            ? 0
            : std::min(m_SearchSelected, m->search_results.size() - 1);
  }
  return m;
}

std::vector<SessionAction> SessionManager::set_viewport(std::uint32_t width,
                                                        std::uint32_t height) {
  if (width == 0 || height == 0 ||
      (width == m_ViewportW && height == m_ViewportH)) {
    return {};
  }
  m_ViewportW = width;
  m_ViewportH = height;
  std::vector<SessionAction> actions{SessionActionSetWorkarea{compute_workarea()},
                                     SessionActionResizeDesktop{width, height}};
  append_redock_actions(actions);
  return actions;
}

std::vector<SessionAction> SessionManager::on_window_created(
    raster::SurfaceId id, std::string title, std::string app_id,
    bool is_widget) {
  settle_attention();
  std::vector<SessionAction> actions;
  WidgetSlot arrival_slot = WidgetSlot::Rail;
  if (!app_id.empty()) {
    if (const auto it = m_PendingWidgetLaunches.find(app_id);
        it != m_PendingWidgetLaunches.end()) {
      arrival_slot = it->second;
      m_PendingWidgetLaunches.erase(it);
    }
  }
  if (is_widget && !app_id.empty()) {
    const bool dup = std::any_of(
        m_Windows.begin(), m_Windows.end(),
        [id, &app_id](const SessionWindowInfo &w) {
          return w.id != id && w.is_widget && w.app_id == app_id;
        });
    if (dup) {
      m_StatusText =
          "Widget already on panel: " + (title.empty() ? app_id : title);
      m_WidgetPickerOpen = false;
      actions.push_back(SessionActionCloseWindow{id});
      return actions;
    }
  }
  bool found = false;
  for (auto &w : m_Windows) {
    if (w.id == id) {
      w.title = title;
      if (!app_id.empty()) {
        w.app_id = app_id;
      }
      w.is_widget = is_widget;
      found = true;
      break;
    }
  }
  if (!found) {
    if (!is_widget) {
      for (auto &existing : m_Windows) {
        if (existing.workspace ==
            static_cast<WorkspaceId>(m_ActiveBoardIndex)) {
          existing.focused = false;
        }
      }
    }
    m_Windows.push_back(SessionWindowInfo{
        id, title, app_id, is_widget, false, !is_widget,
        static_cast<WorkspaceId>(m_ActiveBoardIndex)});
    if (!is_widget && !(app_id == "giraffa-filer" && title == "Apps")) {
      note_app_used(app_id);
    }
    ensure_spare_board(actions);
    name_spaces();
  }

  if (is_widget && arrival_slot == WidgetSlot::Desktop) {
    // Placed on the desktop (Apps window / Ctrl+K "Desktop"): a card of the
    // manifest's size in the next free desktop spot, not in the panel.
    const auto *d = m_Widgets.find(app_id);
    const raster::RectF r =
        next_desktop_widget_rect(d != nullptr ? d->size : WidgetSize::Medium);
    m_DesktopWidgetRects[id] = r;
    m_WidgetPickerOpen = false;
    m_StatusText = (title.empty() ? app_id : title) + " placed on desktop";
    actions.push_back(SessionActionPinWidgetToBoard{id, r});
    actions.push_back(SessionActionNotifyPresentationMode{
        id, protocol::SurfacePresentationMode::Window});
    return actions;
  }

  if (is_widget) {
    const bool exists = std::any_of(
        m_MorphedWidgets.begin(), m_MorphedWidgets.end(),
        [id](const auto &p) { return p.first == id; });
    if (!exists) {
      m_MorphedWidgets.emplace_back(
          id, title.empty() ? ("Widget #" + std::to_string(id)) : title);
    }
    m_RailCollapsed = false;
    m_WidgetPickerOpen = false;
    actions.push_back(SessionActionSetWorkarea{compute_workarea()});
    append_redock_actions(actions);
    actions.push_back(SessionActionNotifyPresentationMode{
        id, protocol::SurfacePresentationMode::Widget});
  }
  return actions;
}

bool SessionManager::is_seen(const SessionWindowInfo &w) const noexcept {
  return w.focused && !w.minimized &&
         w.workspace == static_cast<WorkspaceId>(m_ActiveBoardIndex);
}

void SessionManager::settle_attention() noexcept {
  for (auto &w : m_Windows) {
    if (is_seen(w)) {
      w.attention = false;
    }
  }
}

bool SessionManager::set_attention(raster::SurfaceId id, bool active) {
  settle_attention();
  for (auto &w : m_Windows) {
    if (w.id == id && !w.is_widget) {
      const bool next = active && !is_seen(w);
      return std::exchange(w.attention, next) != next;
    }
  }
  return false;
}

void SessionManager::on_window_title_changed(raster::SurfaceId id,
                                             std::string title) {
  for (auto &w : m_Windows) {
    if (w.id == id) {
      w.title = title;
      break;
    }
  }
  for (auto &[sid, mtitle] : m_MorphedWidgets) {
    if (sid == id) {
      mtitle = title;
      break;
    }
  }
}

config::BoardConfig &SessionManager::append_board() {
  std::size_t n = static_cast<std::size_t>(
      std::count_if(m_Config.boards.begin(), m_Config.boards.end(),
                    [](const config::BoardConfig &b) { return !b.locked; }));
  config::BoardConfig nb;
  do {
    ++n;
    nb.id = "ws" + std::to_string(n);
  } while (std::any_of(m_Config.boards.begin(), m_Config.boards.end(),
                       [&](const auto &b) { return b.id == nb.id; }));
  nb.name = "Workspace " + std::to_string(n);
  nb.locked = false;
  nb.accent_color = m_Theme.tokens.accent;
  if (const auto it = m_SavedWallpapers.find(nb.id); it != m_SavedWallpapers.end()) {
    nb.wallpaper = it->second;
    m_SavedWallpapers.erase(it);
  }
  m_Config.boards.push_back(std::move(nb));
  return m_Config.boards.back();
}

void SessionManager::ensure_spare_board(std::vector<SessionAction> &actions) {
  const std::size_t n = m_Config.boards.size();
  if (n == 0 || n >= kMaxBoards) {
    return;
  }
  const bool last_used = std::any_of(
      m_Windows.begin(), m_Windows.end(), [n](const SessionWindowInfo &w) {
        return !w.is_widget && w.workspace == static_cast<WorkspaceId>(n - 1);
      });
  if (last_used || (m_Config.column_panel() && is_space_named(n - 1))) {
    (void)append_board();
    actions.push_back(SessionActionConfigureBoards{m_Config.boards});
  }
}

std::string SessionManager::app_id_of(raster::SurfaceId sid) const {
  const auto *w = find_window(sid);
  return w != nullptr ? w->app_id : std::string{};
}

std::vector<SessionAction>
SessionManager::move_window_to_board(raster::SurfaceId sid,
                                     std::size_t board_index) {
  std::vector<SessionAction> actions;
  const auto *w = find_window(sid);
  if (w == nullptr || w->is_widget || board_index >= m_Config.boards.size() ||
      m_Config.boards[board_index].locked ||
      w->workspace == static_cast<WorkspaceId>(board_index)) {
    return actions;
  }
  const auto *g = tab_group_of(sid);
  if (m_MaximizedSurface != 0 &&
      (sid == m_MaximizedSurface ||
       (g != nullptr && g == tab_group_of(m_MaximizedSurface)))) {
    // The merged header belongs to the workspace it is left on.
    actions = handle_shell_click("btn-merged-unmax");
  }
  m_StatusText = "Moved to " + m_Config.boards[board_index].name;
  actions.push_back(
      SessionActionMoveWindow{sid, static_cast<WorkspaceId>(board_index)});
  return actions;
}

std::vector<SessionAction>
SessionManager::drop_window_row(std::string_view target, raster::SurfaceId id) {
  std::vector<SessionAction> actions;
  const auto *w = find_window(id);
  if (w == nullptr || w->is_widget) {
    return actions;
  }
  // Icons only: one stands for all tabs of its window, so they move together.
  std::vector<raster::SurfaceId> moving{id};
  if (const auto *g = tab_group_of(id); g != nullptr && m_RailCollapsed) {
    moving = g->members;
  }
  const bool leaves_group = tab_group_of(id) != nullptr && !m_RailCollapsed;
  const auto moves = [&](raster::SurfaceId other) {
    return std::find(moving.begin(), moving.end(), other) != moving.end();
  };

  if (target.starts_with("board-drop-")) {
    const auto board = parse_u64(target.substr(11));
    if (!board) return actions;
    actions = move_window_to_board(id, static_cast<std::size_t>(*board));
    if (!actions.empty() && leaves_group && m_Config.column_panel()) {
      actions.insert(actions.begin(), SessionActionDetachTab{id, std::nullopt});
    }
    return actions;
  }

  if (target.starts_with("rail-tab-")) {
    const auto after = parse_u64(target.substr(9));
    const auto *t = after ? find_window(*after) : nullptr;
    if (t == nullptr || t->is_widget || moves(t->id)) {
      return actions;
    }
    const auto *g = tab_group_of(*after);
    for (auto &win : m_Windows) {
      if (moves(win.id) || win.id == *after || (g != nullptr && win.id == g->active)) {
        win.minimized = false; // the window they share comes up
      }
    }
    m_StatusText = "Opened as a tab";
    raster::SurfaceId behind = *after;
    for (const auto tab : moving) {
      place_window(tab, behind, /*behind=*/true);
      actions.push_back(SessionActionGroupWindow{tab, behind});
      behind = tab;
    }
    if (moving.size() > 1) {
      actions.push_back(SessionActionFocusWindow{id}); // the tab that was dragged
    }
    return actions;
  }

  if (target.starts_with("rail-gap-")) {
    const auto before = parse_u64(target.substr(9)); // "end" has no window
    if (moving.size() == 1 || !moves(before.value_or(0))) {
      for (const auto w_id : moving) {
        place_window(w_id, before.value_or(0), /*behind=*/false);
      }
    }
    if (leaves_group) {
      m_StatusText = "Separate window";
      actions.push_back(SessionActionDetachTab{id, std::nullopt});
    }
  }
  return actions;
}

void SessionManager::place_window(raster::SurfaceId id, raster::SurfaceId next_to,
                                  bool behind) {
  // Tabs are listed where the first of them stands, whichever that is.
  if (const auto *g = tab_group_of(next_to); g != nullptr && !behind) {
    for (const auto &w : m_Windows) {
      if (w.id != id && tab_group_of(w.id) == g) {
        next_to = w.id;
        break;
      }
    }
  }
  const auto from = std::find_if(m_Windows.begin(), m_Windows.end(),
                                 [id](const auto &w) { return w.id == id; });
  if (from == m_Windows.end() || next_to == id) {
    return;
  }
  auto moved = std::move(*from);
  m_Windows.erase(from);
  auto to = std::find_if(m_Windows.begin(), m_Windows.end(),
                         [next_to](const auto &w) { return w.id == next_to; });
  if (to != m_Windows.end() && behind) ++to;
  m_Windows.insert(to, std::move(moved));
}

std::vector<const SessionWindowInfo *> SessionManager::listed_windows() const {
  std::vector<const SessionWindowInfo *> list;
  std::vector<const TabGroupInfo *> done;
  for (const auto &w : m_Windows) {
    if (w.is_widget) continue;
    const auto *g = tab_group_of(w.id);
    if (g == nullptr) {
      list.push_back(&w);
    } else if (std::find(done.begin(), done.end(), g) == done.end()) {
      done.push_back(g);
      for (const auto member : g->members) {
        if (const auto *tab = find_window(member)) list.push_back(tab);
      }
    }
  }
  return list;
}

const SessionManager::TabGroupInfo *
SessionManager::tab_group_of(raster::SurfaceId id) const noexcept {
  for (const auto &g : m_TabGroups) {
    if (std::find(g.members.begin(), g.members.end(), id) != g.members.end()) {
      return &g;
    }
  }
  return nullptr;
}

void SessionManager::forget_tab(raster::SurfaceId id) {
  for (auto &g : m_TabGroups) {
    std::erase(g.members, id);
  }
  std::erase_if(m_TabGroups,
                [](const TabGroupInfo &g) { return g.members.size() < 2; });
}

std::vector<SessionAction>
SessionManager::on_window_destroyed(raster::SurfaceId id) {
  std::vector<SessionAction> actions;
  forget_tab(id);
  m_TitlebarWidgets.erase(id);
  if (const auto *w = find_window(id); w && !w->app_id.empty()) {
    m_PendingWidgetLaunches.erase(w->app_id);
  }
  m_Windows.erase(
      std::remove_if(m_Windows.begin(), m_Windows.end(),
                     [id](const SessionWindowInfo &w) { return w.id == id; }),
      m_Windows.end());
  name_spaces();
  std::erase(m_AppStatusSubscribers, id);
  std::erase(m_AppStatusNewSubscribers, id);
  m_DesktopWidgetRects.erase(id);
  const std::size_t morphed_before = m_MorphedWidgets.size();
  m_MorphedWidgets.erase(
      std::remove_if(m_MorphedWidgets.begin(), m_MorphedWidgets.end(),
                     [id](const auto &p) { return p.first == id; }),
      m_MorphedWidgets.end());

  if (m_MaximizedSurface == id) {
    m_MaximizedSurface = 0;
    if (m_Config.collapses_panel_on_max()) {
      m_RailCollapsed = m_RailCollapsedBeforeMax;
    }
    actions.push_back(SessionActionSetWorkarea{compute_workarea()});
    append_redock_actions(actions);
  } else if (m_MorphedWidgets.size() != morphed_before) {
    append_redock_actions(actions);
  }
  return actions;
}

std::vector<SessionAction>
SessionManager::handle_shell_click(std::string_view tid,
                                   std::uint32_t modifiers) {
  settle_attention();
  std::vector<SessionAction> actions;

  if (tid == "btn-global-search" || tid == "btn-apps-menu") {
    toggle_search();
    return actions;
  }
  if (tid == "search-scrim" || tid == "btn-close-search") {
    close_search();
    return actions;
  }
  if (tid == "search-clear") {
    m_SearchQuery.clear();
    m_SearchSelected = 0;
    return actions;
  }
  if (tid.starts_with("search-hit-")) {
    if (const auto idx = parse_u64(tid.substr(11))) {
      const auto results = compute_search_results();
      if (*idx < results.size()) {
        const bool alt_held = (modifiers & input::ModAlt) != 0;
        return execute_search_result(results[static_cast<std::size_t>(*idx)],
                                     alt_held);
      }
    }
    return actions;
  }

  if (tid == "btn-overview") {
    m_OverviewActive = !m_OverviewActive;
    actions.push_back(SessionActionToggleOverview{});
    return actions;
  }

  if (tid == "btn-tiling") {
    m_TilingActive = !m_TilingActive;
    actions.push_back(SessionActionToggleTiling{});
    return actions;
  }

  if (tid.starts_with("ext-item:")) {
    if (const auto serial = parse_u64(tid.substr(9))) {
      for (const auto &si : m_ShellItems) {
        if (si.serial == *serial) {
          actions.push_back(
              SessionActionActivateShellItem{si.data.client, si.data.item_id});
          break;
        }
      }
    }
    return actions;
  }

  if (tid == "btn-keyboard-layout") {
    actions.push_back(SessionActionNextLayout{});
    return actions;
  }
  if (tid == "qs-focus") {
    m_Quick.focus_mode = !m_Quick.focus_mode;
    return actions;
  }
  if (tid == "qs-night-light") {
    m_Quick.night_light = !m_Quick.night_light;
    return actions;
  }
  if (tid == "tray-notifications") {
    if (m_RailCollapsed) {
      m_RailCollapsed = false;
      actions.push_back(SessionActionSetWorkarea{compute_workarea()});
      append_redock_actions(actions);
    }
    return actions;
  }
  if (tid.starts_with("set-brightness-")) {
    if (const auto val = parse_u64(tid.substr(15))) {
      m_Quick.brightness_percent = std::clamp(static_cast<int>(*val), 15, 100);
    }
    return actions;
  }
  if (tid == "btn-clear-notifications") {
    m_Notifications.clear();
    return actions;
  }
  if (tid.starts_with("dismiss-notif-")) {
    if (const auto nid = parse_u64(tid.substr(14))) {
      m_Notifications.erase(
          std::remove_if(m_Notifications.begin(), m_Notifications.end(),
                         [id = *nid](const raster::ShellNotification &n) {
                           return n.id == id;
                         }),
          m_Notifications.end());
    }
    return actions;
  }
  if (tid == "btn-desktop-filer-sync") {
    ++m_FilerSync.sync_epoch;
    m_FilerSync.last_sync_time = current_hhmm();
    m_FilerSync.status_line = "Synced · Up to date";
    push_notification("Filer Sync",
                      "Synchronized " + m_FilerSync.folder_label,
                      "giraffa-filer");
    actions.push_back(SessionActionTriggerFilerSync{m_FilerSync.sync_epoch});
    return actions;
  }
  if (tid == "btn-desktop-open-filer") {
    actions.push_back(SessionActionLaunchApp{"giraffa-filer"});
    return actions;
  }
  if (tid.starts_with("desktop-pin-")) {
    if (const auto idx = parse_u64(tid.substr(12));
        idx && *idx < m_DesktopPins.size()) {
      const auto &dp = m_DesktopPins[static_cast<std::size_t>(*idx)];
      actions.push_back(SessionActionLaunchApp{dp.app_id});
    }
    return actions;
  }
  if (tid.starts_with("unpin-desktop-")) {
    if (const auto idx = parse_u64(tid.substr(14));
        idx && *idx < m_DesktopPins.size()) {
      m_DesktopPins.erase(m_DesktopPins.begin() +
                          static_cast<std::ptrdiff_t>(*idx));
    }
    return actions;
  }

  if (tid == "btn-toggle-rail") {
    if (m_RenamingBoardIndex.has_value()) { // the edit field is about to hide
      auto committed = commit_rename_workspace();
      actions.insert(actions.end(), committed.begin(), committed.end());
    }
    m_RailCollapsed = !m_RailCollapsed;
    if (m_MaximizedSurface == 0 || !m_Config.collapses_panel_on_max()) {
      m_RailCollapsedChoice = m_RailCollapsed; // not a peek over a maximized window
    }
    m_StatusText = m_RailCollapsed ? "Widget rail collapsed to miniatures"
                                   : "Widget rail expanded";
    actions.push_back(SessionActionSetWorkarea{compute_workarea()});
    append_redock_actions(actions);
    const auto mode = m_RailCollapsed
                          ? protocol::SurfacePresentationMode::Mini
                          : protocol::SurfacePresentationMode::Widget;
    for (const auto &[sid, _] : m_MorphedWidgets) {
      actions.push_back(SessionActionNotifyPresentationMode{sid, mode});
    }
    return actions;
  }

  if (tid == "btn-cycle-wallpaper" && !m_AvailableWallpapers.empty()) {
    const std::string cur = active_wallpaper();
    std::string next;
    if (cur.empty()) {
      next = m_AvailableWallpapers.front();
    } else {
      auto it = std::find(m_AvailableWallpapers.begin(),
                          m_AvailableWallpapers.end(), cur);
      if (it == m_AvailableWallpapers.end()) {
        next = m_AvailableWallpapers.front();
      } else if (++it != m_AvailableWallpapers.end()) {
        next = *it;
      } else {
        next.clear(); // wrap back to solid canvas
      }
    }
    set_wallpaper(next, /*current_workspace_only=*/true);
    return actions;
  }

  if (tid == "btn-open-settings") {
    m_StatusText = "Opening Settings";
    actions.push_back(SessionActionLaunchApp{std::string(kSettingsAppId)});
    return actions;
  }

  if (tid == "btn-cycle-theme" && !m_AvailableThemes.empty()) {
    const auto &all = m_AvailableThemes;
    auto at = static_cast<std::size_t>(
        std::find_if(all.begin(), all.end(), [&](const auto &t) { return t.id == m_Config.theme; }) - all.begin());
    for (std::size_t i = 0; i < all.size(); ++i) {
      at = at + 1 < all.size() ? at + 1 : 0;
      // One that the wished scheme turns into its partner has its own turn.
      if (m_Themes.choose(all[at].id, m_Config.look, m_Night) != all[at].id) continue;
      if (!m_Themes.load(all[at].id, m_Config.look, m_Theme, m_Night)) continue;
      m_Config.theme = all[at].id;
      m_StatusText = "Switched theme -> " + m_Theme.tokens.title;
      actions.push_back(SessionActionSetWindowTheme{window_theme()});
      break;
    }
    return actions;
  }

  if (tid == "btn-save-project" &&
      m_ActiveBoardIndex < m_Config.boards.size()) {
    const auto &b = m_Config.boards[m_ActiveBoardIndex];
    if (b.locked) {
      m_StatusText = "Locked OS boards cannot be exported as projects";
      return actions;
    }
    vfs::ProjectSnapshot base;
    base.project_name = b.name;
    base.theme_name = m_Theme.tokens.name;
    base.accent_color = b.accent_color;
    base.shelf_object_uris = m_ShelfItems;
    m_StatusText = "Saving project " + b.name + "...";
    actions.push_back(SessionActionSaveProject{
        static_cast<WorkspaceId>(m_ActiveBoardIndex), b.id, std::move(base)});
    return actions;
  }

  if (tid == "btn-merged-min" && m_MaximizedSurface != 0) {
    return handle_shell_hook(
        ShellHookEvent{ShellHookKind::Minimize, m_MaximizedSurface});
  }

  if (tid == "btn-merged-unmax" && m_MaximizedSurface != 0) {
    const auto sid = m_MaximizedSurface;
    m_MaximizedSurface = 0;
    if (m_Config.collapses_panel_on_max()) {
      m_RailCollapsed = m_RailCollapsedBeforeMax;
    }
    const auto wa = compute_workarea();
    m_StatusText = "Restored floating window";
    actions.push_back(SessionActionSetWindowMaximized{
        sid, false, m_Config.merges_maximized_header(), wa});
    actions.push_back(SessionActionSetWorkarea{wa});
    append_redock_actions(actions);
    return actions;
  }

  if (tid == "btn-merged-close" && m_MaximizedSurface != 0) {
    // It stays maximized until it is really gone: the app may refuse.
    actions.push_back(SessionActionCloseWindow{m_MaximizedSurface});
    return actions;
  }

  if (tid == "btn-toggle-widget-picker") {
    m_WidgetPickerOpen = !m_WidgetPickerOpen;
    return actions;
  }

  if (tid.starts_with("add-widget-")) {
    const std::string_view app_id = tid.substr(11);
    if (!app_id.empty()) {
      m_WidgetPickerOpen = false;
      if (is_widget_active(app_id)) {
        std::string label(app_id);
        for (const auto &wc : m_WidgetCatalog) {
          if (wc.app_id == app_id) {
            label = wc.name;
            break;
          }
        }
        m_StatusText = "Widget already on panel: " + label;
        return actions;
      }
      m_PendingWidgetLaunches.emplace(std::string(app_id), WidgetSlot::Rail);
      m_StatusText = "Adding widget " + std::string(app_id) + "...";
      actions.push_back(SessionActionLaunchApp{std::string(app_id)});
    }
    return actions;
  }

  if (tid.starts_with("pin-board-")) {
    if (const auto sid = parse_u64(tid.substr(10))) {
      m_MorphedWidgets.erase(
          std::remove_if(m_MorphedWidgets.begin(), m_MorphedWidgets.end(),
                         [id = *sid](const auto &p) { return p.first == id; }),
          m_MorphedWidgets.end());
      const raster::RectF br = next_desktop_widget_rect(WidgetSize::Medium);
      m_DesktopWidgetRects[*sid] = br;
      m_StatusText = "Pinned widget to Project Board";
      actions.push_back(SessionActionPinWidgetToBoard{*sid, br});
      actions.push_back(SessionActionNotifyPresentationMode{
          *sid, protocol::SurfacePresentationMode::Window});
      append_redock_actions(actions);
    }
    return actions;
  }

  if (tid.starts_with("close-widget-")) {
    if (const auto sid = parse_u64(tid.substr(13))) {
      actions.push_back(SessionActionCloseWindow{*sid});
    }
    return actions;
  }

  if (tid.starts_with("popout-")) {
    if (const auto sid = parse_u64(tid.substr(7))) {
      m_MorphedWidgets.erase(
          std::remove_if(m_MorphedWidgets.begin(), m_MorphedWidgets.end(),
                         [id = *sid](const auto &p) { return p.first == id; }),
          m_MorphedWidgets.end());
      m_StatusText = "Popped widget back to window";
      actions.push_back(SessionActionUndockWidget{*sid});
      actions.push_back(SessionActionNotifyPresentationMode{
          *sid, protocol::SurfacePresentationMode::Window});
      append_redock_actions(actions);
    }
    return actions;
  }

  if (tid.starts_with("shelf-item-")) {
    if (const auto idx = parse_u64(tid.substr(11));
        idx && *idx < m_ShelfItems.size()) {
      const std::string &item = m_ShelfItems[*idx];
      const auto name = std::filesystem::path(item).filename();
      if (name.extension() == ".giraffa-project") {
        actions.push_back(SessionActionOpenProjectFile{name.string()});
      } else {
        m_StatusText = "Shelf: " + item;
      }
    }
    return actions;
  }

  if (tid == "sys-cycle-trash") {
    if (m_Config.trash_policy == "suffix") {
      m_Config.trash_policy = "xattr";
    } else if (m_Config.trash_policy == "xattr") {
      m_Config.trash_policy = "vault";
    } else {
      m_Config.trash_policy = "suffix";
    }
    m_StatusText = "Trash policy -> " + m_Config.trash_policy;
    return actions;
  }

  if (tid == "sys-clear-shelf") {
    m_ShelfItems.clear();
    m_StatusText = "Flow Shelf cleared";
    return actions;
  }

  if (tid == "btn-add-board") {
    if (m_RenamingBoardIndex.has_value()) {
      auto committed = commit_rename_workspace();
      actions.insert(actions.end(), committed.begin(), committed.end());
    }
    const config::BoardConfig nb = append_board();
    m_ActiveBoardIndex = m_Config.boards.size() - 1;
    m_StatusText = "Created workspace: " + nb.name;
    actions.push_back(SessionActionConfigureBoards{m_Config.boards});
    actions.push_back(SessionActionSwitchBoard{
        static_cast<WorkspaceId>(m_ActiveBoardIndex)});
    return actions;
  }

  if (tid == "btn-apps-window") {
    actions.push_back(SessionActionLaunchApp{"giraffa-filer", apps_window_args()});
    return actions;
  }

  if (tid.starts_with("merged-tab-")) {
    return handle_shell_click("dock-win-" + std::string(tid.substr(11)));
  }

  if (tid.starts_with("dock-win-")) {
    if (const auto sid = parse_u64(tid.substr(9))) {
      // Another tab of the maximized group: it takes over the merged header.
      if (const auto *g = tab_group_of(*sid);
          g != nullptr && m_MaximizedSurface != 0 &&
          g == tab_group_of(m_MaximizedSurface)) {
        m_MaximizedSurface = *sid;
      }
      bool restore_maximized = false;
      for (auto &w : m_Windows) {
        if (w.id == *sid) {
          const bool here =
              w.workspace == static_cast<WorkspaceId>(m_ActiveBoardIndex);
          if (here && w.focused && !w.minimized) {
            return handle_shell_hook(
                ShellHookEvent{ShellHookKind::Minimize, *sid});
          }
          w.minimized = false;
          if (w.was_maximized) {
            restore_maximized = true;
            w.was_maximized = false;
          }
          if (!here && static_cast<std::size_t>(w.workspace) <
                           m_Config.boards.size()) {
            m_ActiveBoardIndex = static_cast<std::size_t>(w.workspace);
          }
        }
      }
      for (auto &w : m_Windows) {
        w.focused = (w.id == *sid);
      }
      actions.push_back(SessionActionFocusWindow{*sid});
      if (restore_maximized) {
        if (m_MaximizedSurface == 0 && m_Config.collapses_panel_on_max()) {
          m_RailCollapsedBeforeMax = m_RailCollapsed;
          m_RailCollapsed = true;
        }
        m_MaximizedSurface = *sid;
        const auto wa = compute_workarea();
        actions.push_back(SessionActionSetWorkarea{wa});
        actions.push_back(SessionActionSetWindowMaximized{
            *sid, true, m_Config.merges_maximized_header(), wa});
        append_redock_actions(actions);
      }
    }
    return actions;
  }

  if (tid.starts_with("launch-pin-")) {
    if (const auto idx = parse_u64(tid.substr(11));
        idx && *idx < m_Launchers.size()) {
      const auto &l = m_Launchers[*idx];
      if (!l.uri.empty()) {
        m_StatusText = "Opening " + (l.name.empty() ? l.uri : l.name) + "...";
        actions.push_back(SessionActionOpenUri{
            l.uri, l.is_dir ? "giraffa/fs.dir" : "", l.is_dir});
      } else if (!l.app_id.empty()) {
        m_StatusText = "Launching " + l.app_id + "...";
        actions.push_back(SessionActionLaunchApp{l.app_id});
      }
    }
    return actions;
  }

  if (tid.starts_with("close-win-")) {
    if (const auto sid = parse_u64(tid.substr(10)); sid && find_window(*sid)) {
      if (*sid == m_MaximizedSurface) {
        return handle_shell_click("btn-merged-close");
      }
      actions.push_back(SessionActionCloseWindow{*sid});
    }
    return actions;
  }

  if (tid.starts_with("pin-app-")) {
    const std::string app_id(tid.substr(8));
    std::string name = app_id;
    for (const auto &app : m_InstalledApps) {
      if (app.app_id == app_id && !app.name.empty()) name = app.name;
    }
    (void)pin_launcher(raster::ShellAppLauncher{app_id, name});
    return actions;
  }

  if (tid.starts_with("unpin-pin-")) {
    if (const auto idx = parse_u64(tid.substr(10))) {
      (void)unpin_launcher(static_cast<std::size_t>(*idx));
    }
    return actions;
  }

  if (tid.starts_with("unpin-")) {
    const std::string_view app_id = tid.substr(6);
    if (app_id.starts_with("pin-")) { // a file or folder, by its place
      if (const auto idx = parse_u64(app_id.substr(4))) {
        (void)unpin_launcher(static_cast<std::size_t>(*idx));
      }
    } else if (!app_id.empty()) {
      (void)unpin_launcher_by_ref("app://" + std::string(app_id));
    }
    return actions;
  }

  if (tid.starts_with("launch-")) {
    const std::string_view app_id = tid.substr(7);
    if (!app_id.empty()) {
      m_StatusText = "Launching " + std::string(app_id) + "...";
      actions.push_back(SessionActionLaunchApp{std::string(app_id)});
    }
    return actions;
  }

  if (tid.starts_with("board-")) {
    const std::string_view key = tid.substr(6);
    for (std::size_t i = 0; i < m_Config.boards.size(); ++i) {
      if (m_Config.boards[i].id == key) {
        if (i == m_ActiveBoardIndex && !m_Config.boards[i].locked) {
          // Clicking the already-active workspace enters inline rename mode.
          // The edit field needs the open panel.
          if (!m_RailCollapsed &&
              (!m_RenamingBoardIndex.has_value() || *m_RenamingBoardIndex != i)) {
            begin_rename_workspace(i);
          }
          return actions;
        }
        if (m_RenamingBoardIndex.has_value()) {
          auto committed = commit_rename_workspace();
          actions.insert(actions.end(), committed.begin(), committed.end());
        }
        m_ActiveBoardIndex = i;
        m_StatusText = "Workspace: " + m_Config.boards[i].name;
        actions.push_back(
            SessionActionSwitchBoard{static_cast<WorkspaceId>(i)});
        break;
      }
    }
    return actions;
  }

  if (m_RenamingBoardIndex.has_value()) {
    auto committed = commit_rename_workspace();
    actions.insert(actions.end(), committed.begin(), committed.end());
  }

  return actions;
}

void SessionManager::add_available_wallpaper(std::string path) {
  if (path.empty()) {
    return;
  }
  if (std::find(m_AvailableWallpapers.begin(), m_AvailableWallpapers.end(),
                path) == m_AvailableWallpapers.end()) {
    m_AvailableWallpapers.push_back(std::move(path));
  }
}

void SessionManager::set_board_wallpaper(std::string_view board_id,
                                         std::string path) {
  if (board_id.empty()) {
    m_Config.wallpaper = std::move(path);
    return;
  }
  for (auto &b : m_Config.boards) {
    if (b.id == board_id) {
      b.wallpaper = std::move(path);
      return;
    }
  }
  m_SavedWallpapers[std::string(board_id)] = std::move(path);
}

void SessionManager::set_wallpaper(std::string path,
                                   bool current_workspace_only) {
  if (current_workspace_only && m_ActiveBoardIndex < m_Config.boards.size()) {
    m_Config.boards[m_ActiveBoardIndex].wallpaper = path;
  } else {
    m_Config.wallpaper = path;
    if (m_ActiveBoardIndex < m_Config.boards.size()) {
      m_Config.boards[m_ActiveBoardIndex].wallpaper.clear();
    }
  }
  if (path.empty()) {
    m_StatusText = "Wallpaper: Solid Canvas";
  } else {
    const auto name = std::filesystem::path(path).filename().string();
    m_StatusText = "Wallpaper: " + (name.empty() ? path : name);
  }
}

std::string SessionManager::active_wallpaper() const {
  if (m_Config.wallpaper_mode != "manual" && !m_SourceWallpaper.empty()) {
    return m_SourceWallpaper;
  }
  if (m_ActiveBoardIndex < m_Config.boards.size() &&
      !m_Config.boards[m_ActiveBoardIndex].wallpaper.empty()) {
    return m_Config.boards[m_ActiveBoardIndex].wallpaper;
  }
  return m_Config.wallpaper;
}

bool SessionManager::begin_rename_workspace(std::size_t index) {
  if (index >= m_Config.boards.size() || m_Config.boards[index].locked) {
    return false;
  }
  m_RenamingBoardIndex = index;
  m_RenameBuffer = space_title(index);
  m_StatusText = "Renaming workspace (Enter to save, Esc to cancel)";
  return true;
}

std::vector<SessionAction> SessionManager::commit_rename_workspace() {
  std::vector<SessionAction> actions;
  if (!m_RenamingBoardIndex.has_value()) {
    return actions;
  }
  const std::size_t idx = *m_RenamingBoardIndex;
  m_RenamingBoardIndex.reset();
  if (idx < m_Config.boards.size() && !m_Config.boards[idx].locked) {
    // Trim leading/trailing spaces
    std::string trimmed = m_RenameBuffer;
    while (!trimmed.empty() && trimmed.front() == ' ') trimmed.erase(trimmed.begin());
    while (!trimmed.empty() && trimmed.back() == ' ') trimmed.pop_back();
    if (m_Config.column_panel() && trimmed == space_title(idx)) {
      // Untouched: an automatic name stays automatic.
    } else if (m_Config.column_panel() && trimmed.empty()) {
      m_Config.boards[idx].name = "Workspace " + std::to_string(idx + 1);
      actions.push_back(SessionActionConfigureBoards{m_Config.boards});
    } else if (!trimmed.empty()) {
      m_Config.boards[idx].name = trimmed;
      m_StatusText = "Renamed workspace -> " + trimmed;
      actions.push_back(SessionActionConfigureBoards{m_Config.boards});
    } else {
      m_StatusText = "Workspace: " + m_Config.boards[idx].name;
    }
    ensure_spare_board(actions);
  }
  m_RenameBuffer.clear();
  return actions;
}

void SessionManager::cancel_rename_workspace() noexcept {
  if (m_RenamingBoardIndex.has_value()) {
    const std::size_t idx = *m_RenamingBoardIndex;
    m_RenamingBoardIndex.reset();
    m_RenameBuffer.clear();
    if (idx < m_Config.boards.size()) {
      m_StatusText = "Workspace: " + m_Config.boards[idx].name;
    }
  }
}

bool SessionManager::handle_rename_input(
    const input::InputEvent &ev, std::vector<SessionAction> &out_actions) {
  if (!m_RenamingBoardIndex.has_value()) {
    return false;
  }
  if (const auto *ti = std::get_if<input::TextInputEvent>(&ev)) {
    for (unsigned char ch : ti->utf8) {
      if (ch < 0x20U || ch == 0x7FU) {
        return true;
      }
    }
    if (m_RenameBuffer.size() + ti->utf8.size() <= 48) {
      m_RenameBuffer += ti->utf8;
    }
    return true;
  }
  if (const auto *pb = std::get_if<input::PointerButtonEvent>(&ev);
      pb != nullptr && pb->action == input::ButtonAction::Pressed) {
    // A press anywhere ends the editing and does what it does.
    auto committed = commit_rename_workspace();
    out_actions.insert(out_actions.end(), committed.begin(), committed.end());
    return false;
  }
  if (const auto *ki = std::get_if<input::KeyInputEvent>(&ev)) {
    switch (ki->key) {
    case input::KeyCode::LeftShift: case input::KeyCode::RightShift:
    case input::KeyCode::LeftControl: case input::KeyCode::RightControl:
    case input::KeyCode::LeftAlt: case input::KeyCode::RightAlt:
    case input::KeyCode::LeftSuper: case input::KeyCode::RightSuper:
      return false; // may be the start of a window shortcut
    default:
      break;
    }
    if (ki->action == input::KeyAction::Released) {
      return true;
    }
    if ((ki->modifiers & (input::ModSuper | input::ModAlt)) != 0) {
      auto committed = commit_rename_workspace(); // Alt+Tab, Super+2: off we go
      out_actions.insert(out_actions.end(), committed.begin(), committed.end());
      return false;
    }
    if (ki->key == input::KeyCode::Enter) {
      auto committed = commit_rename_workspace();
      out_actions.insert(out_actions.end(), committed.begin(), committed.end());
      return true;
    }
    if (ki->key == input::KeyCode::Escape) {
      cancel_rename_workspace();
      return true;
    }
    if (ki->key == input::KeyCode::Backspace) {
      if (!m_RenameBuffer.empty()) {
        while (!m_RenameBuffer.empty() &&
               (static_cast<unsigned char>(m_RenameBuffer.back()) & 0xC0U) ==
                   0x80U) {
          m_RenameBuffer.pop_back();
        }
        if (!m_RenameBuffer.empty()) {
          m_RenameBuffer.pop_back();
        }
      }
      return true;
    }
    return true;
  }
  return false;
}

std::vector<SessionAction>
SessionManager::handle_shell_hook(ShellHookEvent ev) {
  settle_attention();
  std::vector<SessionAction> actions;
  const auto sid = ev.surface_id;

  // Next to a column every maximized window keeps its own title bar, so the
  // window manager alone keeps track of them.
  if (m_Config.column_panel() && (ev.kind == ShellHookKind::ToggleMaximize ||
                                  ev.kind == ShellHookKind::MaximizedHandoff)) {
    return actions;
  }

  if (ev.kind == ShellHookKind::ToggleMaximize) {
    if (m_MaximizedSurface == sid) {
      m_MaximizedSurface = 0;
      if (m_Config.collapses_panel_on_max()) {
        m_RailCollapsed = m_RailCollapsedBeforeMax;
      }
      const auto wa = compute_workarea();
      actions.push_back(SessionActionSetWindowMaximized{
          sid, false, m_Config.merges_maximized_header(), wa});
      actions.push_back(SessionActionSetWorkarea{wa});
      append_redock_actions(actions);
    } else {
      const auto prev_max = m_MaximizedSurface;
      if (m_MaximizedSurface == 0 && m_Config.collapses_panel_on_max()) {
        m_RailCollapsedBeforeMax = m_RailCollapsed;
        m_RailCollapsed = true;
      }
      m_MaximizedSurface = sid;
      const auto wa = compute_workarea();
      if (prev_max != 0 && prev_max != sid) {
        actions.push_back(SessionActionSetWindowMaximized{
            prev_max, false, m_Config.merges_maximized_header(), wa});
      }
      actions.push_back(SessionActionSetWorkarea{wa});
      actions.push_back(SessionActionSetWindowMaximized{
          sid, true, m_Config.merges_maximized_header(), wa});
      append_redock_actions(actions);
    }
    return actions;
  }

  if (ev.kind == ShellHookKind::Minimize) {
    const bool was_max = (m_MaximizedSurface == sid);
    for (auto &w : m_Windows) {
      if (w.id == sid) {
        w.minimized = true;
        w.focused = false;
        w.was_maximized = was_max;
        break;
      }
    }
    if (was_max) {
      m_MaximizedSurface = 0;
      if (m_Config.collapses_panel_on_max()) {
        m_RailCollapsed = m_RailCollapsedBeforeMax;
      }
      actions.push_back(SessionActionSetWorkarea{compute_workarea()});
      append_redock_actions(actions);
    }
    m_StatusText = "Minimized window to panel";
    actions.push_back(SessionActionMinimizeWindow{sid});
    return actions;
  }

  if (ev.kind == ShellHookKind::MaximizedCleared) {
    if (m_MaximizedSurface == sid) {
      m_MaximizedSurface = 0;
      if (m_Config.collapses_panel_on_max()) {
        m_RailCollapsed = m_RailCollapsedBeforeMax;
      }
      actions.push_back(SessionActionSetWorkarea{compute_workarea()});
      append_redock_actions(actions);
    }
    return actions;
  }

  if (ev.kind == ShellHookKind::MorphToWidget) {
    if (m_MaximizedSurface == sid) {
      m_MaximizedSurface = 0;
    }
    std::string title = "Surface #" + std::to_string(sid);
    if (const auto *w = find_window(sid); w && !w->title.empty()) {
      title = w->title;
    }
    const bool exists = std::any_of(
        m_MorphedWidgets.begin(), m_MorphedWidgets.end(),
        [sid](const auto &p) { return p.first == sid; });
    if (!exists) {
      m_MorphedWidgets.emplace_back(sid, title);
    }
    m_RailCollapsed = false;
    m_StatusText = "Morphed " + title + " into live ┐-panel widget";
    actions.push_back(SessionActionSetWorkarea{compute_workarea()});
    append_redock_actions(actions);
    actions.push_back(SessionActionNotifyPresentationMode{
        sid, protocol::SurfacePresentationMode::Widget});
    return actions;
  }

  if (ev.kind == ShellHookKind::TitlebarWidgetsChanged) {
    m_TitlebarWidgets[sid] = std::move(ev.widgets);
    return actions;
  }

  if (ev.kind == ShellHookKind::RowPulledOut) {
    if (!m_RailCollapsed && tab_group_of(sid) != nullptr) {
      m_StatusText = "Separate window";
      actions.push_back(SessionActionDetachTab{sid, std::pair{ev.x, ev.y}});
    }
    return actions;
  }

  if (ev.kind == ShellHookKind::TabGroupChanged) {
    for (const auto id : ev.members) {
      forget_tab(id);
    }
    if (ev.members.size() > 1) {
      m_TabGroups.push_back(TabGroupInfo{ev.members, sid});
    }
    return actions;
  }

  if (ev.kind == ShellHookKind::TabActivated) {
    for (auto &w : m_Windows) {
      w.focused = (w.id == sid);
      if (w.id == sid) {
        w.minimized = false;
      }
    }
    if (m_MaximizedSurface != 0) {
      const auto *mg = tab_group_of(m_MaximizedSurface);
      if (mg != nullptr && mg == tab_group_of(sid)) {
        m_MaximizedSurface = sid;
      }
    }
    return actions;
  }

  if (ev.kind == ShellHookKind::WorkspaceSwitched) {
    const std::size_t idx = static_cast<std::size_t>(ev.workspace_id);
    if (m_RenamingBoardIndex.has_value()) {
      actions = commit_rename_workspace();
    }
    if (idx < m_Config.boards.size()) {
      m_ActiveBoardIndex = idx;
      m_StatusText = "Workspace: " + m_Config.boards[idx].name;
    }
    return actions;
  }

  if (ev.kind == ShellHookKind::OverviewChanged) {
    m_OverviewActive = (sid != 0);
    return actions;
  }

  if (ev.kind == ShellHookKind::WindowClosed) {
    return on_window_destroyed(sid);
  }

  if (ev.kind == ShellHookKind::FocusChanged) {
    // Alt+Tab to a window that was maximized before it was minimized.
    if (const auto *w = find_window(sid); w && w->minimized && w->was_maximized) {
      return handle_shell_click("dock-win-" + std::to_string(sid));
    }
    for (auto &w : m_Windows) {
      if (!w.is_widget) {
        w.focused = (w.id == sid);
        if (w.id == sid) {
          w.minimized = false;
        }
      }
    }
    return actions;
  }

  if (ev.kind == ShellHookKind::MaximizedHandoff) {
    // The closed maximized tab's successor is maximized in the WM: keep the
    // merged header (window buttons) and the collapsed rail for it.
    if (find_window(sid) == nullptr || m_MaximizedSurface == sid) {
      return actions;
    }
    if (m_MaximizedSurface == 0 && m_Config.collapses_panel_on_max()) {
      m_RailCollapsedBeforeMax = m_RailCollapsed;
      m_RailCollapsed = true;
    }
    m_MaximizedSurface = sid;
    for (auto &w : m_Windows) {
      if (!w.is_widget) {
        w.focused = (w.id == sid);
      }
    }
    actions.push_back(SessionActionSetWorkarea{compute_workarea()});
    append_redock_actions(actions);
    return actions;
  }

  if (ev.kind == ShellHookKind::WindowMovedWorkspace) {
    for (auto &w : m_Windows) {
      if (w.id == sid) {
        w.workspace = ev.workspace_id;
        break;
      }
    }
    ensure_spare_board(actions);
    name_spaces();
    return actions;
  }

  return actions;
}

std::optional<WorkspaceId>
SessionManager::select_board_by_name(std::string_view board_name) {
  for (std::size_t i = 0; i < m_Config.boards.size(); ++i) {
    const auto &b = m_Config.boards[i];
    if (!b.locked && b.name == board_name) {
      m_ActiveBoardIndex = i;
      return static_cast<WorkspaceId>(i);
    }
  }
  return std::nullopt;
}

void SessionManager::on_project_save_finished(bool ok,
                                              std::string_view file_name) {
  if (ok) {
    const std::string fname(file_name);
    if (std::find(m_ShelfItems.begin(), m_ShelfItems.end(), fname) ==
        m_ShelfItems.end()) {
      m_ShelfItems.push_back(fname);
    }
    m_StatusText = "Saved snapshot: " + fname;
    push_notification("Project Saved", fname);
  } else {
    m_StatusText = "Failed to save " + std::string(file_name);
    push_notification("Save Failed", std::string(file_name));
  }
}

void SessionManager::on_flow_transfer_finished(std::uint64_t transfer_id,
                                               std::string_view target_id) {
  const std::string label =
      (target_id == "transformer-drop")
          ? ("exported_" + std::to_string(transfer_id) + ".html")
          : ("object_" + std::to_string(transfer_id) + ".md");
  on_flow_item_received(label, "Flow received: " + label);
}

void SessionManager::on_flow_item_received(std::string item_label,
                                           std::string status_note) {
  if (!item_label.empty()) {
    push_notification("Flow Shelf", item_label);
    m_ShelfItems.push_back(std::move(item_label));
  }
  if (!status_note.empty()) {
    m_StatusText = std::move(status_note);
  }
}



void SessionManager::push_notification(std::string title, std::string body,
                                       std::string app_id) {
  if (title.empty() && body.empty()) {
    return;
  }
  raster::ShellNotification n;
  n.id = m_NextNotifId++;
  n.title = std::move(title);
  n.body = std::move(body);
  n.time_label = current_hhmm();
  n.app_id = std::move(app_id);
  m_Notifications.insert(m_Notifications.begin(), std::move(n));
  if (m_Notifications.size() > 14) {
    m_Notifications.resize(14);
  }
}

bool SessionManager::is_app_running(std::string_view app_id) const noexcept {
  if (app_id.empty()) {
    return false;
  }
  return std::any_of(m_Windows.begin(), m_Windows.end(),
                     [app_id](const SessionWindowInfo &w) {
                       return w.app_id == app_id;
                     });
}

void SessionManager::note_app_used(std::string_view app_id) {
  if (app_id.empty()) {
    return;
  }
  std::erase(m_RecentApps, app_id);
  m_RecentApps.insert(m_RecentApps.begin(), std::string(app_id));
  if (m_RecentApps.size() > kMaxRecentApps) {
    m_RecentApps.resize(kMaxRecentApps);
  }
  ++m_RecentEpoch;
}

void SessionManager::set_recent_apps(std::vector<std::string> ids) {
  m_RecentApps.clear();
  for (auto &id : ids) {
    if (!id.empty() && m_RecentApps.size() < kMaxRecentApps &&
        std::find(m_RecentApps.begin(), m_RecentApps.end(), id) ==
            m_RecentApps.end()) {
      m_RecentApps.push_back(std::move(id));
    }
  }
}

AppStatusSnapshot SessionManager::app_status() const {
  AppStatusSnapshot st;
  auto consider = [&](const std::string &id) {
    if (id.empty()) {
      return;
    }
    if (is_app_running(id) &&
        std::find(st.running.begin(), st.running.end(), id) == st.running.end()) {
      st.running.push_back(id);
    }
    if (is_on_desktop(id) && std::find(st.on_desktop.begin(), st.on_desktop.end(),
                                       id) == st.on_desktop.end()) {
      st.on_desktop.push_back(id);
    }
  };
  for (const auto &app : m_InstalledApps) {
    consider(app.app_id);
  }
  for (const auto &w : m_Windows) {
    consider(w.app_id);
  }
  for (const auto &p : m_DesktopPins) {
    consider(p.app_id);
  }
  for (const auto &w : m_Widgets.all()) {
    consider(w.id);
  }
  // Order-independent comparison between snapshots.
  std::sort(st.running.begin(), st.running.end());
  std::sort(st.on_desktop.begin(), st.on_desktop.end());
  st.recent = m_RecentApps;
  return st;
}

std::vector<std::string> SessionManager::apps_window_args() const {
  auto join = [](const std::vector<std::string> &ids) {
    std::string out;
    for (const auto &id : ids) {
      if (!out.empty()) {
        out += ',';
      }
      out += id;
    }
    return out;
  };
  const auto st = app_status();
  return {"--apps", "--running=" + join(st.running),
          "--on-desktop=" + join(st.on_desktop), "--recent=" + join(st.recent)};
}

void SessionManager::subscribe_app_status(raster::SurfaceId surface) {
  if (std::find(m_AppStatusSubscribers.begin(), m_AppStatusSubscribers.end(),
                surface) == m_AppStatusSubscribers.end()) {
    m_AppStatusSubscribers.push_back(surface);
    m_AppStatusNewSubscribers.push_back(surface);
  }
}

std::vector<SessionAction> SessionManager::take_app_status_updates() {
  std::vector<SessionAction> actions;
  if (m_AppStatusSubscribers.empty()) {
    return actions;
  }
  auto status = app_status();
  const bool changed = !(status == m_LastAppStatus);
  const auto &targets = changed ? m_AppStatusSubscribers : m_AppStatusNewSubscribers;
  for (const auto sid : targets) {
    actions.push_back(SessionActionNotifyAppStatus{sid, status});
  }
  m_AppStatusNewSubscribers.clear();
  m_LastAppStatus = std::move(status);
  return actions;
}

std::vector<SessionAction>
SessionManager::begin_file_pick(std::uint64_t client, std::uint64_t request_id,
                                std::string title, std::vector<std::string> accept,
                                bool folder, std::string token) {
  std::vector<SessionAction> actions;
  if (client == 0 || token.size() < 16) {
    return actions;
  }
  // One picker per connection: a new request replaces (cancels) the old one.
  for (auto it = m_FilePicks.begin(); it != m_FilePicks.end();) {
    if (it->client == client) {
      actions.push_back(SessionActionFilePicked{client, it->request_id, {}});
      it = m_FilePicks.erase(it);
    } else {
      ++it;
    }
  }
  constexpr std::size_t kMaxPicks = 8;
  if (m_FilePicks.size() >= kMaxPicks) {
    actions.push_back(SessionActionFilePicked{client, request_id, {}});
    return actions;
  }
  m_FilePicks.push_back(PendingFilePick{client, request_id, token});
  std::string acc;
  for (const auto &a : accept) {
    if (a.find(',') != std::string::npos) continue;
    acc += (acc.empty() ? "" : ",") + a;
  }
  std::vector<std::string> args{"--pick",
                                "--pick-title=" + (title.empty() ? std::string(folder ? "Choose a folder" : "Choose a file") : title)};
  if (!acc.empty()) args.push_back("--accept=" + acc);
  if (folder) args.push_back("--pick-folder");
  actions.push_back(SessionActionLaunchApp{std::string(kFilerAppId), std::move(args),
                                          {{"GIRAFFA_PICK_TOKEN", token}}, token});
  return actions;
}

std::vector<SessionAction> SessionManager::complete_file_pick(std::string_view token,
                                                              std::string uri) {
  std::vector<SessionAction> actions;
  const auto it = std::find_if(m_FilePicks.begin(), m_FilePicks.end(),
                               [&](const PendingFilePick &p) { return p.token == token; });
  if (it == m_FilePicks.end()) {
    return actions;
  }
  if (!uri.starts_with("file://")) {
    uri.clear(); // only local files / folders; anything else counts as cancel
  }
  actions.push_back(SessionActionFilePicked{it->client, it->request_id, std::move(uri)});
  m_FilePicks.erase(it);
  return actions;
}

void SessionManager::forget_client_file_picks(std::uint64_t client) {
  std::erase_if(m_FilePicks, [client](const PendingFilePick &p) { return p.client == client; });
}

raster::WindowTheme SessionManager::window_theme() const {
  auto wt = raster::WindowTheme::from_theme_pack(m_Theme, m_Config.window_header_height);
  wt.focus_accent_active_only = m_Config.focus_accent_active_only;
  wt.buttons_position = m_Config.window_buttons_position == "right" ? raster::WindowButtonsPosition::Right
                                                                    : raster::WindowButtonsPosition::Left;
  return wt;
}

std::vector<SessionAction> SessionManager::set_hour(int hour) {
  const bool night = m_Config.look.night(hour);
  if (night == m_Night) return {};
  m_Night = night;
  if (m_Config.look.scheme != "auto" ||
      m_Themes.choose(m_Config.theme, m_Config.look, night) == m_Theme.tokens.name ||
      !m_Themes.load(m_Config.theme, m_Config.look, m_Theme, night)) {
    return {};
  }
  return {SessionActionSetWindowTheme{window_theme()}};
}

std::vector<SessionAction>
SessionManager::apply_settings(const config::SessionConfig &next) {
  std::vector<SessionAction> actions;
  const bool collapsed_for_max =
      m_MaximizedSurface != 0 && m_Config.collapses_panel_on_max();
  m_Config.wallpaper_fit = next.wallpaper_fit;
  m_Config.wallpaper_mode = next.wallpaper_mode;
  m_Config.wallpaper_file = next.wallpaper_file;
  m_Config.wallpaper_carousel_dir = next.wallpaper_carousel_dir;
  m_Config.wallpaper_carousel_files = next.wallpaper_carousel_files;
  m_Config.wallpaper_interval_min = next.wallpaper_interval_min;
  m_Config.wallpaper_shuffle = next.wallpaper_shuffle;
  m_Config.wallpaper_url = next.wallpaper_url;
  m_Config.wallpaper_url_refresh_hours = next.wallpaper_url_refresh_hours;
  m_Config.window_buttons_position = next.window_buttons_position;
  m_Config.window_grouping_policy = next.window_grouping_policy;
  m_Config.focus_accent_active_only = next.focus_accent_active_only;
  m_Config.panel_layout = next.panel_layout;
  m_Config.panel_side = next.panel_side;
  m_Config.merge_maximized_header = next.merge_maximized_header;
  m_Config.merged_header_align = next.merged_header_align;
  m_Config.auto_collapse_widgets_on_max = next.auto_collapse_widgets_on_max;
  m_Config.keyboard = next.keyboard;
  if (m_Themes.load(next.theme, next.look, m_Theme, m_Night)) {
    m_Config.theme = next.theme;
    m_Config.look = next.look;
  } else if (next.look != m_Config.look && m_Themes.load(m_Config.theme, next.look, m_Theme, m_Night)) {
    m_Config.look = next.look; // the theme is gone, the wishes are not
  }
  actions.push_back(SessionActionSetWindowTheme{window_theme()});
  const auto wa = compute_workarea();
  actions.push_back(SessionActionSetWorkarea{wa});
  if (m_MaximizedSurface != 0) {
    actions.push_back(SessionActionSetWindowMaximized{
        m_MaximizedSurface, true, m_Config.merges_maximized_header(), wa});
    if (m_Config.column_panel()) {
      m_MaximizedSurface = 0; // it has its own title bar again
      if (collapsed_for_max) {
        m_RailCollapsed = m_RailCollapsedBeforeMax;
        actions.push_back(SessionActionSetWorkarea{compute_workarea()});
      }
    }
  }
  append_redock_actions(actions);
  m_StatusText = "Settings applied";
  return actions;
}

std::optional<std::vector<SessionAction>>
SessionManager::handle_shell_uri(std::string_view uri) {
  constexpr std::string_view kScheme = "shell://";
  if (!uri.starts_with(kScheme)) {
    return std::nullopt;
  }
  uri.remove_prefix(kScheme.size());
  // shell://settings/changed/<app_id>: the Settings app saved that app's page;
  // tell the app's own connections (never others) to re-read it.
  if (constexpr std::string_view kChanged = "settings/changed/"; uri.starts_with(kChanged)) {
    const std::string page(uri.substr(kChanged.size()));
    std::vector<SessionAction> actions;
    if (!config::is_valid_settings_id(page)) {
      return actions;
    }
    SessionActionNotifySettingsChanged note{{}, page};
    for (const auto &w : m_Windows) {
      const auto client = raster::client_of_surface(w.id);
      if (w.app_id != page || client == 0 || client >= 0xFFFF0000ULL) {
        continue; // compositor-internal and Wayland windows have no connection
      }
      if (std::find(note.clients.begin(), note.clients.end(), client) == note.clients.end()) {
        note.clients.push_back(client);
      }
    }
    if (!note.clients.empty()) {
      actions.push_back(std::move(note));
    }
    return actions;
  }
  const auto slash = uri.find('/');
  if (slash == std::string_view::npos) {
    return std::nullopt;
  }
  const std::string_view verb = uri.substr(0, slash);
  std::string app_id(uri.substr(slash + 1));
  if (verb != "pin" && verb != "unpin" && verb != "widget") {
    return std::nullopt;
  }
  // shell://widget/<id>@<slot> picks the slot (rail | desktop | ...).
  std::optional<WidgetSlot> wanted_slot;
  if (const auto at = app_id.find('@'); at != std::string::npos) {
    wanted_slot = parse_widget_slot(std::string_view(app_id).substr(at + 1));
    if (!wanted_slot || verb != "widget") {
      m_StatusText = "Unknown widget slot: " + app_id.substr(at + 1);
      return std::vector<SessionAction>{};
    }
    app_id.resize(at);
  }

  // Only manifests the session knows about; a client cannot invent app ids.
  const SessionAppEntry *app = nullptr;
  for (const auto &a : m_InstalledApps) {
    if (a.app_id == app_id) {
      app = &a;
      break;
    }
  }
  std::vector<SessionAction> actions;
  if (app == nullptr) {
    if (m_Widgets.is_builtin(app_id)) { // built-in widgets have no manifest
      if (verb == "unpin") {
        (void)remove_widget(app_id, WidgetSlot::Desktop);
        return actions;
      }
      return place_widget(app_id, wanted_slot.value_or(WidgetSlot::Desktop));
    }
    m_StatusText = "Unknown app: " + app_id;
    return actions;
  }
  const std::string name = app->name.empty() ? app->app_id : app->name;

  if (verb == "unpin") {
    if (unpin_from_desktop(app_id)) {
      push_notification("Desktop", "Removed " + name + " from desktop", app_id);
    }
    return actions;
  }
  if (verb == "pin" || !app->is_widget) {
    if (is_on_desktop(app_id)) {
      push_notification("Desktop", name + " is already on desktop", app_id);
      return actions;
    }
    (void)pin_to_desktop(raster::ShellDesktopPin{
        app_id, name, app->category, app->is_widget, is_app_running(app_id)});
    return actions;
  }
  if (wanted_slot) {
    return place_widget(app_id, *wanted_slot);
  }
  // verb == "widget" for a widget manifest: same path as Ctrl+K "widget:".
  return execute_search_result(
      raster::ShellSearchResult{"widget:" + app_id, name, app->category,
                                "WIDGET", app_id, true, is_app_running(app_id),
                                is_on_desktop(app_id)},
      /*pin_only=*/false);
}

void SessionManager::set_installed_apps(std::vector<SessionAppEntry> apps) {
  m_InstalledApps = std::move(apps);
  m_Widgets.clear_external();
  for (const auto &a : m_InstalledApps) {
    if (!a.is_widget) {
      continue;
    }
    WidgetDescriptor d;
    d.id = a.app_id;
    d.name = a.name.empty() ? a.app_id : a.name;
    d.provider = WidgetProvider::External;
    for (const auto &s : a.slots) {
      if (const auto slot = parse_widget_slot(s); slot && !d.supports(*slot)) {
        d.slots.push_back(*slot);
      }
    }
    if (d.slots.empty()) {
      d.slots = {WidgetSlot::Rail, WidgetSlot::Desktop};
    }
    d.size = parse_widget_size(a.size);
    // "shell" / "shell.*" belong to the shell: a manifest cannot take them.
    if (!m_Widgets.is_builtin(d.id) && d.id != "shell" && !d.id.starts_with("shell.")) {
      (void)m_Widgets.add(std::move(d));
    }
  }
}

std::vector<SessionAction> SessionManager::place_widget(std::string_view id,
                                                        WidgetSlot slot) {
  std::vector<SessionAction> actions;
  const auto *d = m_Widgets.find(id);
  if (d == nullptr) {
    m_StatusText = "Unknown widget: " + std::string(id);
    return actions;
  }
  if (!d->supports(slot)) {
    m_StatusText = d->name + " cannot be placed in " + std::string(to_string(slot));
    return actions;
  }
  if (d->provider == WidgetProvider::Builtin) {
    // Only the desktop hosts built-ins so far.
    if (slot == WidgetSlot::Desktop &&
        std::find(m_DesktopBuiltins.begin(), m_DesktopBuiltins.end(), id) ==
            m_DesktopBuiltins.end()) {
      m_DesktopBuiltins.emplace_back(id);
      push_notification("Widgets", d->name + " placed on desktop", d->id);
    }
    return actions;
  }
  if (slot == WidgetSlot::Rail || slot == WidgetSlot::Desktop) {
    if (is_widget_placed(id, slot)) {
      m_StatusText = d->name + " is already on the " +
                     std::string(slot == WidgetSlot::Desktop ? "desktop" : "panel");
      return actions;
    }
    if (slot == WidgetSlot::Desktop) {
      // Already running in the panel: move that card onto the desktop.
      for (const auto &[sid, title] : m_MorphedWidgets) {
        if (const auto *w = find_window(sid); w != nullptr && w->app_id == id) {
          const auto r = next_desktop_widget_rect(d->size);
          return pin_widget_at(sid, r.x + r.width * 0.5f, r.y + 16.0f);
        }
      }
    }
    if (is_widget_active(id)) {
      m_StatusText = d->name + " is already open";
      return actions;
    }
    // Launch; the surface lands in `slot` when it arrives (on_window_created).
    m_WidgetPickerOpen = false;
    m_PendingWidgetLaunches[d->id] = slot;
    m_StatusText = "Adding widget " + d->name + "...";
    actions.push_back(SessionActionLaunchApp{d->id});
    return actions;
  }
  m_StatusText = "Slot " + std::string(to_string(slot)) + " is not available yet";
  return actions;
}

bool SessionManager::remove_widget(std::string_view id, WidgetSlot slot) {
  if (!m_Widgets.is_builtin(id) || slot != WidgetSlot::Desktop) {
    return false;
  }
  const auto before = m_DesktopBuiltins.size();
  std::erase(m_DesktopBuiltins, id);
  return m_DesktopBuiltins.size() != before;
}

bool SessionManager::is_widget_placed(std::string_view id,
                                      WidgetSlot slot) const noexcept {
  if (m_Widgets.is_builtin(id)) {
    return slot == WidgetSlot::Desktop &&
           std::find(m_DesktopBuiltins.begin(), m_DesktopBuiltins.end(), id) !=
               m_DesktopBuiltins.end();
  }
  const auto *d = m_Widgets.find(id);
  if (d == nullptr || !d->supports(slot)) {
    return false;
  }
  if (slot == WidgetSlot::Desktop) {
    return std::any_of(m_DesktopWidgetRects.begin(), m_DesktopWidgetRects.end(),
                       [&](const auto &e) {
                         const auto *w = find_window(e.first);
                         return w != nullptr && w->app_id == id;
                       });
  }
  if (slot == WidgetSlot::Rail) {
    return std::any_of(m_MorphedWidgets.begin(), m_MorphedWidgets.end(),
                       [&](const auto &e) {
                         const auto *w = find_window(e.first);
                         return w != nullptr && w->app_id == id;
                       });
  }
  return false;
}

raster::RectF SessionManager::desktop_widget_size(WidgetSize size) noexcept {
  switch (size) {
  case WidgetSize::Small: return {0, 0, 176.0f, 120.0f};
  case WidgetSize::Large: return {0, 0, 320.0f, 220.0f};
  case WidgetSize::Medium: break;
  }
  return {0, 0, 224.0f, 160.0f};
}

raster::RectF SessionManager::next_desktop_widget_rect(WidgetSize size) const {
  const raster::RectF sz = desktop_widget_size(size);
  const auto wa = compute_workarea();
  constexpr float kGap = 16.0f;
  constexpr float kBuiltinColumn = 228.0f + 18.0f; // shell's own widget column
  auto overlaps = [&](const raster::RectF &r) {
    for (const auto &[sid, o] : m_DesktopWidgetRects) {
      if (r.x < o.x + o.width + kGap * 0.5f && o.x < r.x + r.width + kGap * 0.5f &&
          r.y < o.y + o.height + kGap * 0.5f && o.y < r.y + r.height + kGap * 0.5f) {
        return true;
      }
    }
    return false;
  };
  // Columns right to left (left of the built-in column), rows top to bottom.
  float x = wa.x + wa.width - kBuiltinColumn - kGap - sz.width;
  for (; x >= wa.x + kGap; x -= sz.width + kGap) {
    for (float y = wa.y + 18.0f; y + sz.height <= wa.y + wa.height - kGap;
         y += sz.height + kGap) {
      const raster::RectF r{x, y, sz.width, sz.height};
      if (!overlaps(r)) {
        return r;
      }
    }
  }
  // Desktop full: stack at the first spot.
  return {std::max(wa.x + kGap, wa.x + wa.width - kBuiltinColumn - kGap - sz.width),
          wa.y + 18.0f, sz.width, sz.height};
}

void SessionManager::cancel_pending_widget_launch(std::string_view app_id) {
  if (!app_id.empty()) {
    m_PendingWidgetLaunches.erase(std::string(app_id));
  }
}

bool SessionManager::is_on_desktop(std::string_view app_id) const noexcept {
  if (app_id.empty()) {
    return false;
  }
  if (is_widget_placed(app_id, WidgetSlot::Desktop)) {
    return true;
  }
  if (const auto it = m_PendingWidgetLaunches.find(std::string(app_id));
      it != m_PendingWidgetLaunches.end() && it->second == WidgetSlot::Desktop) {
    return true;
  }
  return std::any_of(m_DesktopPins.begin(), m_DesktopPins.end(),
                     [app_id](const raster::ShellDesktopPin &p) {
                       return p.app_id == app_id;
                     });
}

bool SessionManager::pin_to_desktop(raster::ShellDesktopPin item) {
  if (item.app_id.empty()) {
    return false;
  }
  if (m_Widgets.is_builtin(item.app_id)) {
    (void)place_widget(item.app_id, WidgetSlot::Desktop);
    return is_widget_placed(item.app_id, WidgetSlot::Desktop);
  }
  const bool exists = std::any_of(
      m_DesktopPins.begin(), m_DesktopPins.end(),
      [&item](const raster::ShellDesktopPin &p) {
        return p.app_id == item.app_id;
      });
  if (exists) {
    return false;
  }
  const std::string label = item.name.empty() ? item.app_id : item.name;
  item.running = is_app_running(item.app_id);
  m_DesktopPins.push_back(std::move(item));
  push_notification("Desktop", "Pinned " + label + " to desktop");
  return true;
}

bool SessionManager::unpin_from_desktop(std::string_view app_id) {
  if (m_Widgets.is_builtin(app_id)) {
    return remove_widget(app_id, WidgetSlot::Desktop);
  }
  const auto before = m_DesktopPins.size();
  m_DesktopPins.erase(
      std::remove_if(m_DesktopPins.begin(), m_DesktopPins.end(),
                     [app_id](const raster::ShellDesktopPin &p) {
                       return p.app_id == app_id;
                     }),
      m_DesktopPins.end());
  return m_DesktopPins.size() != before;
}

void SessionManager::open_search() {
  if (m_RenamingBoardIndex.has_value()) {
    cancel_rename_workspace();
  }
  m_SearchOpen = true;
  m_SearchQuery.clear();
  m_SearchSelected = 0;
}

void SessionManager::close_search() noexcept {
  m_SearchOpen = false;
  m_SearchQuery.clear();
  m_SearchSelected = 0;
}

void SessionManager::toggle_search() {
  if (m_SearchOpen) {
    close_search();
  } else {
    open_search();
  }
}

std::vector<raster::ShellSearchResult>
SessionManager::compute_search_results() const {
  std::vector<raster::ShellSearchResult> all;
  const std::string q = to_lower_copy(m_SearchQuery);

  if (q.empty()) {
    // The launcher grid: programs only, most recently used first.
    if (!m_InstalledApps.empty()) {
      for (const auto &app : m_InstalledApps) {
        if (app.is_widget) continue;
        all.push_back(raster::ShellSearchResult{
            "app:" + app.app_id, app.name.empty() ? app.app_id : app.name,
            app.category, "APP", app.app_id, false, is_app_running(app.app_id),
            is_on_desktop(app.app_id)});
      }
    } else {
      for (const auto &l : m_Launchers) {
        if (l.app_id.empty() || !l.uri.empty()) continue;
        all.push_back(raster::ShellSearchResult{
            "app:" + l.app_id, l.name.empty() ? l.app_id : l.name, l.app_id, "APP",
            l.app_id, false, is_app_running(l.app_id), is_on_desktop(l.app_id)});
      }
    }
    // The column has no place for pinned programs and files: they come first.
    std::vector<raster::ShellSearchResult> pins;
    for (std::size_t i = 0; m_Config.column_panel() && i < m_Launchers.size(); ++i) {
      const auto &l = m_Launchers[i];
      if (!l.uri.empty()) {
        pins.push_back(raster::ShellSearchResult{
            "pin:" + std::to_string(i), l.name.empty() ? l.uri : l.name, l.uri,
            l.is_dir ? "FOLDER" : "FILE", l.app_id, false, false, false});
        continue;
      }
      const auto it = std::find_if(all.begin(), all.end(), [&](const auto &res) {
        return res.app_id == l.app_id;
      });
      if (it != all.end()) {
        pins.push_back(std::move(*it));
        all.erase(it);
      }
    }
    auto rank = [this](const raster::ShellSearchResult &res) {
      return std::find(m_RecentApps.begin(), m_RecentApps.end(), res.app_id) -
             m_RecentApps.begin();
    };
    std::stable_sort(all.begin(), all.end(),
                     [&](const auto &a, const auto &b) { return rank(a) < rank(b); });
    all.insert(all.begin(), std::make_move_iterator(pins.begin()),
               std::make_move_iterator(pins.end()));
    constexpr std::size_t kMaxTiles = 4 * raster::kLauncherColumns;
    if (all.size() >= kMaxTiles) {
      all.resize(kMaxTiles - 1);
    }
    // The way to everything else: widgets, pinning, the programs cut off above.
    all.push_back(raster::ShellSearchResult{"cmd:apps", "All Apps", "", "CMD", "",
                                            false, false, false});
    return all;
  }

  auto matches = [&](std::string_view title, std::string_view sub,
                     std::string_view badge) {
    if (q.empty()) {
      return true;
    }
    return to_lower_copy(title).find(q) != std::string::npos ||
           to_lower_copy(sub).find(q) != std::string::npos ||
           to_lower_copy(badge).find(q) != std::string::npos;
  };

  if (!m_InstalledApps.empty()) {
    for (const auto &app : m_InstalledApps) {
      const std::string name = app.name.empty() ? app.app_id : app.name;
      const std::string sub =
          app.category.empty() ? app.app_id : (app.category + " · " + app.app_id);
      const std::string badge = app.is_widget ? "WIDGET" : "APP";
      if (!matches(name, sub, badge)) {
        continue;
      }
      const auto *d = app.is_widget ? m_Widgets.find(app.app_id) : nullptr;
      if (d != nullptr && d->slots.size() > 1) {
        // One result per slot the manifest allows: "Clock → Desktop".
        for (const auto slot : d->slots) {
          if (slot != WidgetSlot::Rail && slot != WidgetSlot::Desktop) continue;
          all.push_back(raster::ShellSearchResult{
              "widget@" + std::string(to_string(slot)) + ":" + app.app_id,
              name + (slot == WidgetSlot::Desktop ? " \u2192 Desktop" : " \u2192 Panel"),
              sub, badge, app.app_id, true, is_app_running(app.app_id),
              is_widget_placed(app.app_id, slot)});
        }
        continue;
      }
      all.push_back(raster::ShellSearchResult{
          (app.is_widget ? "widget:" : "app:") + app.app_id, name, sub, badge,
          app.app_id, app.is_widget, is_app_running(app.app_id),
          is_on_desktop(app.app_id)});
    }
  } else {
    for (const auto &l : m_Launchers) {
      if (l.app_id.empty()) continue;
      const std::string name = l.name.empty() ? l.app_id : l.name;
      if (matches(name, l.app_id, "APP")) {
        all.push_back(raster::ShellSearchResult{
            "app:" + l.app_id, name, l.app_id, "APP", l.app_id, false,
            is_app_running(l.app_id), is_on_desktop(l.app_id)});
      }
    }
    for (const auto &w : m_WidgetCatalog) {
      const std::string name = w.name.empty() ? w.app_id : w.name;
      if (matches(name, w.app_id, "WIDGET")) {
        all.push_back(raster::ShellSearchResult{
            "widget:" + w.app_id, name, w.app_id, "WIDGET", w.app_id, true,
            is_app_running(w.app_id), is_on_desktop(w.app_id)});
      }
    }
  }

  for (const auto &w : m_Widgets.all()) {
    if (w.provider != WidgetProvider::Builtin) {
      continue;
    }
    if (matches(w.name, "Built-in widget", "WIDGET")) {
      all.push_back(raster::ShellSearchResult{
          "widget:" + w.id, w.name, "Built-in widget", "WIDGET", w.id, true,
          false, is_on_desktop(w.id)});
    }
  }

  for (std::size_t i = 0; i < m_Config.boards.size(); ++i) {
    if (i < 32 && (hidden_spaces() >> i & 1U) != 0) continue;
    const std::string title = "Switch to " + space_title(i);
    const std::string sub = "Workspace #" + std::to_string(i + 1);
    if (matches(title, sub, "SPACE")) {
      all.push_back(raster::ShellSearchResult{
          "ws:" + std::to_string(i), title, sub, "SPACE", {}, false,
          i == m_ActiveBoardIndex, false});
    }
  }

  struct CmdDef {
    const char *id;
    const char *title;
    const char *sub;
  };
  static constexpr CmdDef kCommands[] = {
      {"cmd:apps", "All Apps and Widgets", "Browse, pin and place widgets"},
      {"cmd:overview", "Workspace Overview", "Thumbnails & window grid (Super+O)"},
      {"cmd:tiling", "Toggle Tiling Layout", "Master-stack window tiling (Super+T)"},
      {"cmd:night-light", "Toggle Night Light", "Warm screen filter"},
      {"cmd:focus", "Toggle Focus Mode", "Mute notification distractions"},
      {"cmd:rail", "Toggle Side Panel", "Quick settings & notifications"},
      {"cmd:sync", "Filer Sync Now", "Refresh workspace directory"},
      {"cmd:theme", "Next Visual Theme", "Cycle installed theme packs"},
      {"cmd:settings", "Settings", "Theme, windows, keyboard and app settings"},
  };
  for (const auto &cmd : kCommands) {
    if (matches(cmd.title, cmd.sub, "ACTION")) {
      all.push_back(raster::ShellSearchResult{
          cmd.id, cmd.title, cmd.sub, "ACTION", {}, false, false, false});
    }
  }

  if (all.size() > 8) {
    all.resize(8);
  }
  return all;
}

std::vector<SessionAction>
SessionManager::execute_search_result(const raster::ShellSearchResult &res,
                                      bool pin_only) {
  std::vector<SessionAction> actions;
  if (pin_only && !res.app_id.empty()) {
    (void)pin_to_desktop(raster::ShellDesktopPin{
        res.app_id, res.title, res.badge, res.is_widget, res.running});
    close_search();
    return actions;
  }

  close_search();
  if (res.id.starts_with("pin:")) {
    return handle_shell_click("launch-pin-" + res.id.substr(4));
  }
  if (res.id.starts_with("app:")) {
    actions.push_back(SessionActionLaunchApp{res.app_id});
  } else if (res.id.starts_with("widget@")) {
    // "widget@<slot>:<id>": the slot the user picked.
    const auto colon = res.id.find(':');
    if (const auto slot = parse_widget_slot(
            std::string_view(res.id).substr(7, colon == std::string::npos ? 0 : colon - 7))) {
      return place_widget(res.app_id, *slot);
    }
  } else if (res.id.starts_with("widget:")) {
    // The widget's first declared slot is its default home.
    if (const auto *d = m_Widgets.find(res.app_id); d && !d->slots.empty()) {
      return place_widget(res.app_id, d->slots.front());
    }
    return handle_shell_click("add-widget-" + res.app_id);
  } else if (res.id.starts_with("ws:")) {
    if (const auto idx = parse_u64(std::string_view(res.id).substr(3));
        idx && *idx < m_Config.boards.size()) {
      m_ActiveBoardIndex = static_cast<std::size_t>(*idx);
      actions.push_back(
          SessionActionSwitchBoard{static_cast<WorkspaceId>(*idx)});
    }
  } else if (res.id == "cmd:settings") {
    return handle_shell_click("btn-open-settings");
  } else if (res.id == "cmd:apps") {
    return handle_shell_click("btn-apps-window");
  } else if (res.id == "cmd:overview") {
    return handle_shell_click("btn-overview");
  } else if (res.id == "cmd:tiling") {
    return handle_shell_click("btn-tiling");
  } else if (res.id == "cmd:night-light") {
    return handle_shell_click("qs-night-light");
  } else if (res.id == "cmd:focus") {
    return handle_shell_click("qs-focus");
  } else if (res.id == "cmd:rail") {
    return handle_shell_click("btn-toggle-rail");
  } else if (res.id == "cmd:sync") {
    return handle_shell_click("btn-desktop-filer-sync");
  } else if (res.id == "cmd:theme") {
    return handle_shell_click("btn-cycle-theme");
  }
  return actions;
}

bool SessionManager::handle_global_input(
    const input::InputEvent &ev, std::vector<SessionAction> &out_actions) {
  // A release goes where its press went. Otherwise the app that saw Ctrl go
  // down before Ctrl+K opened the launcher would never see it come up.
  const auto *key = std::get_if<input::KeyInputEvent>(&ev);
  if (key != nullptr && key->action == input::KeyAction::Released) {
    return std::erase(m_ConsumedKeys, key->key) > 0;
  }
  if (key != nullptr && key->action == input::KeyAction::Repeat) {
    const bool ours = std::find(m_ConsumedKeys.begin(), m_ConsumedKeys.end(),
                                key->key) != m_ConsumedKeys.end();
    switch (key->key) {
    case input::KeyCode::Backspace: case input::KeyCode::Tab:
    case input::KeyCode::Left: case input::KeyCode::Right:
    case input::KeyCode::Up: case input::KeyCode::Down:
      if (ours) (void)handle_shell_input(ev, out_actions);
      break;
    default: // Enter, Escape, Ctrl+K: once per press
      break;
    }
    return ours;
  }
  const bool consumed = handle_shell_input(ev, out_actions);
  if (key != nullptr && key->action == input::KeyAction::Pressed && consumed &&
      std::find(m_ConsumedKeys.begin(), m_ConsumedKeys.end(), key->key) ==
          m_ConsumedKeys.end()) {
    m_ConsumedKeys.push_back(key->key);
  }
  return consumed;
}

bool SessionManager::handle_shell_input(
    const input::InputEvent &ev, std::vector<SessionAction> &out_actions) {
  if (is_renaming_workspace()) {
    if (handle_rename_input(ev, out_actions)) {
      return true;
    }
  }

  if (const auto *ki = std::get_if<input::KeyInputEvent>(&ev)) {
    const bool ctrl = (ki->modifiers & input::ModControl) != 0;
    const bool super = (ki->modifiers & input::ModSuper) != 0;
    if (ki->action == input::KeyAction::Pressed && ctrl && !super &&
        ki->key == input::KeyCode::K) {
      toggle_search();
      return true;
    }
  }

  if (!m_SearchOpen) {
    return false;
  }

  if (const auto *ti = std::get_if<input::TextInputEvent>(&ev)) {
    for (unsigned char ch : ti->utf8) {
      if (ch < 0x20U || ch == 0x7FU) {
        return true;
      }
    }
    if (m_SearchQuery.size() + ti->utf8.size() <= 64) {
      m_SearchQuery += ti->utf8;
      m_SearchSelected = 0;
    }
    return true;
  }

  if (const auto *ki = std::get_if<input::KeyInputEvent>(&ev)) {
    if (ki->key == input::KeyCode::Escape) {
      close_search();
      return true;
    }
    if (ki->key == input::KeyCode::Backspace) {
      if (!m_SearchQuery.empty()) {
        while (!m_SearchQuery.empty() &&
               (static_cast<unsigned char>(m_SearchQuery.back()) & 0xC0U) ==
                   0x80U) {
          m_SearchQuery.pop_back();
        }
        if (!m_SearchQuery.empty()) {
          m_SearchQuery.pop_back();
        }
        m_SearchSelected = 0;
      }
      return true;
    }
    const auto results = compute_search_results();
    if (m_SearchQuery.empty() && !results.empty()) { // grid: move by cell
      const auto n = static_cast<std::ptrdiff_t>(results.size());
      const auto cols = static_cast<std::ptrdiff_t>(raster::kLauncherColumns);
      const auto at = static_cast<std::ptrdiff_t>(
          std::min(m_SearchSelected, results.size() - 1));
      std::ptrdiff_t to = at;
      if (ki->key == input::KeyCode::Left) to = at - 1;
      else if (ki->key == input::KeyCode::Right) to = at + 1;
      else if (ki->key == input::KeyCode::Up) to = at - cols;
      else if (ki->key == input::KeyCode::Down) to = at + cols;
      if (to != at) {
        if (to >= 0 && to < n) {
          m_SearchSelected = static_cast<std::size_t>(to);
        }
        return true;
      }
    }
    if (ki->key == input::KeyCode::Down ||
        (ki->key == input::KeyCode::Tab &&
         (ki->modifiers & input::ModShift) == 0)) {
      if (!results.empty()) {
        m_SearchSelected = (m_SearchSelected + 1) % results.size();
      }
      return true;
    }
    if (ki->key == input::KeyCode::Up ||
        (ki->key == input::KeyCode::Tab &&
         (ki->modifiers & input::ModShift) != 0)) {
      if (!results.empty()) {
        m_SearchSelected =
            (m_SearchSelected + results.size() - 1) % results.size();
      }
      return true;
    }
    if (ki->key == input::KeyCode::Enter) {
      if (!results.empty()) {
        const std::size_t idx =
            std::min(m_SearchSelected, results.size() - 1);
        const bool alt_held = (ki->modifiers & input::ModAlt) != 0;
        auto acts = execute_search_result(results[idx], alt_held);
        out_actions.insert(out_actions.end(), acts.begin(), acts.end());
      }
      return true;
    }
    return true;
  }

  return false;
}

std::optional<std::size_t>
SessionManager::find_launcher_by_ref(std::string_view ref) const noexcept {
  for (std::size_t i = 0; i < m_Launchers.size(); ++i) {
    const auto &l = m_Launchers[i];
    if (!l.uri.empty()) {
      if (l.uri == ref) {
        return i;
      }
    } else if (ref.starts_with("app://") && ref.substr(6) == l.app_id) {
      return i;
    } else if (ref == l.app_id) {
      return i;
    }
  }
  return std::nullopt;
}

bool SessionManager::pin_launcher(raster::ShellAppLauncher item,
                                  std::optional<std::size_t> insert_index) {
  if (item.uri.empty() && item.app_id.empty()) {
    return false;
  }
  const std::string ref =
      item.uri.empty() ? ("app://" + item.app_id) : item.uri;
  if (const auto existing = find_launcher_by_ref(ref)) {
    if (insert_index.has_value()) {
      return move_launcher(*existing, *insert_index);
    }
    m_StatusText = (item.name.empty() ? ref : item.name) + " is already pinned";
    return false;
  }
  const std::string label =
      item.name.empty() ? (item.uri.empty() ? item.app_id : item.uri) : item.name;
  if (insert_index.has_value() && *insert_index < m_Launchers.size()) {
    m_Launchers.insert(
        m_Launchers.begin() + static_cast<std::ptrdiff_t>(*insert_index),
        std::move(item));
  } else {
    m_Launchers.push_back(std::move(item));
  }
  m_StatusText = "Pinned to panel: " + label;
  return true;
}

bool SessionManager::unpin_launcher(std::size_t index) {
  if (index >= m_Launchers.size()) {
    return false;
  }
  const std::string label = m_Launchers[index].name.empty()
                                ? m_Launchers[index].app_id
                                : m_Launchers[index].name;
  m_Launchers.erase(m_Launchers.begin() + static_cast<std::ptrdiff_t>(index));
  m_StatusText = "Unpinned from panel: " + label;
  return true;
}

bool SessionManager::unpin_launcher_by_ref(std::string_view ref) {
  if (const auto idx = find_launcher_by_ref(ref)) {
    return unpin_launcher(*idx);
  }
  return false;
}

bool SessionManager::move_launcher(std::size_t from, std::size_t to) {
  if (from >= m_Launchers.size() || m_Launchers.size() < 2) {
    return false;
  }
  std::size_t dst = std::min(to, m_Launchers.size());
  if (dst > from) {
    --dst;
  }
  if (dst == from) {
    return false;
  }
  auto item = std::move(m_Launchers[from]);
  m_Launchers.erase(m_Launchers.begin() + static_cast<std::ptrdiff_t>(from));
  m_Launchers.insert(m_Launchers.begin() + static_cast<std::ptrdiff_t>(dst),
                     std::move(item));
  m_StatusText = "Reordered panel item";
  return true;
}

std::size_t SessionManager::compute_pin_insert_index(float local_y) const {
  if (m_Config.column_panel()) {
    return m_Launchers.size(); // the column does not list them
  }
  const auto model = build_shell_model();
  const auto rows = raster::rail_rows(*model);
  const auto g = rail_layout();
  std::size_t index = 0;
  for (std::size_t i = 0; i < rows.size(); ++i) {
    const raster::RectF r = g.row_rect(i);
    if (local_y < r.y + r.height * 0.5f) {
      break;
    }
    if (rows[i].pin) {
      index = *rows[i].pin + 1;
    }
  }
  return std::min(index, m_Launchers.size());
}

std::vector<SessionAction>
SessionManager::reorder_morphed_widget(raster::SurfaceId sid,
                                       std::size_t target_index) {
  std::vector<SessionAction> actions;
  std::size_t from = m_MorphedWidgets.size();
  for (std::size_t i = 0; i < m_MorphedWidgets.size(); ++i) {
    if (m_MorphedWidgets[i].first == sid) {
      from = i;
      break;
    }
  }
  if (from >= m_MorphedWidgets.size() || m_MorphedWidgets.size() < 2) {
    return actions;
  }
  std::size_t dst = std::min(target_index, m_MorphedWidgets.size() - 1);
  if (dst == from) {
    return actions;
  }
  auto entry = std::move(m_MorphedWidgets[from]);
  m_MorphedWidgets.erase(m_MorphedWidgets.begin() +
                         static_cast<std::ptrdiff_t>(from));
  m_MorphedWidgets.insert(m_MorphedWidgets.begin() +
                              static_cast<std::ptrdiff_t>(dst),
                          std::move(entry));
  m_StatusText = "Reordered widget";
  append_redock_actions(actions);
  return actions;
}

std::vector<SessionAction>
SessionManager::pin_widget_at(raster::SurfaceId sid, float x, float y) {
  std::vector<SessionAction> actions;
  const auto it = std::find_if(
      m_MorphedWidgets.begin(), m_MorphedWidgets.end(),
      [sid](const auto &p) { return p.first == sid; });
  if (it == m_MorphedWidgets.end()) {
    return actions;
  }
  m_MorphedWidgets.erase(it);
  const auto *win = find_window(sid);
  const bool is_native = (win != nullptr && win->is_widget);
  const auto wa = compute_workarea();
  if (is_native) {
    const auto *d = win != nullptr ? m_Widgets.find(win->app_id) : nullptr;
    const raster::RectF sz = desktop_widget_size(d != nullptr ? d->size : WidgetSize::Medium);
    const float kW = sz.width;
    const float kH = sz.height;
    const float px = std::clamp(x - kW * 0.5f, wa.x + 12.0f,
                                std::max(wa.x + 12.0f, wa.x + wa.width - kW - 12.0f));
    const float py = std::clamp(y - 16.0f, wa.y + 12.0f,
                                std::max(wa.y + 12.0f, wa.y + wa.height - kH - 52.0f));
    m_StatusText = "Pinned widget to desktop";
    m_DesktopWidgetRects[sid] = raster::RectF{px, py, kW, kH};
    actions.push_back(SessionActionPinWidgetToBoard{sid, raster::RectF{px, py, kW, kH}});
  } else {
    constexpr float kW = 560.0f;
    constexpr float kH = 420.0f;
    const float px = std::clamp(x - kW * 0.5f, wa.x + 8.0f,
                                std::max(wa.x + 8.0f, wa.x + wa.width - 120.0f));
    const float py = std::clamp(y - 15.0f, wa.y + 8.0f,
                                std::max(wa.y + 8.0f, wa.y + wa.height - 80.0f));
    m_StatusText = "Popped widget back to window";
    actions.push_back(SessionActionUndockWidget{sid, raster::RectF{px, py, kW, kH}});
  }
  actions.push_back(SessionActionNotifyPresentationMode{
      sid, protocol::SurfacePresentationMode::Window});
  append_redock_actions(actions);
  return actions;
}

std::size_t
SessionManager::compute_rail_insert_index(float local_y) const noexcept {
  const auto g = expanded_rail_layout();
  for (std::size_t i = 0; i + 1 < m_MorphedWidgets.size(); ++i) {
    const raster::RectF r = g.widget_rect(i);
    if (local_y < r.y + r.height) {
      return i;
    }
  }
  return m_MorphedWidgets.empty() ? 0 : m_MorphedWidgets.size() - 1;
}

bool SessionManager::apply_shell_item(const raster::ShellItemUpdate &update) {
  auto it = std::find_if(m_ShellItems.begin(), m_ShellItems.end(),
                         [&](const ShellItem &si) {
                           return si.data.client == update.client &&
                                  si.data.item_id == update.item_id;
                         });
  if (update.remove) {
    if (it == m_ShellItems.end()) {
      return false;
    }
    m_ShellItems.erase(it);
    return true;
  }
  if (it != m_ShellItems.end()) {
    it->data = update; // update in place: keeps its position and hit id
    return true;
  }
  const auto owned = std::count_if(
      m_ShellItems.begin(), m_ShellItems.end(),
      [&](const ShellItem &si) { return si.data.client == update.client; });
  if (static_cast<std::size_t>(owned) >= kMaxShellItemsPerClient) {
    return false;
  }
  m_ShellItems.push_back(ShellItem{m_NextShellItemSerial++, update});
  return true;
}

void SessionManager::remove_client_shell_items(std::uint64_t client) {
  std::erase_if(m_ShellItems,
                [client](const ShellItem &si) { return si.data.client == client; });
}

bool apply_wm_action(const SessionAction &action, raster::RasterEngine &engine,
                     WindowManager &wm, raster::SurfaceId desktop_surface_id) {
  return std::visit(
      [&](const auto &a) -> bool {
        using T = std::decay_t<decltype(a)>;
        if constexpr (std::is_same_v<T, SessionActionSwitchBoard>) {
          wm.switch_workspace(a.workspace);
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionSetWorkarea>) {
          wm.set_workarea(a.workarea);
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionSetWindowTheme>) {
          engine.scene().set_window_theme(a.theme);
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionActivateShellItem>) {
          engine.notify_shell_item_activated(a.client, a.item_id);
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionFilePicked>) {
          engine.notify_file_picked(static_cast<raster::ClientId>(a.client), a.request_id,
                                    a.uri);
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionNotifySettingsChanged>) {
          for (const auto client : a.clients) {
            engine.notify_settings_changed(static_cast<raster::ClientId>(client),
                                           a.page_id);
          }
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionNotifyAppStatus>) {
          (void)engine.notify_app_status(a.surface_id, a.status.running,
                                         a.status.on_desktop, a.status.recent);
          return true;
        } else if constexpr (std::is_same_v<
                                 T, SessionActionNotifyPresentationMode>) {
          (void)engine.notify_presentation_mode(a.surface_id, a.mode);
          return true;
        } else if constexpr (std::is_same_v<T,
                                            SessionActionSetWindowMaximized>) {
          if (a.maximized) {
            wm.save_floating_rect(a.surface_id);
            engine.scene().set_window_decoration(
                a.surface_id, a.merge_header ? protocol::DecorationMode::Custom
                                             : protocol::DecorationMode::Themed);
            engine.scene().set_window_maximized(a.surface_id, true);
            engine.scene().set_window_geometry(a.surface_id, a.workarea);
            wm.sync_window_visual(a.surface_id, /*snap=*/false,
                                  /*update_saved_floating=*/false);
          } else {
            engine.scene().set_window_maximized(a.surface_id, false);
            engine.scene().set_window_decoration(
                a.surface_id, protocol::DecorationMode::Themed);
            if (engine.scene().find_window(a.surface_id) != nullptr) {
              const raster::RectF restore = wm.clamp_to_workarea(
                  wm.saved_floating_rect(a.surface_id)
                      .value_or(raster::RectF{80.0f, 60.0f, 560.0f, 420.0f}));
              engine.scene().set_window_geometry(a.surface_id, restore);
              wm.sync_window_visual(a.surface_id, /*snap=*/false,
                                    /*update_saved_floating=*/true);
            }
          }
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionCloseWindow>) {
          engine.notify_surface_closed(a.surface_id);
          wm.request_close_window(a.surface_id);
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionMinimizeWindow>) {
          wm.minimize_window(a.surface_id);
          return true;
        } else if constexpr (std::is_same_v<T,
                                            SessionActionSetWindowVisibility>) {
          if (auto *w = engine.scene().find_window(a.surface_id)) {
            w->visible = a.visible;
            w->interactive = a.visible;
            if (a.visible && a.focus) {
              engine.scene().raise_window(a.surface_id);
              engine.scene().set_window_focused(a.surface_id);
            }
          }
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionDockWidget>) {
          if (auto *w = engine.scene().find_window(a.surface_id)) {
            if (wm.is_window_grouped(a.surface_id)) {
              (void)wm.detach_tab(a.surface_id);
            }
            w->morphed_widget = true;
            w->maximized = false;
            engine.scene().set_window_decoration(
                a.surface_id, protocol::DecorationMode::Custom);
            engine.scene().set_window_geometry(a.surface_id, a.slot_rect);
            w->visible = a.visible;
            w->interactive = a.visible;
            if (a.visible) {
              engine.scene().raise_window(a.surface_id);
            }
            wm.sync_window_visual(a.surface_id, /*snap=*/true,
                                  /*update_saved_floating=*/false);
          }
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionUndockWidget>) {
          if (auto *w = engine.scene().find_window(a.surface_id)) {
            const auto cur_ws = wm.workspaces().active_id();
            if (const auto ws = wm.workspaces().workspace_of(a.surface_id);
                ws && *ws != cur_ws && !wm.workspaces().is_locked(cur_ws)) {
              (void)wm.move_window_to_workspace(a.surface_id, cur_ws);
            }
            w->morphed_widget = false;
            engine.scene().set_window_decoration(
                a.surface_id, protocol::DecorationMode::Themed);
            engine.scene().set_window_geometry(
                a.surface_id, wm.clamp_to_workarea(a.restore_rect));
            w->visible = true;
            w->interactive = true;
            engine.scene().raise_window(a.surface_id);
            engine.scene().set_window_focused(a.surface_id);
            wm.sync_window_visual(a.surface_id, /*snap=*/true,
                                  /*update_saved_floating=*/true);
            wm.sync_workspace_interactivity();
          }
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionPinWidgetToBoard>) {
          if (auto *w = engine.scene().find_window(a.surface_id)) {
            const auto cur_ws = wm.workspaces().active_id();
            if (const auto ws = wm.workspaces().workspace_of(a.surface_id);
                ws && *ws != cur_ws && !wm.workspaces().is_locked(cur_ws)) {
              (void)wm.move_window_to_workspace(a.surface_id, cur_ws);
            }
            w->morphed_widget = false;
            engine.scene().set_window_decoration(
                a.surface_id, protocol::DecorationMode::Custom);
            engine.scene().set_window_geometry(a.surface_id, a.board_rect);
            w->visible = true;
            w->interactive = true;
            wm.sync_window_visual(a.surface_id, /*snap=*/true,
                                  /*update_saved_floating=*/false);
            wm.sync_workspace_interactivity();
          }
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionResizeDesktop>) {
          engine.scene().set_window_geometry(
              desktop_surface_id,
              raster::RectF{0.0f, 0.0f, static_cast<float>(a.width),
                            static_cast<float>(a.height)});
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionFocusWindow>) {
          if (const auto ws = wm.workspaces().workspace_of(a.surface_id)) {
            wm.switch_workspace(*ws, /*refocus=*/false);
          }
          wm.restore_window(a.surface_id);
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionGroupWindow>) {
          (void)wm.group_window_after(a.surface_id, a.after);
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionDetachTab>) {
          (void)wm.detach_tab(a.surface_id, a.at);
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionMoveWindow>) {
          (void)wm.move_window_to_workspace(a.surface_id, a.workspace);
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionConfigureBoards>) {
          wm.workspaces().configure_boards(a.boards);
          wm.sync_workspace_interactivity();
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionToggleOverview>) {
          wm.toggle_overview();
          return true;
        } else if constexpr (std::is_same_v<T, SessionActionToggleTiling>) {
          wm.toggle_tiling();
          return true;
        } else {
          return false;
        }
      },
      action);
}

} // namespace giraffa::wm
