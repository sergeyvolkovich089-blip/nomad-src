#include <giraffa/wm/window_manager.hxx>

#include <giraffa/raster/shell_surface.hxx>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <iterator>
#include <utility>

namespace giraffa::wm {

namespace {

/// Overview strip geometry: cards shrink to fit many workspaces.
struct OverviewStripMetrics {
  float card_w = 184.0f;
  float card_h = 116.0f;
  float gap = 12.0f;
  float pad = 10.0f;
  float top = 10.0f; // strip offset below workarea top
  [[nodiscard]] float strip_h() const { return card_h + 12.0f; }
  /// Vertical space the expose grid leaves for the strip.
  [[nodiscard]] float reserve() const { return top + strip_h() + 12.0f; }
};

OverviewStripMetrics overview_strip_metrics(raster::RectF workarea,
                                            std::size_t n) {
  OverviewStripMetrics m;
  if (n == 0) {
    return m;
  }
  const float avail = std::max(180.0f, workarea.width - 24.0f) - m.pad * 2.0f -
                      m.gap * static_cast<float>(n - 1);
  const float fit_w = avail / static_cast<float>(n);
  if (fit_w < m.card_w) {
    m.card_w = std::max(96.0f, fit_w);
    m.card_h = m.card_w * (116.0f / 184.0f);
  }
  return m;
}

constexpr float kOverviewDragThreshold = 6.0f;

/// How long an app may think about closing before it counts as hung.
constexpr float kAnswerTimeout = 3.0f;

bool inside(const raster::RectF &r, float x, float y) {
  return x >= r.x && y >= r.y && x < r.x + r.width && y < r.y + r.height;
}

} // namespace

WindowManager::WindowManager(raster::CompositorScene &scene,
                             raster::RectF workarea,
                             std::uint32_t workspace_count)
    : m_Scene(scene), m_Workarea(workarea), m_WorkareaShown(workarea),
      m_Workspaces(workspace_count),
      m_GroupingPolicy(create_no_grouping_policy()) {
  m_Scene.set_window_area(workarea);
}

void WindowManager::set_workarea(raster::RectF workarea) {
  if (m_Workarea.empty()) {
    m_WorkareaShown.snap(workarea);
  } else {
    m_WorkareaShown.set_target(workarea);
    m_Animating = true;
  }
  const bool was_column = !m_Workarea.empty() && beside_column();
  m_Workarea = workarea;
  m_Scene.set_window_area(workarea);
  if (was_column && !beside_column()) {
    // With a top bar the session keeps track of the one maximized window, and
    // knows nothing of those maximized beside the column.
    for (const auto id : std::vector(m_Scene.z_order())) {
      if (const auto *w = m_Scene.find_window(id); w != nullptr && w->maximized) {
        (void)toggle_maximized(id);
      }
    }
  }
  if (auto *ws = m_Workspaces.active()) {
    relayout_workspace(ws->id);
  }
  // Maximized windows of the other workspaces must fit when one returns there.
  for (const auto id : m_Scene.z_order()) {
    const auto *w = m_Scene.find_window(id);
    if (w == nullptr || !w->maximized ||
        m_Workspaces.workspace_of(id) == m_Workspaces.active_id()) {
      continue;
    }
    m_Scene.set_window_geometry(id, workarea);
    if (auto vit = m_Visuals.find(id); vit != m_Visuals.end()) {
      vit->second.rect.snap(workarea);
    }
  }
  // So must the snapped ones; relayout_workspace() has done those in sight.
  for (const auto &[id, zone] : m_SnappedZones) {
    if (m_Workspaces.workspace_of(id) == m_Workspaces.active_id() || is_tiled(id)) {
      continue;
    }
    const auto rect = compute_snap_rect(zone, workarea, m_LayoutCfg);
    m_Scene.set_window_geometry(id, rect);
    if (auto vit = m_Visuals.find(id); vit != m_Visuals.end()) {
      vit->second.rect.snap(rect);
    }
  }
}

void WindowManager::follow_screen_size() {
  for (const auto id : m_Scene.z_order()) {
    const auto *w = m_Scene.find_window(id);
    if (w == nullptr || w->role != protocol::SurfaceRole::Desktop) continue;
    if (w->geometry.width == m_ScreenW && w->geometry.height == m_ScreenH) return;
    m_ScreenW = w->geometry.width;
    m_ScreenH = w->geometry.height;
    m_WorkareaShown.snap(m_Workarea);
    for (auto &[wid, vis] : m_Visuals) {
      if (const auto *win = m_Scene.find_window(wid); win && win->maximized) {
        vis.rect.snap(win->geometry);
      }
    }
    return;
  }
}

void WindowManager::set_layout_config(LayoutConfig cfg) {
  m_LayoutCfg = cfg;
  if (auto *ws = m_Workspaces.active()) {
    relayout_workspace(ws->id);
  }
}

void WindowManager::attach_default_wayland_widgets(raster::SurfaceId id) {
  auto *w = m_Scene.find_window(id);
  if (w == nullptr || w->origin != raster::ClientOrigin::Wayland ||
      w->decoration != protocol::DecorationMode::Themed ||
      !w->titlebar_widgets.empty()) {
    return;
  }

  objects::LiveWidget snap_widget;
  snap_widget.widget_id = "wm-wl-snapshot";
  snap_widget.slot = 0;
  snap_widget.label = "Snap";
  snap_widget.tooltip = "Drag window snapshot as PNG";
  snap_widget.presentation = objects::LivePresentation{
      .object_type = "image/png",
      .object_uri = "window://" + std::to_string(id) + "/snapshot",
      .label = w->title.empty() ? "Window Snapshot" : (w->title + " Snapshot"),
      .preview_uri = {},
      .offered_types = {"image/png"},
      .metadata = {},
      .stale = false,
  };

  m_Scene.set_window_titlebar_widgets(id, {std::move(snap_widget)});
  report_titlebar_widgets(id);
}

void WindowManager::report_titlebar_widgets(raster::SurfaceId id) {
  const auto *w = m_Scene.find_window(id);
  if (w == nullptr) {
    return;
  }
  auto widgets = w->titlebar_widgets;
  for (auto &lw : widgets) {
    if (w->chrome && !lw.i18n_key.empty()) {
      lw.label = w->chrome->widget_text(lw.widget_id);
    }
  }
  ShellHookEvent ev{ShellHookKind::TitlebarWidgetsChanged, id};
  ev.widgets = std::move(widgets);
  m_PendingShellHooks.push_back(std::move(ev));
}

void WindowManager::manage_window(raster::SurfaceId id,
                                  std::optional<WorkspaceId> workspace) {
  auto *w = m_Scene.find_window(id);
  if (w == nullptr || w->role == protocol::SurfaceRole::Desktop) {
    return;
  }

  attach_default_wayland_widgets(id);
  m_Workspaces.add_window(id, workspace);

  // Keep newly opened floating windows inside the visible workarea so they
  // don't spawn underneath the right `┐`-panel or top bar.
  if (!w->maximized && !w->morphed_widget && !m_Workarea.empty()) {
    raster::RectF g = w->geometry;
    const float max_x =
        std::max(m_Workarea.x, m_Workarea.x + m_Workarea.width - g.width);
    const float max_y =
        std::max(m_Workarea.y, m_Workarea.y + m_Workarea.height - g.height);
    g.x = std::clamp(g.x, m_Workarea.x, max_x);
    g.y = std::clamp(g.y, m_Workarea.y, max_y);
    if (g.x != w->geometry.x || g.y != w->geometry.y) {
      m_Scene.set_window_geometry(id, g);
    }
  }

  WindowVisualState vis;
  vis.rect = SpringRect(w->geometry);
  vis.opacity.snap(0.0f);
  vis.opacity.set_target(1.0f);
  vis.scale.snap(0.94f);
  vis.scale.set_target(1.0f);
  vis.elevation.snap(6.0f);
  vis.elevation.set_target(w->focused ? 16.0f : 8.0f);
  m_Visuals[id] = vis;
  m_SavedFloatingRects[id] = w->geometry;
  m_Animating = true;

  if (auto ws_id = m_Workspaces.workspace_of(id)) {
    // Consult pluggable grouping policy for newly created themed Toplevel windows.
    if (m_GroupingPolicy && w->role == protocol::SurfaceRole::Toplevel &&
        !w->morphed_widget && w->decoration == protocol::DecorationMode::Themed) {
      std::vector<WindowGroupCandidate> existing;
      const auto z = m_Scene.z_order();
      for (auto it = z.rbegin(); it != z.rend(); ++it) {
        const auto oid = *it;
        if (oid == id) continue;
        const auto ows = m_Workspaces.workspace_of(oid);
        if (!ows.has_value() || *ows != *ws_id) continue;
        const auto *ow = m_Scene.find_window(oid);
        if (ow == nullptr || ow->role != protocol::SurfaceRole::Toplevel ||
            ow->morphed_widget || ow->minimized || ow->grouped_hidden ||
            !ow->visible) {
          continue;
        }
        auto ovit = m_Visuals.find(oid);
        if (ovit != m_Visuals.end() && ovit->second.closing) continue;
        existing.push_back(
            WindowGroupCandidate{oid, ow->app_id, ow->title, *ws_id});
      }
      const WindowGroupCandidate incoming{id, w->app_id, w->title, *ws_id};
      if (const auto target =
              m_GroupingPolicy->choose_group_target(incoming, existing);
          target.has_value() && *target != id) {
        (void)group_window_into(id, *target, /*activate=*/true);
      }
    }
    relayout_workspace(*ws_id);
  }
  sync_workspace_interactivity();

  // What the user has just opened gets the keyboard, as the panel shows it.
  if (w->role == protocol::SurfaceRole::Toplevel && !w->morphed_widget &&
      w->interactive && !w->grouped_hidden) {
    m_Scene.raise_window(id);
    m_Scene.set_window_focused(id);
    note_focus();
  }
}

void WindowManager::sync_workspace_interactivity() {
  const WorkspaceId active_ws = m_Workspaces.active_id();
  for (const auto wid : m_Scene.z_order()) {
    auto *w = m_Scene.find_window(wid);
    if (w == nullptr || w->role == protocol::SurfaceRole::Desktop) {
      continue;
    }
    const auto ws_opt = m_Workspaces.workspace_of(wid);
    auto vit = m_Visuals.find(wid);
    const bool closing = (vit != m_Visuals.end() && vit->second.closing);
    if (w->morphed_widget) {
      w->interactive = !closing && w->visible;
    } else if (w->minimized || w->grouped_hidden) {
      w->interactive = false;
    } else {
      w->interactive = !closing && (!ws_opt.has_value() || *ws_opt == active_ws);
    }
  }
}

void WindowManager::request_close_window(raster::SurfaceId id) {
  const auto *w = m_Scene.find_window(id);
  if (w == nullptr || !w->closes_itself) {
    close_window_now(id);
    return;
  }
  // Pressing the button again while the app thinks does not ask it twice.
  if (m_CloseQuestions.try_emplace(id).second) {
    m_CloseQuestionsToSend.push_back(id);
    m_Animating = true;
  }
}

std::vector<raster::SurfaceId> WindowManager::take_close_questions() {
  return std::exchange(m_CloseQuestionsToSend, {});
}

std::vector<raster::SurfaceId> WindowManager::take_abandoned_windows() {
  return std::exchange(m_AbandonedWindows, {});
}

void WindowManager::app_answered(raster::SurfaceId id) {
  if (m_CloseQuestions.erase(id) > 0) {
    m_Animating = true;
  }
}

void WindowManager::close_window_now(raster::SurfaceId id) {
  m_CloseQuestions.erase(id);
  auto it = m_Visuals.find(id);
  if (it != m_Visuals.end() && it->second.closing) {
    return;
  }
  const bool was_grouped = is_window_grouped(id);
  remove_from_tab_group(id);
  if (was_grouped || it == m_Visuals.end()) {
    unmanage_window(id);
    m_Scene.destroy_window(id);
    m_PendingShellHooks.push_back(ShellHookEvent{ShellHookKind::WindowClosed, id});
    return;
  }
  it->second.closing = true;
  pass_focus_on(id);
  it->second.opacity.set_target(0.0f);
  it->second.scale.set_target(0.92f);
  it->second.elevation.set_target(0.0f);
  sync_workspace_interactivity();
  m_Animating = true;
}

void WindowManager::minimize_window(raster::SurfaceId id) {
  auto *w = m_Scene.find_window(id);
  if (w == nullptr || w->role == protocol::SurfaceRole::Desktop) {
    return;
  }
  save_floating_rect(id);
  const bool was_focused = (m_Scene.focused_window() == id);
  m_Scene.set_window_minimized(id, true);
  sync_workspace_interactivity();
  if (was_focused) {
    pass_focus_on(id);
  }
  relayout_if_tiled(id);
  m_Animating = true;
}

void WindowManager::note_focus() {
  const auto id = m_Scene.focused_window();
  if (id == 0 || (!m_FocusOrder.empty() && m_FocusOrder.front() == id)) {
    return;
  }
  const auto *w = m_Scene.find_window(id);
  if (w == nullptr || w->role != protocol::SurfaceRole::Toplevel ||
      w->morphed_widget) {
    return;
  }
  std::erase(m_FocusOrder, id);
  m_FocusOrder.insert(m_FocusOrder.begin(), id);
  m_PendingShellHooks.push_back(ShellHookEvent{ShellHookKind::FocusChanged, id});
}

void WindowManager::pass_focus_on(raster::SurfaceId leaving) {
  const auto *ws = m_Workspaces.active();
  const auto focused = m_Scene.focused_window();
  if (ws == nullptr || (focused != leaving && focused != 0)) {
    return;
  }
  auto takes_it = [&](raster::SurfaceId id) {
    const auto *w = m_Scene.find_window(id);
    const auto vit = m_Visuals.find(id);
    return id != leaving && w != nullptr && w->visible && !w->minimized &&
           !w->grouped_hidden && !w->morphed_widget &&
           w->role == protocol::SurfaceRole::Toplevel &&
           (vit == m_Visuals.end() || !vit->second.closing) &&
           std::find(ws->windows.begin(), ws->windows.end(), id) != ws->windows.end();
  };
  auto next = std::find_if(m_FocusOrder.begin(), m_FocusOrder.end(), takes_it);
  raster::SurfaceId id = next != m_FocusOrder.end() ? *next : 0;
  if (id == 0) { // none of them ever had the focus: the newest one
    const auto it = std::find_if(ws->windows.rbegin(), ws->windows.rend(), takes_it);
    if (it == ws->windows.rend()) return;
    id = *it;
  }
  m_Scene.raise_window(id);
  m_Scene.set_window_focused(id);
  note_focus();
}

void WindowManager::refocus_shown() {
  const auto focused = m_Scene.focused_window();
  const auto *w = m_Scene.find_window(focused);
  const bool desktop = w != nullptr && w->role == protocol::SurfaceRole::Desktop;
  if (w != nullptr && !desktop && w->interactive && !w->grouped_hidden) {
    return;
  }
  pass_focus_on(focused);
  if (!desktop && m_Scene.focused_window() == focused) {
    m_Scene.clear_window_focus();
  }
}

void WindowManager::copy_placement(raster::SurfaceId from, raster::SurfaceId to) {
  if (const auto it = m_SavedFloatingRects.find(from); it != m_SavedFloatingRects.end()) {
    m_SavedFloatingRects[to] = raster::RectF{it->second};
  }
  if (const auto it = m_SnappedZones.find(from); it != m_SnappedZones.end()) {
    m_SnappedZones[to] = SnapZone{it->second};
  } else {
    m_SnappedZones.erase(to);
  }
}

bool WindowManager::is_tiled(raster::SurfaceId id) const {
  const auto ws_id = m_Workspaces.workspace_of(id);
  const auto *ws = ws_id ? m_Workspaces.find(*ws_id) : nullptr;
  return ws != nullptr && ws->layout_mode != LayoutMode::Floating;
}

bool WindowManager::is_floating(raster::SurfaceId id) const {
  const auto *w = m_Scene.find_window(id);
  return w != nullptr && !w->maximized && !w->morphed_widget &&
         !m_SnappedZones.contains(id) && !is_tiled(id);
}

void WindowManager::ask_maximized(raster::SurfaceId id, bool maximized) {
  const auto *w = m_Scene.find_window(id);
  if (w == nullptr || w->maximized == maximized || w->morphed_widget) {
    return;
  }
  if (beside_column()) {
    (void)toggle_maximized(id);
  } else { // the session merges the title into the bar
    m_PendingShellHooks.push_back(ShellHookEvent{ShellHookKind::ToggleMaximize, id});
  }
}

void WindowManager::ask_minimized(raster::SurfaceId id) {
  if (const auto *w = m_Scene.find_window(id); w != nullptr && !w->minimized) {
    m_PendingShellHooks.push_back(ShellHookEvent{ShellHookKind::Minimize, id});
  }
}

void WindowManager::relayout_if_tiled(raster::SurfaceId id) {
  if (is_tiled(id)) {
    relayout_workspace(*m_Workspaces.workspace_of(id));
  }
}

void WindowManager::restore_window(raster::SurfaceId id) {
  auto *w = m_Scene.find_window(id);
  if (w == nullptr || w->role == protocol::SurfaceRole::Desktop) {
    return;
  }
  if (auto *grp = find_tab_group(id)) {
    if (grp->active != id) {
      if (auto *old_act = m_Scene.find_window(grp->active);
          old_act && old_act->minimized) {
        m_Scene.set_window_minimized(grp->active, false);
      }
      (void)activate_tab(id);
      return;
    }
  }
  const bool was_minimized = w->minimized || !w->visible;
  m_Scene.set_window_minimized(id, false);
  w->visible = true;
  w->interactive = true;
  m_Scene.raise_window(id);
  m_Scene.set_window_focused(id);
  if (was_minimized) {
    if (auto vit = m_Visuals.find(id); vit != m_Visuals.end()) {
      vit->second.opacity.snap(0.0f);
      vit->second.opacity.set_target(1.0f);
      vit->second.scale.snap(0.94f);
      vit->second.scale.set_target(1.0f);
      vit->second.rect.snap(w->geometry);
    }
    relayout_if_tiled(id);
  }
  sync_workspace_interactivity();
  m_Animating = true;
}

void WindowManager::unsnap_if_moved(raster::SurfaceId id) {
  const auto it = m_SnappedZones.find(id);
  const auto *w = m_Scene.find_window(id);
  if (it == m_SnappedZones.end() || w == nullptr) {
    return;
  }
  const auto r = compute_snap_rect(it->second, m_Workarea, m_LayoutCfg);
  const auto &g = w->geometry;
  if (std::abs(g.x - r.x) + std::abs(g.y - r.y) + std::abs(g.width - r.width) +
          std::abs(g.height - r.height) > 1.0f) {
    m_SnappedZones.erase(it);
  }
}

void WindowManager::save_floating_rect(raster::SurfaceId id) {
  if (is_floating(id)) {
    m_SavedFloatingRects[id] = m_Scene.find_window(id)->geometry;
  }
}

std::optional<raster::RectF>
WindowManager::saved_floating_rect(raster::SurfaceId id) const noexcept {
  if (auto it = m_SavedFloatingRects.find(id);
      it != m_SavedFloatingRects.end()) {
    return it->second;
  }
  return std::nullopt;
}

void WindowManager::sync_window_visual(raster::SurfaceId id, bool snap,
                                       bool update_saved_floating) {
  const auto *w = m_Scene.find_window(id);
  if (w == nullptr) {
    return;
  }
  if (auto vit = m_Visuals.find(id); vit != m_Visuals.end()) {
    if (snap) {
      vit->second.rect.snap(w->geometry);
    } else {
      vit->second.rect.set_target(w->geometry);
    }
    m_Animating = true;
  }
  if (update_saved_floating && !w->maximized && !w->morphed_widget &&
      w->role == protocol::SurfaceRole::Toplevel) {
    m_SavedFloatingRects[id] = w->geometry;
    m_SnappedZones.erase(id);
  }
}

raster::RectF
WindowManager::clamp_to_workarea(raster::RectF r, bool full_fit) const noexcept {
  if (m_Workarea.empty()) {
    return r;
  }
  if (full_fit) {
    const float max_x =
        std::max(m_Workarea.x, m_Workarea.x + m_Workarea.width - r.width);
    const float max_y =
        std::max(m_Workarea.y, m_Workarea.y + m_Workarea.height - r.height);
    r.x = std::clamp(r.x, m_Workarea.x, max_x);
    r.y = std::clamp(r.y, m_Workarea.y, max_y);
  } else {
    const float min_vis_x = std::min(80.0f, std::max(24.0f, r.width * 0.5f));
    const float min_x = m_Workarea.x - r.width + min_vis_x;
    const float max_x = m_Workarea.x + m_Workarea.width - min_vis_x;
    const float min_y = m_Workarea.y;
    const float max_y = m_Workarea.y + std::max(0.0f, m_Workarea.height - 28.0f);
    r.x = std::clamp(r.x, min_x, max_x);
    r.y = std::clamp(r.y, min_y, max_y);
  }
  return r;
}

void WindowManager::unmanage_window(raster::SurfaceId id) {
  if (m_OverviewDrag && m_OverviewDrag->window == id) {
    m_OverviewDrag.reset();
  }
  if (m_TrackedMoveWin == id) {
    m_TrackedMoveWin = 0;
  }
  if (m_GroupDropTarget == id) {
    m_GroupDropTarget = 0;
  }
  if (m_SnapMenu.window == id) {
    m_SnapMenu = {};
  }
  std::erase(m_SwitcherOrder, id);
  if (m_SwitcherOrder.empty()) {
    m_SwitcherActive = false;
    m_SwitcherIndex = 0;
  } else if (m_SwitcherIndex >= m_SwitcherOrder.size()) {
    m_SwitcherIndex = m_SwitcherOrder.size() - 1;
  }
  m_CloseQuestions.erase(id);
  std::erase(m_FocusOrder, id);
  remove_from_tab_group(id);
  if (m_Scene.focused_window() == id) {
    pass_focus_on(id);
  }
  const auto ws_opt = m_Workspaces.workspace_of(id);
  m_Workspaces.remove_window(id);
  m_Visuals.erase(id);
  m_SavedFloatingRects.erase(id);
  m_SnappedZones.erase(id);
  if (ws_opt.has_value()) {
    relayout_workspace(*ws_opt);
  }
}

void WindowManager::set_workspace_layout(WorkspaceId ws_id, LayoutMode mode) {
  auto *ws = m_Workspaces.find(ws_id);
  if (ws == nullptr) {
    return;
  }
  if (ws->layout_mode == LayoutMode::Floating && mode != LayoutMode::Floating) {
    for (const auto wid : ws->windows) {
      save_floating_rect(wid);
    }
  }
  const bool leaving_non_floating =
      (ws->layout_mode != LayoutMode::Floating && mode == LayoutMode::Floating);
  ws->layout_mode = mode;
  relayout_workspace(ws_id, leaving_non_floating);
}

void WindowManager::toggle_tiling() {
  auto *ws = m_Workspaces.active();
  if (ws == nullptr) {
    return;
  }
  if (m_OverviewActive) {
    end_overview_drag();
    m_OverviewActive = false;
    m_PendingShellHooks.push_back(
        ShellHookEvent{ShellHookKind::OverviewChanged, 0});
  }
  const LayoutMode next = (ws->layout_mode == LayoutMode::TilingMasterStack)
                              ? LayoutMode::Floating
                              : LayoutMode::TilingMasterStack;
  set_workspace_layout(ws->id, next);
}

void WindowManager::toggle_overview() {
  end_overview_drag();
  if (!m_OverviewActive) {
    // Entering overview mid-move (Super+O while dragging a titlebar): drop the
    // grab, or the hidden window keeps following the pointer and a release
    // over an edge or the rail would snap or morph it.
    m_Scene.cancel_active_grab();
    if (m_TrackedMoveWin != 0) {
      if (auto it = m_Visuals.find(m_TrackedMoveWin); it != m_Visuals.end()) {
        it->second.lifted = false;
        it->second.scale.set_target(1.0f);
        it->second.elevation.set_target(16.0f);
      }
      if (const auto *w = m_Scene.find_window(m_TrackedMoveWin)) {
        m_SavedFloatingRects[m_TrackedMoveWin] = w->geometry;
      }
      m_TrackedMoveWin = 0;
    }
    m_SnapPreviewZone = SnapZone::None;
    m_SnapPreviewAlpha.set_target(0.0f);
  }
  m_OverviewActive = !m_OverviewActive;
  m_PendingShellHooks.push_back(ShellHookEvent{
      ShellHookKind::OverviewChanged, m_OverviewActive ? 1ULL : 0ULL,
      m_Workspaces.active_id()});
  if (auto *ws = m_Workspaces.active()) {
    relayout_workspace(ws->id);
  }
  m_Animating = true;
}

bool WindowManager::switch_workspace(WorkspaceId ws_id, bool refocus) {
  if (!m_Workspaces.switch_to(ws_id)) {
    return false;
  }
  m_Animating = true;
  sync_workspace_interactivity();
  relayout_workspace(ws_id);
  if (refocus) {
    refocus_shown();
  }
  return true;
}

std::vector<WorkspaceId> WindowManager::shown_workspaces() const {
  std::vector<WorkspaceId> shown;
  for (std::size_t i = 0; i < m_Workspaces.count(); ++i) {
    const auto id = static_cast<WorkspaceId>(i);
    const bool hidden = i < 32 && (m_HiddenSpaces >> i & 1U) != 0;
    if (!hidden || id == m_Workspaces.active_id()) shown.push_back(id);
  }
  return shown;
}

WorkspaceId WindowManager::next_workspace(bool forward) const {
  const auto shown = shown_workspaces();
  const auto cur = static_cast<std::size_t>(
      std::find(shown.begin(), shown.end(), m_Workspaces.active_id()) - shown.begin());
  const std::size_t n = shown.size();
  return cur >= n ? m_Workspaces.active_id()
                  : shown[(cur + (forward ? 1 : n - 1)) % n];
}

bool WindowManager::cycle_workspace(bool forward) {
  const WorkspaceId next = next_workspace(forward);
  if (next == m_Workspaces.active_id() || !switch_workspace(next)) {
    return false;
  }
  m_PendingShellHooks.push_back(
      ShellHookEvent{ShellHookKind::WorkspaceSwitched, next, next});
  return true;
}

std::vector<ShellHookEvent> WindowManager::drain_shell_hooks() {
  std::vector<ShellHookEvent> out;
  out.swap(m_PendingShellHooks);
  return out;
}

raster::SurfaceId WindowManager::group_target_at(float x, float y,
                                                raster::SurfaceId moving) const {
  const auto moving_group = group_members_of(moving);
  const auto active_ws = m_Workspaces.active_id();
  const auto &z = m_Scene.z_order();
  for (auto it = z.rbegin(); it != z.rend(); ++it) { // topmost first
    const auto wid = *it;
    if (wid == moving || std::find(moving_group.begin(), moving_group.end(),
                                   wid) != moving_group.end()) {
      continue;
    }
    const auto *w = m_Scene.find_window(wid);
    if (w == nullptr || !w->visible || w->minimized || w->grouped_hidden ||
        w->morphed_widget || w->role != protocol::SurfaceRole::Toplevel ||
        m_Workspaces.workspace_of(wid) != active_ws) {
      continue;
    }
    const auto &g = w->geometry;
    if (x >= g.x && x < g.x + g.width && y >= g.y && y < g.y + g.height) {
      return wid;
    }
  }
  return 0;
}

raster::SceneEvent WindowManager::configured_event(raster::SurfaceId id) const {
  const auto *w = m_Scene.find_window(id);
  if (w == nullptr) {
    return raster::SceneWindowConfigured{id, 1, 1, 1.0f, false, false};
  }
  const auto cr = w->content_rect_local();
  return raster::SceneWindowConfigured{
      w->id, static_cast<std::uint32_t>(std::max(1.0f, std::round(cr.width))),
      static_cast<std::uint32_t>(std::max(1.0f, std::round(cr.height))),
      w->scale_factor, w->focused, w->maximized};
}

void WindowManager::render_group_drop_target(raster::ICanvas2D &canvas) {
  if (m_GroupDropTarget == 0 || m_TrackedMoveWin == 0) {
    return;
  }
  const auto *w = m_Scene.find_window(m_GroupDropTarget);
  if (w == nullptr) {
    return;
  }
  const auto st = raster::ShellStyle::from_tokens(m_Scene.window_theme().tokens);
  raster::RectF r = w->geometry;
  if (auto vit = m_Visuals.find(m_GroupDropTarget); vit != m_Visuals.end()) {
    r = vit->second.rect.current();
  }
  raster::Color tint = st.accent;
  tint.a = 40;
  const raster::Radii rad{10, 10, 10, 10};
  canvas.fill_rect(r, rad, tint);
  raster::Borders b;
  b.top = raster::BorderEdge{2.5f, raster::BorderStyle::Solid, st.accent};
  b.right = b.top;
  b.bottom = b.top;
  b.left = b.top;
  b.radius = rad;
  canvas.draw_borders(r, b);

  // "Add as tab" pill near the target's titlebar.
  raster::FontSpec fspec;
  fspec.family = m_Scene.fonts().default_family();
  fspec.size_px = 11.0f;
  fspec.weight = 700;
  const auto fid = m_Scene.fonts().resolve_font(fspec);
  const auto draw_fid = m_Scene.fonts().face_id(fid);
  m_Scene.fonts().release_font(fid);
  const raster::RectF pill{r.x + r.width * 0.5f - 52.0f, r.y + 40.0f, 104.0f, 24.0f};
  canvas.fill_rect(pill, raster::Radii{12, 12, 12, 12}, st.accent);
  raster::TextDrawParams tp;
  tp.font_id = draw_fid != 0 ? draw_fid : fid;
  tp.font_size = 11.0f;
  tp.color = st.shell_bg;
  tp.text = "Add as tab";
  tp.bounds = raster::RectF{pill.x + 22.0f, pill.y + 4.0f, pill.width - 24.0f, 16.0f};
  tp.baseline_y = pill.y + 16.0f;
  canvas.draw_text(tp);
}

bool WindowManager::move_window_to_workspace(raster::SurfaceId id,
                                             WorkspaceId ws_id) {
  if (m_Workspaces.is_locked(ws_id)) {
    return false;
  }
  const auto old_ws = m_Workspaces.workspace_of(id);
  // A tab group moves as one window: every tab goes, not just the visible one.
  auto members = group_members_of(id);
  if (members.empty()) {
    members = {id};
  }
  if (!m_Workspaces.move_window(id, ws_id)) {
    return false;
  }
  for (const auto mid : members) {
    if (mid != id) {
      (void)m_Workspaces.move_window(mid, ws_id);
    }
  }
  for (const auto mid : members) {
    m_PendingShellHooks.push_back(
        ShellHookEvent{ShellHookKind::WindowMovedWorkspace, mid, ws_id});
  }
  sync_workspace_interactivity();
  if (old_ws.has_value()) {
    relayout_workspace(*old_ws);
  }
  relayout_workspace(ws_id);
  refocus_shown();
  m_Animating = true;
  return true;
}

void WindowManager::cycle_focus(bool forward) {
  auto *ws = m_Workspaces.active();
  if (ws == nullptr || ws->windows.empty()) {
    return;
  }
  const auto cur = m_Scene.focused_window();
  std::size_t idx = 0;
  for (std::size_t i = 0; i < ws->windows.size(); ++i) {
    if (ws->windows[i] == cur) {
      idx = i;
      break;
    }
  }
  const std::size_t next =
      forward ? ((idx + 1) % ws->windows.size())
              : ((idx + ws->windows.size() - 1) % ws->windows.size());
  const auto next_id = ws->windows[next];
  restore_window(next_id);
}

void WindowManager::relayout_workspace(WorkspaceId ws_id,
                                       bool restore_floating) {
  auto *ws = m_Workspaces.find(ws_id);
  if (ws == nullptr) {
    return;
  }

  std::vector<raster::SurfaceId> live_wins;
  live_wins.reserve(ws->windows.size());
  for (const auto wid : ws->windows) {
    auto vit = m_Visuals.find(wid);
    const auto *w = m_Scene.find_window(wid);
    if (w != nullptr && !w->grouped_hidden &&
        (vit == m_Visuals.end() || !vit->second.closing)) {
      live_wins.push_back(wid);
    }
  }

  if (live_wins.empty()) {
    return;
  }

  if (m_OverviewActive && ws_id == m_Workspaces.active_id()) {
    std::vector<raster::SurfaceId> overview_wins;
    overview_wins.reserve(live_wins.size());
    for (const auto wid : live_wins) {
      if (const auto *w = m_Scene.find_window(wid);
          w != nullptr && !w->minimized && !w->morphed_widget &&
          w->role != protocol::SurfaceRole::Widget) {
        overview_wins.push_back(wid);
      }
    }
    if (overview_wins.empty()) {
      return;
    }
    const float kStripReserve =
        overview_strip_metrics(m_Workarea, m_Workspaces.all().size()).reserve();
    raster::RectF expose_area = m_Workarea;
    if (expose_area.height > kStripReserve + 120.0f) {
      expose_area.y += kStripReserve;
      expose_area.height -= kStripReserve;
    }
    const auto rects =
        compute_overview_layout(
            [&] {
              std::vector<raster::RectF> sizes;
              sizes.reserve(overview_wins.size());
              for (const auto wid : overview_wins) {
                const auto *w = m_Scene.find_window(wid);
                sizes.push_back(w != nullptr ? w->geometry : raster::RectF{});
              }
              return sizes;
            }(),
            expose_area, m_LayoutCfg);
    for (std::size_t i = 0; i < overview_wins.size(); ++i) {
      auto &vis = m_Visuals[overview_wins[i]];
      vis.rect.set_target(rects[i]);
      vis.scale.set_target(1.0f);
      vis.opacity.set_target(1.0f);
    }
    m_Animating = true;
    return;
  }

  if (ws->layout_mode == LayoutMode::TilingMasterStack) {
    std::vector<raster::SurfaceId> tile_wins;
    tile_wins.reserve(live_wins.size());
    for (const auto wid : live_wins) {
      if (const auto *w = m_Scene.find_window(wid);
          w != nullptr && !w->minimized && !w->morphed_widget &&
          w->role != protocol::SurfaceRole::Widget) {
        tile_wins.push_back(wid);
      }
    }
    if (tile_wins.empty()) {
      return;
    }
    const auto rects =
        compute_master_stack_layout(tile_wins.size(), m_Workarea, m_LayoutCfg);
    for (std::size_t i = 0; i < tile_wins.size(); ++i) {
      const auto wid = tile_wins[i];
      if (const auto *w = m_Scene.find_window(wid); w != nullptr && w->maximized) {
        m_Scene.set_window_maximized(wid, false);
        if (w->role == protocol::SurfaceRole::Toplevel && !w->morphed_widget &&
            w->decoration == protocol::DecorationMode::Custom) {
          m_Scene.set_window_decoration(wid, protocol::DecorationMode::Themed);
        }
        m_PendingShellHooks.push_back(
            ShellHookEvent{ShellHookKind::MaximizedCleared, wid});
      }
      m_Scene.set_window_geometry(wid, rects[i]);
      m_Visuals[wid].rect.set_target(rects[i]);
    }
    m_Animating = true;
    return;
  }

  // Floating mode: keep maximized windows synced to workarea and only restore
  // saved floating geometry when transitioning back from tiling. Never clobber
  // morphed widgets or windows currently being interactively dragged/resized.
  const auto moving_id = m_Scene.moving_window();
  const auto resizing_id = m_Scene.resizing_window();
  for (const auto wid : live_wins) {
    if (auto *w = m_Scene.find_window(wid)) {
      if (w->morphed_widget || w->role == protocol::SurfaceRole::Widget ||
          moving_id == wid || resizing_id == wid) {
        continue;
      }
      if (w->maximized && !m_Workarea.empty()) {
        m_Scene.set_window_geometry(wid, m_Workarea);
      } else if (restore_floating) {
        m_SnappedZones.erase(wid);
        if (auto sit = m_SavedFloatingRects.find(wid);
            sit != m_SavedFloatingRects.end()) {
          m_Scene.set_window_geometry(wid, clamp_to_workarea(sit->second));
        }
      } else if (const auto zit = m_SnappedZones.find(wid); zit != m_SnappedZones.end()) {
        m_Scene.set_window_geometry(wid,
                                    compute_snap_rect(zit->second, m_Workarea, m_LayoutCfg));
      } else {
        const auto clamped = clamp_to_workarea(w->geometry);
        if (clamped.x != w->geometry.x || clamped.y != w->geometry.y) {
          m_Scene.set_window_geometry(wid, clamped);
        }
      }
      if (auto vit = m_Visuals.find(wid); vit != m_Visuals.end()) {
        vit->second.rect.set_target(w->geometry);
      }
    }
  }
  m_Animating = true;
}

bool WindowManager::toggle_maximized(raster::SurfaceId id) {
  auto *w = m_Scene.find_window(id);
  if (w == nullptr) {
    return false;
  }
  if (!w->maximized) {
    save_floating_rect(id);
    m_SnappedZones.erase(id);
    m_Scene.set_window_maximized(id, true);
    m_Scene.set_window_geometry(id, m_Workarea);
  } else {
    m_Scene.set_window_maximized(id, false);
    if (w->role == protocol::SurfaceRole::Toplevel && !w->morphed_widget &&
        w->decoration == protocol::DecorationMode::Custom) {
      m_Scene.set_window_decoration(id, protocol::DecorationMode::Themed);
    }
    if (auto sit = m_SavedFloatingRects.find(id);
        sit != m_SavedFloatingRects.end()) {
      m_Scene.set_window_geometry(id, clamp_to_workarea(sit->second));
    }
    relayout_if_tiled(id);
  }
  if (auto vit = m_Visuals.find(id); vit != m_Visuals.end()) {
    vit->second.rect.set_target(w->geometry);
  }
  m_Animating = true;
  return true;
}

void WindowManager::apply_snap(raster::SurfaceId id, SnapZone zone) {
  auto *w = m_Scene.find_window(id);
  if (w == nullptr || zone == SnapZone::None) {
    return;
  }
  const raster::RectF target = compute_snap_rect(zone, m_Workarea, m_LayoutCfg);
  if (target.empty()) {
    return;
  }
  const bool was_max = w->maximized;
  const bool now_max = (zone == SnapZone::Maximize);
  m_Scene.set_window_maximized(id, now_max);
  if (was_max && !now_max) {
    if (w->role == protocol::SurfaceRole::Toplevel && !w->morphed_widget &&
        w->decoration == protocol::DecorationMode::Custom) {
      m_Scene.set_window_decoration(id, protocol::DecorationMode::Themed);
    }
    m_PendingShellHooks.push_back(
        ShellHookEvent{ShellHookKind::MaximizedCleared, id});
  }
  m_Scene.set_window_geometry(id, target);
  if (auto it = m_Visuals.find(id); it != m_Visuals.end()) {
    it->second.rect.set_target(target);
  }
  if (zone == SnapZone::Maximize) {
    m_SnappedZones.erase(id);
  } else {
    m_SnappedZones[id] = zone;
  }
  m_Animating = true;
}

void WindowManager::trigger_drop_pulse(raster::RectF target_rect,
                                       raster::Color color) {
  if (target_rect.empty()) {
    return;
  }
  m_DropPulses.push_back(DropPulseEffect{target_rect, color, 0.0f, 0.45f});
  m_Animating = true;
}

bool WindowManager::handle_wm_shortcut(
    const input::KeyInputEvent &key,
    std::vector<raster::SceneEvent> &out_events) {
  // Letting go of Alt goes to the highlighted window.
  if (m_SwitcherActive && key.action == input::KeyAction::Released &&
      (key.key == input::KeyCode::LeftAlt ||
       key.key == input::KeyCode::RightAlt)) {
    close_switcher(/*pick=*/true);
    return true;
  }

  // Holding Tab runs through the switcher; other shortcuts act once per press.
  if (key.action != input::KeyAction::Pressed &&
      !(key.action == input::KeyAction::Repeat && m_SwitcherActive)) {
    return false;
  }

  if (m_SwitcherActive && key.key == input::KeyCode::Escape) {
    close_switcher(/*pick=*/false);
    return true;
  }
  if (m_OverviewActive && key.key == input::KeyCode::Escape) {
    toggle_overview();
    return true;
  }

  const bool alt = (key.modifiers & input::ModAlt) != 0;
  const bool super = (key.modifiers & input::ModSuper) != 0;
  const bool shift = (key.modifiers & input::ModShift) != 0;

  // Super+Tab / Super+Shift+Tab switches workspaces smoothly
  if (super && key.key == input::KeyCode::Tab) {
    (void)cycle_workspace(!shift);
    return true;
  }

  // Alt+Tab only highlights: windows stay as they are until Alt is let go, so
  // Escape changes nothing and passing by does not un-minimize anything.
  if (alt && key.key == input::KeyCode::Tab) {
    const bool opened = !m_SwitcherActive;
    if (opened) {
      open_switcher();
    }
    if (const std::size_t n = m_SwitcherOrder.size(); n > 0) {
      // Nothing has the focus: the first step is to the last used window.
      const bool from_focused =
          !opened || m_SwitcherOrder.front() == m_Scene.focused_window();
      if (shift) {
        m_SwitcherIndex = (m_SwitcherIndex + n - 1) % n;
      } else if (from_focused) {
        m_SwitcherIndex = (m_SwitcherIndex + 1) % n;
      }
      m_Animating = true;
    }
    return true;
  }

  const auto focused = m_Scene.focused_window();
  auto *focused_win = m_Scene.find_window(focused);
  const bool has_focused_toplevel =
      (focused_win != nullptr &&
       focused_win->role != protocol::SurfaceRole::Desktop &&
       !focused_win->morphed_widget);

  // Alt+` / Alt+Shift+` cycles the tabs of the focused task group.
  if (alt && key.key == input::KeyCode::Grave) {
    const auto members = group_members_of(focused);
    if (members.size() > 1) {
      const auto it = std::find(members.begin(), members.end(), focused);
      const std::size_t idx =
          it == members.end() ? 0 : static_cast<std::size_t>(it - members.begin());
      const std::size_t n = members.size();
      const auto next = members[shift ? (idx + n - 1) % n : (idx + 1) % n];
      if (activate_tab(next)) {
        m_PendingShellHooks.push_back(
            ShellHookEvent{ShellHookKind::TabActivated, next});
        out_events.push_back(configured_event(next));
      }
    }
    return true;
  }

  if ((alt && key.key == input::KeyCode::F4) ||
      (super && key.key == input::KeyCode::Q)) {
    if (has_focused_toplevel) {
      request_close_window(focused);
      out_events.emplace_back(
          raster::SceneWindowAction{focused, raster::WindowChromeAction::Close});
    }
    return true;
  }
  if (super && shift && (key.key == input::KeyCode::Left ||
                         key.key == input::KeyCode::Right)) {
    const WorkspaceId target = next_workspace(key.key == input::KeyCode::Right);
    if (has_focused_toplevel && target != m_Workspaces.active_id()) {
      if (move_window_to_workspace(focused, target)) {
        if (switch_workspace(target)) {
          m_PendingShellHooks.push_back(
              ShellHookEvent{ShellHookKind::WorkspaceSwitched, target, target});
        }
      }
    }
    return true;
  }
  if (super && shift && key.key == input::KeyCode::Up) {
    if (has_focused_toplevel) {
      const auto cur_snap = m_SnappedZones.contains(focused)
                                ? m_SnappedZones[focused]
                                : SnapZone::None;
      if (!m_SnappedZones.contains(focused)) {
        save_floating_rect(focused);
      }
      apply_snap(focused, (cur_snap == SnapZone::RightHalf ||
                           cur_snap == SnapZone::BottomRight)
                              ? SnapZone::TopRight
                              : SnapZone::TopLeft);
    }
    return true;
  }
  if (super && shift && key.key == input::KeyCode::Down) {
    if (has_focused_toplevel) {
      const auto cur_snap = m_SnappedZones.contains(focused)
                                ? m_SnappedZones[focused]
                                : SnapZone::None;
      if (!m_SnappedZones.contains(focused)) {
        save_floating_rect(focused);
      }
      apply_snap(focused, (cur_snap == SnapZone::RightHalf ||
                           cur_snap == SnapZone::TopRight)
                              ? SnapZone::BottomRight
                              : SnapZone::BottomLeft);
    }
    return true;
  }
  if (super && key.key == input::KeyCode::Left) {
    if (has_focused_toplevel) {
      if (!m_SnappedZones.contains(focused)) {
        save_floating_rect(focused);
      }
      apply_snap(focused, alt ? SnapZone::TopLeft : SnapZone::LeftHalf);
    }
    return true;
  }
  if (super && key.key == input::KeyCode::Right) {
    if (has_focused_toplevel) {
      if (!m_SnappedZones.contains(focused)) {
        save_floating_rect(focused);
      }
      apply_snap(focused, alt ? SnapZone::TopRight : SnapZone::RightHalf);
    }
    return true;
  }
  if (super && key.key == input::KeyCode::Up) {
    if (has_focused_toplevel && !focused_win->maximized) {
      if (!m_SnappedZones.contains(focused)) {
        save_floating_rect(focused);
      }
      apply_snap(focused, SnapZone::Maximize);
      out_events.emplace_back(raster::SceneWindowAction{
          focused, raster::WindowChromeAction::ToggleMaximize});
    }
    return true;
  }
  if (super && key.key == input::KeyCode::Down) {
    if (has_focused_toplevel) {
      if (focused_win->maximized) {
        m_Scene.set_window_maximized(focused, false);
        if (focused_win->role == protocol::SurfaceRole::Toplevel &&
            !focused_win->morphed_widget) {
          m_Scene.set_window_decoration(focused,
                                        protocol::DecorationMode::Themed);
        }
        if (auto sit = m_SavedFloatingRects.find(focused);
            sit != m_SavedFloatingRects.end()) {
          m_Scene.set_window_geometry(focused, clamp_to_workarea(sit->second));
        }
        sync_window_visual(focused);
        m_SnappedZones.erase(focused);
        out_events.emplace_back(raster::SceneWindowAction{
            focused, raster::WindowChromeAction::ToggleMaximize});
      } else if (m_SnappedZones.contains(focused)) {
        m_SnappedZones.erase(focused);
        if (auto sit = m_SavedFloatingRects.find(focused);
            sit != m_SavedFloatingRects.end()) {
          m_Scene.set_window_geometry(focused, clamp_to_workarea(sit->second));
        }
        sync_window_visual(focused);
      } else {
        minimize_window(focused);
        m_PendingShellHooks.push_back(
            ShellHookEvent{ShellHookKind::Minimize, focused});
      }
    }
    return true;
  }
  if (super && key.key == input::KeyCode::O) {
    toggle_overview();
    return true;
  }
  if (super && key.key == input::KeyCode::T) {
    toggle_tiling();
    return true;
  }
  if (super && key.key >= input::KeyCode::Digit1 &&
      key.key <= input::KeyCode::Digit9) {
    const auto nth = static_cast<std::size_t>(
        static_cast<std::uint16_t>(key.key) -
        static_cast<std::uint16_t>(input::KeyCode::Digit1));
    const auto shown = shown_workspaces();
    if (nth >= shown.size()) {
      return true;
    }
    const WorkspaceId ws_id = shown[nth];
    if (shift) { // take the focused window along to that workspace
      const auto focused = m_Scene.focused_window();
      const auto *w = m_Scene.find_window(focused);
      if (w != nullptr && w->role == protocol::SurfaceRole::Toplevel &&
          !w->morphed_widget && (!w->maximized || beside_column())) {
        (void)move_window_to_workspace(focused, ws_id);
      }
      return true;
    }
    if (switch_workspace(ws_id)) {
      m_PendingShellHooks.push_back(
          ShellHookEvent{ShellHookKind::WorkspaceSwitched, ws_id, ws_id});
    }
    return true;
  }
  return false;
}

bool WindowManager::handle_touchpad_gesture(
    const input::TouchpadSwipeEvent &ev) {
  if (ev.fingers < 3) {
    return false;
  }
  if (ev.phase == input::GesturePhase::Begin) {
    m_GestureDx = 0.0f;
    m_GestureDy = 0.0f;
    m_GestureTriggered = false;
    return true;
  }
  if (ev.phase == input::GesturePhase::End ||
      ev.phase == input::GesturePhase::Cancelled) {
    m_GestureDx = 0.0f;
    m_GestureDy = 0.0f;
    m_GestureTriggered = false;
    return true;
  }
  m_GestureDx += ev.dx;
  m_GestureDy += ev.dy;
  if (!m_GestureTriggered) {
    constexpr float kSwipeThreshold = 46.0f;
    if (std::abs(m_GestureDx) >= kSwipeThreshold &&
        std::abs(m_GestureDx) >= std::abs(m_GestureDy)) {
      // Natural touchpad swipe: swiping fingers left (dx < 0) advances to next workspace
      (void)cycle_workspace(m_GestureDx < 0.0f);
      m_GestureTriggered = true;
    } else if (std::abs(m_GestureDy) >= kSwipeThreshold &&
               std::abs(m_GestureDy) > std::abs(m_GestureDx)) {
      if (m_GestureDy < 0.0f && !m_OverviewActive) {
        toggle_overview();
      } else if (m_GestureDy > 0.0f && m_OverviewActive) {
        toggle_overview();
      }
      m_GestureTriggered = true;
    }
  }
  return true;
}

std::vector<WindowManager::OverviewCard> WindowManager::overview_cards() const {
  std::vector<OverviewCard> cards;
  if (!m_OverviewActive || m_Workarea.empty()) {
    return cards;
  }
  const auto &all_ws = m_Workspaces.all();
  const std::size_t n = all_ws.size();
  if (n == 0) {
    return cards;
  }
  const auto m = overview_strip_metrics(m_Workarea, n);
  const float strip_w = m.pad * 2.0f + static_cast<float>(n) * m.card_w +
                        static_cast<float>(n - 1) * m.gap;
  const float sx = m_Workarea.x + (m_Workarea.width - strip_w) * 0.5f;
  const float cy = m_Workarea.y + m.top + 6.0f;
  const auto &z = m_Scene.z_order();

  float cx = sx + m.pad;
  for (std::size_t i = 0; i < n; ++i, cx += m.card_w + m.gap) {
    if (cx + m.card_w > m_Workarea.x + m_Workarea.width) {
      break; // more workspaces than fit even at the minimum card size
    }
    const auto &ws = all_ws[i];
    OverviewCard card;
    card.workspace = ws.id;
    card.card = raster::RectF{cx, cy, m.card_w, m.card_h};
    card.stage = raster::RectF{cx + 6.0f, cy + 6.0f, m.card_w - 12.0f,
                               m.card_h - 26.0f};

    // Whole workarea scaled uniformly into the stage, centred.
    const float s = std::min(card.stage.width / m_Workarea.width,
                             card.stage.height / m_Workarea.height);
    const float ox = card.stage.x + (card.stage.width - m_Workarea.width * s) * 0.5f;
    const float oy =
        card.stage.y + (card.stage.height - m_Workarea.height * s) * 0.5f;

    for (const auto wid : z) { // back-to-front
      if (std::find(ws.windows.begin(), ws.windows.end(), wid) == ws.windows.end()) {
        continue;
      }
      const auto *w = m_Scene.find_window(wid);
      if (w == nullptr || w->morphed_widget ||
          w->role == protocol::SurfaceRole::Desktop ||
          w->role == protocol::SurfaceRole::Widget) {
        continue;
      }
      ++card.window_count;
      if (w->grouped_hidden || w->minimized || w->geometry.empty()) {
        continue;
      }
      if (auto vit = m_Visuals.find(wid);
          vit != m_Visuals.end() && vit->second.closing) {
        continue;
      }
      const auto &g = w->geometry;
      card.windows.push_back(OverviewCard::Item{
          wid, raster::RectF{ox + (g.x - m_Workarea.x) * s,
                             oy + (g.y - m_Workarea.y) * s, g.width * s,
                             g.height * s}});
    }
    cards.push_back(std::move(card));
  }
  return cards;
}

WindowManager::OverviewHit WindowManager::overview_hit(float x, float y) const {
  OverviewHit hit;
  auto inside = [x, y](const raster::RectF &r) {
    return x >= r.x && x < r.x + r.width && y >= r.y && y < r.y + r.height;
  };
  for (const auto &card : overview_cards()) {
    if (!inside(card.card)) {
      continue;
    }
    hit.workspace = card.workspace;
    for (auto it = card.windows.rbegin(); it != card.windows.rend(); ++it) {
      if (inside(it->rect)) {
        hit.window = it->id;
        break;
      }
    }
    return hit;
  }
  // Expose grid of the active workspace (animated visual rects).
  if (const auto *ws = m_Workspaces.active()) {
    for (auto it = ws->windows.rbegin(); it != ws->windows.rend(); ++it) {
      const auto *w = m_Scene.find_window(*it);
      if (w == nullptr || w->grouped_hidden || w->minimized || w->morphed_widget ||
          w->role == protocol::SurfaceRole::Widget) {
        continue; // not laid out here, so not under the pointer either
      }
      auto vit = m_Visuals.find(*it);
      if (vit == m_Visuals.end() || vit->second.closing) continue;
      if (inside(vit->second.rect.current())) {
        hit.window = *it;
        return hit;
      }
    }
  }
  return hit;
}

std::optional<raster::SurfaceId>
WindowManager::overview_drag_window() const noexcept {
  if (m_OverviewDrag && m_OverviewDrag->dragging) {
    return m_OverviewDrag->window;
  }
  return std::nullopt;
}

std::optional<WorkspaceId> WindowManager::overview_drop_target() const noexcept {
  if (m_OverviewDrag && m_OverviewDrag->dragging && m_OverviewDrag->hover &&
      *m_OverviewDrag->hover != m_OverviewDrag->from_workspace) {
    return m_OverviewDrag->hover;
  }
  return std::nullopt;
}

void WindowManager::end_overview_drag() {
  if (!m_OverviewDrag) {
    return;
  }
  if (auto vit = m_Visuals.find(m_OverviewDrag->window); vit != m_Visuals.end()) {
    vit->second.opacity.set_target(1.0f);
  }
  m_OverviewDrag.reset();
  m_Animating = true;
}

bool WindowManager::handle_overview_pointer(const input::InputEvent &event) {
  const auto left = static_cast<std::uint32_t>(input::MouseButton::Left);

  if (const auto *pm = std::get_if<input::PointerMoveEvent>(&event)) {
    if (!m_OverviewDrag) {
      return false;
    }
    m_LastPointerX = pm->x;
    m_LastPointerY = pm->y;
    auto &d = *m_OverviewDrag;
    if (!d.dragging && std::hypot(pm->x - d.press_x, pm->y - d.press_y) >=
                           kOverviewDragThreshold) {
      d.dragging = true;
      if (auto vit = m_Visuals.find(d.window); vit != m_Visuals.end()) {
        vit->second.opacity.set_target(0.35f); // the ghost follows the pointer
      }
    }
    if (d.dragging) {
      d.hover = overview_hit(pm->x, pm->y).workspace;
    }
    m_Animating = true;
    return true;
  }

  const auto *pb = std::get_if<input::PointerButtonEvent>(&event);
  if (pb == nullptr || pb->button != left) {
    return false;
  }
  m_LastPointerX = pb->x;
  m_LastPointerY = pb->y;

  if (pb->action == input::ButtonAction::Released) {
    if (!m_OverviewDrag) {
      return false;
    }
    const OverviewDrag d = *m_OverviewDrag;
    end_overview_drag();
    if (!d.dragging) {
      // Plain click keeps the old behaviour.
      if (d.from_strip) {
        if (switch_workspace(d.from_workspace)) {
          m_PendingShellHooks.push_back(ShellHookEvent{
              ShellHookKind::WorkspaceSwitched, d.from_workspace, d.from_workspace});
        }
      } else {
        restore_window(d.window);
        toggle_overview();
        m_PendingShellHooks.push_back(
            ShellHookEvent{ShellHookKind::FocusChanged, d.window});
      }
      return true;
    }
    const auto target = overview_hit(pb->x, pb->y).workspace;
    if (target && *target != d.from_workspace) {
      (void)move_window_to_workspace(d.window, *target); // reports the move itself
    }
    return true;
  }

  // Pressed
  if (pb->x < m_Workarea.x || pb->x >= m_Workarea.x + m_Workarea.width ||
      pb->y < m_Workarea.y || pb->y >= m_Workarea.y + m_Workarea.height) {
    return false;
  }
  const auto hit = overview_hit(pb->x, pb->y);
  if (hit.workspace && hit.window == 0) {
    // Empty part of a card: switch, as before.
    if (switch_workspace(*hit.workspace)) {
      m_PendingShellHooks.push_back(ShellHookEvent{
          ShellHookKind::WorkspaceSwitched, *hit.workspace, *hit.workspace});
    }
    return true;
  }
  if (hit.window != 0) {
    m_OverviewDrag = OverviewDrag{
        hit.window,
        hit.workspace.value_or(m_Workspaces.workspace_of(hit.window)
                                   .value_or(m_Workspaces.active_id())),
        hit.workspace.has_value(), pb->x, pb->y, false, std::nullopt};
    return true;
  }
  // Clicking empty canvas below the strip exits overview.
  const auto m = overview_strip_metrics(m_Workarea, m_Workspaces.all().size());
  if (pb->y > m_Workarea.y + m.reserve()) {
    toggle_overview();
  }
  // Never let a press inside the workarea reach the scene in overview: windows
  // are drawn in the expose grid, but the scene hit-tests their real (hidden)
  // geometry and would start moving a window the user cannot see.
  return true;
}

namespace {

constexpr float kSnapMenuDelay = 0.4f;
constexpr float kSnapCellW = 38.0f;
constexpr float kSnapMenuH = 38.0f;
constexpr SnapZone kSnapMenuZones[] = {
    SnapZone::LeftHalf,   SnapZone::RightHalf,   SnapZone::TopLeft,
    SnapZone::TopRight,   SnapZone::BottomLeft,  SnapZone::BottomRight,
    SnapZone::Maximize};
constexpr int kSnapMenuCount = static_cast<int>(std::size(kSnapMenuZones));

} // namespace

std::optional<raster::RectF> WindowManager::snap_menu_rect() const noexcept {
  return m_SnapMenu.open ? std::optional{m_SnapMenu.rect} : std::nullopt;
}

bool WindowManager::handle_snap_menu(const input::InputEvent &event,
                                     std::vector<raster::SceneEvent> &out) {
  const float x = m_LastPointerX, y = m_LastPointerY;
  if (std::holds_alternative<input::PointerMoveEvent>(event)) {
    if (m_SnapMenu.open) {
      if (inside(m_SnapMenu.rect, x, y)) {
        m_SnapMenu.hovered = std::clamp(
            static_cast<int>((x - m_SnapMenu.rect.x - 4.0f) / kSnapCellW), 0,
            kSnapMenuCount - 1);
        m_Animating = true;
        return true;
      }
      m_SnapMenu.hovered = -1;
      if (inside(m_SnapMenu.button, x, y)) {
        return false;
      }
      m_SnapMenu = {};
    }
    raster::SurfaceId over = 0;
    raster::RectF button;
    if (!m_OverviewActive && !m_Scene.moving_window() && !m_Scene.is_dragging()) {
      if (const auto *w = m_Scene.hit_test(x, y); w != nullptr && w->chrome) {
        button = w->chrome->element_rect("wm-btn-maximize");
        button.x += w->geometry.x;
        button.y += w->geometry.y;
        if (inside(button, x, y)) over = w->id;
      }
    }
    if (over != m_SnapMenu.window) {
      m_SnapMenu = {};
      m_SnapMenu.window = over;
      m_SnapMenu.button = button;
    }
    return false;
  }
  if (const auto *pb = std::get_if<input::PointerButtonEvent>(&event)) {
    if (m_SnapMenu.open && inside(m_SnapMenu.rect, x, y)) {
      if (pb->action == input::ButtonAction::Released && m_SnapMenu.hovered >= 0) {
        const auto id = m_SnapMenu.window;
        const SnapZone zone = kSnapMenuZones[m_SnapMenu.hovered];
        const auto *w = m_Scene.find_window(id);
        if (w != nullptr) {
          const bool was_max = w->maximized;
          if (zone == SnapZone::Maximize) {
            if (!was_max && beside_column()) {
              (void)toggle_maximized(id);
              out.push_back(configured_event(id));
            } else if (!was_max) { // the session merges the title into the bar
              out.emplace_back(raster::SceneWindowAction{
                  id, raster::WindowChromeAction::ToggleMaximize});
            }
          } else {
            apply_snap(id, zone);
            out.push_back(configured_event(id));
          }
          m_Scene.raise_window(id);
          m_Scene.set_window_focused(id);
        }
        m_SnapMenu = {};
      }
      return true;
    }
    m_SnapMenu = {}; // an ordinary click cancels the wait
  }
  return false;
}

void WindowManager::render_snap_menu(raster::ICanvas2D &canvas) {
  if (!m_SnapMenu.open) {
    return;
  }
  const auto st = raster::ShellStyle::from_tokens(m_Scene.window_theme().tokens);
  const raster::RectF &r = m_SnapMenu.rect;
  const raster::Radii rad{8, 8, 8, 8};
  auto frame = [](raster::Color col, raster::Radii radii) {
    raster::Borders b;
    b.top = raster::BorderEdge{1.0f, raster::BorderStyle::Solid, col};
    b.right = b.bottom = b.left = b.top;
    b.radius = radii;
    return b;
  };
  canvas.draw_box_shadow(
      raster::BoxShadow{r, rad, 0, 8, 24, 0, raster::Color{0, 0, 0, 110}, false});
  fill_surface(canvas, m_Scene.shared_resources().glass(), r, rad, raster::GlassTint::Pop,
               st.card_bg);
  canvas.draw_borders(r, frame(st.border, rad));
  const LayoutConfig tight{0.0f, 0.0f};
  for (int i = 0; i < kSnapMenuCount; ++i) {
    const raster::RectF cell{r.x + 4.0f + static_cast<float>(i) * kSnapCellW, r.y + 4.0f,
                             kSnapCellW, r.height - 8.0f};
    if (i == m_SnapMenu.hovered) {
      raster::Color hov = st.fg;
      hov.a = 26;
      canvas.fill_rect(cell, raster::Radii{5, 5, 5, 5}, hov);
    }
    const raster::RectF screen{cell.x + 7.0f, cell.y + 7.0f, 24.0f, 16.0f};
    const raster::RectF part =
        kSnapMenuZones[i] == SnapZone::Maximize
            ? screen
            : compute_snap_rect(kSnapMenuZones[i], screen, tight);
    canvas.fill_rect(part, raster::Radii{1.5f, 1.5f, 1.5f, 1.5f}, st.accent);
    canvas.draw_borders(screen, frame(st.muted_fg, raster::Radii{2, 2, 2, 2}));
  }
}

std::optional<std::vector<raster::SceneEvent>>
WindowManager::route_overlay_input(const input::InputEvent &event) {
  if (!m_OverlayCaptures) {
    return std::nullopt;
  }
  if (std::holds_alternative<input::PointerLeaveEvent>(event)) {
    m_OverlayPress = false;
    if (m_OverlayHover) {
      m_OverlayHover = false;
      if (auto *win = m_Scene.find_window(m_OverlaySurface); win && win->content) {
        (void)win->content->on_pointer_leave();
      }
    }
    return std::nullopt;
  }
  const auto *pm = std::get_if<input::PointerMoveEvent>(&event);
  const auto *pb = std::get_if<input::PointerButtonEvent>(&event);
  const auto *ps = std::get_if<input::PointerScrollEvent>(&event);
  if (pm == nullptr && pb == nullptr && ps == nullptr) {
    return std::nullopt;
  }
  auto *win = m_Scene.find_window(m_OverlaySurface);
  if (win == nullptr || !win->content || m_Scene.moving_window().has_value() ||
      m_Scene.is_dragging()) {
    return std::nullopt;
  }
  const bool release =
      pb != nullptr && pb->action == input::ButtonAction::Released;
  const bool captured =
      m_OverlayPress || m_OverlayCaptures(m_LastPointerX, m_LastPointerY);
  if (release && !m_OverlayPress) {
    return std::nullopt; // the press went to a window: let it finish there
  }
  if (!captured) {
    if (m_OverlayHover) {
      m_OverlayHover = false;
      (void)win->content->on_pointer_leave();
    }
    return std::nullopt;
  }
  m_OverlayHover = true;
  const float x = m_LastPointerX - win->geometry.x;
  const float y = m_LastPointerY - win->geometry.y;
  std::vector<raster::SemanticUiEvent> ui;
  if (pm != nullptr) {
    ui = win->content->on_pointer_move(x, y, pm->modifiers);
  } else if (pb != nullptr) {
    m_OverlayPress = !release;
    ui = win->content->on_pointer_button(pb->button, !release, x, y, pb->modifiers);
  }
  std::vector<raster::SceneEvent> out;
  for (auto &ev : ui) {
    out.emplace_back(raster::SceneUiEvent{m_OverlaySurface, std::move(ev)});
  }
  m_Animating = true;
  return out;
}

std::vector<raster::SceneEvent>
WindowManager::process_input(const input::InputEvent &event) {
  note_focus();
  if (const auto *key = std::get_if<input::KeyInputEvent>(&event)) {
    if (key->action == input::KeyAction::Released &&
        std::erase(m_ConsumedShortcutKeys, key->key) > 0) {
      return {};
    }
    std::vector<raster::SceneEvent> shortcut_events;
    if (handle_wm_shortcut(*key, shortcut_events)) {
      if (key->action == input::KeyAction::Pressed &&
          std::find(m_ConsumedShortcutKeys.begin(), m_ConsumedShortcutKeys.end(),
                    key->key) == m_ConsumedShortcutKeys.end()) {
        m_ConsumedShortcutKeys.push_back(key->key);
      }
      return shortcut_events;
    }
    if (key->action == input::KeyAction::Repeat &&
        std::find(m_ConsumedShortcutKeys.begin(), m_ConsumedShortcutKeys.end(),
                  key->key) != m_ConsumedShortcutKeys.end()) {
      return {};
    }
  }
  if (const auto *swipe = std::get_if<input::TouchpadSwipeEvent>(&event)) {
    if (handle_touchpad_gesture(*swipe)) {
      return {};
    }
  }
  if (const auto *sc = std::get_if<input::PointerScrollEvent>(&event)) {
    const bool super_held = (sc->modifiers & input::ModSuper) != 0;
    const bool topbar_horiz =
        (sc->y < m_Workarea.y && std::abs(sc->delta_x) > std::abs(sc->delta_y));
    if (super_held || topbar_horiz) {
      const float delta =
          (std::abs(sc->delta_x) > std::abs(sc->delta_y)) ? sc->delta_x
                                                          : sc->delta_y;
      m_ScrollWsAccum += delta;
      if (std::abs(m_ScrollWsAccum) >= 24.0f) {
        (void)cycle_workspace(m_ScrollWsAccum > 0.0f);
        m_ScrollWsAccum = 0.0f;
      }
      return {};
    }
  }

  // Track pointer velocity for Drag Ghost tilt
  float ptr_dx = 0.0f;
  if (const auto *pm = std::get_if<input::PointerMoveEvent>(&event)) {
    ptr_dx = pm->x - m_LastPointerX;
    m_LastPointerX = pm->x;
    m_LastPointerY = pm->y;
  } else if (const auto *pb = std::get_if<input::PointerButtonEvent>(&event)) {
    m_LastPointerX = pb->x;
    m_LastPointerY = pb->y;
    if (m_SwallowRelease && pb->action == input::ButtonAction::Released) {
      m_SwallowRelease = false;
      return {};
    }
  }

  if (handle_switcher_pointer(event)) {
    return {};
  }

  if (auto routed = route_overlay_input(event)) {
    return std::move(*routed);
  }

  if (handle_no_answer_card(event)) {
    return {};
  }

  if (std::vector<raster::SceneEvent> picked; handle_snap_menu(event, picked)) {
    return picked;
  }

  if (m_OverviewActive && handle_overview_pointer(event)) {
    return {};
  }

  const std::uint32_t event_modifiers = std::visit(
      [](const auto &e) -> std::uint32_t {
        if constexpr (requires { e.modifiers; }) {
          return e.modifiers;
        } else {
          return 0;
        }
      },
      event);
  // A row of the column let go over the desktop: that window stands on its own.
  std::optional<raster::SurfaceId> row;
  if (const auto *pb = std::get_if<input::PointerButtonEvent>(&event);
      pb != nullptr && pb->action == input::ButtonAction::Released &&
      beside_column() && m_Scene.active_drag().has_value() &&
      inside(m_Workarea, pb->x, pb->y)) {
    const auto &object = m_Scene.active_drag()->object;
    constexpr std::string_view kSurface = "widget-surface://";
    if (object.object_type == "giraffa/window" &&
        object.object_uri.starts_with(kSurface)) {
      raster::SurfaceId id = 0;
      const char *const end = object.object_uri.data() + object.object_uri.size();
      const auto parsed =
          std::from_chars(object.object_uri.data() + kSurface.size(), end, id);
      if (parsed.ec == std::errc{} && parsed.ptr == end) row = id;
    }
  }

  const auto prev_moving = m_Scene.moving_window();
  auto scene_events = m_Scene.process_input(event);
  if (row && !m_Scene.is_dragging() &&
      std::none_of(scene_events.begin(), scene_events.end(), [](const auto &ev) {
        return std::holds_alternative<raster::ScenePresentationDrop>(ev);
      })) {
    ShellHookEvent hook{ShellHookKind::RowPulledOut, *row};
    hook.x = m_LastPointerX;
    hook.y = m_LastPointerY;
    m_PendingShellHooks.push_back(std::move(hook));
  }
  const auto cur_moving = m_Scene.moving_window();

  // ---- Interactive Window Move Lift & Magnetic Edge Snap ----
  std::optional<raster::SceneEvent> post_snap_shell_event;
  if (cur_moving.has_value()) {
    m_TrackedMoveWin = *cur_moving;
    if (auto *w = m_Scene.find_window(*cur_moving)) {
      w->geometry = clamp_to_workarea(w->geometry);
      auto &vis = m_Visuals[*cur_moving];
      vis.lifted = true;
      vis.scale.set_target(1.015f);
      vis.elevation.set_target(26.0f);
      // Track live drag smoothly (direct target following)
      vis.rect.snap(w->geometry);
    }

    const bool over_number =
        m_WorkspaceDrop &&
        m_WorkspaceDrop(m_LastPointerX, m_LastPointerY, /*dragging=*/true).has_value();
    // Shift held: drop onto another window to group them (no edge snapping).
    m_GroupDropTarget = (event_modifiers & input::ModShift) != 0
                            ? group_target_at(m_LastPointerX, m_LastPointerY,
                                              *cur_moving)
                            : 0;
    const SnapZone zone =
        (event_modifiers & input::ModShift) != 0 || over_number
            ? SnapZone::None
            : detect_snap_zone(m_LastPointerX, m_LastPointerY, m_Workarea,
                               m_LayoutCfg);
    m_SnapPreviewZone = zone;
    if (zone != SnapZone::None) {
      m_SnapPreviewRect = compute_snap_rect(zone, m_Workarea, m_LayoutCfg);
      m_SnapPreviewAlpha.set_target(1.0f);
    } else {
      m_SnapPreviewAlpha.set_target(0.0f);
    }
    m_Animating = true;
  } else if (prev_moving.has_value() && !cur_moving.has_value()) {
    // Window move just ended: drop lift & commit snap/morph only on an actual
    // button release (not when PointerLeaveEvent aborts a grab).
    const auto moved_id = *prev_moving;
    const bool is_release =
        std::holds_alternative<input::PointerButtonEvent>(event);
    if (auto it = m_Visuals.find(moved_id); it != m_Visuals.end()) {
      it->second.lifted = false;
      it->second.scale.set_target(1.0f);
      it->second.elevation.set_target(16.0f);
    }
    const auto drop_ws =
        m_WorkspaceDrop
            ? m_WorkspaceDrop(m_LastPointerX, m_LastPointerY, /*dragging=*/false)
            : std::nullopt;
    const auto group_target = m_GroupDropTarget;
    m_GroupDropTarget = 0;
    if (is_release && group_target != 0 &&
        (event_modifiers & input::ModShift) != 0 &&
        group_window_into(moved_id, group_target, /*activate=*/true)) {
      // Joined the target's tab bar (takes its place and size).
      m_PendingShellHooks.push_back(
          ShellHookEvent{ShellHookKind::TabActivated, moved_id});
      if (auto it = m_Visuals.find(moved_id); it != m_Visuals.end()) {
        if (const auto *w = m_Scene.find_window(moved_id)) {
          it->second.rect.set_target(w->geometry);
        }
      }
      scene_events.push_back(configured_event(moved_id));
    } else if (is_release && drop_ws.has_value()) {
      // Let go on a workspace number: it moves there, back to where it was.
      if (auto sit = m_SavedFloatingRects.find(moved_id);
          sit != m_SavedFloatingRects.end()) {
        m_Scene.set_window_geometry(moved_id, sit->second);
        m_Visuals[moved_id].rect.snap(sit->second);
      }
      (void)move_window_to_workspace(moved_id, *drop_ws);
    } else if (is_release && !beside_column() &&
               m_LastPointerX > m_Workarea.x + m_Workarea.width + 4.0f &&
               m_LastPointerY >= m_Workarea.y) {
      // Dropped outside workarea onto right ┐-panel -> Responsive Window morphs into a live widget!
      scene_events.emplace_back(raster::SceneWindowAction{
          moved_id, raster::WindowChromeAction::MorphToWidget});
    } else if (is_release && m_SnapPreviewZone != SnapZone::None) {
      const bool was_max = [&] {
        const auto *w = m_Scene.find_window(moved_id);
        return w != nullptr && w->maximized;
      }();
      apply_snap(moved_id, m_SnapPreviewZone);
      if (m_SnapPreviewZone == SnapZone::Maximize && !was_max) {
        post_snap_shell_event = raster::SceneWindowAction{
            moved_id, raster::WindowChromeAction::ToggleMaximize};
      }
    } else if (const auto *w = m_Scene.find_window(moved_id)) {
      unsnap_if_moved(moved_id); // a mere click on the title keeps the zone
      save_floating_rect(moved_id);
      m_Visuals[moved_id].rect.set_target(w->geometry);
    }
    m_TrackedMoveWin = 0;
    m_SnapPreviewZone = SnapZone::None;
    m_SnapPreviewAlpha.set_target(0.0f);
    m_Animating = true;
  }

  // ---- Handle WM chrome button & app-handle actions ----
  std::vector<raster::SceneEvent> extra_events;
  for (const auto &ev : scene_events) {
    if (const auto *act = std::get_if<raster::SceneWindowAction>(&ev)) {
      if (act->action == raster::WindowChromeAction::Close) {
        request_close_window(act->surface_id);
      } else if (act->action == raster::WindowChromeAction::Minimize) {
        minimize_window(act->surface_id);
      } else if (act->action == raster::WindowChromeAction::SelectTab) {
        if (activate_tab(act->surface_id)) {
          if (const auto *w = m_Scene.find_window(act->surface_id)) {
            const auto cr = w->content_rect_local();
            extra_events.emplace_back(raster::SceneWindowConfigured{
                w->id,
                static_cast<std::uint32_t>(std::max(1.0f, std::round(cr.width))),
                static_cast<std::uint32_t>(std::max(1.0f, std::round(cr.height))),
                w->scale_factor, w->focused, w->maximized});
          }
        }
      } else if (act->action == raster::WindowChromeAction::DetachTab) {
        if (detach_tab(act->surface_id)) {
          if (const auto *w = m_Scene.find_window(act->surface_id)) {
            const auto cr = w->content_rect_local();
            extra_events.emplace_back(raster::SceneWindowConfigured{
                w->id,
                static_cast<std::uint32_t>(std::max(1.0f, std::round(cr.width))),
                static_cast<std::uint32_t>(std::max(1.0f, std::round(cr.height))),
                w->scale_factor, w->focused, w->maximized});
          }
        }
      } else if (act->action == raster::WindowChromeAction::ToggleMaximize) {
        if (toggle_maximized(act->surface_id)) {
          extra_events.push_back(configured_event(act->surface_id));
        }
      }
    }
  }
  for (auto &ex : extra_events) {
    scene_events.push_back(std::move(ex));
  }
  if (post_snap_shell_event.has_value()) {
    scene_events.push_back(std::move(*post_snap_shell_event));
  }

  // ---- Sync visual rect on interactive resize & handle Drop Pulses ----
  for (const auto &ev : scene_events) {
    if (const auto *cfg = std::get_if<raster::SceneWindowConfigured>(&ev)) {
      if (const auto *w = m_Scene.find_window(cfg->surface_id)) {
        // Only an edge held by the pointer is followed exactly; maximizing
        // and restoring glide.
        if (auto it = m_Visuals.find(w->id);
            it != m_Visuals.end() && m_Scene.resizing_window() == w->id) {
          it->second.rect.snap(w->geometry);
          unsnap_if_moved(w->id);
        }
        save_floating_rect(w->id);
      }
    } else if (const auto *drop = std::get_if<raster::ScenePresentationDrop>(&ev)) {
      if (const auto *target_win = m_Scene.find_window(drop->target_surface_id)) {
        const auto cr = target_win->content_rect_screen();
        trigger_drop_pulse(raster::RectF{cr.x + drop->local_x - 40.0f,
                                         cr.y + drop->local_y - 30.0f, 80.0f,
                                         60.0f});
      }
    }
  }

  // ---- Tactile Live Drag Ghost update ----
  if (const auto &drag = m_Scene.active_drag(); drag.has_value()) {
    m_DragGhost.active = true;
    m_DragGhost.x = drag->pointer_x;
    m_DragGhost.y = drag->pointer_y;
    m_DragGhost.label =
        drag->object.label.empty() ? drag->object.object_uri : drag->object.label;
    m_DragGhost.object_type = drag->object.object_type;
    m_DragGhost.opacity.set_target(0.95f);
    // Tilt gently proportional to horizontal pointer velocity (clamped to +/- 14 deg)
    const float target_tilt = std::clamp(ptr_dx * 0.012f, -0.24f, 0.24f);
    m_DragGhost.tilt_rad.set_target(target_tilt);
    m_Animating = true;
  } else if (m_DragGhost.active) {
    m_DragGhost.active = false;
    m_DragGhost.opacity.set_target(0.0f);
    m_DragGhost.tilt_rad.set_target(0.0f);
    m_Workspaces.reset_drag_edge_portal();
    m_Animating = true;
  }

  return scene_events;
}

bool WindowManager::tick(float dt_sec) {
  bool active = false;

  // 0) Layout menu: opens once the pointer has rested on a maximize button
  if (m_SnapMenu.window != 0) {
    const auto *sw = m_Scene.find_window(m_SnapMenu.window);
    const auto sw_ws = m_Workspaces.workspace_of(m_SnapMenu.window);
    if (sw == nullptr || !sw->visible || sw->minimized || sw->morphed_widget ||
        m_OverviewActive || !sw_ws || *sw_ws != m_Workspaces.active_id()) {
      m_SnapMenu = {};
    } else if (!m_SnapMenu.open) {
      m_SnapMenu.rest += dt_sec;
      active = true;
      if (m_SnapMenu.rest >= kSnapMenuDelay) {
        const float w = kSnapCellW * static_cast<float>(kSnapMenuCount) + 8.0f;
        const auto &b = m_SnapMenu.button;
        m_SnapMenu.open = true;
        m_SnapMenu.rect = raster::RectF{
            std::clamp(b.x - 8.0f, m_Workarea.x + 4.0f,
                       std::max(m_Workarea.x + 4.0f,
                                m_Workarea.x + m_Workarea.width - w - 4.0f)),
            b.y + b.height, w, kSnapMenuH};
      }
    }
  }

  // 1) Workspace slide & drag-at-edge workspace portal
  if (m_Workspaces.step_slide(dt_sec)) {
    active = true;
  }
  if (m_Scene.is_dragging()) {
    const int step =
        m_Workspaces.update_drag_edge_portal(m_LastPointerX, m_Workarea, dt_sec);
    if (step != 0) {
      const auto shown = shown_workspaces(); // no wrapping round at the ends
      const auto next =
          std::find(shown.begin(), shown.end(), m_Workspaces.active_id()) -
          shown.begin() + step;
      if (next >= 0 && next < static_cast<std::ptrdiff_t>(shown.size()) &&
          switch_workspace(shown[static_cast<std::size_t>(next)])) {
        m_PendingShellHooks.push_back(ShellHookEvent{
            ShellHookKind::WorkspaceSwitched, m_Workspaces.active_id(),
            m_Workspaces.active_id()});
      }
      active = true;
    }
  }

  // 2) Per-window spring animations + focus elevation + inactive dimming
  std::vector<raster::SurfaceId> finished_closing;
  for (auto &[id, vis] : m_Visuals) {
    if (!vis.closing && !vis.lifted) {
      if (const auto *w = m_Scene.find_window(id)) {
        vis.elevation.set_target(w->focused ? 18.0f : 6.0f);
        // Inactive windows recede by shadow, never by transparency: text of the
        // window behind must not show through.
        vis.opacity.set_target(1.0f);
      }
    }
    if (vis.step(dt_sec)) {
      active = true;
    }
    if (vis.closing && vis.opacity.settled()) {
      finished_closing.push_back(id);
    }
  }

  for (const auto id : finished_closing) {
    unmanage_window(id);
    m_Scene.destroy_window(id);
    m_PendingShellHooks.push_back(ShellHookEvent{ShellHookKind::WindowClosed, id});
  }

  for (auto &[id, q] : m_CloseQuestions) {
    if (q.no_answer) continue;
    q.waited += std::max(0.0f, dt_sec);
    q.no_answer = q.waited >= kAnswerTimeout;
    active = true;
  }
  note_focus();

  if (m_WorkareaShown.step(dt_sec)) {
    active = true;
  }

  // 3) Snap preview fade
  if (m_SnapPreviewAlpha.step(dt_sec)) {
    active = true;
  }

  // 4) Drag ghost tilt decay & opacity
  if (m_DragGhost.active) {
    // Relax tilt back towards 0 when cursor slows down
    m_DragGhost.tilt_rad.set_target(m_DragGhost.tilt_rad.target * 0.85f);
  }
  if (m_DragGhost.tilt_rad.step(dt_sec)) {
    active = true;
  }
  if (m_DragGhost.opacity.step(dt_sec)) {
    active = true;
  }

  // 5) Drop confirmation pulse rings
  for (auto &p : m_DropPulses) {
    p.elapsed += std::max(0.0f, dt_sec);
    if (!p.finished()) {
      active = true;
    }
  }
  m_DropPulses.erase(
      std::remove_if(m_DropPulses.begin(), m_DropPulses.end(),
                     [](const DropPulseEffect &p) { return p.finished(); }),
      m_DropPulses.end());

  m_Animating = active;
  return active;
}

void WindowManager::render_frame(raster::ICanvas2D &canvas) {
  follow_screen_size();
  const raster::RectF area = m_WorkareaShown.current();
  if (m_PanelWidth && m_ScreenW > 0.0f) {
    m_PanelWidth(m_ScreenW - area.width);
  }

  // 1) Render stationary Desktop surfaces first
  for (const auto id : m_Scene.z_order()) {
    const auto *w = m_Scene.find_window(id);
    if (w != nullptr && w->role == protocol::SurfaceRole::Desktop) {
      m_Scene.paint_window(id, canvas);
    }
  }

  // 1b) Render Spatial Board Widgets (SurfaceRole::Widget pinned to the active board)
  //     below regular Toplevel windows so they sit cleanly on the desktop canvas.
  //     Next to a column the desktop is a plain rectangle.
  const float inner_r = beside_column()
                            ? 0.0f
                            : static_cast<float>(
                                  m_Scene.window_theme().tokens.inner_corner_radius);
  const raster::Radii workarea_radii{0.0f, inner_r, 0.0f, 0.0f};
  canvas.save();
  if (!area.empty()) {
    canvas.clip_rect(area, workarea_radii);
  }
  for (const auto id : m_Scene.z_order()) {
    const auto *w = m_Scene.find_window(id);
    if (w == nullptr || !w->visible || w->morphed_widget ||
        w->role != protocol::SurfaceRole::Widget) {
      continue;
    }
    float ws_dx = 0.0f;
    if (const auto ws_id = m_Workspaces.workspace_of(id)) {
      if (!m_Workspaces.is_workspace_visible(*ws_id)) {
        continue;
      }
      ws_dx = m_Workspaces.workspace_offset_x(*ws_id, m_Workarea.width);
    }
    const raster::RectF br{w->geometry.x + ws_dx, w->geometry.y,
                           w->geometry.width, w->geometry.height};
    raster::BoxShadow sh;
    sh.box = br;
    sh.radius = raster::Radii{12, 12, 12, 12};
    sh.offset_y = 3.0f;
    sh.blur = 12.0f;
    sh.color = raster::Color{0, 0, 0, 75};
    canvas.draw_box_shadow(sh);
    canvas.save();
    canvas.concat_transform(raster::Transform2D{1, 0, 0, 1, ws_dx, 0});
    canvas.clip_rect(w->geometry, raster::Radii{12, 12, 12, 12});
    m_Scene.paint_window(id, canvas);
    canvas.restore();
  }
  canvas.restore();

  // 2) Magnetic Snap Preview glow (rendered behind the dragged window)
  if (m_SnapPreviewAlpha.value > 0.01f && !m_SnapPreviewRect.empty()) {
    const auto alpha =
        static_cast<std::uint8_t>(std::clamp(m_SnapPreviewAlpha.value, 0.0f, 1.0f) * 60.0f);
    const auto border_a =
        static_cast<std::uint8_t>(std::clamp(m_SnapPreviewAlpha.value, 0.0f, 1.0f) * 210.0f);
    canvas.fill_rect(m_SnapPreviewRect, raster::Radii{10, 10, 10, 10},
                     raster::Color{56, 189, 248, alpha});
    raster::Borders b;
    b.top = raster::BorderEdge{2.0f, raster::BorderStyle::Solid,
                               raster::Color{56, 189, 248, border_a}};
    b.right = b.top;
    b.bottom = b.top;
    b.left = b.top;
    b.radius = raster::Radii{10, 10, 10, 10};
    canvas.draw_borders(m_SnapPreviewRect, b);
  }

  // 3) Render visible workspace windows clipped to workarea (with concave inner corner)
  //    so floating and maximized windows never bleed over the monolithic `┐`-panel.
  canvas.save();
  if (!area.empty()) {
    canvas.clip_rect(area, workarea_radii);
  }
  for (const auto id : m_Scene.z_order()) {
    const auto *w = m_Scene.find_window(id);
    if (w == nullptr || !w->visible || w->morphed_widget ||
        w->role == protocol::SurfaceRole::Desktop ||
        w->role == protocol::SurfaceRole::Widget) {
      continue;
    }

    float ws_dx = 0.0f;
    if (const auto ws_id = m_Workspaces.workspace_of(id)) {
      if (!m_Workspaces.is_workspace_visible(*ws_id)) {
        continue;
      }
      ws_dx = m_Workspaces.workspace_offset_x(*ws_id, m_Workarea.width);
    }

    raster::RectF vrect = w->geometry;
    float opacity = 1.0f;
    float scale = 1.0f;
    float elevation = 10.0f;
    if (auto it = m_Visuals.find(id); it != m_Visuals.end()) {
      vrect = it->second.rect.current();
      opacity = std::clamp(it->second.opacity.value, 0.0f, 1.0f);
      scale = std::max(0.05f, it->second.scale.value);
      elevation = std::max(0.0f, it->second.elevation.value);
    }

    if (opacity <= 0.005f || w->geometry.empty()) {
      continue;
    }

    const float sx = (vrect.width / std::max(1.0f, w->geometry.width)) * scale;
    const float sy = (vrect.height / std::max(1.0f, w->geometry.height)) * scale;
    const float cx = vrect.x + vrect.width * 0.5f + ws_dx;
    const float cy = vrect.y + vrect.height * 0.5f;
    const float orig_cx = w->geometry.x + w->geometry.width * 0.5f;
    const float orig_cy = w->geometry.y + w->geometry.height * 0.5f;

    canvas.save();
    canvas.multiply_opacity(opacity);

    // Dynamic elevation drop shadow behind window
    if (elevation > 0.5f && !w->maximized) {
      raster::BoxShadow sh;
      sh.box = raster::RectF{cx - (w->geometry.width * sx) * 0.5f,
                             cy - (w->geometry.height * sy) * 0.5f,
                             w->geometry.width * sx, w->geometry.height * sy};
      sh.radius = raster::Radii{10, 10, 10, 10};
      sh.offset_y = elevation * 0.4f;
      sh.blur = elevation * 1.5f;
      sh.color = raster::Color{0, 0, 0, static_cast<std::uint8_t>(110 * opacity)};
      canvas.draw_box_shadow(sh);
    }

    // Center-pivoted scale + workspace slide transform
    const float tx = cx - orig_cx * sx, ty = cy - orig_cy * sy;
    canvas.concat_transform(raster::Transform2D{sx, 0.0f, 0.0f, sy, tx, ty});
    const raster::RectF screen = m_Scene.shared_resources().glass().screen();
    m_Scene.paint_window(id, canvas,
                         raster::RectF{-tx / sx, -ty / sy, screen.width / sx,
                                       screen.height / sy});
    canvas.restore();
  }
  canvas.restore(); // end workarea clip

  // 3a) Concave `┐`-panel inner corner mask & directional light-falloff rim.
  //     Drawn over workspace windows so maximized/floating windows sit cleanly
  //     behind the rounded inner curve even under rectangular scissor clipping.
  const raster::Glass &glass = m_Scene.shared_resources().glass();
  const bool concave = !area.empty() && !beside_column();
  if (concave && glass.active()) {
    const float r = std::min({inner_r, area.width * 0.5f, area.height * 0.5f});
    glass.inverted_corner(canvas,
                          raster::RectF{area.x + area.width - r, area.y, r, r},
                          raster::Corner::TopRight, raster::GlassTint::Shell);
  } else if (concave) {
    const auto st =
        raster::ShellStyle::from_tokens(m_Scene.window_theme().tokens);
    const float r = std::min(
        {inner_r, area.width * 0.5f, area.height * 0.5f});
    if (r > 0.0f) {
      canvas.fill_inverted_corner(
          raster::RectF{area.x + area.width - r, area.y, r,
                        r},
          raster::Corner::TopRight, st.shell_bg);
    }
    canvas.save();
    canvas.clip_rect(area);
    const raster::RectF rim_rect{area.x - 1.0f, area.y,
                                 area.width + 1.0f,
                                 area.height + 1.0f};
    auto mix_col = [](raster::Color a, raster::Color b, float t) {
      auto m = [t](std::uint8_t x, std::uint8_t y) {
        return static_cast<std::uint8_t>(x + (y - x) * t);
      };
      return raster::Color{m(a.r, b.r), m(a.g, b.g), m(a.b, b.b), m(a.a, b.a)};
    };
    raster::Color bot = st.border;
    bot.a = static_cast<std::uint8_t>(255.0f * 0.28f);
    raster::LinearGradient rim_grad;
    rim_grad.x0 = rim_rect.x;
    rim_grad.y0 = rim_rect.y;
    rim_grad.x1 = rim_rect.x;
    rim_grad.y1 = rim_rect.y + rim_rect.height;
    rim_grad.stops = {{0.0f, mix_col(st.border, st.fg, 0.42f)}, {1.0f, bot}};
    canvas.draw_gradient_border(rim_rect, raster::Radii{0.0f, r, 0.0f, 0.0f},
                                1.0f, rim_grad);
    canvas.restore();
  }

  // 3b) Render live morphed widgets directly inside their right `┐`-panel slots
  for (const auto id : m_Scene.z_order()) {
    const auto *w = m_Scene.find_window(id);
    if (w == nullptr || !w->visible || !w->morphed_widget ||
        w->role == protocol::SurfaceRole::Desktop) {
      continue;
    }
    canvas.save();
    canvas.concat_transform(raster::Transform2D{ // rides on the sliding panel
        1, 0, 0, 1,
        m_Workarea.x > 0.5f ? area.x - m_Workarea.x
                            : area.x + area.width - m_Workarea.x - m_Workarea.width,
        0});
    canvas.clip_rect(w->geometry, raster::Radii{8.0f, 8.0f, 8.0f, 8.0f});
    m_Scene.paint_window(id, canvas);
    canvas.restore();
  }

  // 4) Genera Spotlight / Highlight overlay
  if (const auto &hl = m_Scene.current_highlight();
      hl.has_value() && !hl->screen_rect.empty()) {
    if (!hl->is_drop_target) {
      // Subtle spotlight scrim when in Genera pick mode
      canvas.fill_rect(m_Workarea, {}, raster::Color{2, 6, 23, 55});
    }
    const raster::Color accent = hl->is_drop_target
                                     ? raster::Color{34, 197, 94, 255}
                                     : raster::Color{56, 189, 248, 255};
    canvas.fill_rect(hl->screen_rect, raster::Radii{6, 6, 6, 6},
                     raster::Color{accent.r, accent.g, accent.b, 48});
    raster::Borders b;
    b.top = raster::BorderEdge{2.0f, raster::BorderStyle::Solid, accent};
    b.right = b.top;
    b.bottom = b.top;
    b.left = b.top;
    b.radius = raster::Radii{6, 6, 6, 6};
    canvas.draw_borders(hl->screen_rect, b);
  }

  // 5) Tactile tilted Live Drag Ghost pill
  if (m_DragGhost.opacity.value > 0.02f) {
    const float gx = m_DragGhost.x + 14.0f;
    const float gy = m_DragGhost.y + 14.0f;
    const float c = std::cos(m_DragGhost.tilt_rad.value);
    const float s = std::sin(m_DragGhost.tilt_rad.value);

    canvas.save();
    canvas.multiply_opacity(std::clamp(m_DragGhost.opacity.value, 0.0f, 1.0f));
    canvas.concat_transform(raster::Transform2D{c, s, -s, c, gx, gy});

    const raster::RectF pill{0.0f, 0.0f, 150.0f, 32.0f};
    raster::BoxShadow gsh;
    gsh.box = pill;
    gsh.radius = raster::Radii{8, 8, 8, 8};
    gsh.offset_y = 6.0f;
    gsh.blur = 14.0f;
    gsh.color = raster::Color{0, 0, 0, 140};
    canvas.draw_box_shadow(gsh);

    canvas.fill_rect(pill, raster::Radii{8, 8, 8, 8},
                     raster::Color{30, 41, 59, 235});
    raster::Borders pb;
    pb.top = raster::BorderEdge{1.5f, raster::BorderStyle::Solid,
                                raster::Color{56, 189, 248, 255}};
    pb.right = pb.top;
    pb.bottom = pb.top;
    pb.left = pb.top;
    pb.radius = raster::Radii{8, 8, 8, 8};
    canvas.draw_borders(pill, pb);

    raster::TextDrawParams tp;
    tp.font_size = 12.0f;
    tp.bounds = raster::RectF{10.0f, 6.0f, 130.0f, 20.0f};
    tp.baseline_y = 20.0f;
    tp.color = raster::Color{248, 250, 252, 255};
    tp.text = m_DragGhost.label;
    canvas.draw_text(tp);
    canvas.restore();
  }

  // 6) Expanding green Drop Confirmation Pulse rings
  for (const auto &pulse : m_DropPulses) {
    const float t = pulse.progress();
    const float expand = t * 18.0f;
    const auto alpha =
        static_cast<std::uint8_t>(std::max(0.0f, (1.0f - t) * 220.0f));
    const raster::RectF r{pulse.target_rect.x - expand,
                          pulse.target_rect.y - expand,
                          pulse.target_rect.width + expand * 2.0f,
                          pulse.target_rect.height + expand * 2.0f};
    raster::Borders b;
    b.top = raster::BorderEdge{
        2.5f * (1.0f - t * 0.5f), raster::BorderStyle::Solid,
        raster::Color{pulse.color.r, pulse.color.g, pulse.color.b, alpha}};
    b.right = b.top;
    b.bottom = b.top;
    b.left = b.top;
    b.radius = raster::Radii{10.0f + expand * 0.5f, 10.0f + expand * 0.5f,
                             10.0f + expand * 0.5f, 10.0f + expand * 0.5f};
    canvas.draw_borders(r, b);
  }

  // 7) Genera-style Who-Line readout (bottom-right of workarea)
  if (const auto &who = m_Scene.who_line(); !who.empty() && !m_Workarea.empty()) {
    const float pw = std::min(m_Workarea.width - 24.0f,
                              std::max(140.0f, static_cast<float>(who.size()) * 6.4f + 22.0f));
    const float ph = 24.0f;
    const raster::RectF wr{m_Workarea.x + m_Workarea.width - pw - 10.0f,
                           m_Workarea.y + m_Workarea.height - ph - 9.0f, pw, ph};
    const raster::Radii wrad{6.0f, 6.0f, 6.0f, 6.0f};
    canvas.fill_rect(wr, wrad, raster::Color{18, 22, 30, 215});
    raster::Borders wb;
    for (raster::BorderEdge *e : {&wb.top, &wb.right, &wb.bottom, &wb.left}) {
      e->width = 1.0f;
      e->style = raster::BorderStyle::Solid;
      e->color = raster::Color{120, 140, 170, 90};
    }
    wb.radius = wrad;
    canvas.draw_borders(wr, wb);
    raster::TextDrawParams tp;
    tp.font_size = 10.5f;
    tp.color = raster::Color{236, 239, 244, 240};
    tp.text = who;
    tp.bounds = raster::RectF{wr.x + 10.0f, wr.y + 4.0f, pw - 20.0f, 16.0f};
    tp.baseline_y = wr.y + 16.0f;
    canvas.draw_text(tp);
  }

  render_snap_menu(canvas);
  render_no_answer_cards(canvas);

  // 7a) Shift-drag grouping target
  render_group_drop_target(canvas);

  // 7b) Workspace Overview Miniatures Strip
  if (m_OverviewActive) {
    render_overview_strip(canvas);
    render_overview_drag_ghost(canvas);
  }

  // 8) Native Live-Object RMB context menu (always topmost)
  raster::RectF menu_bounds = m_Workarea;
  for (const auto sid : m_Scene.z_order()) {
    if (const auto *dw = m_Scene.find_window(sid);
        dw != nullptr && dw->role == protocol::SurfaceRole::Desktop &&
        !dw->geometry.empty()) {
      menu_bounds = dw->geometry;
      break;
    }
  }
  m_Scene.paint_context_menu(canvas, menu_bounds);

  // 9) Visual Alt+Tab window switcher HUD
  if (m_SwitcherActive && !m_SwitcherOrder.empty()) {
    render_switcher_hud(canvas);
  }

  // 10) Topmost session shell overlay (Ctrl+K launcher, Night Light & Brightness filter)
  if (m_TopmostOverlay) {
    m_TopmostOverlay(canvas);
  }
}

void WindowManager::render_overview_strip(raster::ICanvas2D &canvas) {
  const auto cards = overview_cards();
  if (cards.empty()) {
    return;
  }
  const auto st =
      raster::ShellStyle::from_tokens(m_Scene.window_theme().tokens);
  const auto m = overview_strip_metrics(m_Workarea, m_Workspaces.all().size());
  const float sx = cards.front().card.x - m.pad;
  const float strip_w =
      cards.back().card.x + cards.back().card.width + m.pad - sx;
  const raster::RectF shelf{sx, m_Workarea.y + m.top, strip_w, m.strip_h()};
  const raster::Radii shelf_r{12.0f, 12.0f, 12.0f, 12.0f};
  auto border_all = [](raster::BorderEdge e, raster::Radii r) {
    raster::Borders b;
    b.top = e;
    b.right = e;
    b.bottom = e;
    b.left = e;
    b.radius = r;
    return b;
  };

  raster::BoxShadow sh;
  sh.box = shelf;
  sh.radius = shelf_r;
  sh.offset_y = 6.0f;
  sh.blur = 20.0f;
  sh.color = raster::Color{0, 0, 0, 120};
  canvas.draw_box_shadow(sh);
  raster::Color bg = st.shell_bg;
  bg.a = 236;
  fill_surface(canvas, m_Scene.shared_resources().glass(), shelf, shelf_r,
               raster::GlassTint::Pop, bg);
  canvas.draw_borders(
      shelf, border_all({1.0f, raster::BorderStyle::Solid, st.border}, shelf_r));

  raster::FontSpec fspec;
  fspec.family = m_Scene.fonts().default_family();
  fspec.size_px = 10.5f;
  fspec.weight = 700;
  const auto fid = m_Scene.fonts().resolve_font(fspec);
  const auto draw_fid = m_Scene.fonts().face_id(fid);
  m_Scene.fonts().release_font(fid);

  const auto drag_win = overview_drag_window();
  const auto drop_ws = overview_drop_target();
  const auto &all_ws = m_Workspaces.all();

  for (const auto &card : cards) {
    const Workspace *ws = nullptr;
    std::size_t index = 0;
    for (std::size_t i = 0; i < all_ws.size(); ++i) {
      if (all_ws[i].id == card.workspace) {
        ws = &all_ws[i];
        index = i;
        break;
      }
    }
    if (ws == nullptr) {
      continue;
    }
    const bool is_active = (card.workspace == m_Workspaces.active_id());
    const bool is_drop = drop_ws && *drop_ws == card.workspace;
    const raster::Color ws_acc =
        raster::parse_hex_color(ws->accent_color, st.accent);
    const raster::Radii cr_rad{7.0f, 7.0f, 7.0f, 7.0f};

    canvas.fill_rect(card.card, cr_rad, is_active ? st.card_bg : st.surface_low_bg);
    canvas.fill_rect(card.stage, raster::Radii{4, 4, 4, 4}, st.canvas_bg);

    // Live previews: each window painted by the scene, scaled into the stage.
    canvas.save();
    canvas.clip_rect(card.stage, raster::Radii{4, 4, 4, 4});
    for (const auto &item : card.windows) {
      const auto *w = m_Scene.find_window(item.id);
      if (w == nullptr) {
        continue;
      }
      const float s = item.rect.width / std::max(1.0f, w->geometry.width);
      canvas.save();
      if (drag_win && *drag_win == item.id) {
        canvas.multiply_opacity(0.35f);
      }
      canvas.concat_transform(raster::Transform2D{
          s, 0.0f, 0.0f, s, item.rect.x - w->geometry.x * s,
          item.rect.y - w->geometry.y * s});
      m_Scene.paint_window(item.id, canvas);
      canvas.restore();
      canvas.draw_borders(item.rect,
                          border_all({1.0f, raster::BorderStyle::Solid, st.border},
                                     raster::Radii{2, 2, 2, 2}));
    }
    canvas.restore();

    if (is_drop) {
      raster::Color tint = ws_acc;
      tint.a = 46;
      canvas.fill_rect(card.card, cr_rad, tint);
    }
    canvas.draw_borders(
        card.card,
        border_all({is_drop ? 2.5f : (is_active ? 1.8f : 1.0f),
                    raster::BorderStyle::Solid,
                    (is_active || is_drop) ? ws_acc : st.border},
                   cr_rad));

    // Label + window count at the bottom of the card
    canvas.fill_rect(raster::RectF{card.card.x + 7.0f,
                                   card.card.y + card.card.height - 13.0f, 5.0f, 5.0f},
                     raster::Radii{2.5f, 2.5f, 2.5f, 2.5f}, ws_acc);
    const std::string label =
        (ws->name.empty() ? ("WS " + std::to_string(index + 1)) : ws->name) +
        " (" + std::to_string(card.window_count) + ")";
    raster::TextDrawParams tp;
    tp.font_id = draw_fid != 0 ? draw_fid : fid;
    tp.font_size = 10.5f;
    tp.color = (is_active || is_drop) ? st.fg : st.muted_fg;
    tp.text = label;
    tp.bounds = raster::RectF{card.card.x + 15.0f,
                              card.card.y + card.card.height - 18.0f,
                              card.card.width - 21.0f, 14.0f};
    tp.baseline_y = card.card.y + card.card.height - 7.0f;
    canvas.draw_text(tp);
  }
}

void WindowManager::render_overview_drag_ghost(raster::ICanvas2D &canvas) {
  const auto wid = overview_drag_window();
  if (!wid) {
    return;
  }
  const auto *w = m_Scene.find_window(*wid);
  if (w == nullptr || w->geometry.empty()) {
    return;
  }
  // Small live copy of the window centred on the pointer.
  const float s = std::min({220.0f / w->geometry.width,
                            150.0f / w->geometry.height, 0.35f});
  const raster::RectF gr{m_LastPointerX - w->geometry.width * s * 0.5f,
                         m_LastPointerY - w->geometry.height * s * 0.5f,
                         w->geometry.width * s, w->geometry.height * s};
  raster::BoxShadow sh;
  sh.box = gr;
  sh.radius = raster::Radii{6, 6, 6, 6};
  sh.offset_y = 8.0f;
  sh.blur = 22.0f;
  sh.color = raster::Color{0, 0, 0, 140};
  canvas.draw_box_shadow(sh);
  canvas.save();
  canvas.multiply_opacity(0.92f);
  canvas.concat_transform(raster::Transform2D{
      s, 0.0f, 0.0f, s, gr.x - w->geometry.x * s, gr.y - w->geometry.y * s});
  m_Scene.paint_window(*wid, canvas);
  canvas.restore();
}

namespace {

/// The switcher: one row of cards, scrolled so that the highlighted one shows.
struct SwitcherLayout {
  static constexpr float kCardW = 152.0f, kCardH = 84.0f, kGap = 12.0f, kPad = 16.0f;
  raster::RectF hud;
  std::size_t first = 0, shown = 0;

  SwitcherLayout(raster::RectF area, std::size_t n, std::size_t selected) {
    const float room = std::max(kCardW, area.width - 48.0f - 2.0f * kPad);
    const auto fit = static_cast<std::size_t>((room + kGap) / (kCardW + kGap));
    shown = std::min(n, std::max<std::size_t>(1, fit));
    first = selected < shown ? 0 : selected - shown + 1;
    const float w = 2.0f * kPad - kGap + static_cast<float>(shown) * (kCardW + kGap);
    const float h = 2.0f * kPad + kCardH;
    hud = raster::RectF{area.x + (area.width - w) * 0.5f,
                        area.y + (area.height - h) * 0.5f, w, h};
  }
  [[nodiscard]] raster::RectF card(std::size_t i) const {
    if (i < first || i >= first + shown) return {};
    return raster::RectF{
        hud.x + kPad + static_cast<float>(i - first) * (kCardW + kGap),
        hud.y + kPad, kCardW, kCardH};
  }
};

} // namespace

raster::RectF WindowManager::switcher_card(std::size_t i) const {
  if (!m_SwitcherActive || i >= m_SwitcherOrder.size()) return {};
  return SwitcherLayout(m_Workarea, m_SwitcherOrder.size(), m_SwitcherIndex).card(i);
}

void WindowManager::open_switcher() {
  note_focus();
  m_SwitcherOrder.clear();
  m_SwitcherIndex = 0;
  const auto *ws = m_Workspaces.active();
  if (ws == nullptr) {
    return;
  }
  // One entry per task group: hidden tabs are reached through their group's
  // visible tab (Alt+` cycles inside a group).
  for (const auto wid : ws->windows) {
    const auto vit = m_Visuals.find(wid);
    if (const auto *w = m_Scene.find_window(wid);
        w && !w->morphed_widget && !w->grouped_hidden &&
        w->role == protocol::SurfaceRole::Toplevel &&
        (vit == m_Visuals.end() || !vit->second.closing)) {
      m_SwitcherOrder.push_back(wid);
    }
  }
  auto rank = [&](raster::SurfaceId id) { // a group is as recent as its last used tab
    auto members = group_members_of(id);
    if (members.empty()) members.push_back(id);
    return std::find_first_of(m_FocusOrder.begin(), m_FocusOrder.end(),
                              members.begin(), members.end()) -
           m_FocusOrder.begin();
  };
  std::stable_sort(m_SwitcherOrder.begin(), m_SwitcherOrder.end(),
                   [&](auto a, auto b) { return rank(a) < rank(b); });
  m_SwitcherActive = !m_SwitcherOrder.empty();
}

void WindowManager::close_switcher(bool pick) {
  const auto id = pick ? switcher_selection() : raster::SurfaceId{0};
  m_SwitcherActive = false;
  m_SwitcherOrder.clear();
  m_SwitcherIndex = 0;
  m_Animating = true;
  if (id != 0) {
    restore_window(id);
    note_focus();
  }
}

bool WindowManager::handle_switcher_pointer(const input::InputEvent &event) {
  if (!m_SwitcherActive) {
    return false;
  }
  const bool moved = std::holds_alternative<input::PointerMoveEvent>(event);
  const auto *pb = std::get_if<input::PointerButtonEvent>(&event);
  const bool pressed = pb != nullptr && pb->action == input::ButtonAction::Pressed;
  if (!moved && !pressed) {
    return false;
  }
  for (std::size_t i = 0; i < m_SwitcherOrder.size(); ++i) {
    if (!inside(switcher_card(i), m_LastPointerX, m_LastPointerY)) continue;
    m_SwitcherIndex = i;
    m_Animating = true;
    m_SwallowRelease = pressed;
    if (pressed) close_switcher(/*pick=*/true);
    return true;
  }
  if (pressed) { // a click past the cards is for the window under it
    close_switcher(/*pick=*/false);
  }
  return false;
}

void WindowManager::render_switcher_hud(raster::ICanvas2D &canvas) {
  const auto st =
      raster::ShellStyle::from_tokens(m_Scene.window_theme().tokens);
  const std::size_t n = m_SwitcherOrder.size();
  const SwitcherLayout layout(m_Workarea, n, m_SwitcherIndex);
  const raster::RectF &hud = layout.hud;
  const raster::Radii hud_r{18.0f, 18.0f, 18.0f, 18.0f};

  raster::BoxShadow sh;
  sh.box = hud;
  sh.radius = hud_r;
  sh.offset_y = 10.0f;
  sh.blur = 28.0f;
  sh.color = raster::Color{0, 0, 0, 150};
  canvas.draw_box_shadow(sh);

  raster::Color bg = st.shell_bg;
  bg.a = 242;
  fill_surface(canvas, m_Scene.shared_resources().glass(), hud, hud_r,
               raster::GlassTint::Pop, bg);
  raster::Borders hb;
  hb.top = raster::BorderEdge{1.5f, raster::BorderStyle::Solid, st.border};
  hb.right = hb.top;
  hb.bottom = hb.top;
  hb.left = hb.top;
  hb.radius = hud_r;
  canvas.draw_borders(hud, hb);

  raster::FontSpec fspec;
  fspec.family = m_Scene.fonts().default_family();
  fspec.size_px = 12.0f;
  fspec.weight = 700;
  const auto fid = m_Scene.fonts().resolve_font(fspec);
  const auto draw_fid = m_Scene.fonts().face_id(fid);
  m_Scene.fonts().release_font(fid);
  const float wr = static_cast<float>(m_Scene.window_theme().tokens.window_radius);

  for (std::size_t i = layout.first; i < layout.first + layout.shown; ++i) {
    const auto wid = m_SwitcherOrder[i];
    const auto *w = m_Scene.find_window(wid);
    const bool selected = (i == m_SwitcherIndex);
    const raster::RectF cr = layout.card(i);
    const raster::Radii card_r{wr, wr, wr, wr};

    canvas.fill_rect(cr, card_r, selected ? st.card_bg : st.surface_low_bg);

    // Compact Neo-Haiku top accent strip (focused highlight)
    const auto &ac =
        m_Scene.window_theme().tokens.colors_for_app(w ? w->app_id : "");
    const raster::Color strip =
        raster::parse_hex_color(ac.primary_bg, st.accent);
    canvas.fill_rect(raster::RectF{cr.x, cr.y, cr.width, selected ? 6.0f : 3.0f},
                     raster::Radii{wr, wr, 0.0f, 0.0f},
                     selected ? strip : st.border);

    raster::Borders cb;
    cb.top = raster::BorderEdge{1.0f,
                                raster::BorderStyle::Solid,
                                selected ? strip : st.border};
    cb.right = cb.top;
    cb.bottom = cb.top;
    cb.left = cb.top;
    cb.radius = card_r;
    canvas.draw_borders(cr, cb);

    raster::TextDrawParams tp;
    tp.font_id = draw_fid != 0 ? draw_fid : fid;
    tp.font_size = 12.0f;
    tp.color = selected ? st.fg : st.muted_fg;
    tp.text = (w && !w->title.empty()) ? w->title
                                       : ("Window #" + std::to_string(wid));
    if (const auto tabs = group_members_of(wid).size(); tabs > 1) {
      tp.text += "  ·  " + std::to_string(tabs) + " tabs";
    }
    tp.bounds = raster::RectF{cr.x + 10.0f, cr.y + 24.0f, cr.width - 20.0f, 20.0f};
    tp.baseline_y = cr.y + 38.0f;
    canvas.draw_text(tp);

    if (w != nullptr && w->minimized) {
      raster::TextDrawParams mp;
      mp.font_id = draw_fid != 0 ? draw_fid : fid;
      mp.font_size = 10.0f;
      mp.color = st.muted_fg;
      mp.text = "Minimized";
      mp.bounds = raster::RectF{cr.x + 10.0f, cr.y + 52.0f, cr.width - 20.0f, 16.0f};
      mp.baseline_y = cr.y + 64.0f;
      canvas.draw_text(mp);
    }
  }
}

void WindowManager::draw_label(raster::ICanvas2D &canvas, raster::RectF r,
                               std::string text, float size, int weight,
                               raster::Color color, bool centered) {
  auto &fonts = m_Scene.fonts();
  raster::FontSpec spec;
  spec.family = fonts.default_family();
  spec.size_px = size;
  spec.weight = weight;
  const auto fid = fonts.resolve_font(spec);
  const auto face = fonts.face_id(fid);
  raster::TextDrawParams tp;
  tp.font_id = face != 0 ? face : fid;
  tp.font_size = size;
  tp.color = color;
  tp.bounds = r;
  if (centered) {
    const float w = fonts.measure_text(fid, text);
    tp.bounds.x += std::max(0.0f, (r.width - w) * 0.5f);
  }
  tp.baseline_y = r.y + r.height * 0.5f + size * 0.35f;
  tp.text = std::move(text);
  fonts.release_font(fid);
  canvas.draw_text(tp);
}

std::optional<WindowManager::NoAnswerCard>
WindowManager::no_answer_card(raster::SurfaceId id) const {
  const auto q = m_CloseQuestions.find(id);
  const auto *w = m_Scene.find_window(id);
  if (q == m_CloseQuestions.end() || !q->second.no_answer || w == nullptr ||
      !w->visible || w->minimized || w->grouped_hidden || m_OverviewActive ||
      m_Workspaces.workspace_of(id) != std::optional{m_Workspaces.active_id()}) {
    return std::nullopt;
  }
  constexpr float kW = 320.0f, kH = 108.0f, kButtonW = 116.0f, kButtonH = 32.0f;
  const raster::RectF &g = w->geometry;
  const raster::RectF &a = m_Workarea;
  NoAnswerCard c;
  c.rect = raster::RectF{
      std::clamp(g.x + (g.width - kW) * 0.5f, a.x, std::max(a.x, a.x + a.width - kW)),
      std::clamp(g.y + (g.height - kH) * 0.5f, a.y, std::max(a.y, a.y + a.height - kH)),
      kW, kH};
  const float by = c.rect.y + kH - kButtonH - 14.0f;
  c.close = raster::RectF{c.rect.x + kW - kButtonW - 16.0f, by, kButtonW, kButtonH};
  c.wait = raster::RectF{c.close.x - 88.0f, by, 80.0f, kButtonH};
  return c;
}

bool WindowManager::handle_no_answer_card(const input::InputEvent &event) {
  const auto *pb = std::get_if<input::PointerButtonEvent>(&event);
  const bool pressed = pb != nullptr && pb->action == input::ButtonAction::Pressed;
  if (!pressed && !std::holds_alternative<input::PointerMoveEvent>(event)) {
    return false;
  }
  for (const auto &[id, q] : m_CloseQuestions) {
    const auto card = no_answer_card(id);
    if (!card || !inside(card->rect, m_LastPointerX, m_LastPointerY)) continue;
    if (pressed) {
      m_SwallowRelease = true;
      const auto window = id; // the question goes away below
      if (inside(card->close, m_LastPointerX, m_LastPointerY)) {
        m_AbandonedWindows.push_back(window);
        close_window_now(window);
      } else if (inside(card->wait, m_LastPointerX, m_LastPointerY)) {
        app_answered(window);
      }
    }
    m_Animating = true;
    return true;
  }
  return false;
}

void WindowManager::render_no_answer_cards(raster::ICanvas2D &canvas) {
  if (m_CloseQuestions.empty()) {
    return;
  }
  const auto st = raster::ShellStyle::from_tokens(m_Scene.window_theme().tokens);
  for (const auto &[id, q] : m_CloseQuestions) {
    const auto card = no_answer_card(id);
    if (!card) continue;
    const auto *w = m_Scene.find_window(id);
    const raster::RectF &r = card->rect;
    const raster::Radii rad{10, 10, 10, 10}, brad{6, 6, 6, 6};
    canvas.draw_box_shadow(
        raster::BoxShadow{r, rad, 0, 8, 28, 0, raster::Color{0, 0, 0, 120}, false});
    fill_surface(canvas, m_Scene.shared_resources().glass(), r, rad,
                 raster::GlassTint::Pop, st.card_bg);
    raster::Borders b;
    b.top = b.right = b.bottom = b.left =
        raster::BorderEdge{1.0f, raster::BorderStyle::Solid, st.border};
    b.radius = rad;
    canvas.draw_borders(r, b);
    const std::string name = w->title.empty() ? "This app" : w->title;
    draw_label(canvas, raster::RectF{r.x + 18.0f, r.y + 12.0f, r.width - 36.0f, 20.0f},
               name, 14.0f, 500, st.fg, false);
    draw_label(canvas, raster::RectF{r.x + 18.0f, r.y + 32.0f, r.width - 36.0f, 20.0f},
               "is not responding", 13.0f, 400, st.muted_fg, false);
    const bool on_wait = inside(card->wait, m_LastPointerX, m_LastPointerY);
    const bool on_close = inside(card->close, m_LastPointerX, m_LastPointerY);
    raster::Color hover = st.fg;
    hover.a = on_wait ? 36 : 18;
    canvas.fill_rect(card->wait, brad, hover);
    draw_label(canvas, card->wait, "Wait", 13.0f, 500, st.fg, true);
    raster::Color red = st.close_bg;
    if (!on_close) red.a = 225;
    canvas.fill_rect(card->close, brad, red);
    draw_label(canvas, card->close, "Close anyway", 13.0f, 500, st.close_fg, true);
  }
}

const WindowVisualState *
WindowManager::visual_state(raster::SurfaceId id) const noexcept {
  auto it = m_Visuals.find(id);
  return it != m_Visuals.end() ? &it->second : nullptr;
}

void WindowManager::set_grouping_policy(
    std::unique_ptr<IWindowGroupingPolicy> policy) {
  m_GroupingPolicy = policy ? std::move(policy) : create_no_grouping_policy();
}

WindowManager::TabGroup *
WindowManager::find_tab_group(raster::SurfaceId id) noexcept {
  for (auto &g : m_TabGroups) {
    if (std::find(g.members.begin(), g.members.end(), id) != g.members.end()) {
      return &g;
    }
  }
  return nullptr;
}

const WindowManager::TabGroup *
WindowManager::find_tab_group(raster::SurfaceId id) const noexcept {
  for (const auto &g : m_TabGroups) {
    if (std::find(g.members.begin(), g.members.end(), id) != g.members.end()) {
      return &g;
    }
  }
  return nullptr;
}

void WindowManager::sync_group_chrome(const TabGroup &group) {
  std::vector<raster::WindowTabInfo> tabs;
  if (group.members.size() > 1) {
    tabs.reserve(group.members.size());
    for (const auto mid : group.members) {
      const auto *mw = m_Scene.find_window(mid);
      if (mw == nullptr) continue;
      raster::WindowTabInfo ti;
      ti.surface_id = mid;
      ti.title = mw->title.empty() ? ("Win #" + std::to_string(mid)) : mw->title;
      ti.app_id = mw->app_id;
      ti.active = (mid == group.active);
      ti.color_override = mw->color_override;
      tabs.push_back(std::move(ti));
    }
  }
  for (const auto mid : group.members) {
    m_Scene.set_window_tabs(mid, (mid == group.active) ? tabs
                                                       : std::vector<raster::WindowTabInfo>{});
  }
  m_PendingShellHooks.push_back(ShellHookEvent{
      ShellHookKind::TabGroupChanged, group.active, 0, group.members});
}

bool WindowManager::group_window_into(raster::SurfaceId incoming,
                                      raster::SurfaceId target, bool activate) {
  if (incoming == 0 || target == 0 || incoming == target) {
    return false;
  }
  auto *in_w = m_Scene.find_window(incoming);
  auto *tg_w = m_Scene.find_window(target);
  if (in_w == nullptr || tg_w == nullptr ||
      in_w->role != protocol::SurfaceRole::Toplevel ||
      tg_w->role != protocol::SurfaceRole::Toplevel) {
    return false;
  }
  remove_from_tab_group(incoming);

  TabGroup *grp = find_tab_group(target);
  if (grp == nullptr) {
    TabGroup ng;
    ng.members = {target};
    ng.active = target;
    m_TabGroups.push_back(std::move(ng));
    grp = &m_TabGroups.back();
  }
  grp->members.push_back(incoming);

  // Align workspace and geometry with the group's active anchor window.
  if (const auto tws = m_Workspaces.workspace_of(grp->active)) {
    const auto iws = m_Workspaces.workspace_of(incoming);
    if (!iws.has_value() || *iws != *tws) {
      m_Workspaces.move_window(incoming, *tws);
      // Keep the session's per-workspace window counts in step.
      m_PendingShellHooks.push_back(
          ShellHookEvent{ShellHookKind::WindowMovedWorkspace, incoming, *tws});
    }
  }
  const auto *anchor = m_Scene.find_window(grp->active);
  const raster::RectF shared_rect = anchor ? anchor->geometry : tg_w->geometry;
  const bool shared_max = anchor ? anchor->maximized : tg_w->maximized;
  const auto shared_dec = anchor ? anchor->decoration : tg_w->decoration;
  m_Scene.set_window_maximized(incoming, shared_max);
  m_Scene.set_window_decoration(incoming, shared_dec);
  m_Scene.set_window_geometry(incoming, shared_rect);
  m_SavedFloatingRects[incoming] = shared_rect;
  copy_placement(grp->active, incoming);

  if (activate) {
    if (auto *old_w = m_Scene.find_window(grp->active)) {
      old_w->visible = false;
      old_w->interactive = false;
      old_w->grouped_hidden = true;
    }
    grp->active = incoming;
    in_w->visible = true;
    in_w->interactive = true;
    in_w->grouped_hidden = false;
    m_Scene.raise_window(incoming);
    m_Scene.set_window_focused(incoming);
  } else {
    in_w->visible = false;
    in_w->interactive = false;
    in_w->grouped_hidden = true;
  }

  if (auto vit = m_Visuals.find(incoming); vit != m_Visuals.end()) {
    vit->second.rect.snap(shared_rect);
    vit->second.opacity.snap(1.0f);
    vit->second.scale.snap(1.0f);
  }
  sync_group_chrome(*grp);
  sync_workspace_interactivity();
  m_Animating = true;
  relayout_if_tiled(incoming);
  return true;
}

bool WindowManager::group_window_after(raster::SurfaceId id,
                                       raster::SurfaceId after) {
  if (id == after) {
    return false;
  }
  const TabGroup *joined = find_tab_group(after);
  if (joined == nullptr || joined != find_tab_group(id)) {
    for (const auto other : {id, after, joined != nullptr ? joined->active : after}) {
      if (const auto *w = m_Scene.find_window(other);
          w != nullptr && w->minimized && !w->grouped_hidden) {
        m_Scene.set_window_minimized(other, false);
      }
    }
    if (!group_window_into(id, after, /*activate=*/true)) {
      return false;
    }
  }
  TabGroup *grp = find_tab_group(after);
  std::erase(grp->members, id);
  grp->members.insert(
      std::next(std::find(grp->members.begin(), grp->members.end(), after)), id);
  sync_group_chrome(*grp);
  m_Animating = true;
  return true;
}

bool WindowManager::activate_tab(raster::SurfaceId id) {
  TabGroup *grp = find_tab_group(id);
  if (grp == nullptr) {
    return false;
  }
  auto *next_w = m_Scene.find_window(id);
  if (next_w == nullptr) {
    return false;
  }
  if (grp->active == id) {
    next_w->visible = true;
    next_w->interactive = true;
    next_w->grouped_hidden = false;
    m_Scene.raise_window(id);
    m_Scene.set_window_focused(id);
    sync_group_chrome(*grp);
    return true;
  }

  raster::RectF rect = next_w->geometry;
  bool is_max = next_w->maximized;
  auto dec = next_w->decoration;
  if (auto *old_w = m_Scene.find_window(grp->active)) {
    rect = old_w->geometry;
    is_max = old_w->maximized;
    dec = old_w->decoration;
    copy_placement(grp->active, id);
    old_w->visible = false;
    old_w->interactive = false;
    old_w->grouped_hidden = true;
  }

  grp->active = id;
  next_w->minimized = false;
  next_w->grouped_hidden = false;
  next_w->visible = true;
  next_w->interactive = true;
  m_Scene.set_window_maximized(id, is_max);
  m_Scene.set_window_decoration(id, dec);
  m_Scene.set_window_geometry(id, rect);
  if (auto vit = m_Visuals.find(id); vit != m_Visuals.end()) {
    vit->second.rect.snap(rect);
    vit->second.opacity.snap(1.0f);
    vit->second.scale.snap(1.0f);
  }
  m_Scene.raise_window(id);
  m_Scene.set_window_focused(id);
  sync_group_chrome(*grp);
  sync_workspace_interactivity();
  m_Animating = true;
  return true;
}

bool WindowManager::detach_tab(raster::SurfaceId id,
                               std::optional<std::pair<float, float>> at) {
  TabGroup *grp = find_tab_group(id);
  if (grp == nullptr || grp->members.size() <= 1) {
    return false;
  }
  auto *w = m_Scene.find_window(id);
  if (w == nullptr) {
    return false;
  }
  raster::RectF base_rect = w->geometry;
  if (const auto *act = m_Scene.find_window(grp->active)) {
    base_rect = act->geometry;
    if (act->maximized) { // the size it had before, not the whole screen
      base_rect = saved_floating_rect(act->id).value_or(base_rect);
    }
  }
  remove_from_tab_group(id);

  raster::RectF detached{base_rect.x + 32.0f, base_rect.y + 28.0f,
                         base_rect.width, base_rect.height};
  if (at.has_value()) { // under the pointer, held by its title bar
    detached.x = at->first - std::min(120.0f, detached.width * 0.5f);
    detached.y = at->second - 14.0f;
  }
  detached = clamp_to_workarea(detached, /*full_fit=*/true);
  w->grouped_hidden = false;
  w->minimized = false;
  w->visible = true;
  w->interactive = true;
  m_Scene.set_window_maximized(id, false);
  m_Scene.set_window_decoration(id, protocol::DecorationMode::Themed);
  m_Scene.set_window_geometry(id, detached);
  m_Scene.set_window_tabs(id, {});
  m_SavedFloatingRects[id] = detached;
  m_SnappedZones.erase(id);
  if (auto vit = m_Visuals.find(id); vit != m_Visuals.end()) {
    vit->second.rect.snap(detached);
    vit->second.opacity.snap(1.0f);
    vit->second.scale.snap(1.0f);
  }
  m_Scene.raise_window(id);
  m_Scene.set_window_focused(id);
  sync_workspace_interactivity();
  relayout_if_tiled(id);
  m_Animating = true;
  return true;
}

void WindowManager::remove_from_tab_group(raster::SurfaceId id) {
  for (auto git = m_TabGroups.begin(); git != m_TabGroups.end(); ++git) {
    auto mit = std::find(git->members.begin(), git->members.end(), id);
    if (mit == git->members.end()) continue;

    const std::size_t idx =
        static_cast<std::size_t>(mit - git->members.begin());
    const bool was_active = (git->active == id);
    raster::RectF old_rect;
    bool old_max = false;
    auto old_dec = protocol::DecorationMode::Themed;
    bool have_old = false;
    if (const auto *ow = m_Scene.find_window(id)) {
      old_rect = ow->geometry;
      old_max = ow->maximized;
      old_dec = ow->decoration;
      have_old = true;
    }

    git->members.erase(mit);
    m_PendingShellHooks.push_back(
        ShellHookEvent{ShellHookKind::TabGroupChanged, id, 0, {id}});
    if (auto *ow = m_Scene.find_window(id)) {
      ow->grouped_hidden = false;
      m_Scene.set_window_tabs(id, {});
    }

    if (git->members.empty()) {
      m_TabGroups.erase(git);
      return;
    }

    if (was_active) {
      const std::size_t next_idx = (idx > 0) ? (idx - 1) : 0;
      const auto next_id = git->members[next_idx];
      git->active = next_id;
      if (auto *nw = m_Scene.find_window(next_id)) {
        nw->grouped_hidden = false;
        nw->visible = true;
        nw->interactive = true;
        if (have_old) {
          m_Scene.set_window_maximized(next_id, old_max);
          m_Scene.set_window_decoration(next_id, old_dec);
          m_Scene.set_window_geometry(next_id, old_rect);
          copy_placement(id, next_id);
          if (auto vit = m_Visuals.find(next_id); vit != m_Visuals.end()) {
            vit->second.rect.snap(old_rect);
            vit->second.opacity.snap(1.0f);
            vit->second.scale.snap(1.0f);
          }
        }
        m_Scene.raise_window(next_id);
        m_Scene.set_window_focused(next_id);
        if (have_old && old_max) {
          m_PendingShellHooks.push_back(ShellHookEvent{
              ShellHookKind::MaximizedHandoff, next_id,
              m_Workspaces.workspace_of(next_id).value_or(m_Workspaces.active_id())});
        }
      }
    }

    if (git->members.size() == 1) {
      m_Scene.set_window_tabs(git->members.front(), {});
      m_TabGroups.erase(git);
    } else {
      sync_group_chrome(*git);
    }
    sync_workspace_interactivity();
    return;
  }
}

void WindowManager::refresh_group_tabs(raster::SurfaceId any_member) {
  if (TabGroup *grp = find_tab_group(any_member)) {
    sync_group_chrome(*grp);
  }
}

bool WindowManager::is_window_grouped(raster::SurfaceId id) const noexcept {
  const TabGroup *grp = find_tab_group(id);
  return grp != nullptr && grp->members.size() > 1;
}

std::optional<raster::RectF>
WindowManager::group_rect_of(raster::SurfaceId id) const noexcept {
  const TabGroup *grp = find_tab_group(id);
  if (grp == nullptr || grp->members.size() <= 1) {
    return std::nullopt;
  }
  if (const auto *act = m_Scene.find_window(grp->active)) {
    return act->geometry;
  }
  return std::nullopt;
}

std::vector<raster::SurfaceId>
WindowManager::group_members_of(raster::SurfaceId id) const {
  if (const TabGroup *grp = find_tab_group(id)) {
    return grp->members;
  }
  return {};
}

} // namespace giraffa::wm
