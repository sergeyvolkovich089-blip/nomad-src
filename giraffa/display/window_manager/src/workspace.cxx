#include <giraffa/wm/workspace.hxx>

#include <algorithm>
#include <cmath>
#include <optional>
#include <string>
#include <utility>

namespace giraffa::wm {

WorkspaceManager::WorkspaceManager(std::uint32_t count) {
  const std::uint32_t n = std::max<std::uint32_t>(1, count);
  m_Workspaces.reserve(n);
  for (std::uint32_t i = 0; i < n; ++i) {
    Workspace ws;
    ws.id = i;
    ws.name = "Workspace " + std::to_string(i + 1);
    m_Workspaces.push_back(std::move(ws));
  }
  m_ActiveId = 0;
  m_SlideIndex.snap(0.0f);
}

Workspace *WorkspaceManager::active() noexcept { return find(m_ActiveId); }

const Workspace *WorkspaceManager::active() const noexcept {
  return find(m_ActiveId);
}

Workspace *WorkspaceManager::find(WorkspaceId id) noexcept {
  if (id >= m_Workspaces.size()) {
    return nullptr;
  }
  return &m_Workspaces[id];
}

const Workspace *WorkspaceManager::find(WorkspaceId id) const noexcept {
  if (id >= m_Workspaces.size()) {
    return nullptr;
  }
  return &m_Workspaces[id];
}

bool WorkspaceManager::switch_to(WorkspaceId id) {
  if (id >= m_Workspaces.size() || id == m_ActiveId) {
    return false;
  }
  m_ActiveId = id;
  m_SlideIndex.set_target(static_cast<float>(id));
  return true;
}

bool WorkspaceManager::switch_relative(int delta) {
  const int next = static_cast<int>(m_ActiveId) + delta;
  if (next < 0 || next >= static_cast<int>(m_Workspaces.size())) {
    return false;
  }
  return switch_to(static_cast<WorkspaceId>(next));
}

void WorkspaceManager::configure_boards(
    const std::vector<config::BoardConfig> &boards) {
  if (boards.empty()) {
    return;
  }
  // Renaming or adding a board must not lose windows: boards known by key keep
  // theirs, and the active board stays active.
  std::vector<Workspace> old = std::move(m_Workspaces);
  const std::string active_key =
      m_ActiveId < old.size() ? old[m_ActiveId].key : std::string{};
  std::optional<WorkspaceId> kept_active;
  m_Workspaces.clear();
  m_WindowToWorkspace.clear();
  m_Workspaces.reserve(boards.size());

  WorkspaceId first_user_board = 0;
  bool found_user_board = false;
  for (std::size_t i = 0; i < boards.size(); ++i) {
    Workspace ws;
    ws.id = static_cast<WorkspaceId>(i);
    ws.key = boards[i].id;
    ws.name = boards[i].name;
    ws.kind =
        boards[i].locked ? BoardKind::SystemLocked : BoardKind::UserProject;
    ws.accent_color = boards[i].accent_color;
    ws.os_services = boards[i].services;
    if (!boards[i].locked && !found_user_board) {
      first_user_board = ws.id;
      found_user_board = true;
    }
    for (auto &o : old) {
      if (!o.key.empty() && o.key == ws.key) {
        ws.layout_mode = o.layout_mode;
        ws.windows = std::move(o.windows);
        o.windows.clear();
        if (ws.key == active_key) {
          kept_active = ws.id;
        }
        break;
      }
    }
    m_Workspaces.push_back(std::move(ws));
  }

  m_ActiveId = kept_active.value_or(found_user_board ? first_user_board : 0);
  // Windows of boards that are gone (or had no key yet) move to the active one.
  for (auto &o : old) {
    auto &to = m_Workspaces[m_ActiveId].windows;
    to.insert(to.end(), o.windows.begin(), o.windows.end());
  }
  for (const auto &ws : m_Workspaces) {
    for (const auto wid : ws.windows) {
      m_WindowToWorkspace[wid] = ws.id;
    }
  }
  m_SlideIndex.snap(static_cast<float>(m_ActiveId));
}

WorkspaceId
WorkspaceManager::add_board(std::string key, std::string name, BoardKind kind,
                            std::string accent_color,
                            std::vector<std::string> os_services) {
  Workspace ws;
  ws.id = static_cast<WorkspaceId>(m_Workspaces.size());
  ws.key = std::move(key);
  ws.name = std::move(name);
  ws.kind = kind;
  ws.accent_color = std::move(accent_color);
  ws.os_services = std::move(os_services);
  m_Workspaces.push_back(std::move(ws));
  return static_cast<WorkspaceId>(m_Workspaces.size() - 1);
}

bool WorkspaceManager::remove_board(WorkspaceId id) {
  if (id >= m_Workspaces.size() || m_Workspaces.size() <= 1) {
    return false;
  }
  // Predefined OS service boards are immutable and cannot be deleted!
  if (m_Workspaces[id].is_locked()) {
    return false;
  }

  // Relocate any windows from the removed board to a non-locked fallback board
  std::optional<WorkspaceId> fallback;
  for (std::size_t i = id; i > 0; --i) {
    if (!m_Workspaces[i - 1].is_locked()) {
      fallback = static_cast<WorkspaceId>(i - 1);
      break;
    }
  }
  if (!fallback.has_value()) {
    for (std::size_t i = id + 1; i < m_Workspaces.size(); ++i) {
      if (!m_Workspaces[i].is_locked()) {
        fallback = static_cast<WorkspaceId>(i);
        break;
      }
    }
  }
  if (!fallback.has_value()) {
    return false;
  }
  for (const auto wid : m_Workspaces[id].windows) {
    m_Workspaces[*fallback].windows.push_back(wid);
  }
  m_Workspaces.erase(m_Workspaces.begin() + static_cast<std::ptrdiff_t>(id));

  // Re-index remaining workspace ids and rebuild reverse map
  m_WindowToWorkspace.clear();
  for (std::size_t i = 0; i < m_Workspaces.size(); ++i) {
    m_Workspaces[i].id = static_cast<WorkspaceId>(i);
    for (const auto wid : m_Workspaces[i].windows) {
      m_WindowToWorkspace[wid] = m_Workspaces[i].id;
    }
  }

  if (m_ActiveId >= m_Workspaces.size()) {
    m_ActiveId = static_cast<WorkspaceId>(m_Workspaces.size() - 1);
  } else if (m_ActiveId > id) {
    --m_ActiveId;
  }
  m_SlideIndex.set_target(static_cast<float>(m_ActiveId));
  return true;
}

bool WorkspaceManager::is_locked(WorkspaceId id) const noexcept {
  if (const auto *ws = find(id)) {
    return ws->is_locked();
  }
  return false;
}

void WorkspaceManager::add_window(raster::SurfaceId win_id,
                                  std::optional<WorkspaceId> ws_id) {
  const WorkspaceId target =
      (ws_id.has_value() && *ws_id < m_Workspaces.size()) ? *ws_id : m_ActiveId;
  remove_window(win_id);
  m_Workspaces[target].windows.push_back(win_id);
  m_WindowToWorkspace[win_id] = target;
}

void WorkspaceManager::remove_window(raster::SurfaceId win_id) {
  auto it = m_WindowToWorkspace.find(win_id);
  if (it == m_WindowToWorkspace.end()) {
    return;
  }
  if (auto *ws = find(it->second)) {
    ws->windows.erase(
        std::remove(ws->windows.begin(), ws->windows.end(), win_id),
        ws->windows.end());
  }
  m_WindowToWorkspace.erase(it);
}

bool WorkspaceManager::move_window(raster::SurfaceId win_id,
                                   WorkspaceId target_ws) {
  if (target_ws >= m_Workspaces.size()) {
    return false;
  }
  add_window(win_id, target_ws);
  return true;
}

std::optional<WorkspaceId>
WorkspaceManager::workspace_of(raster::SurfaceId win_id) const noexcept {
  auto it = m_WindowToWorkspace.find(win_id);
  if (it == m_WindowToWorkspace.end()) {
    return std::nullopt;
  }
  return it->second;
}

bool WorkspaceManager::step_slide(float dt_sec) noexcept {
  return m_SlideIndex.step(dt_sec);
}

float WorkspaceManager::workspace_offset_x(WorkspaceId id,
                                           float workarea_width) const noexcept {
  return (static_cast<float>(id) - m_SlideIndex.value) * workarea_width;
}

bool WorkspaceManager::is_workspace_visible(WorkspaceId id) const noexcept {
  return std::abs(static_cast<float>(id) - m_SlideIndex.value) < 1.01f;
}

int WorkspaceManager::update_drag_edge_portal(float pointer_x,
                                               raster::RectF workarea,
                                               float dt_sec, float edge_px,
                                               float dwell_threshold_sec) {
  const float right = workarea.x + workarea.width;
  int dir = 0;
  if (!workarea.empty() && pointer_x >= workarea.x && pointer_x <= right) {
    if (pointer_x <= workarea.x + edge_px) {
      dir = -1;
    } else if (pointer_x >= right - edge_px) {
      dir = +1;
    }
  }

  if (dir == 0) {
    reset_drag_edge_portal();
    return 0;
  }

  if (dir != m_EdgeDir) {
    m_EdgeDir = dir;
    m_EdgeDwellSec = 0.0f;
  }
  m_EdgeDwellSec += std::max(0.0f, dt_sec);

  if (m_EdgeDwellSec >= dwell_threshold_sec) {
    m_EdgeDwellSec = 0.0f;
    return dir;
  }
  return 0;
}

void WorkspaceManager::reset_drag_edge_portal() noexcept {
  m_EdgeDir = 0;
  m_EdgeDwellSec = 0.0f;
}

} // namespace giraffa::wm
