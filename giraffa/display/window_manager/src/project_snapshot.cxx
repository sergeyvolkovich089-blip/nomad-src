#include <giraffa/wm/project_snapshot.hxx>
#include <giraffa/wm/window_manager.hxx>

#include <algorithm>
#include <cmath>
#include <utility>

namespace giraffa::wm {

std::vector<ProjectWindowInfo>
collect_board_windows(const raster::RasterEngine &engine,
                      const WindowManager &wm, WorkspaceId ws) {
  std::vector<ProjectWindowInfo> out;
  for (const raster::SurfaceId sid : engine.z_order()) {
    const auto owner = wm.workspaces().workspace_of(sid);
    if (!owner || *owner != ws) {
      continue;
    }
    const auto *win = engine.find_window(sid);
    if (win == nullptr || win->role != protocol::SurfaceRole::Toplevel) {
      continue;
    }
    ProjectWindowInfo info;
    info.id = sid;
    info.app_id = win->app_id;
    info.title = win->title;
    info.native = win->origin == raster::ClientOrigin::Giraffa;
    info.geometry = win->geometry;
    if (win->maximized) {
      info.mode = vfs::SavedWindowMode::Maximized;
    } else if (win->morphed_widget) {
      info.mode = vfs::SavedWindowMode::Widget;
    }
    out.push_back(std::move(info));
  }
  return out;
}

void ProjectSnapshotCollector::begin(std::uint64_t snapshot_id,
                                     vfs::ProjectSnapshot base,
                                     std::vector<ProjectWindowInfo> windows,
                                     std::vector<raster::SurfaceId> asked,
                                     float timeout_sec) {
  m_Active = true;
  m_Id = snapshot_id;
  m_Elapsed = 0.0f;
  m_Timeout = std::max(0.0f, timeout_sec);
  m_Base = std::move(base);
  m_Windows = std::move(windows);
  m_Asked.clear();
  for (const auto sid : asked) {
    m_Asked.push_back(Slot{sid, false, {}});
  }
}

bool ProjectSnapshotCollector::offer(
    const raster::SubmittedStateSnapshot &reply) {
  if (!m_Active || reply.snapshot_id != m_Id) {
    return false;
  }
  for (auto &slot : m_Asked) {
    if (slot.id == reply.surface_id && !slot.replied) {
      slot.replied = true;
      slot.reply = reply;
      return true;
    }
  }
  return false;
}

bool ProjectSnapshotCollector::tick(float dt_sec) noexcept {
  if (!m_Active) {
    return false;
  }
  m_Elapsed += std::max(0.0f, dt_sec);
  return complete() || timed_out();
}

bool ProjectSnapshotCollector::complete() const noexcept {
  return m_Active && missing_count() == 0;
}

std::size_t ProjectSnapshotCollector::missing_count() const noexcept {
  return static_cast<std::size_t>(std::count_if(
      m_Asked.begin(), m_Asked.end(),
      [](const Slot &s) { return !s.replied; }));
}

vfs::ProjectSnapshot ProjectSnapshotCollector::finish() {
  vfs::ProjectSnapshot snap = std::move(m_Base);
  snap.native_windows.clear();

  for (const auto &w : m_Windows) {
    vfs::NativeWindowSnapshot ws;
    ws.is_native = w.native;
    ws.app_id = w.app_id;
    ws.title = w.title;
    ws.mode = w.mode;
    ws.x = static_cast<std::int32_t>(std::lround(w.geometry.x));
    ws.y = static_cast<std::int32_t>(std::lround(w.geometry.y));
    ws.width = static_cast<std::uint32_t>(
        std::max(0L, std::lround(w.geometry.width)));
    ws.height = static_cast<std::uint32_t>(
        std::max(0L, std::lround(w.geometry.height)));

    const auto it = std::find_if(m_Asked.begin(), m_Asked.end(),
                                 [&](const Slot &s) { return s.id == w.id; });
    if (it != m_Asked.end() && it->replied &&
        it->reply.status == protocol::SnapshotStatus::Ok) {
      ws.state_schema = it->reply.schema_version;
      ws.state_payload.assign(it->reply.state_bytes.begin(),
                              it->reply.state_bytes.end());
      ws.restore_command = it->reply.restore_command;
    }
    // add_window() drops ephemeral (non-native) windows.
    (void)snap.add_window(ws);
  }

  m_Active = false;
  m_Id = 0;
  m_Windows.clear();
  m_Asked.clear();
  m_Base = {};
  return snap;
}

std::size_t queue_project_restore(raster::RasterEngine &engine,
                                  const vfs::ProjectSnapshot &snap) {
  // A newly opened project replaces whatever an earlier open left unmatched.
  engine.clear_pending_restores();
  std::size_t queued = 0;
  for (const auto &w : snap.native_windows) {
    if (!w.is_native || w.app_id.empty()) {
      continue;
    }
    raster::PendingWindowRestore r;
    r.app_id = w.app_id;
    r.schema_version = w.state_schema;
    r.state_bytes.assign(w.state_payload.begin(), w.state_payload.end());
    if (w.width > 0 && w.height > 0) {
      r.geometry = raster::RectF{static_cast<float>(w.x),
                                 static_cast<float>(w.y),
                                 static_cast<float>(w.width),
                                 static_cast<float>(w.height)};
    }
    r.maximized = (w.mode == vfs::SavedWindowMode::Maximized);
    r.morphed_widget = (w.mode == vfs::SavedWindowMode::Widget);
    engine.queue_window_restore(std::move(r));
    ++queued;
  }
  return queued;
}

} // namespace giraffa::wm
