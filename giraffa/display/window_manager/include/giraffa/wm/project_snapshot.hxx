#pragma once

#include <giraffa/raster/raster_engine.hxx>
#include <giraffa/vfs/launch_memory.hxx>
#include <giraffa/wm/workspace.hxx>

#include <cstdint>
#include <string>
#include <vector>

namespace giraffa::wm {

class WindowManager;

/// Layout facts about one window of a Project board, taken from CompositorScene.
struct ProjectWindowInfo {
  raster::SurfaceId id = 0;
  std::string app_id;
  std::string title;
  /// Giraffa-protocol client. Wayland / internal surfaces are ephemeral.
  bool native = false;
  vfs::SavedWindowMode mode = vfs::SavedWindowMode::Window;
  raster::RectF geometry{};
};

/// Toplevel windows of workspace `ws` in stacking order. Mode is derived from
/// the scene: maximized -> Maximized, hidden (morphed onto ┐-panel) -> Widget.
[[nodiscard]] std::vector<ProjectWindowInfo>
collect_board_windows(const raster::RasterEngine &engine,
                      const WindowManager &wm, WorkspaceId ws);

/// Asynchronous `.giraffa-project` capture (Native State Snapshot API).
///
/// Lives on the WM thread and never blocks it:
///   begin()  -> RasterEngine::request_state_snapshots() was already called;
///   offer()  -> feed SubmittedStateSnapshot replies as they arrive;
///   tick()   -> advances the timeout; returns true once done;
///   finish() -> builds the ProjectSnapshot. Native windows that did not answer
///               (or answered Unsupported/Failed) get a layout-only entry,
///               ephemeral Wayland windows are skipped entirely.
class ProjectSnapshotCollector {
public:
  void begin(std::uint64_t snapshot_id, vfs::ProjectSnapshot base,
             std::vector<ProjectWindowInfo> windows,
             std::vector<raster::SurfaceId> asked, float timeout_sec = 1.5f);

  [[nodiscard]] bool active() const noexcept { return m_Active; }
  [[nodiscard]] std::uint64_t snapshot_id() const noexcept { return m_Id; }

  /// Accepts a reply; ignores replies for other snapshot ids or unknown surfaces.
  bool offer(const raster::SubmittedStateSnapshot &reply);

  /// Returns true when every asked surface replied or the timeout elapsed.
  bool tick(float dt_sec) noexcept;
  [[nodiscard]] bool complete() const noexcept;
  [[nodiscard]] bool timed_out() const noexcept { return m_Elapsed >= m_Timeout; }
  [[nodiscard]] std::size_t missing_count() const noexcept;

  /// Builds the snapshot and resets the collector.
  [[nodiscard]] vfs::ProjectSnapshot finish();

private:
  struct Slot {
    raster::SurfaceId id = 0;
    bool replied = false;
    raster::SubmittedStateSnapshot reply;
  };

  bool m_Active = false;
  std::uint64_t m_Id = 0;
  float m_Elapsed = 0.0f;
  float m_Timeout = 1.5f;
  vfs::ProjectSnapshot m_Base;
  std::vector<ProjectWindowInfo> m_Windows;
  std::vector<Slot> m_Asked;
};

/// Queues every native window of `snap` into the engine (clearing earlier,
/// unmatched restores): the next surface with the same app_id gets the saved
/// geometry and, if it is persistent, its saved state. Layout-only entries are
/// queued too. Returns the number of queued windows. Launching the apps is up
/// to the caller (see apps::plan_project_open) and must happen AFTER this call.
std::size_t queue_project_restore(raster::RasterEngine &engine,
                                  const vfs::ProjectSnapshot &snap);

} // namespace giraffa::wm
