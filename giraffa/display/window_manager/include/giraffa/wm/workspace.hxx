#pragma once

#include <giraffa/config/session_config.hxx>
#include <giraffa/raster/scene.hxx>
#include <giraffa/wm/animation.hxx>
#include <giraffa/wm/layout.hxx>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace giraffa::wm {

using WorkspaceId = std::uint32_t;

enum class BoardKind : std::uint8_t {
  UserProject = 0,
  SystemLocked = 1, // Predefined OS service board — cannot be deleted by user!
};

struct Workspace {
  WorkspaceId id = 0;
  std::string key;
  std::string name;
  BoardKind kind = BoardKind::UserProject;
  std::string accent_color;
  std::vector<std::string> os_services;
  LayoutMode layout_mode = LayoutMode::Floating;
  std::vector<raster::SurfaceId> windows;

  [[nodiscard]] bool is_locked() const noexcept {
    return kind == BoardKind::SystemLocked;
  }
};

/// Manages multiple virtual workspaces with spring-animated horizontal slide
/// transitions and drag-at-edge workspace switching ("Live Object Portals").
class WorkspaceManager {
public:
  explicit WorkspaceManager(std::uint32_t count = 4);

  [[nodiscard]] std::size_t count() const noexcept { return m_Workspaces.size(); }
  [[nodiscard]] WorkspaceId active_id() const noexcept { return m_ActiveId; }
  [[nodiscard]] Workspace *active() noexcept;
  [[nodiscard]] const Workspace *active() const noexcept;
  [[nodiscard]] Workspace *find(WorkspaceId id) noexcept;
  [[nodiscard]] const Workspace *find(WorkspaceId id) const noexcept;

  bool switch_to(WorkspaceId id);
  bool switch_relative(int delta);

  /// Replaces workspaces with declarative board definitions loaded from `session.conf`.
  void configure_boards(const std::vector<config::BoardConfig> &boards);

  /// Adds a new user project board (or locked system board) and returns its id.
  WorkspaceId add_board(std::string key, std::string name,
                        BoardKind kind = BoardKind::UserProject,
                        std::string accent_color = {},
                        std::vector<std::string> os_services = {});

  /// Removes a user project board. Always returns false for `SystemLocked` boards!
  bool remove_board(WorkspaceId id);

  [[nodiscard]] bool is_locked(WorkspaceId id) const noexcept;
  [[nodiscard]] const std::vector<Workspace> &all() const noexcept {
    return m_Workspaces;
  }

  void add_window(raster::SurfaceId win_id,
                  std::optional<WorkspaceId> ws_id = std::nullopt);
  void remove_window(raster::SurfaceId win_id);
  bool move_window(raster::SurfaceId win_id, WorkspaceId target_ws);

  [[nodiscard]] std::optional<WorkspaceId>
  workspace_of(raster::SurfaceId win_id) const noexcept;

  /// Advances horizontal workspace slide animation. Returns true if still sliding.
  bool step_slide(float dt_sec) noexcept;

  /// Horizontal offset in pixels for rendering workspace `id` during slide transition.
  [[nodiscard]] float workspace_offset_x(WorkspaceId id,
                                         float workarea_width) const noexcept;

  /// True if `id` is currently visible (active or adjacent during slide transition).
  [[nodiscard]] bool is_workspace_visible(WorkspaceId id) const noexcept;

  /// Updates edge-dwell portal timer while dragging a Live Object (e.g. 💾).
  /// Returns -1 / +1 once the pointer has rested at the left / right edge of the
  /// workarea for `dwell_threshold_sec` (then the wait starts again), otherwise 0.
  /// The panel beside the workarea is not an edge: rows are dragged there.
  int update_drag_edge_portal(float pointer_x, raster::RectF workarea,
                               float dt_sec, float edge_px = 14.0f,
                               float dwell_threshold_sec = 0.35f);

  void reset_drag_edge_portal() noexcept;

private:
  std::vector<Workspace> m_Workspaces;
  std::unordered_map<raster::SurfaceId, WorkspaceId> m_WindowToWorkspace;
  WorkspaceId m_ActiveId = 0;
  /// Animated workspace index (0.0, 1.0, 2.0, ...) for buttery slide transitions.
  SpringFloat m_SlideIndex{0.0f, 220.0f, 28.0f, 0.002f};

  int m_EdgeDir = 0; // -1 = left, +1 = right, 0 = none
  float m_EdgeDwellSec = 0.0f;
};

} // namespace giraffa::wm
