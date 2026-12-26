#pragma once

#include <giraffa/raster/canvas.hxx>
#include <giraffa/wm/workspace.hxx>

#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace giraffa::wm {

/// Metadata passed to `IWindowGroupingPolicy` when deciding tab placement.
struct WindowGroupCandidate {
  raster::SurfaceId id = 0;
  std::string app_id;
  std::string title;
  WorkspaceId workspace = 0;
};

/// Pluggable policy controlling whether a newly opened Toplevel window joins
/// an existing tabbed window group (and which one) or opens separately.
/// Follows the same contract style as `IVfsBackend` and `ITrashPolicy`.
class IWindowGroupingPolicy {
public:
  virtual ~IWindowGroupingPolicy() = default;

  [[nodiscard]] virtual std::string_view policy_name() const noexcept = 0;

  /// `existing` lists active/visible Toplevel windows on the same workspace,
  /// ordered most-recently-focused first. Return the target window id to group
  /// `incoming` into, or `std::nullopt` to open `incoming` as a separate window.
  [[nodiscard]] virtual std::optional<raster::SurfaceId>
  choose_group_target(const WindowGroupCandidate &incoming,
                      std::span<const WindowGroupCandidate> existing) const = 0;
};

/// Strategy `"all"`: groups every new Toplevel window on the same workspace
/// into the most-recently-focused window's tab bar (each tab keeps its app color).
[[nodiscard]] std::unique_ptr<IWindowGroupingPolicy> create_group_all_policy();

/// Strategy `"same_app"`: groups windows only when their `app_id` matches.
[[nodiscard]] std::unique_ptr<IWindowGroupingPolicy>
create_group_same_app_policy();

/// Strategy `"none"`: every window opens separately (no automatic grouping).
[[nodiscard]] std::unique_ptr<IWindowGroupingPolicy>
create_no_grouping_policy();

/// Factory selecting a grouping policy by name: `"all"`, `"same_app"`, `"none"`.
[[nodiscard]] std::unique_ptr<IWindowGroupingPolicy>
make_window_grouping_policy(std::string_view policy_name);

} // namespace giraffa::wm
