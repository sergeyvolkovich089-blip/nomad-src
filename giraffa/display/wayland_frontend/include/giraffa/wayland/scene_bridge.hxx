#pragma once

// Applies WaylandFrontend events to the compositor scene and turns scene
// events for Wayland windows back into frontend requests. Runs on the WM
// thread; has no libwayland dependency.

#include <giraffa/raster/scene.hxx>
#include <giraffa/wayland/frontend.hxx>

#include <functional>
#include <optional>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace giraffa::wayland {

struct BridgeOutcome {
  /// A window was created (manage it in the WM, tell the session).
  std::optional<raster::SurfaceId> created;
  /// A popup was created (not managed: no workspace, task bar or focus).
  std::optional<raster::SurfaceId> popup_created;
  /// A window was destroyed (unmanage it, tell the session).
  std::optional<raster::SurfaceId> destroyed;
  /// The app changed the size of its window (move the picture on screen along).
  std::optional<raster::SurfaceId> resized;
  /// The title changed (refresh tab labels, tell the session).
  std::optional<raster::SurfaceId> retitled;
  /// A request to send straight back to the frontend.
  std::optional<HostRequest> reply;
};

/// Applies one frontend event to `scene`. Popups are kept inside `bounds`
/// (the workarea) when it is not empty. Only windows for which `is_floating`
/// holds follow a size the app chose; snapped and tiled ones keep their place.
BridgeOutcome apply_frontend_event(raster::CompositorScene &scene,
                                   const FrontendEvent &event,
                                   raster::RectF bounds = {},
                                   const std::function<bool(raster::SurfaceId)>
                                       &is_floating = {});

/// For a scene event about a Wayland window, the request to send to its
/// client (configure on resize/focus/maximize, close on the X button).
/// std::nullopt for every other event.
[[nodiscard]] std::optional<HostRequest>
host_request_for(const raster::SceneEvent &event);

/// Raw input the scene routed to a Wayland window (pointer, keys), as a
/// frontend request. std::nullopt for anything else.
[[nodiscard]] std::optional<HostRequest> input_request_for(const raster::SceneEvent &event);

/// Routes one input event's scene results to Wayland apps, adding the
/// pointer "leave" the scene does not report: when the pointer moves off a
/// Wayland window (onto chrome, the shell or another app) its app is told.
/// WM thread only.
class InputRouter {
public:
  [[nodiscard]] std::vector<HostRequest>
  route(const input::InputEvent &input, const std::vector<raster::SceneEvent> &scene_events);

private:
  raster::SurfaceId m_PointerOver = 0;
};

/// Keeps Wayland clients in step with what the compositor did to their
/// windows, whatever caused it (resize grab, maximize, tiling, tab groups,
/// focus): poll() after every WM iteration returns a configure for each
/// window whose content size or state changed since the last one sent, and
/// a close for each window the compositor removed (close button, taskbar,
/// middle click...). Not thread-safe: use on the WM thread only.
class SceneSync {
public:
  /// The client itself unmapped / destroyed `id`: do not ask it to close, and
  /// tell it nothing while the window fades out.
  void forget(raster::SurfaceId id);
  /// The client mapped `id`, maybe again after forget().
  void welcome(raster::SurfaceId id);

  [[nodiscard]] std::vector<HostRequest> poll(const raster::CompositorScene &scene);

private:
  struct Sent {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    bool activated = false;
    bool maximized = false;
    bool operator==(const Sent &) const = default;
  };
  std::unordered_map<raster::SurfaceId, Sent> m_Sent;
  std::unordered_set<raster::SurfaceId> m_Gone;
};

} // namespace giraffa::wayland
