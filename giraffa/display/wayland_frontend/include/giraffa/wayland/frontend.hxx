#pragma once

// Wayland server frontend (Linux only): lets ordinary Wayland apps (Qt, GTK,
// foot...) open windows in GiraffaDesktop. It speaks the Wayland protocol with
// libwayland-server and turns it into plain data events; nothing here touches
// the compositor scene, so the frontend runs on its own thread (libwayland is
// not thread-safe) and the host applies the events on the WM thread
// (see scene_bridge.hxx).
//
// Milestone 1: wl_compositor, wl_shm (ARGB8888/XRGB8888), xdg_wm_base
// toplevels, wl_output, stub wl_seat / wl_subcompositor, frame callbacks.

#include <giraffa/input/events.hxx>
#include <giraffa/input/input_source.hxx>
#include <giraffa/protocol/common_generated.h>
#include <giraffa/raster/raster_engine.hxx>

#include <cstdint>
#include <memory>
#include <string>
#include <variant>
#include <vector>

namespace giraffa::wayland {

/// Connection id reserved for Wayland surfaces: their SurfaceIds live in
/// surface_id_base(kWaylandClientId) + n, a range no Giraffa IPC connection
/// gets (those count up from 1), so the IPC ownership checks keep Giraffa
/// clients away from Wayland windows.
inline constexpr raster::ClientId kWaylandClientId = 0xFFFF0000ULL;

[[nodiscard]] constexpr bool is_wayland_surface(raster::SurfaceId id) noexcept {
  return raster::client_of_surface(id) == kWaylandClientId;
}

/// One committed shm buffer, copied out of the client's memory.
struct PixelCopy {
  std::uint32_t width = 0;
  std::uint32_t height = 0;
  std::uint32_t stride = 0;
  protocol::PixelFormat format = protocol::PixelFormat::Unknown;
  std::vector<std::uint8_t> bytes; // colours already multiplied by alpha
};

// ---- Frontend -> host ------------------------------------------------------

/// A toplevel committed its first buffer: create the window.
struct ToplevelMapped {
  raster::SurfaceId id = 0;
  std::string title;
  std::string app_id;
  PixelCopy pixels;
};
/// A menu / tooltip (xdg_popup) committed its first buffer. (x, y) is its
/// top-left relative to the parent window's content, as the app asked (not yet
/// kept on screen: the host does that).
struct PopupMapped {
  raster::SurfaceId id = 0;
  raster::SurfaceId parent = 0;
  std::int32_t x = 0;
  std::int32_t y = 0;
  PixelCopy pixels;
};
/// The app chose a cursor (cursor-shape protocol) for its surface `id`;
/// `css_name` is the CSS cursor name ("text", "pointer", "ew-resize"...).
struct CursorChanged {
  raster::SurfaceId id = 0;
  std::string css_name;
};
/// New contents for a mapped toplevel or popup.
struct ToplevelCommitted {
  raster::SurfaceId id = 0;
  PixelCopy pixels;
  /// The app chose this size itself. False when it is the size it was told
  /// last, or a frame drawn before it heard of a new one: then the window's
  /// size is right and the picture follows.
  bool own_size = false;
};
/// The app asks for a window state (a button in its own header, F11...). The
/// answer is a ConfigureToplevel with whatever the shell decided.
struct ToplevelStateRequested {
  raster::SurfaceId id = 0;
  enum class What { Maximize, Unmaximize, Minimize } what = What::Maximize;
};
struct ToplevelTitleChanged {
  raster::SurfaceId id = 0;
  std::string title;
};
/// xdg_activation_v1.activate: the app would like this window in front. The
/// focus is the user's: the shell only marks the window.
struct ToplevelAttentionRequested {
  raster::SurfaceId id = 0;
};
struct ToplevelAppIdChanged {
  raster::SurfaceId id = 0;
  std::string app_id;
};
/// The toplevel / popup went away (destroyed, or a null buffer committed).
struct ToplevelUnmapped {
  raster::SurfaceId id = 0;
};

/// The app is alive: it answered the ping sent along with CloseToplevel. It
/// may still keep the window, for example to ask "Save changes?".
struct ToplevelAnswered {
  raster::SurfaceId id = 0;
};

using FrontendEvent = std::variant<ToplevelMapped, ToplevelCommitted,
                                   ToplevelTitleChanged, ToplevelAppIdChanged,
                                   ToplevelUnmapped, PopupMapped, CursorChanged,
                                   ToplevelAttentionRequested, ToplevelAnswered,
                                   ToplevelStateRequested>;

// ---- Host -> frontend (thread-safe, see WaylandFrontend::post) -------------

/// The compositor gave the window a new content size / state.
struct ConfigureToplevel {
  raster::SurfaceId id = 0;
  std::uint32_t width = 0; // content size; 0 lets the client choose
  std::uint32_t height = 0;
  bool activated = false;
  bool maximized = false;
};
/// The user asked to close the window (title-bar X, Alt+F4, ...). The app
/// decides; ToplevelAnswered tells whether it is alive at all.
struct CloseToplevel {
  raster::SurfaceId id = 0;
};
/// The user gave up on an app that does not answer: drop its connection.
struct DisconnectClient {
  raster::SurfaceId id = 0; // any window of that app
};

/// Raw input for a window, already in its content coordinates (the scene's
/// SceneRawInputEvent). Pointer events also move the pointer focus there;
/// keyboard focus follows ConfigureToplevel::activated.
struct InputToToplevel {
  raster::SurfaceId id = 0;
  input::InputEvent event;
};

/// A mouse button went down over `target` (0: not a Wayland surface). Open
/// menus that are not `target` are dismissed (xdg_popup grab semantics).
struct PointerPressed {
  raster::SurfaceId target = 0;
};

/// Keys went by that no Wayland app was given (shortcuts of the shell): the
/// focused one must still learn that Alt or Shift is up again.
struct RefreshModifiers {};

/// The keyboard has other layouts now: every app gets the new keymap.
struct KeymapChanged {
  std::string keymap_text;
};

using HostRequest =
    std::variant<KeymapChanged, ConfigureToplevel, CloseToplevel, DisconnectClient,
                 InputToToplevel, PointerPressed, RefreshModifiers>;

struct FrontendOptions {
  std::uint32_t output_width = 1920;
  std::uint32_t output_height = 1080;
  /// Largest buffer side accepted from a client.
  std::uint32_t max_buffer_side = 8192;
  /// XKB v1 keymap text sent to apps: the system keymap service's
  /// (IKeymapService::keymap_text), so Wayland apps type with the same
  /// layouts as native ones. The active group arrives with each key
  /// (KeyInputEvent::layout_group). Empty: no keyboard is offered.
  std::string keymap_text;
  /// The same service: what is held at the moment an app gets the keyboard.
  std::shared_ptr<input::IKeymapService> keymap;
};

class WaylandFrontend {
public:
  /// nullptr if the wl_display or a global cannot be created.
  static std::unique_ptr<WaylandFrontend> create(FrontendOptions opts = {});
  virtual ~WaylandFrontend() = default;

  /// Opens a listening socket in $XDG_RUNTIME_DIR ("wayland-1", ...) and
  /// returns its name for the WAYLAND_DISPLAY of launched apps ("" on error).
  virtual std::string add_socket_auto() = 0;

  /// Adopts an already-connected socket as a client (tests, socket activation).
  /// Returns false on failure. Takes ownership of `fd`.
  virtual bool add_client_fd(int fd) = 0;

  /// Runs the Wayland event loop for up to `timeout_ms` (0 = don't block),
  /// handles posted host requests, and flushes events to clients.
  virtual void dispatch(int timeout_ms) = 0;

  /// Events since the last call. Safe from any thread.
  [[nodiscard]] virtual std::vector<FrontendEvent> take_events() = 0;

  /// Queues a request for the frontend thread and wakes its dispatch().
  /// Safe from any thread.
  virtual void post(HostRequest request) = 0;

  /// Number of connected Wayland clients (diagnostics, tests).
  [[nodiscard]] virtual std::size_t client_count() const = 0;
};

} // namespace giraffa::wayland
