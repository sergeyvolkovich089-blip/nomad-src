#include <giraffa/wayland/frontend.hxx>

#include "cursor-shape-v1-server-protocol.h"
#include "xdg-activation-v1-server-protocol.h"
#include "xdg-decoration-server-protocol.h"
#include "xdg-shell-server-protocol.h"

#include <giraffa/input/evdev_keymap.hxx>

#include <wayland-server-core.h>
#include <wayland-server-protocol.h>
#include <wayland-version.h>
#include <xkbcommon/xkbcommon.h>

#include <fcntl.h>
#include <linux/input-event-codes.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <unistd.h>

#include <array>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <deque>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <utility>

namespace giraffa::wayland {
namespace {

constexpr int kCompositorVersion = 4;
constexpr int kSubcompositorVersion = 1;
constexpr int kOutputVersion = 3;
constexpr int kSeatVersion = 5;
constexpr int kXdgWmBaseVersion = 3;
constexpr int kFrameIntervalMs = 16;
constexpr std::int32_t kRepeatRate = 25;   // keys per second
constexpr std::int32_t kRepeatDelay = 600; // ms


std::uint32_t evdev_button(std::uint32_t button) {
  switch (static_cast<input::MouseButton>(button)) {
  case input::MouseButton::Left: return BTN_LEFT;
  case input::MouseButton::Right: return BTN_RIGHT;
  case input::MouseButton::Middle: return BTN_MIDDLE;
  case input::MouseButton::Back: return BTN_SIDE;
  case input::MouseButton::Forward: return BTN_EXTRA;
  }
  return button >= BTN_MOUSE ? button : 0;
}

class Frontend;
struct XdgSurface;

struct Surface {
  Frontend *fe = nullptr;
  wl_resource *res = nullptr;
  wl_resource *pending_buffer = nullptr;
  bool buffer_changed = false;
  wl_listener pending_buffer_destroy{};
  std::vector<wl_resource *> pending_frames;
  XdgSurface *xdg = nullptr;
};

struct Toplevel;

struct Popup;

struct XdgSurface {
  Frontend *fe = nullptr;
  wl_resource *res = nullptr;
  Surface *surface = nullptr;
  Toplevel *toplevel = nullptr;
  Popup *popup = nullptr;
  /// Id of the role object (toplevel or popup); 0 before a role is given.
  raster::SurfaceId role_id = 0;
  /// xdg_surface.set_window_geometry: the part of the surface that is the
  /// window. Apps that draw their own frame put shadows around it (GTK, Firefox,
  /// Chrome); the shell shows, sizes and places the window alone. Set with the
  /// next commit; no width: the whole surface.
  struct Geometry {
    std::int32_t x = 0, y = 0, width = 0, height = 0;
  };
  Geometry geo;
  std::optional<Geometry> pending_geo;
  bool initial_configure_sent = false;
  /// Sizes sent to the app and not confirmed yet, oldest first.
  struct SentSize {
    std::uint32_t serial = 0, width = 0, height = 0;
  };
  std::vector<SentSize> sent_sizes;
  std::uint32_t acked_width = 0, acked_height = 0;

  /// The surface has no window any more: the next one starts from the beginning.
  void reset() {
    initial_configure_sent = false;
    sent_sizes.clear();
    acked_width = acked_height = 0;
  }
};

/// xdg_positioner state (all in parent window-geometry coordinates).
struct Positioner {
  std::int32_t width = 1, height = 1;
  std::int32_t ax = 0, ay = 0, aw = 1, ah = 1;
  std::uint32_t anchor = XDG_POSITIONER_ANCHOR_NONE;
  std::uint32_t gravity = XDG_POSITIONER_GRAVITY_NONE;
  std::int32_t off_x = 0, off_y = 0;
};

struct Popup {
  Frontend *fe = nullptr;
  wl_resource *res = nullptr;
  XdgSurface *xdg = nullptr;
  raster::SurfaceId id = 0;
  raster::SurfaceId parent = 0;
  std::int32_t x = 0, y = 0, width = 1, height = 1; // relative to the parent's window
  bool mapped = false;
  bool grabbed = false;
};

/// Where the positioner puts the popup, relative to the parent's
/// window-geometry origin (anchor point on the anchor rect, then gravity).
std::pair<std::int32_t, std::int32_t> place(const Positioner &p) {
  std::int32_t px = p.ax + p.aw / 2;
  std::int32_t py = p.ay + p.ah / 2;
  switch (p.anchor) {
  case XDG_POSITIONER_ANCHOR_LEFT:
  case XDG_POSITIONER_ANCHOR_TOP_LEFT:
  case XDG_POSITIONER_ANCHOR_BOTTOM_LEFT: px = p.ax; break;
  case XDG_POSITIONER_ANCHOR_RIGHT:
  case XDG_POSITIONER_ANCHOR_TOP_RIGHT:
  case XDG_POSITIONER_ANCHOR_BOTTOM_RIGHT: px = p.ax + p.aw; break;
  default: break;
  }
  switch (p.anchor) {
  case XDG_POSITIONER_ANCHOR_TOP:
  case XDG_POSITIONER_ANCHOR_TOP_LEFT:
  case XDG_POSITIONER_ANCHOR_TOP_RIGHT: py = p.ay; break;
  case XDG_POSITIONER_ANCHOR_BOTTOM:
  case XDG_POSITIONER_ANCHOR_BOTTOM_LEFT:
  case XDG_POSITIONER_ANCHOR_BOTTOM_RIGHT: py = p.ay + p.ah; break;
  default: break;
  }
  std::int32_t x = px - p.width / 2;
  std::int32_t y = py - p.height / 2;
  switch (p.gravity) {
  case XDG_POSITIONER_GRAVITY_LEFT:
  case XDG_POSITIONER_GRAVITY_TOP_LEFT:
  case XDG_POSITIONER_GRAVITY_BOTTOM_LEFT: x = px - p.width; break;
  case XDG_POSITIONER_GRAVITY_RIGHT:
  case XDG_POSITIONER_GRAVITY_TOP_RIGHT:
  case XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT: x = px; break;
  default: break;
  }
  switch (p.gravity) {
  case XDG_POSITIONER_GRAVITY_TOP:
  case XDG_POSITIONER_GRAVITY_TOP_LEFT:
  case XDG_POSITIONER_GRAVITY_TOP_RIGHT: y = py - p.height; break;
  case XDG_POSITIONER_GRAVITY_BOTTOM:
  case XDG_POSITIONER_GRAVITY_BOTTOM_LEFT:
  case XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT: y = py; break;
  default: break;
  }
  return {x + p.off_x, y + p.off_y};
}

struct Toplevel {
  Frontend *fe = nullptr;
  wl_resource *res = nullptr;
  XdgSurface *xdg = nullptr;
  wl_resource *decoration_res = nullptr;
  raster::SurfaceId id = 0;
  std::string title;
  std::string app_id;
  bool mapped = false;
  ConfigureToplevel last; // told to the app last
};

template <class T> T *data_of(wl_resource *r) {
  return static_cast<T *>(wl_resource_get_user_data(r));
}

void destroy_resource(wl_client *, wl_resource *r) { wl_resource_destroy(r); }

std::uint32_t now_ms() {
  using namespace std::chrono;
  return static_cast<std::uint32_t>(
      duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

/// Event time in ms for Wayland events (the HAL timestamp, or now).
std::uint32_t time_of(std::uint64_t ts_ns) {
  return ts_ns != 0 ? static_cast<std::uint32_t>(ts_ns / 1000000ULL) : now_ms();
}

class Frontend final : public WaylandFrontend {
public:
  explicit Frontend(FrontendOptions opts) : m_Opts(opts) {}

  ~Frontend() override {
    if (m_Display != nullptr) {
      wl_list_remove(&m_ClientCreatedListener.link);
      wl_display_destroy_clients(m_Display);
      // The event loop does not free the sources that are still in it.
      if (m_WakeSource != nullptr) wl_event_source_remove(m_WakeSource);
      if (m_FrameTimer != nullptr) wl_event_source_remove(m_FrameTimer);
      wl_display_destroy(m_Display);
    }
    if (m_WakeFd >= 0) {
      ::close(m_WakeFd);
    }
    if (m_Keymap != nullptr) xkb_keymap_unref(m_Keymap);
    if (m_Xkb != nullptr) xkb_context_unref(m_Xkb);
  }

  bool init() {
    m_Display = wl_display_create();
    if (m_Display == nullptr) return false;
    if (wl_display_init_shm(m_Display) != 0) return false; // ARGB8888 + XRGB8888
#if WAYLAND_VERSION_MAJOR > 1 || WAYLAND_VERSION_MINOR >= 23
    // An app busy for a moment is disconnected once this much is unread. The
    // default 4 KiB is a second of mouse movement.
    wl_display_set_default_max_buffer_size(m_Display, 1U << 20U);
#endif
    m_Loop = wl_display_get_event_loop(m_Display);
    m_WakeFd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (m_WakeFd < 0) return false;
    m_WakeSource = wl_event_loop_add_fd(m_Loop, m_WakeFd, WL_EVENT_READABLE,
                                        &Frontend::on_wake, this);
    if (m_WakeSource == nullptr) return false;
    m_FrameTimer = wl_event_loop_add_timer(m_Loop, &Frontend::on_frame_timer, this);
    if (m_FrameTimer == nullptr) return false;
    wl_event_source_timer_update(m_FrameTimer, kFrameIntervalMs);
    m_ClientCreatedListener.notify = &Frontend::on_client_created;
    wl_display_add_client_created_listener(m_Display, &m_ClientCreatedListener);
    setup_keymap();
    return wl_global_create(m_Display, &wl_compositor_interface, kCompositorVersion,
                            this, &Frontend::bind_compositor) != nullptr &&
           wl_global_create(m_Display, &wl_subcompositor_interface,
                            kSubcompositorVersion, this,
                            &Frontend::bind_subcompositor) != nullptr &&
           wl_global_create(m_Display, &wl_output_interface, kOutputVersion, this,
                            &Frontend::bind_output) != nullptr &&
           wl_global_create(m_Display, &wl_seat_interface, kSeatVersion, this,
                            &Frontend::bind_seat) != nullptr &&
           wl_global_create(m_Display, &xdg_wm_base_interface, kXdgWmBaseVersion,
                            this, &Frontend::bind_xdg_wm_base) != nullptr &&
           wl_global_create(m_Display, &zxdg_decoration_manager_v1_interface, 1, this,
                            &Frontend::bind_decoration_manager) != nullptr &&
           wl_global_create(m_Display, &wp_cursor_shape_manager_v1_interface, 1, this,
                            &Frontend::bind_cursor_shape) != nullptr &&
           wl_global_create(m_Display, &xdg_activation_v1_interface, 1, this,
                            &Frontend::bind_activation) != nullptr &&
           wl_global_create(m_Display, &wl_data_device_manager_interface, 3, this,
                            &Frontend::bind_data_device_manager) != nullptr;
  }

  // ---- WaylandFrontend ----------------------------------------------------

  std::string add_socket_auto() override {
    const char *name = wl_display_add_socket_auto(m_Display);
    return name ? std::string(name) : std::string();
  }

  bool add_client_fd(int fd) override {
    if (wl_client_create(m_Display, fd) == nullptr) {
      if (fd >= 0) ::close(fd);
      return false;
    }
    return true;
  }

  void dispatch(int timeout_ms) override {
    handle_requests();
    wl_event_loop_dispatch(m_Loop, timeout_ms);
    handle_requests();
    wl_display_flush_clients(m_Display);
  }

  std::vector<FrontendEvent> take_events() override {
    std::lock_guard lock(m_EventsMutex);
    std::vector<FrontendEvent> out;
    out.swap(m_Events);
    return out;
  }

  void post(HostRequest request) override {
    {
      std::lock_guard lock(m_RequestsMutex);
      m_Requests.push_back(std::move(request));
    }
    const std::uint64_t one = 1;
    (void)!::write(m_WakeFd, &one, sizeof(one));
  }

  std::size_t client_count() const override {
    return m_ClientCount.load(std::memory_order_acquire);
  }

private:
  // ---- Host requests --------------------------------------------------------

  static int on_wake(int fd, std::uint32_t, void *data) {
    std::uint64_t v = 0;
    (void)!::read(fd, &v, sizeof(v));
    static_cast<Frontend *>(data)->handle_requests();
    return 0;
  }

  void handle_requests() {
    std::deque<HostRequest> reqs;
    {
      std::lock_guard lock(m_RequestsMutex);
      reqs.swap(m_Requests);
    }
    for (const auto &r : reqs) {
      std::visit([this](const auto &req) { handle(req); }, r);
    }
  }

  Toplevel *find_toplevel(raster::SurfaceId id) {
    const auto it = m_Toplevels.find(id);
    return it == m_Toplevels.end() ? nullptr : it->second;
  }

  struct ClientTrack {
    Frontend *fe = nullptr;
    wl_listener destroy{};
  };

  static void on_client_created(wl_listener *l, void *data) {
    Frontend *fe = wl_container_of(l, fe, m_ClientCreatedListener);
    auto *client = static_cast<wl_client *>(data);
    fe->m_ClientCount.fetch_add(1, std::memory_order_relaxed);
    auto *tr = new ClientTrack;
    tr->fe = fe;
    tr->destroy.notify = [](wl_listener *dl, void *) {
      ClientTrack *ct = wl_container_of(dl, ct, destroy);
      ct->fe->m_ClientCount.fetch_sub(1, std::memory_order_release);
      wl_list_remove(&ct->destroy.link);
      delete ct;
    };
    wl_client_add_destroy_listener(client, &tr->destroy);
  }

  void handle(const ConfigureToplevel &req) {
    if (auto *t = find_toplevel(req.id)) {
      send_configure(*t, req.width, req.height, req.activated, req.maximized);
      wl_resource *surface = surface_of(*t);
      if (!m_PopupGrabs.empty()) {
        // Switching activation to a different client/window dismisses open menus.
        const Popup *top = m_PopupGrabs.back();
        wl_client *grab_client =
            (top->xdg != nullptr && top->xdg->surface != nullptr)
                ? wl_resource_get_client(top->xdg->surface->res)
                : nullptr;
        if (req.activated && surface != nullptr &&
            wl_resource_get_client(surface) != grab_client) {
          m_FocusBeforeGrab = surface;
          dismiss_popups();
        } else if (req.activated) {
          m_FocusBeforeGrab = surface;
        }
      } else if (req.activated) {
        set_keyboard_focus(surface);
      } else if (surface != nullptr && m_KeyboardFocus == surface) {
        set_keyboard_focus(nullptr);
      }
    }
  }

  static wl_resource *surface_of(const Toplevel &t) {
    return (t.xdg != nullptr && t.xdg->surface != nullptr) ? t.xdg->surface->res
                                                           : nullptr;
  }

  // ---- Input ---------------------------------------------------------------

  /// The keymap comes from the system keymap service; it is compiled here
  /// only to learn the modifier indices for wl_keyboard.modifiers. No layout
  /// state is kept here: held modifiers and the group come with each key.
  void setup_keymap() {
    if (m_Opts.keymap_text.empty()) return;
    if (m_Xkb == nullptr) m_Xkb = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
    if (m_Xkb == nullptr) return;
    xkb_keymap *const compiled = xkb_keymap_new_from_string(
        m_Xkb, m_Opts.keymap_text.c_str(), XKB_KEYMAP_FORMAT_TEXT_V1, XKB_KEYMAP_COMPILE_NO_FLAGS);
    if (compiled == nullptr) return;
    if (m_Keymap != nullptr) xkb_keymap_unref(m_Keymap);
    m_Keymap = compiled;
    m_KeymapString = m_Opts.keymap_text;
    m_ModShift = xkb_keymap_mod_get_index(m_Keymap, XKB_MOD_NAME_SHIFT);
    m_ModCtrl = xkb_keymap_mod_get_index(m_Keymap, XKB_MOD_NAME_CTRL);
    m_ModAlt = xkb_keymap_mod_get_index(m_Keymap, XKB_MOD_NAME_ALT);
    m_ModLogo = xkb_keymap_mod_get_index(m_Keymap, XKB_MOD_NAME_LOGO);
    m_ModCaps = xkb_keymap_mod_get_index(m_Keymap, XKB_MOD_NAME_CAPS);
    m_ModNum = xkb_keymap_mod_get_index(m_Keymap, XKB_MOD_NAME_NUM);
  }

  bool has_keyboard() const { return !m_KeymapString.empty(); }

  void send_keymap(wl_resource *kb) {
    const int fd = ::memfd_create("giraffa-keymap", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) return;
    const std::size_t size = m_KeymapString.size() + 1;
    std::size_t written = 0;
    while (written < size) {
      const ssize_t n = ::write(fd, m_KeymapString.c_str() + written, size - written);
      if (n > 0) {
        written += static_cast<std::size_t>(n);
        continue;
      }
      if (n < 0 && errno == EINTR) continue;
      break;
    }
    if (written == size) {
      (void)::fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL);
      wl_keyboard_send_keymap(kb, WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1, fd,
                              static_cast<std::uint32_t>(size));
    }
    ::close(fd);
    if (wl_resource_get_version(kb) >= WL_KEYBOARD_REPEAT_INFO_SINCE_VERSION) {
      wl_keyboard_send_repeat_info(kb, kRepeatRate, kRepeatDelay);
    }
  }

  struct Mods {
    std::uint32_t depressed = 0, latched = 0, locked = 0, group = 0;
    bool operator==(const Mods &) const = default;
  };

  /// What wl_keyboard.modifiers carries, all from the system keymap service:
  /// as of a key event, or as of now.
  Mods mods_of(const input::KeymapModifiers &raw, std::uint32_t mask,
               std::uint32_t group) const {
    Mods m{raw.depressed, raw.latched, raw.locked, group};
    if (raw == input::KeymapModifiers{}) { // a source that knows only the mask
      auto bit = [](xkb_mod_index_t idx) -> std::uint32_t {
        return idx == XKB_MOD_INVALID || idx >= 32 ? 0U : (1U << idx);
      };
      if (mask & input::ModShift) m.depressed |= bit(m_ModShift);
      if (mask & input::ModControl) m.depressed |= bit(m_ModCtrl);
      if (mask & input::ModAlt) m.depressed |= bit(m_ModAlt);
      if (mask & input::ModSuper) m.depressed |= bit(m_ModLogo);
      if (mask & input::ModCapsLock) m.locked |= bit(m_ModCaps);
      if (mask & input::ModNumLock) m.locked |= bit(m_ModNum);
    }
    return m;
  }

  Mods mods_now() const {
    const auto &km = m_Opts.keymap;
    return km ? mods_of(km->raw_modifiers(), km->modifiers(), km->layout_group()) : m_SentMods;
  }

  template <class Fn> void for_client_resources(const std::vector<wl_resource *> &list,
                                                wl_resource *surface, Fn &&fn) {
    if (surface == nullptr) return;
    wl_client *client = wl_resource_get_client(surface);
    for (auto *r : list) {
      if (wl_resource_get_client(r) == client) fn(r);
    }
  }

  void send_modifiers(wl_resource *surface, const Mods &m, bool force) {
    if (!force && m == m_SentMods) return;
    m_SentMods = m;
    const std::uint32_t serial = wl_display_next_serial(m_Display);
    for_client_resources(m_Keyboards, surface, [&](wl_resource *kb) {
      wl_keyboard_send_modifiers(kb, serial, m.depressed, m.latched, m.locked, m.group);
    });
  }

  void set_keyboard_focus(wl_resource *surface) {
    if (surface == m_KeyboardFocus) return;
    if (m_KeyboardFocus != nullptr) {
      const std::uint32_t serial = wl_display_next_serial(m_Display);
      for_client_resources(m_Keyboards, m_KeyboardFocus, [&](wl_resource *kb) {
        wl_keyboard_send_leave(kb, serial, m_KeyboardFocus);
      });
    }
    m_KeyboardFocus = surface;
    if (surface != nullptr) {
      wl_array keys;
      wl_array_init(&keys);
      const std::uint32_t serial = wl_display_next_serial(m_Display);
      for_client_resources(m_Keyboards, surface, [&](wl_resource *kb) {
        wl_keyboard_send_enter(kb, serial, surface, &keys);
      });
      wl_array_release(&keys);
      send_modifiers(surface, mods_now(), /*force=*/true);
    }
  }

  void handle(const KeymapChanged &rq) {
    if (rq.keymap_text.empty() || rq.keymap_text == m_KeymapString) return;
    m_Opts.keymap_text = rq.keymap_text;
    setup_keymap();
    for (wl_resource *kb : m_Keyboards) send_keymap(kb);
    handle(RefreshModifiers{});
  }

  void handle(const RefreshModifiers &) {
    if (m_KeyboardFocus != nullptr) {
      send_modifiers(m_KeyboardFocus, mods_now(), /*force=*/false);
    }
  }

  void set_pointer_focus(wl_resource *surface, float x, float y) {
    if (surface == m_PointerFocus) return;
    if (m_PointerFocus != nullptr) {
      const std::uint32_t serial = wl_display_next_serial(m_Display);
      for_client_resources(m_Pointers, m_PointerFocus, [&](wl_resource *p) {
        wl_pointer_send_leave(p, serial, m_PointerFocus);
        if (wl_resource_get_version(p) >= WL_POINTER_FRAME_SINCE_VERSION) {
          wl_pointer_send_frame(p);
        }
      });
    }
    m_PointerFocus = surface;
    if (surface != nullptr) {
      const std::uint32_t serial = wl_display_next_serial(m_Display);
      for_client_resources(m_Pointers, surface, [&](wl_resource *p) {
        wl_pointer_send_enter(p, serial, surface, wl_fixed_from_double(x),
                              wl_fixed_from_double(y));
      });
    }
  }

  void pointer_frame(wl_resource *surface) {
    for_client_resources(m_Pointers, surface, [](wl_resource *p) {
      if (wl_resource_get_version(p) >= WL_POINTER_FRAME_SINCE_VERSION) {
        wl_pointer_send_frame(p);
      }
    });
  }

  wl_resource *role_surface(raster::SurfaceId id) {
    const auto it = m_Roles.find(id);
    if (it == m_Roles.end() || it->second->surface == nullptr) return nullptr;
    return it->second->surface->res;
  }

  void handle(const InputToToplevel &req) {
    wl_resource *surface = role_surface(req.id);
    if (surface == nullptr) return;
    const auto &geo = m_Roles.find(req.id)->second->geo;
    std::visit(
        [&](auto ev) {
          if constexpr (requires { ev.x; ev.y; }) { // from the window to its surface
            ev.x += static_cast<float>(geo.x);
            ev.y += static_cast<float>(geo.y);
          }
          on_input(surface, ev);
        },
        req.event);
  }

  void on_input(wl_resource *surface, const input::PointerMoveEvent &ev) {
    const bool entered = surface != m_PointerFocus;
    set_pointer_focus(surface, ev.x, ev.y);
    if (!entered) {
      const std::uint32_t t = time_of(ev.timestamp_ns);
      for_client_resources(m_Pointers, surface, [&](wl_resource *p) {
        wl_pointer_send_motion(p, t, wl_fixed_from_double(ev.x), wl_fixed_from_double(ev.y));
      });
    }
    pointer_frame(surface);
  }

  void on_input(wl_resource *surface, const input::PointerButtonEvent &ev) {
    const std::uint32_t btn = evdev_button(ev.button);
    if (btn == 0) return;
    set_pointer_focus(surface, ev.x, ev.y);
    const std::uint32_t serial = wl_display_next_serial(m_Display);
    const std::uint32_t t = time_of(ev.timestamp_ns);
    const auto state = ev.action == input::ButtonAction::Pressed
                           ? WL_POINTER_BUTTON_STATE_PRESSED
                           : WL_POINTER_BUTTON_STATE_RELEASED;
    for_client_resources(m_Pointers, surface, [&](wl_resource *p) {
      wl_pointer_send_button(p, serial, t, btn, state);
    });
    pointer_frame(surface);
  }

  void on_input(wl_resource *surface, const input::PointerScrollEvent &ev) {
    set_pointer_focus(surface, ev.x, ev.y);
    const std::uint32_t t = time_of(ev.timestamp_ns);
    for_client_resources(m_Pointers, surface, [&](wl_resource *p) {
      if (ev.delta_y != 0.0f) {
        wl_pointer_send_axis(p, t, WL_POINTER_AXIS_VERTICAL_SCROLL,
                             wl_fixed_from_double(ev.delta_y));
      }
      if (ev.delta_x != 0.0f) {
        wl_pointer_send_axis(p, t, WL_POINTER_AXIS_HORIZONTAL_SCROLL,
                             wl_fixed_from_double(ev.delta_x));
      }
    });
    pointer_frame(surface);
  }

  void on_input(wl_resource *surface, const input::PointerLeaveEvent &) {
    if (surface == m_PointerFocus) set_pointer_focus(nullptr, 0, 0);
  }

  void on_input(wl_resource *surface, const input::KeyInputEvent &ev) {
    if (!has_keyboard() || ev.action == input::KeyAction::Repeat) {
      return; // apps repeat keys themselves (repeat_info)
    }
    const std::uint32_t code =
        ev.scancode != 0 ? ev.scancode : input::keycode_to_evdev(ev.key);
    if (code == 0) return;
    const bool down = ev.action == input::KeyAction::Pressed;
    // Keys go to the scene's focused window, or to its open menu.
    if (!m_PopupGrabs.empty()) {
      const Popup *top = m_PopupGrabs.back();
      if (top->xdg != nullptr && top->xdg->surface != nullptr &&
          wl_resource_get_client(top->xdg->surface->res) == wl_resource_get_client(surface)) {
        surface = top->xdg->surface->res;
      }
    }
    set_keyboard_focus(surface);
    // The app translates the key with the modifiers it has heard of last. Those
    // of a modifier key count from the next key on.
    const Mods after = mods_of(ev.raw_modifiers, ev.modifiers, ev.layout_group);
    if (!input::is_modifier_key(ev.key)) {
      Mods before = after;
      before.latched = m_SentMods.latched; // used up by this very key
      send_modifiers(surface, before, /*force=*/false);
    }
    const std::uint32_t serial = wl_display_next_serial(m_Display);
    const std::uint32_t t = time_of(ev.timestamp_ns);
    for_client_resources(m_Keyboards, surface, [&](wl_resource *kb) {
      wl_keyboard_send_key(kb, serial, t, code,
                           down ? WL_KEYBOARD_KEY_STATE_PRESSED
                                : WL_KEYBOARD_KEY_STATE_RELEASED);
    });
    send_modifiers(surface, after, /*force=*/false);
  }

  template <class Other> void on_input(wl_resource *, const Other &) {}

  void handle(const CloseToplevel &req) {
    if (auto *t = find_toplevel(req.id)) {
      xdg_toplevel_send_close(t->res);
      ping(*t);
      return;
    }
    if (const auto it = m_Roles.find(req.id);
        it != m_Roles.end() && it->second != nullptr && it->second->popup != nullptr) {
      Popup *p = it->second->popup;
      popup_released(*p);
      xdg_popup_send_popup_done(p->res);
    }
  }

  void handle(const DisconnectClient &req) {
    if (auto *t = find_toplevel(req.id)) {
      wl_client_destroy(wl_resource_get_client(t->res));
    }
  }

  void ping(const Toplevel &t) {
    wl_client *client = wl_resource_get_client(t.res);
    for (auto *base : m_WmBases) {
      if (wl_resource_get_client(base) != client) continue;
      const std::uint32_t serial = wl_display_next_serial(m_Display);
      std::erase_if(m_Pings, [&](const auto &p) { return p.second == t.id; });
      m_Pings.emplace(serial, t.id);
      xdg_wm_base_send_ping(base, serial);
      return;
    }
  }

  void send_configure(Toplevel &t, std::uint32_t w, std::uint32_t h, bool activated,
                      bool maximized) {
    if (t.xdg == nullptr) {
      return;
    }
    wl_array states;
    wl_array_init(&states);
    auto add = [&states](std::uint32_t s) {
      if (auto *p = static_cast<std::uint32_t *>(wl_array_add(&states, sizeof(s)))) {
        *p = s;
      }
    };
    if (activated) add(XDG_TOPLEVEL_STATE_ACTIVATED);
    if (maximized) add(XDG_TOPLEVEL_STATE_MAXIMIZED);
    xdg_toplevel_send_configure(t.res, static_cast<std::int32_t>(w),
                                static_cast<std::int32_t>(h), &states);
    wl_array_release(&states);
    const std::uint32_t serial = wl_display_next_serial(m_Display);
    xdg_surface_send_configure(t.xdg->res, serial);
    t.xdg->initial_configure_sent = true;
    if (w > 0 && h > 0) {
      auto &sent = t.xdg->sent_sizes;
      if (sent.size() >= 64) sent.erase(sent.begin()); // an app that never confirms
      sent.push_back({serial, w, h});
    }
    t.last = ConfigureToplevel{t.id, w, h, activated, maximized};
  }

  void emit(FrontendEvent ev) {
    std::lock_guard lock(m_EventsMutex);
    m_Events.push_back(std::move(ev));
  }

  // ---- Frame callbacks --------------------------------------------------------

  static int on_frame_timer(void *data) {
    auto *fe = static_cast<Frontend *>(data);
    const std::uint32_t t = now_ms();
    auto ready = std::move(fe->m_ReadyFrames);
    fe->m_ReadyFrames.clear();
    for (auto *cb : ready) {
      fe->m_FrameOwner.erase(cb);
      wl_resource_set_destructor(cb, nullptr);
      wl_callback_send_done(cb, t);
      wl_resource_destroy(cb);
    }
    wl_event_source_timer_update(fe->m_FrameTimer, kFrameIntervalMs);
    return 0;
  }

  static void frame_callback_destroyed(wl_resource *cb) {
    auto *fe = data_of<Frontend>(cb);
    if (const auto it = fe->m_FrameOwner.find(cb); it != fe->m_FrameOwner.end()) {
      if (it->second != nullptr) std::erase(it->second->pending_frames, cb);
      fe->m_FrameOwner.erase(it);
    }
    std::erase(fe->m_ReadyFrames, cb);
  }

  // ---- wl_compositor / wl_surface / wl_region ---------------------------------

  static void bind_compositor(wl_client *client, void *data, std::uint32_t version,
                              std::uint32_t id) {
    static const struct wl_compositor_interface impl = {
        .create_surface = &Frontend::create_surface,
        .create_region = &Frontend::create_region,
    };
    wl_resource *r = wl_resource_create(client, &wl_compositor_interface,
                                        static_cast<int>(version), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    wl_resource_set_implementation(r, &impl, data, nullptr);
  }

  static void create_region(wl_client *client, wl_resource *res, std::uint32_t id) {
    static const struct wl_region_interface impl = {
        .destroy = destroy_resource,
        .add = [](wl_client *, wl_resource *, std::int32_t, std::int32_t,
                  std::int32_t, std::int32_t) {},
        .subtract = [](wl_client *, wl_resource *, std::int32_t, std::int32_t,
                       std::int32_t, std::int32_t) {},
    };
    wl_resource *r = wl_resource_create(client, &wl_region_interface,
                                        wl_resource_get_version(res), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    wl_resource_set_implementation(r, &impl, nullptr, nullptr);
  }

  static void create_surface(wl_client *client, wl_resource *res, std::uint32_t id) {
    static const struct wl_surface_interface impl = {
        .destroy = destroy_resource,
        .attach = &Frontend::surface_attach,
        .damage = [](wl_client *, wl_resource *, std::int32_t, std::int32_t,
                     std::int32_t, std::int32_t) {},
        .frame = &Frontend::surface_frame,
        .set_opaque_region = [](wl_client *, wl_resource *, wl_resource *) {},
        .set_input_region = [](wl_client *, wl_resource *, wl_resource *) {},
        .commit = &Frontend::surface_commit,
        .set_buffer_transform = [](wl_client *, wl_resource *, std::int32_t) {},
        .set_buffer_scale = [](wl_client *, wl_resource *, std::int32_t) {},
        .damage_buffer = [](wl_client *, wl_resource *, std::int32_t, std::int32_t,
                            std::int32_t, std::int32_t) {},
        .offset = [](wl_client *, wl_resource *, std::int32_t, std::int32_t) {},
    };
    auto *fe = data_of<Frontend>(res);
    wl_resource *r = wl_resource_create(client, &wl_surface_interface,
                                        wl_resource_get_version(res), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    auto *s = new Surface;
    s->fe = fe;
    s->res = r;
    s->pending_buffer_destroy.notify = [](wl_listener *l, void *) {
      Surface *sf = wl_container_of(l, sf, pending_buffer_destroy);
      sf->pending_buffer = nullptr;
      wl_list_remove(&sf->pending_buffer_destroy.link);
      wl_list_init(&sf->pending_buffer_destroy.link);
    };
    wl_list_init(&s->pending_buffer_destroy.link);
    wl_resource_set_implementation(r, &impl, s, &Frontend::surface_destroyed);
  }

  static void surface_destroyed(wl_resource *r) {
    auto *s = data_of<Surface>(r);
    wl_list_remove(&s->pending_buffer_destroy.link);
    if (s->fe->m_KeyboardFocus == r) s->fe->m_KeyboardFocus = nullptr;
    if (s->fe->m_PointerFocus == r) s->fe->m_PointerFocus = nullptr;
    if (s->fe->m_FocusBeforeGrab == r) s->fe->m_FocusBeforeGrab = nullptr;
    // Frames still owed to the client are answered on the next tick.
    for (auto *cb : s->pending_frames) {
      s->fe->m_FrameOwner[cb] = nullptr;
      s->fe->m_ReadyFrames.push_back(cb);
    }
    if (s->xdg != nullptr) {
      s->fe->unmap(s->xdg->toplevel);
      if (s->xdg->popup != nullptr) {
        s->fe->popup_released(*s->xdg->popup);
        s->fe->unmap(s->xdg->popup);
      }
      s->xdg->surface = nullptr;
    }
    delete s;
  }

  static void surface_attach(wl_client *, wl_resource *r, wl_resource *buffer,
                             std::int32_t, std::int32_t) {
    auto *s = data_of<Surface>(r);
    wl_list_remove(&s->pending_buffer_destroy.link);
    wl_list_init(&s->pending_buffer_destroy.link);
    s->pending_buffer = buffer;
    s->buffer_changed = true;
    if (buffer != nullptr) {
      wl_resource_add_destroy_listener(buffer, &s->pending_buffer_destroy);
    }
  }

  static void surface_frame(wl_client *client, wl_resource *r, std::uint32_t id) {
    auto *s = data_of<Surface>(r);
    wl_resource *cb = wl_resource_create(client, &wl_callback_interface, 1, id);
    if (cb == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    wl_resource_set_implementation(cb, nullptr, s->fe,
                                   &Frontend::frame_callback_destroyed);
    s->pending_frames.push_back(cb);
    s->fe->m_FrameOwner[cb] = s;
  }

  static void surface_commit(wl_client *, wl_resource *r) {
    auto *s = data_of<Surface>(r);
    s->fe->commit(*s);
  }

  /// Copies a client shm buffer. Wayland's 32-bit formats are little-endian
  /// words: ARGB8888 is B,G,R,A in memory (BGRA8888 here) and XRGB8888 is
  /// B,G,R,X (BGRX8888: the undefined X byte is never read as alpha).
  std::optional<PixelCopy> copy_buffer(wl_resource *buffer, XdgSurface::Geometry geo) {
    wl_shm_buffer *shm = wl_shm_buffer_get(buffer);
    if (shm == nullptr) {
      return std::nullopt; // dmabuf etc. are not supported yet
    }
    PixelCopy px;
    std::int32_t w = wl_shm_buffer_get_width(shm);
    std::int32_t h = wl_shm_buffer_get_height(shm);
    const std::int32_t stride = wl_shm_buffer_get_stride(shm);
    if (w <= 0 || h <= 0 ||
        static_cast<std::uint32_t>(w) > m_Opts.max_buffer_side ||
        static_cast<std::uint32_t>(h) > m_Opts.max_buffer_side) {
      return std::nullopt;
    }
    if (stride < 0 || static_cast<std::size_t>(stride) < static_cast<std::size_t>(w) * 4U) {
      return std::nullopt;
    }
    std::size_t first = 0; // byte offset of the window inside the surface
    if (geo.width > 0) {
      const std::int32_t x0 = std::clamp(geo.x, 0, w - 1), y0 = std::clamp(geo.y, 0, h - 1);
      w = std::clamp(geo.width, 1, w - x0);
      h = std::clamp(geo.height, 1, h - y0);
      first = static_cast<std::size_t>(y0) * static_cast<std::size_t>(stride) +
              static_cast<std::size_t>(x0) * 4U;
    }
    const std::size_t row_bytes = static_cast<std::size_t>(w) * 4U;
    switch (wl_shm_buffer_get_format(shm)) {
    case WL_SHM_FORMAT_ARGB8888: px.format = protocol::PixelFormat::BGRA8888; break;
    case WL_SHM_FORMAT_XRGB8888: px.format = protocol::PixelFormat::BGRX8888; break;
    default: return std::nullopt;
    }
    px.width = static_cast<std::uint32_t>(w);
    px.height = static_cast<std::uint32_t>(h);
    px.stride = static_cast<std::uint32_t>(row_bytes);
    px.bytes.resize(row_bytes * static_cast<std::size_t>(h));
    // begin/end_access turn a SIGBUS from a client that shrank its pool
    // into a client error instead of a compositor crash.
    wl_shm_buffer_begin_access(shm);
    const auto *src = static_cast<const std::uint8_t *>(wl_shm_buffer_get_data(shm)) + first;
    if (static_cast<std::size_t>(stride) == row_bytes) {
      std::memcpy(px.bytes.data(), src, px.bytes.size());
    } else {
      for (std::int32_t y = 0; y < h; ++y) {
        std::memcpy(px.bytes.data() + static_cast<std::size_t>(y) * row_bytes,
                    src + static_cast<std::size_t>(y) * static_cast<std::size_t>(stride),
                    row_bytes);
      }
    }
    wl_shm_buffer_end_access(shm);
    return px;
  }

  void commit(Surface &s) {
    if (s.xdg != nullptr && s.xdg->pending_geo) {
      s.xdg->geo = *std::exchange(s.xdg->pending_geo, std::nullopt);
    }
    std::optional<PixelCopy> pixels;
    bool null_buffer = false;
    if (s.buffer_changed) {
      s.buffer_changed = false;
      if (s.pending_buffer != nullptr) {
        pixels = copy_buffer(s.pending_buffer,
                             s.xdg != nullptr ? s.xdg->geo : XdgSurface::Geometry{});
        wl_buffer_send_release(s.pending_buffer); // already copied
        wl_list_remove(&s.pending_buffer_destroy.link);
        wl_list_init(&s.pending_buffer_destroy.link);
        s.pending_buffer = nullptr;
      } else {
        null_buffer = true;
      }
    }
    for (auto *cb : s.pending_frames) {
      m_FrameOwner.erase(cb);
      m_ReadyFrames.push_back(cb);
    }
    s.pending_frames.clear();

    XdgSurface *xdg = s.xdg;
    if (xdg != nullptr && xdg->popup != nullptr) {
      commit_popup(*xdg->popup, std::move(pixels), null_buffer);
      return;
    }
    if (xdg == nullptr || xdg->toplevel == nullptr) {
      return; // cursor / subsurface / role-less: nothing to show yet
    }
    Toplevel &t = *xdg->toplevel;
    if (!xdg->initial_configure_sent) {
      // First commit of a new toplevel: let the client choose its size.
      send_configure(t, 0, 0, true, false);
      return;
    }
    if (null_buffer && t.mapped) {
      unmap(&t);
      return;
    }
    if (!pixels) {
      return;
    }
    if (!t.mapped) {
      t.mapped = true;
      emit(ToplevelMapped{t.id, t.title, t.app_id, std::move(*pixels)});
    } else {
      const bool own_size = xdg->sent_sizes.empty() && (pixels->width != xdg->acked_width ||
                                                        pixels->height != xdg->acked_height);
      emit(ToplevelCommitted{t.id, std::move(*pixels), own_size});
    }
  }

  void unmap(Toplevel *t) {
    if (t != nullptr && t->mapped) {
      t->mapped = false;
      if (t->xdg != nullptr) t->xdg->reset(); // shown again after a new first commit
      emit(ToplevelUnmapped{t->id});
    }
  }

  void commit_popup(Popup &p, std::optional<PixelCopy> pixels, bool null_buffer) {
    if (!p.xdg->initial_configure_sent) {
      xdg_popup_send_configure(p.res, p.x, p.y, p.width, p.height);
      xdg_surface_send_configure(p.xdg->res, wl_display_next_serial(m_Display));
      p.xdg->initial_configure_sent = true;
      return;
    }
    if (null_buffer && p.mapped) {
      unmap(&p);
      return;
    }
    if (!pixels) return;
    if (!p.mapped) {
      p.mapped = true;
      emit(PopupMapped{p.id, p.parent, p.x, p.y, std::move(*pixels)});
    } else {
      emit(ToplevelCommitted{p.id, std::move(*pixels)});
    }
  }

  void unmap(Popup *p) {
    if (p != nullptr && p->mapped) {
      p->mapped = false;
      if (p->xdg != nullptr) p->xdg->reset();
      emit(ToplevelUnmapped{p->id});
    }
  }

  // ---- Popup grabs (menus): keyboard goes to the top menu; a click
  // anywhere else dismisses them all. --------------------------------------

  void popup_grab(Popup &p) {
    if (p.grabbed) return;
    if (m_PopupGrabs.empty()) m_FocusBeforeGrab = m_KeyboardFocus;
    p.grabbed = true;
    m_PopupGrabs.push_back(&p);
    if (p.xdg != nullptr && p.xdg->surface != nullptr) {
      set_keyboard_focus(p.xdg->surface->res);
    }
  }

  void popup_released(Popup &p) {
    if (!p.grabbed) return;
    p.grabbed = false;
    std::erase(m_PopupGrabs, &p);
    if (!m_PopupGrabs.empty()) {
      Popup *top = m_PopupGrabs.back();
      if (top->xdg != nullptr && top->xdg->surface != nullptr) {
        set_keyboard_focus(top->xdg->surface->res);
      }
    } else {
      set_keyboard_focus(m_FocusBeforeGrab);
      m_FocusBeforeGrab = nullptr;
    }
  }

  void dismiss_popups() {
    // Top-most first, as the protocol requires. Release grabs immediately so a
    // slow or hung client cannot keep keyboard focus hostage.
    auto grabs = m_PopupGrabs;
    for (auto it = grabs.rbegin(); it != grabs.rend(); ++it) {
      Popup *p = *it;
      popup_released(*p);
      xdg_popup_send_popup_done(p->res);
    }
  }

  void handle(const PointerPressed &req) {
    if (m_PopupGrabs.empty()) return;
    for (const Popup *p : m_PopupGrabs) {
      if (p->id == req.target) return; // click inside a menu
    }
    dismiss_popups();
  }

  // ---- wl_subcompositor (stub: subsurfaces are accepted but not shown) -----

  static void bind_subcompositor(wl_client *client, void *, std::uint32_t version,
                                 std::uint32_t id) {
    static const struct wl_subcompositor_interface impl = {
        .destroy = destroy_resource,
        .get_subsurface = [](wl_client *c, wl_resource *res, std::uint32_t sid,
                             wl_resource *, wl_resource *) {
          static const struct wl_subsurface_interface sub_impl = {
              .destroy = destroy_resource,
              .set_position = [](wl_client *, wl_resource *, std::int32_t,
                                 std::int32_t) {},
              .place_above = [](wl_client *, wl_resource *, wl_resource *) {},
              .place_below = [](wl_client *, wl_resource *, wl_resource *) {},
              .set_sync = [](wl_client *, wl_resource *) {},
              .set_desync = [](wl_client *, wl_resource *) {},
          };
          wl_resource *r = wl_resource_create(c, &wl_subsurface_interface,
                                              wl_resource_get_version(res), sid);
          if (r == nullptr) {
            wl_client_post_no_memory(c);
            return;
          }
          wl_resource_set_implementation(r, &sub_impl, nullptr, nullptr);
        },
    };
    wl_resource *r = wl_resource_create(client, &wl_subcompositor_interface,
                                        static_cast<int>(version), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    wl_resource_set_implementation(r, &impl, nullptr, nullptr);
  }

  // ---- wl_output -------------------------------------------------------------

  static void bind_output(wl_client *client, void *data, std::uint32_t version,
                          std::uint32_t id) {
    static const struct wl_output_interface impl = {.release = destroy_resource};
    auto *fe = static_cast<Frontend *>(data);
    wl_resource *r =
        wl_resource_create(client, &wl_output_interface, static_cast<int>(version), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    wl_resource_set_implementation(r, &impl, fe, nullptr);
    const auto w = static_cast<std::int32_t>(fe->m_Opts.output_width);
    const auto h = static_cast<std::int32_t>(fe->m_Opts.output_height);
    wl_output_send_geometry(r, 0, 0, 0, 0, WL_OUTPUT_SUBPIXEL_UNKNOWN, "Giraffa",
                            "Desktop", WL_OUTPUT_TRANSFORM_NORMAL);
    wl_output_send_mode(r, WL_OUTPUT_MODE_CURRENT | WL_OUTPUT_MODE_PREFERRED, w, h,
                        60000);
    if (version >= 2) {
      wl_output_send_scale(r, 1);
      wl_output_send_done(r);
    }
  }

  // ---- wl_seat: one pointer + keyboard -------------------------------------

  static void untrack(std::vector<wl_resource *> &list, wl_resource *r) {
    std::erase(list, r);
  }

  static void bind_seat(wl_client *client, void *data, std::uint32_t version,
                        std::uint32_t id) {
    static const struct wl_pointer_interface pointer_impl = {
        // Client cursors are not shown yet; the compositor keeps its own.
        .set_cursor = [](wl_client *, wl_resource *, std::uint32_t, wl_resource *,
                         std::int32_t, std::int32_t) {},
        .release = destroy_resource,
    };
    static const struct wl_keyboard_interface keyboard_impl = {
        .release = destroy_resource};
    static const struct wl_touch_interface touch_impl = {.release = destroy_resource};
    static const struct wl_seat_interface impl = {
        .get_pointer = [](wl_client *c, wl_resource *res, std::uint32_t pid) {
          auto *fe = data_of<Frontend>(res);
          wl_resource *r = wl_resource_create(c, &wl_pointer_interface,
                                              wl_resource_get_version(res), pid);
          if (r == nullptr) {
            wl_client_post_no_memory(c);
            return;
          }
          wl_resource_set_implementation(r, &pointer_impl, fe, [](wl_resource *rr) {
            untrack(data_of<Frontend>(rr)->m_Pointers, rr);
          });
          fe->m_Pointers.push_back(r);
        },
        .get_keyboard = [](wl_client *c, wl_resource *res, std::uint32_t kid) {
          auto *fe = data_of<Frontend>(res);
          wl_resource *r = wl_resource_create(c, &wl_keyboard_interface,
                                              wl_resource_get_version(res), kid);
          if (r == nullptr) {
            wl_client_post_no_memory(c);
            return;
          }
          wl_resource_set_implementation(r, &keyboard_impl, fe, [](wl_resource *rr) {
            untrack(data_of<Frontend>(rr)->m_Keyboards, rr);
          });
          fe->m_Keyboards.push_back(r);
          fe->send_keymap(r);
          // This client's window already has focus: tell the new keyboard.
          if (fe->m_KeyboardFocus != nullptr &&
              wl_resource_get_client(fe->m_KeyboardFocus) == c) {
            wl_array keys;
            wl_array_init(&keys);
            wl_keyboard_send_enter(r, wl_display_next_serial(fe->m_Display),
                                   fe->m_KeyboardFocus, &keys);
            wl_array_release(&keys);
            const Mods m = fe->mods_now();
            wl_keyboard_send_modifiers(r, wl_display_next_serial(fe->m_Display),
                                       m.depressed, m.latched, m.locked, m.group);
          }
        },
        .get_touch = [](wl_client *c, wl_resource *res, std::uint32_t tid) {
          wl_resource *r = wl_resource_create(c, &wl_touch_interface,
                                              wl_resource_get_version(res), tid);
          if (r == nullptr) {
            wl_client_post_no_memory(c);
            return;
          }
          wl_resource_set_implementation(r, &touch_impl, nullptr, nullptr);
        },
        .release = destroy_resource,
    };
    auto *fe = static_cast<Frontend *>(data);
    wl_resource *r =
        wl_resource_create(client, &wl_seat_interface, static_cast<int>(version), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    wl_resource_set_implementation(r, &impl, fe, nullptr);
    std::uint32_t caps = WL_SEAT_CAPABILITY_POINTER;
    if (fe->has_keyboard()) caps |= WL_SEAT_CAPABILITY_KEYBOARD;
    wl_seat_send_capabilities(r, caps);
    if (version >= WL_SEAT_NAME_SINCE_VERSION) {
      wl_seat_send_name(r, "seat0");
    }
  }

  // ---- xdg_wm_base / xdg_positioner / xdg_surface / xdg_toplevel / popup ----

  static void bind_xdg_wm_base(wl_client *client, void *data, std::uint32_t version,
                               std::uint32_t id) {
    static const struct xdg_wm_base_interface impl = {
        .destroy = destroy_resource,
        .create_positioner = &Frontend::create_positioner,
        .get_xdg_surface = &Frontend::get_xdg_surface,
        .pong = [](wl_client *, wl_resource *res, std::uint32_t serial) {
          auto *fe = data_of<Frontend>(res);
          if (const auto it = fe->m_Pings.find(serial); it != fe->m_Pings.end()) {
            fe->emit(ToplevelAnswered{it->second});
            fe->m_Pings.erase(it);
          }
        },
    };
    wl_resource *r = wl_resource_create(client, &xdg_wm_base_interface,
                                        static_cast<int>(version), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    static_cast<Frontend *>(data)->m_WmBases.push_back(r);
    wl_resource_set_implementation(r, &impl, data, [](wl_resource *rr) {
      std::erase(data_of<Frontend>(rr)->m_WmBases, rr);
    });
  }

  static void create_positioner(wl_client *client, wl_resource *res, std::uint32_t id) {
    static const struct xdg_positioner_interface impl = {
        .destroy = destroy_resource,
        .set_size = [](wl_client *, wl_resource *r, std::int32_t w, std::int32_t h) {
          auto *p = data_of<Positioner>(r);
          p->width = std::max(1, w);
          p->height = std::max(1, h);
        },
        .set_anchor_rect = [](wl_client *, wl_resource *r, std::int32_t x, std::int32_t y,
                              std::int32_t w, std::int32_t h) {
          if (w < 0 || h < 0) {
            wl_resource_post_error(r, XDG_POSITIONER_ERROR_INVALID_INPUT,
                                   "negative anchor rect size");
            return;
          }
          auto *p = data_of<Positioner>(r);
          p->ax = x;
          p->ay = y;
          p->aw = w;
          p->ah = h;
        },
        .set_anchor = [](wl_client *, wl_resource *r, std::uint32_t a) {
          data_of<Positioner>(r)->anchor = a;
        },
        .set_gravity = [](wl_client *, wl_resource *r, std::uint32_t g) {
          data_of<Positioner>(r)->gravity = g;
        },
        // Constraints are applied on screen by the host (slide into the workarea).
        .set_constraint_adjustment = [](wl_client *, wl_resource *, std::uint32_t) {},
        .set_offset = [](wl_client *, wl_resource *r, std::int32_t x, std::int32_t y) {
          auto *p = data_of<Positioner>(r);
          p->off_x = x;
          p->off_y = y;
        },
        .set_reactive = [](wl_client *, wl_resource *) {},
        .set_parent_size = [](wl_client *, wl_resource *, std::int32_t, std::int32_t) {},
        .set_parent_configure = [](wl_client *, wl_resource *, std::uint32_t) {},
    };
    wl_resource *r = wl_resource_create(client, &xdg_positioner_interface,
                                        wl_resource_get_version(res), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    wl_resource_set_implementation(r, &impl, new Positioner, [](wl_resource *rr) {
      delete data_of<Positioner>(rr);
    });
  }

  static void get_xdg_surface(wl_client *client, wl_resource *res, std::uint32_t id,
                              wl_resource *surface) {
    static const struct xdg_surface_interface impl = {
        .destroy = destroy_resource,
        .get_toplevel = &Frontend::get_toplevel,
        .get_popup = &Frontend::get_popup,
        .set_window_geometry = [](wl_client *, wl_resource *r, std::int32_t x,
                                  std::int32_t y, std::int32_t w, std::int32_t h) {
          if (w <= 0 || h <= 0) return;
          data_of<XdgSurface>(r)->pending_geo = XdgSurface::Geometry{x, y, w, h};
        },
        .ack_configure = [](wl_client *, wl_resource *r, std::uint32_t serial) {
          auto *xs = data_of<XdgSurface>(r);
          const auto it = std::find_if(xs->sent_sizes.begin(), xs->sent_sizes.end(),
                                       [&](const auto &c) { return c.serial == serial; });
          if (it != xs->sent_sizes.end()) { // confirms the earlier ones too
            xs->acked_width = it->width;
            xs->acked_height = it->height;
            xs->sent_sizes.erase(xs->sent_sizes.begin(), it + 1);
          }
        },
    };
    auto *s = data_of<Surface>(surface);
    if (s->xdg != nullptr) {
      wl_resource_post_error(res, XDG_WM_BASE_ERROR_ROLE,
                             "wl_surface already has an xdg_surface");
      return;
    }
    wl_resource *r = wl_resource_create(client, &xdg_surface_interface,
                                        wl_resource_get_version(res), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    auto *x = new XdgSurface;
    x->fe = data_of<Frontend>(res);
    x->res = r;
    x->surface = s;
    s->xdg = x;
    wl_resource_set_implementation(r, &impl, x, [](wl_resource *rr) {
      auto *xs = data_of<XdgSurface>(rr);
      if (xs->toplevel != nullptr) {
        xs->fe->unmap(xs->toplevel);
        xs->toplevel->xdg = nullptr;
      }
      if (xs->popup != nullptr) {
        xs->fe->unmap(xs->popup);
        xs->popup->xdg = nullptr;
      }
      if (xs->role_id != 0) xs->fe->m_Roles.erase(xs->role_id);
      if (xs->surface != nullptr) xs->surface->xdg = nullptr;
      delete xs;
    });
  }

  using State = ToplevelStateRequested::What;

  /// Every state request must be answered with a configure, also a refusal.
  static void repeat_configure(Toplevel &t) {
    if (t.mapped) {
      const ConfigureToplevel c = t.last;
      t.fe->send_configure(t, c.width, c.height, c.activated, c.maximized);
    }
  }

  static void request_state(wl_resource *r, State what) {
    auto *t = data_of<Toplevel>(r);
    if (!t->mapped) return; // the first configure is still to come
    const bool same = what != State::Minimize && t->last.maximized == (what == State::Maximize);
    if (same) {
      repeat_configure(*t);
    } else {
      t->fe->emit(ToplevelStateRequested{t->id, what});
    }
  }

  static void get_toplevel(wl_client *client, wl_resource *res, std::uint32_t id) {
    static const struct xdg_toplevel_interface impl = {
        .destroy = destroy_resource,
        .set_parent = [](wl_client *, wl_resource *, wl_resource *) {},
        .set_title = [](wl_client *, wl_resource *r, const char *title) {
          auto *t = data_of<Toplevel>(r);
          t->title = title ? title : "";
          if (t->mapped) t->fe->emit(ToplevelTitleChanged{t->id, t->title});
        },
        .set_app_id = [](wl_client *, wl_resource *r, const char *app_id) {
          auto *t = data_of<Toplevel>(r);
          t->app_id = app_id ? app_id : "";
          if (t->mapped) t->fe->emit(ToplevelAppIdChanged{t->id, t->app_id});
        },
        .show_window_menu = [](wl_client *, wl_resource *, wl_resource *, std::uint32_t,
                               std::int32_t, std::int32_t) {},
        .move = [](wl_client *, wl_resource *, wl_resource *, std::uint32_t) {},
        .resize = [](wl_client *, wl_resource *, wl_resource *, std::uint32_t,
                     std::uint32_t) {},
        .set_max_size = [](wl_client *, wl_resource *, std::int32_t, std::int32_t) {},
        .set_min_size = [](wl_client *, wl_resource *, std::int32_t, std::int32_t) {},
        .set_maximized = [](wl_client *, wl_resource *r) { request_state(r, State::Maximize); },
        .unset_maximized = [](wl_client *,
                              wl_resource *r) { request_state(r, State::Unmaximize); },
        // Not supported: the app hears that the window stays as it is.
        .set_fullscreen = [](wl_client *, wl_resource *r,
                             wl_resource *) { repeat_configure(*data_of<Toplevel>(r)); },
        .unset_fullscreen = [](wl_client *,
                               wl_resource *r) { repeat_configure(*data_of<Toplevel>(r)); },
        .set_minimized = [](wl_client *, wl_resource *r) { request_state(r, State::Minimize); },
    };
    auto *x = data_of<XdgSurface>(res);
    if (x->toplevel != nullptr || x->popup != nullptr) {
      wl_resource_post_error(res, XDG_SURFACE_ERROR_ALREADY_CONSTRUCTED,
                             "xdg_surface already has a role object");
      return;
    }
    wl_resource *r = wl_resource_create(client, &xdg_toplevel_interface,
                                        wl_resource_get_version(res), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    auto *t = new Toplevel;
    t->fe = x->fe;
    t->res = r;
    t->xdg = x;
    t->id = raster::surface_id_base(kWaylandClientId) + (++x->fe->m_NextSurfaceSeq);
    x->toplevel = t;
    x->role_id = t->id;
    x->fe->m_Toplevels[t->id] = t;
    x->fe->m_Roles[t->id] = x;
    wl_resource_set_implementation(r, &impl, t, [](wl_resource *rr) {
      auto *tl = data_of<Toplevel>(rr);
      tl->fe->unmap(tl);
      tl->fe->m_Toplevels.erase(tl->id);
      tl->fe->m_Roles.erase(tl->id);
      std::erase_if(tl->fe->m_Pings,
                    [&](const auto &p) { return p.second == tl->id; });
      if (tl->decoration_res != nullptr) {
        wl_resource_set_user_data(tl->decoration_res, nullptr);
        tl->decoration_res = nullptr;
      }
      if (tl->xdg != nullptr) {
        if (tl->xdg->role_id == tl->id) tl->xdg->role_id = 0;
        tl->xdg->toplevel = nullptr;
        tl->xdg->reset();
      }
      delete tl;
    });
  }

  /// Menus, tooltips, combo-box lists: placed by the positioner relative to
  /// the parent surface; the host keeps them on screen.
  static void get_popup(wl_client *client, wl_resource *res, std::uint32_t id,
                        wl_resource *parent, wl_resource *positioner) {
    static const struct xdg_popup_interface impl = {
        .destroy = destroy_resource,
        .grab = [](wl_client *, wl_resource *r, wl_resource *, std::uint32_t) {
          auto *p = data_of<Popup>(r);
          p->fe->popup_grab(*p);
        },
        .reposition = [](wl_client *, wl_resource *r, wl_resource *pos, std::uint32_t token) {
          auto *p = data_of<Popup>(r);
          const auto &pp = *data_of<Positioner>(pos);
          const auto [rx, ry] = place(pp);
          p->x = rx;
          p->y = ry;
          p->width = pp.width;
          p->height = pp.height;
          xdg_popup_send_repositioned(r, token);
          xdg_popup_send_configure(r, p->x, p->y, p->width, p->height);
          if (p->xdg != nullptr) {
            xdg_surface_send_configure(p->xdg->res, wl_display_next_serial(p->fe->m_Display));
          }
        },
    };
    auto *x = data_of<XdgSurface>(res);
    if (x->toplevel != nullptr || x->popup != nullptr) {
      wl_resource_post_error(res, XDG_SURFACE_ERROR_ALREADY_CONSTRUCTED,
                             "xdg_surface already has a role object");
      return;
    }
    wl_resource *r = wl_resource_create(client, &xdg_popup_interface,
                                        wl_resource_get_version(res), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    auto *fe = x->fe;
    auto *p = new Popup;
    p->fe = fe;
    p->res = r;
    p->xdg = x;
    p->id = raster::surface_id_base(kWaylandClientId) + (++fe->m_NextSurfaceSeq);
    const XdgSurface *px = parent ? data_of<XdgSurface>(parent) : nullptr;
    p->parent = px ? px->role_id : 0;
    const auto &pos = *data_of<Positioner>(positioner);
    const auto [rx, ry] = place(pos);
    p->x = rx; // relative to the parent's window geometry, like on screen
    p->y = ry;
    p->width = pos.width;
    p->height = pos.height;
    x->popup = p;
    x->role_id = p->id;
    fe->m_Roles[p->id] = x;
    wl_resource_set_implementation(r, &impl, p, [](wl_resource *rr) {
      auto *pp = data_of<Popup>(rr);
      pp->fe->popup_released(*pp);
      pp->fe->unmap(pp);
      pp->fe->m_Roles.erase(pp->id);
      if (pp->xdg != nullptr) {
        if (pp->xdg->role_id == pp->id) pp->xdg->role_id = 0;
        pp->xdg->popup = nullptr;
        pp->xdg->reset();
      }
      delete pp;
    });
    if (p->parent == 0) {
      xdg_popup_send_popup_done(r); // no parent we know (layer shell etc.)
    }
  }

  // ---- zxdg_decoration_manager_v1: always server-side decorations -----------

  static void bind_decoration_manager(wl_client *client, void *data, std::uint32_t version,
                                      std::uint32_t id) {
    static const struct zxdg_toplevel_decoration_v1_interface deco_impl = {
        .destroy = destroy_resource,
        .set_mode = [](wl_client *, wl_resource *r, std::uint32_t) { send_server_side(r); },
        .unset_mode = [](wl_client *, wl_resource *r) { send_server_side(r); },
    };
    static const struct zxdg_decoration_manager_v1_interface impl = {
        .destroy = destroy_resource,
        .get_toplevel_decoration = [](wl_client *c, wl_resource *res, std::uint32_t did,
                                      wl_resource *toplevel) {
          auto *tl = data_of<Toplevel>(toplevel);
          if (tl != nullptr && tl->decoration_res != nullptr) {
            wl_resource_post_error(res, ZXDG_TOPLEVEL_DECORATION_V1_ERROR_ALREADY_CONSTRUCTED,
                                   "toplevel already has a decoration object");
            return;
          }
          wl_resource *r = wl_resource_create(c, &zxdg_toplevel_decoration_v1_interface,
                                              wl_resource_get_version(res), did);
          if (r == nullptr) {
            wl_client_post_no_memory(c);
            return;
          }
          if (tl != nullptr) tl->decoration_res = r;
          wl_resource_set_implementation(r, &deco_impl, tl, [](wl_resource *dr) {
            if (auto *t = data_of<Toplevel>(dr); t != nullptr && t->decoration_res == dr) {
              t->decoration_res = nullptr;
            }
          });
          send_server_side(r);
        },
    };
    wl_resource *r = wl_resource_create(client, &zxdg_decoration_manager_v1_interface,
                                        static_cast<int>(version), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    wl_resource_set_implementation(r, &impl, data, nullptr);
  }

  /// GiraffaDesktop draws the title bar (themed chrome) for every window.
  static void send_server_side(wl_resource *deco) {
    zxdg_toplevel_decoration_v1_send_configure(deco,
                                               ZXDG_TOPLEVEL_DECORATION_V1_MODE_SERVER_SIDE);
    // A mode change after the first configure needs a new xdg_surface configure.
    auto *t = data_of<Toplevel>(deco);
    if (t != nullptr && t->xdg != nullptr && t->xdg->initial_configure_sent) {
      xdg_surface_send_configure(t->xdg->res, wl_display_next_serial(t->fe->m_Display));
    }
  }

  // ---- wp_cursor_shape_manager_v1: apps name a cursor, the shell draws it ---

  static void bind_cursor_shape(wl_client *client, void *data, std::uint32_t version,
                                std::uint32_t id) {
    static const struct wp_cursor_shape_device_v1_interface dev_impl = {
        .destroy = destroy_resource,
        .set_shape = [](wl_client *c, wl_resource *r, std::uint32_t, std::uint32_t shape) {
          data_of<Frontend>(r)->set_cursor_shape(c, shape);
        },
    };
    static const struct wp_cursor_shape_manager_v1_interface impl = {
        .destroy = destroy_resource,
        .get_pointer = [](wl_client *c, wl_resource *res, std::uint32_t did, wl_resource *) {
          wl_resource *r = wl_resource_create(c, &wp_cursor_shape_device_v1_interface,
                                              wl_resource_get_version(res), did);
          if (r == nullptr) {
            wl_client_post_no_memory(c);
            return;
          }
          wl_resource_set_implementation(r, &dev_impl, data_of<Frontend>(res), nullptr);
        },
        .get_tablet_tool_v2 = [](wl_client *c, wl_resource *res, std::uint32_t did,
                                 wl_resource *) {
          wl_resource *r = wl_resource_create(c, &wp_cursor_shape_device_v1_interface,
                                              wl_resource_get_version(res), did);
          if (r == nullptr) {
            wl_client_post_no_memory(c);
            return;
          }
          wl_resource_set_implementation(r, &dev_impl, data_of<Frontend>(res), nullptr);
        },
    };
    wl_resource *r = wl_resource_create(client, &wp_cursor_shape_manager_v1_interface,
                                        static_cast<int>(version), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    wl_resource_set_implementation(r, &impl, data, nullptr);
  }

  /// Shape enum -> CSS cursor name: the protocol's names with '-' for '_'.
  static std::string css_cursor_name(std::uint32_t shape) {
    static constexpr const char *kNames[] = {
        "",           "default",     "context-menu", "help",        "pointer",
        "progress",   "wait",        "cell",         "crosshair",   "text",
        "vertical-text", "alias",    "copy",         "move",        "no-drop",
        "not-allowed", "grab",       "grabbing",     "e-resize",    "n-resize",
        "ne-resize",  "nw-resize",   "s-resize",     "se-resize",   "sw-resize",
        "w-resize",   "ew-resize",   "ns-resize",    "nesw-resize", "nwse-resize",
        "col-resize", "row-resize",  "all-scroll",   "zoom-in",     "zoom-out",
        "default",    "all-scroll"};
    return shape < std::size(kNames) && shape != 0 ? kNames[shape] : "default";
  }

  void set_cursor_shape(wl_client *client, std::uint32_t shape) {
    // Only the app under the pointer may change the cursor.
    if (m_PointerFocus == nullptr || wl_resource_get_client(m_PointerFocus) != client) {
      return;
    }
    const auto *s = data_of<Surface>(m_PointerFocus);
    if (s->xdg != nullptr && s->xdg->role_id != 0) {
      emit(CursorChanged{s->xdg->role_id, css_cursor_name(shape)});
    }
  }

  // ---- xdg_activation_v1: "bring me to front" becomes a mark in the panel ---

  static void bind_activation(wl_client *client, void *data, std::uint32_t version,
                              std::uint32_t id) {
    static const struct xdg_activation_token_v1_interface token_impl = {
        .set_serial = [](wl_client *, wl_resource *, std::uint32_t, wl_resource *) {},
        .set_app_id = [](wl_client *, wl_resource *, const char *) {},
        .set_surface = [](wl_client *, wl_resource *, wl_resource *) {},
        .commit =
            [](wl_client *, wl_resource *r) {
              auto *fe = data_of<Frontend>(r);
              if (fe == nullptr) {
                wl_resource_post_error(r, XDG_ACTIVATION_TOKEN_V1_ERROR_ALREADY_USED,
                                       "token already committed");
                return;
              }
              // Tokens grant nothing here, so they need not be secret.
              const std::string token = "giraffa-" + std::to_string(++fe->m_TokenSeq);
              xdg_activation_token_v1_send_done(r, token.c_str());
              wl_resource_set_user_data(r, nullptr);
            },
        .destroy = destroy_resource,
    };
    static const struct xdg_activation_v1_interface impl = {
        .destroy = destroy_resource,
        .get_activation_token =
            [](wl_client *c, wl_resource *res, std::uint32_t tid) {
              auto *r = wl_resource_create(c, &xdg_activation_token_v1_interface,
                                           wl_resource_get_version(res), tid);
              if (r == nullptr) {
                wl_client_post_no_memory(c);
                return;
              }
              wl_resource_set_implementation(r, &token_impl, data_of<Frontend>(res),
                                             nullptr);
            },
        .activate =
            [](wl_client *, wl_resource *res, const char *, wl_resource *surface) {
              const auto *s = data_of<Surface>(surface);
              if (s != nullptr && s->xdg != nullptr && s->xdg->toplevel != nullptr &&
                  s->xdg->toplevel->mapped) {
                data_of<Frontend>(res)->emit(
                    ToplevelAttentionRequested{s->xdg->toplevel->id});
              }
            },
    };
    wl_resource *r = wl_resource_create(client, &xdg_activation_v1_interface,
                                        static_cast<int>(version), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    wl_resource_set_implementation(r, &impl, data, nullptr);
  }
  std::uint64_t m_TokenSeq = 0;

  // ---- wl_data_device_manager: accepted, no transfers yet -------------------
  // (The DE's clipboard / drag-and-drop between Wayland and Giraffa apps will
  // live here; toolkits only need the objects to exist for now.)

  static void bind_data_device_manager(wl_client *client, void *, std::uint32_t version,
                                       std::uint32_t id) {
    static const struct wl_data_source_interface source_impl = {
        .offer = [](wl_client *, wl_resource *, const char *) {},
        .destroy = destroy_resource,
        .set_actions = [](wl_client *, wl_resource *, std::uint32_t) {},
    };
    static const struct wl_data_device_interface device_impl = {
        // Cancelled at once: an app left waiting believes it is still dragging.
        .start_drag = [](wl_client *, wl_resource *, wl_resource *source, wl_resource *,
                         wl_resource *, std::uint32_t) {
          if (source != nullptr) wl_data_source_send_cancelled(source);
        },
        .set_selection = [](wl_client *, wl_resource *, wl_resource *, std::uint32_t) {},
        .release = destroy_resource,
    };
    static const struct wl_data_device_manager_interface impl = {
        .create_data_source = [](wl_client *c, wl_resource *res, std::uint32_t sid) {
          wl_resource *r = wl_resource_create(c, &wl_data_source_interface,
                                              wl_resource_get_version(res), sid);
          if (r == nullptr) {
            wl_client_post_no_memory(c);
            return;
          }
          wl_resource_set_implementation(r, &source_impl, nullptr, nullptr);
        },
        .get_data_device = [](wl_client *c, wl_resource *res, std::uint32_t did,
                              wl_resource *) {
          wl_resource *r = wl_resource_create(c, &wl_data_device_interface,
                                              wl_resource_get_version(res), did);
          if (r == nullptr) {
            wl_client_post_no_memory(c);
            return;
          }
          wl_resource_set_implementation(r, &device_impl, nullptr, nullptr);
        },
    };
    wl_resource *r = wl_resource_create(client, &wl_data_device_manager_interface,
                                        static_cast<int>(version), id);
    if (r == nullptr) {
      wl_client_post_no_memory(client);
      return;
    }
    wl_resource_set_implementation(r, &impl, nullptr, nullptr);
  }

  FrontendOptions m_Opts;
  wl_display *m_Display = nullptr;
  wl_event_loop *m_Loop = nullptr;
  wl_event_source *m_FrameTimer = nullptr;
  wl_event_source *m_WakeSource = nullptr;
  wl_listener m_ClientCreatedListener{};
  std::atomic<std::size_t> m_ClientCount{0};
  int m_WakeFd = -1;

  std::uint64_t m_NextSurfaceSeq = 0;
  std::unordered_map<raster::SurfaceId, Toplevel *> m_Toplevels;
  std::unordered_map<raster::SurfaceId, XdgSurface *> m_Roles; // toplevels + popups
  std::vector<wl_resource *> m_WmBases;
  std::unordered_map<std::uint32_t, raster::SurfaceId> m_Pings; // serial -> window
  std::vector<Popup *> m_PopupGrabs;  // open menus, bottom to top
  wl_resource *m_FocusBeforeGrab = nullptr;
  std::vector<wl_resource *> m_ReadyFrames;

  // Input
  xkb_context *m_Xkb = nullptr;
  xkb_keymap *m_Keymap = nullptr;
  std::string m_KeymapString;
  xkb_mod_index_t m_ModShift = XKB_MOD_INVALID, m_ModCtrl = XKB_MOD_INVALID,
                  m_ModAlt = XKB_MOD_INVALID, m_ModLogo = XKB_MOD_INVALID,
                  m_ModCaps = XKB_MOD_INVALID, m_ModNum = XKB_MOD_INVALID;
  Mods m_SentMods;
  std::vector<wl_resource *> m_Pointers;
  std::vector<wl_resource *> m_Keyboards;
  wl_resource *m_PointerFocus = nullptr;
  wl_resource *m_KeyboardFocus = nullptr;
  std::unordered_map<wl_resource *, Surface *> m_FrameOwner;

  std::mutex m_EventsMutex;
  std::vector<FrontendEvent> m_Events;
  std::mutex m_RequestsMutex;
  std::deque<HostRequest> m_Requests;
};

} // namespace

std::unique_ptr<WaylandFrontend> WaylandFrontend::create(FrontendOptions opts) {
  auto fe = std::make_unique<Frontend>(opts);
  if (!fe->init()) {
    return nullptr;
  }
  return fe;
}

} // namespace giraffa::wayland
