// Wayland frontend, milestone 1: a real libwayland-client talks to the
// frontend over a socketpair in this process (no $WAYLAND_DISPLAY, no socket
// files); both ends are pumped from one thread.
#include <giraffa/input/input_source.hxx>
#include <giraffa/raster/surface_content.hxx>
#include <giraffa/wayland/frontend.hxx>
#include <giraffa/wayland/scene_bridge.hxx>
#include <giraffa/wm/window_manager.hxx>

#include "cursor-shape-v1-client-protocol.h"
#include "xdg-activation-v1-client-protocol.h"
#include "xdg-decoration-client-protocol.h"
#include "xdg-shell-client-protocol.h"

#include <wayland-client.h>

#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

using namespace giraffa;

void require(bool ok, const char *expr, int line) {
  if (!ok) {
    std::cerr << "[FAIL] line " << line << ": " << expr << '\n';
    std::exit(1);
  }
}
#define CHECK(expr) require((expr), #expr, __LINE__)

struct TestClient {
  wl_display *display = nullptr;
  wl_registry *registry = nullptr;
  wl_compositor *compositor = nullptr;
  wl_shm *shm = nullptr;
  xdg_wm_base *wm_base = nullptr;
  wl_output *output = nullptr;
  wl_seat *seat = nullptr;
  zxdg_decoration_manager_v1 *deco_mgr = nullptr;
  wp_cursor_shape_manager_v1 *cursor_mgr = nullptr;
  wl_data_device_manager *ddm = nullptr;
  xdg_activation_v1 *activation = nullptr;
  wl_surface *surface = nullptr;
  xdg_surface *xsurface = nullptr;
  xdg_toplevel *toplevel = nullptr;

  std::uint32_t last_serial = 0;
  int configures = 0;
  std::int32_t cfg_w = -1, cfg_h = -1;
  bool cfg_activated = false, cfg_maximized = false;
  bool closed = false;
  bool hung = false; // does not answer pings
  int frames_done = 0;
  int buffers_released = 0;
};

const xdg_wm_base_listener kWmBase = {
    .ping =
        [](void *data, xdg_wm_base *base, std::uint32_t serial) {
          if (!static_cast<TestClient *>(data)->hung) xdg_wm_base_pong(base, serial);
        },
};

const wl_registry_listener kRegistry = {
    .global =
        [](void *data, wl_registry *reg, std::uint32_t name, const char *iface,
           std::uint32_t) {
          auto *c = static_cast<TestClient *>(data);
          const std::string i = iface;
          if (i == "wl_compositor") {
            c->compositor = static_cast<wl_compositor *>(
                wl_registry_bind(reg, name, &wl_compositor_interface, 4));
          } else if (i == "wl_shm") {
            c->shm = static_cast<wl_shm *>(wl_registry_bind(reg, name, &wl_shm_interface, 1));
          } else if (i == "xdg_wm_base") {
            c->wm_base = static_cast<xdg_wm_base *>(
                wl_registry_bind(reg, name, &xdg_wm_base_interface, 1));
            xdg_wm_base_add_listener(c->wm_base, &kWmBase, c);
          } else if (i == "wl_output") {
            c->output = static_cast<wl_output *>(
                wl_registry_bind(reg, name, &wl_output_interface, 2));
          } else if (i == "zxdg_decoration_manager_v1") {
            c->deco_mgr = static_cast<zxdg_decoration_manager_v1 *>(
                wl_registry_bind(reg, name, &zxdg_decoration_manager_v1_interface, 1));
          } else if (i == "wp_cursor_shape_manager_v1") {
            c->cursor_mgr = static_cast<wp_cursor_shape_manager_v1 *>(
                wl_registry_bind(reg, name, &wp_cursor_shape_manager_v1_interface, 1));
          } else if (i == "xdg_activation_v1") {
            c->activation = static_cast<xdg_activation_v1 *>(
                wl_registry_bind(reg, name, &xdg_activation_v1_interface, 1));
          } else if (i == "wl_data_device_manager") {
            c->ddm = static_cast<wl_data_device_manager *>(
                wl_registry_bind(reg, name, &wl_data_device_manager_interface, 3));
          } else if (i == "wl_seat") {
            c->seat = static_cast<wl_seat *>(wl_registry_bind(reg, name, &wl_seat_interface, 5));
          }
        },
    .global_remove = [](void *, wl_registry *, std::uint32_t) {},
};

const xdg_surface_listener kXdgSurface = {
    .configure =
        [](void *data, xdg_surface *, std::uint32_t serial) {
          auto *c = static_cast<TestClient *>(data);
          c->last_serial = serial;
          ++c->configures;
        },
};

const xdg_toplevel_listener kToplevel = {
    .configure =
        [](void *data, xdg_toplevel *, std::int32_t w, std::int32_t h, wl_array *states) {
          auto *c = static_cast<TestClient *>(data);
          c->cfg_w = w;
          c->cfg_h = h;
          c->cfg_activated = c->cfg_maximized = false;
          const auto *s = static_cast<const std::uint32_t *>(states->data);
          for (std::size_t k = 0; k < states->size / sizeof(std::uint32_t); ++k) {
            c->cfg_activated |= s[k] == XDG_TOPLEVEL_STATE_ACTIVATED;
            c->cfg_maximized |= s[k] == XDG_TOPLEVEL_STATE_MAXIMIZED;
          }
        },
    .close = [](void *data, xdg_toplevel *) { static_cast<TestClient *>(data)->closed = true; },
    .configure_bounds = [](void *, xdg_toplevel *, std::int32_t, std::int32_t) {},
    .wm_capabilities = [](void *, xdg_toplevel *, wl_array *) {},
};

const wl_callback_listener kFrame = {
    .done =
        [](void *data, wl_callback *cb, std::uint32_t) {
          ++static_cast<TestClient *>(data)->frames_done;
          wl_callback_destroy(cb);
        },
};

const wl_buffer_listener kBuffer = {
    .release =
        [](void *data, wl_buffer *) { ++static_cast<TestClient *>(data)->buffers_released; },
};

/// Non-blocking client pump: send requests, read whatever arrived, dispatch.
void pump_client(TestClient &c) {
  wl_display_flush(c.display);
  while (wl_display_prepare_read(c.display) != 0) {
    wl_display_dispatch_pending(c.display);
  }
  pollfd p{wl_display_get_fd(c.display), POLLIN, 0};
  if (::poll(&p, 1, 0) > 0) {
    wl_display_read_events(c.display);
  } else {
    wl_display_cancel_read(c.display);
  }
  wl_display_dispatch_pending(c.display);
  wl_display_flush(c.display);
}

template <class Pred>
bool pump_until(wayland::WaylandFrontend &fe, TestClient &c, Pred pred, int max_iters = 200) {
  for (int i = 0; i < max_iters; ++i) {
    pump_client(c);
    fe.dispatch(2);
    pump_client(c);
    if (pred()) return true;
  }
  return false;
}

/// XRGB8888 buffer of one colour; the X byte is left at 0 on purpose: it is
/// "undefined" in Wayland and must never show up as transparency.
wl_buffer *make_buffer(TestClient &c, int w, int h, std::uint32_t xrgb) {
  const int stride = w * 4;
  const int size = stride * h;
  const int fd = ::memfd_create("giraffa-test-shm", MFD_CLOEXEC);
  CHECK(fd >= 0 && ::ftruncate(fd, size) == 0);
  auto *px = static_cast<std::uint32_t *>(
      ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
  CHECK(px != MAP_FAILED);
  for (int i = 0; i < w * h; ++i) px[i] = xrgb & 0x00FFFFFFU;
  ::munmap(px, size);
  wl_shm_pool *pool = wl_shm_create_pool(c.shm, fd, size);
  wl_buffer *buf = wl_shm_pool_create_buffer(pool, 0, w, h, stride, WL_SHM_FORMAT_XRGB8888);
  wl_shm_pool_destroy(pool);
  ::close(fd);
  wl_buffer_add_listener(buf, &kBuffer, &c);
  return buf;
}

void test_first_window() {
  std::cout << "1) A Wayland toplevel becomes a themed GiraffaDesktop window...\n";
  auto fe = wayland::WaylandFrontend::create({1280, 720});
  CHECK(fe != nullptr);

  int sv[2];
  CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(fe->add_client_fd(sv[0]));
  TestClient c;
  c.display = wl_display_connect_to_fd(sv[1]);
  CHECK(c.display != nullptr);
  c.registry = wl_display_get_registry(c.display);
  wl_registry_add_listener(c.registry, &kRegistry, &c);
  CHECK(pump_until(*fe, c, [&] {
    return c.compositor && c.shm && c.wm_base && c.output && c.seat;
  }));
  CHECK(fe->client_count() == 1);

  c.surface = wl_compositor_create_surface(c.compositor);
  c.xsurface = xdg_wm_base_get_xdg_surface(c.wm_base, c.surface);
  xdg_surface_add_listener(c.xsurface, &kXdgSurface, &c);
  c.toplevel = xdg_surface_get_toplevel(c.xsurface);
  xdg_toplevel_add_listener(c.toplevel, &kToplevel, &c);
  xdg_toplevel_set_title(c.toplevel, "Wayland Test");
  xdg_toplevel_set_app_id(c.toplevel, "org.example.wltest");
  wl_surface_commit(c.surface); // initial empty commit -> configure
  CHECK(pump_until(*fe, c, [&] { return c.configures == 1; }));
  CHECK(c.cfg_w == 0 && c.cfg_h == 0); // the client picks its size
  CHECK(fe->take_events().empty());     // not mapped before a buffer

  xdg_surface_ack_configure(c.xsurface, c.last_serial);
  wl_buffer *buf = make_buffer(c, 64, 48, 0x336699);
  wl_surface_attach(c.surface, buf, 0, 0);
  wl_surface_damage_buffer(c.surface, 0, 0, 64, 48);
  wl_callback_add_listener(wl_surface_frame(c.surface), &kFrame, &c);
  wl_surface_commit(c.surface);
  std::vector<wayland::FrontendEvent> events;
  CHECK(pump_until(*fe, c, [&] {
    for (auto &e : fe->take_events()) events.push_back(std::move(e));
    return !events.empty();
  }));
  CHECK(c.buffers_released == 0 || c.buffers_released == 1);
  CHECK(pump_until(*fe, c, [&] { return c.buffers_released == 1; })); // copied
  CHECK(pump_until(*fe, c, [&] { return c.frames_done == 1; }));      // frame done

  // Apply on the "WM thread": the scene gets a Wayland-origin window.
  raster::CompositorScene scene;
  wm::WindowManager wm(scene, raster::RectF{0, 40, 1280, 680}, 2);
  CHECK(events.size() == 1);
  const auto *mapped = std::get_if<wayland::ToplevelMapped>(&events[0]);
  CHECK(mapped != nullptr);
  CHECK(wayland::is_wayland_surface(mapped->id));
  CHECK(mapped->title == "Wayland Test" && mapped->app_id == "org.example.wltest");
  const auto out = wayland::apply_frontend_event(scene, events[0]);
  CHECK(out.created == mapped->id);
  wm.manage_window(mapped->id);
  CHECK(wm.workspaces().workspace_of(mapped->id).has_value());
  const auto *w = scene.find_window(mapped->id);
  CHECK(w != nullptr && w->origin == raster::ClientOrigin::Wayland);
  CHECK(w->title == "Wayland Test" && w->app_id == "org.example.wltest");
  CHECK(w->chrome != nullptr); // themed title bar from GiraffaDesktop
  const auto cr = w->content_rect_local();
  CHECK(std::abs(cr.width - 64.0f) < 0.5f && std::abs(cr.height - 48.0f) < 0.5f);
  const auto *pc = dynamic_cast<const raster::PixelSurfaceContent *>(w->content.get());
  CHECK(pc != nullptr);
  const auto &bmp = pc->rgba_bitmap();
  CHECK(bmp.width == 64 && bmp.height == 48);
  CHECK(bmp.rgba[0] == 0x33 && bmp.rgba[1] == 0x66 && bmp.rgba[2] == 0x99);
  CHECK(bmp.rgba[3] == 255); // XRGB: opaque, whatever the X byte holds
  wl_buffer_destroy(buf);

  // Title change after mapping.
  xdg_toplevel_set_title(c.toplevel, "Renamed");
  events.clear();
  CHECK(pump_until(*fe, c, [&] {
    for (auto &e : fe->take_events()) events.push_back(std::move(e));
    return !events.empty();
  }));
  CHECK(wayland::apply_frontend_event(scene, events[0]).retitled == mapped->id);
  CHECK(scene.find_window(mapped->id)->title == "Renamed");

  // Scene -> client: configure on resize / maximize, close on the X button.
  const auto req = wayland::host_request_for(raster::SceneWindowConfigured{
      mapped->id, 300, 200, 1.0f, true, true});
  CHECK(req.has_value());
  fe->post(*req);
  CHECK(pump_until(*fe, c, [&] { return c.configures == 2; }));
  CHECK(c.cfg_w == 300 && c.cfg_h == 200 && c.cfg_activated && c.cfg_maximized);
  CHECK(!wayland::host_request_for(raster::SceneWindowConfigured{42, 1, 1}).has_value());

  // A frame drawn before the app heard of the new size, and then one of exactly
  // that size, leave the window as the shell made it.
  scene.find_window(mapped->id)->maximized = false;
  auto send_frame = [&](int fw, int fh) {
    wl_buffer *b = make_buffer(c, fw, fh, 0x00FF00);
    wl_surface_attach(c.surface, b, 0, 0);
    wl_surface_commit(c.surface);
    events.clear();
    CHECK(pump_until(*fe, c, [&] {
      for (auto &e : fe->take_events()) events.push_back(std::move(e));
      return !events.empty();
    }));
    wl_buffer_destroy(b);
    return wayland::apply_frontend_event(scene, events[0]).resized.has_value();
  };
  CHECK(!send_frame(64, 48));
  xdg_surface_ack_configure(c.xsurface, c.last_serial);
  CHECK(!send_frame(300, 200));
  // Another size is the app's own choice: a floating window follows, a snapped
  // or tiled one does not.
  CHECK(send_frame(310, 210) && !send_frame(310, 210));
  {
    wl_buffer *b = make_buffer(c, 330, 230, 0x00FF00);
    wl_surface_attach(c.surface, b, 0, 0);
    wl_surface_commit(c.surface);
    events.clear();
    CHECK(pump_until(*fe, c, [&] {
      for (auto &e : fe->take_events()) events.push_back(std::move(e));
      return !events.empty();
    }));
    CHECK(!wayland::apply_frontend_event(scene, events[0], {}, [](auto) { return false; })
               .resized.has_value());
    wl_buffer_destroy(b);
  }
  // Now with the size told by the shell: nothing to follow.
  wl_buffer *buf2 = make_buffer(c, 300, 200, 0xFF0000);
  wl_surface_attach(c.surface, buf2, 0, 0);
  wl_surface_commit(c.surface);
  CHECK(scene.set_window_geometry(mapped->id, [&] {
    auto g = scene.find_window(mapped->id)->geometry; // as if snapped to 300x200
    const auto cr1 = scene.find_window(mapped->id)->content_rect_local();
    g.width += 300.0f - cr1.width;
    g.height += 200.0f - cr1.height;
    return g;
  }()));
  events.clear();
  CHECK(pump_until(*fe, c, [&] {
    for (auto &e : fe->take_events()) events.push_back(std::move(e));
    return !events.empty();
  }));
  CHECK(std::holds_alternative<wayland::ToplevelCommitted>(events[0]));
  (void)wayland::apply_frontend_event(scene, events[0]);
  const auto cr2 = scene.find_window(mapped->id)->content_rect_local();
  CHECK(std::abs(cr2.width - 300.0f) < 0.5f && std::abs(cr2.height - 200.0f) < 0.5f);
  wl_buffer_destroy(buf2);

  fe->post(*wayland::host_request_for(
      raster::SceneWindowAction{mapped->id, raster::WindowChromeAction::Close}));
  events.clear();
  CHECK(pump_until(*fe, c, [&] {
    for (auto &e : fe->take_events()) events.push_back(std::move(e));
    return c.closed && !events.empty();
  }));
  const auto *alive = std::get_if<wayland::ToplevelAnswered>(&events[0]);
  CHECK(alive != nullptr && alive->id == mapped->id);

  // The app quits its window: the scene window goes away.
  xdg_toplevel_destroy(c.toplevel);
  events.clear();
  CHECK(pump_until(*fe, c, [&] {
    for (auto &e : fe->take_events()) events.push_back(std::move(e));
    return !events.empty();
  }));
  CHECK(std::holds_alternative<wayland::ToplevelUnmapped>(events[0]));
  wm.unmanage_window(mapped->id);
  CHECK(wayland::apply_frontend_event(scene, events[0]).destroyed == mapped->id);
  CHECK(scene.find_window(mapped->id) == nullptr);

  // A commit for a window the compositor already removed asks the app to close.
  const auto stale = wayland::apply_frontend_event(
      scene, wayland::ToplevelCommitted{mapped->id, {}});
  CHECK(stale.reply.has_value() &&
        std::holds_alternative<wayland::CloseToplevel>(*stale.reply));

  xdg_surface_destroy(c.xsurface);
  wl_surface_destroy(c.surface);
  wl_display_flush(c.display);
  wl_display_disconnect(c.display);
  for (int i = 0; i < 50 && fe->client_count() != 0; ++i) fe->dispatch(2);
  CHECK(fe->client_count() == 0);
  std::cout << "   [PASS] map, pixels, title, configure, close, unmap\n";
}

void test_scene_sync() {
  std::cout << "2) SceneSync: compositor-side changes become configure / close...\n";
  raster::CompositorScene scene;
  const raster::SurfaceId a = raster::surface_id_base(wayland::kWaylandClientId) + 1;
  const raster::SurfaceId b = raster::surface_id_base(wayland::kWaylandClientId) + 2;
  wayland::PixelCopy px{100, 50, 400, protocol::PixelFormat::BGRX8888,
                        std::vector<std::uint8_t>(400 * 50, 0)};
  CHECK(wayland::apply_frontend_event(scene, wayland::ToplevelMapped{a, "A", "", px}).created.has_value());
  CHECK(wayland::apply_frontend_event(scene, wayland::ToplevelMapped{b, "B", "", px}).created.has_value());
  wayland::SceneSync sync;
  auto reqs = sync.poll(scene);
  CHECK(reqs.size() == 2);
  for (const auto &r : reqs) {
    const auto *c = std::get_if<wayland::ConfigureToplevel>(&r);
    CHECK(c != nullptr && c->width == 100 && c->height == 50);
  }
  CHECK(sync.poll(scene).empty()); // nothing changed, nothing sent

  // The WM maximizes A: one configure with the new content size + state.
  auto *wa = scene.find_window(a);
  scene.set_window_maximized(a, true);
  CHECK(scene.set_window_geometry(a, raster::RectF{0, 40, 1000, 600}));
  reqs = sync.poll(scene);
  CHECK(reqs.size() == 1);
  const auto *c = std::get_if<wayland::ConfigureToplevel>(&reqs[0]);
  CHECK(c != nullptr && c->id == a && c->maximized);
  CHECK(std::abs(static_cast<float>(c->width) - wa->content_rect_local().width) < 1.0f);
  CHECK(c->height > 500);

  // The compositor removes B (close button / taskbar): the app is asked to close.
  scene.destroy_window(b);
  reqs = sync.poll(scene);
  CHECK(reqs.size() == 1 && std::get_if<wayland::CloseToplevel>(&reqs[0]) &&
        std::get<wayland::CloseToplevel>(reqs[0]).id == b);
  CHECK(sync.poll(scene).empty());

  // While A's window fades out after the app left, the app hears nothing.
  sync.forget(a);
  CHECK(sync.poll(scene).empty());
  sync.welcome(a); // it came back
  CHECK(sync.poll(scene).size() == 1);

  // The app unmapped A itself: no close request back to it.
  CHECK(wayland::apply_frontend_event(scene, wayland::ToplevelUnmapped{a}).destroyed.has_value());
  sync.forget(a);
  CHECK(sync.poll(scene).empty());
  std::cout << "   [PASS] configure on change only, close when the compositor drops it\n";
}

struct SeatLog {
  wl_pointer *pointer = nullptr;
  wl_keyboard *keyboard = nullptr;
  bool keymap = false;
  std::uint32_t keymap_size = 0;
  int ptr_enter = 0, ptr_leave = 0, motions = 0, frames = 0;
  double last_x = -1, last_y = -1;
  std::vector<std::pair<std::uint32_t, std::uint32_t>> buttons; // button, state
  double axis_v = 0;
  int kb_enter = 0, kb_leave = 0;
  std::vector<std::pair<std::uint32_t, std::uint32_t>> keys; // evdev, state
  std::uint32_t mods_depressed = 0, mods_group = 0;
  int mods_events = 0;
  std::vector<std::uint32_t> mods_at_key; // depressed, when each key arrived
};

const wl_pointer_listener kPointer = {
    .enter = [](void *d, wl_pointer *, std::uint32_t, wl_surface *, wl_fixed_t x,
                wl_fixed_t y) {
      auto *l = static_cast<SeatLog *>(d);
      ++l->ptr_enter;
      l->last_x = wl_fixed_to_double(x);
      l->last_y = wl_fixed_to_double(y);
    },
    .leave = [](void *d, wl_pointer *, std::uint32_t, wl_surface *) {
      ++static_cast<SeatLog *>(d)->ptr_leave;
    },
    .motion = [](void *d, wl_pointer *, std::uint32_t, wl_fixed_t x, wl_fixed_t y) {
      auto *l = static_cast<SeatLog *>(d);
      ++l->motions;
      l->last_x = wl_fixed_to_double(x);
      l->last_y = wl_fixed_to_double(y);
    },
    .button = [](void *d, wl_pointer *, std::uint32_t, std::uint32_t, std::uint32_t b,
                 std::uint32_t st) { static_cast<SeatLog *>(d)->buttons.emplace_back(b, st); },
    .axis = [](void *d, wl_pointer *, std::uint32_t, std::uint32_t axis, wl_fixed_t v) {
      if (axis == WL_POINTER_AXIS_VERTICAL_SCROLL) {
        static_cast<SeatLog *>(d)->axis_v += wl_fixed_to_double(v);
      }
    },
    .frame = [](void *d, wl_pointer *) { ++static_cast<SeatLog *>(d)->frames; },
    .axis_source = [](void *, wl_pointer *, std::uint32_t) {},
    .axis_stop = [](void *, wl_pointer *, std::uint32_t, std::uint32_t) {},
    .axis_discrete = [](void *, wl_pointer *, std::uint32_t, std::int32_t) {},
    .axis_value120 = [](void *, wl_pointer *, std::uint32_t, std::int32_t) {},
    .axis_relative_direction = [](void *, wl_pointer *, std::uint32_t, std::uint32_t) {},
};

const wl_keyboard_listener kKeyboard = {
    .keymap = [](void *d, wl_keyboard *, std::uint32_t format, std::int32_t fd,
                 std::uint32_t size) {
      auto *l = static_cast<SeatLog *>(d);
      l->keymap = format == WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1 && size > 100;
      l->keymap_size = size;
      ::close(fd);
    },
    .enter = [](void *d, wl_keyboard *, std::uint32_t, wl_surface *, wl_array *) {
      ++static_cast<SeatLog *>(d)->kb_enter;
    },
    .leave = [](void *d, wl_keyboard *, std::uint32_t, wl_surface *) {
      ++static_cast<SeatLog *>(d)->kb_leave;
    },
    .key = [](void *d, wl_keyboard *, std::uint32_t, std::uint32_t, std::uint32_t key,
              std::uint32_t st) {
      auto *l = static_cast<SeatLog *>(d);
      l->keys.emplace_back(key, st);
      l->mods_at_key.push_back(l->mods_depressed);
    },
    .modifiers = [](void *d, wl_keyboard *, std::uint32_t, std::uint32_t dep, std::uint32_t,
                    std::uint32_t, std::uint32_t group) {
      auto *l = static_cast<SeatLog *>(d);
      l->mods_depressed = dep;
      l->mods_group = group;
      ++l->mods_events;
    },
    .repeat_info = [](void *, wl_keyboard *, std::int32_t, std::int32_t) {},
};

void test_input() {
  std::cout << "3) Pointer and keyboard reach the Wayland app...\n";
  // The system keymap service: the frontend gets its keymap text, and keys
  // go through it like they do from libinput / the nested backend.
  const auto keymap = input::create_xkb_keymap_service({"us,ua", "", "grp:alt_shift_toggle"});
  CHECK(keymap != nullptr && keymap->layout_names().size() == 2);
  wayland::FrontendOptions opts{1280, 720};
  opts.keymap_text = keymap->keymap_text();
  auto fe = wayland::WaylandFrontend::create(opts);
  auto key = [&](input::KeyCode kc, std::uint32_t evdev, input::KeyAction act,
                 std::uint64_t ts) -> input::InputEvent {
    const auto tr = keymap->process_key(kc, evdev, act);
    return input::KeyInputEvent{kc, evdev, tr.keysym, act, tr.modifiers, ts, tr.layout_group};
  };
  CHECK(fe != nullptr);
  int sv[2];
  CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(fe->add_client_fd(sv[0]));
  TestClient c;
  c.display = wl_display_connect_to_fd(sv[1]);
  c.registry = wl_display_get_registry(c.display);
  wl_registry_add_listener(c.registry, &kRegistry, &c);
  CHECK(pump_until(*fe, c, [&] { return c.compositor && c.shm && c.wm_base && c.seat; }));

  SeatLog log;
  log.pointer = wl_seat_get_pointer(c.seat);
  wl_pointer_add_listener(log.pointer, &kPointer, &log);
  log.keyboard = wl_seat_get_keyboard(c.seat);
  wl_keyboard_add_listener(log.keyboard, &kKeyboard, &log);
  CHECK(pump_until(*fe, c, [&] { return log.keymap; }));

  c.surface = wl_compositor_create_surface(c.compositor);
  c.xsurface = xdg_wm_base_get_xdg_surface(c.wm_base, c.surface);
  xdg_surface_add_listener(c.xsurface, &kXdgSurface, &c);
  c.toplevel = xdg_surface_get_toplevel(c.xsurface);
  xdg_toplevel_add_listener(c.toplevel, &kToplevel, &c);
  wl_surface_commit(c.surface);
  CHECK(pump_until(*fe, c, [&] { return c.configures == 1; }));
  xdg_surface_ack_configure(c.xsurface, c.last_serial);
  wl_buffer *buf = make_buffer(c, 200, 100, 0x202020);
  wl_surface_attach(c.surface, buf, 0, 0);
  wl_surface_commit(c.surface);
  raster::SurfaceId id = 0;
  CHECK(pump_until(*fe, c, [&] {
    for (auto &e : fe->take_events()) {
      if (auto *m = std::get_if<wayland::ToplevelMapped>(&e)) id = m->id;
    }
    return id != 0;
  }));

  // Through the real scene: pointer over the content -> raw input -> request.
  raster::CompositorScene scene;
  CHECK(scene.fonts().register_font_file("Roboto", 400, false, GIRAFFA_TEST_FONT_PATH));
  scene.fonts().set_default_family("Roboto");
  wayland::PixelCopy px{200, 100, 800, protocol::PixelFormat::BGRX8888,
                        std::vector<std::uint8_t>(800 * 100, 0)};
  CHECK(wayland::apply_frontend_event(scene, wayland::ToplevelMapped{id, "In", "", px})
            .created.has_value());
  const auto cr = scene.find_window(id)->content_rect_screen();
  auto forward = [&](const input::InputEvent &ev) {
    int n = 0;
    for (const auto &se : scene.process_input(ev)) {
      if (auto rq = wayland::input_request_for(se)) {
        fe->post(*rq);
        ++n;
      }
    }
    return n;
  };
  CHECK(forward(input::PointerMoveEvent{cr.x + 30, cr.y + 20, 0, 1'000'000}) == 1);
  CHECK(pump_until(*fe, c, [&] { return log.ptr_enter == 1; }));
  CHECK(std::abs(log.last_x - 30.0) < 0.01 && std::abs(log.last_y - 20.0) < 0.01);
  CHECK(forward(input::PointerMoveEvent{cr.x + 40, cr.y + 25, 0, 2'000'000}) == 1);
  CHECK(pump_until(*fe, c, [&] { return log.motions == 1; }));
  CHECK(std::abs(log.last_x - 40.0) < 0.01 && log.frames >= 2);
  CHECK(forward(input::PointerButtonEvent{0, input::ButtonAction::Pressed, cr.x + 40,
                                          cr.y + 25, 0, 3'000'000}) == 1);
  CHECK(forward(input::PointerButtonEvent{0, input::ButtonAction::Released, cr.x + 40,
                                          cr.y + 25, 0, 4'000'000}) == 1);
  CHECK(pump_until(*fe, c, [&] { return log.buttons.size() == 2; }));
  CHECK(log.buttons[0] == std::make_pair(0x110u, 1u) && log.buttons[1].second == 0u);
  CHECK(forward(input::PointerScrollEvent{0, 15, cr.x + 40, cr.y + 25, 0, 5'000'000}) == 1);
  CHECK(pump_until(*fe, c, [&] { return log.axis_v != 0; }));
  CHECK(std::abs(log.axis_v - 15.0) < 0.01);

  // Keyboard focus follows the activated state the WM gives the window.
  fe->post(wayland::ConfigureToplevel{id, 200, 100, true, false});
  CHECK(pump_until(*fe, c, [&] { return log.kb_enter == 1 && log.mods_events >= 1; }));
  // Shift + A: 'A' carries no scancode (KeyCode::A -> KEY_A 30).
  scene.set_window_focused(id);
  CHECK(forward(key(input::KeyCode::LeftShift, 42, input::KeyAction::Pressed, 6'000'000)) == 1);
  CHECK(forward(key(input::KeyCode::A, 0, input::KeyAction::Pressed, 7'000'000)) == 1);
  CHECK(pump_until(*fe, c, [&] { return log.keys.size() == 2; }));
  CHECK(log.keys[0] == std::make_pair(42u, 1u));
  CHECK(log.keys[1] == std::make_pair(30u, 1u));
  CHECK(log.mods_depressed != 0); // Shift
  // Repeats are the app's job; releases clear the modifier.
  CHECK(forward(key(input::KeyCode::A, 30, input::KeyAction::Repeat, 8'000'000)) == 1);
  CHECK(forward(key(input::KeyCode::A, 30, input::KeyAction::Released, 8'500'000)) == 1);
  CHECK(forward(key(input::KeyCode::LeftShift, 42, input::KeyAction::Released, 9'000'000)) == 1);
  CHECK(pump_until(*fe, c, [&] { return log.keys.size() == 4; }));
  CHECK(log.keys[3] == std::make_pair(42u, 0u) && log.mods_depressed == 0);

  // Alt+Shift switches the system layout to the second one (group 1): the
  // Wayland app hears it, and the shared service now types Ukrainian.
  forward(key(input::KeyCode::LeftAlt, 56, input::KeyAction::Pressed, 10'000'000));
  forward(key(input::KeyCode::LeftShift, 42, input::KeyAction::Pressed, 11'000'000));
  forward(key(input::KeyCode::LeftShift, 42, input::KeyAction::Released, 12'000'000));
  forward(key(input::KeyCode::LeftAlt, 56, input::KeyAction::Released, 13'000'000));
  CHECK(pump_until(*fe, c, [&] { return log.keys.size() == 8; }));
  CHECK(log.mods_group == 1 && log.mods_depressed == 0);
  CHECK(keymap->layout_group() == 1);
  const auto ua = keymap->process_key(input::KeyCode::Q, 16, input::KeyAction::Pressed);
  (void)keymap->process_key(input::KeyCode::Q, 16, input::KeyAction::Released);
  CHECK(ua.utf8 == "\xD0\xB9"); // 'й' on the Ukrainian layout

  // Pointer leaves the content (onto the title bar): the app gets leave.
  {
    wayland::InputRouter router;
    auto route = [&](const input::InputEvent &ev) {
      for (auto &rq : router.route(ev, scene.process_input(ev))) fe->post(rq);
    };
    route(input::PointerMoveEvent{cr.x + 50, cr.y + 30, 0, 14'000'000});
    route(input::PointerMoveEvent{cr.x + 50, cr.y - 10, 0, 15'000'000}); // title bar
    CHECK(pump_until(*fe, c, [&] { return log.ptr_leave == 1; }));
    route(input::PointerMoveEvent{cr.x + 60, cr.y + 30, 0, 16'000'000}); // back in
    CHECK(pump_until(*fe, c, [&] { return log.ptr_enter == 2; }));
  }

  // Deactivated -> keyboard leave.
  fe->post(wayland::ConfigureToplevel{id, 200, 100, false, false});
  CHECK(pump_until(*fe, c, [&] { return log.kb_leave == 1; }));

  wl_buffer_destroy(buf);
  wl_display_flush(c.display);
  wl_display_disconnect(c.display);
  for (int i = 0; i < 50 && fe->client_count() != 0; ++i) fe->dispatch(2);
  std::cout << "   [PASS] keymap, enter/motion/button/axis, keys, modifiers, layout group\n";
}

struct PopupLog {
  std::int32_t x = -1, y = -1, w = 0, h = 0;
  int configures = 0;
  bool done = false;
  std::uint32_t xdg_serial = 0;
  int xdg_configures = 0;
  std::uint32_t deco_mode = 0;
};

const xdg_popup_listener kPopup = {
    .configure = [](void *d, xdg_popup *, std::int32_t x, std::int32_t y, std::int32_t w,
                    std::int32_t h) {
      auto *l = static_cast<PopupLog *>(d);
      l->x = x;
      l->y = y;
      l->w = w;
      l->h = h;
      ++l->configures;
    },
    .popup_done = [](void *d, xdg_popup *) { static_cast<PopupLog *>(d)->done = true; },
    .repositioned = [](void *, xdg_popup *, std::uint32_t) {},
};

const xdg_surface_listener kPopupXdg = {
    .configure = [](void *d, xdg_surface *, std::uint32_t serial) {
      auto *l = static_cast<PopupLog *>(d);
      l->xdg_serial = serial;
      ++l->xdg_configures;
    },
};

const zxdg_toplevel_decoration_v1_listener kDeco = {
    .configure = [](void *d, zxdg_toplevel_decoration_v1 *, std::uint32_t mode) {
      static_cast<PopupLog *>(d)->deco_mode = mode;
    },
};

void test_popups_decorations_cursors() {
  std::cout << "4) Menus (xdg_popup), server-side decorations, cursor shapes...\n";
  const auto keymap = input::create_xkb_keymap_service({});
  CHECK(keymap != nullptr);
  wayland::FrontendOptions opts{1280, 720};
  opts.keymap_text = keymap->keymap_text();
  auto fe = wayland::WaylandFrontend::create(opts);
  CHECK(fe != nullptr);
  int sv[2];
  CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(fe->add_client_fd(sv[0]));
  TestClient c;
  c.display = wl_display_connect_to_fd(sv[1]);
  c.registry = wl_display_get_registry(c.display);
  wl_registry_add_listener(c.registry, &kRegistry, &c);
  CHECK(pump_until(*fe, c, [&] {
    return c.compositor && c.shm && c.wm_base && c.seat && c.deco_mgr && c.cursor_mgr && c.ddm &&
           c.activation;
  }));
  SeatLog log;
  log.pointer = wl_seat_get_pointer(c.seat);
  wl_pointer_add_listener(log.pointer, &kPointer, &log);
  log.keyboard = wl_seat_get_keyboard(c.seat);
  wl_keyboard_add_listener(log.keyboard, &kKeyboard, &log);
  wl_data_device *dd = wl_data_device_manager_get_data_device(c.ddm, c.seat);
  (void)dd;

  // Toplevel asking for client-side decorations still gets server-side ones.
  PopupLog pl;
  c.surface = wl_compositor_create_surface(c.compositor);
  c.xsurface = xdg_wm_base_get_xdg_surface(c.wm_base, c.surface);
  xdg_surface_add_listener(c.xsurface, &kXdgSurface, &c);
  c.toplevel = xdg_surface_get_toplevel(c.xsurface);
  xdg_toplevel_add_listener(c.toplevel, &kToplevel, &c);
  auto *deco = zxdg_decoration_manager_v1_get_toplevel_decoration(c.deco_mgr, c.toplevel);
  zxdg_toplevel_decoration_v1_add_listener(deco, &kDeco, &pl);
  zxdg_toplevel_decoration_v1_set_mode(deco, ZXDG_TOPLEVEL_DECORATION_V1_MODE_CLIENT_SIDE);
  wl_surface_commit(c.surface);
  CHECK(pump_until(*fe, c, [&] { return c.configures >= 1; }));
  CHECK(pl.deco_mode == ZXDG_TOPLEVEL_DECORATION_V1_MODE_SERVER_SIDE);
  xdg_surface_ack_configure(c.xsurface, c.last_serial);
  wl_buffer *buf = make_buffer(c, 300, 200, 0x101010);
  wl_surface_attach(c.surface, buf, 0, 0);
  wl_surface_commit(c.surface);

  raster::CompositorScene scene;
  CHECK(scene.fonts().register_font_file("Roboto", 400, false, GIRAFFA_TEST_FONT_PATH));
  scene.fonts().set_default_family("Roboto");
  const raster::RectF bounds{0, 40, 1280, 680};
  raster::SurfaceId top = 0;
  auto apply_all = [&] {
    for (auto &e : fe->take_events()) {
      const auto out = wayland::apply_frontend_event(scene, e, bounds);
      if (out.created) top = *out.created;
      if (out.reply) fe->post(*out.reply);
    }
  };
  CHECK(pump_until(*fe, c, [&] { apply_all(); return top != 0; }));
  scene.set_window_focused(top);

  // xdg_activation: the app gets a token and asks to be brought to front.
  static const xdg_activation_token_v1_listener kToken = {
      .done = [](void *data, xdg_activation_token_v1 *, const char *t) {
        *static_cast<std::string *>(data) = t;
      }};
  std::string token;
  auto *tok = xdg_activation_v1_get_activation_token(c.activation);
  xdg_activation_token_v1_add_listener(tok, &kToken, &token);
  xdg_activation_token_v1_commit(tok);
  CHECK(pump_until(*fe, c, [&] { return !token.empty(); }));
  wl_surface *bare = wl_compositor_create_surface(c.compositor);
  xdg_activation_v1_activate(c.activation, token.c_str(), bare); // no window: ignored
  xdg_activation_v1_activate(c.activation, token.c_str(), c.surface);
  std::vector<raster::SurfaceId> asked;
  CHECK(pump_until(*fe, c, [&] {
    for (auto &e : fe->take_events()) {
      if (const auto *a = std::get_if<wayland::ToplevelAttentionRequested>(&e)) {
        asked.push_back(a->id);
      }
    }
    return !asked.empty();
  }));
  CHECK(asked == std::vector<raster::SurfaceId>{top});
  fe->post(wayland::ConfigureToplevel{top, 300, 200, true, false});
  CHECK(pump_until(*fe, c, [&] { return log.kb_enter == 1; }));

  // Cursor shape: the app under the pointer asks for a text cursor.
  wayland::InputRouter router;
  auto route = [&](const input::InputEvent &ev) {
    for (auto &rq : router.route(ev, scene.process_input(ev))) fe->post(rq);
  };
  const auto cr = scene.find_window(top)->content_rect_screen();
  route(input::PointerMoveEvent{cr.x + 20, cr.y + 20, 0, 1'000'000});
  CHECK(pump_until(*fe, c, [&] { return log.ptr_enter == 1; }));
  auto *cdev = wp_cursor_shape_manager_v1_get_pointer(c.cursor_mgr, log.pointer);
  wp_cursor_shape_device_v1_set_shape(cdev, 1, WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_TEXT);
  CHECK(pump_until(*fe, c, [&] {
    apply_all();
    const auto *pc =
        dynamic_cast<const raster::PixelSurfaceContent *>(scene.find_window(top)->content.get());
    return pc->cursor_name() == "text";
  }));
  route(input::PointerMoveEvent{cr.x + 25, cr.y + 25, 0, 2'000'000});
  CHECK(scene.effective_cursor() == input::CursorShape::Text);

  // A menu below a 30x10 button at (10, 20): anchor bottom-left, gravity bottom-right.
  auto *pos = xdg_wm_base_create_positioner(c.wm_base);
  xdg_positioner_set_size(pos, 100, 80);
  xdg_positioner_set_anchor_rect(pos, 10, 20, 30, 10);
  xdg_positioner_set_anchor(pos, XDG_POSITIONER_ANCHOR_BOTTOM_LEFT);
  xdg_positioner_set_gravity(pos, XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT);
  wl_surface *ps = wl_compositor_create_surface(c.compositor);
  xdg_surface *pxs = xdg_wm_base_get_xdg_surface(c.wm_base, ps);
  xdg_surface_add_listener(pxs, &kPopupXdg, &pl);
  xdg_popup *popup = xdg_surface_get_popup(pxs, c.xsurface, pos);
  xdg_popup_add_listener(popup, &kPopup, &pl);
  xdg_positioner_destroy(pos);
  xdg_popup_grab(popup, c.seat, 1);
  wl_surface_commit(ps);
  CHECK(pump_until(*fe, c, [&] { return pl.configures == 1 && pl.xdg_configures == 1; }));
  CHECK(pl.x == 10 && pl.y == 30 && pl.w == 100 && pl.h == 80);
  CHECK(pump_until(*fe, c, [&] { return log.kb_enter == 2; })); // keyboard -> menu
  xdg_surface_ack_configure(pxs, pl.xdg_serial);
  wl_buffer *pbuf = make_buffer(c, 100, 80, 0xEEEEEE);
  wl_surface_attach(ps, pbuf, 0, 0);
  wl_surface_commit(ps);
  raster::SurfaceId popup_id = 0;
  CHECK(pump_until(*fe, c, [&] {
    for (auto &e : fe->take_events()) {
      if (const auto *pm = std::get_if<wayland::PopupMapped>(&e)) {
        CHECK(pm->parent == top && pm->x == 10 && pm->y == 30);
      }
      const auto out = wayland::apply_frontend_event(scene, e, bounds);
      if (out.popup_created) popup_id = *out.popup_created;
    }
    return popup_id != 0;
  }));
  const auto *pw = scene.find_window(popup_id);
  CHECK(pw != nullptr && pw->role == protocol::SurfaceRole::Popup && pw->chrome == nullptr);
  CHECK(std::abs(pw->geometry.x - (cr.x + 10)) < 0.5f && std::abs(pw->geometry.y - (cr.y + 30)) < 0.5f);

  // Clicking the menu keeps the parent focused and does not dismiss it.
  route(input::PointerButtonEvent{0, input::ButtonAction::Pressed, pw->geometry.x + 5,
                                  pw->geometry.y + 5, 0, 3'000'000});
  route(input::PointerButtonEvent{0, input::ButtonAction::Released, pw->geometry.x + 5,
                                  pw->geometry.y + 5, 0, 4'000'000});
  CHECK(scene.focused_window() == top);
  for (int i = 0; i < 20; ++i) { pump_client(c); fe->dispatch(2); }
  CHECK(!pl.done);
  CHECK(!log.buttons.empty()); // the menu got the click
  // Keys go to the menu while it is open.
  const auto keys_before = log.keys.size();
  route(input::KeyInputEvent{input::KeyCode::Down, 108, 0, input::KeyAction::Pressed, 0,
                             5'000'000});
  CHECK(pump_until(*fe, c, [&] { return log.keys.size() == keys_before + 1; }));

  // Clicking elsewhere (the shell: no Wayland target) dismisses the menu.
  route(input::PointerButtonEvent{0, input::ButtonAction::Pressed, 1270, 700, 0, 6'000'000});
  CHECK(pump_until(*fe, c, [&] { return pl.done; }));
  xdg_popup_destroy(popup);
  CHECK(pump_until(*fe, c, [&] { return log.kb_enter == 3; })); // focus back to the window
  for (auto &e : fe->take_events()) {
    if (std::holds_alternative<wayland::ToplevelUnmapped>(e)) {
      CHECK(wayland::apply_frontend_event(scene, e).destroyed == popup_id);
    }
  }

  // A menu that would leave the screen slides back into the workarea.
  wayland::PixelCopy px{100, 80, 400, protocol::PixelFormat::BGRX8888,
                        std::vector<std::uint8_t>(400 * 80, 0)};
  const raster::SurfaceId far = raster::surface_id_base(wayland::kWaylandClientId) + 900;
  CHECK(wayland::apply_frontend_event(scene, wayland::PopupMapped{far, top, 5000, 5000, px},
                                      bounds).popup_created.has_value());
  const auto &fg = scene.find_window(far)->geometry;
  CHECK(fg.x + fg.width <= 1280.5f && fg.y + fg.height <= 720.5f);

  wl_buffer_destroy(buf);
  wl_buffer_destroy(pbuf);
  wl_display_flush(c.display);
  wl_display_disconnect(c.display);
  for (int i = 0; i < 50 && fe->client_count() != 0; ++i) fe->dispatch(2);
  std::cout << "   [PASS] SSD forced, text cursor, menu placed/grabbed/dismissed, slid on screen\n";
}

void test_teardown_uaf_and_modifier_regressions() {
  std::cout << "5) Teardown safety (frame callback, decoration, xdg_surface) & dual modifiers...\n";
  const auto keymap = input::create_xkb_keymap_service({});
  CHECK(keymap != nullptr);
  wayland::FrontendOptions opts{1280, 720};
  opts.keymap_text = keymap->keymap_text();
  auto fe = wayland::WaylandFrontend::create(opts);
  CHECK(fe != nullptr);
  int sv[2];
  CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(fe->add_client_fd(sv[0]));
  TestClient c;
  c.display = wl_display_connect_to_fd(sv[1]);
  c.registry = wl_display_get_registry(c.display);
  wl_registry_add_listener(c.registry, &kRegistry, &c);
  CHECK(pump_until(*fe, c, [&] {
    return c.compositor && c.shm && c.wm_base && c.seat && c.deco_mgr;
  }));

  // 5a) Committed wl_surface.frame callback destroyed after wl_surface teardown (no UAF).
  {
    wl_surface *s = wl_compositor_create_surface(c.compositor);
    wl_callback *cb = wl_surface_frame(s);
    wl_surface_commit(s);
    wl_surface_destroy(s);
    wl_callback_destroy(cb);
    wl_display_flush(c.display);
    for (int i = 0; i < 10; ++i) {
      pump_client(c);
      fe->dispatch(2);
    }
  }

  // 5b) zxdg_toplevel_decoration_v1 set_mode after xdg_toplevel destroy (no UAF),
  // and ConfigureToplevel after xdg_surface destroy before xdg_toplevel (no null deref).
  {
    wl_surface *s = wl_compositor_create_surface(c.compositor);
    xdg_surface *xs = xdg_wm_base_get_xdg_surface(c.wm_base, s);
    xdg_toplevel *tl = xdg_surface_get_toplevel(xs);
    auto *deco = zxdg_decoration_manager_v1_get_toplevel_decoration(c.deco_mgr, tl);
    wl_surface_commit(s);
    wl_display_flush(c.display);
    for (int i = 0; i < 10; ++i) {
      pump_client(c);
      fe->dispatch(2);
    }
    xdg_toplevel_destroy(tl);
    zxdg_toplevel_decoration_v1_set_mode(deco, ZXDG_TOPLEVEL_DECORATION_V1_MODE_CLIENT_SIDE);
    zxdg_toplevel_decoration_v1_destroy(deco);
    xdg_surface_destroy(xs);
    wl_surface_destroy(s);
    wl_display_flush(c.display);
    for (int i = 0; i < 10; ++i) {
      pump_client(c);
      fe->dispatch(2);
    }
  }

  // 5c) Dual Left+Right Shift: releasing LeftShift keeps Shift depressed.
  {
    SeatLog log;
    log.keyboard = wl_seat_get_keyboard(c.seat);
    wl_keyboard_add_listener(log.keyboard, &kKeyboard, &log);
    c.surface = wl_compositor_create_surface(c.compositor);
    c.xsurface = xdg_wm_base_get_xdg_surface(c.wm_base, c.surface);
    xdg_surface_add_listener(c.xsurface, &kXdgSurface, &c);
    c.toplevel = xdg_surface_get_toplevel(c.xsurface);
    xdg_toplevel_add_listener(c.toplevel, &kToplevel, &c);
    wl_surface_commit(c.surface);
    CHECK(pump_until(*fe, c, [&] { return c.configures >= 1; }));
    xdg_surface_ack_configure(c.xsurface, c.last_serial);
    wl_buffer *buf = make_buffer(c, 120, 80, 0x202020);
    wl_surface_attach(c.surface, buf, 0, 0);
    wl_surface_commit(c.surface);
    raster::SurfaceId id = 0;
    CHECK(pump_until(*fe, c, [&] {
      for (auto &e : fe->take_events()) {
        if (const auto *m = std::get_if<wayland::ToplevelMapped>(&e)) id = m->id;
      }
      return id != 0;
    }));
    fe->post(wayland::ConfigureToplevel{id, 120, 80, true, false});
    CHECK(pump_until(*fe, c, [&] { return log.kb_enter == 1; }));

    auto send_key = [&](input::KeyCode kc, std::uint32_t sc, input::KeyAction act) {
      const auto tr = keymap->process_key(kc, sc, act);
      fe->post(wayland::InputToToplevel{
          id, input::KeyInputEvent{kc, sc, tr.keysym, act, tr.modifiers, 1'000'000,
                                   tr.layout_group}});
    };
    send_key(input::KeyCode::LeftShift, 42, input::KeyAction::Pressed);
    send_key(input::KeyCode::RightShift, 54, input::KeyAction::Pressed);
    send_key(input::KeyCode::LeftShift, 42, input::KeyAction::Released);
    CHECK(pump_until(*fe, c, [&] { return log.keys.size() == 3; }));
    CHECK(log.mods_depressed != 0); // RightShift is still held!
    send_key(input::KeyCode::RightShift, 54, input::KeyAction::Released);
    CHECK(pump_until(*fe, c, [&] { return log.keys.size() == 4; }));
    CHECK(log.mods_depressed == 0);

    // Destroy xdg_surface before xdg_toplevel, then send ConfigureToplevel (no crash).
    xdg_surface_destroy(c.xsurface);
    wl_display_flush(c.display);
    for (int i = 0; i < 10; ++i) {
      pump_client(c);
      fe->dispatch(2);
    }
    fe->post(wayland::ConfigureToplevel{id, 200, 100, true, false});
    for (int i = 0; i < 10; ++i) {
      pump_client(c);
      fe->dispatch(2);
    }
    xdg_toplevel_destroy(c.toplevel);
    wl_surface_destroy(c.surface);
    wl_buffer_destroy(buf);
  }

  wl_display_flush(c.display);
  wl_display_disconnect(c.display);
  for (int i = 0; i < 50 && fe->client_count() != 0; ++i) fe->dispatch(2);
  CHECK(fe->client_count() == 0);
  std::cout << "   [PASS] teardown safety and dual-modifier tracking\n";
}

} // namespace

// The test client exits without destroying its wl_proxy objects; only those
// are excused, leaks of the frontend itself still fail the sanitizer run.
extern "C" const char *__lsan_default_suppressions() {
  return "leak:libwayland-client\n";
}

void test_hung_app_is_disconnected() {
  std::cout << "6) A hung app never answers; disconnecting it removes its window...\n";
  auto fe = wayland::WaylandFrontend::create({1280, 720});
  int sv[2];
  CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
  CHECK(fe->add_client_fd(sv[0]));
  TestClient c;
  c.hung = true;
  c.display = wl_display_connect_to_fd(sv[1]);
  c.registry = wl_display_get_registry(c.display);
  wl_registry_add_listener(c.registry, &kRegistry, &c);
  CHECK(pump_until(*fe, c, [&] { return c.compositor && c.shm && c.wm_base; }));
  c.surface = wl_compositor_create_surface(c.compositor);
  c.xsurface = xdg_wm_base_get_xdg_surface(c.wm_base, c.surface);
  xdg_surface_add_listener(c.xsurface, &kXdgSurface, &c);
  c.toplevel = xdg_surface_get_toplevel(c.xsurface);
  xdg_toplevel_add_listener(c.toplevel, &kToplevel, &c);
  wl_surface_commit(c.surface);
  CHECK(pump_until(*fe, c, [&] { return c.configures == 1; }));
  xdg_surface_ack_configure(c.xsurface, c.last_serial);
  wl_surface_attach(c.surface, make_buffer(c, 64, 48, 0x336699), 0, 0);
  wl_surface_commit(c.surface);
  raster::SurfaceId id = 0;
  CHECK(pump_until(*fe, c, [&] {
    for (const auto &e : fe->take_events()) {
      if (const auto *m = std::get_if<wayland::ToplevelMapped>(&e)) id = m->id;
    }
    return id != 0;
  }));

  fe->post(wayland::CloseToplevel{id});
  CHECK(pump_until(*fe, c, [&] { return c.closed; }));
  for (int i = 0; i < 20; ++i) {
    pump_client(c);
    fe->dispatch(2);
  }
  CHECK(fe->take_events().empty());

  fe->post(wayland::DisconnectClient{id});
  bool gone = false;
  for (int i = 0; i < 50 && !gone; ++i) {
    fe->dispatch(2);
    for (const auto &e : fe->take_events()) {
      const auto *u = std::get_if<wayland::ToplevelUnmapped>(&e);
      gone = gone || (u != nullptr && u->id == id);
    }
  }
  CHECK(gone && fe->client_count() == 0);
  wl_display_disconnect(c.display);
  std::cout << "   [PASS] no answer, disconnected, unmapped\n";
}

/// Connects a client and maps a toplevel with `buf`.
struct MappedApp {
  std::unique_ptr<wayland::WaylandFrontend> fe;
  TestClient c;
  SeatLog log;
  raster::SurfaceId id = 0;
  std::vector<wayland::FrontendEvent> events; // since the last wait
  int fd = -1;

  explicit MappedApp(wayland::FrontendOptions opts)
      : fe(wayland::WaylandFrontend::create(std::move(opts))) {
    CHECK(fe != nullptr);
    int sv[2];
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    CHECK(fe->add_client_fd(sv[0]));
    fd = sv[1];
    c.display = wl_display_connect_to_fd(sv[1]);
    c.registry = wl_display_get_registry(c.display);
    wl_registry_add_listener(c.registry, &kRegistry, &c);
    CHECK(pump_until(*fe, c, [&] { return c.compositor && c.shm && c.wm_base && c.seat && c.ddm; }));
    log.pointer = wl_seat_get_pointer(c.seat);
    wl_pointer_add_listener(log.pointer, &kPointer, &log);
    log.keyboard = wl_seat_get_keyboard(c.seat);
    wl_keyboard_add_listener(log.keyboard, &kKeyboard, &log);
    c.surface = wl_compositor_create_surface(c.compositor);
    c.xsurface = xdg_wm_base_get_xdg_surface(c.wm_base, c.surface);
    xdg_surface_add_listener(c.xsurface, &kXdgSurface, &c);
    c.toplevel = xdg_surface_get_toplevel(c.xsurface);
    xdg_toplevel_add_listener(c.toplevel, &kToplevel, &c);
  }
  ~MappedApp() {
    wl_display_disconnect(c.display);
    for (int i = 0; i < 50 && fe->client_count() != 0; ++i) fe->dispatch(2);
  }
  /// The first commit of a window: the shell answers with a configure.
  void first_commit() {
    const int before = c.configures;
    wl_surface_commit(c.surface);
    CHECK(pump_until(*fe, c, [&] { return c.configures == before + 1; }));
    xdg_surface_ack_configure(c.xsurface, c.last_serial);
  }
  /// Commits a buffer and returns the frontend's event about it.
  template <class Event> Event show(wl_buffer *buf) {
    wl_surface_attach(c.surface, buf, 0, 0);
    wl_surface_commit(c.surface);
    return wait<Event>();
  }
  template <class Event> Event wait() {
    events.clear();
    const Event *found = nullptr;
    CHECK(pump_until(*fe, c, [&] {
      for (auto &e : fe->take_events()) events.push_back(std::move(e));
      for (const auto &e : events) {
        if (found = std::get_if<Event>(&e); found != nullptr) return true;
      }
      return false;
    }));
    return *found;
  }
  void idle() {
    for (int i = 0; i < 10; ++i) {
      pump_client(c);
      fe->dispatch(1);
    }
  }
};

void test_window_geometry_without_shadows() {
  std::cout << "7) Apps with their own frame: the shadow is not part of the window...\n";
  MappedApp app({1280, 720});
  auto &c = app.c;
  // 100x60 window inside a 140x120 surface: 20 px of shadow left, 30 above.
  wl_buffer *buf = make_buffer(c, 140, 120, 0x111111);
  xdg_surface_set_window_geometry(c.xsurface, 20, 30, 100, 60);
  app.first_commit();
  auto mapped = app.show<wayland::ToplevelMapped>(buf);
  CHECK(mapped.pixels.width == 100 && mapped.pixels.height == 60);
  CHECK(mapped.pixels.bytes.size() == 100U * 60U * 4U);

  // The right part of the picture: a marked pixel at the window's corner.
  const int fd = ::memfd_create("giraffa-test-shm", MFD_CLOEXEC);
  CHECK(fd >= 0 && ::ftruncate(fd, 140 * 120 * 4) == 0);
  auto *px = static_cast<std::uint32_t *>(
      ::mmap(nullptr, 140 * 120 * 4, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
  px[30 * 140 + 20] = 0x80402010U; // premultiplied half-transparent
  wl_shm_pool *pool = wl_shm_create_pool(c.shm, fd, 140 * 120 * 4);
  wl_buffer *marked =
      wl_shm_pool_create_buffer(pool, 0, 140, 120, 140 * 4, WL_SHM_FORMAT_ARGB8888);
  wl_buffer_add_listener(marked, &kBuffer, &c);
  const auto frame = app.show<wayland::ToplevelCommitted>(marked);
  CHECK(frame.pixels.bytes[0] == 0x10 && frame.pixels.bytes[3] == 0x80);

  raster::CompositorScene scene;
  CHECK(wayland::apply_frontend_event(scene, mapped).created == mapped.id);
  (void)wayland::apply_frontend_event(scene, frame);
  auto *w = scene.find_window(mapped.id);
  CHECK(std::abs(w->content_rect_local().width - 100.0f) < 0.5f);

  // Its colours are premultiplied, and a frame of another size than the window
  // keeps its proportions.
  raster::DisplayList dl;
  w->content->paint(dl, raster::RectF{0, 0, 400, 300}, {});
  bool whole = false;
  for (const auto &cmd : dl.commands()) {
    if (const auto *d = std::get_if<raster::CmdDrawImage>(&cmd)) {
      whole = d->image_rect.width == 100.0f && d->image_rect.height == 60.0f &&
              d->dst_rect.width == 100.0f && d->dst_rect.height == 60.0f;
    }
  }
  CHECK(whole);
  CHECK(dynamic_cast<raster::PixelSurfaceContent *>(w->content.get())
            ->rgba_bitmap().premultiplied);

  // The pointer is told in coordinates of the whole surface.
  app.fe->post(wayland::InputToToplevel{mapped.id, input::PointerMoveEvent{5, 6, 0, 1}});
  CHECK(pump_until(*app.fe, c, [&] { return app.log.ptr_enter == 1; }));
  CHECK(app.log.last_x == 25.0 && app.log.last_y == 36.0);

  // A menu is placed from the window's corner, not the shadow's.
  auto *pos = xdg_wm_base_create_positioner(c.wm_base);
  xdg_positioner_set_size(pos, 50, 40);
  xdg_positioner_set_anchor_rect(pos, 10, 10, 1, 1);
  xdg_positioner_set_anchor(pos, XDG_POSITIONER_ANCHOR_TOP_LEFT);
  xdg_positioner_set_gravity(pos, XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT);
  PopupLog pl;
  wl_surface *ps = wl_compositor_create_surface(c.compositor);
  xdg_surface *pxs = xdg_wm_base_get_xdg_surface(c.wm_base, ps);
  xdg_surface_add_listener(pxs, &kPopupXdg, &pl);
  xdg_popup *popup = xdg_surface_get_popup(pxs, c.xsurface, pos);
  xdg_popup_add_listener(popup, &kPopup, &pl);
  xdg_surface_set_window_geometry(pxs, 8, 8, 50, 40); // it has a shadow, too
  wl_surface_commit(ps);
  CHECK(pump_until(*app.fe, c, [&] { return pl.xdg_configures == 1; }));
  xdg_surface_ack_configure(pxs, pl.xdg_serial);
  wl_buffer *pbuf = make_buffer(c, 66, 56, 0xEEEEEE);
  wl_surface_attach(ps, pbuf, 0, 0);
  wl_surface_commit(ps);
  const auto pm = app.wait<wayland::PopupMapped>();
  CHECK(pm.x == 10 && pm.y == 10 && pm.pixels.width == 50 && pm.pixels.height == 40);
  std::cout << "   [PASS] shadow cut off, input and menus counted from the window\n";
}

void test_keyboard_state_follows_the_seat() {
  std::cout << "8) Held keys: AltGr, shortcuts the shell keeps, a changed focus...\n";
  const auto keymap = input::create_xkb_keymap_service({"pl", "", ""});
  if (!keymap) {
    std::cout << "   [SKIP] xkbcommon not available\n";
    return;
  }
  wayland::FrontendOptions opts{1280, 720};
  opts.keymap_text = keymap->keymap_text();
  opts.keymap = keymap;
  MappedApp app(std::move(opts));
  auto &c = app.c;
  auto &log = app.log;
  app.first_commit();
  const auto id = app.show<wayland::ToplevelMapped>(make_buffer(c, 64, 48, 0)).id;
  auto press = [&](input::KeyCode kc, std::uint32_t code, input::KeyAction act) {
    const auto tr = keymap->process_key(kc, code, act);
    return input::KeyInputEvent{kc, code,     tr.keysym, act, tr.modifiers,
                                1,  tr.layout_group, tr.raw_modifiers};
  };
  using input::KeyAction;
  using input::KeyCode;

  // Alt went down for Alt+Tab; the window that opens then hears of it, and that
  // it is up again although no key event tells.
  (void)press(KeyCode::LeftAlt, 56, KeyAction::Pressed);
  app.fe->post(wayland::ConfigureToplevel{id, 64, 48, true, false});
  CHECK(pump_until(*app.fe, c, [&] { return log.kb_enter == 1 && log.mods_events == 1; }));
  CHECK(log.mods_depressed != 0);
  (void)press(KeyCode::LeftAlt, 56, KeyAction::Released);
  wayland::InputRouter router;
  for (auto &rq : router.route(input::KeyInputEvent{.key = KeyCode::LeftAlt,
                                                    .action = KeyAction::Released}, {})) {
    app.fe->post(std::move(rq));
  }
  CHECK(pump_until(*app.fe, c, [&] { return log.mods_events == 2; }));
  CHECK(log.mods_depressed == 0 && log.keys.empty());

  // AltGr is a modifier the shell itself does not know.
  app.fe->post(wayland::InputToToplevel{id, press(KeyCode::RightAlt, 100, KeyAction::Pressed)});
  app.fe->post(wayland::InputToToplevel{id, press(KeyCode::A, 30, KeyAction::Pressed)});
  CHECK(pump_until(*app.fe, c, [&] { return log.keys.size() == 2; }));
  CHECK(log.mods_at_key[0] == 0 && log.mods_at_key[1] != 0);
  app.fe->post(wayland::InputToToplevel{id, press(KeyCode::A, 30, KeyAction::Released)});
  app.fe->post(wayland::InputToToplevel{id, press(KeyCode::RightAlt, 100, KeyAction::Released)});
  CHECK(pump_until(*app.fe, c, [&] { return log.keys.size() == 4; }));
  CHECK(log.mods_depressed == 0);

  // Shift that nobody told about: the key still comes with it, not before it.
  (void)press(KeyCode::LeftShift, 42, KeyAction::Pressed);
  app.fe->post(wayland::InputToToplevel{id, press(KeyCode::A, 30, KeyAction::Pressed)});
  CHECK(pump_until(*app.fe, c, [&] { return log.keys.size() == 5; }));
  CHECK(log.mods_at_key[4] != 0);
  std::cout << "   [PASS] modifiers are always those of the seat\n";
}

void test_state_requests_unmap_and_busy_apps() {
  std::cout << "9) State requests, hiding and showing again, drags, a busy app...\n";
  MappedApp app({1280, 720});
  auto &c = app.c;
  app.first_commit();
  wl_buffer *buf = make_buffer(c, 64, 48, 0x336699);
  const auto id = app.show<wayland::ToplevelMapped>(buf).id;
  using What = wayland::ToplevelStateRequested::What;

  xdg_toplevel_set_maximized(c.toplevel);
  auto asked = app.wait<wayland::ToplevelStateRequested>();
  CHECK(asked.id == id && asked.what == What::Maximize);
  app.fe->post(wayland::ConfigureToplevel{id, 640, 480, true, true});
  CHECK(pump_until(*app.fe, c, [&] { return c.cfg_maximized; }));
  // What is already so, and what the shell cannot do, is answered at once.
  int before = c.configures;
  xdg_toplevel_set_maximized(c.toplevel);
  CHECK(pump_until(*app.fe, c, [&] { return c.configures == before + 1; }));
  xdg_toplevel_set_fullscreen(c.toplevel, nullptr);
  CHECK(pump_until(*app.fe, c, [&] { return c.configures == before + 2; }));
  CHECK(c.cfg_w == 640 && c.cfg_h == 480 && c.cfg_maximized && c.cfg_activated);
  xdg_toplevel_unset_maximized(c.toplevel);
  CHECK(app.wait<wayland::ToplevelStateRequested>().what == What::Unmaximize);
  xdg_toplevel_set_minimized(c.toplevel);
  CHECK(app.wait<wayland::ToplevelStateRequested>().what == What::Minimize);

  // Hidden with an empty commit, then shown again from the first commit on.
  wl_surface_attach(c.surface, nullptr, 0, 0);
  wl_surface_commit(c.surface);
  CHECK(app.wait<wayland::ToplevelUnmapped>().id == id);
  app.first_commit();
  CHECK(c.cfg_w == 0 && c.cfg_h == 0);
  CHECK(app.show<wayland::ToplevelMapped>(buf).id == id);

  // A drag the shell does not support ends at once.
  static const wl_data_source_listener kSource = {
      .target = [](void *, wl_data_source *, const char *) {},
      .send = [](void *, wl_data_source *, const char *, std::int32_t fd) { ::close(fd); },
      .cancelled = [](void *d, wl_data_source *) { *static_cast<bool *>(d) = true; },
      .dnd_drop_performed = [](void *, wl_data_source *) {},
      .dnd_finished = [](void *, wl_data_source *) {},
      .action = [](void *, wl_data_source *, std::uint32_t) {},
  };
  bool cancelled = false;
  auto *src = wl_data_device_manager_create_data_source(c.ddm);
  wl_data_source_add_listener(src, &kSource, &cancelled);
  auto *dd = wl_data_device_manager_get_data_device(c.ddm, c.seat);
  wl_data_device_start_drag(dd, src, c.surface, nullptr, 1);
  CHECK(pump_until(*app.fe, c, [&] { return cancelled; }));

  // The app stops reading for a while and is still there afterwards.
  for (int i = 0; i < 20000; ++i) {
    app.fe->post(wayland::InputToToplevel{
        id, input::PointerMoveEvent{static_cast<float>(i % 60), 5, 0, 1}});
    if (i % 500 == 0) app.fe->dispatch(0);
  }
  app.fe->dispatch(0);
  CHECK(app.fe->client_count() == 1);
  CHECK(pump_until(*app.fe, c, [&] { return app.log.motions == 19999; }, 2000));
  std::cout << "   [PASS] every request is answered, busy is not gone\n";
}

int main() {
  test_window_geometry_without_shadows();
  test_keyboard_state_follows_the_seat();
  test_state_requests_unmap_and_busy_apps();
  test_hung_app_is_disconnected();
  test_first_window();
  test_scene_sync();
  test_input();
  test_popups_decorations_cursors();
  test_teardown_uaf_and_modifier_regressions();
  std::cout << "All Wayland frontend tests passed.\n";
  return 0;
}
