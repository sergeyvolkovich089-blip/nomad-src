#include <giraffa/wayland/scene_bridge.hxx>

#include <giraffa/raster/surface_content.hxx>

#include <algorithm>
#include <cmath>
#include <span>

namespace giraffa::wayland {
namespace {

using raster::CompositorScene;
using raster::RectF;

raster::PixelSurfaceContent *pixel_content(raster::Window &w) {
  return dynamic_cast<raster::PixelSurfaceContent *>(w.content.get());
}

void commit(raster::PixelSurfaceContent &content, const PixelCopy &px) {
  (void)content.commit_pixels(px.width, px.height, px.stride, px.format,
                              std::span<const std::uint8_t>(px.bytes));
}

/// Resizes the window so its content area (inside the themed chrome) is
/// exactly w x h, keeping the top-left corner. True if that changed it.
bool fit_content(CompositorScene &scene, raster::Window &w, std::uint32_t cw,
                 std::uint32_t ch) {
  const RectF content = w.content_rect_local();
  const float extra_w = w.geometry.width - content.width;
  const float extra_h = w.geometry.height - content.height;
  const RectF g{w.geometry.x, w.geometry.y, static_cast<float>(cw) + extra_w,
                static_cast<float>(ch) + extra_h};
  if (g.width != w.geometry.width || g.height != w.geometry.height) {
    return scene.set_window_geometry(w.id, g);
  }
  return false;
}

std::shared_ptr<raster::PixelSurfaceContent> new_content(CompositorScene &scene,
                                                         const PixelCopy &px) {
  auto content = std::make_shared<raster::PixelSurfaceContent>(scene.allocate_pixel_image_id());
  content->set_wayland_pixels();
  commit(*content, px);
  return content;
}

} // namespace

BridgeOutcome apply_frontend_event(CompositorScene &scene, const FrontendEvent &event,
                                   RectF bounds,
                                   const std::function<bool(raster::SurfaceId)> &is_floating) {
  BridgeOutcome out;
  std::visit(
      [&](const auto &e) {
        using T = std::decay_t<decltype(e)>;
        if constexpr (std::is_same_v<T, ToplevelMapped>) {
          if (scene.find_window(e.id) != nullptr) {
            return;
          }
          raster::WindowCreateParams p;
          p.id = e.id;
          p.origin = raster::ClientOrigin::Wayland;
          p.role = protocol::SurfaceRole::Toplevel;
          p.decoration = protocol::DecorationMode::Themed;
          p.title = !e.title.empty() ? e.title
                                     : (!e.app_id.empty() ? e.app_id : "Wayland app");
          p.app_id = e.app_id;
          p.geometry = RectF{80.0f, 80.0f, static_cast<float>(e.pixels.width),
                             static_cast<float>(e.pixels.height)};
          auto content = new_content(scene, e.pixels);
          auto *w = scene.create_window(p, std::move(content));
          if (w == nullptr) {
            return;
          }
          w->closes_itself = true;
          (void)fit_content(scene, *w, e.pixels.width, e.pixels.height);
          out.created = e.id;
        } else if constexpr (std::is_same_v<T, PopupMapped>) {
          const auto *parent = scene.find_window(e.parent);
          if (parent == nullptr || scene.find_window(e.id) != nullptr) {
            out.reply = CloseToplevel{e.id}; // parent gone: nothing to anchor to
            return;
          }
          const RectF base = parent->content_rect_screen();
          RectF g{base.x + static_cast<float>(e.x), base.y + static_cast<float>(e.y),
                  static_cast<float>(e.pixels.width), static_cast<float>(e.pixels.height)};
          if (!bounds.empty()) { // slide back on screen
            g.x = std::clamp(g.x, bounds.x, std::max(bounds.x, bounds.x + bounds.width - g.width));
            g.y = std::clamp(g.y, bounds.y,
                             std::max(bounds.y, bounds.y + bounds.height - g.height));
          }
          raster::WindowCreateParams p;
          p.id = e.id;
          p.origin = raster::ClientOrigin::Wayland;
          p.role = protocol::SurfaceRole::Popup;
          p.decoration = protocol::DecorationMode::Custom; // menus: no title bar
          p.parent_id = e.parent;
          p.app_id = parent->app_id;
          p.geometry = g;
          auto content = new_content(scene, e.pixels);
          if (scene.create_window(p, std::move(content)) != nullptr) {
            out.popup_created = e.id;
          }
        } else if constexpr (std::is_same_v<T, CursorChanged>) {
          if (auto *w = scene.find_window(e.id)) {
            if (auto *pc = pixel_content(*w)) pc->set_cursor_name(e.css_name);
          }
        } else if constexpr (std::is_same_v<T, ToplevelCommitted>) {
          auto *w = scene.find_window(e.id);
          if (w == nullptr) {
            // The compositor already closed this window: ask the app to quit it.
            out.reply = CloseToplevel{e.id};
            return;
          }
          if (auto *pc = pixel_content(*w)) {
            commit(*pc, e.pixels);
          }
          // A floating window follows a size the app chose itself (a dialog that
          // grew, a terminal that keeps to whole rows). All others keep theirs.
          const RectF c = w->content_rect_local();
          const bool size_differs =
              std::abs(c.width - static_cast<float>(e.pixels.width)) >= 1.0f ||
              std::abs(c.height - static_cast<float>(e.pixels.height)) >= 1.0f;
          if (size_differs && e.own_size && !w->maximized &&
              scene.resizing_window() != e.id && (!is_floating || is_floating(e.id)) &&
              fit_content(scene, *w, e.pixels.width, e.pixels.height)) {
            out.resized = e.id;
          }
        } else if constexpr (std::is_same_v<T, ToplevelTitleChanged>) {
          if (scene.find_window(e.id) != nullptr && !e.title.empty()) {
            (void)scene.set_window_title(e.id, e.title);
            out.retitled = e.id;
          }
        } else if constexpr (std::is_same_v<T, ToplevelAppIdChanged>) {
          if (auto *w = scene.find_window(e.id)) {
            w->app_id = e.app_id;
          }
        } else if constexpr (std::is_same_v<T, ToplevelUnmapped>) {
          if (scene.find_window(e.id) != nullptr) {
            scene.destroy_window(e.id);
            out.destroyed = e.id;
          }
        }
      },
      event);
  return out;
}

std::vector<HostRequest> InputRouter::route(const input::InputEvent &in,
                                            const std::vector<raster::SceneEvent> &evs) {
  std::vector<HostRequest> out;
  raster::SurfaceId pointer_target = 0;
  for (const auto &ev : evs) {
    if (auto rq = input_request_for(ev)) {
      const auto &it = std::get<InputToToplevel>(*rq);
      if (!std::holds_alternative<input::KeyInputEvent>(it.event)) {
        pointer_target = it.id;
      }
      out.push_back(std::move(*rq));
    }
  }
  const bool pointer_event = std::holds_alternative<input::PointerMoveEvent>(in) ||
                             std::holds_alternative<input::PointerButtonEvent>(in) ||
                             std::holds_alternative<input::PointerScrollEvent>(in) ||
                             std::holds_alternative<input::PointerLeaveEvent>(in);
  if (const auto *b = std::get_if<input::PointerButtonEvent>(&in);
      b != nullptr && b->action == input::ButtonAction::Pressed) {
    out.insert(out.begin(), PointerPressed{pointer_target});
  }
  if (pointer_event && m_PointerOver != 0 && pointer_target != m_PointerOver) {
    out.insert(out.begin(), InputToToplevel{m_PointerOver, input::PointerLeaveEvent{}});
  }
  if (pointer_event) {
    m_PointerOver = pointer_target;
  }
  if (std::holds_alternative<input::KeyInputEvent>(in) && out.empty()) {
    out.push_back(RefreshModifiers{}); // a shortcut: Alt may be up again
  }
  return out;
}

void SceneSync::forget(raster::SurfaceId id) {
  m_Sent.erase(id);
  m_Gone.insert(id);
}

void SceneSync::welcome(raster::SurfaceId id) { m_Gone.erase(id); }

std::vector<HostRequest> SceneSync::poll(const CompositorScene &scene) {
  std::vector<HostRequest> out;
  std::vector<raster::SurfaceId> alive;
  std::erase_if(m_Gone, [&](auto id) { return scene.find_window(id) == nullptr; });
  for (const auto id : scene.z_order()) {
    if (!is_wayland_surface(id) || m_Gone.contains(id)) continue;
    const auto *w = scene.find_window(id);
    if (w == nullptr) continue;
    alive.push_back(id);
    const RectF c = w->content_rect_local();
    const Sent now{static_cast<std::uint32_t>(std::max(1.0f, std::round(c.width))),
                   static_cast<std::uint32_t>(std::max(1.0f, std::round(c.height))),
                   w->focused, w->maximized};
    auto it = m_Sent.find(id);
    if (it != m_Sent.end() && it->second == now) continue;
    m_Sent[id] = now;
    out.push_back(ConfigureToplevel{id, now.width, now.height, now.activated, now.maximized});
  }
  for (auto it = m_Sent.begin(); it != m_Sent.end();) {
    if (std::find(alive.begin(), alive.end(), it->first) == alive.end()) {
      out.push_back(CloseToplevel{it->first});
      it = m_Sent.erase(it);
    } else {
      ++it;
    }
  }
  return out;
}

std::optional<HostRequest> input_request_for(const raster::SceneEvent &event) {
  const auto *raw = std::get_if<raster::SceneRawInputEvent>(&event);
  if (raw == nullptr || !is_wayland_surface(raw->surface_id) ||
      std::holds_alternative<input::TextInputEvent>(raw->event)) {
    return std::nullopt; // apps turn keys into text themselves (xkb)
  }
  return InputToToplevel{raw->surface_id, raw->event};
}

std::optional<HostRequest> host_request_for(const raster::SceneEvent &event) {
  if (const auto *c = std::get_if<raster::SceneWindowConfigured>(&event)) {
    if (is_wayland_surface(c->surface_id)) {
      return ConfigureToplevel{c->surface_id, c->content_width, c->content_height,
                               c->focused, c->maximized};
    }
  } else if (const auto *a = std::get_if<raster::SceneWindowAction>(&event)) {
    if (is_wayland_surface(a->surface_id) &&
        (a->action == raster::WindowChromeAction::Close ||
         a->action == raster::WindowChromeAction::CloseTab)) {
      return CloseToplevel{a->surface_id};
    }
  }
  return std::nullopt;
}

} // namespace giraffa::wayland
