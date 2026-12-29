#include <giraffa/raster/scene.hxx>
#include <giraffa/raster/shell_surface.hxx>

#include <algorithm>
#include <cmath>
#include <utility>

namespace giraffa::raster {

/// Rows of the side panel: dragged like objects, but with a menu of their own.
static bool is_panel_item(const objects::LivePresentation &p) {
  return p.object_type == "giraffa/dock-pin" || p.object_type == "giraffa/window";
}

namespace {

bool rect_contains(RectF r, float x, float y) noexcept {
  return x >= r.x && y >= r.y && x < r.x + r.width && y < r.y + r.height;
}

input::CursorShape cursor_for_resize_edges(std::uint8_t edges) noexcept {
  const bool n = (edges & input::EdgeTop) != 0;
  const bool s = (edges & input::EdgeBottom) != 0;
  const bool w = (edges & input::EdgeLeft) != 0;
  const bool e = (edges & input::EdgeRight) != 0;
  if (n && w) {
    return input::CursorShape::ResizeNW;
  }
  if (n && e) {
    return input::CursorShape::ResizeNE;
  }
  if (s && w) {
    return input::CursorShape::ResizeSW;
  }
  if (s && e) {
    return input::CursorShape::ResizeSE;
  }
  if (n) {
    return input::CursorShape::ResizeN;
  }
  if (s) {
    return input::CursorShape::ResizeS;
  }
  if (w) {
    return input::CursorShape::ResizeW;
  }
  if (e) {
    return input::CursorShape::ResizeE;
  }
  return input::CursorShape::Default;
}

input::CursorShape cursor_from_css_name(std::string_view name) noexcept {
  if (name == "pointer") {
    return input::CursorShape::Pointer;
  }
  if (name == "text") {
    return input::CursorShape::Text;
  }
  if (name == "grab") {
    return input::CursorShape::Grab;
  }
  if (name == "grabbing") {
    return input::CursorShape::Grabbing;
  }
  if (name == "move") {
    return input::CursorShape::Move;
  }
  if (name == "crosshair") {
    return input::CursorShape::Crosshair;
  }
  if (name == "not-allowed" || name == "no-drop") {
    return input::CursorShape::NotAllowed;
  }
  // Resize cursors (CSS names; also what Wayland cursor-shape maps to).
  if (name == "n-resize" || name == "ns-resize" || name == "row-resize") {
    return input::CursorShape::ResizeN;
  }
  if (name == "s-resize") return input::CursorShape::ResizeS;
  if (name == "e-resize" || name == "ew-resize" || name == "col-resize") {
    return input::CursorShape::ResizeE;
  }
  if (name == "w-resize") return input::CursorShape::ResizeW;
  if (name == "ne-resize" || name == "nesw-resize") return input::CursorShape::ResizeNE;
  if (name == "nw-resize" || name == "nwse-resize") return input::CursorShape::ResizeNW;
  if (name == "se-resize") return input::CursorShape::ResizeSE;
  if (name == "sw-resize") return input::CursorShape::ResizeSW;
  if (name == "all-scroll") return input::CursorShape::Move;
  return input::CursorShape::Default;
}

bool wants_raw_pointer(const Window &w) noexcept {
  if (!w.content) {
    return false;
  }
  return w.content->kind() == ContentKind::Pixel || w.want_raw_input;
}

} // namespace

CompositorScene::CompositorScene()
    : m_Actions(objects::create_in_memory_action_registry()),
      m_Theme(WindowTheme::default_theme()) {}

void CompositorScene::set_action_registry(
    std::unique_ptr<objects::IActionRegistry> registry) {
  m_Actions = registry ? std::move(registry)
                       : objects::create_in_memory_action_registry();
}

bool CompositorScene::uses_themed_chrome(const Window &w) const noexcept {
  return w.role == protocol::SurfaceRole::Toplevel &&
         w.decoration == protocol::DecorationMode::Themed &&
         w.origin != ClientOrigin::InternalWorker;
}

std::uint8_t CompositorScene::detect_resize_edges(const Window &w, float wx,
                                                  float wy) const noexcept {
  if (!uses_themed_chrome(w) || w.maximized) {
    return input::EdgeNone;
  }
  std::uint8_t edges = input::EdgeNone;
  if (wx >= 0.0f && wx < kResizeBorderPx) {
    edges |= input::EdgeLeft;
  } else if (wx > w.geometry.width - kResizeBorderPx &&
             wx <= w.geometry.width) {
    edges |= input::EdgeRight;
  }
  const float top_border =
      (m_Theme.layout == ChromeLayoutKind::TopBar) ? 3.0f : kResizeBorderPx;
  if (wy >= 0.0f && wy < top_border) {
    edges |= input::EdgeTop;
  } else if (wy > w.geometry.height - kResizeBorderPx &&
             wy <= w.geometry.height) {
    edges |= input::EdgeBottom;
  }
  return edges;
}

void CompositorScene::sync_content_viewport(Window &w) {
  if (!w.content) {
    return;
  }
  const RectF cr = w.content_rect_local();
  w.content->set_viewport(
      static_cast<std::uint32_t>(std::max(1.0f, std::round(cr.width))),
      static_cast<std::uint32_t>(std::max(1.0f, std::round(cr.height))),
      w.scale_factor);
}

void CompositorScene::rebuild_chrome(Window &w) {
  if (!uses_themed_chrome(w)) {
    w.chrome.reset();
    w.chrome_layout = {};
    sync_content_viewport(w);
    return;
  }

  if (!w.chrome) {
    w.chrome =
        std::make_unique<WindowChrome>(m_Fonts, &m_SharedResources);
    w.chrome->set_locale(m_SystemLocale);
  }

  WindowFrameState state;
  state.title = w.title;
  state.app_id = w.app_id;
  state.focused = w.focused;
  state.maximized = w.maximized;
  state.is_wayland_client = (w.origin == ClientOrigin::Wayland);
  state.color_override = w.color_override;
  state.tabs = w.tabs;
  state.document = w.content != nullptr && w.content->kind() == ContentKind::Document;

  w.chrome_layout = w.chrome->relayout(
      m_Theme, state, w.titlebar_widgets,
      static_cast<std::uint32_t>(std::max(1.0f, w.geometry.width)),
      static_cast<std::uint32_t>(std::max(1.0f, w.geometry.height)));
  sync_content_viewport(w);
}

void CompositorScene::set_window_theme(WindowTheme theme) {
  m_Theme = std::move(theme);
  for (auto &[id, win] : m_Windows) {
    if (win->content) {
      win->content->set_theme_css(m_Theme.app_tokens_css_for(
          win->app_id,
          win->color_override ? &*win->color_override : nullptr));
    }
    rebuild_chrome(*win); // the same chrome: it has the app's translations
  }
}

void CompositorScene::set_system_locale(const i18n::LocaleId &locale) {
  m_SystemLocale = locale;
  for (auto &[id, win] : m_Windows) {
    if (win->content) {
      win->content->set_locale(locale);
    }
    if (win->chrome) {
      win->chrome->set_locale(locale);
    }
  }
}

Window *
CompositorScene::create_window(const WindowCreateParams &params,
                               std::shared_ptr<ISurfaceContent> content) {
  if (params.id == 0 || m_Windows.contains(params.id)) {
    return nullptr;
  }

  auto win = std::make_unique<Window>();
  win->id = params.id;
  win->origin = params.origin;
  win->role = params.role;
  win->decoration = params.decoration;
  win->parent_id = params.parent_id;
  win->title = params.title;
  win->app_id = params.app_id;
  win->geometry = params.geometry;
  win->scale_factor = params.scale_factor;
  win->want_raw_input = params.want_raw_input;
  win->color_override = params.color_override;
  const bool give_focus =
      (params.role != protocol::SurfaceRole::Desktop &&
       params.role != protocol::SurfaceRole::Popup && m_FocusedWindow == 0);
  win->focused = give_focus;
  win->content = std::move(content);

  if (win->content) {
    win->content->set_locale(m_SystemLocale);
    win->content->set_theme_css(m_Theme.app_tokens_css_for(
        win->app_id,
        win->color_override ? &*win->color_override : nullptr));
  }

  rebuild_chrome(*win);

  Window *raw = win.get();
  m_Windows.emplace(params.id, std::move(win));
  if (params.role == protocol::SurfaceRole::Desktop) {
    m_ZOrder.insert(m_ZOrder.begin(), params.id);
  } else {
    m_ZOrder.push_back(params.id);
    if (give_focus) {
      m_FocusedWindow = params.id;
    }
  }
  return raw;
}

void CompositorScene::destroy_window(SurfaceId id) {
  m_Windows.erase(id);
  m_ZOrder.erase(std::remove(m_ZOrder.begin(), m_ZOrder.end(), id),
                 m_ZOrder.end());
  if (m_HoveredWindow == id) {
    m_HoveredWindow = 0;
  }
  if (m_FocusedWindow == id) {
    m_FocusedWindow = 0;
  }
  if (m_ActiveExpectation.surface_id == id) {
    clear_input_expectation();
  }
  if (m_ContextMenu.open && m_ContextMenu.source_surface_id == id) {
    m_ContextMenu = {};
  }
  bool grab_refs_id = false;
  if (const auto *wm = std::get_if<WindowMoveGrab>(&m_Grab)) {
    grab_refs_id = (wm->window_id == id);
  } else if (const auto *wr = std::get_if<WindowResizeGrab>(&m_Grab)) {
    grab_refs_id = (wr->window_id == id);
  } else if (const auto *pd = std::get_if<PendingDragGrab>(&m_Grab)) {
    grab_refs_id = (pd->source_surface_id == id);
  } else if (std::holds_alternative<LiveDragGrab>(m_Grab)) {
    grab_refs_id =
        (m_ActiveDrag.has_value() && m_ActiveDrag->source_surface_id == id);
  } else if (const auto *cg = std::get_if<ClientButtonGrab>(&m_Grab)) {
    grab_refs_id = (cg->window_id == id);
  }
  if (grab_refs_id ||
      (m_ActiveDrag.has_value() && m_ActiveDrag->source_surface_id == id)) {
    cancel_active_grab();
  }
}

Window *CompositorScene::find_window(SurfaceId id) noexcept {
  auto it = m_Windows.find(id);
  return it != m_Windows.end() ? it->second.get() : nullptr;
}

const Window *CompositorScene::find_window(SurfaceId id) const noexcept {
  auto it = m_Windows.find(id);
  return it != m_Windows.end() ? it->second.get() : nullptr;
}

bool CompositorScene::set_window_content(
    SurfaceId id, std::shared_ptr<ISurfaceContent> content) {
  auto *w = find_window(id);
  if (w == nullptr) {
    return false;
  }
  w->content = std::move(content);
  if (w->content) {
    w->content->set_locale(m_SystemLocale);
    w->content->set_theme_css(m_Theme.app_tokens_css_for(
        w->app_id, w->color_override ? &*w->color_override : nullptr));
    sync_content_viewport(*w);
  }
  return true;
}

bool CompositorScene::set_window_geometry(SurfaceId id, RectF geometry) {
  auto *w = find_window(id);
  if (w == nullptr) {
    return false;
  }
  w->geometry = geometry;
  rebuild_chrome(*w);
  return true;
}

bool CompositorScene::set_window_title(SurfaceId id, std::string title) {
  auto *w = find_window(id);
  if (w == nullptr) {
    return false;
  }
  w->title = std::move(title);
  rebuild_chrome(*w);
  return true;
}

bool CompositorScene::set_window_decoration(SurfaceId id,
                                            protocol::DecorationMode mode) {
  auto *w = find_window(id);
  if (w == nullptr) {
    return false;
  }
  w->decoration = mode;
  rebuild_chrome(*w);
  return true;
}

bool CompositorScene::set_window_maximized(SurfaceId id, bool maximized) {
  auto *w = find_window(id);
  if (w == nullptr) {
    return false;
  }
  w->maximized = maximized;
  rebuild_chrome(*w);
  return true;
}

bool CompositorScene::set_window_minimized(SurfaceId id, bool minimized) {
  auto *w = find_window(id);
  if (w == nullptr) {
    return false;
  }
  w->minimized = minimized;
  w->visible = !minimized;
  w->interactive = !minimized;
  if (minimized && m_FocusedWindow == id) {
    w->focused = false;
    m_FocusedWindow = 0;
    rebuild_chrome(*w);
  }
  return true;
}

bool CompositorScene::set_window_focused(SurfaceId id) {
  auto *target = find_window(id);
  if (target == nullptr) {
    return false;
  }
  if (m_FocusedWindow == id) {
    return true;
  }
  if (auto *prev = find_window(m_FocusedWindow)) {
    prev->focused = false;
    if (prev->content) {
      prev->content->set_focused(false);
    }
    rebuild_chrome(*prev);
  }
  m_FocusedWindow = id;
  target->focused = true;
  if (target->content) {
    target->content->set_focused(true);
  }
  rebuild_chrome(*target);
  return true;
}

void CompositorScene::clear_window_focus() {
  if (auto *prev = find_window(m_FocusedWindow)) {
    prev->focused = false;
    if (prev->content) {
      prev->content->set_focused(false);
    }
    rebuild_chrome(*prev);
  }
  m_FocusedWindow = 0;
}

bool CompositorScene::raise_window(SurfaceId id) {
  auto *w = find_window(id);
  if (w == nullptr || w->role == protocol::SurfaceRole::Desktop) {
    return false;
  }
  auto it = std::find(m_ZOrder.begin(), m_ZOrder.end(), id);
  if (it != m_ZOrder.end()) {
    m_ZOrder.erase(it);
    m_ZOrder.push_back(id);
  }
  return true;
}

bool CompositorScene::set_window_locale(SurfaceId id,
                                        const i18n::LocaleId &locale) {
  auto *w = find_window(id);
  if (w == nullptr) {
    return false;
  }
  if (w->content) {
    w->content->set_locale(locale);
  }
  if (w->chrome) {
    w->chrome->set_locale(locale);
  }
  return true;
}

bool CompositorScene::set_window_color_override(
    SurfaceId id, std::optional<config::AppHeaderColors> colors) {
  auto *w = find_window(id);
  if (w == nullptr) {
    return false;
  }
  w->color_override = std::move(colors);
  if (w->content) {
    w->content->set_theme_css(m_Theme.app_tokens_css_for(
        w->app_id, w->color_override ? &*w->color_override : nullptr));
  }
  rebuild_chrome(*w);
  return true;
}

bool CompositorScene::set_window_titlebar_widgets(
    SurfaceId id, std::vector<objects::LiveWidget> widgets) {
  auto *w = find_window(id);
  if (w == nullptr) {
    return false;
  }
  w->titlebar_widgets = std::move(widgets);
  rebuild_chrome(*w);
  return true;
}

bool CompositorScene::set_window_tabs(SurfaceId id,
                                      std::vector<WindowTabInfo> tabs) {
  auto *w = find_window(id);
  if (w == nullptr) {
    return false;
  }
  w->tabs = std::move(tabs);
  rebuild_chrome(*w);
  return true;
}

void CompositorScene::set_input_expectation(InputExpectation expectation) {
  if (!expectation.active()) {
    clear_input_expectation();
    return;
  }
  m_ActiveExpectation = std::move(expectation);
}

void CompositorScene::clear_input_expectation() noexcept {
  m_ActiveExpectation = {};
  m_Highlight.reset();
}

void CompositorScene::update_presentation_state(std::string_view object_uri,
                                                bool stale,
                                                std::string_view new_label) {
  for (auto &[id, win] : m_Windows) {
    if (win->content) {
      win->content->update_presentation_state(object_uri, stale, new_label);
    }
    if (win->chrome) {
      win->chrome->update_presentation_state(object_uri, stale,
                                                      new_label);
    }
  }
}

Window *CompositorScene::hit_test(float x, float y) noexcept {
  const bool in_area = m_WindowArea.empty() || rect_contains(m_WindowArea, x, y);
  for (auto it = m_ZOrder.rbegin(); it != m_ZOrder.rend(); ++it) {
    auto *w = find_window(*it);
    if (w != nullptr && w->visible && w->interactive &&
        (in_area || w->role == protocol::SurfaceRole::Desktop || w->morphed_widget) &&
        rect_contains(w->geometry, x, y)) {
      return w;
    }
  }
  return nullptr;
}

void CompositorScene::update_cursor_for_hover(const Window *hit, float wx,
                                              float wy) noexcept {
  if (std::holds_alternative<LiveDragGrab>(m_Grab) || m_ActiveDrag.has_value()) {
    m_EffectiveCursor = input::CursorShape::Grabbing;
    return;
  }
  if (std::holds_alternative<WindowMoveGrab>(m_Grab)) {
    m_EffectiveCursor = input::CursorShape::Move;
    return;
  }
  if (const auto *rg = std::get_if<WindowResizeGrab>(&m_Grab)) {
    m_EffectiveCursor = cursor_for_resize_edges(rg->edges);
    return;
  }
  if (hit == nullptr) {
    m_WhoLine.clear();
    m_EffectiveCursor = input::CursorShape::Default;
    return;
  }

  const RectF cr = hit->content_rect_local();
  if (!rect_contains(cr, wx, wy) && hit->chrome) {
    // Header buttons, tabs, and titlebar widgets win over resize edges on click.
    auto over = [&](std::string_view id) {
      const RectF r = hit->chrome->element_rect(id);
      return !r.empty() && rect_contains(r, wx, wy);
    };
    if (over("wm-btn-close") || over("wm-btn-maximize") ||
        over("wm-btn-minimize") ||
        (hit->tabs.size() > 1 && hit->chrome->hit_test_tab(wx, wy).has_value())) {
      m_EffectiveCursor = input::CursorShape::Pointer;
      return;
    }
  }

  const std::uint8_t edges = detect_resize_edges(*hit, wx, wy);
  if (edges != input::EdgeNone) {
    m_EffectiveCursor = cursor_for_resize_edges(edges);
    return;
  }

  if (!rect_contains(cr, wx, wy)) {
    m_EffectiveCursor = input::CursorShape::Default;
    return;
  }

  if (hit->content) {
    m_EffectiveCursor = cursor_from_css_name(hit->content->cursor_name());
  } else {
    m_EffectiveCursor = input::CursorShape::Default;
  }
}

// ============================================================================
// Unified OS-agnostic Input Pipeline
// ============================================================================

std::vector<SceneEvent>
CompositorScene::process_input(const input::InputEvent &event) {
  std::vector<SceneEvent> out;

  std::visit(
      [&](const auto &ev) {
        using T = std::decay_t<decltype(ev)>;
        if constexpr (std::is_same_v<T, input::PointerMoveEvent>) {
          handle_pointer_move(ev, out);
        } else if constexpr (std::is_same_v<T, input::PointerButtonEvent>) {
          handle_pointer_button(ev, out);
        } else if constexpr (std::is_same_v<T, input::PointerScrollEvent>) {
          handle_pointer_scroll(ev, out);
        } else if constexpr (std::is_same_v<T, input::PointerLeaveEvent>) {
          if (auto *prev = find_window(m_HoveredWindow)) {
            if (prev->chrome) {
              (void)prev->chrome->on_pointer_leave();
            }
            if (prev->content) {
              for (auto &ui : prev->content->on_pointer_leave()) {
                out.emplace_back(SceneUiEvent{prev->id, std::move(ui)});
              }
            }
          }
          cancel_active_grab();
          m_HoveredWindow = 0;
        } else if constexpr (std::is_same_v<T, input::KeyInputEvent>) {
          handle_key_event(ev, out);
        } else if constexpr (std::is_same_v<T, input::TextInputEvent>) {
          handle_text_input(ev, out);
        }
      },
      event);

  return out;
}

void CompositorScene::handle_pointer_move(const input::PointerMoveEvent &ev,
                                          std::vector<SceneEvent> &out) {
  // 0) Open native Live-Object context menu captures pointer hover
  if (m_ContextMenu.open) {
    constexpr float kMenuW = 228.0f;
    constexpr float kHdrH = 24.0f;
    constexpr float kItemH = 26.0f;
    constexpr float kPad = 4.0f;
    const float mx = m_ContextMenu.x;
    const float my = m_ContextMenu.y;
    m_ContextMenu.hovered_index = -1;
    if (ev.x >= mx && ev.x < mx + kMenuW && ev.y >= my + kHdrH + kPad) {
      const int idx = static_cast<int>((ev.y - (my + kHdrH + kPad)) / kItemH);
      if (idx >= 0 && static_cast<std::size_t>(idx) < m_ContextMenu.items.size()) {
        m_ContextMenu.hovered_index = idx;
      }
    }
    m_EffectiveCursor = (m_ContextMenu.hovered_index >= 0)
                            ? input::CursorShape::Pointer
                            : input::CursorShape::Default;
    return;
  }

  // 1) Active Live Drag
  if (std::holds_alternative<LiveDragGrab>(m_Grab) || m_ActiveDrag.has_value()) {
    update_drag(ev.x, ev.y);
    m_EffectiveCursor = input::CursorShape::Grabbing;
    return;
  }

  // 2) Pending Click-vs-Drag (promote to LiveDragGrab once threshold crossed!)
  if (auto *pd = std::get_if<PendingDragGrab>(&m_Grab)) {
    const float dist = std::hypot(ev.x - pd->start_x, ev.y - pd->start_y);
    if (dist >= kDragThresholdPx) {
      if (pd->presentation.has_value()) {
        if (!pd->from_chrome) {
          if (auto *w = find_window(pd->source_surface_id); w && w->content) {
            (void)w->content->on_pointer_leave();
          }
        }
        ActiveDragSession drag;
        drag.source_surface_id = pd->source_surface_id;
        drag.source_widget_id = pd->widget_id;
        drag.object = *pd->presentation;
        drag.pointer_x = ev.x;
        drag.pointer_y = ev.y;
        m_ActiveDrag = std::move(drag);
        m_Grab = LiveDragGrab{};
        update_drag(ev.x, ev.y);
        m_EffectiveCursor = input::CursorShape::Grabbing;
      } else if (pd->from_chrome) {
        if (auto *w = find_window(pd->source_surface_id); w && !w->maximized) {
          const float off_x = pd->start_x - w->geometry.x;
          const float off_y = pd->start_y - w->geometry.y;
          if (w->chrome) {
            (void)w->chrome->on_pointer_leave();
          } else if (w->content) {
            (void)w->content->on_pointer_leave();
          }
          m_Grab = WindowMoveGrab{w->id, off_x, off_y};
          w->geometry.x = ev.x - off_x;
          w->geometry.y = ev.y - off_y;
          m_EffectiveCursor = input::CursorShape::Move;
        } else {
          m_Grab = GrabNone{};
        }
      }
    }
    return;
  }

  // 3) Interactive Window Move Grab
  if (const auto *mg = std::get_if<WindowMoveGrab>(&m_Grab)) {
    if (auto *w = find_window(mg->window_id)) {
      w->geometry.x = ev.x - mg->grab_offset_x;
      w->geometry.y = ev.y - mg->grab_offset_y;
      m_EffectiveCursor = input::CursorShape::Move;
    }
    return;
  }

  // 4) Interactive Window Resize Grab
  if (const auto *rg = std::get_if<WindowResizeGrab>(&m_Grab)) {
    if (auto *w = find_window(rg->window_id)) {
      const float dx = ev.x - rg->start_x;
      const float dy = ev.y - rg->start_y;
      RectF next = rg->start_geometry;

      if ((rg->edges & input::EdgeRight) != 0) {
        next.width = std::max(kMinWindowWidth, rg->start_geometry.width + dx);
      }
      if ((rg->edges & input::EdgeBottom) != 0) {
        next.height =
            std::max(kMinWindowHeight, rg->start_geometry.height + dy);
      }
      if ((rg->edges & input::EdgeLeft) != 0) {
        const float new_w =
            std::max(kMinWindowWidth, rg->start_geometry.width - dx);
        next.x = rg->start_geometry.x + (rg->start_geometry.width - new_w);
        next.width = new_w;
      }
      if ((rg->edges & input::EdgeTop) != 0) {
        const float new_h =
            std::max(kMinWindowHeight, rg->start_geometry.height - dy);
        next.y = rg->start_geometry.y + (rg->start_geometry.height - new_h);
        next.height = new_h;
      }

      set_window_geometry(w->id, next);
      const RectF cr = w->content_rect_local();
      out.emplace_back(SceneWindowConfigured{
          w->id,
          static_cast<std::uint32_t>(std::max(1.0f, std::round(cr.width))),
          static_cast<std::uint32_t>(std::max(1.0f, std::round(cr.height))),
          w->scale_factor,
          w->focused,
          w->maximized,
      });
      m_EffectiveCursor = cursor_for_resize_edges(rg->edges);
    }
    return;
  }

  // 5) Client Button Grab (keeps routing move to captured window even outside bounds)
  if (const auto *cg = std::get_if<ClientButtonGrab>(&m_Grab)) {
    if (auto *w = find_window(cg->window_id); w && w->content) {
      const RectF cr = w->content_rect_screen();
      const float cx = ev.x - cr.x;
      const float cy = ev.y - cr.y;
      if (wants_raw_pointer(*w)) {
        out.emplace_back(SceneRawInputEvent{
            w->id,
            input::PointerMoveEvent{cx, cy, ev.modifiers, ev.timestamp_ns}});
      }
      for (auto &ui : w->content->on_pointer_move(cx, cy, ev.modifiers)) {
        out.emplace_back(SceneUiEvent{w->id, std::move(ui)});
      }
    }
    return;
  }

  // 6) Standard Hover Routing (no active grab)
  auto *hit = hit_test(ev.x, ev.y);
  const SurfaceId hit_id = hit ? hit->id : 0;

  if (m_HoveredWindow != 0 && m_HoveredWindow != hit_id) {
    if (auto *prev = find_window(m_HoveredWindow)) {
      if (prev->chrome) {
        (void)prev->chrome->on_pointer_leave();
      }
      if (prev->content) {
        for (auto &ui : prev->content->on_pointer_leave()) {
          out.emplace_back(SceneUiEvent{prev->id, std::move(ui)});
        }
      }
    }
  }
  if (m_HoveredWindow != hit_id) {
    m_HoveredContent = 0;
  }
  m_HoveredWindow = hit_id;
  m_Highlight.reset();

  if (hit == nullptr) {
    m_WhoLine.clear();
    m_EffectiveCursor = input::CursorShape::Default;
    return;
  }

  const float wx = ev.x - hit->geometry.x;
  const float wy = ev.y - hit->geometry.y;
  const RectF cr = hit->content_rect_local();
  const bool in_content = rect_contains(cr, wx, wy);

  // Genera context sensitivity highlighting
  if (m_ActiveExpectation.active()) {
    const objects::PresentationHitEntry *pres_hit = nullptr;
    float base_x = hit->geometry.x;
    float base_y = hit->geometry.y;

    if (!in_content && hit->chrome) {
      if (auto snap = hit->chrome->presentation_snapshot()) {
        pres_hit = snap->hit_test_presentation(wx, wy);
      }
    } else if (in_content && hit->content) {
      if (auto snap = hit->content->presentation_snapshot()) {
        base_x += cr.x;
        base_y += cr.y;
        pres_hit = snap->hit_test_presentation(wx - cr.x, wy - cr.y);
      }
    }

    if (pres_hit != nullptr && pres_hit->presentation.has_value()) {
      if (auto match = m_Types.match_or_translate(
              *pres_hit->presentation, m_ActiveExpectation.accepted_types)) {
        CompositorHighlight hl;
        hl.surface_id = hit->id;
        hl.element_id = pres_hit->element_id;
        hl.screen_rect = RectF{base_x + pres_hit->bounds.x,
                               base_y + pres_hit->bounds.y,
                               pres_hit->bounds.width, pres_hit->bounds.height};
        hl.badge_text = "[" + match->presentation.object_type + "] " +
                        match->presentation.label;
        hl.is_drop_target = false;
        m_Highlight = std::move(hl);
      }
    }
  }

  if (!in_content && m_HoveredContent == hit->id && hit->content) {
    for (auto &ui : hit->content->on_pointer_leave()) { // into the title bar
      out.emplace_back(SceneUiEvent{hit->id, std::move(ui)});
    }
  }
  m_HoveredContent = in_content ? hit->id : 0;

  if (in_content) {
    if (hit->chrome) {
      (void)hit->chrome->on_pointer_leave();
    }
    if (hit->content) {
      const float cx = wx - cr.x;
      const float cy = wy - cr.y;
      if (wants_raw_pointer(*hit)) {
        out.emplace_back(SceneRawInputEvent{
            hit->id,
            input::PointerMoveEvent{cx, cy, ev.modifiers, ev.timestamp_ns}});
      }
      for (auto &ui : hit->content->on_pointer_move(cx, cy, ev.modifiers)) {
        out.emplace_back(SceneUiEvent{hit->id, std::move(ui)});
      }
      // Update Genera-style Who-Line readout when hovering a Live Presentation.
      m_WhoLine.clear();
      if (auto snap = hit->content->presentation_snapshot()) {
        if (const auto *pe = snap->hit_test_presentation(cx, cy);
            pe && pe->presentation.has_value() &&
            !pe->presentation->object_type.empty() &&
            !is_panel_item(*pe->presentation)) {
          const auto &p = *pe->presentation;
          const std::string lbl = p.label.empty() ? p.object_uri : p.label;
          m_WhoLine = lbl + " [" + p.object_type + "]";
          const auto acts = m_Actions->query(p, m_Types);
          if (!acts.empty()) {
            m_WhoLine += "  ·  RMB: " + std::to_string(acts.size()) +
                         (acts.size() == 1 ? " action" : " actions");
          }
        }
      }
    }
  } else if (hit->chrome) {
    m_WhoLine.clear();
    (void)hit->chrome->on_pointer_move(wx, wy);
  } else {
    m_WhoLine.clear();
  }

  update_cursor_for_hover(hit, wx, wy);
}

void CompositorScene::handle_pointer_button(const input::PointerButtonEvent &ev,
                                            std::vector<SceneEvent> &out) {
  const bool pressed = (ev.action == input::ButtonAction::Pressed);
  const bool is_left =
      (ev.button == static_cast<std::uint32_t>(input::MouseButton::Left));
  const bool is_right_btn =
      (ev.button == static_cast<std::uint32_t>(input::MouseButton::Right));

  // ---- Handle open native Live-Object context menu ----
  if (m_ContextMenu.open) {
    if (pressed) {
      constexpr float kMenuW = 228.0f;
      constexpr float kHdrH = 24.0f;
      constexpr float kItemH = 26.0f;
      constexpr float kPad = 4.0f;
      const float mx = m_ContextMenu.x;
      const float my = m_ContextMenu.y;
      if (is_left && ev.x >= mx && ev.x < mx + kMenuW &&
          ev.y >= my + kHdrH + kPad) {
        const int idx = static_cast<int>((ev.y - (my + kHdrH + kPad)) / kItemH);
        if (idx >= 0 &&
            static_cast<std::size_t>(idx) < m_ContextMenu.items.size()) {
          const auto &chosen = m_ContextMenu.items[static_cast<std::size_t>(idx)];
          out.emplace_back(SceneActionInvoked{
              chosen.action.owner_client_id,
              chosen.action.action_id,
              chosen.target_object,
              m_ContextMenu.source_surface_id,
          });
        }
      }
      close_context_menu();
      m_EffectiveCursor = input::CursorShape::Default;
    }
    return;
  }

  // ---- Handle button release for active Grabs ----
  if (!pressed) {
    if (std::holds_alternative<LiveDragGrab>(m_Grab) ||
        m_ActiveDrag.has_value()) {
      if (is_left) {
        auto dropped = drop_drag(ev.x, ev.y);
        m_Grab = GrabNone{};
        m_EffectiveCursor = input::CursorShape::Default;
        if (dropped.has_value()) {
          out.emplace_back(std::move(*dropped));
        }
      }
      return;
    }

    if (const auto *pd = std::get_if<PendingDragGrab>(&m_Grab)) {
      if (is_left) {
        const PendingDragGrab copy = *pd;
        m_Grab = GrabNone{};
        if (m_ActiveExpectation.active()) {
          if (auto *w = find_window(copy.source_surface_id)) {
            const float wx = ev.x - w->geometry.x;
            const float wy = ev.y - w->geometry.y;
            const RectF cr = w->content_rect_local();
            const objects::PresentationHitEntry *pres_hit = nullptr;
            if (copy.from_chrome && w->chrome) {
              if (auto snap = w->chrome->presentation_snapshot()) {
                pres_hit = snap->hit_test_presentation(wx, wy);
              }
            } else if (!copy.from_chrome && w->content) {
              if (auto snap = w->content->presentation_snapshot()) {
                pres_hit = snap->hit_test_presentation(wx - cr.x, wy - cr.y);
              }
            }
            if (pres_hit != nullptr && pres_hit->presentation.has_value()) {
              if (auto match = m_Types.match_or_translate(
                      *pres_hit->presentation,
                      m_ActiveExpectation.accepted_types)) {
                out.emplace_back(ScenePresentationPicked{
                    m_ActiveExpectation.surface_id,
                    m_ActiveExpectation.expectation_id, w->id,
                    std::move(match->presentation),
                    std::move(match->translated_from_type)});
                clear_input_expectation();
                return;
              }
            }
          }
        }
        if (copy.from_chrome && !copy.widget_id.empty()) {
          if (auto *w = find_window(copy.source_surface_id); w && w->chrome) {
            (void)w->chrome->on_pointer_button(false, ev.x - w->geometry.x,
                                               ev.y - w->geometry.y);
          }
          out.emplace_back(
              SceneTitlebarWidgetActivated{copy.source_surface_id,
                                           copy.widget_id});
        } else if (auto *w = find_window(copy.source_surface_id);
                   w && w->content) {
          const RectF cr = w->content_rect_screen();
          const float cx = ev.x - cr.x;
          const float cy = ev.y - cr.y;
          if (wants_raw_pointer(*w)) {
            out.emplace_back(SceneRawInputEvent{
                w->id,
                input::PointerButtonEvent{ev.button, ev.action, cx, cy,
                                          ev.modifiers, ev.timestamp_ns}});
          }
          for (auto &ui : w->content->on_pointer_button(
                   ev.button, false, cx, cy, ev.modifiers)) {
            out.emplace_back(SceneUiEvent{w->id, std::move(ui)});
          }
        }
      }
      return;
    }

    if (std::holds_alternative<WindowMoveGrab>(m_Grab) ||
        std::holds_alternative<WindowResizeGrab>(m_Grab)) {
      if (is_left) {
        m_Grab = GrabNone{};
        if (auto *hit = hit_test(ev.x, ev.y)) {
          update_cursor_for_hover(hit, ev.x - hit->geometry.x,
                                  ev.y - hit->geometry.y);
        } else {
          m_EffectiveCursor = input::CursorShape::Default;
        }
      }
      return;
    }

    if (const auto *cg = std::get_if<ClientButtonGrab>(&m_Grab)) {
      if (ev.button == cg->button) {
        const SurfaceId captured_id = cg->window_id;
        m_Grab = GrabNone{};
        if (is_left && m_ActiveExpectation.active()) {
          if (auto *w = find_window(captured_id); w && w->content) {
            const RectF cr = w->content_rect_screen();
            if (auto snap = w->content->presentation_snapshot()) {
              const auto *pres_hit =
                  snap->hit_test_presentation(ev.x - cr.x, ev.y - cr.y);
              if (pres_hit != nullptr && pres_hit->presentation.has_value()) {
                if (auto match = m_Types.match_or_translate(
                        *pres_hit->presentation,
                        m_ActiveExpectation.accepted_types)) {
                  out.emplace_back(ScenePresentationPicked{
                      m_ActiveExpectation.surface_id,
                      m_ActiveExpectation.expectation_id, w->id,
                      std::move(match->presentation),
                      std::move(match->translated_from_type)});
                  clear_input_expectation();
                  return;
                }
              }
            }
          }
        }
        if (auto *w = find_window(captured_id); w && w->content) {
          const RectF cr = w->content_rect_screen();
          const float cx = ev.x - cr.x;
          const float cy = ev.y - cr.y;
          if (wants_raw_pointer(*w)) {
            out.emplace_back(SceneRawInputEvent{
                w->id,
                input::PointerButtonEvent{ev.button, ev.action, cx, cy,
                                          ev.modifiers, ev.timestamp_ns}});
          }
          for (auto &ui :
               w->content->on_pointer_button(ev.button, false, cx, cy,
                                             ev.modifiers)) {
            out.emplace_back(SceneUiEvent{w->id, std::move(ui)});
          }
        }
        return;
      }
    }
  }

  auto *hit = hit_test(ev.x, ev.y);
  if (hit == nullptr) {
    return;
  }

  const float wx = ev.x - hit->geometry.x;
  const float wy = ev.y - hit->geometry.y;
  const RectF cr = hit->content_rect_local();
  const bool in_content = rect_contains(cr, wx, wy);

  // 1) Genera pick-on-click when an active InputExpectation matches a Live Object
  if (is_left && !pressed && m_ActiveExpectation.active()) {
    const objects::PresentationHitEntry *pres_hit = nullptr;
    if (!in_content && hit->chrome) {
      if (auto snap = hit->chrome->presentation_snapshot()) {
        pres_hit = snap->hit_test_presentation(wx, wy);
      }
    } else if (in_content && hit->content) {
      if (auto snap = hit->content->presentation_snapshot()) {
        pres_hit = snap->hit_test_presentation(wx - cr.x, wy - cr.y);
      }
    }

    if (pres_hit != nullptr && pres_hit->presentation.has_value()) {
      if (auto match = m_Types.match_or_translate(
              *pres_hit->presentation, m_ActiveExpectation.accepted_types)) {
        out.emplace_back(ScenePresentationPicked{
            m_ActiveExpectation.surface_id,
            m_ActiveExpectation.expectation_id,
            hit->id,
            std::move(match->presentation),
            std::move(match->translated_from_type),
        });
        clear_input_expectation();
        return;
      }
    }
  }

  // 2) Raise & focus on click for non-desktop windows. Popups (menus) are
  // raised but never take focus: their parent window stays active.
  if (pressed && hit->role != protocol::SurfaceRole::Desktop) {
    raise_window(hit->id);
    if (m_FocusedWindow != hit->id && hit->role != protocol::SurfaceRole::Popup) {
      const SurfaceId old_focused = m_FocusedWindow;
      set_window_focused(hit->id);
      if (old_focused != 0) {
        out.emplace_back(SceneFocusChanged{old_focused, false});
      }
      out.emplace_back(SceneFocusChanged{hit->id, true});
    }
  }

  // 3) Chrome / Titlebar controls, app-handle gestures, Live Widgets & outer 5px Resize Border
  if (hit->chrome) {
    if (is_left) {
      if (!in_content) {
        (void)hit->chrome->on_pointer_button(pressed, wx, wy);
      } else if (!pressed) {
        (void)hit->chrome->on_pointer_leave();
      }
    }
    const bool is_right =
        (ev.button == static_cast<std::uint32_t>(input::MouseButton::Right));
    const bool is_middle =
        (ev.button == static_cast<std::uint32_t>(input::MouseButton::Middle));

    if (!in_content && pressed) {
      // 3a) App-icon move handle gestures: MMB closes window, RMB closes current tab
      const RectF handle_rc =
          hit->chrome->element_rect("wm-app-handle");
      if (!handle_rc.empty() && rect_contains(handle_rc, wx, wy)) {
        if (is_middle) {
          out.emplace_back(
              SceneWindowAction{hit->id, WindowChromeAction::Close});
          return;
        }
        if (is_right) {
          out.emplace_back(
              SceneWindowAction{hit->id, WindowChromeAction::CloseTab});
          return;
        }
      }

      // 3b) Window header buttons: Close (✕), Maximize (⤢), Minimize (—)
      if (is_left) {
        const RectF close_rc =
            hit->chrome->element_rect("wm-btn-close");
        if (!close_rc.empty() && rect_contains(close_rc, wx, wy)) {
          out.emplace_back(
              SceneWindowAction{hit->id, WindowChromeAction::Close});
          return;
        }
        const RectF max_rc =
            hit->chrome->element_rect("wm-btn-maximize");
        if (!max_rc.empty() && rect_contains(max_rc, wx, wy)) {
          out.emplace_back(
              SceneWindowAction{hit->id, WindowChromeAction::ToggleMaximize});
          return;
        }
        const RectF min_rc =
            hit->chrome->element_rect("wm-btn-minimize");
        if (!min_rc.empty() && rect_contains(min_rc, wx, wy)) {
          out.emplace_back(
              SceneWindowAction{hit->id, WindowChromeAction::Minimize});
          return;
        }
      }

      // 3c) Grouped window tabs: LMB switches inactive tab, MMB closes, RMB detaches.
      if (hit->tabs.size() > 1) {
        if (const auto tab = hit->chrome->hit_test_tab(wx, wy);
            tab.has_value() && tab->second != 0) {
          if (is_left && tab->second != hit->id) {
            out.emplace_back(
                SceneWindowAction{tab->second, WindowChromeAction::SelectTab});
            return;
          }
          if (is_middle) {
            out.emplace_back(
                SceneWindowAction{tab->second, WindowChromeAction::Close});
            return;
          }
          if (is_right) {
            out.emplace_back(
                SceneWindowAction{tab->second, WindowChromeAction::DetachTab});
            return;
          }
        }
      }
    }

    if (is_left) {
      if (!in_content) {
        if (auto snap = hit->chrome->presentation_snapshot()) {
          for (auto it = snap->entries.rbegin(); it != snap->entries.rend();
               ++it) {
            if (!it->titlebar_widget_id.empty() &&
                it->bounds.contains(wx, wy)) {
              if (!it->enabled) {
                return;
              }
              if (pressed) {
                m_Grab = PendingDragGrab{hit->id, it->titlebar_widget_id,
                                         it->presentation, ev.x, ev.y,
                                         /*from_chrome=*/true};
              } else {
                out.emplace_back(SceneTitlebarWidgetActivated{
                    hit->id, it->titlebar_widget_id});
              }
              return;
            }
          }
        }
      }

      if (pressed) {
        const std::uint8_t edges = detect_resize_edges(*hit, wx, wy);
        if (edges != input::EdgeNone) {
          m_Grab = WindowResizeGrab{hit->id, edges, ev.x, ev.y, hit->geometry};
          m_EffectiveCursor = cursor_for_resize_edges(edges);
          return;
        }

        // Titlebar double-click -> ToggleMaximize; otherwise interactive window move!
        if (!in_content) {
          constexpr std::uint64_t kDoubleClickNs = 400'000'000ULL;
          const bool is_double_click =
              (m_LastTitlebarClickWin == hit->id) &&
              (ev.timestamp_ns != 0) &&
              (ev.timestamp_ns >= m_LastTitlebarClickNs) &&
              ((ev.timestamp_ns - m_LastTitlebarClickNs) <= kDoubleClickNs) &&
              (std::hypot(ev.x - m_LastTitlebarClickX,
                          ev.y - m_LastTitlebarClickY) <= 6.0f);
          if (is_double_click) {
            m_LastTitlebarClickWin = 0;
            m_LastTitlebarClickNs = 0;
            out.emplace_back(
                SceneWindowAction{hit->id, WindowChromeAction::ToggleMaximize});
            return;
          }
          m_LastTitlebarClickWin = hit->id;
          m_LastTitlebarClickNs = ev.timestamp_ns;
          m_LastTitlebarClickX = ev.x;
          m_LastTitlebarClickY = ev.y;
          if (!hit->maximized) {
            m_Grab = WindowMoveGrab{hit->id, wx, wy};
            m_EffectiveCursor = input::CursorShape::Move;
            return;
          }
        }
      } else if (!in_content) {
        return;
      }
    }
  }

  // 4) Client viewport interaction (Mode 1 Pixel / Mode 2 Document / Worker)
  if (in_content && hit->content) {
    const float cx = wx - cr.x;
    const float cy = wy - cr.y;

    if (pressed) {
      // RMB on a Live Presentation opens the native Genera-style action context menu.
      if (is_right_btn && !m_ActiveExpectation.active() &&
          (hit->content->kind() == ContentKind::Document ||
           hit->content->kind() == ContentKind::Native)) {
        if (auto snap = hit->content->presentation_snapshot()) {
          if (const auto *entry = snap->hit_test_presentation(cx, cy);
              entry && entry->presentation.has_value() &&
              !is_panel_item(*entry->presentation)) {
            auto items = m_Actions->query(*entry->presentation, m_Types);
            if (!items.empty()) {
              m_ContextMenu.open = true;
              m_ContextMenu.x = ev.x;
              m_ContextMenu.y = ev.y;
              m_ContextMenu.source_surface_id = hit->id;
              m_ContextMenu.object = *entry->presentation;
              m_ContextMenu.items = std::move(items);
              m_ContextMenu.hovered_index = -1;
              m_WhoLine.clear();
              return;
            }
          }
        }
      }

      // A titlebar widget of a maximized window, shown in the shell's top bar.
      if (is_left && hit->content->kind() == ContentKind::Native) {
        if (auto snap = hit->content->presentation_snapshot()) {
          for (const auto &e : snap->entries) {
            if (e.owner_surface_id != 0 && e.bounds.contains(cx, cy)) {
              m_Grab = PendingDragGrab{e.owner_surface_id, e.titlebar_widget_id,
                                       e.presentation, ev.x, ev.y,
                                       /*from_chrome=*/true};
              return;
            }
          }
        }
      }

      // Check if pressing on a draggable Live Presentation in Mode 2 or Native shell (when not in expectation mode)
      if (is_left && !m_ActiveExpectation.active() &&
          (hit->content->kind() == ContentKind::Document ||
           hit->content->kind() == ContentKind::Native)) {
        if (auto snap = hit->content->presentation_snapshot()) {
          if (const auto *entry = snap->hit_test_presentation(cx, cy);
              entry && entry->presentation.has_value()) {
            m_Grab = PendingDragGrab{hit->id, entry->element_id,
                                     entry->presentation, ev.x, ev.y,
                                     /*from_chrome=*/false};
            for (auto &ui : hit->content->on_pointer_button(ev.button, true, cx,
                                                            cy, ev.modifiers)) {
              out.emplace_back(SceneUiEvent{hit->id, std::move(ui)});
            }
            return;
          }
        }
      }

      // Frameless pinned board widgets: click interacts with buttons, drag moves on board
      // (and dragging back onto the right rail re-docks the widget).
      if (is_left && hit->role == protocol::SurfaceRole::Widget &&
          !hit->morphed_widget && !hit->chrome) {
        m_Grab = PendingDragGrab{hit->id, "", std::nullopt, ev.x, ev.y,
                                 /*from_chrome=*/true};
      } else {
        m_Grab = ClientButtonGrab{hit->id, ev.button};
      }
    }

    if (wants_raw_pointer(*hit)) {
      out.emplace_back(SceneRawInputEvent{
          hit->id,
          input::PointerButtonEvent{ev.button, ev.action, cx, cy, ev.modifiers,
                                    ev.timestamp_ns}});
    }
    for (auto &ui :
         hit->content->on_pointer_button(ev.button, pressed, cx, cy,
                                         ev.modifiers)) {
      out.emplace_back(SceneUiEvent{hit->id, std::move(ui)});
    }
  }
}

void CompositorScene::handle_pointer_scroll(const input::PointerScrollEvent &ev,
                                            std::vector<SceneEvent> &out) {
  if (m_ContextMenu.open) {
    return;
  }
  auto *hit = hit_test(ev.x, ev.y);
  if (hit == nullptr || !hit->content) {
    return;
  }
  const RectF cr = hit->content_rect_screen();
  if (!rect_contains(cr, ev.x, ev.y)) {
    return;
  }
  const float cx = ev.x - cr.x;
  const float cy = ev.y - cr.y;

  if (wants_raw_pointer(*hit)) {
    out.emplace_back(SceneRawInputEvent{
        hit->id, input::PointerScrollEvent{ev.delta_x, ev.delta_y, cx, cy,
                                           ev.modifiers, ev.timestamp_ns}});
  }
  (void)hit->content->on_scroll(ev.delta_x, ev.delta_y, cx, cy);
}

void CompositorScene::handle_key_event(const input::KeyInputEvent &ev,
                                       std::vector<SceneEvent> &out) {
  // Global Escape cancels context menu, active grab, live drag, or Genera expectation
  if (ev.key == input::KeyCode::Escape &&
      ev.action == input::KeyAction::Pressed) {
    if (m_ContextMenu.open) {
      m_ContextMenu = {};
      return;
    }
    if (!std::holds_alternative<GrabNone>(m_Grab) || m_ActiveDrag.has_value() ||
        m_ActiveExpectation.active()) {
      cancel_active_grab();
      clear_input_expectation();
      return;
    }
  }

  auto *focused = find_window(m_FocusedWindow);
  if (focused == nullptr || !focused->content) {
    return;
  }

  if (wants_raw_pointer(*focused)) {
    out.emplace_back(SceneRawInputEvent{focused->id, ev});
  }
}

void CompositorScene::handle_text_input(const input::TextInputEvent &ev,
                                        std::vector<SceneEvent> &out) {
  auto *focused = find_window(m_FocusedWindow);
  if (focused == nullptr || !focused->content) {
    return;
  }
  if (wants_raw_pointer(*focused)) {
    out.emplace_back(SceneRawInputEvent{focused->id, ev});
  }
}

std::vector<SceneEvent>
CompositorScene::dispatch_pointer_move(float x, float y,
                                       std::uint32_t modifiers) {
  return process_input(input::PointerMoveEvent{x, y, modifiers, 0});
}

std::vector<SceneEvent>
CompositorScene::dispatch_pointer_button(std::uint32_t button, bool pressed,
                                         float x, float y,
                                         std::uint32_t modifiers) {
  return process_input(input::PointerButtonEvent{
      button,
      pressed ? input::ButtonAction::Pressed : input::ButtonAction::Released, x,
      y, modifiers, 0});
}

// ============================================================================
// Live Drag & Drop
// ============================================================================

bool CompositorScene::begin_drag_from_titlebar_widget(
    SurfaceId source_surface_id, std::string_view widget_id) {
  auto *w = find_window(source_surface_id);
  if (w == nullptr || !w->chrome) {
    return false;
  }
  auto snap = w->chrome->presentation_snapshot();
  if (!snap) {
    return false;
  }
  const auto *entry = snap->find_by_widget_id(widget_id);
  if (entry == nullptr || !entry->presentation.has_value()) {
    return false;
  }

  ActiveDragSession drag;
  drag.source_surface_id = source_surface_id;
  drag.source_widget_id = std::string(widget_id);
  drag.object = *entry->presentation;
  drag.pointer_x = w->geometry.x + entry->bounds.x + entry->bounds.width * 0.5f;
  drag.pointer_y = w->geometry.y + entry->bounds.y + entry->bounds.height * 0.5f;
  m_ActiveDrag = std::move(drag);
  m_Grab = LiveDragGrab{};
  m_EffectiveCursor = input::CursorShape::Grabbing;
  return true;
}

bool CompositorScene::begin_drag_at(float x, float y) {
  auto *hit = hit_test(x, y);
  if (hit == nullptr) {
    return false;
  }
  const float wx = x - hit->geometry.x;
  const float wy = y - hit->geometry.y;
  const RectF cr = hit->content_rect_local();
  const bool in_content = rect_contains(cr, wx, wy);

  const objects::PresentationHitEntry *entry = nullptr;
  if (!in_content && hit->chrome) {
    if (auto snap = hit->chrome->presentation_snapshot()) {
      entry = snap->hit_test_presentation(wx, wy);
    }
  } else if (in_content && hit->content) {
    if (auto snap = hit->content->presentation_snapshot()) {
      entry = snap->hit_test_presentation(wx - cr.x, wy - cr.y);
    }
  }

  if (entry == nullptr || !entry->presentation.has_value()) {
    return false;
  }

  ActiveDragSession drag;
  drag.source_surface_id = hit->id;
  drag.source_widget_id = entry->titlebar_widget_id;
  drag.object = *entry->presentation;
  drag.pointer_x = x;
  drag.pointer_y = y;
  m_ActiveDrag = std::move(drag);
  m_Grab = LiveDragGrab{};
  m_EffectiveCursor = input::CursorShape::Grabbing;
  return true;
}

void CompositorScene::update_drag(float x, float y) {
  if (!m_ActiveDrag.has_value()) {
    return;
  }
  m_ActiveDrag->pointer_x = x;
  m_ActiveDrag->pointer_y = y;
  m_Highlight.reset();

  auto *hit = hit_test(x, y);
  if (hit == nullptr) {
    return;
  }

  const float wx = x - hit->geometry.x;
  const float wy = y - hit->geometry.y;
  const RectF cr = hit->content_rect_local();
  const bool in_content = rect_contains(cr, wx, wy);

  const objects::PresentationHitEntry *target = nullptr;
  float base_x = hit->geometry.x;
  float base_y = hit->geometry.y;
  if (!in_content && hit->chrome) {
    if (auto snap = hit->chrome->presentation_snapshot()) {
      target = snap->hit_test_drop_target(wx, wy);
    }
  } else if (in_content && hit->content) {
    if (auto snap = hit->content->presentation_snapshot()) {
      base_x += cr.x;
      base_y += cr.y;
      target = snap->hit_test_drop_target(wx - cr.x, wy - cr.y);
    }
  }

  // A row of the panel's window list over itself: nothing would change.
  constexpr std::string_view kRow = "rail-tab-", kSurface = "widget-surface://";
  const std::string_view dragged = m_ActiveDrag->object.object_uri;
  if (target != nullptr && target->element_id.starts_with(kRow) &&
      dragged.starts_with(kSurface) &&
      dragged.substr(kSurface.size()) ==
          std::string_view(target->element_id).substr(kRow.size())) {
    target = nullptr;
  }

  if (target != nullptr &&
      m_Types.match_or_translate(m_ActiveDrag->object,
                                 target->accepted_drop_types)
          .has_value()) {
    CompositorHighlight hl;
    hl.surface_id = hit->id;
    hl.element_id = target->element_id;
    hl.screen_rect =
        RectF{base_x + target->bounds.x, base_y + target->bounds.y,
              target->bounds.width, target->bounds.height};
    std::string target_label;
    if (target->presentation && !target->presentation->label.empty()) {
      target_label = target->presentation->label;
    } else if (target->element_id.starts_with("board-drop-")) {
      target_label = "Move Here";
    } else if (target->element_id.starts_with(kRow)) {
      target_label = "Open as Tab";
    } else if (target->element_id.starts_with("rail-gap-")) {
      target_label = "Put Here";
      hl.screen_rect.y += hl.screen_rect.height * 0.5f - 1.0f; // a line between rows
      hl.screen_rect.height = 2.0f;
    } else if (target->element_id == "dock-drop") {
      target_label = (m_ActiveDrag->object.object_type == "giraffa/dock-pin")
                         ? "Reorder"
                         : "Pin to Panel";
    } else if (target->element_id == "rail-drop") {
      target_label = (m_ActiveDrag->object.object_type == "giraffa/rail-widget")
                         ? "Reorder Widget"
                         : "Widget Rail";
    } else if (target->element_id == "stage-wallpaper") {
      if (is_panel_item(m_ActiveDrag->object)) {
        target_label = "Unpin";
      } else if (m_ActiveDrag->object.object_type == "giraffa/rail-widget") {
        target_label = "Pin to Desktop";
      } else {
        target_label = "Set Wallpaper";
      }
    } else {
      target_label = target->element_id;
    }
    hl.badge_text = "Drop -> " + target_label;
    hl.is_drop_target = true;
    m_Highlight = std::move(hl);
  }
}

std::optional<ScenePresentationDrop> CompositorScene::drop_drag(float x,
                                                                float y) {
  if (!m_ActiveDrag.has_value()) {
    return std::nullopt;
  }
  update_drag(x, y);

  const ActiveDragSession drag = std::move(*m_ActiveDrag);
  m_ActiveDrag.reset();
  m_Highlight.reset();
  m_Grab = GrabNone{};
  m_EffectiveCursor = input::CursorShape::Default;

  auto *hit = hit_test(x, y);
  if (hit == nullptr) {
    return std::nullopt;
  }

  const float wx = x - hit->geometry.x;
  const float wy = y - hit->geometry.y;
  const RectF cr = hit->content_rect_local();
  const bool in_content = rect_contains(cr, wx, wy);

  const objects::PresentationHitEntry *target = nullptr;
  float lx = wx;
  float ly = wy;
  if (!in_content && hit->chrome) {
    if (auto snap = hit->chrome->presentation_snapshot()) {
      target = snap->hit_test_drop_target(wx, wy);
    }
  } else if (in_content && hit->content) {
    if (auto snap = hit->content->presentation_snapshot()) {
      lx = wx - cr.x;
      ly = wy - cr.y;
      target = snap->hit_test_drop_target(lx, ly);
    }
  }

  if (target == nullptr ||
      !m_Types.match_or_translate(drag.object, target->accepted_drop_types)
           .has_value()) {
    return std::nullopt;
  }

  return ScenePresentationDrop{
      hit->id,
      !target->element_id.empty() ? target->element_id
                                  : target->titlebar_widget_id,
      drag.source_surface_id,
      drag.object,
      lx,
      ly,
  };
}

void CompositorScene::cancel_drag() noexcept {
  m_ActiveDrag.reset();
  m_Highlight.reset();
  if (std::holds_alternative<LiveDragGrab>(m_Grab) ||
      std::holds_alternative<PendingDragGrab>(m_Grab)) {
    m_Grab = GrabNone{};
  }
  m_EffectiveCursor = input::CursorShape::Default;
}

void CompositorScene::cancel_active_grab() noexcept {
  m_ActiveDrag.reset();
  m_Highlight.reset();
  m_Grab = GrabNone{};
  m_EffectiveCursor = input::CursorShape::Default;
}

// ============================================================================
// Compositing
// ============================================================================

void CompositorScene::paint_window(SurfaceId id, ICanvas2D &canvas,
                                   std::optional<RectF> screen) {
  auto *w = find_window(id);
  if (w == nullptr || !w->visible || w->geometry.empty()) {
    return;
  }

  // Paint exterior window drop shadow before clipping to window geometry.
  if (w->chrome && !w->maximized) {
    canvas.save();
    canvas.concat_transform(
        Transform2D{1.0f, 0.0f, 0.0f, 1.0f, w->geometry.x, w->geometry.y});
    w->chrome->paint_shadow(canvas);
    canvas.restore();
  }

  canvas.save();
  canvas.clip_rect(w->geometry);
  canvas.concat_transform(
      Transform2D{1.0f, 0.0f, 0.0f, 1.0f, w->geometry.x, w->geometry.y});

  const Glass &glass = m_SharedResources.glass();
  if (glass.active()) {
    RectF s = screen.value_or(glass.screen());
    s.x -= w->geometry.x;
    s.y -= w->geometry.y;
    screen = s;
  }
  const bool document = w->content && w->content->kind() == ContentKind::Document;
  if (w->chrome) {
    w->chrome->set_content_edge(w->content ? w->content->edge_color() : std::nullopt);
    w->chrome->paint(canvas, screen);
  } else if (glass.active() && document) {
    glass.pane(canvas, w->content_rect_local(), {}, GlassTint::Sheet, screen);
  } else if (m_Theme.flows() && document) {
    // Its page is transparent (see --giraffa-page), and no frame is under it.
    canvas.fill_rect(w->content_rect_local(), {}, parse_hex_color(m_Theme.tokens.surface, {0x20, 0x25, 0x2E, 255}));
  }

  if (w->content) {
    const RectF cr = w->content_rect_local();
    const Radii radius =
        w->chrome ? w->chrome_layout.client_radius : Radii{};
    w->content->paint(canvas, cr, radius);
  }

  if (w->chrome) {
    w->chrome->paint_border(canvas);
  }

  canvas.restore();
}

void CompositorScene::paint_all(ICanvas2D &canvas) {
  for (const SurfaceId id : m_ZOrder) {
    paint_window(id, canvas);
  }

  if (m_Highlight.has_value() && !m_Highlight->screen_rect.empty()) {
    const Color accent = m_Highlight->is_drop_target
                             ? Color{34, 197, 94, 255}
                             : Color{56, 189, 248, 255};
    const Color tint{accent.r, accent.g, accent.b, 42};
    canvas.fill_rect(m_Highlight->screen_rect, Radii{6, 6, 6, 6}, tint);

    Borders b;
    b.top = BorderEdge{2.0f, BorderStyle::Solid, accent};
    b.right = b.top;
    b.bottom = b.top;
    b.left = b.top;
    b.radius = Radii{6, 6, 6, 6};
    canvas.draw_borders(m_Highlight->screen_rect, b);
  }
}

void CompositorScene::paint_context_menu(ICanvas2D &canvas,
                                         RectF bounds) const {
  if (!m_ContextMenu.open || m_ContextMenu.items.empty()) {
    return;
  }
  constexpr float kMenuW = 228.0f;
  constexpr float kHdrH = 24.0f;
  constexpr float kItemH = 26.0f;
  constexpr float kPad = 4.0f;
  const float menu_h =
      kHdrH + kPad * 2.0f + kItemH * static_cast<float>(m_ContextMenu.items.size());
  float mx = m_ContextMenu.x;
  float my = m_ContextMenu.y;
  if (!bounds.empty()) {
    mx = std::clamp(mx, bounds.x + 6.0f,
                    std::max(bounds.x + 6.0f, bounds.x + bounds.width - kMenuW - 6.0f));
    my = std::clamp(my, bounds.y + 6.0f,
                    std::max(bounds.y + 6.0f, bounds.y + bounds.height - menu_h - 6.0f));
  }
  // Keep stored coordinates aligned with clamped visual rect for hit-testing.
  const_cast<ContextMenuState &>(m_ContextMenu).x = mx;
  const_cast<ContextMenuState &>(m_ContextMenu).y = my;

  const ShellStyle st = ShellStyle::from_tokens(m_Theme.tokens);
  const RectF mr{mx, my, kMenuW, menu_h};
  const Radii rad{7.0f, 7.0f, 7.0f, 7.0f};
  canvas.draw_box_shadow(BoxShadow{mr, rad, 0, 6, 18, 0, Color{0, 0, 0, 110}, false});
  const Glass &glass = m_SharedResources.glass();
  fill_surface(canvas, glass, mr, rad, GlassTint::Pop, st.card_bg);

  // Header showing object label + type
  if (!glass.active()) {
    canvas.fill_rect(RectF{mx, my, kMenuW, kHdrH}, Radii{7.0f, 7.0f, 0, 0},
                     st.surface_low_bg);
  }
  canvas.fill_rect(RectF{mx, my + kHdrH - 1.0f, kMenuW, 1.0f}, {}, st.border);
  std::string hdr = m_ContextMenu.object.label.empty()
                        ? m_ContextMenu.object.object_type
                        : m_ContextMenu.object.label;
  const auto fitted = [&](std::string_view t, float size, float max_w) {
    FontSpec spec;
    spec.family = m_Fonts.default_family();
    spec.size_px = size;
    const FontId f = m_Fonts.resolve_font(spec);
    auto out = m_Fonts.fit_text(f, t, max_w);
    m_Fonts.release_font(f);
    return out;
  };
  hdr = fitted(hdr, 10.0f, kMenuW - 20.0f);
  {
    TextDrawParams tp;
    tp.font_size = 10.0f;
    tp.color = st.muted_fg;
    tp.text = hdr;
    tp.bounds = RectF{mx + 10.0f, my + 4.0f, kMenuW - 20.0f, 16.0f};
    tp.baseline_y = my + 16.0f;
    canvas.draw_text(tp);
  }

  float iy = my + kHdrH + kPad;
  for (std::size_t i = 0; i < m_ContextMenu.items.size(); ++i) {
    const auto &it = m_ContextMenu.items[i];
    const RectF ir{mx + 4.0f, iy, kMenuW - 8.0f, kItemH};
    const bool hov = (static_cast<int>(i) == m_ContextMenu.hovered_index);
    if (hov) {
      Color hbg = it.action.destructive ? st.close_bg : st.accent;
      canvas.fill_rect(ir, Radii{4.0f, 4.0f, 4.0f, 4.0f}, hbg);
    }
    TextDrawParams tp;
    tp.font_size = 11.5f;
    tp.color = hov ? (glass.active() ? st.shell_bg : Color{255, 255, 255, 255})
                   : (it.action.destructive ? st.close_bg : st.fg);
    const bool tagged = !it.translated_from_type.empty() && !hov;
    tp.text = fitted(it.action.label, 11.5f, ir.width - (tagged ? 58.0f : 16.0f));
    tp.bounds = RectF{ir.x + 8.0f, ir.y + 4.0f, ir.width - 16.0f, 18.0f};
    tp.baseline_y = ir.y + 17.0f;
    canvas.draw_text(tp);

    if (tagged) {
      TextDrawParams tag;
      tag.font_size = 8.5f;
      tag.color = st.muted_fg;
      tag.text = "via dir";
      tag.bounds = RectF{ir.x + ir.width - 42.0f, ir.y + 6.0f, 36.0f, 14.0f};
      tag.baseline_y = ir.y + 16.0f;
      canvas.draw_text(tag);
    }
    iy += kItemH;
  }

  Borders b;
  for (BorderEdge *e : {&b.top, &b.right, &b.bottom, &b.left}) {
    e->width = 1.0f;
    e->style = BorderStyle::Solid;
    e->color = st.border;
  }
  b.radius = rad;
  canvas.draw_borders(mr, b);
}

} // namespace giraffa::raster
