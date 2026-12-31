#include <giraffa/raster/window_chrome.hxx>

#include <giraffa/raster/shell_surface.hxx> // parse_hex_color / ShellStyle

#include <algorithm>
#include <array>
#include <cmath>

namespace giraffa::raster {

namespace {

Color mix(Color a, Color b, float t) {
  auto m = [t](std::uint8_t x, std::uint8_t y) {
    return static_cast<std::uint8_t>(std::clamp(x + (y - x) * t, 0.0f, 255.0f));
  };
  return Color{m(a.r, b.r), m(a.g, b.g), m(a.b, b.b), m(a.a, b.a)};
}

Color alpha(Color c, float a) {
  c.a = static_cast<std::uint8_t>(std::clamp(a, 0.0f, 1.0f) * 255.0f);
  return c;
}

float luma(Color c) {
  return (0.299f * static_cast<float>(c.r) + 0.587f * static_cast<float>(c.g) + 0.114f * static_cast<float>(c.b)) / 255.0f;
}

std::string lang_tag(std::string_view uri) {
  if (const auto s = uri.rfind('/'); s != std::string_view::npos) uri = uri.substr(s + 1);
  if (const auto d = uri.find('.'); d != std::string_view::npos) uri = uri.substr(0, d);
  return std::string(uri);
}

Radii rr(float r) { return Radii{r, r, r, r}; }

Borders uniform_border(float w, Color c, Radii r) {
  Borders b;
  for (BorderEdge *e : {&b.top, &b.right, &b.bottom, &b.left}) {
    e->width = w;
    e->style = BorderStyle::Solid;
    e->color = c;
  }
  b.radius = r;
  return b;
}

bool contains(RectF r, float x, float y) noexcept {
  return x >= r.x && y >= r.y && x < r.x + r.width && y < r.y + r.height;
}

constexpr float kWidgetGap = 4.0f;
constexpr ImageId kSharedImageBit = ImageId{1} << 63;

} // namespace

WindowChrome::WindowChrome(FontEngine &fonts, ResourceStore *shared_resources)
    : m_Fonts(fonts), m_SharedResources(shared_resources) {
  m_Snapshot = std::make_shared<objects::PresentationSnapshot>();
}

WindowChrome::~WindowChrome() {
  for (const auto &[key, id] : m_FontCache) {
    m_Fonts.release_font(id);
  }
}

void WindowChrome::set_locale(const i18n::LocaleId &locale) {
  m_Translator.set_locale(locale);
  rerun_layout();
}

void WindowChrome::rerun_layout() {
  if (m_W <= 0) return;
  const auto src = m_SrcWidgets;
  const auto tabs = m_SrcTabs;
  const auto theme = m_Theme;
  auto state = m_State;
  state.tabs = tabs;
  (void)relayout(theme, state, src, static_cast<std::uint32_t>(m_W),
                 static_cast<std::uint32_t>(m_H));
}

bool WindowChrome::register_catalog(std::string_view uri,
                                    std::span<const std::uint8_t> bytes) {
  const bool ok = m_Translator.register_catalog_memory(lang_tag(uri), bytes);
  if (ok) set_locale(m_Translator.locale());
  return ok;
}

bool WindowChrome::update_presentation_state(std::string_view uri, bool stale,
                                             std::string_view new_label) {
  bool hit = false;
  for (auto &w : m_SrcWidgets) {
    if (w.presentation && w.presentation->object_uri == uri) {
      w.presentation->stale = stale;
      if (!new_label.empty()) w.presentation->label = std::string(new_label);
      hit = true;
    }
  }
  if (hit) rerun_layout();
  return hit;
}

FontId WindowChrome::resolve_cached_font(float size, int weight) const {
  const int key = static_cast<int>(std::lround(size * 10.0f)) * 1000 + weight;
  if (auto it = m_FontCache.find(key); it != m_FontCache.end()) {
    return it->second;
  }
  FontSpec spec;
  spec.family = m_Fonts.default_family();
  spec.size_px = size;
  spec.weight = weight;
  const FontId id = const_cast<FontEngine &>(m_Fonts).resolve_font(spec);
  m_FontCache.emplace(key, id);
  return id;
}

float WindowChrome::text_w(std::string_view t, float size, int weight) const {
  return m_Fonts.measure_text(resolve_cached_font(size, weight), t);
}

void WindowChrome::draw_text(ICanvas2D &c, float x, float cy, std::string_view t,
                             float size, Color col, int weight, float max_w,
                             bool strike) const {
  if (t.empty() || max_w < 4.0f) return;
  const FontId f = resolve_cached_font(size, weight);
  const FontMetrics fm = m_Fonts.get_metrics(f);
  std::string s(t);
  if (m_Fonts.measure_text(f, s) > max_w) {
    while (!s.empty()) {
      s.pop_back();
      while (!s.empty() && (static_cast<unsigned char>(s.back()) & 0xC0) == 0x80) s.pop_back();
      if (m_Fonts.measure_text(f, s + "\xE2\x80\xA6") <= max_w) {
        s += "\xE2\x80\xA6";
        break;
      }
    }
  }
  TextDrawParams p;
  const FontId face = m_Fonts.face_id(f);
  p.font_id = face != 0 ? face : f;
  p.font_size = size;
  p.color = col;
  p.text = s;
  p.line_through = strike;
  p.bounds = RectF{x, cy - fm.height * 0.5f, m_Fonts.measure_text(f, s), fm.height};
  p.baseline_y = cy + (fm.ascent - fm.descent) * 0.5f;
  c.draw_text(p);
}

std::string WindowChrome::hit_test_control(float x, float y) const {
  if (contains(m_Close, x, y)) return "wm-btn-close";
  if (contains(m_Max, x, y)) return "wm-btn-maximize";
  if (contains(m_Min, x, y)) return "wm-btn-minimize";
  if (contains(m_Handle, x, y)) return "wm-app-handle";
  if (m_Tabs.size() > 1) {
    for (std::size_t i = 0; i < m_Tabs.size(); ++i) {
      if (contains(m_Tabs[i].rect, x, y)) return "wm-tab-" + std::to_string(i);
    }
  }
  for (auto it = m_Widgets.rbegin(); it != m_Widgets.rend(); ++it) {
    if (it->w.enabled && contains(it->rect, x, y)) return "wm-widget-" + it->w.widget_id;
  }
  return {};
}

std::optional<std::pair<std::size_t, std::uint64_t>>
WindowChrome::hit_test_tab(float x, float y) const noexcept {
  for (std::size_t i = 0; i < m_Tabs.size(); ++i) {
    if (contains(m_Tabs[i].rect, x, y)) {
      return std::pair<std::size_t, std::uint64_t>{i, m_Tabs[i].info.surface_id};
    }
  }
  return std::nullopt;
}

bool WindowChrome::on_pointer_move(float x, float y) {
  std::string next = hit_test_control(x, y);
  if (next == m_HoverId) return false;
  m_HoverId = std::move(next);
  return true;
}

bool WindowChrome::on_pointer_button(bool pressed, float x, float y) {
  std::string next_hover = hit_test_control(x, y);
  std::string next_pressed = pressed ? next_hover : std::string{};
  const bool changed = (next_hover != m_HoverId) || (next_pressed != m_PressedId);
  m_HoverId = std::move(next_hover);
  m_PressedId = std::move(next_pressed);
  return changed;
}

bool WindowChrome::on_pointer_leave() {
  if (m_HoverId.empty() && m_PressedId.empty()) return false;
  m_HoverId.clear();
  m_PressedId.clear();
  return true;
}

ChromeLayout WindowChrome::relayout(const WindowTheme &theme,
                                    const WindowFrameState &state,
                                    std::span<const objects::LiveWidget> widgets,
                                    std::uint32_t width, std::uint32_t height) {
  m_SrcWidgets.assign(widgets.begin(), widgets.end());
  m_SrcTabs.assign(state.tabs.begin(), state.tabs.end());
  m_Theme = theme;
  m_W = static_cast<float>(std::max<std::uint32_t>(1, width));
  m_H = static_cast<float>(std::max<std::uint32_t>(1, height));
  m_Title = std::string(state.title);
  m_AppId = std::string(state.app_id);
  m_State = state;
  m_State.title = m_Title;
  m_State.app_id = m_AppId;
  m_State.tabs = m_SrcTabs;

  m_Classes = state.focused ? "focused" : "inactive";
  if (state.maximized) m_Classes += " maximized";
  if (state.is_wayland_client) m_Classes += " wayland-client";
  if (!m_AppId.empty()) m_Classes += " app-" + m_AppId;

  m_Widgets.clear();
  for (const auto &w : widgets) {
    WidgetBox b;
    b.w = w;
    b.text = w.label.empty() ? w.widget_id : w.label;
    if (!w.i18n_key.empty()) b.text = m_Translator.translate(w.i18n_key, b.text);
    b.stale = w.presentation && w.presentation->stale;
    m_Widgets.push_back(std::move(b));
  }

  const bool max = state.maximized;
  const bool is_glass = !theme.tokens.glass_shell.empty();
  const float bw = (max || is_glass) ? 0.0f : 1.0f;
  ChromeLayout out;

  auto widget_w = [&](const WidgetBox &b) {
    float w = text_w(b.text, 11.0f, 700) + 14.0f;
    if (!b.w.badge_text.empty()) w += text_w(b.w.badge_text, 9.0f, 700) + 12.0f;
    return w;
  };

  m_Tabs.clear();
  const bool btns_left =
      (theme.buttons_position == WindowButtonsPosition::Left);

  if (theme.layout == ChromeLayoutKind::SideBar) {
    const float sw = theme.sidebar_width;
    const float b2 = max ? 0.0f : 1.0f;
    m_Titlebar = RectF{b2, b2, sw, m_H - 2 * b2};
    const float bw3 = std::max(12.0f, (sw - 24.0f) / 3.0f);
    if (btns_left) {
      const float by = b2 + 8.0f;
      m_Close = RectF{b2 + 8.0f, by, bw3, 24.0f};
      m_Min = RectF{m_Close.x + bw3 + 4.0f, by, bw3, 24.0f};
      m_Max = RectF{m_Min.x + bw3 + 4.0f, by, bw3, 24.0f};
      m_Handle = RectF{b2 + 8, b2 + 40, 22, 22};
    } else {
      m_Handle = RectF{b2 + 8, b2 + 8, 22, 22};
      const float by = m_H - b2 - 32;
      m_Min = RectF{b2 + 8.0f, by, bw3, 24.0f};
      m_Max = RectF{m_Min.x + bw3 + 4.0f, by, bw3, 24.0f};
      m_Close = RectF{m_Max.x + bw3 + 4.0f, by, bw3, 24.0f};
    }
    m_TitleX = b2 + 10;
    m_TitleMaxW = sw - 20.0f;
    float y = m_Handle.y + m_Handle.height + 32.0f;
    for (auto &b : m_Widgets) {
      b.rect = RectF{b2 + 8, y, sw - 16, 24};
      y += 28;
    }
    m_Client = RectF{b2 + sw, b2, std::max(1.0f, m_W - b2 * 2 - sw),
                     std::max(1.0f, m_H - b2 * 2)};
    out.client_radius = max ? Radii{} : theme.client_clip_radius;
  } else {
    const float th = static_cast<float>(theme.titlebar_height);
    m_Titlebar = RectF{bw, bw, m_W - 2 * bw, th};
    const bool aqua =
        (theme.tokens.buttons_style == "dots" || theme.tokens.buttons_style == "aqua");
    const float btn_w = aqua ? 21.0f : (th + 4.0f);
    const float btn_pad = aqua ? 7.0f : 0.0f;
    const float cy = bw + th * 0.5f;
    const float hs = std::min(18.0f, th - 10.0f);

    float tabs_start_x = bw;
    float rx = m_W - bw - 6.0f;
    if (btns_left) {
      m_Close = RectF{bw + btn_pad, bw, btn_w, th};
      m_Min = RectF{bw + btn_pad + btn_w, bw, btn_w, th};
      m_Max = RectF{bw + btn_pad + btn_w * 2.0f, bw, btn_w, th};
      tabs_start_x = bw + btn_pad * 2.0f + btn_w * 3.0f + 1.0f;
    } else {
      m_Close = RectF{m_W - bw - btn_pad - btn_w, bw, btn_w, th};
      m_Max = RectF{m_Close.x - btn_w, bw, btn_w, th};
      m_Min = RectF{m_Max.x - btn_w, bw, btn_w, th};
      rx = m_Min.x - btn_pad - 6.0f;
    }

    // Reserve space for slot 2 (right-aligned) widgets first so they stay pinned cleanly,
    // without colliding with tabs or left-side window buttons on narrow windows.
    const float chip_h = std::max(18.0f, th - 10.0f);
    const float min_tabs_reserve = std::min(56.0f, std::max(0.0f, rx - tabs_start_x));
    for (auto it = m_Widgets.rbegin(); it != m_Widgets.rend(); ++it) {
      if (it->w.slot != 2) continue;
      const float w = widget_w(*it);
      if (rx - w < tabs_start_x + min_tabs_reserve) {
        it->rect = RectF{};
        continue;
      }
      rx -= w;
      it->rect = RectF{rx, cy - chip_h * 0.5f, w, chip_h};
      rx -= kWidgetGap;
    }

    // Prepare tab list (single synthetic tab when window is not grouped).
    std::vector<WindowTabInfo> effective_tabs = m_SrcTabs;
    if (effective_tabs.empty()) {
      effective_tabs.push_back(
          WindowTabInfo{0, m_Title, m_AppId, true, m_State.color_override});
    }

    const std::size_t n_tabs = effective_tabs.size();
    const float single_cap = (n_tabs == 1) ? 220.0f : 168.0f;
    const float min_tab_w = (n_tabs == 1) ? 56.0f : 48.0f;
    const float reserve_drag = (n_tabs == 1) ? 16.0f : 28.0f;
    const float avail_tabs = std::max(0.0f, rx - tabs_start_x - reserve_drag);

    std::vector<float> widths(n_tabs, min_tab_w);
    float total_w = 0.0f;
    for (std::size_t i = 0; i < n_tabs; ++i) {
      if (tab_shows_title(effective_tabs, i)) {
        const float tw = text_w(effective_tabs[i].title, 12.0f, 500);
        widths[i] = std::clamp(8.0f + hs + 6.0f + tw + 14.0f, min_tab_w, single_cap);
      } else {
        widths[i] = 8.0f + hs + 8.0f;
      }
      total_w += widths[i];
    }
    if (total_w > avail_tabs && total_w > 0.0f) {
      const float floor_w = std::min(
          8.0f + hs + 8.0f,
          n_tabs > 0 ? (avail_tabs / static_cast<float>(n_tabs)) : 0.0f);
      const float scale = avail_tabs / total_w;
      float scaled_total = 0.0f;
      for (float &w : widths) {
        w = std::max(floor_w, w * scale);
        scaled_total += w;
      }
      if (scaled_total > avail_tabs && scaled_total > 0.0f) {
        const float fit = avail_tabs / scaled_total;
        for (float &w : widths) w *= fit;
      }
    }

    float tx = tabs_start_x;
    bool set_handle = false;
    for (std::size_t i = 0; i < n_tabs; ++i) {
      TabBox tb;
      tb.info = effective_tabs[i];
      tb.rect = RectF{tx, bw, widths[i], th};
      tb.icon_rect = RectF{tx + 8.0f, cy - hs * 0.5f, hs, hs};
      tb.title_x = tb.icon_rect.x + tb.icon_rect.width + 6.0f;
      tb.title_max_w = tab_shows_title(effective_tabs, i)
                           ? std::max(0.0f, (tx + widths[i] - 8.0f) - tb.title_x)
                           : 0.0f;
      if (tb.info.active || !set_handle) {
        m_Handle = tb.icon_rect;
        m_TitleX = tb.title_x;
        m_TitleMaxW = tb.title_max_w;
        set_handle = true;
      }
      tx += widths[i];
      m_Tabs.push_back(std::move(tb));
    }
    m_PrimaryW = tx - tabs_start_x;

    // Slot 0 & slot 1 widgets sit quietly in the neutral bar right after the last tab.
    float lx = tx + 8.0f;
    for (int slot : {0, 1}) {
      for (auto &b : m_Widgets) {
        if (b.w.slot != slot) continue;
        const float w = widget_w(b);
        if (lx + w <= rx - 2.0f) {
          b.rect = RectF{lx, cy - chip_h * 0.5f, w, chip_h};
          lx += w + kWidgetGap;
        } else {
          b.rect = RectF{};
        }
      }
    }

    m_Client = RectF{bw, bw + th, std::max(1.0f, m_W - 2 * bw),
                     std::max(1.0f, m_H - 2 * bw - th)};
    out.client_radius = max ? Radii{} : theme.client_clip_radius;
  }

  out.client_viewport = m_Client;
  build_snapshot();
  return out;
}

void WindowChrome::build_snapshot() {
  auto snap = std::make_shared<objects::PresentationSnapshot>();
  snap->generation = ++m_Gen;
  for (const auto &b : m_Widgets) {
    if (b.rect.empty()) continue;
    objects::PresentationHitEntry e;
    e.element_id = "wm-widget-" + b.w.widget_id;
    e.titlebar_widget_id = b.w.widget_id;
    e.enabled = b.w.enabled;
    e.bounds = objects::BoxF{b.rect.x, b.rect.y, b.rect.width, b.rect.height};
    e.presentation = b.w.presentation;
    e.accepted_drop_types = b.w.accepted_drop_types;
    snap->entries.push_back(std::move(e));
  }
  m_Snapshot = std::move(snap);
}

RectF WindowChrome::element_rect(std::string_view id) const {
  if (!id.empty() && id.front() == '#') id.remove_prefix(1);
  if (id == "wm-app-handle") return m_Handle;
  if (id == "wm-btn-minimize") return m_Min;
  if (id == "wm-btn-maximize") return m_Max;
  if (id == "wm-btn-close") return m_Close;
  if (id == "wm-titlebar") return m_Titlebar;
  if (id == "client-viewport") return m_Client;
  if (id.starts_with("wm-tab-")) {
    const auto num = id.substr(7);
    if (!num.empty()) {
      std::size_t idx = 0;
      bool ok = true;
      for (char ch : num) {
        if (ch < '0' || ch > '9') { ok = false; break; }
        idx = idx * 10 + static_cast<std::size_t>(ch - '0');
      }
      if (ok && idx < m_Tabs.size()) return m_Tabs[idx].rect;
    }
  }
  if (id.starts_with("wm-widget-")) {
    const auto wid = id.substr(10);
    for (const auto &b : m_Widgets)
      if (b.w.widget_id == wid) return b.rect;
  }
  return {};
}

std::string WindowChrome::widget_text(std::string_view widget_id) const {
  for (const auto &b : m_Widgets)
    if (b.w.widget_id == widget_id) return b.text;
  return {};
}

void WindowChrome::paint_shadow(ICanvas2D &c) const {
  if (m_State.maximized || m_W <= 0.0f || m_H <= 0.0f) {
    return;
  }
  const auto &tk = m_Theme.tokens;
  if (tk.shadow_strength == 0) return;
  // An inactive window lies lower: half of everything.
  const float part = m_State.focused ? 1.0f : 0.5f;
  c.draw_box_shadow(BoxShadow{
      RectF{0, 0, m_W, m_H}, rr(m_Theme.frame_radius), 0, static_cast<float>(tk.shadow_drop) * part,
      static_cast<float>(tk.shadow_blur) * part, 0,
      Color{0, 0, 0, static_cast<std::uint8_t>(static_cast<float>(tk.shadow_strength) * 2.55f * part)}, false});
}

void WindowChrome::paint(ICanvas2D &c, std::optional<RectF> screen) const {
  const auto &tk = m_Theme.tokens;
  ShellStyle st = ShellStyle::from_tokens(tk);
  const config::AppHeaderColors &ac = m_State.color_override.has_value()
                                          ? *m_State.color_override
                                          : tk.colors_for_app(m_AppId);
  const bool focus = m_State.focused;
  const bool max = m_State.maximized;
  const bool show_accent = focus || !m_Theme.focus_accent_active_only;

  const Color tab_accent = parse_hex_color(ac.primary_bg, {0xEA, 0xD3, 0x9C, 255});
  const Color tab_accent_fg = parse_hex_color(ac.primary_fg, {0x24, 0x1D, 0x0E, 255});

  const Color bar_bg = st.surface_low_bg;
  const Color tab_fg = show_accent ? tab_accent_fg : st.muted_fg;

  const float R = max ? 0.0f : m_Theme.frame_radius;
  const float top_r = max ? 0.0f : (st.glass ? R : std::max(0.0f, R - 1.0f));
  const RectF frame{0, 0, m_W, m_H};

  const Glass *glass = m_SharedResources != nullptr && st.glass &&
                               m_SharedResources->glass().active()
                           ? &m_SharedResources->glass()
                           : nullptr;
  const bool flow = m_Theme.flows();
  if (glass != nullptr) {
    // Header and sheet side by side, not one over the other.
    const bool side = m_Theme.layout == ChromeLayoutKind::SideBar;
    const float edge = side ? m_Titlebar.x + m_Titlebar.width : m_Titlebar.y + m_Titlebar.height;
    const RectF head = side ? RectF{0, 0, edge, m_H} : RectF{0, 0, m_W, edge};
    const RectF sheet = side ? RectF{edge, 0, m_W - edge, m_H} : RectF{0, edge, m_W, m_H - edge};
    if (flow) {
      glass->pane(c, frame, rr(R), GlassTint::Sheet, screen);
    } else {
      glass->pane(c, head, side ? Radii{R, 0, 0, R} : Radii{R, R, 0, 0}, GlassTint::Shell, screen);
      glass->pane(c, sheet, side ? Radii{0, R, R, 0} : Radii{0, 0, R, R}, GlassTint::Sheet, screen);
    }
  } else if (!flow) {
    c.fill_rect(frame, rr(R), st.card_bg);
  }
  if (flow) {
    // One surface from the top of the window to its foot. A breath of the
    // app's colour comes down from above and is gone somewhere in the content;
    // above pixels, which hide what is under them, at their edge.
    const bool dark = luma(st.fg) > 0.5f;
    const Color ground = m_Edge ? *m_Edge : parse_hex_color(tk.surface, st.card_bg);
    const float deep = m_State.document ? std::min(m_H, m_Titlebar.height * 4.0f) : m_Titlebar.y + m_Titlebar.height;
    const float strong = !show_accent ? 0.0f : dark ? 0.15f : 0.26f;
    const bool see_through = glass != nullptr && !m_Edge;
    const auto step = [&](float at, float part) {
      return GradientStop{at, see_through ? alpha(tab_accent, strong * part) : mix(ground, tab_accent, strong * part)};
    };
    LinearGradient g;
    g.y1 = deep;
    g.stops = {step(0.0f, 1.0f), step(0.35f, 0.56f), step(0.7f, 0.16f), step(1.0f, 0.0f)};
    c.fill_linear_gradient(RectF{0, 0, m_W, deep}, Radii{R, R, 0, 0}, g);
    if (!see_through) c.fill_rect(RectF{0, deep, m_W, m_H - deep}, Radii{0, 0, R, R}, ground);
    // The ink of the title is for the ground it lies on, whatever the app has.
    const Color top = see_through ? st.card_bg : mix(ground, tab_accent, strong * 0.7f);
    if (contrast_ratio(st.fg, top) < 4.5f) {
      st.fg = luma(top) > 0.56f ? Color{0x16, 0x18, 0x1C, 255} : Color{0xF6, 0xF8, 0xFA, 255};
      st.muted_fg = mix(st.fg, top, 0.35f);
    }
  }

  auto draw_line = [&](float x0, float y0, float x1, float y1, float w, Color col) {
    const float dx = x1 - x0, dy = y1 - y0, len = std::sqrt(dx * dx + dy * dy);
    if (len < 0.01f) return;
    c.save();
    c.concat_transform(Transform2D{dx / len, dy / len, -dy / len, dx / len, x0, y0});
    c.fill_rect(RectF{-w * 0.5f, -w * 0.5f, len + w, w}, rr(w * 0.5f), col);
    c.restore();
  };

  // Monochrome ghost window buttons at rest; soft semantic color only on hover/press.
  auto paint_button = [&](RectF r, std::string_view id, Radii rad,
                          Color hover_bg, Color hover_fg) -> Color {
    const bool down = (m_PressedId == id);
    const bool hov = (m_HoverId == id);
    if (down || hov) {
      Color bg = down ? mix(hover_bg, Color{0, 0, 0, 255}, 0.16f) : hover_bg;
      if (flow) {
        const float d = std::min(r.width, r.height) - 8.0f; // a spot of its own, not a corner of the bar
        r = RectF{r.x + (r.width - d) * 0.5f, r.y + (r.height - d) * 0.5f, d, d};
        rad = rr(d * 0.5f);
      }
      c.fill_rect(r, rad, bg);
      return hover_fg;
    }
    return focus ? st.muted_fg : alpha(st.muted_fg, 0.6f);
  };

  const bool btns_left =
      (m_Theme.buttons_position == WindowButtonsPosition::Left);
  const bool aqua_btns = st.aqua_buttons;
  auto buttons = [&](float y, float h, bool sidebar_mode) {
    if (aqua_btns) {
      const bool any_hov = (m_HoverId == "wm-btn-close" ||
                            m_HoverId == "wm-btn-minimize" ||
                            m_HoverId == "wm-btn-maximize");
      auto draw_gem = [&](RectF r, std::string_view id, Color base, Color gfg,
                          int kind) {
        const bool down = (m_PressedId == id);
        const bool hov = (m_HoverId == id);
        const float d = 12.0f;
        const float rad = d * 0.5f;
        const RectF gr{r.x + (r.width - d) * 0.5f, r.y + (r.height - d) * 0.5f, d, d};
        Color col = (focus || any_hov) ? base : Color{0xC4, 0xCB, 0xD4, 255};
        if (st.flat_dots) {
          if (!focus && !any_hov) col = alpha(st.fg, 0.3f);
          if (down) col = mix(col, Color{0, 0, 0, 255}, 0.22f);
          else if (hov) col = mix(col, Color{255, 255, 255, 255}, 0.14f);
          c.fill_rect(gr, rr(rad), col);
        } else {
          if (down) col = mix(col, Color{0, 0, 0, 255}, 0.22f);
          else if (hov) col = mix(col, Color{255, 255, 255, 255}, 0.10f);
          LinearGradient g;
          g.x0 = gr.x; g.y0 = gr.y; g.x1 = gr.x; g.y1 = gr.y + gr.height;
          g.stops = {
              {0.00f, mix(col, Color{255, 255, 255, 255}, 0.36f)},
              {0.48f, col},
              {1.00f, mix(col, Color{255, 255, 255, 255}, 0.24f)},
          };
          c.fill_linear_gradient(gr, rr(rad), g);
          c.draw_borders(gr, uniform_border(1.0f, mix(col, Color{0, 0, 0, 255}, 0.28f), rr(rad)));
          c.fill_rect(RectF{gr.x + 2.5f, gr.y + 1.4f, d - 5.0f, 3.6f}, rr(1.8f),
                      alpha(Color{255, 255, 255, 255}, 0.70f));
        }
        if (any_hov) {
          const float cx = gr.x + rad, cy = gr.y + rad, gd = 2.6f;
          if (kind == 0) { // close
            draw_line(cx - gd, cy - gd, cx + gd, cy + gd, 1.3f, gfg);
            draw_line(cx - gd, cy + gd, cx + gd, cy - gd, 1.3f, gfg);
          } else if (kind == 1) { // min
            draw_line(cx - gd, cy, cx + gd, cy, 1.3f, gfg);
          } else { // max (+)
            draw_line(cx - gd, cy, cx + gd, cy, 1.3f, gfg);
            draw_line(cx, cy - gd, cx, cy + gd, 1.3f, gfg);
          }
        }
      };
      draw_gem(RectF{m_Close.x, y, m_Close.width, h}, "wm-btn-close", st.close_bg, st.close_fg, 0);
      draw_gem(RectF{m_Min.x, y, m_Min.width, h}, "wm-btn-minimize", st.min_bg, st.min_fg, 1);
      draw_gem(RectF{m_Max.x, y, m_Max.width, h}, "wm-btn-maximize", st.max_bg, st.max_fg, 2);
      return;
    }

    const Radii min_r = sidebar_mode ? rr(3.0f) : Radii{};
    const Radii max_r = sidebar_mode ? rr(3.0f) : Radii{};
    const Radii close_r = sidebar_mode
                              ? rr(3.0f)
                              : (btns_left ? Radii{top_r, 0.0f, 0.0f, 0.0f}
                                           : Radii{0.0f, top_r, 0.0f, 0.0f});

    const Color min_fg = paint_button(
        RectF{m_Min.x, y, m_Min.width, h}, "wm-btn-minimize", min_r,
        alpha(st.fg, 0.10f), st.fg);
    const Color max_fg = paint_button(
        RectF{m_Max.x, y, m_Max.width, h}, "wm-btn-maximize", max_r,
        st.max_bg, st.max_fg);
    const Color close_fg = paint_button(
        RectF{m_Close.x, y, m_Close.width, h}, "wm-btn-close", close_r,
        st.close_bg, st.close_fg);

    const float d = 3.8f;
    const float sw = 1.5f;
    { // minimize —
      const float cx = m_Min.x + m_Min.width * 0.5f, cy = y + h * 0.5f + 1.5f;
      draw_line(cx - d, cy, cx + d, cy, sw, min_fg);
    }
    { // maximize ⤢
      const float cx = m_Max.x + m_Max.width * 0.5f, cy = y + h * 0.5f;
      draw_line(cx - d, cy + d, cx + d, cy - d, sw, max_fg);
      draw_line(cx + d, cy - d, cx + d - 3.6f, cy - d, sw, max_fg);
      draw_line(cx + d, cy - d, cx + d, cy - d + 3.6f, sw, max_fg);
      draw_line(cx - d, cy + d, cx - d + 3.6f, cy + d, sw, max_fg);
      draw_line(cx - d, cy + d, cx - d, cy + d - 3.6f, sw, max_fg);
    }
    { // close ✕
      const float cx = m_Close.x + m_Close.width * 0.5f, cy = y + h * 0.5f;
      draw_line(cx - d, cy - d, cx + d, cy + d, sw, close_fg);
      draw_line(cx - d, cy + d, cx + d, cy - d, sw, close_fg);
    }
  };

  auto handle_icon_for = [&](RectF r, Color fg, const std::string &app_id,
                             bool active_tab) {
    if (active_tab && m_HoverId == "wm-app-handle") {
      c.fill_rect(r, rr(3.0f), alpha(Color{0, 0, 0, 255}, 0.14f));
    }
    if (m_SharedResources != nullptr && !app_id.empty()) {
      const auto sz = static_cast<std::uint32_t>(
          std::max(1.0f, std::round(std::min(r.width, r.height) - 2.0f)));
      const std::string uri = "app://" + app_id + "/icon/" +
                              ((focus && active_tab) ? "active" : "idle") +
                              "?size=" + std::to_string(sz);
      if (const ImageId img_id = m_SharedResources->resolve_image(uri);
          img_id != 0) {
        if (const auto bmp = m_SharedResources->acquire_bitmap(img_id, sz, sz);
            bmp != nullptr && bmp->valid()) {
          const ImageId cid = bmp->id | kSharedImageBit;
          c.upload_image(cid, *bmp);
          const RectF ir{r.x + 1.0f, r.y + 1.0f,
                         std::max(1.0f, r.width - 2.0f),
                         std::max(1.0f, r.height - 2.0f)};
          c.draw_image(cid, ir, rr(2.0f), (focus && active_tab) ? 1.0f : 0.72f);
          return;
        }
      }
    }
    const float x = r.x + r.width * 0.5f - 5.5f, y = r.y + r.height * 0.5f - 4.0f;
    c.fill_rect(RectF{x, y, 4.5f, 2.5f}, Radii{1.0f, 1.0f, 0, 0}, fg);
    c.fill_rect(RectF{x, y + 1.5f, 11.0f, 7.0f}, rr(1.2f), fg);
  };

  auto paint_widgets = [&]() {
    const float ctrl_r = std::max(2.0f, m_Theme.frame_radius - 2.0f);
    for (const auto &b : m_Widgets) {
      if (b.rect.empty()) continue;
      const std::string wid = "wm-widget-" + b.w.widget_id;
      const bool hov = (m_HoverId == wid);
      const bool down = (m_PressedId == wid);
      Color bg = Color{0, 0, 0, 0};
      if (b.w.toggled) {
        bg = show_accent ? alpha(tab_accent, 0.22f) : alpha(st.fg, 0.08f);
      } else if (down) {
        bg = alpha(st.fg, 0.14f);
      } else if (hov) {
        bg = alpha(st.fg, 0.08f);
      }
      if (!b.w.enabled) bg = alpha(bg, 0.4f);
      if (!bg.is_transparent()) {
        c.fill_rect(b.rect, rr(ctrl_r), bg);
      }
      if (hov || b.w.toggled) {
        c.draw_borders(b.rect,
                       uniform_border(1.0f,
                                      b.w.toggled && show_accent
                                          ? alpha(tab_accent, 0.55f)
                                          : st.border,
                                      rr(ctrl_r)));
      }

      Color tc = b.w.enabled ? (focus ? st.fg : st.muted_fg)
                             : alpha(st.muted_fg, 0.5f);
      const float pad = 7.0f;
      float tw = b.rect.width - 2.0f * pad;
      if (!b.w.badge_text.empty()) {
        const float bwid = text_w(b.w.badge_text, 9.0f, 700) + 8.0f;
        const RectF br{b.rect.x + b.rect.width - bwid - 4.0f,
                       b.rect.y + b.rect.height * 0.5f - 6.5f, bwid, 13.0f};
        c.fill_rect(br, rr(2.0f), alpha(st.fg, 0.09f));
        draw_text(c, br.x + 4.0f, br.y + 6.5f, b.w.badge_text, 9.0f,
                  focus ? st.fg : st.muted_fg, 700, bwid - 6.0f);
        tw -= bwid + 4.0f;
      }
      draw_text(c, b.rect.x + pad, b.rect.y + b.rect.height * 0.5f, b.text,
                11.0f, tc, 700, tw, b.stale);
    }
  };

  if (m_Theme.layout == ChromeLayoutKind::SideBar) {
    c.save();
    c.clip_rect(frame, rr(R));
    if (glass == nullptr) c.fill_rect(m_Titlebar, {}, bar_bg);
    c.fill_rect(RectF{m_Titlebar.x, m_Titlebar.y, 3.0f, m_Titlebar.height}, {},
                show_accent ? tab_accent : alpha(tab_accent, 0.35f));
    c.fill_rect(RectF{m_Titlebar.x + m_Titlebar.width - 1.0f, m_Titlebar.y,
                      1.0f, m_Titlebar.height},
                {}, st.border);
    handle_icon_for(m_Handle, tab_fg, m_AppId, true);
    draw_text(c, m_TitleX, m_Handle.y + m_Handle.height + 14.0f, m_Title, 11.5f,
              focus ? st.fg : st.muted_fg, 700, m_TitleMaxW);
    paint_widgets();
    buttons(m_Max.y, m_Max.height, true);
    c.restore();
  } else {
    const float th = m_Titlebar.height;
    c.save();
    c.clip_rect(m_Titlebar, Radii{top_r, top_r, 0, 0});

    // Calm neutral titlebar across the full width (+ optional Aqua glossy gradient).
    if (glass == nullptr && !flow) c.fill_rect(m_Titlebar, Radii{top_r, top_r, 0, 0}, bar_bg);
    auto paint_gloss = [&](RectF r, Radii rad, float strength) {
      if (!tk.glossy_chrome || r.empty()) return;
      LinearGradient g;
      g.x0 = r.x; g.y0 = r.y; g.x1 = r.x; g.y1 = r.y + r.height;
      g.stops = {
          {0.00f, alpha(Color{255, 255, 255, 255}, 0.56f * strength)},
          {0.46f, alpha(Color{255, 255, 255, 255}, 0.20f * strength)},
          {0.50f, alpha(Color{0, 20, 50, 255}, 0.04f * strength)},
          {1.00f, alpha(Color{255, 255, 255, 255}, 0.14f * strength)},
      };
      if (flow) { // no edge below: the light goes out on the way down
        g.stops = {{0.00f, alpha(Color{255, 255, 255, 255}, 0.50f * strength)},
                   {0.50f, alpha(Color{255, 255, 255, 255}, 0.14f * strength)},
                   {1.00f, alpha(Color{255, 255, 255, 255}, 0.0f)}};
      }
      c.fill_linear_gradient(r, rad, g);
    };
    paint_gloss(m_Titlebar, Radii{top_r, top_r, 0, 0}, focus ? 1.0f : 0.6f);

    // Flat tabs. The active one lies on the window's own surface under a thin
    // line of its app's colour; the others are a faint field of theirs.
    const bool multi = m_Tabs.size() > 1;
    auto paint_one_tab = [&](std::size_t i) {
      const auto &tb = m_Tabs[i];
      const config::AppHeaderColors &tac = tb.info.color_override.has_value()
                                               ? *tb.info.color_override
                                               : tk.colors_for_app(tb.info.app_id);
      const Color t_acc = parse_hex_color(tac.primary_bg, {0xEA, 0xD3, 0x9C, 255});
      const bool is_active = tb.info.active || !multi;
      const bool is_hov = multi && (m_HoverId == "wm-tab-" + std::to_string(i));
      const bool corner = !btns_left && i == 0;
      const Radii rad = corner ? Radii{top_r, 0, 0, 0} : Radii{};
      const RectF r{tb.rect.x, m_Titlebar.y, tb.rect.width, th};
      if (flow) {
        // The title of the only one needs no field; of several, the active one
        // has a soft field and the others their names.
        const RectF field{r.x + 2.0f, r.y + 4.0f, std::max(0.0f, r.width - 4.0f), std::max(0.0f, th - 8.0f)};
        const float fr = std::min(static_cast<float>(tk.control_radius), field.height * 0.5f);
        if (multi && is_active) c.fill_rect(field, rr(fr), alpha(st.fg, 0.11f));
        else if (is_hov) c.fill_rect(field, rr(fr), alpha(st.fg, 0.06f));
      } else if (glass != nullptr) {
        // The active tab is of the same glass as the sheet it opens on.
        if (is_active) glass->pane(c, r, rad, GlassTint::Sheet, screen);
        else if (is_hov) c.fill_rect(r, rad, alpha(st.fg, 0.12f));
      } else if (is_active) {
        c.fill_rect(r, rad, st.card_bg);
        c.fill_rect(RectF{r.x, r.y, r.width, 2.0f}, {},
                    show_accent ? t_acc : alpha(t_acc, 0.4f));
      } else {
        c.fill_rect(r, rad, mix(bar_bg, t_acc, is_hov ? 0.26f : 0.14f));
      }
      const Color fg_col = is_active && focus ? st.fg : st.muted_fg;
      handle_icon_for(tb.icon_rect, show_accent ? mix(st.fg, t_acc, 0.6f) : fg_col,
                      tb.info.app_id, is_active);
      draw_text(c, tb.title_x, m_Titlebar.y + th * 0.5f, tb.info.title, 12.0f,
                fg_col, is_active ? (flow ? 600 : 500) : 400, tb.title_max_w);
    };

    for (std::size_t i = m_Tabs.size(); i > 0; --i) {
      if (!m_Tabs[i - 1].info.active) {
        paint_one_tab(i - 1);
      }
    }
    for (std::size_t i = 0; i < m_Tabs.size(); ++i) {
      if (m_Tabs[i].info.active) {
        paint_one_tab(i);
      }
    }

    paint_widgets();
    buttons(m_Titlebar.y, th, false);
    // Hairline between titlebar and content; the active tab runs into it.
    for (const RectF &part : [&] {
           RectF act{};
           for (const auto &tb : m_Tabs) {
             if (tb.info.active || !multi) act = tb.rect;
           }
           const float y = m_Titlebar.y + th - 1.0f;
           const float end = m_Titlebar.x + m_Titlebar.width;
           return std::array<RectF, 2>{
               RectF{m_Titlebar.x, y, act.x - m_Titlebar.x, 1.0f},
               RectF{act.x + act.width, y, end - act.x - act.width, 1.0f}};
         }()) {
      if (!part.empty() && glass == nullptr && !flow) c.fill_rect(part, {}, st.border);
    }
    c.restore();
  }
}

void WindowChrome::paint_border(ICanvas2D &c) const {
  if (m_State.maximized || m_W <= 0.0f || m_H <= 0.0f) {
    return;
  }
  const auto &tk = m_Theme.tokens;
  const ShellStyle st = ShellStyle::from_tokens(tk);
  if (st.glass) return; // the shadow alone sets the window off
  const float R = m_Theme.frame_radius;
  const RectF frame{0, 0, m_W, m_H};
  if (m_State.focused) {
    c.draw_borders(frame, uniform_border(1.0f, mix(st.border, st.fg, m_Theme.flows() ? 0.10f : 0.28f), rr(R)));
  } else {
    c.draw_borders(frame, uniform_border(1.0f, alpha(st.border, 0.68f), rr(R)));
  }
}

} // namespace giraffa::raster
