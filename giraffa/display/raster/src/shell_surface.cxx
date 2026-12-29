#include <giraffa/raster/rail_layout.hxx>
#include <giraffa/raster/shell_surface.hxx>
#include <giraffa/raster/window_theme.hxx>

#include <giraffa/input/events.hxx>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <map>
#include <optional>
#include <string>
#include <utility>

namespace giraffa::raster {

namespace {

constexpr ImageId kSharedImageBit = ImageId{1} << 63;

int hex_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

Color with_alpha(Color c, float a) {
  c.a = static_cast<std::uint8_t>(std::clamp(a, 0.0f, 1.0f) * 255.0f);
  return c;
}

Color mix(Color a, Color b, float t) {
  auto m = [t](std::uint8_t x, std::uint8_t y) {
    return static_cast<std::uint8_t>(std::clamp(x + (y - x) * t, 0.0f, 255.0f));
  };
  return Color{m(a.r, b.r), m(a.g, b.g), m(a.b, b.b), m(a.a, b.a)};
}

float color_luma(Color c) noexcept {
  return (0.299f * c.r + 0.587f * c.g + 0.114f * c.b) / 255.0f;
}

Color contrast_ink(Color bg) noexcept {
  return color_luma(bg) > 0.54f ? Color{0x18, 0x15, 0x0C, 255}
                                : Color{0xF6, 0xF8, 0xFB, 255};
}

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

int compute_slider_pct(const ShellHitInfo &h, float x, bool is_brightness) {
  if (h.rect.width <= 1.0f) return is_brightness ? 85 : 50;
  const float norm = std::clamp((x - h.rect.x) / h.rect.width, 0.0f, 1.0f);
  const int pct = static_cast<int>(std::lround(norm * 100.0f));
  return is_brightness ? std::clamp(pct, 15, 100) : std::clamp(pct, 0, 100);
}

} // namespace

Color parse_hex_color(std::string_view s, Color fallback) {
  if (s.empty() || s.front() != '#') return fallback;
  s.remove_prefix(1);
  int v[8];
  if (s.size() != 3 && s.size() != 6 && s.size() != 8) return fallback;
  for (std::size_t i = 0; i < s.size(); ++i) {
    v[i] = hex_val(s[i]);
    if (v[i] < 0) return fallback;
  }
  Color c;
  if (s.size() == 3) {
    c.r = static_cast<std::uint8_t>(v[0] * 17);
    c.g = static_cast<std::uint8_t>(v[1] * 17);
    c.b = static_cast<std::uint8_t>(v[2] * 17);
  } else {
    c.r = static_cast<std::uint8_t>(v[0] * 16 + v[1]);
    c.g = static_cast<std::uint8_t>(v[2] * 16 + v[3]);
    c.b = static_cast<std::uint8_t>(v[4] * 16 + v[5]);
    if (s.size() == 8) c.a = static_cast<std::uint8_t>(v[6] * 16 + v[7]);
  }
  return c;
}

ShellStyle ShellStyle::from_tokens(const config::ThemeTokens &t) {
  ShellStyle s;
  s.shell_bg = parse_hex_color(t.shell_bg, {0x12, 0x15, 0x1A, 255});
  s.canvas_bg = parse_hex_color(t.canvas_bg, {0x18, 0x1C, 0x23, 255});
  s.card_bg = parse_hex_color(t.card_bg, {0x1E, 0x23, 0x2C, 255});
  s.surface_low_bg = parse_hex_color(t.surface_low_bg, {0x15, 0x19, 0x20, 255});
  s.fg = parse_hex_color(t.fg, {0xEE, 0xF2, 0xF7, 255});
  s.muted_fg = parse_hex_color(t.muted_fg, {0xA6, 0xB3, 0xC6, 255});
  s.border = parse_hex_color(t.border, {0x30, 0x38, 0x46, 255});
  s.accent = parse_hex_color(t.accent, {0xEA, 0xD3, 0x9C, 255});
  s.min_bg = parse_hex_color(t.btn_minimize_bg, {0xFE, 0xBC, 0x2E, 255});
  s.min_fg = parse_hex_color(t.btn_minimize_fg, {0x5C, 0x3D, 0x00, 255});
  s.max_bg = parse_hex_color(t.btn_maximize_bg, {0x7D, 0xC3, 0x99, 255});
  s.max_fg = parse_hex_color(t.btn_maximize_fg, {0x13, 0x2B, 0x1D, 255});
  s.close_bg = parse_hex_color(t.btn_close_bg, {0xDC, 0x83, 0x83, 255});
  s.close_fg = parse_hex_color(t.btn_close_fg, {0xFF, 0xF8, 0xF8, 255});
  s.inner_radius = static_cast<float>(t.inner_corner_radius);
  s.header_height = static_cast<float>(t.default_header_height);
  s.flat_dots = (t.buttons_style == "dots");
  s.aqua_buttons = s.flat_dots || t.buttons_style == "aqua";
  s.glass = !t.glass_shell.empty();
  s.glass_shell = parse_hex_color(t.glass_shell, s.shell_bg);
  s.glass_sheet = parse_hex_color(t.glass_sheet, s.card_bg);
  s.glass_pop = parse_hex_color(t.glass_pop, s.card_bg);
  for (std::size_t i = 0; i < s.wall.size(); ++i) {
    s.wall[i] = parse_hex_color(t.glass_wall[i], s.canvas_bg);
  }
  s.glossy_chrome = t.glossy_chrome;
  return s;
}

// ---------------------------------------------------------------------------

struct ShellSurfaceContent::Painter {
  ICanvas2D &c;
  FontEngine &fonts;
  ResourceStore *resources;
  const ShellModel &m;
  const ShellStyle &st;
  std::vector<Hit> &hits;
  objects::PresentationSnapshot *snap;
  const std::string &hover;
  const std::string &pressed;
  std::unordered_map<int, FontId> &font_cache;
  std::optional<std::pair<RectF, std::string>> active_tooltip;
  std::optional<std::size_t> drop_board = std::nullopt;

  bool glassy() const noexcept {
    return st.glass && resources != nullptr && resources->glass().active();
  }
  /// Glass, or the plain colour of an opaque theme.
  void surface(RectF r, Radii rad, GlassTint tint, Color solid) {
    if (glassy()) resources->glass().pane(c, r, rad, tint);
    else c.fill_rect(r, rad, solid);
  }
  /// Background of something that lies on the shell's own surface.
  Color tile_bg(Color solid) const noexcept {
    return glassy() ? with_alpha(st.fg, 0.08f) : solid;
  }

  Color on_accent() const noexcept { return contrast_ink(st.accent); }

  FontId font(float size, int weight = 400) {
    const int key = static_cast<int>(size * 10) * 1000 + weight;
    if (auto it = font_cache.find(key); it != font_cache.end()) return it->second;
    FontSpec spec;
    spec.family = fonts.default_family();
    spec.size_px = size;
    spec.weight = weight;
    const FontId id = fonts.resolve_font(spec);
    font_cache.emplace(key, id);
    return id;
  }

  float text_width(std::string_view t, float size, int weight = 400) {
    return fonts.measure_text(font(size, weight), t);
  }

  std::string fit(std::string_view t, float size, float max_w, int weight = 400) {
    if (max_w <= 4.0f) return {};
    if (text_width(t, size, weight) <= max_w) return std::string(t);
    std::string s(t);
    while (!s.empty()) {
      s.pop_back();
      while (!s.empty() && (static_cast<unsigned char>(s.back()) & 0xC0) == 0x80)
        s.pop_back();
      if (text_width(s + "\xE2\x80\xA6", size, weight) <= max_w)
        return s + "\xE2\x80\xA6";
    }
    return {};
  }

  void text(float x, float cy, std::string_view t, float size, Color col,
            int weight = 400, float max_w = 1e9f) {
    if (t.empty()) return;
    const FontId f = font(size, weight);
    const FontMetrics fm = fonts.get_metrics(f);
    TextDrawParams p;
    const FontId face = fonts.face_id(f);
    p.font_id = face != 0 ? face : f;
    p.font_size = size;
    p.color = col;
    p.text = fit(t, size, max_w, weight);
    if (p.text.empty()) return;
    p.bounds = RectF{x, cy - fm.height * 0.5f, text_width(p.text, size, weight),
                     fm.height};
    p.baseline_y = cy + (fm.ascent - fm.descent) * 0.5f;
    c.draw_text(p);
  }

  void text_centered(RectF r, std::string_view t, float size, Color col,
                     int weight = 400) {
    const std::string fitted = fit(t, size, std::max(0.0f, r.width - 4.0f), weight);
    const float w = text_width(fitted, size, weight);
    text(r.x + (r.width - w) * 0.5f, r.y + r.height * 0.5f, fitted, size, col, weight);
  }

  void add_hit(RectF r, std::string id, std::string aria_label = {},
               bool is_pressed_state = false, bool show_tooltip_on_hover = false) {
    if (show_tooltip_on_hover && !aria_label.empty() && hover == id) {
      active_tooltip = {r, aria_label};
    }
    hits.push_back(Hit{r, std::move(id), std::move(aria_label), is_pressed_state});
  }

  bool is_hover(const std::string &id) const { return hover == id; }
  bool is_down(const std::string &id) const { return pressed == id; }

  void line(float x0, float y0, float x1, float y1, float w, Color col) {
    const float dx = x1 - x0, dy = y1 - y0;
    const float len = std::sqrt(dx * dx + dy * dy);
    if (len < 0.01f) return;
    const float cs = dx / len, sn = dy / len;
    c.save();
    c.concat_transform(Transform2D{cs, sn, -sn, cs, x0, y0});
    c.fill_rect(RectF{-w * 0.5f, -w * 0.5f, len + w, w},
                Radii{w * .5f, w * .5f, w * .5f, w * .5f}, col);
    c.restore();
  }

  // ---- Vector Icon Library ------------------------------------------------

  void icon_close(RectF r, Color col) {
    const float cx = r.x + r.width * 0.5f, cy = r.y + r.height * 0.5f, d = 3.8f;
    line(cx - d, cy - d, cx + d, cy + d, 1.6f, col);
    line(cx - d, cy + d, cx + d, cy - d, 1.6f, col);
  }

  void icon_minimize(RectF r, Color col) {
    const float cx = r.x + r.width * 0.5f, cy = r.y + r.height * 0.5f + 2.0f, d = 4.2f;
    line(cx - d, cy, cx + d, cy, 1.8f, col);
  }

  void icon_maximize(RectF r, Color col) {
    const float cx = r.x + r.width * 0.5f, cy = r.y + r.height * 0.5f, d = 4.4f;
    line(cx - d, cy + d, cx + d, cy - d, 1.8f, col);
    line(cx + d, cy - d, cx + d - 4.0f, cy - d, 1.8f, col);
    line(cx + d, cy - d, cx + d, cy - d + 4.0f, 1.8f, col);
    line(cx - d, cy + d, cx - d + 4.0f, cy + d, 1.8f, col);
    line(cx - d, cy + d, cx - d, cy + d - 4.0f, 1.8f, col);
  }

  void icon_lock(float x, float cy, Color col) {
    c.fill_rect(RectF{x, cy - 1.0f, 9.0f, 7.0f}, Radii{1.5f, 1.5f, 1.5f, 1.5f}, col);
    Borders b;
    for (BorderEdge *e : {&b.top, &b.right, &b.left}) {
      e->width = 1.5f;
      e->style = BorderStyle::Solid;
      e->color = col;
    }
    b.radius = Radii{3.0f, 3.0f, 0, 0};
    c.draw_borders(RectF{x + 1.5f, cy - 6.0f, 6.0f, 6.0f}, b);
  }

  void icon_popout(RectF r, Color col) {
    const float cx = r.x + r.width * 0.5f, cy = r.y + r.height * 0.5f, d = 3.8f;
    line(cx + d, cy + d, cx - d, cy - d, 1.7f, col);
    line(cx - d, cy - d, cx - d + 4.5f, cy - d, 1.7f, col);
    line(cx - d, cy - d, cx - d, cy - d + 4.5f, 1.7f, col);
  }

  void icon_search(float cx, float cy, Color col) {
    c.draw_borders(RectF{cx - 5.0f, cy - 5.0f, 8.2f, 8.2f},
                   uniform_border(1.5f, col, Radii{4.1f, 4.1f, 4.1f, 4.1f}));
    line(cx + 2.2f, cy + 2.2f, cx + 5.2f, cy + 5.2f, 1.6f, col);
  }

  void icon_wifi(RectF r, Color col, bool enabled) {
    const float cx = r.x + r.width * 0.5f, cy = r.y + r.height * 0.5f + 2.5f;
    c.fill_rect(RectF{cx - 1.3f, cy - 1.3f, 2.6f, 2.6f}, Radii{1.3f, 1.3f, 1.3f, 1.3f}, col);
    line(cx - 3.6f, cy - 2.6f, cx, cy - 4.4f, 1.4f, col);
    line(cx, cy - 4.4f, cx + 3.6f, cy - 2.6f, 1.4f, col);
    line(cx - 5.8f, cy - 5.2f, cx, cy - 7.6f, 1.4f, col);
    line(cx, cy - 7.6f, cx + 5.8f, cy - 5.2f, 1.4f, col);
    if (!enabled) {
      line(cx - 5.5f, cy - 7.5f, cx + 5.5f, cy + 1.5f, 1.6f, st.close_bg);
    }
  }

  void icon_bluetooth(RectF r, Color col) {
    const float cx = r.x + r.width * 0.5f, cy = r.y + r.height * 0.5f;
    line(cx, cy - 5.5f, cx, cy + 5.5f, 1.4f, col);
    line(cx, cy - 5.5f, cx + 3.5f, cy - 2.5f, 1.3f, col);
    line(cx + 3.5f, cy - 2.5f, cx - 3.2f, cy + 2.8f, 1.3f, col);
    line(cx, cy + 5.5f, cx + 3.5f, cy + 2.5f, 1.3f, col);
    line(cx + 3.5f, cy + 2.5f, cx - 3.2f, cy - 2.8f, 1.3f, col);
  }

  void icon_moon(RectF r, Color col) {
    const float cx = r.x + r.width * 0.5f, cy = r.y + r.height * 0.5f;
    c.draw_borders(RectF{cx - 4.5f, cy - 4.5f, 9.0f, 9.0f},
                   uniform_border(1.5f, col, Radii{4.5f, 4.5f, 4.5f, 4.5f}));
    surface(RectF{cx - 1.0f, cy - 5.0f, 5.5f, 5.5f}, Radii{2.8f, 2.8f, 2.8f, 2.8f},
            GlassTint::Shell, st.shell_bg);
  }

  void icon_sun(RectF r, Color col) {
    const float cx = r.x + r.width * 0.5f, cy = r.y + r.height * 0.5f;
    c.draw_borders(RectF{cx - 3.2f, cy - 3.2f, 6.4f, 6.4f},
                   uniform_border(1.4f, col, Radii{3.2f, 3.2f, 3.2f, 3.2f}));
    line(cx, cy - 6.0f, cx, cy - 4.6f, 1.3f, col);
    line(cx, cy + 4.6f, cx, cy + 6.0f, 1.3f, col);
    line(cx - 6.0f, cy, cx - 4.6f, cy, 1.3f, col);
    line(cx + 4.6f, cy, cx + 6.0f, cy, 1.3f, col);
  }

  /// Three slider tracks with knobs (the Settings app).
  void icon_settings(RectF r, Color col) {
    const float cx = r.x + r.width * 0.5f, cy = r.y + r.height * 0.5f;
    const float knob[3] = {-2.5f, 2.5f, -0.5f};
    for (int i = 0; i < 3; ++i) {
      const float y = cy - 4.0f + 4.0f * static_cast<float>(i);
      line(cx - 5.5f, y, cx + 5.5f, y, 1.2f, col);
      c.fill_rect(RectF{cx + knob[i] - 1.7f, y - 1.7f, 3.4f, 3.4f},
                  Radii{1.7f, 1.7f, 1.7f, 1.7f}, col);
    }
  }

  void icon_bell(RectF r, Color col, std::size_t unread, bool focus_mode) {
    const float cx = r.x + r.width * 0.5f, cy = r.y + r.height * 0.5f;
    Borders b;
    for (BorderEdge *e : {&b.top, &b.right, &b.left}) {
      e->width = 1.4f;
      e->style = BorderStyle::Solid;
      e->color = col;
    }
    b.radius = Radii{3.8f, 3.8f, 0, 0};
    c.draw_borders(RectF{cx - 3.8f, cy - 4.8f, 7.6f, 7.2f}, b);
    line(cx - 5.2f, cy + 2.4f, cx + 5.2f, cy + 2.4f, 1.4f, col);
    c.fill_rect(RectF{cx - 1.3f, cy + 3.6f, 2.6f, 1.8f}, Radii{1, 1, 1, 1}, col);
    if (unread > 0 && !focus_mode) {
      c.fill_rect(RectF{cx + 2.0f, cy - 5.8f, 5.5f, 5.5f},
                  Radii{2.8f, 2.8f, 2.8f, 2.8f}, st.accent);
    }
  }

  void icon_sync(float cx, float cy, Color col) {
    c.draw_borders(RectF{cx - 4.2f, cy - 4.2f, 8.4f, 8.4f},
                   uniform_border(1.4f, col, Radii{4.2f, 4.2f, 4.2f, 4.2f}));
    line(cx + 1.8f, cy - 4.4f, cx + 4.4f, cy - 2.2f, 1.3f, col);
  }

  /// Icon by name for app-published items; unknown names draw the label's
  /// first letter, so every item still has a recognisable mark.
  void icon_named(RectF r, std::string_view name, std::string_view label,
                  Color col, bool active) {
    if (name == "wifi" || name == "network") icon_wifi(r, col, active);
    else if (name == "bluetooth") icon_bluetooth(r, col);
    else if (name == "moon" || name == "focus") icon_moon(r, col);
    else if (name == "sun" || name == "brightness") icon_sun(r, col);
    else if (name == "bell") icon_bell(r, col, 0, false);
    else if (name == "settings") icon_settings(r, col);
    else if (name == "sync" || name == "build") {
      icon_sync(r.x + r.width * 0.5f, r.y + r.height * 0.5f, col);
    } else if (name == "folder") icon_folder_mini(r, col);
    else if (name == "file") icon_file_mini(r, col);
    else {
      std::string letter = "?";
      if (!label.empty()) {
        // First UTF-8 sequence of the label.
        std::size_t n = 1;
        const auto b = static_cast<unsigned char>(label.front());
        if (b >= 0xF0U) n = 4;
        else if (b >= 0xE0U) n = 3;
        else if (b >= 0xC0U) n = 2;
        letter = std::string(label.substr(0, std::min(n, label.size())));
        if (letter.size() == 1) {
          letter[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(letter[0])));
        }
      }
      const float w = text_width(letter, 11.0f, 800);
      text(r.x + (r.width - w) * 0.5f, r.y + r.height * 0.5f, letter, 11.0f, col, 800);
    }
  }

  ImageId load_app_icon(const std::string &app_id, std::uint32_t px = 16,
                        bool active = true) {
    if (resources == nullptr || app_id.empty()) {
      return 0;
    }
    const std::string uri = "app://" + app_id + "/icon/" +
                            (active ? "active" : "idle") +
                            "?size=" + std::to_string(px);
    if (const ImageId img_id = resources->resolve_image(uri); img_id != 0) {
      if (const auto bmp = resources->acquire_bitmap(img_id, px, px);
          bmp != nullptr && bmp->valid()) {
        const ImageId cid = bmp->id | kSharedImageBit;
        c.upload_image(cid, *bmp);
        return cid;
      }
    }
    return 0;
  }

  void icon_apps_grid(float x, float cy, Color col) {
    const float sz = 4.5f;
    const float gap = 2.0f;
    const float y0 = cy - sz - gap * 0.5f;
    const Radii r{1.2f, 1.2f, 1.2f, 1.2f};
    c.fill_rect(RectF{x, y0, sz, sz}, r, col);
    c.fill_rect(RectF{x + sz + gap, y0, sz, sz}, r, col);
    c.fill_rect(RectF{x, y0 + sz + gap, sz, sz}, r, col);
    c.fill_rect(RectF{x + sz + gap, y0 + sz + gap, sz, sz}, r, col);
  }

  void icon_chevron(RectF r, bool right, Color col) {
    const float cx = r.x + r.width * 0.5f, cy = r.y + r.height * 0.5f;
    const float s = right ? 1.0f : -1.0f;
    line(cx - 2.0f * s, cy - 4.0f, cx + 2.0f * s, cy, 1.8f, col);
    line(cx + 2.0f * s, cy, cx - 2.0f * s, cy + 4.0f, 1.8f, col);
  }

  void icon_folder_mini(RectF r, Color col) {
    const float cx = r.x + r.width * 0.5f, cy = r.y + r.height * 0.5f;
    c.fill_rect(RectF{cx - 6.0f, cy - 5.0f, 5.5f, 2.5f}, Radii{1.0f, 1.0f, 0, 0}, col);
    c.fill_rect(RectF{cx - 6.0f, cy - 3.0f, 12.0f, 8.0f}, Radii{1.5f, 1.5f, 1.5f, 1.5f}, col);
  }

  void icon_file_mini(RectF r, Color col) {
    const float cx = r.x + r.width * 0.5f, cy = r.y + r.height * 0.5f;
    c.draw_borders(RectF{cx - 4.5f, cy - 5.5f, 9.0f, 11.0f},
                   uniform_border(1.3f, col, Radii{1.2f, 1.2f, 1.2f, 1.2f}));
    line(cx - 2.5f, cy - 1.5f, cx + 2.5f, cy - 1.5f, 1.1f, col);
    line(cx - 2.5f, cy + 1.5f, cx + 1.5f, cy + 1.5f, 1.1f, col);
  }

  void paint_gloss_overlay(RectF r, Radii rad, float strength = 1.0f) {
    if (!st.glossy_chrome || r.empty()) return;
    LinearGradient g;
    g.x0 = r.x; g.y0 = r.y; g.x1 = r.x; g.y1 = r.y + r.height;
    g.stops = {
        {0.00f, with_alpha(Color{255, 255, 255, 255}, 0.52f * strength)},
        {0.46f, with_alpha(Color{255, 255, 255, 255}, 0.18f * strength)},
        {0.50f, with_alpha(Color{0, 20, 50, 255}, 0.04f * strength)},
        {1.00f, with_alpha(Color{255, 255, 255, 255}, 0.12f * strength)},
    };
    c.fill_linear_gradient(r, rad, g);
  }

  void paint_aqua_gem(RectF r, Color base, bool is_pressed, bool hovered, bool active) {
    const float d = 11.5f;
    const float rad = d * 0.5f;
    const RectF gr{r.x + (r.width - d) * 0.5f, r.y + (r.height - d) * 0.5f, d, d};
    if (st.flat_dots) {
      Color col = base;
      if (is_pressed) col = mix(col, Color{0, 0, 0, 255}, 0.22f);
      else if (hovered) col = mix(col, Color{255, 255, 255, 255}, 0.14f);
      c.fill_rect(gr, Radii{rad, rad, rad, rad}, col);
      return;
    }
    Color col = (active || hovered) ? base : Color{0xC4, 0xCB, 0xD4, 255};
    if (is_pressed) col = mix(col, Color{0, 0, 0, 255}, 0.22f);
    else if (hovered) col = mix(col, Color{255, 255, 255, 255}, 0.10f);
    LinearGradient g;
    g.x0 = gr.x; g.y0 = gr.y; g.x1 = gr.x; g.y1 = gr.y + gr.height;
    g.stops = {
        {0.00f, mix(col, Color{255, 255, 255, 255}, 0.35f)},
        {0.48f, col},
        {1.00f, mix(col, Color{255, 255, 255, 255}, 0.22f)},
    };
    c.fill_linear_gradient(gr, Radii{rad, rad, rad, rad}, g);
    c.draw_borders(gr, uniform_border(1.0f, mix(col, Color{0, 0, 0, 255}, 0.28f),
                                      Radii{rad, rad, rad, rad}));
    c.fill_rect(RectF{gr.x + 2.4f, gr.y + 1.4f, d - 4.8f, 3.4f},
                Radii{1.7f, 1.7f, 1.7f, 1.7f},
                with_alpha(Color{255, 255, 255, 255}, 0.68f));
  }

  /// Unified button/chip primitive with aria_label, pressed highlight, and hover tooltip.
  RectF chip(float x, float cy, float w, float h, const std::string &id,
             std::string_view label, Color bg, Color fg, bool bordered = true,
             int weight = 700, std::string aria_label = {},
             bool is_pressed_state = false, bool tooltip_on_hover = false) {
    RectF r{x, cy - h * 0.5f, w, h};
    Color fill = is_pressed_state ? mix(bg, st.accent, 0.20f) : bg;
    Color border_col = is_pressed_state ? with_alpha(st.accent, 0.80f) : st.border;
    if (!id.empty()) {
      if (is_down(id)) fill = mix(fill, st.fg, 0.16f);
      else if (is_hover(id)) fill = mix(fill, st.fg, 0.08f);
      add_hit(r, id, std::move(aria_label), is_pressed_state, tooltip_on_hover);
    }
    const Radii rad{5.0f, 5.0f, 5.0f, 5.0f};
    if (!fill.is_transparent()) c.fill_rect(r, rad, fill);
    if (bordered || is_pressed_state) {
      c.draw_borders(r, uniform_border(1.0f, border_col, rad));
    }
    if (!label.empty()) {
      text_centered(r, label, 11.0f, fg, weight);
    }
    return r;
  }

  void card_frame(RectF r, Color border_col) {
    const Radii rad{6.0f, 6.0f, 6.0f, 6.0f};
    c.draw_box_shadow(BoxShadow{r, rad, 0, 1, 5, 0, Color{0, 0, 0, 38}, false});
    surface(r, rad, GlassTint::Pop, st.card_bg);
    c.draw_borders(r, uniform_border(1.0f, border_col, rad));
  }

  void paint_pending_tooltip(float W) {
    if (!active_tooltip.has_value()) return;
    const auto &[anchor, tip] = *active_tooltip;
    const float tw = text_width(tip, 10.5f, 700) + 14.0f;
    const float th = 21.0f;
    float tx = std::clamp(anchor.x + (anchor.width - tw) * 0.5f, 6.0f,
                          std::max(6.0f, W - tw - 6.0f));
    float ty = (anchor.y > 48.0f) ? (anchor.y - th - 5.0f)
                                  : (anchor.y + anchor.height + 5.0f);
    if (m.over_panel(anchor.x, anchor.y, W)) {
      // Panel items: beside the panel, level with the item.
      tx = m.on_left() ? m.rail_width + 6.0f
                       : std::max(6.0f, W - m.rail_width - tw - 6.0f);
      ty = anchor.y + (anchor.height - th) * 0.5f;
    } else if (ty >= m.panel_top()) {
      // Never straddle the panel edge.
      tx = m.on_left() ? std::max(tx, m.rail_width + 6.0f)
                       : std::max(6.0f, std::min(tx, W - m.rail_width - tw - 6.0f));
    }
    const RectF tr{tx, ty, tw, th};
    const Radii trad{4.0f, 4.0f, 4.0f, 4.0f};
    c.draw_box_shadow(BoxShadow{tr, trad, 0, 2, 8, 0, Color{0, 0, 0, 90}, false});
    surface(tr, trad, GlassTint::Pop, st.shell_bg);
    c.draw_borders(tr, uniform_border(1.0f, st.border, trad));
    text_centered(tr, tip, 10.5f, st.fg, 700);
  }

  // ---- Top Bar ------------------------------------------------------------

  /// A frameless button of the top bar or panel: only hover, press and an
  /// active state give it a surface.
  void bar_button(RectF r, const std::string &id, std::string aria,
                  bool active = false) {
    const float a = is_down(id) ? 0.16f : (is_hover(id) ? 0.08f : 0.0f);
    if (a > 0.0f) {
      c.fill_rect(RectF{r.x + 3.0f, r.y + 3.0f, r.width - 6.0f, r.height - 6.0f},
                  Radii{6, 6, 6, 6}, with_alpha(st.fg, a));
    }
    add_hit(r, id, std::move(aria), active, true);
  }

  void top_bar(float W) {
    const float bar = m.top_height;
    const float cy = bar * 0.5f;
    paint_gloss_overlay(RectF{0.0f, 0.0f, W, bar}, {}, 0.85f);

    // Right: the corner both bars share toggles the panel. A dot stands for
    // unread notifications while the panel is too narrow to show them.
    float rx = W - bar;
    {
      const RectF r{rx, 0.0f, bar, bar};
      const bool unread = m.rail_collapsed && !m.quick.focus_mode &&
                          !m.notifications.empty();
      std::string aria = m.rail_collapsed ? "Open side panel" : "Close side panel";
      if (unread) {
        aria += ", " + std::to_string(m.notifications.size()) + " unread";
      }
      bar_button(r, "btn-toggle-rail", std::move(aria), !m.rail_collapsed);
      icon_chevron(r, !m.rail_collapsed, st.fg);
      if (unread) {
        c.fill_rect(RectF{r.x + bar - 14.0f, 8.0f, 6.0f, 6.0f},
                    Radii{3, 3, 3, 3}, st.accent);
      }
    }

    // Date and time
    {
      const auto [clock_buf, date_buf] = clock_and_date();
      rx -= text_width(clock_buf, 12.0f, 700) + 8.0f;
      text(rx, cy, clock_buf, 12.0f, st.fg, 700);
      rx -= text_width(date_buf, 12.0f, 400) + 8.0f;
      text(rx, cy, date_buf, 12.0f, st.muted_fg, 400);
      rx -= 10.0f;
    }
    if (!m.keyboard_label.empty()) {
      rx -= bar;
      const RectF r{rx, 0.0f, bar, bar};
      bar_button(r, "btn-keyboard-layout", "Keyboard: " + m.keyboard_name, false);
      text_centered(r, m.keyboard_label, 11.5f, st.fg, 700);
    }

    // A maximized window's buttons on the right keep one place: titles, tabs
    // and tray items come and go to the left of them.
    float buttons_x = 0.0f;
    if (m.merged.active && !m.merged.buttons_left) {
      rx -= merged_buttons_width();
      buttons_x = rx;
      rx -= 8.0f;
    }

    // App-published tray items (PublishShellItem), capped so they never
    // push the window header off the bar.
    {
      constexpr std::size_t kMaxTrayItems = 4;
      constexpr float kMaxValueW = 90.0f;
      std::size_t shown = 0;
      for (const auto &it : m.tray_items) {
        if (shown++ >= kMaxTrayItems) break;
        const std::string val = fit(it.value, 11.0f, kMaxValueW, 400);
        const float w =
            30.0f + (val.empty() ? 0.0f : text_width(val, 11.0f, 400) + 6.0f);
        rx -= w;
        const RectF r{rx, 0.0f, w, bar};
        bar_button(r, it.hit_id,
                   it.value.empty() ? it.label : (it.label + ": " + it.value),
                   it.active);
        icon_named(RectF{r.x + 5.0f, cy - 10.0f, 20.0f, 20.0f}, it.icon,
                   it.label, it.active ? st.accent : st.muted_fg, it.active);
        if (!val.empty()) text(r.x + 28.0f, cy, val, 11.0f, st.muted_fg, 400);
      }
    }

    // Left: the launcher, then the maximized window's own header.
    {
      const RectF ar{0.0f, 0.0f, bar, bar};
      bar_button(ar, "btn-apps-menu", "Apps and search (Ctrl+K)", m.search_open);
      icon_apps_grid(ar.x + (bar - 11.0f) * 0.5f, cy,
                     m.search_open ? st.accent : st.fg);
    }
    if (m.merged.active) {
      const float x = bar + 4.0f;
      merged_header(x, std::max(0.0f, rx - x - 12.0f), cy, buttons_x);
    }
  }

  float merged_buttons_width() const {
    return st.aqua_buttons ? 3.0f * 20.0f + 2.0f * 6.0f : 3.0f * 32.0f;
  }

  /// Tabs and app widgets within `avail`; the window buttons in front of them,
  /// or at `buttons_x` when they are on the right.
  void merged_header(float x, float avail, float cy, float buttons_x) {
    const auto &mh = m.merged;
    const float h = m.top_height;
    const float y = cy - h * 0.5f;
    const bool aqua = st.aqua_buttons;
    const float btn_w = aqua ? 20.0f : 32.0f;
    const float btn_pad = aqua ? 6.0f : 0.0f;
    const float btns_total = mh.buttons_left ? merged_buttons_width() : 0.0f;

    std::vector<ShellTab> tabs = mh.tabs;
    if (tabs.empty()) tabs.push_back(ShellTab{0, mh.title, {}, true, mh.primary_bg});
    constexpr float kIconTab = 36.0f;
    std::vector<float> widths;
    float tabs_w = 0.0f;
    for (std::size_t i = 0; i < tabs.size(); ++i) {
      widths.push_back(tab_shows_title(tabs, i)
                           ? std::min(220.0f, text_width(tabs[i].title, 12.0f, 500) + 46.0f)
                           : kIconTab);
      tabs_w += widths.back();
    }
    if (btns_total + tabs_w > avail) {
      const float tabs_budget = std::max(0.0f, avail - btns_total);
      if (tabs_budget <= 4.0f) {
        tabs.clear();
        widths.clear();
        tabs_w = 0.0f;
      } else {
        const float min_tab =
            std::min(kIconTab, tabs_budget / static_cast<float>(tabs.size()));
        const float scale = tabs_budget / std::max(1.0f, tabs_w);
        tabs_w = 0.0f;
        for (float &w : widths) {
          w = std::max(min_tab, w * scale);
          tabs_w += w;
        }
        if (tabs_w > tabs_budget && tabs_w > 0.0f) {
          const float fit_scale = tabs_budget / tabs_w;
          tabs_w = 0.0f;
          for (float &w : widths) {
            w *= fit_scale;
            tabs_w += w;
          }
        }
      }
    }
    // The app's own widgets follow the tabs, as many as there is room for.
    struct AppWidget {
      const objects::LiveWidget *w;
      std::string label;
      float width, badge_w;
    };
    constexpr float kGap = 8.0f;
    std::vector<AppWidget> app_widgets;
    float widgets_w = 0.0f;
    for (const auto &w : mh.widgets) {
      AppWidget a{&w, w.label.empty() ? w.widget_id : w.label, 0.0f, 0.0f};
      if (!w.badge_text.empty()) a.badge_w = text_width(w.badge_text, 10.0f) + 8.0f;
      a.width = text_width(a.label, 12.0f, 500) + 16.0f + a.badge_w;
      const float extra = a.width + (app_widgets.empty() ? 2.0f * kGap : 0.0f);
      if (btns_total + tabs_w + widgets_w + extra > avail) break;
      widgets_w += extra;
      app_widgets.push_back(std::move(a));
    }
    const float total = btns_total + tabs_w + widgets_w;
    if (btns_total > avail) return;
    if (!mh.align_left) {
      x += (avail - total) * 0.5f;
    }
    const float bx = (mh.buttons_left ? x : buttons_x) + btn_pad;
    float tx = mh.buttons_left ? (x + btns_total) : x;
    for (std::size_t i = 0; i < tabs.size(); ++i) {
      const ShellTab &t = tabs[i];
      const RectF r{tx, y, widths[i], h};
      const std::string id = "merged-tab-" + std::to_string(t.surface_id);
      if (t.active) {
        surface(r, {}, GlassTint::Sheet, st.card_bg);
        if (!glassy()) c.fill_rect(RectF{r.x, r.y, r.width, 2.0f}, {}, t.color);
      } else if (glassy()) {
        if (is_hover(id)) c.fill_rect(r, {}, with_alpha(st.fg, 0.12f));
      } else {
        c.fill_rect(r, {}, mix(st.shell_bg, t.color, is_hover(id) ? 0.26f : 0.14f));
      }
      const RectF ir{r.x + 9.0f, cy - 9.0f, 18.0f, 18.0f};
      if (const ImageId ic = load_app_icon(t.app_id, 18, t.active); ic != 0) {
        c.draw_image(ic, ir, Radii{3, 3, 3, 3}, t.active ? 1.0f : 0.72f);
      } else {
        icon_named(ir, "", t.title, t.active ? st.fg : st.muted_fg, false);
      }
      if (tab_shows_title(tabs, i)) {
        text(r.x + 34.0f, cy, t.title, 12.0f, t.active ? st.fg : st.muted_fg,
             t.active ? 500 : 400, r.width - 42.0f);
      }
      if (!t.active) add_hit(r, id, t.title, false, true);
      tx += widths[i];
    }

    tx += kGap;
    for (const auto &a : app_widgets) {
      const std::string id = "merged-widget-" + a.w->widget_id;
      const RectF r{tx, cy - 12.0f, a.width, 24.0f};
      if (a.w->enabled && (is_hover(id) || a.w->toggled)) {
        c.fill_rect(r, Radii{4, 4, 4, 4}, with_alpha(st.fg, is_hover(id) ? 0.09f : 0.05f));
      }
      text(r.x + 8.0f, cy, a.label, 12.0f,
           a.w->enabled ? st.fg : with_alpha(st.muted_fg, 0.5f), 500, r.width);
      if (a.badge_w > 0.0f) {
        text(r.x + r.width - a.badge_w, cy, a.w->badge_text, 10.0f, st.muted_fg);
      }
      if (a.w->enabled) {
        add_hit(r, id, a.w->tooltip.empty() ? a.label : a.w->tooltip, false,
                !a.w->tooltip.empty());
        if (snap != nullptr) {
          objects::PresentationHitEntry e;
          e.element_id = id;
          e.bounds = objects::BoxF{r.x, r.y, r.width, r.height};
          e.presentation = a.w->presentation;
          e.accepted_drop_types = a.w->accepted_drop_types;
          e.titlebar_widget_id = a.w->widget_id;
          e.owner_surface_id = mh.surface_id;
          snap->entries.push_back(std::move(e));
        }
      }
      tx += a.width;
    }

    const bool any_btn_hov = is_hover("btn-merged-close") ||
                             is_hover("btn-merged-min") ||
                             is_hover("btn-merged-unmax");
    for (int i = 0; i < 3; ++i) {
      const bool is_close = mh.buttons_left ? (i == 0) : (i == 2);
      const bool is_min = mh.buttons_left ? (i == 1) : (i == 0);
      const bool is_max = !is_close && !is_min;
      const std::string id = is_min ? "btn-merged-min"
                                    : (is_max ? "btn-merged-unmax" : "btn-merged-close");
      const std::string aria =
          is_min ? "Minimize window"
                 : (is_max ? "Restore window" : "Close window");
      const RectF r{bx + btn_w * i, y, btn_w, h};
      const bool down = is_down(id);
      const bool hov = is_hover(id);
      if (aqua) {
        const Color base = is_close ? st.close_bg : (is_min ? st.min_bg : st.max_bg);
        paint_aqua_gem(r, base, down, hov, true);
        if (any_btn_hov) {
          const Color gfg = is_close ? st.close_fg : (is_min ? st.min_fg : st.max_fg);
          const float cx = r.x + r.width * 0.5f, gcy = r.y + r.height * 0.5f, d = 2.5f;
          if (is_min) line(cx - d, gcy, cx + d, gcy, 1.3f, gfg);
          else if (is_max) {
            line(cx - d, gcy, cx + d, gcy, 1.3f, gfg);
            line(cx, gcy - d, cx, gcy + d, 1.3f, gfg);
          } else {
            line(cx - d, gcy - d, cx + d, gcy + d, 1.3f, gfg);
            line(cx - d, gcy + d, cx + d, gcy - d, 1.3f, gfg);
          }
        }
      } else {
        const Radii btn_r{};
        Color fg_col = st.muted_fg;
        if (down || hov) {
          Color bg = is_min ? with_alpha(st.fg, 0.10f)
                            : (is_max ? st.max_bg : st.close_bg);
          if (down) bg = mix(bg, Color{0, 0, 0, 255}, 0.16f);
          c.fill_rect(r, btn_r, bg);
          fg_col = is_min ? st.fg : (is_max ? st.max_fg : st.close_fg);
        }
        if (is_min) icon_minimize(r, fg_col);
        else if (is_max) icon_maximize(r, fg_col);
        else icon_close(r, fg_col);
      }
      add_hit(r, id, aria, false);
    }
  }

  // ---- Desktop Stage & Desktop Widgets (Clock + Filer Sync + Pins) --------

  void info_card(RectF r, const ShellInfoCard &ic) {
    card_frame(r, st.border);
    text(r.x + 12, r.y + 20, ic.title, 13.0f, st.fg, 700, r.width - 100);
    const float bw = text_width("SYSTEM", 9.0f, 700) + 12.0f;
    const RectF b{r.x + r.width - bw - 10.0f, r.y + 11.0f, bw, 17.0f};
    c.fill_rect(b, Radii{3, 3, 3, 3}, st.surface_low_bg);
    c.draw_borders(b, uniform_border(1.0f, st.border, Radii{3, 3, 3, 3}));
    text_centered(b, "SYSTEM", 9.0f, st.muted_fg, 700);
    text(r.x + 12, r.y + 42, ic.kind, 11.0f, st.muted_fg, 400, r.width - 24);
    text(r.x + 12, r.y + 60, ic.detail, 11.0f, st.muted_fg, 400, r.width - 24);
    if (!ic.action_id.empty() && !ic.action_label.empty()) {
      const float aw = text_width(ic.action_label, 10.0f, 700) + 18.0f;
      chip(r.x + r.width - aw - 10.0f, r.y + r.height - 17.0f, aw, 20.0f,
           ic.action_id, ic.action_label, st.surface_low_bg, st.fg, true, 700,
           ic.action_label);
    }
  }

  void desktop_filer_sync_widget(RectF r) {
    card_frame(r, st.border);
    icon_folder_mini(RectF{r.x + 12.0f, r.y + 11.0f, 16.0f, 16.0f}, st.accent);
    text(r.x + 32.0f, r.y + 19.0f, "Filer Sync", 12.0f, st.fg, 700, r.width - 105.0f);

    text(r.x + 14.0f, r.y + 40.0f, m.filer_sync.folder_label, 11.5f, st.fg, 700,
         r.width - 28.0f);
    text(r.x + 14.0f, r.y + 56.0f,
         m.filer_sync.status_line + " · " + m.filer_sync.last_sync_time, 10.0f,
         st.muted_fg, 500, r.width - 28.0f);

    // Action buttons: Open Filer + primary yellow Sync button
    chip(r.x + 14.0f, r.y + r.height - 17.0f, 64.0f, 22.0f,
         "btn-desktop-open-filer", "Open", st.surface_low_bg, st.fg, true, 700,
         "Open Filer");

    const float sw = 74.0f;
    const RectF sync_r{r.x + r.width - sw - 12.0f, r.y + r.height - 28.0f, sw, 22.0f};
    const std::string sid = "btn-desktop-filer-sync";
    Color sfill = st.accent;
    if (is_down(sid)) sfill = mix(sfill, Color{0, 0, 0, 255}, 0.18f);
    else if (is_hover(sid)) sfill = mix(sfill, Color{255, 255, 255, 255}, 0.10f);
    c.fill_rect(sync_r, Radii{5, 5, 5, 5}, sfill);
    icon_sync(sync_r.x + 16.0f, sync_r.y + 11.0f, on_accent());
    text(sync_r.x + 27.0f, sync_r.y + 11.0f, "Sync", 11.0f, on_accent(), 700);
    add_hit(sync_r, sid, "Sync workspace files", false);
  }

  void stage_body(RectF s) {
    if (!m.info_cards.empty()) {
      text(s.x + 16, s.y + 22, m.stage_header, 11.0f, st.muted_fg, 500, s.width - 32);
      float x = s.x + 16, y = s.y + 38;
      const float cw = 248, ch = 96, gap = 12;
      for (const auto &ic : m.info_cards) {
        if (x + cw > s.x + s.width - 16 && x > s.x + 16) {
          x = s.x + 16;
          y += ch + gap;
        }
        info_card(RectF{x, y, cw, ch}, ic);
        x += cw + gap;
      }
      return;
    }

    // Desktop stage widgets column (top-right of stage, clear of concave corner)
    const float w_card = 228.0f;
    const float wx = std::max(s.x + 16.0f, s.x + s.width - w_card - 18.0f);
    float wy = s.y + 18.0f;

    // Built-in widget providers, in the order the session placed them.
    for (const auto &wid : m.desktop_widgets) {
      if (wid == "shell.filer-sync" && wy + 104.0f < s.y + s.height - 16.0f) {
        desktop_filer_sync_widget(RectF{wx, wy, w_card, 100.0f});
        wy += 112.0f;
      }
    }

    // Pinned desktop app/widget shortcuts
    for (std::size_t i = 0; i < m.desktop_pins.size(); ++i) {
      if (wy + 46.0f > s.y + s.height - 16.0f) break;
      const auto &dp = m.desktop_pins[i];
      const RectF pr{wx, wy, w_card, 42.0f};
      const std::string pid = "desktop-pin-" + std::to_string(i);
      const std::string uid = "unpin-desktop-" + std::to_string(i);
      const bool lit = is_hover(pid);
      c.draw_box_shadow(BoxShadow{pr, Radii{6, 6, 6, 6}, 0, 1, 5, 0, Color{0, 0, 0, 38}, false});
      surface(pr, Radii{6, 6, 6, 6}, GlassTint::Pop,
              lit ? mix(st.card_bg, st.fg, 0.08f) : st.card_bg);
      if (lit && glassy()) c.fill_rect(pr, Radii{6, 6, 6, 6}, with_alpha(st.fg, 0.08f));
      c.draw_borders(pr, uniform_border(1.0f, st.border, Radii{6, 6, 6, 6}));
      add_hit(RectF{pr.x, pr.y, pr.width - 26.0f, pr.height}, pid,
              "Launch " + dp.name, dp.running);

      float tx = pr.x + 11.0f;
      if (const ImageId ic = load_app_icon(dp.app_id, 18); ic != 0) {
        c.draw_image(ic, RectF{tx, pr.y + 12.0f, 18.0f, 18.0f},
                     Radii{3, 3, 3, 3}, 1.0f);
        tx += 25.0f;
      }
      text(tx, pr.y + 21.0f, dp.name, 12.0f, st.fg, 500, pr.width - 68.0f);

      const RectF ur{pr.x + pr.width - 24.0f, pr.y + 11.0f, 18.0f, 20.0f};
      if (is_hover(uid)) c.fill_rect(ur, Radii{3, 3, 3, 3}, st.close_bg);
      icon_close(ur, is_hover(uid) ? st.close_fg : st.muted_fg);
      add_hit(ur, uid, "Remove " + dp.name + " from desktop", false);
      wy += 50.0f;
    }
  }

  // ---- Side Panel (Workspaces, Programs, Widgets, Notifications) ----------

  void rail_card(RectF r, const RailCard &rc) {
    if (rc.kind == RailCardKind::Morphed) {
      const Radii card_r{6, 6, 6, 6};
      const float hdr_h = 30.0f;
      c.draw_box_shadow(
          BoxShadow{r, card_r, 0, 1, 4, 0, Color{0, 0, 0, 32}, false});
      c.fill_rect(r, card_r, tile_bg(st.card_bg));

      const Color accent_bar =
          rc.header_bg.is_transparent() ? st.accent : rc.header_bg;
      const RectF hdr{r.x, r.y, r.width, hdr_h};
      if (!glassy()) c.fill_rect(hdr, Radii{6, 6, 0, 0}, st.surface_low_bg);
      c.fill_rect(RectF{r.x, r.y, 3.0f, hdr_h}, Radii{6, 0, 0, 0}, accent_bar);
      c.fill_rect(RectF{r.x, r.y + hdr_h - 1.0f, r.width, 1.0f}, {}, st.border);

      float tx = r.x + 10.0f;
      const float hcy = r.y + hdr_h * 0.5f;
      if (const ImageId icon_cid = load_app_icon(rc.app_id, 14); icon_cid != 0) {
        c.draw_image(icon_cid, RectF{tx, hcy - 7.0f, 14.0f, 14.0f},
                     Radii{2, 2, 2, 2}, 1.0f);
        tx += 19.0f;
      }

      float controls_w = 32.0f;
      if (rc.is_native_widget && rc.surface_id != 0) {
        controls_w = 72.0f;
        const float cw = 20.0f;
        const RectF cb{r.x + r.width - cw - 4.0f, hcy - 10.0f, cw, 20.0f};
        const std::string cid = "close-widget-" + std::to_string(rc.surface_id);
        const bool chov = is_hover(cid);
        if (chov) c.fill_rect(cb, Radii{3, 3, 3, 3}, st.close_bg);
        icon_close(cb, chov ? st.close_fg : st.muted_fg);
        add_hit(cb, cid, "Close widget");

        const float bw = 38.0f;
        const RectF bb{cb.x - bw - 4.0f, hcy - 10.0f, bw, 20.0f};
        const std::string bid = "pin-board-" + std::to_string(rc.surface_id);
        const bool bhov = is_hover(bid);
        if (bhov) c.fill_rect(bb, Radii{3, 3, 3, 3}, with_alpha(st.fg, 0.10f));
        text_centered(bb, "Pin", 10.0f, bhov ? st.fg : st.muted_fg, 700);
        add_hit(bb, bid, "Pin widget to desktop");
      } else {
        const float bw = 20.0f;
        const RectF b{r.x + r.width - bw - 4.0f, hcy - 10.0f, bw, 20.0f};
        const bool hov = is_hover(rc.id);
        if (hov) c.fill_rect(b, Radii{3, 3, 3, 3}, with_alpha(st.fg, 0.10f));
        icon_popout(b, hov ? st.fg : st.muted_fg);
        add_hit(b, rc.id, "Restore to floating window");
      }

      text(tx, hcy, rc.title, 11.5f, st.fg, 700,
           std::max(24.0f, r.width - (tx - r.x) - controls_w));

      if (rc.surface_id != 0 && snap != nullptr) {
        objects::PresentationHitEntry pe;
        pe.element_id = "rail-widget-" + std::to_string(rc.surface_id);
        pe.bounds = objects::BoxF{r.x, r.y,
                                  std::max(24.0f, r.width - controls_w), hdr_h};
        objects::LivePresentation lp;
        lp.object_type = "giraffa/rail-widget";
        lp.object_uri = "widget-surface://" + std::to_string(rc.surface_id);
        lp.label = rc.title;
        pe.presentation = std::move(lp);
        snap->entries.push_back(std::move(pe));
      }

      c.draw_borders(r, uniform_border(1.0f, st.border, card_r));
      return;
    }

    const bool drop =
        rc.kind == RailCardKind::Shelf || rc.kind == RailCardKind::Transformer;
    Color bc = st.border;
    if (drop) bc = mix(st.border, st.accent, 0.5f);
    card_frame(r, bc);
    text(r.x + 10, r.y + 20, rc.title, 12.0f, st.fg, 700, r.width - 90);
    if (rc.kind == RailCardKind::Shelf) {
      const float sw = text_width("+ Save", 10.0f, 700) + 14.0f;
      chip(r.x + r.width - sw - 10.0f, r.y + 18.0f, sw, 20.0f,
           "btn-save-project", "+ Save", st.surface_low_bg, st.fg, true, 700,
           "Save project snapshot");
    } else if (!rc.badge.empty()) {
      const float w = text_width(rc.badge, 11.0f, 700);
      text(r.x + r.width - w - 10, r.y + 20, rc.badge, 11.0f, st.muted_fg, 700);
    }
    float y = r.y + 42;
    for (const auto &l : rc.lines) {
      text(r.x + 10, y, l, 11.0f, st.muted_fg, 400, r.width - 20);
      y += 16;
    }
    if (drop) {
      if (rc.chips.empty()) {
        const RectF d{r.x + 10, y - 6, r.width - 20, 34};
        c.fill_rect(d, Radii{4, 4, 4, 4}, st.surface_low_bg);
        c.draw_borders(d, [&] {
          Borders b = uniform_border(1.0f, st.border, Radii{4, 4, 4, 4});
          for (BorderEdge *e : {&b.top, &b.right, &b.bottom, &b.left})
            e->style = BorderStyle::Dashed;
          return b;
        }());
        text(d.x + 10, d.y + d.height * 0.5f, rc.hint, 11.0f, st.muted_fg, 400,
             d.width - 20);
      } else {
        for (std::size_t ci = 0; ci < rc.chips.size(); ++ci) {
          const auto &chp = rc.chips[ci];
          const RectF d{r.x + 10, y - 6, r.width - 20, 24};
          if (rc.kind == RailCardKind::Shelf) {
            add_hit(d, "shelf-item-" + std::to_string(ci), "Open " + chp);
          }
          c.fill_rect(d, Radii{4, 4, 4, 4}, st.surface_low_bg);
          c.draw_borders(d, uniform_border(1.0f, st.border, Radii{4, 4, 4, 4}));
          text(d.x + 8, d.y + d.height * 0.5f, chp, 11.0f, st.fg, 600,
               d.width - 16);
          y += 28;
        }
      }
      if (snap != nullptr) {
        objects::PresentationHitEntry e;
        e.element_id = rc.id;
        e.bounds = objects::BoxF{r.x, r.y, r.width, r.height};
        objects::LivePresentation lp;
        lp.object_type = rc.obj_type;
        lp.object_uri = rc.obj_ref;
        lp.label = rc.obj_label;
        e.presentation = std::move(lp);
        e.accepted_drop_types = rc.accepts;
        snap->entries.push_back(std::move(e));
      }
    }
  }

  static float card_height(const RailCard &rc) {
    if (rc.kind == RailCardKind::Morphed && rc.live_body_height > 0.0f) {
      return 30.0f + rc.live_body_height + 2.0f;
    }
    float h = 42.0f + 16.0f * rc.lines.size();
    const bool drop =
        rc.kind == RailCardKind::Shelf || rc.kind == RailCardKind::Transformer;
    if (drop) h += rc.chips.empty() ? 34.0f : 28.0f * rc.chips.size();
    return h + 6.0f;
  }

  void quick_tile(RectF r, const std::string &id, std::string_view title,
                  std::string_view state_lbl, bool active, int icon_kind,
                  std::string_view icon_name = {}) {
    const Radii rad{6.0f, 6.0f, 6.0f, 6.0f};
    Color bg = tile_bg(st.card_bg);
    if (active) bg = glassy() ? with_alpha(st.accent, 0.22f) : mix(bg, st.accent, 0.20f);
    if (is_down(id)) bg = mix(bg, st.fg, 0.16f);
    else if (is_hover(id)) bg = mix(bg, st.fg, 0.08f);
    c.fill_rect(r, rad, bg);

    const RectF ir{r.x + 8.0f, r.y + (r.height - 20.0f) * 0.5f, 20.0f, 20.0f};
    const Color icol = active ? st.accent : st.muted_fg;
    if (icon_kind < 0) icon_named(ir, icon_name, title, icol, active);
    else if (icon_kind == 0) icon_wifi(ir, icol, active);
    else if (icon_kind == 1) icon_bluetooth(ir, icol);
    else if (icon_kind == 2) icon_moon(ir, icol);
    else icon_sun(ir, icol);

    text(r.x + 32.0f, r.y + 15.0f, title, 11.0f, st.fg, 700, r.width - 38.0f);
    text(r.x + 32.0f, r.y + 29.0f, state_lbl, 9.5f,
         active ? st.accent : st.muted_fg, 600, r.width - 38.0f);
    add_hit(r, id, std::string(title) + ": " + std::string(state_lbl), active);
  }

  /// "Look here": a small dot, cut out of whatever it overlaps.
  void attention_dot(float cx, float cy) {
    surface(RectF{cx - 5.0f, cy - 5.0f, 10.0f, 10.0f}, Radii{5, 5, 5, 5},
            GlassTint::Shell, st.shell_bg);
    c.fill_rect(RectF{cx - 3.5f, cy - 3.5f, 7.0f, 7.0f},
                Radii{3.5f, 3.5f, 3.5f, 3.5f}, st.accent);
  }

  void board_button(const RailLayout &g, std::size_t i, int number) {
    const ShellBoard &b = m.boards[i];
    const RectF r = g.board_rect(i);
    const std::string id = "board-" + b.id;
    bar_button(r, id,
               b.name + " (" + std::to_string(b.window_count) +
                   (b.window_count == 1 ? " window)" : " windows)") +
                   (b.attention ? " (Needs attention)" : ""),
               b.active);
    if (drop_board == i) {
      c.fill_rect(RectF{r.x + 4.0f, r.y + 2.0f, r.width - 8.0f, r.height - 4.0f},
                  Radii{6, 6, 6, 6}, with_alpha(st.accent, 0.35f));
    }
    if (snap != nullptr && !b.locked) {
      objects::PresentationHitEntry e;
      e.element_id = "board-drop-" + std::to_string(i);
      e.bounds = objects::BoxF{r.x, r.y, r.width, r.height};
      e.accepted_drop_types = {"giraffa/window"};
      snap->entries.push_back(std::move(e));
    }
    // Occupied workspaces read brighter than empty ones; no counters.
    const Color col = b.active || b.window_count > 0
                          ? st.fg
                          : with_alpha(st.muted_fg, 0.6f);
    if (b.locked) {
      icon_lock(r.x + (r.width - 8.0f) * 0.5f, r.y + r.height * 0.5f, col);
    } else {
      text_centered(r, std::to_string(number), 13.0f, col, b.active ? 700 : 400);
    }
    if (b.attention) {
      attention_dot(r.x + r.width * 0.5f + 9.0f, r.y + r.height * 0.5f - 7.0f);
    }
    if (b.active) {
      const RectF mark =
          g.collapsed
              ? RectF{r.x + r.width - 2.0f, r.y + 9.0f, 2.0f, r.height - 18.0f}
              : RectF{r.x + 11.0f, r.y + r.height - 4.0f, r.width - 22.0f, 2.0f};
      c.fill_rect(mark, {}, st.accent);
    }
  }

  struct RowInfo {
    std::string id, name, state, app_id;
    bool focused = false;
    bool dim = false;
    bool attention = false;
  };

  RowInfo row_info(const RailRow &row) const {
    const ShellAppLauncher *pin = row.pin ? &m.launchers[*row.pin] : nullptr;
    const ShellDockItem *win = row.window ? &m.dock[*row.window] : nullptr;
    RowInfo o;
    o.app_id = win ? win->app_id : pin->app_id;
    o.name = win ? win->title : pin->name;
    if (o.name.empty()) {
      o.name = !o.app_id.empty()
                   ? o.app_id
                   : (win ? "Window #" + std::to_string(win->surface_id) : pin->uri);
    }
    if (win) {
      o.id = "dock-win-" + std::to_string(win->surface_id);
      o.state = win->focused ? " (Active)"
                             : (win->minimized ? " (Minimized)" : " (Running)");
    } else if (!pin->uri.empty()) {
      o.id = "launch-pin-" + std::to_string(*row.pin);
    } else {
      // Running only on another workspace: go there instead of starting again.
      for (const auto &d : m.dock) {
        if (d.app_id == pin->app_id) {
          o.id = "dock-win-" + std::to_string(d.surface_id);
          o.state = " (On another workspace)";
          break;
        }
      }
      if (o.id.empty()) o.id = "launch-" + pin->app_id;
    }
    o.attention = win && win->attention;
    if (win && win->group != 0 && m.rail_collapsed) {
      o.name.clear(); // one icon stands for the whole group
      for (const auto &d : m.dock) {
        if (d.group != win->group) continue;
        o.attention = o.attention || d.attention;
        o.name += (o.name.empty() ? "" : ", ") + (d.title.empty() ? d.app_id : d.title);
      }
    }
    if (o.attention) o.state += " (Needs attention)";
    o.focused = win && win->focused;
    o.dim = win == nullptr || win->minimized;
    return o;
  }

  void program_row(RectF r, const RailRow &row, bool joined_below, float bar) {
    const ShellAppLauncher *pin = row.pin ? &m.launchers[*row.pin] : nullptr;
    const ShellDockItem *win = row.window ? &m.dock[*row.window] : nullptr;
    const auto [id, name, state, app_id, focused, dim, attention] = row_info(row);
    const float a =
        is_down(id) ? 0.16f : (focused ? 0.09f : (is_hover(id) ? 0.06f : 0.0f));
    if (a > 0.0f) c.fill_rect(r, {}, with_alpha(st.fg, a));
    if (focused) {
      c.fill_rect(RectF{r.x + r.width - 2.0f, r.y + 8.0f, 2.0f, r.height - 16.0f},
                  {}, st.accent);
    }

    const float cy = r.y + r.height * 0.5f;
    const RectF ir{r.x + (bar - 18.0f) * 0.5f, cy - 9.0f, 18.0f, 18.0f};
    const Color icol = dim ? with_alpha(st.muted_fg, 0.7f) : st.fg;
    if (const ImageId ic = load_app_icon(app_id, 18, true); ic != 0) {
      c.draw_image(ic, ir, Radii{3, 3, 3, 3}, dim ? 0.5f : 1.0f);
    } else if (pin != nullptr && pin->is_dir) {
      icon_folder_mini(ir, icol);
    } else if (pin != nullptr && !pin->uri.empty()) {
      icon_file_mini(ir, icol);
    } else {
      icon_named(ir, "", name, icol, false);
    }
    if (attention) attention_dot(ir.x + ir.width, ir.y + 1.0f);
    if (row.joined || joined_below) { // the line that ties a tab group together
      const float y0 = row.joined ? r.y - (RailLayout::kRowStride - r.height) * 0.5f
                                  : r.y + 9.0f;
      const float y1 = joined_below
                           ? r.y + r.height + (RailLayout::kRowStride - r.height) * 0.5f
                           : r.y + r.height - 9.0f;
      c.fill_rect(RectF{r.x + 5.0f, y0, 1.0f, y1 - y0}, {}, st.border);
    }
    if (!m.rail_collapsed) {
      text(r.x + bar, cy, name, 12.5f, dim ? st.muted_fg : st.fg,
           focused ? 500 : 400, r.width - bar - 12.0f);
    }
    add_hit(r, id, name + state, focused, m.rail_collapsed);

    if (win != nullptr && snap != nullptr) {
      // Dragged onto a workspace number it moves there; within the list it
      // pins or reorders; onto the desktop it unpins.
      objects::PresentationHitEntry we;
      we.element_id = "rail-win-" + std::to_string(win->surface_id);
      we.bounds = objects::BoxF{r.x, r.y, r.width, r.height};
      objects::LivePresentation lp;
      lp.object_type = "giraffa/window";
      lp.object_uri = "widget-surface://" + std::to_string(win->surface_id);
      lp.label = name;
      we.presentation = std::move(lp);
      snap->entries.push_back(std::move(we));
    } else if (pin != nullptr && snap != nullptr) {
      objects::PresentationHitEntry pe;
      pe.element_id = "dock-pin-" + std::to_string(*row.pin);
      pe.bounds = objects::BoxF{r.x, r.y, r.width, r.height};
      objects::LivePresentation lp;
      lp.object_type = "giraffa/dock-pin";
      lp.object_uri = pin->uri.empty() ? ("app://" + pin->app_id) : pin->uri;
      lp.label = name;
      pe.presentation = std::move(lp);
      snap->entries.push_back(std::move(pe));
    }
  }

  void notification(RectF r, const ShellNotification &n) {
    text(r.x + 2.0f, r.y + 13.0f, n.title, 12.0f, st.fg, 500, r.width - 26.0f);
    const std::string body =
        n.body.empty() ? n.time_label : (n.time_label + "  " + n.body);
    text(r.x + 2.0f, r.y + 30.0f, body, 11.0f, st.muted_fg, 400, r.width - 4.0f);
    const std::string id = "dismiss-notif-" + std::to_string(n.id);
    const RectF d{r.x + r.width - 20.0f, r.y + 3.0f, 20.0f, 20.0f};
    icon_close(d, is_hover(id) ? st.fg : st.muted_fg);
    add_hit(d, id, "Dismiss notification");
  }

  /// Focus, Night Light, and (expanded) brightness and the widget catalog.
  void system_row(const RailLayout &g) {
    const float bar = g.top;
    const float y = g.system_top();
    const RectF fr{g.x, y, bar, bar};
    const RectF nr = g.collapsed ? RectF{g.x, y + bar, bar, bar}
                                 : RectF{g.x + bar, y, bar, bar};
    auto icon_box = [](RectF b) {
      return RectF{b.x + (b.width - 20.0f) * 0.5f,
                   b.y + (b.height - 20.0f) * 0.5f, 20.0f, 20.0f};
    };
    bar_button(fr, "qs-focus", m.quick.focus_mode ? "Focus: On" : "Focus: Off",
               m.quick.focus_mode);
    icon_moon(icon_box(fr), m.quick.focus_mode ? st.accent : st.muted_fg);
    bar_button(nr, "qs-night-light",
               m.quick.night_light ? "Night Light: On" : "Night Light: Off",
               m.quick.night_light);
    icon_sun(icon_box(nr), m.quick.night_light ? st.accent : st.muted_fg);
    if (g.collapsed) return;

    float right = g.x + g.width - 12.0f;
    if (!m.widget_catalog.empty()) {
      const RectF wr{g.x + g.width - bar, y, bar, bar};
      bar_button(wr, "btn-toggle-widget-picker", "Add widget",
                 m.widget_picker_open);
      text_centered(wr, "+", 15.0f,
                    m.widget_picker_open ? st.accent : st.muted_fg, 400);
      right = wr.x - 4.0f;
    }
    const float x0 = g.x + 2.0f * bar + 8.0f;
    brightness_slider(x0, std::max(24.0f, right - x0), y + bar * 0.5f);
  }

  void brightness_slider(float x0, float w, float cy) {
    const float frac =
        std::clamp(static_cast<float>(m.quick.brightness_percent) / 100.0f, 0.0f, 1.0f);
    const Radii tr{1.5f, 1.5f, 1.5f, 1.5f};
    c.fill_rect(RectF{x0, cy - 1.5f, w, 3.0f}, tr, st.border);
    c.fill_rect(RectF{x0, cy - 1.5f, w * frac, 3.0f}, tr, st.accent);
    c.fill_rect(RectF{x0 + w * frac - 5.0f, cy - 5.0f, 10.0f, 10.0f},
                Radii{5, 5, 5, 5}, st.fg);
    add_hit(RectF{x0, cy - 11.0f, w, 22.0f}, "slider-brightness",
            "Brightness: " + std::to_string(m.quick.brightness_percent) + "%");
  }

  std::size_t docked_widgets() const {
    return static_cast<std::size_t>(
        std::count_if(m.rail.begin(), m.rail.end(), [](const RailCard &rc) {
          return rc.kind == RailCardKind::Morphed;
        }));
  }

  /// The panel in `r`; while it slides, `r` is not where the model has it.
  void panel(RectF r) {
    RailLayout g = rail_layout_of(m, r.x + r.width, r.y + r.height, docked_widgets());
    g.x = r.x;
    if (m.column) column(g);
    else rail(r, g);
  }

  void rail(RectF r, const RailLayout &g) {

    // 1) Workspaces. Renaming takes over the line.
    const ShellBoard *editing = nullptr;
    for (const auto &b : m.boards) {
      if (b.editing && !g.collapsed) editing = &b;
    }
    if (editing != nullptr) {
      const RectF er{g.x + 6.0f, g.top + 4.0f, g.width - 12.0f, 28.0f};
      const Radii rad{6, 6, 6, 6};
      c.fill_rect(er, rad, tile_bg(st.surface_low_bg));
      c.draw_borders(er, uniform_border(1.0f, st.accent, rad));
      text(er.x + 8.0f, er.y + 14.0f, editing->edit_text + "|", 12.5f, st.fg, 400,
           er.width - 16.0f);
      add_hit(er, "board-" + editing->id, "Rename " + editing->name, true);
    } else {
      int number = 0;
      for (std::size_t i = 0; i < m.boards.size(); ++i) {
        if (!m.boards[i].locked) ++number;
        board_button(g, i, number);
      }
    }

    // 2) Programs
    const auto rows = rail_rows(m);
    const std::size_t cap = g.row_capacity();
    const bool overflow = rows.size() > cap;
    const std::size_t shown = overflow ? cap - 1 : rows.size();
    const float list_bottom = g.row_rect(overflow ? cap : shown).y;
    if (snap != nullptr) {
      if (!g.collapsed) {
        objects::PresentationHitEntry re;
        re.element_id = "rail-drop";
        re.bounds = objects::BoxF{r.x, g.list_top(), r.width,
                                  std::max(40.0f, g.system_top() - g.list_top())};
        re.accepted_drop_types = {"giraffa/widget", "giraffa/app",
                                  "giraffa/rail-widget"};
        snap->entries.push_back(std::move(re));
      }
      objects::PresentationHitEntry de;
      de.element_id = "dock-drop";
      const float drop_bottom =
          g.collapsed ? g.system_top()
                      : std::min(g.content_bottom(),
                                 list_bottom + RailLayout::kRowStride);
      de.bounds = objects::BoxF{r.x, g.list_top(), r.width,
                                std::max(RailLayout::kRowStride,
                                         drop_bottom - g.list_top())};
      de.accepted_drop_types = {"giraffa/dock-pin", "giraffa/window", "giraffa/app",
                                "giraffa/widget", "giraffa/fs.dir",
                                "giraffa/fs.file", "giraffa/project.snapshot",
                                "text/*", "image/*", "application/*"};
      snap->entries.push_back(std::move(de));
    }
    for (std::size_t i = 0; i < shown; ++i) {
      program_row(g.row_rect(i), rows[i],
                  i + 1 < shown && rows[i + 1].joined, g.top);
    }
    if (overflow) {
      const RectF more = g.row_rect(shown);
      bar_button(more, "btn-overview", "Show all windows");
      text_centered(more, "+" + std::to_string(rows.size() - shown), 12.0f,
                    st.muted_fg, 400);
      for (std::size_t i = shown; i < rows.size(); ++i) {
        if (row_info(rows[i]).attention) {
          attention_dot(more.x + g.top * 0.5f + 11.0f, more.y + more.height * 0.5f - 7.0f);
          break;
        }
      }
    }

    system_row(g);
    if (!g.collapsed) panel_sections(g, list_bottom);
  }

  /// Live widgets, the widget catalog, app tiles and notifications: whatever
  /// fits between the list and the system row of an open panel.
  void panel_sections(const RailLayout &g, float list_bottom,
                      std::optional<float> from = std::nullopt) {
    // 3) Live widgets, anchored to the bottom (RailLayout)
    std::size_t wi = 0;
    for (const auto &rc : m.rail) {
      if (rc.kind != RailCardKind::Morphed) continue;
      if (g.widget_visible(wi)) rail_card(g.widget_rect(wi), rc);
      ++wi;
    }

    // 4) Sections stack upwards into whatever space the list leaves free.
    const float pad_x = g.x + RailLayout::kPad;
    const float inner_w = g.width - 2.0f * RailLayout::kPad;
    float y = from.value_or(g.content_bottom());
    auto take = [&](float h) {
      if (y - h < list_bottom) return false;
      y -= h;
      return true;
    };

    if (m.widget_picker_open && !m.widget_catalog.empty() &&
        take(30.0f * static_cast<float>(m.widget_catalog.size()) + 8.0f)) {
      float iy = y;
      for (const auto &wc : m.widget_catalog) {
        const RectF ir{pad_x, iy, inner_w, 28.0f};
        if (!wc.added) {
          bar_button(ir, "add-widget-" + wc.app_id, "Add " + wc.name);
        }
        text(ir.x + 10.0f, ir.y + 14.0f, wc.name, 12.0f,
             wc.added ? with_alpha(st.muted_fg, 0.6f) : st.fg, 400,
             ir.width - 20.0f);
        iy += 30.0f;
      }
    }

    const std::size_t n_quick = std::min<std::size_t>(m.quick_items.size(), 4);
    const float tile_w = (inner_w - 6.0f) * 0.5f;
    for (std::size_t line = (n_quick + 1) / 2; line-- > 0;) {
      if (!take(50.0f)) break;
      for (std::size_t k = 2 * line; k < std::min(n_quick, 2 * line + 2); ++k) {
        const auto &it = m.quick_items[k];
        quick_tile(RectF{pad_x + (k % 2 == 0 ? 0.0f : tile_w + 6.0f), y, tile_w, 44.0f},
                   it.hit_id, it.label,
                   it.value.empty() ? (it.active ? "On" : "Off") : it.value,
                   it.active, -1, it.icon);
      }
    }

    for (const auto &rc : m.rail) {
      if (rc.kind == RailCardKind::Morphed) continue;
      const float h = card_height(rc);
      if (!take(h + 10.0f)) break;
      rail_card(RectF{pad_x, y, inner_w, h}, rc);
    }

    constexpr float kNotifH = 44.0f;
    const bool clear = m.notifications.size() > 1;
    const float room = y - list_bottom - (clear ? 24.0f : 0.0f);
    const std::size_t n_notif =
        std::min(m.notifications.size(),
                 static_cast<std::size_t>(std::max(0.0f, room / kNotifH)));
    if (n_notif > 0) {
      y -= static_cast<float>(n_notif) * kNotifH;
      for (std::size_t i = 0; i < n_notif; ++i) {
        notification(RectF{pad_x, y + static_cast<float>(i) * kNotifH, inner_w, kNotifH},
                     m.notifications[i]);
      }
      if (clear) {
        const float cw = text_width("Clear all", 11.0f, 400) + 12.0f;
        const RectF cr{pad_x + inner_w - cw, y - 22.0f, cw, 20.0f};
        text_centered(cr, "Clear all", 11.0f,
                      is_hover("btn-clear-notifications") ? st.fg : st.muted_fg);
        add_hit(cr, "btn-clear-notifications", "Clear all notifications");
      }
    }
  }

  // ---- The column ---------------------------------------------------------

  /// Hover, press and "on" surfaces of the column: rounded, inside its margin.
  void column_button(RectF r, const std::string &id, std::string aria, bool on = false,
                     bool tooltip = true) {
    const float a = is_down(id) ? 0.16f : (on ? 0.11f : (is_hover(id) ? 0.07f : 0.0f));
    if (a > 0.0f) c.fill_rect(r, Radii{7, 7, 7, 7}, with_alpha(st.fg, a));
    add_hit(r, id, std::move(aria), on, tooltip);
  }

  static std::string first_letter(const std::string &name) {
    if (name.empty()) return "?";
    std::size_t n = 1;
    while (n < name.size() && (static_cast<unsigned char>(name[n]) & 0xC0U) == 0x80U) ++n;
    std::string out = name.substr(0, n);
    if (n == 1) out[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(out[0])));
    return out;
  }

  void program_icon(RectF ir, const std::string &app_id, const std::string &name,
                    float alpha) {
    const auto px = static_cast<std::uint32_t>(ir.width);
    if (const ImageId ic = load_app_icon(app_id, px, true); ic != 0) {
      c.draw_image(ic, ir, Radii{3, 3, 3, 3}, alpha);
    } else {
      icon_named(ir, "", name, with_alpha(st.fg, alpha), false);
    }
  }

  void icon_panel(RectF r, Color col) {
    const RectF b{r.x + (r.width - 15.0f) * 0.5f, r.y + (r.height - 13.0f) * 0.5f, 15.0f,
                  13.0f};
    c.draw_borders(b, uniform_border(1.4f, col, Radii{2, 2, 2, 2}));
    c.fill_rect(RectF{b.x + (m.on_left() ? 4.5f : 9.1f), b.y + 1.0f, 1.4f, 11.0f}, {}, col);
  }

  void drop_zone(std::string id, RectF r, std::vector<std::string> types) {
    if (snap == nullptr) return;
    objects::PresentationHitEntry e;
    e.element_id = std::move(id);
    e.bounds = objects::BoxF{r.x, r.y, r.width, r.height};
    e.accepted_drop_types = std::move(types);
    snap->entries.push_back(std::move(e));
  }

  /// A workspace: its name, and what runs there while it is not the active one.
  void space_name(const RailLayout &g, std::size_t i) {
    const ShellBoard &b = m.boards[i];
    const RectF full = g.board_rect(i);
    const RectF r{full.x + g.inset(), full.y, full.width - 2.0f * g.inset(), full.height};
    const float cy = r.y + r.height * 0.5f;
    if (b.editing && !g.collapsed) {
      const RectF er{r.x, r.y + 3.0f, r.width, r.height - 6.0f};
      const Radii rad{6, 6, 6, 6};
      c.fill_rect(er, rad, tile_bg(st.surface_low_bg));
      c.draw_borders(er, uniform_border(1.0f, st.accent, rad));
      text(er.x + 8.0f, cy, b.edit_text + "|", 13.5f, st.fg, 700, er.width - 16.0f);
      add_hit(er, "board-" + b.id, "Rename " + b.name, true);
      return;
    }
    column_button(r, "board-" + b.id,
                  b.name + " (" + std::to_string(b.window_count) +
                      (b.window_count == 1 ? " window)" : " windows)") +
                      (b.attention ? " (Needs attention)" : ""),
                  false, g.collapsed);
    if (!b.locked && !b.active) {
      drop_zone("board-drop-" + std::to_string(i), full, {"giraffa/window"});
    }
    const Color col = b.active ? st.fg : with_alpha(st.muted_fg, b.fresh ? 0.7f : 1.0f);
    if (g.collapsed) {
      if (b.locked) icon_lock(r.x + (r.width - 8.0f) * 0.5f, cy, col);
      else text_centered(r, b.fresh ? "+" : first_letter(b.name), 13.5f, col, b.active ? 700 : 500);
      if (b.attention) attention_dot(r.x + r.width * 0.5f + 10.0f, cy - 8.0f);
      return;
    }
    // Icons of what runs there, right to left.
    float right = r.x + r.width - 8.0f;
    if (!b.active) {
      std::vector<const ShellDockItem *> wins;
      for (const auto &d : m.dock) {
        if (d.board == i && d.active_tab && wins.size() < 4) wins.push_back(&d);
      }
      right -= static_cast<float>(wins.size()) * 22.0f;
      float ix = right + 6.0f;
      for (const auto *d : wins) {
        program_icon(RectF{ix, cy - 8.0f, 16.0f, 16.0f}, d->app_id,
                     d->title.empty() ? d->app_id : d->title, 0.7f);
        ix += 22.0f;
      }
    }
    float tx = r.x + 8.0f;
    if (b.locked) {
      icon_lock(tx, cy, col);
      tx += 16.0f;
    }
    text(tx, cy, b.name, b.active ? 14.5f : 13.5f, col, b.active ? 700 : 500, right - tx);
    if (b.attention) attention_dot(r.x, cy);
  }

  /// A window of the active workspace. Tabs of one window hang on a line.
  void window_row(const RailLayout &g, RectF r, const RailRow &row, bool joined_below) {
    const ShellDockItem &win = m.dock[*row.window];
    const RowInfo o = row_info(row);
    const std::string sid = std::to_string(win.surface_id);
    const std::string close_id = "close-win-" + sid;
    const bool over = !g.collapsed && (is_hover(o.id) || is_hover(close_id));
    const float cy = r.y + r.height * 0.5f;
    const float indent = row.joined && !g.collapsed ? 18.0f : 0.0f;
    const RectF body{r.x + indent, r.y, r.width - indent, r.height};
    column_button(body, o.id, o.name + o.state, o.focused, g.collapsed);
    if (over && !o.focused && !is_hover(o.id)) {
      c.fill_rect(body, Radii{7, 7, 7, 7}, with_alpha(st.fg, 0.07f));
    }
    if (row.joined && !g.collapsed) {
      c.fill_rect(RectF{r.x + 16.5f, r.y - 1.0f, 1.0f, joined_below ? r.height + 2.0f : r.height - 6.0f},
                  {}, st.border);
    }
    if (o.focused && g.collapsed) {
      const float mx = m.on_left() ? g.x : g.x + g.width - 2.0f;
      c.fill_rect(RectF{mx, r.y + 8.0f, 2.0f, r.height - 16.0f}, {}, st.accent);
    }
    const RectF ir{g.collapsed ? r.x + (r.width - 18.0f) * 0.5f : body.x + 8.0f, cy - 9.0f,
                   18.0f, 18.0f};
    program_icon(ir, o.app_id, o.name, o.dim ? 0.5f : 1.0f);
    if (o.attention) attention_dot(ir.x + ir.width, ir.y + 1.0f);
    if (!g.collapsed) {
      const float tx = ir.x + ir.width + 11.0f;
      text(tx, cy, o.name, 13.5f, o.dim ? st.muted_fg : st.fg, o.focused ? 500 : 400,
           r.x + r.width - tx - (over ? 32.0f : 8.0f));
    }
    if (snap != nullptr) {
      objects::PresentationHitEntry we;
      we.element_id = "rail-win-" + sid;
      we.bounds = objects::BoxF{body.x, body.y, body.width, body.height};
      objects::LivePresentation lp;
      lp.object_type = "giraffa/window";
      lp.object_uri = "widget-surface://" + sid;
      lp.label = o.name;
      we.presentation = std::move(lp);
      snap->entries.push_back(std::move(we));
    }
    if (over) {
      const RectF cr{r.x + r.width - 30.0f, cy - 13.0f, 26.0f, 26.0f};
      if (is_hover(close_id)) c.fill_rect(cr, Radii{6, 6, 6, 6}, with_alpha(st.fg, 0.12f));
      icon_close(cr, is_hover(close_id) ? st.fg : st.muted_fg);
      add_hit(cr, close_id, "Close " + o.name);
    }
  }

  static std::pair<std::string, std::string> clock_and_date() {
    const std::time_t tt =
        std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm tm{};
    localtime_r(&tt, &tm);
    char date[32], clock[16];
    std::strftime(date, sizeof(date), "%a %d %b", &tm);
    std::snprintf(clock, sizeof(clock), "%02d:%02d", tm.tm_hour, tm.tm_min);
    return {clock, date};
  }

  /// The panel's own switch, Focus, Night Light and the clock; brightness and
  /// "add widget" on a quiet line above them while the column is open.
  void column_system(const RailLayout &g) {
    const float y = g.system_top();
    const float side = g.collapsed ? g.bar : 34.0f;
    auto place = [&](int k) {
      const float f = static_cast<float>(k);
      return g.collapsed
                 ? RectF{g.x + 3.0f, y + f * side + 3.0f, g.width - 6.0f, side - 6.0f}
                 : RectF{g.x + 8.0f + f * (side + 2.0f), g.bottom - 42.0f, side, side};
    };
    auto icon_box = [](RectF b) {
      return RectF{b.x + (b.width - 20.0f) * 0.5f, b.y + (b.height - 20.0f) * 0.5f, 20.0f,
                   20.0f};
    };
    const RectF pr = place(0), fr = place(1), nr = place(2);
    const bool unread =
        g.collapsed && !m.quick.focus_mode && !m.notifications.empty();
    std::string aria = g.collapsed ? "Show names" : "Icons only";
    if (unread) aria += ", " + std::to_string(m.notifications.size()) + " unread";
    column_button(pr, "btn-toggle-rail", std::move(aria));
    icon_panel(pr, st.muted_fg);
    if (unread) attention_dot(pr.x + pr.width * 0.5f + 9.0f, pr.y + 8.0f);
    column_button(fr, "qs-focus", m.quick.focus_mode ? "Focus: On" : "Focus: Off");
    icon_moon(icon_box(fr), m.quick.focus_mode ? st.accent : st.muted_fg);
    column_button(nr, "qs-night-light",
                  m.quick.night_light ? "Night Light: On" : "Night Light: Off");
    icon_sun(icon_box(nr), m.quick.night_light ? st.accent : st.muted_fg);
    if (g.keyboard) {
      const RectF kr = place(3);
      column_button(kr, "btn-keyboard-layout", "Keyboard: " + m.keyboard_name);
      text_centered(kr, m.keyboard_label, 12.0f, st.fg, 700);
    }

    const auto [clock, date] = clock_and_date();
    if (g.collapsed) {
      text_centered(RectF{g.x, g.bottom - RailLayout::kClockH - 2.0f, g.width,
                          RailLayout::kClockH},
                    clock, 13.0f, st.fg, 500);
      return;
    }
    const float right = g.x + g.width - 16.0f;
    text(right - text_width(clock, 17.0f, 500), g.bottom - 33.0f, clock, 17.0f, st.fg, 500);
    text(right - text_width(date, 12.0f), g.bottom - 15.0f, date, 12.0f, st.muted_fg);

    const float sy = y + RailLayout::kSliderH * 0.5f;
    float slider_right = right;
    if (!m.widget_catalog.empty()) {
      const RectF wr{g.x + g.width - 36.0f, y, 28.0f, 28.0f};
      column_button(wr, "btn-toggle-widget-picker", "Add widget", m.widget_picker_open);
      text_centered(wr, "+", 15.0f, m.widget_picker_open ? st.accent : st.muted_fg);
      slider_right = wr.x - 10.0f;
    }
    brightness_slider(g.x + 16.0f, slider_right - g.x - 16.0f, sy);
  }

  void column(const RailLayout &g) {
    paint_gloss_overlay(RectF{g.x, g.top, g.width, g.bottom - g.top}, {}, 0.85f);

    // 1) The launcher
    {
      const RectF r = g.launcher_rect();
      const float cy = r.y + r.height * 0.5f;
      c.fill_rect(r, Radii{8, 8, 8, 8}, with_alpha(st.fg, 0.07f));
      column_button(r, "btn-apps-menu", "Apps and search (Ctrl+K)", m.search_open,
                    g.collapsed);
      const Color col = m.search_open ? st.accent : st.muted_fg;
      if (g.collapsed) {
        icon_search(r.x + r.width * 0.5f, cy, col);
      } else {
        icon_search(r.x + 19.0f, cy, col);
        const float kw = text_width("Ctrl K", 12.0f);
        text(r.x + 37.0f, cy, "Open anything", 13.5f, st.muted_fg, 400,
             r.width - kw - 60.0f);
        text(r.x + r.width - kw - 11.0f, cy, "Ctrl K", 12.0f, st.muted_fg);
      }
    }

    // 2) Workspaces, the active one with its windows
    if (!g.collapsed) {
      drop_zone("rail-drop",
                RectF{g.x, g.spaces_bottom(), g.width,
                      std::max(40.0f, g.system_top() - g.spaces_bottom())},
                {"giraffa/widget", "giraffa/app", "giraffa/rail-widget"});
    }
    for (std::size_t i = 0; i < m.boards.size(); ++i) {
      if (!g.is_hidden(i)) space_name(g, i);
    }
    const auto rows = rail_rows(m);
    const std::size_t cap = g.rows_shown();
    const std::size_t shown = rows.size() > cap ? cap - 1 : rows.size();
    // Drop on a row: a tab right behind it. Between rows: a window of its own.
    // Tabs have no "between": behind the upper one is the same place.
    const std::vector<std::string> window_only{"giraffa/window"};
    for (std::size_t i = 0; i < shown; ++i) {
      const std::string sid = std::to_string(m.dock[*rows[i].window].surface_id);
      const RectF r = g.row_rect(i);
      window_row(g, r, rows[i], i + 1 < shown && rows[i + 1].joined);
      drop_zone("rail-tab-" + sid, r, window_only);
    }
    for (std::size_t i = 0; i < shown; ++i) {
      if (rows[i].joined) continue;
      const RectF r = g.row_rect(i);
      drop_zone("rail-gap-" + std::to_string(m.dock[*rows[i].window].surface_id),
                RectF{r.x, r.y - 8.5f, r.width, 16.0f}, window_only);
    }
    if (shown > 0 && shown == rows.size()) {
      const RectF r = g.row_rect(shown - 1);
      drop_zone("rail-gap-end", RectF{r.x, r.y + r.height - 7.5f, r.width, 16.0f},
                window_only);
    }
    if (shown < rows.size()) {
      const RectF more = g.row_rect(shown);
      column_button(more, "btn-overview", "Show all windows");
      const std::string label = "+" + std::to_string(rows.size() - shown);
      if (g.collapsed) text_centered(more, label, 12.0f, st.muted_fg);
      else text(more.x + 8.0f, more.y + more.height * 0.5f, label + " more", 13.0f, st.muted_fg);
      const bool waiting = std::any_of(
          rows.begin() + static_cast<std::ptrdiff_t>(shown), rows.end(),
          [&](const RailRow &row) { return row_info(row).attention; });
      if (waiting) attention_dot(more.x + more.width - 8.0f, more.y + 8.0f);
    }

    column_system(g);
    const float free_top = g.spaces_bottom();
    const float free_bottom = tray(g, free_top);
    if (!g.collapsed) panel_sections(g, free_top, free_bottom);
  }

  /// App-published items (PublishShellItem) above the system row: a line of
  /// icons with values, or a stack of icons. Returns the edge above them.
  static constexpr std::size_t kMaxTray = 4;
  static std::string tray_name(const ShellExternalItem &it) {
    return it.value.empty() ? it.label : it.label + ": " + it.value;
  }

  float tray(const RailLayout &g, float free_top) {
    const float bottom = g.collapsed ? g.system_top() - 4.0f : g.content_bottom();
    const std::size_t n = std::min(m.tray_items.size(), kMaxTray);
    const float h = g.collapsed ? static_cast<float>(n) * 34.0f : 34.0f;
    if (n == 0 || bottom - h < free_top) return bottom;
    float x = g.x + g.inset();
    for (std::size_t i = 0; i < n; ++i) {
      const auto &it = m.tray_items[i];
      const std::string val =
          g.collapsed ? std::string{} : fit(it.value, 12.0f, 70.0f);
      const float w = g.collapsed ? g.width - 2.0f * g.inset()
                                  : 34.0f + (val.empty() ? 0.0f : text_width(val, 12.0f) + 6.0f);
      const RectF r{x, bottom - h + (g.collapsed ? static_cast<float>(i) * 34.0f : 0.0f), w,
                    32.0f};
      if (!g.collapsed && r.x + r.width > g.x + g.width - g.inset()) break;
      column_button(r, it.hit_id, tray_name(it), it.active);
      const float ix = g.collapsed ? r.x + (r.width - 20.0f) * 0.5f : r.x + 7.0f;
      icon_named(RectF{ix, r.y + 6.0f, 20.0f, 20.0f}, it.icon, it.label,
                 it.active ? st.accent : st.muted_fg, it.active);
      if (!val.empty()) text(r.x + 31.0f, r.y + 16.0f, val, 12.0f, st.muted_fg);
      if (!g.collapsed) x += w + 2.0f;
    }
    return bottom - h - 4.0f;
  }

  // ---- Topmost Global Search & Launcher Overlay (Ctrl+K) ------------------

  /// Names sliding out beside the icons of the collapsed panel. Icons and
  /// numbers stay where they are, so nothing moves under the pointer.
  void peek_panel(float W, float H) {
    const RailLayout g = rail_layout_of(m, W, H);
    const bool left = m.on_left();
    const RectF box{left ? g.width : W - RailLayout::kPeekW, g.top,
                    RailLayout::kPeekW - g.width, H - g.top};
    const Radii rad{m.column ? 0.0f : 10.0f, 0.0f, 0.0f, 0.0f};
    c.draw_box_shadow(
        BoxShadow{box, rad, left ? 6.0f : -6.0f, 0, 24, 0, Color{0, 0, 0, 90}, false});
    surface(box, rad, GlassTint::Pop, st.shell_bg);

    auto label = [&](float y, float h, const std::string &id, const std::string &name,
                     Color col, bool strong, bool lit = false) {
      const RectF r{box.x, y, box.width, h};
      const float a = is_down(id) ? 0.16f
                      : lit       ? 0.09f
                                  : (is_hover(id) ? 0.06f : 0.0f);
      if (a > 0.0f) c.fill_rect(r, {}, with_alpha(st.fg, a));
      const int weight = strong ? 500 : 400;
      const std::string t = fit(name, 12.5f, r.width - 16.0f, weight);
      text(left ? r.x + 8.0f : r.x + r.width - text_width(t, 12.5f, weight) - 4.0f,
           y + h * 0.5f, t, 12.5f, col, weight);
      add_hit(r, id, name);
    };
    for (std::size_t i = 0; i < m.boards.size(); ++i) {
      const auto &b = m.boards[i];
      if (g.is_hidden(i)) continue;
      label(g.board_rect(i).y, RailLayout::kBoardH, "board-" + b.id, b.name,
            b.active || (!m.column && b.window_count > 0) ? st.fg : st.muted_fg,
            b.active);
    }
    const auto rows = rail_rows(m);
    const std::size_t cap = g.row_capacity();
    const std::size_t shown = rows.size() > cap ? cap - 1 : rows.size();
    for (std::size_t i = 0; i < shown; ++i) {
      const RowInfo o = row_info(rows[i]);
      const RectF r = g.row_rect(i);
      label(r.y, r.height, o.id, o.name, o.dim ? st.muted_fg : st.fg, o.focused,
            o.focused);
    }
    float sy = g.system_top();
    if (m.column) {
      const RectF lr = g.launcher_rect();
      label(lr.y, lr.height, "btn-apps-menu", "Open anything", st.muted_fg, false);
      label(sy, g.bar, "btn-toggle-rail", "Keep names open", st.muted_fg, false);
      sy += g.bar;
    }
    label(sy, g.bar, "qs-focus", "Focus", st.muted_fg, false);
    label(sy + g.bar, g.bar, "qs-night-light", "Night Light", st.muted_fg, false);

    constexpr float kNotifH = 44.0f;
    const std::size_t used_rows = rows.size() > cap ? cap : shown;
    const float used = m.column ? g.spaces_bottom() : g.row_rect(used_rows).y;
    float bottom = g.system_top() - 8.0f;

    // App-published items stand where tray() has put their icons.
    if (const std::size_t n = m.column ? std::min(m.tray_items.size(), kMaxTray) : 0; n > 0) {
      const float y = g.system_top() - 4.0f - static_cast<float>(n) * 34.0f;
      if (y >= used) {
        for (std::size_t i = 0; i < n; ++i) {
          const auto &it = m.tray_items[i];
          label(y + static_cast<float>(i) * 34.0f, 32.0f, it.hit_id, tray_name(it),
                it.active ? st.fg : st.muted_fg, false);
        }
        bottom = y - 4.0f;
      }
    }

    // The latest notifications, if the list leaves room for them.
    const float room = bottom - used;
    const std::size_t n = std::min({m.notifications.size(), std::size_t{3},
                                    static_cast<std::size_t>(std::max(0.0f, room / kNotifH))});
    for (std::size_t i = 0; i < n; ++i) {
      notification(RectF{box.x + 12.0f,
                         bottom - static_cast<float>(n - i) * kNotifH,
                         box.width - 12.0f, kNotifH},
                   m.notifications[i]);
    }
  }

  /// Workspace numbers repainted above a window that is dragged over them.
  void window_drop_boards(float W, float H) {
    const RailLayout g = rail_layout_of(m, W, H, docked_widgets());
    if (m.column) {
      if (drop_board) {
        const RectF r = g.board_rect(*drop_board);
        c.fill_rect(RectF{r.x + g.inset(), r.y, r.width - 2.0f * g.inset(), r.height},
                    Radii{7, 7, 7, 7}, with_alpha(st.accent, 0.32f));
      }
      return;
    }
    surface(RectF{g.x, g.top, g.width, g.list_top() - g.top}, {}, GlassTint::Shell,
            st.shell_bg);
    int number = 0;
    for (std::size_t i = 0; i < m.boards.size(); ++i) {
      if (!m.boards[i].locked) ++number;
      board_button(g, i, number);
    }
  }

  void item_menu(float W, float H, float x, float y,
                 const std::vector<std::pair<std::string, std::string>> &items) {
    float w = 110.0f;
    for (const auto &[id, label] : items) {
      w = std::max(w, text_width(label, 12.5f) + 32.0f);
    }
    const float h = static_cast<float>(items.size()) * 32.0f + 10.0f;
    const RectF box{std::clamp(m.on_left() ? x : x - w, 4.0f, std::max(4.0f, W - w - 4.0f)),
                    std::clamp(y, 4.0f, std::max(4.0f, H - h - 4.0f)), w, h};
    const Radii rad{8, 8, 8, 8};
    add_hit(RectF{0.0f, 0.0f, W, H}, "menu-scrim", "Close menu");
    c.draw_box_shadow(BoxShadow{box, rad, 0, 8, 24, 0, Color{0, 0, 0, 110}, false});
    surface(box, rad, GlassTint::Pop, st.card_bg);
    if (!glassy()) c.draw_borders(box, uniform_border(1.0f, st.border, rad));
    float iy = box.y + 5.0f;
    for (const auto &[id, label] : items) {
      const RectF r{box.x + 5.0f, iy, box.width - 10.0f, 32.0f};
      if (is_hover(id)) c.fill_rect(r, Radii{5, 5, 5, 5}, with_alpha(st.fg, 0.09f));
      text(r.x + 10.0f, r.y + 16.0f, label, 12.5f, st.fg);
      add_hit(r, id, label);
      iy += 32.0f;
    }
  }

  /// The launcher: a grid of programs, or a plain list once a query is typed.
  void search_overlay(float W, float H) {
    const RectF full{0.0f, 0.0f, W, H};
    c.fill_rect(full, {}, Color{0, 0, 0, 56});
    add_hit(full, "search-scrim", "Close");

    const bool grid = m.search_query.empty();
    const std::size_t n = m.search_results.size();
    constexpr float kHead = 52.0f;
    constexpr float kCellH = 92.0f;
    constexpr float kRowH = 36.0f;
    const float mw = std::min(560.0f, std::max(300.0f, W - 40.0f));
    const float body =
        n == 0 ? 56.0f
               : (grid ? static_cast<float>((n + kLauncherColumns - 1) / kLauncherColumns) * kCellH
                       : static_cast<float>(n) * kRowH);
    const RectF box{(W - mw) * 0.5f, std::max(m.top_height + 12.0f, H * 0.14f), mw,
                    kHead + body + 20.0f};
    const Radii rad{10.0f, 10.0f, 10.0f, 10.0f};
    c.draw_box_shadow(BoxShadow{box, rad, 0, 14, 38, 0, Color{0, 0, 0, 120}, false});
    surface(box, rad, GlassTint::Pop, st.shell_bg);
    if (!glassy()) c.draw_borders(box, uniform_border(1.0f, st.border, rad));
    add_hit(box, "search-modal-card", "Launcher");

    const float icy = box.y + 26.0f;
    icon_search(box.x + 24.0f, icy, st.muted_fg);
    text(box.x + 44.0f, icy,
         grid ? std::string("Search apps and actions") : (m.search_query + "|"), 14.0f,
         grid ? st.muted_fg : st.fg, 400, box.width - 64.0f);
    c.fill_rect(RectF{box.x + 16.0f, box.y + kHead - 1.0f, box.width - 32.0f, 1.0f},
                {}, st.border);

    const float top = box.y + kHead + 10.0f;
    if (n == 0) {
      text_centered(RectF{box.x, top, box.width, 40.0f}, "Nothing found", 12.5f,
                    st.muted_fg);
      return;
    }
    const float cw = (box.width - 20.0f) / static_cast<float>(kLauncherColumns);
    for (std::size_t i = 0; i < n; ++i) {
      const auto &res = m.search_results[i];
      const bool sel = i == m.search_selected;
      const std::string id = "search-hit-" + std::to_string(i);
      const RectF r =
          grid ? RectF{box.x + 10.0f + static_cast<float>(i % kLauncherColumns) * cw,
                       top + static_cast<float>(i / kLauncherColumns) * kCellH, cw,
                       kCellH - 4.0f}
               : RectF{box.x + 10.0f, top + static_cast<float>(i) * kRowH,
                       box.width - 20.0f, kRowH - 2.0f};
      if (sel || is_hover(id)) {
        c.fill_rect(r, Radii{6, 6, 6, 6}, with_alpha(st.fg, sel ? 0.09f : 0.05f));
      }
      const float isz = grid ? 34.0f : 18.0f;
      const RectF ir = grid ? RectF{r.x + (r.width - isz) * 0.5f, r.y + 12.0f, isz, isz}
                            : RectF{r.x + 12.0f, r.y + (r.height - isz) * 0.5f, isz, isz};
      if (const ImageId ic = load_app_icon(res.app_id, static_cast<std::uint32_t>(isz));
          ic != 0) {
        c.draw_image(ic, ir, Radii{3, 3, 3, 3}, 1.0f);
      } else if (res.id == "cmd:apps") {
        icon_apps_grid(ir.x + (isz - 11.0f) * 0.5f, ir.y + isz * 0.5f, st.fg);
      } else if (grid || !res.app_id.empty()) {
        icon_named(ir, "", res.title, st.fg, false);
      }
      if (grid) {
        text_centered(RectF{r.x + 2.0f, r.y + 52.0f, r.width - 4.0f, 20.0f}, res.title,
                      12.0f, st.fg);
        if (res.running) {
          c.fill_rect(RectF{r.x + r.width * 0.5f - 2.0f, r.y + 77.0f, 4.0f, 4.0f},
                      Radii{2, 2, 2, 2}, st.accent);
        }
      } else {
        const float cy = r.y + r.height * 0.5f;
        const float sw = std::min(text_width(res.subtitle, 11.0f), r.width * 0.45f);
        text(r.x + 42.0f, cy, res.title, 12.5f, st.fg, 400, r.width - sw - 66.0f);
        text(r.x + r.width - sw - 12.0f, cy, res.subtitle, 11.0f, st.muted_fg, 400,
             sw + 1.0f);
      }
      add_hit(r, id, res.title + (res.running ? " (Running)" : ""), sel);
    }
  }
};

// ---------------------------------------------------------------------------

ShellSurfaceContent::ShellSurfaceContent(FontEngine &fonts,
                                         ResourceStore *shared_resources)
    : m_Fonts(fonts), m_SharedResources(shared_resources) {
  m_Snapshot = std::make_shared<objects::PresentationSnapshot>();
}

ShellSurfaceContent::~ShellSurfaceContent() {
  for (const auto &[_, fid] : m_FontCache) {
    m_Fonts.release_font(fid);
  }
}

void ShellSurfaceContent::set_model(std::shared_ptr<const ShellModel> model) {
  std::lock_guard lock(m_ModelMutex);
  m_Model = std::move(model);
}

void ShellSurfaceContent::set_viewport(std::uint32_t w, std::uint32_t h, float) {
  m_W = static_cast<float>(w);
  m_H = static_cast<float>(h);
}

bool ShellSurfaceContent::has_modal_overlay() const {
  std::lock_guard lock(m_ModelMutex);
  return m_Model && m_Model->search_open;
}

bool ShellSurfaceContent::overlay_captures(float x, float y) const {
  std::lock_guard lock(m_ModelMutex);
  if (!m_Model) return false;
  if (m_Model->search_open || m_Menu.has_value()) return true;
  // The strip itself is never covered by windows; only the names are ours.
  return m_Peek && m_Model->rail_collapsed &&
         m_Model->over_panel(x, y, m_W, RailLayout::kPeekW) &&
         !m_Model->over_panel(x, y, m_W);
}

std::optional<std::size_t>
ShellSurfaceContent::window_drag_over(float x, float y, bool dragging) {
  std::shared_ptr<const ShellModel> model;
  {
    std::lock_guard lock(m_ModelMutex);
    model = m_Model;
  }
  std::optional<std::size_t> over;
  const bool on_rail = model && model->over_panel(x, y, m_W);
  if (on_rail) {
    const auto docked = static_cast<std::size_t>(
        std::count_if(model->rail.begin(), model->rail.end(), [](const RailCard &rc) {
          return rc.kind == RailCardKind::Morphed;
        }));
    const RailLayout g = rail_layout_of(*model, m_W, m_H, docked);
    for (std::size_t i = 0; i < model->boards.size(); ++i) {
      const RectF r = g.board_rect(i);
      // In the column a window let go over its own workspace snaps to the edge.
      if (model->column && model->boards[i].active) continue;
      if (!model->boards[i].locked && x >= r.x && x < r.x + r.width && y >= r.y &&
          y < r.y + r.height) {
        over = i;
      }
    }
  }
  m_WindowDrag = dragging && on_rail;
  m_DropBoard = dragging ? over : std::nullopt;
  return over;
}

void ShellSurfaceContent::track_rail_hover(bool inside) {
  if (inside != m_RailHover) {
    m_RailHover = inside;
    m_RailHoverChanged = std::chrono::steady_clock::now();
  }
}

void ShellSurfaceContent::update_peek(bool rail_collapsed) {
  if (!rail_collapsed) {
    m_Peek = false;
    return;
  }
  const auto since = std::chrono::steady_clock::now() - m_RailHoverChanged;
  if (m_RailHover && !m_Peek) {
    m_Peek = m_Pressed.empty() && since >= m_PeekDelay;
    m_PeekSince = std::chrono::steady_clock::now();
  } else if (!m_RailHover && m_Peek) {
    m_Peek = since < std::min(m_PeekDelay, std::chrono::milliseconds{250});
  }
}

void ShellSurfaceContent::open_item_menu(const std::string &row_id, float x, float y) {
  std::shared_ptr<const ShellModel> model;
  {
    std::lock_guard lock(m_ModelMutex);
    model = m_Model;
  }
  if (!model) return;
  ItemMenu menu{x, y, {}, model->search_open};
  const auto pin_item = [&](const std::string &app_id) {
    const bool pinned = std::any_of(
        model->launchers.begin(), model->launchers.end(),
        [&](const auto &l) { return l.uri.empty() && l.app_id == app_id; });
    menu.items.emplace_back((pinned ? "unpin-" : "pin-app-") + app_id,
                            pinned ? "Unpin" : "Pin");
  };
  if (row_id.starts_with("search-hit-")) { // a tile of the launcher
    for (std::size_t i = 0; model->column && i < model->search_results.size(); ++i) {
      const auto &res = model->search_results[i];
      if (row_id.substr(11) != std::to_string(i)) continue;
      if (res.id.starts_with("pin:")) {
        menu.items.emplace_back("unpin-pin-" + res.id.substr(4), "Unpin");
      } else if (res.id.starts_with("app:")) {
        pin_item(res.app_id);
      }
    }
  } else if (row_id.starts_with("launch-")) {
    menu.items.emplace_back("unpin-" + row_id.substr(7), "Unpin");
  } else if (row_id.starts_with("dock-win-")) {
    const std::string sid = row_id.substr(9);
    for (const auto &d : model->dock) {
      if (std::to_string(d.surface_id) != sid) continue;
      if (!d.app_id.empty()) pin_item(d.app_id);
      menu.items.emplace_back("close-win-" + sid, "Close");
      break;
    }
  }
  if (!menu.items.empty()) m_Menu = std::move(menu);
}

std::vector<ShellHitInfo> ShellSurfaceContent::hits() const {
  return m_Hits;
}

std::shared_ptr<const objects::PresentationSnapshot>
ShellSurfaceContent::presentation_snapshot() {
  return m_Snapshot;
}

void ShellSurfaceContent::paint(ICanvas2D &canvas, RectF dst, Radii) {
  std::shared_ptr<const ShellModel> model;
  {
    std::lock_guard lock(m_ModelMutex);
    model = m_Model;
  }
  if (!model || dst.empty()) return;

  m_W = dst.width;
  m_H = dst.height;
  m_BaseHits.clear();
  auto snap = std::make_shared<objects::PresentationSnapshot>();
  snap->generation = ++m_SnapGen;

  const ShellModel &m = *model;
  if (!m.rail_collapsed) m_OpenWidth = m.rail_width;
  const float shut_w = m.rail_collapsed ? m.rail_width : m.top_height;
  float rail_w = m.rail_width;
  if (m_PanelWidth && m_OpenWidth > shut_w) {
    rail_w = std::clamp(*m_PanelWidth, shut_w, m_OpenWidth);
    if (std::abs(rail_w - m.rail_width) < 0.5f) rail_w = m.rail_width;
  }
  const bool sliding = rail_w != m.rail_width;
  Painter p{canvas, m_Fonts, m_SharedResources, m, m.style, m_BaseHits,
            snap.get(), m_Hover, m_Pressed, m_FontCache, std::nullopt};

  canvas.save();
  canvas.clip_rect(dst);
  canvas.concat_transform(Transform2D{1, 0, 0, 1, dst.x, dst.y});

  // 1) Wallpaper. A glass theme has it under everything; otherwise it fills
  //    the stage. It is laid out for the closed panel, so it stands still (and
  //    is not scaled anew) while the panel moves.
  const bool glassy = m.style.glass && m_SharedResources != nullptr;
  const RectF full{0, 0, m_W, m_H};
  const float top = m.panel_top();
  const float left_shut = m.on_left() ? shut_w : 0.0f;
  const RectF area = glassy ? full : RectF{left_shut, top, m_W - shut_w, m_H - top};
  std::shared_ptr<const ImageBitmap> wallpaper;
  RectF img_dst = area;
  if (!m.wallpaper_uri.empty() && m_SharedResources != nullptr) {
    if (const ImageId id = m_SharedResources->resolve_image(m.wallpaper_uri); id != 0) {
      wallpaper = m_SharedResources->acquire_bitmap(
          id, static_cast<std::uint32_t>(std::max(1.0f, std::round(area.width))),
          static_cast<std::uint32_t>(std::max(1.0f, std::round(area.height))));
    }
    if (wallpaper != nullptr && !wallpaper->valid()) wallpaper.reset();
    if (wallpaper != nullptr && m.wallpaper_fit != "stretch") {
      const float iw = static_cast<float>(wallpaper->width);
      const float ih = static_cast<float>(wallpaper->height);
      const float kx = area.width / iw, ky = area.height / ih;
      const float scale = m.wallpaper_fit == "contain" ? std::min(kx, ky) : std::max(kx, ky);
      img_dst = RectF{area.x + (area.width - iw * scale) * 0.5f,
                      area.y + (area.height - ih * scale) * 0.5f, iw * scale, ih * scale};
    }
  }
  if (m_SharedResources != nullptr) {
    m_SharedResources->glass().prepare(m.style, m_W, m_H, wallpaper.get(),
                                       wallpaper != nullptr ? wallpaper->id : 0, img_dst);
    m_SharedResources->glass().upload(canvas);
  }
  auto paint_wallpaper = [&] {
    const ImageId cid = wallpaper->id | kSharedImageBit;
    canvas.upload_image(cid, *wallpaper);
    canvas.draw_image(cid, img_dst, Radii{}, 1.0f);
  };

  // 2) The stage, and the column beside it or the `┐` of bar and panel around it
  const RectF stage{m.on_left() ? rail_w : 0.0f, top, m_W - rail_w, m_H - top};
  const RectF rail_r{m.on_left() ? 0.0f : m_W - rail_w, top, rail_w, m_H - top};
  const float R = glassy || m.column ? 0.0f : m.style.inner_radius;
  const Radii stage_r{0, R, 0, 0};
  if (glassy) {
    canvas.fill_rect(full, {}, m.style.canvas_bg);
    if (wallpaper != nullptr) paint_wallpaper();
    else m_SharedResources->glass().paint_gradient(canvas);
    if (!m.column) {
      p.surface(RectF{0, 0, m_W, m.top_height}, {}, GlassTint::Shell, m.style.shell_bg);
    }
    p.surface(rail_r, {}, GlassTint::Shell, m.style.shell_bg);
  } else {
    canvas.fill_rect(full, {}, m.style.shell_bg);
    canvas.fill_rect(stage, stage_r, m.style.canvas_bg);
    if (wallpaper != nullptr) {
      canvas.save();
      canvas.clip_rect(stage, stage_r);
      paint_wallpaper();
      canvas.restore();
      if (R > 0.0f) {
        const float cr = std::min({R, stage.width * 0.5f, stage.height * 0.5f});
        canvas.fill_inverted_corner(RectF{stage.x + stage.width - cr, stage.y, cr, cr},
                                    Corner::TopRight, m.style.shell_bg);
      }
    }
  }

  {
    objects::PresentationHitEntry de;
    de.element_id = "stage-wallpaper";
    de.bounds = objects::BoxF{stage.x, stage.y, stage.width, stage.height};
    de.accepted_drop_types = {"image/png", "image/jpeg", "image/svg+xml",
                              "giraffa/fs.file", "giraffa/rail-widget"};
    if (!m.column) { // drag a pinned program off the panel to unpin it
      de.accepted_drop_types.insert(de.accepted_drop_types.end(),
                                    {"giraffa/dock-pin", "giraffa/window"});
    }
    snap->entries.push_back(std::move(de));
  }

  canvas.save();
  canvas.clip_rect(stage);
  if (!glassy && !m.column) {
    const RectF sr{stage.x - 1.0f, stage.y, stage.width + 1.0f,
                   stage.height + 1.0f};
    canvas.draw_borders(sr, uniform_border(1.0f, m.style.border, stage_r));
  }
  canvas.restore();

  canvas.save();
  canvas.clip_rect(stage, stage_r);
  p.stage_body(stage);
  canvas.restore();

  if (!m.column) p.top_bar(m_W);
  if (!sliding) {
    p.panel(rail_r);
  } else {
    const float open = (rail_w - shut_w) / (m_OpenWidth - shut_w);
    ShellModel old = m;
    old.rail_collapsed = !m.rail_collapsed;
    old.rail_width = old.rail_collapsed ? shut_w : m_OpenWidth;
    std::vector<Hit> unused;
    Painter fading{canvas, m_Fonts, m_SharedResources, old, old.style, unused,
                   nullptr, m_Hover, m_Pressed, m_FontCache, std::nullopt};
    auto layer = [&](Painter &painter, const ShellModel &look) {
      const float alpha = look.rail_collapsed ? 1.0f - open : open;
      canvas.push_layer(rail_r, alpha);
      painter.panel(RectF{rail_r.x, rail_r.y, look.rail_width, rail_r.height});
      canvas.pop_layer();
    };
    layer(fading, old);
    layer(p, m);
    p.active_tooltip.reset();
  }
  m_Tooltip = std::move(p.active_tooltip); // painted above the windows
  update_peek(m.rail_collapsed);
  if (m.rail_collapsed && m_Tooltip &&
      m.over_panel(m_Tooltip->first.x, m_Tooltip->first.y, m_W)) {
    m_Tooltip.reset(); // the panel answers with names instead (peek_panel)
  }

  canvas.restore();
  m_Hits = m_BaseHits;
  for (const auto &oh : m_OverlayHits) {
    m_Hits.push_back(oh);
  }
  m_Snapshot = std::move(snap);
}

void ShellSurfaceContent::paint_topmost_overlay(ICanvas2D &canvas) {
  std::shared_ptr<const ShellModel> model;
  {
    std::lock_guard lock(m_ModelMutex);
    model = m_Model;
  }
  m_OverlayHits.clear();
  if (!model || m_W <= 0.0f || m_H <= 0.0f) {
    m_Hits = m_BaseHits;
    return;
  }

  const ShellModel &m = *model;

  // GPU post-processing: Kelvin Night Light warmth + perceptual linear brightness.
  PostProcessParams pp;
  pp.warmth = m.quick.night_light ? 0.85f : 0.0f;
  pp.brightness = std::clamp(
      static_cast<float>(m.quick.brightness_percent) / 100.0f, 0.15f, 1.0f);
  if (!pp.is_identity()) {
    canvas.set_post_process(pp);
  }

  if (m_Menu.has_value() && m_Menu->on_launcher != m.search_open) {
    m_Menu.reset();
  }

  if (m_WindowDrag) {
    std::vector<Hit> unused;
    Painter p{canvas, m_Fonts, m_SharedResources, m, m.style, unused,
              nullptr, m_Hover, m_Pressed, m_FontCache, std::nullopt, m_DropBoard};
    p.window_drop_boards(m_W, m_H);
  } else if (m_Peek && m.rail_collapsed && !m.search_open) {
    Painter p{canvas, m_Fonts, m_SharedResources, m, m.style, m_OverlayHits,
              nullptr, m_Hover, m_Pressed, m_FontCache, std::nullopt};
    const std::chrono::duration<float> shown =
        std::chrono::steady_clock::now() - m_PeekSince;
    const float peek_alpha = std::clamp(shown.count() / 0.12f, 0.0f, 1.0f);
    if (peek_alpha < 0.999f) {
      canvas.push_layer(RectF{}, peek_alpha);
      p.peek_panel(m_W, m_H);
      canvas.pop_layer();
    } else {
      p.peek_panel(m_W, m_H);
    }
  }
  if (m_Tooltip.has_value() && !m.search_open) {
    std::vector<Hit> unused;
    Painter p{canvas, m_Fonts, m_SharedResources, m, m.style, unused,
              nullptr, m_Hover, m_Pressed, m_FontCache, m_Tooltip};
    p.paint_pending_tooltip(m_W);
  }

  if (m.search_open) {
    Painter p{canvas, m_Fonts, m_SharedResources, m, m.style, m_OverlayHits,
              nullptr, m_Hover, m_Pressed, m_FontCache, std::nullopt};
    p.search_overlay(m_W, m_H);
  }

  if (m_Menu.has_value()) {
    Painter p{canvas, m_Fonts, m_SharedResources, m, m.style, m_OverlayHits,
              nullptr, m_Hover, m_Pressed, m_FontCache, std::nullopt};
    p.item_menu(m_W, m_H, m_Menu->x, m_Menu->y, m_Menu->items);
  }

  m_Hits = m_BaseHits;
  for (const auto &oh : m_OverlayHits) {
    m_Hits.push_back(oh);
  }
}

const ShellSurfaceContent::Hit *
ShellSurfaceContent::hit_at(float x, float y) const {
  for (auto it = m_Hits.rbegin(); it != m_Hits.rend(); ++it) {
    const auto &r = it->rect;
    if (x >= r.x && y >= r.y && x < r.x + r.width && y < r.y + r.height)
      return &*it;
  }
  return nullptr;
}

std::vector<SemanticUiEvent>
ShellSurfaceContent::on_pointer_move(float x, float y, std::uint32_t mods) {
  std::vector<SemanticUiEvent> out;
  const Hit *h = hit_at(x, y);
  m_Hover = h ? h->id : std::string{};
  {
    std::lock_guard lock(m_ModelMutex);
    const float w = m_Peek ? RailLayout::kPeekW : (m_Model ? m_Model->rail_width : 0.0f);
    track_rail_hover(m_Model && m_Model->rail_collapsed &&
                     m_Model->over_panel(x, y, m_W, w));
  }

  // Live slider dragging (brightness)
  if (m_Pressed == "slider-brightness") {
    for (auto it = m_Hits.rbegin(); it != m_Hits.rend(); ++it) {
      if (it->id == m_Pressed) {
        const int pct = compute_slider_pct(*it, x, true);
        if (pct != m_LastSliderPct) {
          m_LastSliderPct = pct;
          SemanticUiEvent ev;
          ev.kind = protocol::UiEventKind::Click;
          ev.target_id = std::string("set-brightness-") +
                         std::to_string(pct);
          ev.local_x = x;
          ev.local_y = y;
          ev.modifiers = mods;
          out.push_back(std::move(ev));
        }
        break;
      }
    }
  }
  return out;
}

std::vector<SemanticUiEvent>
ShellSurfaceContent::on_pointer_button(std::uint32_t button, bool pressed_btn,
                                       float x, float y, std::uint32_t mods) {
  std::vector<SemanticUiEvent> out;
  const bool is_left =
      (button == static_cast<std::uint32_t>(input::MouseButton::Left));
  const bool is_right =
      (button == static_cast<std::uint32_t>(input::MouseButton::Right));
  const bool is_middle =
      (button == static_cast<std::uint32_t>(input::MouseButton::Middle));
  if (!is_left && !is_right && !is_middle) return out;
  const Hit *h = hit_at(x, y);
  auto emit = [&](std::string id) {
    SemanticUiEvent ev;
    ev.kind = protocol::UiEventKind::Click;
    ev.target_id = std::move(id);
    ev.local_x = x;
    ev.local_y = y;
    ev.modifiers = mods;
    out.push_back(std::move(ev));
  };
  if (m_Menu.has_value()) {
    if (pressed_btn) {
      if (is_left) {
        const bool on_item =
            h != nullptr &&
            std::any_of(m_Menu->items.begin(), m_Menu->items.end(),
                        [&](const auto &it) { return it.first == h->id; });
        if (on_item) emit(h->id);
      }
      m_Menu.reset();
    }
    m_Pressed.clear();
    return out;
  }
  if (is_right) {
    if (!pressed_btn && h &&
        (h->id.starts_with("launch-") || h->id.starts_with("dock-win-") ||
         h->id.starts_with("search-hit-"))) {
      open_item_menu(h->id, x, y);
    }
    return out;
  }
  if (is_middle) {
    if (!pressed_btn && h && h->id.starts_with("dock-win-")) {
      emit("close-win-" + h->id.substr(9));
    }
    return out;
  }
  if (pressed_btn) {
    m_Pressed = h ? h->id : std::string{};
    m_LastSliderPct = -1;
    if (h && h->id == "slider-brightness") {
      const int pct = compute_slider_pct(*h, x, true);
      m_LastSliderPct = pct;
      SemanticUiEvent ev;
      ev.kind = protocol::UiEventKind::Click;
      ev.target_id = "set-brightness-" + std::to_string(pct);
      ev.local_x = x;
      ev.local_y = y;
      ev.modifiers = mods;
      out.push_back(std::move(ev));
    }
  } else {
    if (h && !m_Pressed.empty() && h->id == m_Pressed &&
        h->id != "slider-brightness" &&
        h->id != "search-modal-card") {
      SemanticUiEvent ev;
      ev.kind = protocol::UiEventKind::Click;
      ev.target_id = h->id;
      ev.local_x = x;
      ev.local_y = y;
      ev.modifiers = mods;
      out.push_back(std::move(ev));
    }
    m_Pressed.clear();
    m_LastSliderPct = -1;
  }
  return out;
}

std::vector<SemanticUiEvent> ShellSurfaceContent::on_pointer_leave() {
  m_Hover.clear();
  track_rail_hover(false);
  m_Pressed.clear();
  m_LastSliderPct = -1;
  return {};
}

} // namespace giraffa::raster
