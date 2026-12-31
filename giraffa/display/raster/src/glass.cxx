#include <giraffa/raster/glass.hxx>

#include <giraffa/raster/image_decoder.hxx>
#include <giraffa/raster/shell_surface.hxx>

#include <algorithm>
#include <cmath>

namespace giraffa::raster {

namespace {

constexpr ImageId kGradientId = (ImageId{1} << 62) | 1;
constexpr ImageId pane_id(GlassTint t) noexcept {
  return (ImageId{1} << 62) | (2 + static_cast<ImageId>(t));
}
constexpr std::uint32_t kWidth = 160; // of the blurred copy
constexpr int kBlurRadius = 3;        // per pass, in its pixels
constexpr float kMinContrast = 4.8f;

bool same(Color a, Color b) noexcept {
  return a.r == b.r && a.g == b.g && a.b == b.b && a.a == b.a;
}

std::uint8_t lerp8(std::uint8_t a, std::uint8_t b, float t) noexcept {
  return static_cast<std::uint8_t>(
      std::lround(a + (static_cast<float>(b) - a) * std::clamp(t, 0.0f, 1.0f)));
}

Color over(Color base, Color top, float a) noexcept {
  return {lerp8(base.r, top.r, a), lerp8(base.g, top.g, a), lerp8(base.b, top.b, a), 255};
}

float luminance(Color c) noexcept {
  auto lin = [](std::uint8_t v) {
    const float s = v / 255.0f;
    return s <= 0.04045f ? s / 12.92f : std::pow((s + 0.055f) / 1.055f, 2.4f);
  };
  return 0.2126f * lin(c.r) + 0.7152f * lin(c.g) + 0.0722f * lin(c.b);
}

ImageBitmap blank(std::uint32_t w, std::uint32_t h) {
  ImageBitmap b;
  b.width = w;
  b.height = h;
  b.rgba.assign(static_cast<std::size_t>(w) * h * 4U, 255);
  return b;
}

Color pixel(const ImageBitmap &b, std::uint32_t x, std::uint32_t y) noexcept {
  const std::uint8_t *p = &b.rgba[(static_cast<std::size_t>(y) * b.width + x) * 4U];
  return {p[0], p[1], p[2], p[3]};
}

void set_pixel(ImageBitmap &b, std::uint32_t x, std::uint32_t y, Color c) noexcept {
  std::uint8_t *p = &b.rgba[(static_cast<std::size_t>(y) * b.width + x) * 4U];
  p[0] = c.r;
  p[1] = c.g;
  p[2] = c.b;
  p[3] = 255;
}

/// Three soft spots over a plain colour.
ImageBitmap make_gradient(const std::array<Color, 4> &wall, std::uint32_t w,
                          std::uint32_t h) {
  struct Spot {
    float x, y, rx, ry;
    Color c;
  };
  const Spot spots[] = {{0.55f, 0.45f, 0.375f, 0.45f, wall[3]},
                        {0.12f, 1.00f, 0.504f, 0.576f, wall[1]},
                        {0.88f, 0.12f, 0.42f, 0.49f, wall[2]}};
  ImageBitmap out = blank(w, h);
  for (std::uint32_t y = 0; y < h; ++y) {
    for (std::uint32_t x = 0; x < w; ++x) {
      const float u = (static_cast<float>(x) + 0.5f) / static_cast<float>(w);
      const float v = (static_cast<float>(y) + 0.5f) / static_cast<float>(h);
      Color c = wall[0];
      for (const Spot &s : spots) {
        c = over(c, s.c, 1.0f - std::hypot((u - s.x) / s.rx, (v - s.y) / s.ry));
      }
      set_pixel(out, x, y, c);
    }
  }
  return out;
}

/// The screen as the wallpaper fills it, shrunk to w x h.
ImageBitmap shrink(const ImageBitmap &src, RectF rect, Color base, float sw, float sh,
                   std::uint32_t w, std::uint32_t h) {
  const float kx = static_cast<float>(w) / sw, ky = static_cast<float>(h) / sh;
  ImageBitmap small;
  const auto tw = static_cast<std::uint32_t>(std::max(1.0f, std::round(rect.width * kx)));
  const auto th = static_cast<std::uint32_t>(std::max(1.0f, std::round(rect.height * ky)));
  const ImageBitmap *from =
      downscale_rgba(src, std::min(tw, src.width), std::min(th, src.height), small) ? &small
                                                                                   : &src;
  ImageBitmap out = blank(w, h);
  for (std::uint32_t y = 0; y < h; ++y) {
    for (std::uint32_t x = 0; x < w; ++x) {
      const float u = ((static_cast<float>(x) + 0.5f) / kx - rect.x) / rect.width;
      const float v = ((static_cast<float>(y) + 0.5f) / ky - rect.y) / rect.height;
      Color c = base;
      if (u >= 0.0f && u < 1.0f && v >= 0.0f && v < 1.0f) {
        const Color p = pixel(
            *from,
            std::min(from->width - 1, static_cast<std::uint32_t>(u * static_cast<float>(from->width))),
            std::min(from->height - 1,
                     static_cast<std::uint32_t>(v * static_cast<float>(from->height))));
        c = over(base, p, p.a / 255.0f);
      }
      set_pixel(out, x, y, c);
    }
  }
  return out;
}

void blur_lines(ImageBitmap &b, bool horizontal) {
  const ImageBitmap src = b;
  const int n = static_cast<int>(horizontal ? b.width : b.height);
  const int lines = static_cast<int>(horizontal ? b.height : b.width);
  for (int l = 0; l < lines; ++l) {
    for (int i = 0; i < n; ++i) {
      int r = 0, g = 0, bl = 0;
      for (int d = -kBlurRadius; d <= kBlurRadius; ++d) {
        const auto k = static_cast<std::uint32_t>(std::clamp(i + d, 0, n - 1));
        const auto o = static_cast<std::uint32_t>(l);
        const Color c = horizontal ? pixel(src, k, o) : pixel(src, o, k);
        r += c.r;
        g += c.g;
        bl += c.b;
      }
      constexpr int cnt = 2 * kBlurRadius + 1;
      const Color c{static_cast<std::uint8_t>(r / cnt), static_cast<std::uint8_t>(g / cnt),
                    static_cast<std::uint8_t>(bl / cnt), 255};
      const auto k = static_cast<std::uint32_t>(i), o = static_cast<std::uint32_t>(l);
      if (horizontal) set_pixel(b, k, o, c);
      else set_pixel(b, o, k, c);
    }
  }
}

/// `tint` with its opacity raised until `inks` read well on all of `back`.
Color readable(Color tint, const ImageBitmap &back, std::array<Color, 2> inks) {
  Color darkest = pixel(back, 0, 0), brightest = darkest;
  float lo = luminance(darkest), hi = lo;
  for (std::uint32_t y = 0; y < back.height; ++y) {
    for (std::uint32_t x = 0; x < back.width; ++x) {
      const Color c = pixel(back, x, y);
      const float l = luminance(c);
      if (l < lo) lo = l, darkest = c;
      if (l > hi) hi = l, brightest = c;
    }
  }
  int a = tint.a;
  for (; a < 255; a += 3) {
    bool ok = true;
    for (const Color back_px : {darkest, brightest}) {
      const Color bg = over(back_px, tint, static_cast<float>(std::min(a, 255)) / 255.0f);
      for (const Color ink : inks) ok = ok && contrast_ratio(ink, bg) >= kMinContrast;
    }
    if (ok) break;
  }
  tint.a = static_cast<std::uint8_t>(std::min(a, 255));
  return tint;
}

} // namespace

float contrast_ratio(Color a, Color b) noexcept {
  const float la = luminance(a), lb = luminance(b);
  return (std::max(la, lb) + 0.05f) / (std::min(la, lb) + 0.05f);
}

bool Glass::Key::operator==(const Key &o) const noexcept {
  return image == o.image && generation == o.generation && w == o.w && h == o.h &&
         rect.x == o.rect.x && rect.y == o.rect.y && rect.width == o.rect.width &&
         rect.height == o.rect.height &&
         std::equal(colors.begin(), colors.end(), o.colors.begin(), same);
}

void Glass::prepare(const ShellStyle &st, float w, float h, const ImageBitmap *wallpaper,
                    ImageId key, RectF rect) {
  m_On = st.glass && w >= 1.0f && h >= 1.0f;
  if (!m_On) return;
  if (wallpaper == nullptr || !wallpaper->valid() || rect.empty()) {
    wallpaper = nullptr;
    key = 0;
    rect = {};
  }
  Key now;
  now.image = key;
  now.generation = wallpaper != nullptr ? wallpaper->generation : 0;
  now.w = w;
  now.h = h;
  now.rect = rect;
  now.colors = {st.glass_shell, st.glass_sheet, st.glass_pop, st.fg,      st.muted_fg,
                st.canvas_bg,   st.wall[0],     st.wall[1],   st.wall[2], st.wall[3]};
  if (m_Blurred.valid() && now == m_Key) return;
  m_Key = now;
  m_W = w;
  m_H = h;

  const std::uint64_t generation = m_Blurred.generation + 1;
  const auto bh = static_cast<std::uint32_t>(
      std::clamp(std::round(static_cast<float>(kWidth) * h / w), 8.0f, 640.0f));
  if (wallpaper != nullptr) {
    m_Blurred = shrink(*wallpaper, rect, st.canvas_bg, w, h, kWidth, bh);
  } else {
    m_Blurred = make_gradient(st.wall, kWidth, bh);
    m_Gradient = make_gradient(st.wall, 2 * kWidth, 2 * bh);
    m_Gradient.generation = generation;
  }
  for (int pass = 0; pass < 3; ++pass) {
    blur_lines(m_Blurred, true);
    blur_lines(m_Blurred, false);
  }
  m_Blurred.generation = generation;
  const std::array inks{st.fg, st.muted_fg};
  m_Tints = {readable(st.glass_shell, m_Blurred, inks),
             readable(st.glass_sheet, m_Blurred, inks),
             readable(st.glass_pop, m_Blurred, inks)};
  for (std::size_t i = 0; i < m_Panes.size(); ++i) {
    m_Panes[i] = m_Blurred;
    for (std::uint32_t y = 0; y < m_Blurred.height; ++y) {
      for (std::uint32_t x = 0; x < m_Blurred.width; ++x) {
        set_pixel(m_Panes[i], x, y,
                  over(pixel(m_Blurred, x, y), m_Tints[i], m_Tints[i].a / 255.0f));
      }
    }
  }
}

void Glass::upload(ICanvas2D &canvas) const {
  if (!m_On) return;
  for (const auto t : {GlassTint::Shell, GlassTint::Sheet, GlassTint::Pop}) {
    canvas.upload_image(pane_id(t), m_Panes[static_cast<std::size_t>(t)]);
  }
  if (m_Key.image == 0) canvas.upload_image(kGradientId, m_Gradient);
}

void Glass::pane(ICanvas2D &canvas, RectF r, Radii radii, GlassTint t,
                 std::optional<RectF> screen) const {
  if (!m_On || r.empty()) return;
  const RectF scr = screen.value_or(RectF{0, 0, m_W, m_H});
  if (t == GlassTint::Pop) {
    BackdropBlur blur;
    blur.rect = r;
    blur.radius = radii;
    blur.blur_radius = 22.0f;
    blur.tint = m_Tints[static_cast<std::size_t>(t)];
    blur.saturation = 1.22f;
    blur.rim_alpha = 0.16f;
    blur.fallback_image = pane_id(t);
    blur.fallback_image_rect = scr;
    canvas.draw_backdrop_blur(blur);
    return;
  }
  canvas.draw_image_region(pane_id(t), scr, r, radii);
}

void Glass::inverted_corner(ICanvas2D &canvas, RectF box, Corner corner, GlassTint t) const {
  if (!m_On || box.empty()) return;
  canvas.draw_image_inverted_corner(pane_id(t), screen(), box, corner);
}

void Glass::paint_gradient(ICanvas2D &canvas) const {
  canvas.draw_image(kGradientId, RectF{0, 0, m_W, m_H});
}

void fill_surface(ICanvas2D &canvas, const Glass &glass, RectF r, Radii radii,
                  GlassTint tint, Color solid, std::optional<RectF> screen) {
  if (glass.active()) glass.pane(canvas, r, radii, tint, screen);
  else canvas.fill_rect(r, radii, solid);
}

} // namespace giraffa::raster
