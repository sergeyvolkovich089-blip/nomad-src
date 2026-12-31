#include <giraffa/raster/software_canvas.hxx>

#include <hb-ot.h>
#include <hb.h>

#include <array>
#include <cmath>
#include <cstring>
#include <list>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#define STBTT_STATIC
#define STB_TRUETYPE_IMPLEMENTATION
#include <stb_truetype.h>

namespace giraffa::raster {
namespace {

using Pixel = std::uint32_t;
using Coverage = std::uint8_t;

// --- Pixels ----------------------------------------------------------------

/// Every channel of `c` times a / 255, rounded.
inline Pixel scale(Pixel c, std::uint32_t a) noexcept {
  std::uint32_t rb = (c & 0x00FF00FFU) * a + 0x00800080U;
  std::uint32_t ag = (c >> 8U & 0x00FF00FFU) * a + 0x00800080U;
  rb = (rb + (rb >> 8U & 0x00FF00FFU)) >> 8U & 0x00FF00FFU;
  ag = (ag + (ag >> 8U & 0x00FF00FFU)) & 0xFF00FF00U;
  return rb | ag;
}

inline std::uint32_t mul(std::uint32_t a, std::uint32_t b) noexcept {
  const std::uint32_t t = a * b + 128U;
  return (t + (t >> 8U)) >> 8U;
}

/// `src` (premultiplied) over `dst`.
inline Pixel over(Pixel src, Pixel dst) noexcept {
  return src + scale(dst, 255U - (src >> 24U));
}

/// t = 0..256 of the way from `a` to `b`.
inline Pixel mix(Pixel a, Pixel b, std::uint32_t t) noexcept {
  const std::uint32_t s = 256U - t;
  const std::uint32_t rb =
      ((a & 0x00FF00FFU) * s + (b & 0x00FF00FFU) * t) >> 8U & 0x00FF00FFU;
  const std::uint32_t ag = ((a >> 8U & 0x00FF00FFU) * s +
                            (b >> 8U & 0x00FF00FFU) * t) & 0xFF00FF00U;
  return rb | ag;
}

inline Pixel premultiplied(std::uint32_t r, std::uint32_t g, std::uint32_t b,
                           std::uint32_t a) noexcept {
  return a << 24U | mul(r, a) << 16U | mul(g, a) << 8U | mul(b, a);
}

inline Pixel premultiplied(Color c) noexcept {
  return premultiplied(c.r, c.g, c.b, c.a);
}

inline Coverage to_coverage(float v) noexcept {
  return static_cast<Coverage>(std::clamp(v, 0.0f, 1.0f) * 255.0f + 0.5f);
}

inline float overlap(float lo, float hi, int pixel) noexcept {
  const auto p = static_cast<float>(pixel);
  return std::clamp(std::min(hi, p + 1.0f) - std::max(lo, p), 0.0f, 1.0f);
}

/// Keeps wild geometry within what an int holds.
inline float tame(float v) noexcept {
  return v > -1.0e6f && v < 1.0e6f ? v : (v > 0.0f ? 1.0e6f : -1.0e6f);
}

// --- Geometry ----------------------------------------------------------------

struct Point {
  float x = 0.0f;
  float y = 0.0f;
};

inline Point apply(const Transform2D &m, float x, float y) noexcept {
  return {m.xx * x + m.xy * y + m.x0, m.yx * x + m.yy * y + m.y0};
}

inline bool upright(const Transform2D &m) noexcept {
  return std::abs(m.yx) < 1e-5f && std::abs(m.xy) < 1e-5f && m.xx > 0.0f &&
         m.yy > 0.0f;
}

inline float scale_of(const Transform2D &m) noexcept {
  return std::sqrt(std::abs(m.xx * m.yy - m.xy * m.yx));
}

/// False when `m` flattens everything.
bool invert(const Transform2D &m, Transform2D &out) noexcept {
  const float det = m.xx * m.yy - m.xy * m.yx;
  if (!(std::abs(det) > 1e-12f)) {
    return false;
  }
  const float k = 1.0f / det;
  out = {m.yy * k, -m.yx * k, -m.xy * k, m.xx * k, 0.0f, 0.0f};
  out.x0 = -(out.xx * m.x0 + out.xy * m.y0);
  out.y0 = -(out.yx * m.x0 + out.yy * m.y0);
  return true;
}

/// Radii that fit into the box, as CSS shrinks them.
Radii fitted(Radii r, float w, float h) noexcept {
  r = {std::max(0.0f, r.top_left), std::max(0.0f, r.top_right),
       std::max(0.0f, r.bottom_right), std::max(0.0f, r.bottom_left)};
  float k = 1.0f;
  const auto limit = [&k](float sum, float room) {
    if (sum > room && sum > 0.0f) k = std::min(k, std::max(0.0f, room) / sum);
  };
  limit(r.top_left + r.top_right, w);
  limit(r.bottom_left + r.bottom_right, w);
  limit(r.top_left + r.bottom_left, h);
  limit(r.top_right + r.bottom_right, h);
  return {r.top_left * k, r.top_right * k, r.bottom_right * k, r.bottom_left * k};
}

Radii shrunk(Radii r, float by) noexcept {
  return {std::max(0.0f, r.top_left - by), std::max(0.0f, r.top_right - by),
          std::max(0.0f, r.bottom_right - by), std::max(0.0f, r.bottom_left - by)};
}

/// The covered part of one row: coverage lies in a row buffer for
/// [lo, full_lo) and [full_hi, hi); between them it is complete.
struct Span {
  int lo = 0;
  int hi = 0;
  int full_lo = 0;
  int full_hi = 0;

  [[nodiscard]] bool empty() const noexcept { return lo >= hi; }
  [[nodiscard]] std::uint32_t at(const Coverage *row, int x) const noexcept {
    if (x < lo || x >= hi) return 0;
    return x >= full_lo && x < full_hi ? 255U : row[x];
  }
};

/// A rectangle with rounded corners under a transform.
class Box {
public:
  Box(const Transform2D &m, RectF r, Radii radii) noexcept
      : m_Bounds(device_bounds(m, r)) {
    m_Upright = upright(m);
    if (m_Upright) {
      const Point a = apply(m, r.x, r.y);
      const Point b = apply(m, r.x + r.width, r.y + r.height);
      m_X0 = tame(a.x), m_Y0 = tame(a.y), m_X1 = tame(b.x), m_Y1 = tame(b.y);
      const float k = scale_of(m);
      radii = {radii.top_left * k, radii.top_right * k, radii.bottom_right * k,
               radii.bottom_left * k};
    } else {
      m_X0 = r.x, m_Y0 = r.y, m_X1 = r.x + r.width, m_Y1 = r.y + r.height;
      m_Scale = scale_of(m);
      if (!invert(m, m_Inverse)) m_Bounds = {};
    }
    m_Radii = fitted(radii, m_X1 - m_X0, m_Y1 - m_Y0);
  }

  [[nodiscard]] const RectI &bounds() const noexcept { return m_Bounds; }

  /// Coverage of row `y` between x0 and x1.
  [[nodiscard]] Span row(int y, int x0, int x1, Coverage *out) const noexcept {
    x0 = std::max(x0, m_Bounds.x0);
    x1 = std::min(x1, m_Bounds.x1);
    if (x0 >= x1 || y < m_Bounds.y0 || y >= m_Bounds.y1) {
      return {};
    }
    return m_Upright ? upright_row(y, x0, x1, out) : turned_row(y, x0, x1, out);
  }

private:
  [[nodiscard]] Span upright_row(int y, int x0, int x1,
                                 Coverage *out) const noexcept {
    const float oy = overlap(m_Y0, m_Y1, y);
    if (oy <= 0.0f) {
      return {};
    }
    const float py = static_cast<float>(y) + 0.5f;
    // The corner this row passes on each side: its radius and how far the row
    // is from the corner's centre.
    const auto corner = [py, this](float top, float bottom) -> Point {
      if (top > 0.0f && py < m_Y0 + top) return {top, m_Y0 + top - py};
      if (bottom > 0.0f && py > m_Y1 - bottom) return {bottom, py - (m_Y1 - bottom)};
      return {};
    };
    const Point left = corner(m_Radii.top_left, m_Radii.bottom_left);
    const Point right = corner(m_Radii.top_right, m_Radii.bottom_right);

    int full_lo = std::clamp(static_cast<int>(std::ceil(m_X0 + left.x)), x0, x1);
    int full_hi = std::clamp(static_cast<int>(std::floor(m_X1 - right.x)), full_lo, x1);
    if (oy < 0.999f) {
      const Coverage c = to_coverage(oy);
      std::memset(out + full_lo, c, static_cast<std::size_t>(full_hi - full_lo));
    }
    const auto edge = [&](int x) {
      const float px = static_cast<float>(x) + 0.5f;
      float c = overlap(m_X0, m_X1, x) * oy;
      if (left.x > 0.0f && px < m_X0 + left.x) {
        c = std::min(c, left.x + 0.5f - std::hypot(m_X0 + left.x - px, left.y));
      }
      if (right.x > 0.0f && px > m_X1 - right.x) {
        c = std::min(c, right.x + 0.5f - std::hypot(px - (m_X1 - right.x), right.y));
      }
      return to_coverage(c);
    };
    for (int x = x0; x < full_lo; ++x) out[x] = edge(x);
    for (int x = full_hi; x < x1; ++x) out[x] = edge(x);
    if (oy < 0.999f) {
      full_lo = full_hi = x1;
    }
    return {x0, x1, full_lo, full_hi};
  }

  [[nodiscard]] Span turned_row(int y, int x0, int x1,
                                Coverage *out) const noexcept {
    const float half_w = (m_X1 - m_X0) * 0.5f;
    const float half_h = (m_Y1 - m_Y0) * 0.5f;
    const float cx = m_X0 + half_w;
    const float cy = m_Y0 + half_h;
    // A line thinner than a pixel is a pale line of one pixel.
    const float thin = std::min(1.0f, 2.0f * std::min(half_w, half_h) * m_Scale);
    for (int x = x0; x < x1; ++x) {
      const Point p = apply(m_Inverse, static_cast<float>(x) + 0.5f,
                            static_cast<float>(y) + 0.5f);
      const float dx = p.x - cx;
      const float dy = p.y - cy;
      const float r = dx < 0.0f ? (dy < 0.0f ? m_Radii.top_left : m_Radii.bottom_left)
                                : (dy < 0.0f ? m_Radii.top_right : m_Radii.bottom_right);
      const float qx = std::abs(dx) - half_w + r;
      const float qy = std::abs(dy) - half_h + r;
      const float d = std::min(std::max(qx, qy), 0.0f) +
                      std::hypot(std::max(qx, 0.0f), std::max(qy, 0.0f)) - r;
      out[x] = to_coverage(std::min(0.5f - d * m_Scale, thin));
    }
    return {x0, x1, x1, x1};
  }

  RectI m_Bounds;
  Transform2D m_Inverse;
  float m_X0 = 0.0f, m_Y0 = 0.0f, m_X1 = 0.0f, m_Y1 = 0.0f;
  float m_Scale = 1.0f;
  Radii m_Radii;
  bool m_Upright = true;
};

// --- Paints ------------------------------------------------------------------

constexpr int kGradientSteps = 256;
using GradientTable = std::array<Pixel, kGradientSteps>;

GradientTable gradient_table(const std::vector<GradientStop> &stops) {
  GradientTable table{};
  std::size_t next = 0;
  for (int i = 0; i < kGradientSteps; ++i) {
    const float t = static_cast<float>(i) / (kGradientSteps - 1);
    while (next < stops.size() && stops[next].offset <= t) ++next;
    if (next == 0) {
      table[static_cast<std::size_t>(i)] = premultiplied(stops.front().color);
    } else if (next == stops.size()) {
      table[static_cast<std::size_t>(i)] = premultiplied(stops.back().color);
    } else {
      const GradientStop &a = stops[next - 1];
      const GradientStop &b = stops[next];
      const float width = b.offset - a.offset;
      const float at = width > 1e-6f ? (t - a.offset) / width : 1.0f;
      table[static_cast<std::size_t>(i)] =
          mix(premultiplied(a.color), premultiplied(b.color),
              static_cast<std::uint32_t>(std::clamp(at, 0.0f, 1.0f) * 256.0f));
    }
  }
  return table;
}

struct Level {
  int width = 0;
  int height = 0;
  std::vector<Pixel> pixels;
};

struct Texture {
  /// The picture and its halves, made when something draws it smaller.
  std::vector<Level> levels;
  bool opaque = false;
  std::uint64_t generation = 0;
  std::uint64_t used = 0;

  const Level &level_for(float texels_per_pixel) {
    std::size_t want = 0;
    while (texels_per_pixel > 1.5f && levels[want].width > 1 && levels[want].height > 1) {
      texels_per_pixel *= 0.5f;
      if (++want == levels.size()) levels.push_back(half(levels.back()));
    }
    return levels[want];
  }

  static Level half(const Level &from) {
    Level to{from.width / 2, from.height / 2, {}};
    to.pixels.resize(static_cast<std::size_t>(to.width) * static_cast<std::size_t>(to.height));
    for (int y = 0; y < to.height; ++y) {
      const Pixel *a = from.pixels.data() + static_cast<std::ptrdiff_t>(2 * y) * from.width;
      const Pixel *b = a + from.width;
      Pixel *out = to.pixels.data() + static_cast<std::ptrdiff_t>(y) * to.width;
      for (int x = 0; x < to.width; ++x) {
        out[x] = mix(mix(a[2 * x], a[2 * x + 1], 128), mix(b[2 * x], b[2 * x + 1], 128), 128);
      }
    }
    return to;
  }
};

/// Where the colour of a pixel comes from. `row` answers [x0, x1) of row y:
/// either its own memory or `scratch`, filled. A pixel's colour must not depend
/// on x0: a part of the picture drawn again has to match the rest.
class Paint {
public:
  virtual ~Paint() = default;
  virtual const Pixel *row(int y, int x0, int x1, Pixel *scratch) const = 0;
};

class LinearPaint final : public Paint {
public:
  LinearPaint(const Transform2D &inverse, const LinearGradient &g)
      : m_Table(gradient_table(g.stops)) {
    const float dx = g.x1 - g.x0;
    const float dy = g.y1 - g.y0;
    const float len2 = std::max(dx * dx + dy * dy, 1e-8f);
    constexpr float kLast = kGradientSteps - 1;
    m_Dx = (dx * inverse.xx + dy * inverse.yx) / len2 * kLast;
    m_Dy = (dx * inverse.xy + dy * inverse.yy) / len2 * kLast;
    m_At = ((inverse.x0 - g.x0) * dx + (inverse.y0 - g.y0) * dy) / len2 * kLast;
  }
  const Pixel *row(int y, int x0, int x1, Pixel *scratch) const override {
    const float t = m_At + (static_cast<float>(y) + 0.5f) * m_Dy + 0.5f * m_Dx + 0.5f;
    if (std::abs(m_Dx) < 1e-6f) {
      std::fill_n(scratch, x1 - x0, at(t));
      return scratch;
    }
    for (int x = x0; x < x1; ++x) scratch[x - x0] = at(t + static_cast<float>(x) * m_Dx);
    return scratch;
  }

private:
  [[nodiscard]] Pixel at(float t) const noexcept {
    return m_Table[static_cast<std::size_t>(
        std::clamp(t, 0.0f, static_cast<float>(kGradientSteps - 1)))];
  }
  GradientTable m_Table;
  float m_Dx = 0.0f, m_Dy = 0.0f, m_At = 0.0f;
};

class RadialPaint final : public Paint {
public:
  RadialPaint(const Transform2D &inverse, const RadialGradient &g)
      : m_Inverse(inverse), m_Table(gradient_table(g.stops)), m_Cx(g.cx), m_Cy(g.cy),
        m_PerUnit((kGradientSteps - 1) / std::max(1.0f, g.radius)) {}
  const Pixel *row(int y, int x0, int x1, Pixel *scratch) const override {
    const Point p = apply(m_Inverse, 0.5f, static_cast<float>(y) + 0.5f);
    for (int x = x0; x < x1; ++x) {
      const float dx = p.x - m_Cx + static_cast<float>(x) * m_Inverse.xx;
      const float dy = p.y - m_Cy + static_cast<float>(x) * m_Inverse.yx;
      const float t = std::sqrt(dx * dx + dy * dy) * m_PerUnit;
      scratch[x - x0] = m_Table[static_cast<std::size_t>(
          std::min(t, static_cast<float>(kGradientSteps - 1)))];
    }
    return scratch;
  }

private:
  Transform2D m_Inverse;
  GradientTable m_Table;
  float m_Cx, m_Cy, m_PerUnit;
};

class ImagePaint final : public Paint {
public:
  /// The whole of `texture` lies over `rect`.
  ImagePaint(const Transform2D &inverse, Texture &texture, RectF rect) {
    const Level &full = texture.levels.front();
    const float per_x = static_cast<float>(full.width) / rect.width;
    const float per_y = static_cast<float>(full.height) / rect.height;
    const Level &level = texture.level_for(std::min(
        std::hypot(inverse.xx, inverse.yx) * per_x, std::hypot(inverse.xy, inverse.yy) * per_y));
    m_Level = &level;
    const float kx = static_cast<float>(level.width) / rect.width;
    const float ky = static_cast<float>(level.height) / rect.height;
    m_Map = {inverse.xx * kx, inverse.yx * ky, inverse.xy * kx, inverse.yy * ky,
             (inverse.x0 - rect.x) * kx, (inverse.y0 - rect.y) * ky};
    m_Exact = std::abs(m_Map.xx - 1.0f) < 2e-3f && std::abs(m_Map.yy - 1.0f) < 2e-3f &&
              std::abs(m_Map.yx) < 1e-5f && std::abs(m_Map.xy) < 1e-5f;
  }
  const Pixel *row(int y, int x0, int x1, Pixel *scratch) const override {
    const int w = m_Level->width;
    const int h = m_Level->height;
    if (m_Exact) {
      const int ty = std::clamp(y + static_cast<int>(std::lround(m_Map.y0)), 0, h - 1);
      const int tx = x0 + static_cast<int>(std::lround(m_Map.x0));
      const Pixel *line = m_Level->pixels.data() + static_cast<std::ptrdiff_t>(ty) * w;
      if (tx >= 0 && tx + (x1 - x0) <= w) return line + tx;
      for (int i = 0; i < x1 - x0; ++i) scratch[i] = line[std::clamp(tx + i, 0, w - 1)];
      return scratch;
    }
    const Point p = apply(m_Map, 0.5f, static_cast<float>(y) + 0.5f);
    for (int i = 0; i < x1 - x0; ++i) {
      const auto x = static_cast<float>(x0 + i);
      const float cu = std::clamp(p.x - 0.5f + x * m_Map.xx, 0.0f, static_cast<float>(w - 1));
      const float cv = std::clamp(p.y - 0.5f + x * m_Map.yx, 0.0f, static_cast<float>(h - 1));
      const int iu = static_cast<int>(cu);
      const int iv = static_cast<int>(cv);
      const auto fu = static_cast<std::uint32_t>((cu - static_cast<float>(iu)) * 256.0f);
      const auto fv = static_cast<std::uint32_t>((cv - static_cast<float>(iv)) * 256.0f);
      const Pixel *a = m_Level->pixels.data() + static_cast<std::ptrdiff_t>(iv) * w + iu;
      const std::ptrdiff_t right = iu + 1 < w ? 1 : 0;
      const Pixel *b = iv + 1 < h ? a + w : a;
      scratch[i] = mix(mix(a[0], a[right], fu), mix(b[0], b[right], fu), fv);
    }
    return scratch;
  }

private:
  const Level *m_Level;
  Transform2D m_Map;
  bool m_Exact = false;
};

/// Pixels that lie at (x0, y0) of the target, one to one.
class PlacedPaint final : public Paint {
public:
  PlacedPaint(const Pixel *pixels, int stride, int x0, int y0) noexcept
      : m_Pixels(pixels), m_Stride(stride), m_X0(x0), m_Y0(y0) {}
  const Pixel *row(int y, int x0, int, Pixel *) const override {
    return m_Pixels + static_cast<std::ptrdiff_t>(y - m_Y0) * m_Stride + (x0 - m_X0);
  }

private:
  const Pixel *m_Pixels;
  int m_Stride, m_X0, m_Y0;
};

// --- Blur --------------------------------------------------------------------

/// Radii of three box blurs that together look like a gaussian of `sigma`.
std::array<int, 3> box_radii(float sigma) noexcept {
  const float ideal = std::sqrt(4.0f * sigma * sigma + 1.0f);
  int low = static_cast<int>(ideal);
  if (low % 2 == 0) --low;
  low = std::max(low, 1);
  const auto l = static_cast<float>(low);
  const float count = (12.0f * sigma * sigma - 3.0f * l * l - 12.0f * l - 9.0f) / (-4.0f * l - 4.0f);
  std::array<int, 3> out{};
  for (int i = 0; i < 3; ++i) {
    out[static_cast<std::size_t>(i)] = ((static_cast<float>(i) < std::round(count) ? low : low + 2) - 1) / 2;
  }
  return out;
}

/// One box blur of a line of `n` values `step` apart; the ends repeat.
void blur_line(float *line, int n, std::ptrdiff_t step, int radius, float *copy) noexcept {
  if (radius <= 0) return;
  for (int i = 0; i < n; ++i) copy[i] = line[i * step];
  const auto at = [&](int i) { return copy[std::clamp(i, 0, n - 1)]; };
  float sum = 0.0f;
  for (int i = -radius; i <= radius; ++i) sum += at(i);
  const float k = 1.0f / static_cast<float>(2 * radius + 1);
  for (int i = 0; i < n; ++i) {
    line[i * step] = sum * k;
    sum += at(i + radius + 1) - at(i - radius);
  }
}

void blur_plane(std::vector<float> &plane, int w, int h, float sigma) {
  std::vector<float> copy(static_cast<std::size_t>(std::max(w, h)));
  for (const int radius : box_radii(sigma)) {
    for (int y = 0; y < h; ++y) blur_line(plane.data() + static_cast<std::ptrdiff_t>(y) * w, w, 1, radius, copy.data());
    for (int x = 0; x < w; ++x) blur_line(plane.data() + x, h, w, radius, copy.data());
  }
}

/// A blurred rounded rectangle whose straight middle is one pixel, which
/// stands for a rectangle of any size.
struct ShadowTile {
  int width = 0;  // of the picture
  int height = 0;
  int pad = 0;    // how far the blur reaches out of the rectangle
  std::vector<Coverage> alpha;

  /// The tile's column for an offset from the shape's edge; the shape is `size` long.
  static int index(int offset, int size, int tile, int pad) noexcept {
    const int i = offset + pad;
    const int extra = size + 2 * pad - tile;
    if (extra <= 0) return std::clamp(i, 0, tile - 1);
    const int middle = tile / 2;
    if (i <= middle) return std::max(i, 0);
    return i - extra >= middle ? std::min(i - extra, tile - 1) : middle;
  }
};

struct ShadowKey {
  int radius4, sigma4, width, height;
  bool operator==(const ShadowKey &) const noexcept = default;
};

} // namespace

RectI device_bounds(const Transform2D &m, RectF r) noexcept {
  if (!(r.width > 0.0f) || !(r.height > 0.0f)) {
    return {};
  }
  const Point p[4] = {apply(m, r.x, r.y), apply(m, r.x + r.width, r.y),
                      apply(m, r.x + r.width, r.y + r.height), apply(m, r.x, r.y + r.height)};
  float x0 = p[0].x, y0 = p[0].y, x1 = x0, y1 = y0;
  for (const Point &q : p) {
    x0 = std::min(x0, q.x), y0 = std::min(y0, q.y);
    x1 = std::max(x1, q.x), y1 = std::max(y1, q.y);
  }
  // A hair of rounding error must not add a row.
  constexpr float kHair = 1e-3f;
  return {static_cast<int>(std::floor(tame(x0) + kHair)), static_cast<int>(std::floor(tame(y0) + kHair)),
          static_cast<int>(std::ceil(tame(x1) - kHair)), static_cast<int>(std::ceil(tame(y1) - kHair))};
}

Transform2D concat(const Transform2D &o, const Transform2D &i) noexcept {
  return {o.xx * i.xx + o.xy * i.yx,        o.yx * i.xx + o.yy * i.yx,
          o.xx * i.xy + o.xy * i.yy,        o.yx * i.xy + o.yy * i.yy,
          o.xx * i.x0 + o.xy * i.y0 + o.x0, o.yx * i.x0 + o.yy * i.y0 + o.y0};
}

struct SoftwareCanvas::Impl {
  struct State {
    Transform2D transform;
    float opacity = 1.0f;
    RectI clip;
    std::vector<Box> rounds;
  };

  struct Layer {
    PixelView under;
    int x0 = 0, y0 = 0;          // origin of `under`
    std::vector<Pixel> pixels;   // empty: the layer draws straight into `under`
    RectI bounds;
    float opacity = 1.0f;
  };

  struct Font {
    std::vector<std::uint8_t> bytes;
    stbtt_fontinfo info{};
    hb_font_t *shaper = nullptr;
    float units = 1000.0f;
  };

  struct Glyph {
    int x = 0, y = 0, width = 0, height = 0;
    std::vector<Coverage> alpha;
  };

  PixelView target;
  int origin_x = 0, origin_y = 0;
  std::vector<State> states{State{}};
  std::vector<Layer> layers;
  std::vector<Coverage> cover, cover2;
  std::vector<Pixel> scratch;

  std::unordered_map<ImageId, Texture> images;
  std::unordered_map<FontId, std::unique_ptr<Font>> fonts;
  std::unordered_map<std::uint64_t, Glyph> glyphs;
  std::size_t glyph_bytes = 0;
  std::list<std::pair<ShadowKey, ShadowTile>> shadows; // recently used first
  hb_buffer_t *text = hb_buffer_create();
  std::uint64_t frame = 0;

  ~Impl() {
    for (auto &[id, font] : fonts) hb_font_destroy(font->shaper);
    hb_buffer_destroy(text);
  }

  State &state() { return states.back(); }

  Pixel *pixel(int x, int y) {
    return target.pixels + static_cast<std::ptrdiff_t>(y - origin_y) * target.stride + (x - origin_x);
  }

  // --- Spans -----------------------------------------------------------------

  void blend_solid(Pixel *dst, int n, Pixel color) {
    const std::uint32_t a = color >> 24U;
    if (a == 255U) {
      std::fill_n(dst, n, color);
    } else if (a != 0U) {
      for (int i = 0; i < n; ++i) dst[i] = over(color, dst[i]);
    }
  }

  void blend_solid(Pixel *dst, const Coverage *cov, int n, Pixel color) {
    for (int i = 0; i < n; ++i) {
      if (cov[i] != 0) dst[i] = over(scale(color, cov[i]), dst[i]);
    }
  }

  void blend_row(Pixel *dst, const Pixel *src, int n, std::uint32_t alpha) {
    if (alpha == 255U) {
      for (int i = 0; i < n; ++i) dst[i] = over(src[i], dst[i]);
    } else if (alpha != 0U) {
      for (int i = 0; i < n; ++i) dst[i] = over(scale(src[i], alpha), dst[i]);
    }
  }

  void blend_row(Pixel *dst, const Pixel *src, const Coverage *cov, int n, std::uint32_t alpha) {
    for (int i = 0; i < n; ++i) {
      const std::uint32_t a = mul(cov[i], alpha);
      if (a != 0U) dst[i] = over(scale(src[i], a), dst[i]);
    }
  }

  /// Applies the rounded clips to a row and paints it. `cov` is indexed by x.
  void paint(int y, Span s, Coverage *cov, Pixel solid, const Paint *paint) {
    State &st = state();
    for (const Box &round : st.rounds) {
      const Span c = round.row(y, s.lo, s.hi, cover2.data());
      if (c.empty()) return;
      const int full_lo = std::max(s.full_lo, c.full_lo);
      const int full_hi = std::max(full_lo, std::min(s.full_hi, c.full_hi));
      const auto cut = [&](int from, int to) {
        for (int x = from; x < to; ++x) {
          cov[x] = static_cast<Coverage>(mul(s.at(cov, x), c.at(cover2.data(), x)));
        }
      };
      cut(c.lo, std::min(full_lo, c.hi));
      cut(std::max(full_hi, std::min(full_lo, c.hi)), c.hi);
      s = {c.lo, c.hi, std::min(full_lo, c.hi), std::min(full_hi, c.hi)};
    }
    if (s.empty()) return;
    const auto alpha = static_cast<std::uint32_t>(to_coverage(st.opacity));
    Pixel *dst = pixel(0, y);
    if (paint == nullptr) {
      const Pixel color = alpha == 255U ? solid : scale(solid, alpha);
      blend_solid(dst + s.lo, cov + s.lo, s.full_lo - s.lo, color);
      blend_solid(dst + s.full_lo, s.full_hi - s.full_lo, color);
      blend_solid(dst + s.full_hi, cov + s.full_hi, s.hi - s.full_hi, color);
      return;
    }
    const Pixel *src = paint->row(y, s.lo, s.hi, scratch.data()) - s.lo;
    blend_row(dst + s.lo, src + s.lo, cov + s.lo, s.full_lo - s.lo, alpha);
    blend_row(dst + s.full_lo, src + s.full_lo, s.full_hi - s.full_lo, alpha);
    blend_row(dst + s.full_hi, src + s.full_hi, cov + s.full_hi, s.hi - s.full_hi, alpha);
  }

  void fill(const Box &box, Pixel solid, const Paint *with) {
    const RectI area = box.bounds().intersect(state().clip);
    for (int y = area.y0; y < area.y1; ++y) {
      const Span s = box.row(y, area.x0, area.x1, cover.data());
      if (!s.empty()) paint(y, s, cover.data(), solid, with);
    }
  }

  /// What `outer` covers and `inner` does not.
  void fill_ring(const Box &outer, const Box &inner, Pixel solid, const Paint *with) {
    const RectI area = outer.bounds().intersect(state().clip);
    std::vector<Coverage> hole(cover.size());
    for (int y = area.y0; y < area.y1; ++y) {
      const Span s = outer.row(y, area.x0, area.x1, cover.data());
      if (s.empty()) continue;
      const Span h = inner.row(y, s.lo, s.hi, hole.data());
      if (h.empty()) {
        paint(y, s, cover.data(), solid, with);
        continue;
      }
      const auto part = [&](int from, int to) {
        for (int x = from; x < to; ++x) {
          const std::uint32_t o = s.at(cover.data(), x);
          cover[static_cast<std::size_t>(x)] =
              static_cast<Coverage>(o - std::min(o, h.at(hole.data(), x)));
        }
        if (from < to) paint(y, {from, to, to, to}, cover.data(), solid, with);
      };
      // The right part first: the left one may not disturb its coverage.
      const int left = std::min(h.full_lo, s.hi);
      const int right = std::max(left, h.full_hi);
      part(right, s.hi);
      part(s.lo, left);
    }
  }

  /// A row-by-row shape given by a coverage formula.
  template <typename At> void fill_formula(RectI area, Pixel solid, const Paint *with, At at) {
    area = area.intersect(state().clip);
    for (int y = area.y0; y < area.y1; ++y) {
      for (int x = area.x0; x < area.x1; ++x) {
        cover[static_cast<std::size_t>(x)] = to_coverage(at(static_cast<float>(x) + 0.5f, static_cast<float>(y) + 0.5f));
      }
      if (!area.empty()) paint(y, {area.x0, area.x1, area.x1, area.x1}, cover.data(), solid, with);
    }
  }

  /// A line through `points` with round ends and joints.
  void stroke(std::span<const Point> points, float width, Color color) {
    const Transform2D &m = state().transform;
    const float half = width * scale_of(m) * 0.5f;
    std::vector<Point> p;
    RectI area;
    for (const Point &q : points) {
      p.push_back(apply(m, q.x, q.y));
      const RectI dot{static_cast<int>(std::floor(tame(p.back().x) - half)) - 1, static_cast<int>(std::floor(tame(p.back().y) - half)) - 1,
                      static_cast<int>(std::ceil(tame(p.back().x) + half)) + 1, static_cast<int>(std::ceil(tame(p.back().y) + half)) + 1};
      area = area.unite(dot);
    }
    fill_formula(area, premultiplied(color), nullptr, [&](float x, float y) {
      float best = 1e9f;
      for (std::size_t i = 0; i + 1 < p.size(); ++i) {
        const float dx = p[i + 1].x - p[i].x;
        const float dy = p[i + 1].y - p[i].y;
        const float t = std::clamp(((x - p[i].x) * dx + (y - p[i].y) * dy) / std::max(dx * dx + dy * dy, 1e-6f), 0.0f, 1.0f);
        best = std::min(best, std::hypot(x - p[i].x - dx * t, y - p[i].y - dy * t));
      }
      return half + 0.5f - best;
    });
  }

  void inverted_corner(RectF box, Corner corner, Pixel solid, const Paint *with) {
    const float r = std::min(box.width, box.height);
    const bool left = corner == Corner::TopLeft || corner == Corner::BottomLeft;
    const bool top = corner == Corner::TopLeft || corner == Corner::TopRight;
    const RectF square{box.x, box.y, r, r};
    const Transform2D &m = state().transform;
    // The circle's centre is the corner of the square opposite to the filled one.
    const Point c = apply(m, left ? box.x + r : box.x, top ? box.y + r : box.y);
    const float radius = r * scale_of(m);
    const Box edge(m, square, {});
    std::vector<Coverage> row(cover.size());
    const RectI area = edge.bounds().intersect(state().clip);
    for (int y = area.y0; y < area.y1; ++y) {
      const Span s = edge.row(y, area.x0, area.x1, row.data());
      for (int x = s.lo; x < s.hi; ++x) {
        const float d = std::hypot(static_cast<float>(x) + 0.5f - c.x, static_cast<float>(y) + 0.5f - c.y);
        cover[static_cast<std::size_t>(x)] = static_cast<Coverage>(mul(s.at(row.data(), x), to_coverage(d - radius + 0.5f)));
      }
      if (!s.empty()) paint(y, {s.lo, s.hi, s.hi, s.hi}, cover.data(), solid, with);
    }
  }

  // --- Shadows ---------------------------------------------------------------

  const ShadowTile &shadow_tile(float radius, float sigma, int width, int height) {
    const int pad = static_cast<int>(std::ceil(sigma * 3.0f)) + 1;
    const int reach = static_cast<int>(std::ceil(radius)) + pad;
    const ShadowKey key{static_cast<int>(std::lround(radius * 4.0f)), static_cast<int>(std::lround(sigma * 4.0f)),
                        std::min(width, 2 * reach + 1), std::min(height, 2 * reach + 1)};
    for (auto it = shadows.begin(); it != shadows.end(); ++it) {
      if (it->first == key) {
        shadows.splice(shadows.begin(), shadows, it);
        return shadows.front().second;
      }
    }
    ShadowTile tile{key.width + 2 * pad, key.height + 2 * pad, pad, {}};
    std::vector<float> plane(static_cast<std::size_t>(tile.width) * static_cast<std::size_t>(tile.height));
    std::vector<Coverage> row(static_cast<std::size_t>(tile.width));
    const auto p = static_cast<float>(pad);
    const Box shape({}, {p, p, static_cast<float>(key.width), static_cast<float>(key.height)}, {radius, radius, radius, radius});
    for (int y = 0; y < tile.height; ++y) {
      const Span s = shape.row(y, 0, tile.width, row.data());
      for (int x = s.lo; x < s.hi; ++x) {
        plane[static_cast<std::size_t>(y) * static_cast<std::size_t>(tile.width) + static_cast<std::size_t>(x)] = static_cast<float>(s.at(row.data(), x));
      }
    }
    blur_plane(plane, tile.width, tile.height, sigma);
    tile.alpha.resize(plane.size());
    std::transform(plane.begin(), plane.end(), tile.alpha.begin(), [](float v) { return static_cast<Coverage>(std::clamp(v + 0.5f, 0.0f, 255.0f)); });
    shadows.emplace_front(key, std::move(tile));
    if (shadows.size() > 24) shadows.pop_back();
    return shadows.front().second;
  }

  // --- Text --------------------------------------------------------------------

  const Glyph &glyph(FontId font_id, const Font &font, std::uint32_t index, float size, int quarter) {
    const auto size8 = static_cast<std::uint64_t>(std::clamp(size * 8.0f + 0.5f, 1.0f, 65535.0f));
    const std::uint64_t key = (font_id & 0xFFFFU) << 48U | static_cast<std::uint64_t>(index & 0xFFFFU) << 32U | size8 << 2U | static_cast<std::uint64_t>(quarter);
    if (const auto it = glyphs.find(key); it != glyphs.end()) {
      return it->second;
    }
    constexpr std::size_t kMaxGlyphBytes = std::size_t{8} << 20U;
    if (glyph_bytes > kMaxGlyphBytes) {
      glyphs.clear();
      glyph_bytes = 0;
    }
    const float k = static_cast<float>(size8) / 8.0f / font.units;
    const float shift = static_cast<float>(quarter) * 0.25f;
    Glyph g;
    int x1 = 0, y1 = 0;
    stbtt_GetGlyphBitmapBoxSubpixel(&font.info, static_cast<int>(index), k, k, shift, 0.0f, &g.x, &g.y, &x1, &y1);
    g.width = x1 - g.x;
    g.height = y1 - g.y;
    if (g.width > 0 && g.height > 0 && g.width < 4096 && g.height < 4096) {
      g.alpha.resize(static_cast<std::size_t>(g.width) * static_cast<std::size_t>(g.height));
      stbtt_MakeGlyphBitmapSubpixel(&font.info, g.alpha.data(), g.width, g.height, g.width, k, k, shift, 0.0f, static_cast<int>(index));
    } else {
      g.width = g.height = 0;
    }
    glyph_bytes += g.alpha.size() + sizeof(Glyph);
    return glyphs.emplace(key, std::move(g)).first->second;
  }

  Texture *texture(ImageId id) {
    const auto it = images.find(id);
    if (it == images.end()) return nullptr;
    it->second.used = frame;
    return &it->second;
  }
};

SoftwareCanvas::SoftwareCanvas() : m(std::make_unique<Impl>()) {}
SoftwareCanvas::~SoftwareCanvas() = default;

bool SoftwareCanvas::register_font(FontId font_id, std::span<const std::uint8_t> font_bytes) {
  if (font_bytes.empty()) {
    return false;
  }
  auto font = std::make_unique<Impl::Font>();
  font->bytes.assign(font_bytes.begin(), font_bytes.end());
  const int offset = stbtt_GetFontOffsetForIndex(font->bytes.data(), 0);
  if (offset < 0 || stbtt_InitFont(&font->info, font->bytes.data(), offset) == 0) {
    return false;
  }
  hb_blob_t *blob = hb_blob_create(reinterpret_cast<const char *>(font->bytes.data()), static_cast<unsigned int>(font->bytes.size()),
                                   HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *face = hb_face_create(blob, 0);
  const unsigned int units = hb_face_get_upem(face);
  font->units = static_cast<float>(units);
  font->shaper = hb_font_create(face);
  hb_ot_font_set_funcs(font->shaper);
  hb_font_set_scale(font->shaper, static_cast<int>(units), static_cast<int>(units));
  hb_face_destroy(face);
  hb_blob_destroy(blob);
  if (const auto it = m->fonts.find(font_id); it != m->fonts.end()) {
    hb_font_destroy(it->second->shaper);
    m->glyphs.clear();
    m->glyph_bytes = 0;
  }
  m->fonts[font_id] = std::move(font);
  return true;
}

void SoftwareCanvas::begin_frame(PixelView target, RectI clip) {
  m->target = target;
  m->origin_x = m->origin_y = 0;
  m->layers.clear();
  const auto width = static_cast<std::size_t>(std::max(target.width, 0)) + 1;
  m->cover.assign(width, 0);
  m->cover2.assign(width, 0);
  m->scratch.assign(width, 0);
  m->states.assign(1, Impl::State{});
  m->state().clip = clip.intersect({0, 0, target.width, target.height});
}

void SoftwareCanvas::end_frame() {
  while (!m->layers.empty()) pop_layer();
  m->target = {};
}

void SoftwareCanvas::sweep_unused_images(std::uint64_t max_unused) {
  ++m->frame;
  std::erase_if(m->images, [&](const auto &entry) { return m->frame - entry.second.used > max_unused; });
}

std::size_t SoftwareCanvas::image_bytes() const noexcept {
  std::size_t sum = 0;
  for (const auto &[id, t] : m->images) {
    for (const Level &level : t.levels) sum += level.pixels.size() * sizeof(Pixel);
  }
  return sum;
}

void SoftwareCanvas::save() { m->states.push_back(m->state()); }

void SoftwareCanvas::restore() {
  if (m->states.size() > 1) m->states.pop_back();
}

void SoftwareCanvas::clip_rect(RectF rect, Radii radius) {
  auto &st = m->state();
  if (rect.empty()) {
    st.clip = {};
    return;
  }
  if (radius.is_zero() && upright(st.transform)) {
    // Straight clips fall on whole pixels, or neighbours would show seams.
    const Point a = apply(st.transform, rect.x, rect.y);
    const Point b = apply(st.transform, rect.x + rect.width, rect.y + rect.height);
    st.clip = st.clip.intersect({static_cast<int>(std::lround(tame(a.x))), static_cast<int>(std::lround(tame(a.y))),
                                 static_cast<int>(std::lround(tame(b.x))), static_cast<int>(std::lround(tame(b.y)))});
    return;
  }
  st.rounds.emplace_back(st.transform, rect, radius);
  st.clip = st.clip.intersect(st.rounds.back().bounds());
}

void SoftwareCanvas::concat_transform(Transform2D matrix) {
  m->state().transform = concat(m->state().transform, matrix);
}

void SoftwareCanvas::multiply_opacity(float alpha) {
  m->state().opacity *= std::clamp(alpha, 0.0f, 1.0f);
}

void SoftwareCanvas::push_layer(RectF bounds, float opacity, Radii clip_radius) {
  save();
  if (!bounds.empty()) clip_rect(bounds, clip_radius);
  Impl::Layer layer;
  layer.under = m->target;
  layer.x0 = m->origin_x;
  layer.y0 = m->origin_y;
  auto &st = m->state();
  layer.opacity = st.opacity * std::clamp(opacity, 0.0f, 1.0f);
  layer.bounds = st.clip;
  if (opacity >= 0.999f) {
    // Nothing shows through the layer: it needs no picture of its own.
    m->layers.push_back(std::move(layer));
    return;
  }
  save();
  auto &inside = m->state();
  inside.opacity = 1.0f;
  inside.rounds.clear(); // cut when the layer goes onto the picture below
  if (!layer.bounds.empty()) {
    const auto w = static_cast<std::size_t>(layer.bounds.width());
    layer.pixels.assign(w * static_cast<std::size_t>(layer.bounds.height()), 0);
    m->target = {layer.pixels.data(), m->target.width, m->target.height, layer.bounds.width()};
    m->origin_x = layer.bounds.x0;
    m->origin_y = layer.bounds.y0;
  } else {
    inside.clip = {};
    layer.pixels.assign(1, 0);
  }
  m->layers.push_back(std::move(layer));
}

void SoftwareCanvas::pop_layer() {
  if (m->layers.empty()) {
    return;
  }
  const Impl::Layer layer = std::move(m->layers.back());
  m->layers.pop_back();
  if (!layer.pixels.empty()) {
    restore();
    m->target = layer.under;
    m->origin_x = layer.x0;
    m->origin_y = layer.y0;
    m->state().opacity = layer.opacity;
    const PlacedPaint picture(layer.pixels.data(), layer.bounds.width(), layer.bounds.x0, layer.bounds.y0);
    for (int y = layer.bounds.y0; y < layer.bounds.y1; ++y) {
      m->paint(y, {layer.bounds.x0, layer.bounds.x1, layer.bounds.x0, layer.bounds.x1}, m->cover.data(), 0, &picture);
    }
  }
  restore();
}

void SoftwareCanvas::draw_backdrop_blur(const BackdropBlur &blur) {
  auto &st = m->state();
  const Box box(st.transform, blur.rect, blur.radius);
  const RectI area = box.bounds().intersect(st.clip);
  if (blur.rect.empty() || area.empty()) {
    return;
  }
  // Blurs a picture a quarter of the size: a wide blur leaves no detail that
  // the smaller one lacks.
  constexpr int kDown = 4;
  const float sigma = std::max(0.5f, blur.blur_radius * scale_of(st.transform) * 0.5f);
  const int reach = static_cast<int>(std::ceil(sigma * 3.0f));
  const RectI frame = m->layers.empty() || m->layers.back().pixels.empty()
                          ? RectI{0, 0, m->target.width, m->target.height}
                          : m->layers.back().bounds;
  RectI from = area.inflate(reach).intersect(frame);
  from.x0 -= from.x0 % kDown;
  from.y0 -= from.y0 % kDown;
  from.x0 = std::max(from.x0, frame.x0);
  from.y0 = std::max(from.y0, frame.y0);
  const int w = (from.width() + kDown - 1) / kDown;
  const int h = (from.height() + kDown - 1) / kDown;
  const auto cells = static_cast<std::size_t>(w) * static_cast<std::size_t>(h);
  std::array<std::vector<float>, 3> planes;
  for (auto &p : planes) p.assign(cells, 0.0f);
  for (int cy = 0; cy < h; ++cy) {
    const int y0 = from.y0 + cy * kDown;
    const int y1 = std::min(y0 + kDown, from.y1);
    for (int cx = 0; cx < w; ++cx) {
      const int x0 = from.x0 + cx * kDown;
      const int x1 = std::min(x0 + kDown, from.x1);
      std::uint32_t r = 0, g = 0, b = 0;
      for (int y = y0; y < y1; ++y) {
        const Pixel *p = m->pixel(x0, y);
        for (int x = x0; x < x1; ++x, ++p) {
          r += *p >> 16U & 0xFFU, g += *p >> 8U & 0xFFU, b += *p & 0xFFU;
        }
      }
      const float k = 1.0f / static_cast<float>((x1 - x0) * (y1 - y0));
      const auto i = static_cast<std::size_t>(cy) * static_cast<std::size_t>(w) + static_cast<std::size_t>(cx);
      planes[0][i] = static_cast<float>(r) * k;
      planes[1][i] = static_cast<float>(g) * k;
      planes[2][i] = static_cast<float>(b) * k;
    }
  }
  for (auto &p : planes) blur_plane(p, w, h, sigma / kDown);

  // Saturation and tint are the same before and after the picture grows.
  Texture small;
  small.levels.push_back({w, h, std::vector<Pixel>(cells)});
  const float tint = static_cast<float>(blur.tint.a) / 255.0f;
  for (std::size_t i = 0; i < cells; ++i) {
    const float r = planes[0][i], g = planes[1][i], b = planes[2][i];
    const float luma = r * 0.2126f + g * 0.7152f + b * 0.0722f;
    const auto channel = [&](float v, std::uint8_t t) {
      const float vivid = std::clamp(luma + (v - luma) * blur.saturation, 0.0f, 255.0f);
      return static_cast<Pixel>(vivid + (static_cast<float>(t) - vivid) * tint + 0.5f);
    };
    small.levels[0].pixels[i] = 0xFF000000U | channel(r, blur.tint.r) << 16U | channel(g, blur.tint.g) << 8U | channel(b, blur.tint.b);
  }
  const ImagePaint picture({}, small, {static_cast<float>(from.x0), static_cast<float>(from.y0), static_cast<float>(w * kDown), static_cast<float>(h * kDown)});
  m->fill(box, 0, &picture);

  if (blur.rim_alpha > 0.001f) {
    const auto at = [&](float k) { return Color{255, 255, 255, static_cast<std::uint8_t>(std::clamp(blur.rim_alpha * k, 0.0f, 1.0f) * 255.0f)}; };
    draw_gradient_border(blur.rect, blur.radius, 1.0f,
                         {blur.rect.x, blur.rect.y, blur.rect.x, blur.rect.y + blur.rect.height, {{0.0f, at(1.0f)}, {1.0f, at(0.35f)}}});
  }
}

void SoftwareCanvas::fill_rect(RectF rect, Radii radius, Color color) {
  if (rect.empty() || color.is_transparent()) {
    return;
  }
  m->fill(Box(m->state().transform, rect, radius), premultiplied(color), nullptr);
}

void SoftwareCanvas::fill_linear_gradient(RectF rect, Radii radius, const LinearGradient &gradient) {
  Transform2D inverse;
  if (rect.empty() || gradient.stops.empty() || !invert(m->state().transform, inverse)) {
    return;
  }
  if (std::hypot(gradient.x1 - gradient.x0, gradient.y1 - gradient.y0) < 1e-4f) {
    fill_rect(rect, radius, gradient.stops.back().color);
    return;
  }
  const LinearPaint with(inverse, gradient);
  m->fill(Box(m->state().transform, rect, radius), 0, &with);
}

void SoftwareCanvas::fill_radial_gradient(RectF rect, Radii radius, const RadialGradient &gradient) {
  Transform2D inverse;
  if (rect.empty() || gradient.stops.empty() || !invert(m->state().transform, inverse)) {
    return;
  }
  const RadialPaint with(inverse, gradient);
  m->fill(Box(m->state().transform, rect, radius), 0, &with);
}

void SoftwareCanvas::draw_borders(RectF rect, const Borders &borders) {
  if (rect.empty()) {
    return;
  }
  const auto shown = [](const BorderEdge &e) { return e.style != BorderStyle::None && e.width > 0.0f && !e.color.is_transparent(); };
  const auto same = [](const BorderEdge &a, const BorderEdge &b) {
    return a.style == b.style && std::abs(a.width - b.width) < 0.01f && a.color.r == b.color.r && a.color.g == b.color.g &&
           a.color.b == b.color.b && a.color.a == b.color.a;
  };
  const Transform2D &t = m->state().transform;
  if (shown(borders.top) && same(borders.top, borders.right) && same(borders.top, borders.bottom) && same(borders.top, borders.left)) {
    const float w = borders.top.width;
    m->fill_ring(Box(t, rect, borders.radius), Box(t, {rect.x + w, rect.y + w, rect.width - 2 * w, rect.height - 2 * w}, shrunk(borders.radius, w)),
                 premultiplied(borders.top.color), nullptr);
    return;
  }
  const auto edge = [&](const BorderEdge &e, RectF r) {
    if (shown(e)) fill_rect(r, {}, e.color);
  };
  edge(borders.top, {rect.x, rect.y, rect.width, borders.top.width});
  edge(borders.bottom, {rect.x, rect.y + rect.height - borders.bottom.width, rect.width, borders.bottom.width});
  edge(borders.left, {rect.x, rect.y, borders.left.width, rect.height});
  edge(borders.right, {rect.x + rect.width - borders.right.width, rect.y, borders.right.width, rect.height});
}

void SoftwareCanvas::draw_gradient_border(RectF rect, Radii radius, float width, const LinearGradient &gradient) {
  Transform2D inverse;
  if (rect.empty() || width <= 0.0f || gradient.stops.empty() || !invert(m->state().transform, inverse)) {
    return;
  }
  const LinearPaint with(inverse, gradient);
  const Transform2D &t = m->state().transform;
  m->fill_ring(Box(t, rect, radius), Box(t, {rect.x + width, rect.y + width, rect.width - 2 * width, rect.height - 2 * width}, shrunk(radius, width)), 0, &with);
}

void SoftwareCanvas::fill_inverted_corner(RectF corner_box, Corner corner, Color color) {
  if (!corner_box.empty() && !color.is_transparent()) {
    m->inverted_corner(corner_box, corner, premultiplied(color), nullptr);
  }
}

void SoftwareCanvas::draw_box_shadow(const BoxShadow &shadow) {
  if (shadow.box.empty() || shadow.color.is_transparent()) {
    return;
  }
  auto &st = m->state();
  const float k = scale_of(st.transform);
  const float grow = shadow.inset ? -shadow.spread : shadow.spread;
  const RectF cast{shadow.box.x + shadow.offset_x - grow, shadow.box.y + shadow.offset_y - grow, shadow.box.width + 2 * grow, shadow.box.height + 2 * grow};
  const Box box(st.transform, shadow.box, shadow.radius);
  if (cast.empty()) {
    if (shadow.inset) m->fill(box, premultiplied(shadow.color), nullptr);
    return;
  }
  const float corner = (shadow.radius.top_left + shadow.radius.top_right + shadow.radius.bottom_right + shadow.radius.bottom_left) * 0.25f;
  const RectI at = device_bounds(st.transform, cast);
  const float radius = corner > 0.0f ? std::max(0.0f, corner + grow) * k : 0.0f;
  const float sigma = std::max(0.5f, shadow.blur * k * 0.5f);
  const ShadowTile &tile = m->shadow_tile(std::min(radius, static_cast<float>(std::min(at.width(), at.height())) * 0.5f), sigma, at.width(), at.height());
  const RectI area = (shadow.inset ? box.bounds() : at.inflate(tile.pad)).intersect(st.clip);
  const Pixel color = premultiplied(shadow.color);
  std::vector<Coverage> shape(m->cover.size());
  Coverage *cover = m->cover.data();
  for (int y = area.y0; y < area.y1; ++y) {
    const Span inside = box.row(y, area.x0, area.x1, shape.data());
    const Coverage *line = tile.alpha.data() + static_cast<std::ptrdiff_t>(ShadowTile::index(y - at.y0, at.height(), tile.height, tile.pad)) * tile.width;
    const auto alpha = [&](int x) -> std::uint32_t { return line[ShadowTile::index(x - at.x0, at.width(), tile.width, tile.pad)]; };
    const auto part = [&](int from, int to, auto &&value) {
      for (int x = from; x < to; ++x) cover[x] = static_cast<Coverage>(value(x));
      if (from < to) m->paint(y, {from, to, to, to}, cover, color, nullptr);
    };
    if (shadow.inset) {
      const bool beside = y < at.y0 - tile.pad || y >= at.y1 + tile.pad;
      part(inside.lo, inside.hi, [&](int x) {
        const bool out = beside || x < at.x0 - tile.pad || x >= at.x1 + tile.pad;
        return mul(inside.at(shape.data(), x), out ? 255U : 255U - alpha(x));
      });
      continue;
    }
    // Not under the box: a translucent window must not show its own shadow.
    const auto value = [&](int x) { return mul(alpha(x), 255U - inside.at(shape.data(), x)); };
    const bool solid = !inside.empty() && inside.full_lo < inside.full_hi;
    part(area.x0, solid ? inside.full_lo : area.x1, value);
    if (solid) part(inside.full_hi, area.x1, value);
  }
}

void SoftwareCanvas::draw_text(const TextDrawParams &params) {
  if (params.text.empty() || params.color.is_transparent() || m->fonts.empty()) {
    return;
  }
  auto &st = m->state();
  auto found = m->fonts.find(params.font_id);
  if (found == m->fonts.end()) {
    found = std::min_element(m->fonts.begin(), m->fonts.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
  }
  const FontId font_id = found->first;
  const Impl::Font &font = *found->second;
  const float size = params.font_size * scale_of(st.transform);
  const Point start = apply(st.transform, params.bounds.x, params.baseline_y);
  // Rows sit on whole pixels: a baseline between two of them blurs the text.
  const float base = std::round(tame(start.y));
  const bool visible = base + size * 0.6f >= static_cast<float>(st.clip.y0) && base - size * 1.4f <= static_cast<float>(st.clip.y1) &&
                       start.x - size <= static_cast<float>(st.clip.x1);
  if (visible && size >= 1.0f && size < 2000.0f && !st.clip.empty()) {
    hb_buffer_clear_contents(m->text);
    hb_buffer_add_utf8(m->text, params.text.data(), static_cast<int>(params.text.size()), 0, static_cast<int>(params.text.size()));
    hb_buffer_guess_segment_properties(m->text);
    hb_shape(font.shaper, m->text, nullptr, 0);
    unsigned int count = 0;
    const hb_glyph_info_t *info = hb_buffer_get_glyph_infos(m->text, &count);
    const hb_glyph_position_t *pos = hb_buffer_get_glyph_positions(m->text, &count);
    const float k = size / font.units;
    const Pixel color = premultiplied(params.color);
    float pen = tame(start.x);
    for (unsigned int i = 0; i < count && pen - size <= static_cast<float>(st.clip.x1); ++i) {
      const float x = pen + static_cast<float>(pos[i].x_offset) * k;
      const float y = base - static_cast<float>(pos[i].y_offset) * k;
      pen += static_cast<float>(pos[i].x_advance) * k;
      const int quarters = static_cast<int>(std::floor(x * 4.0f + 0.5f));
      const int left = quarters >> 2;
      const Impl::Glyph &g = m->glyph(font_id, font, info[i].codepoint, size, quarters & 3);
      const int gx = left + g.x;
      const int gy = static_cast<int>(std::lround(y)) + g.y;
      const RectI area = RectI{gx, gy, gx + g.width, gy + g.height}.intersect(st.clip);
      for (int row = area.y0; row < area.y1 && area.x0 < area.x1; ++row) {
        std::memcpy(m->cover.data() + area.x0, g.alpha.data() + static_cast<std::ptrdiff_t>(row - gy) * g.width + (area.x0 - gx), static_cast<std::size_t>(area.width()));
        m->paint(row, {area.x0, area.x1, area.x1, area.x1}, m->cover.data(), color, nullptr);
      }
    }
  }

  const Color line_color = params.decoration_color.is_transparent() ? params.color : params.decoration_color;
  const float thick = std::max(1.0f, params.font_size * 0.06f);
  const auto line = [&](float y) { fill_rect({params.bounds.x, y - thick * 0.5f, params.bounds.width, thick}, {}, line_color); };
  if (params.underline) line(params.baseline_y + std::max(1.5f, params.font_size * 0.12f));
  if (params.line_through) line(params.baseline_y - params.font_size * 0.30f);
  if (params.overline) line(params.bounds.y + 1.0f);
}

void SoftwareCanvas::draw_image(ImageId image_id, RectF dst_rect, Radii clip_radius, float opacity) {
  if (opacity <= 0.0f) {
    return;
  }
  save();
  multiply_opacity(opacity);
  draw_image_region(image_id, dst_rect, dst_rect, clip_radius);
  restore();
}

void SoftwareCanvas::draw_image_region(ImageId image_id, RectF image_rect, RectF dst, Radii radii) {
  Transform2D inverse;
  Texture *texture = m->texture(image_id);
  if (texture == nullptr || dst.empty() || image_rect.empty() || !invert(m->state().transform, inverse)) {
    return;
  }
  const ImagePaint with(inverse, *texture, image_rect);
  m->fill(Box(m->state().transform, dst, radii), 0, &with);
}

void SoftwareCanvas::draw_image_inverted_corner(ImageId image_id, RectF image_rect, RectF corner_box, Corner corner) {
  Transform2D inverse;
  Texture *texture = m->texture(image_id);
  if (texture == nullptr || corner_box.empty() || image_rect.empty() || !invert(m->state().transform, inverse)) {
    return;
  }
  const ImagePaint with(inverse, *texture, image_rect);
  m->inverted_corner(corner_box, corner, 0, &with);
}

void SoftwareCanvas::upload_image(ImageId image_id, const ImageBitmap &bitmap) {
  if (!bitmap.valid()) {
    return;
  }
  Texture &t = m->images[image_id];
  t.used = m->frame;
  const int w = static_cast<int>(bitmap.width);
  const int h = static_cast<int>(bitmap.height);
  if (!t.levels.empty() && t.generation == bitmap.generation && t.levels[0].width == w && t.levels[0].height == h) {
    return;
  }
  const std::size_t count = std::size_t{bitmap.width} * bitmap.height;
  t.generation = bitmap.generation;
  t.levels.assign(1, Level{w, h, {}});
  auto &out = t.levels[0].pixels;
  out.resize(count);
  const std::uint8_t *p = bitmap.rgba.data();
  for (std::size_t i = 0; i < count; ++i, p += 4) {
    out[i] = p[3] == 255 || bitmap.premultiplied
                 ? Pixel{p[3]} << 24U | Pixel{p[0]} << 16U | Pixel{p[1]} << 8U | Pixel{p[2]}
                 : premultiplied(p[0], p[1], p[2], p[3]);
  }
}

void SoftwareCanvas::release_image(ImageId image_id) { m->images.erase(image_id); }

void SoftwareCanvas::draw_scrollbar(RectF track_rect, RectF thumb_rect, Color track_color, Color thumb_color, bool thin) {
  if (!thin) fill_rect(track_rect, {}, track_color);
  const float r = std::min(thumb_rect.width, thumb_rect.height) * 0.5f;
  fill_rect(thumb_rect, {r, r, r, r}, thumb_color);
}

void SoftwareCanvas::draw_checkbox_mark(RectF rect, Color color) {
  if (rect.empty() || color.is_transparent()) {
    return;
  }
  const Point points[] = {{rect.x + rect.width * 0.2f, rect.y + rect.height * 0.52f}, {rect.x + rect.width * 0.42f, rect.y + rect.height * 0.76f},
                          {rect.x + rect.width * 0.82f, rect.y + rect.height * 0.26f}};
  m->stroke(points, std::max(1.5f, std::min(rect.width, rect.height) * 0.14f), color);
}

void SoftwareCanvas::draw_combobox_chevron(RectF rect, Color color) {
  if (rect.empty() || color.is_transparent()) {
    return;
  }
  const Point points[] = {{rect.x + rect.width * 0.25f, rect.y + rect.height * 0.38f}, {rect.x + rect.width * 0.50f, rect.y + rect.height * 0.65f},
                          {rect.x + rect.width * 0.75f, rect.y + rect.height * 0.38f}};
  m->stroke(points, std::max(1.5f, std::min(rect.width, rect.height) * 0.12f), color);
}

} // namespace giraffa::raster
