#include "photo.hxx"

#include <foundation/datatypes.hxx>
#include <foundation/files.hxx>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <new>
#include <set>
#include <utility>

namespace giraffa::viewer {

namespace {

constexpr double kLeast = 1.0 / 64, kMost = 64;
/// From here on a pixel is a square: whoever is that near looks at pixels.
constexpr double kSquares = 3;
constexpr std::uint32_t kBack = 0xFF1C1A1A; // R, G, B, A from the lowest byte
constexpr std::uint32_t kLightCheck = 0xFF9A9A9A, kDarkCheck = 0xFF6E6E6E;
constexpr std::uint32_t kCheck = 8;

std::uint32_t load(const std::uint8_t *p) noexcept {
  std::uint32_t v;
  std::memcpy(&v, p, 4);
  return v;
}

/// a + (b - a) * t / 256, in each of the four bytes.
std::uint32_t mix(std::uint32_t a, std::uint32_t b, std::uint32_t t) noexcept {
  constexpr std::uint32_t kOdd = 0x00FF00FF;
  const std::uint32_t low = ((a & kOdd) * (256 - t) + (b & kOdd) * t) >> 8 & kOdd;
  const std::uint32_t high = ((a >> 8 & kOdd) * (256 - t) + (b >> 8 & kOdd) * t) & ~kOdd;
  return low | high;
}

/// `c`, multiplied by its alpha, over an opaque `under`.
std::uint32_t over(std::uint32_t c, std::uint32_t under) noexcept {
  const std::uint32_t rest = 256 - (c >> 24) - (c >> 31);
  constexpr std::uint32_t kOdd = 0x00FF00FF;
  const std::uint32_t low = (under & kOdd) * rest >> 8 & kOdd;
  const std::uint32_t high = (under >> 8 & kOdd) * rest & ~kOdd;
  return (c + (low | high)) | 0xFF000000;
}

Photo::Level half(const Photo::Level &from) {
  Photo::Level to;
  to.width = std::max(1U, (from.width + 1) / 2);
  to.height = std::max(1U, (from.height + 1) / 2);
  to.rgba.resize(static_cast<std::size_t>(to.width) * to.height * 4);
  std::uint8_t *out = to.rgba.data();
  for (std::uint32_t y = 0; y < to.height; ++y) {
    const std::uint8_t *a = from.rgba.data() + static_cast<std::size_t>(y) * 2 * from.width * 4;
    const std::uint8_t *b = y * 2 + 1 < from.height ? a + static_cast<std::size_t>(from.width) * 4 : a;
    for (std::uint32_t x = 0; x < to.width; ++x, out += 4) {
      const std::size_t left = static_cast<std::size_t>(x) * 8, right = x * 2 + 1 < from.width ? left + 4 : left;
      for (int c = 0; c < 4; ++c) {
        out[c] = static_cast<std::uint8_t>((a[left + c] + a[right + c] + b[left + c] + b[right + c] + 2) / 4);
      }
    }
  }
  return to;
}

} // namespace

Photo::Photo(std::uint32_t width, std::uint32_t height, std::vector<std::uint8_t> rgba) {
  for (std::size_t i = 3; i < rgba.size() && m_Opaque; i += 4) m_Opaque = rgba[i] == 255;
  if (!m_Opaque) {
    for (std::size_t i = 0; i + 3 < rgba.size(); i += 4) {
      for (int c = 0; c < 3; ++c) rgba[i + c] = static_cast<std::uint8_t>((rgba[i + c] * rgba[i + 3] + 127) / 255);
    }
  }
  m_Levels.push_back({width, height, std::move(rgba)});
  while (m_Levels.back().width > 1 || m_Levels.back().height > 1) m_Levels.push_back(half(m_Levels.back()));
}

foundation::Result<std::shared_ptr<const Photo>> open_photo(const std::string &path) try {
  using namespace foundation;
  const auto object = DataTypes::shared().open(path);
  if (!object) return object.error();
  const auto picture = object_cast<PictureObject>(*object);
  if (!picture) return Error{Error::Kind::Unsupported, "this is not a picture", (*object)->format()};
  if (const auto done = picture->decode(); !done) return done.error();
  const auto width = picture->width(), height = picture->height();
  auto pixels = picture->take_pixels();
  if (width == 0 || height == 0 || pixels.size() != static_cast<std::size_t>(width) * height * 4) {
    return Error{Error::Kind::BadData, "the picture has no pixels", (*object)->format()};
  }
  return std::shared_ptr<const Photo>(std::make_shared<Photo>(width, height, std::move(pixels)));
} catch (const std::bad_alloc &) {
  return foundation::Error{foundation::Error::Kind::NoMemory, "there is not enough memory", path};
}

// ---- Where it lies ----

double View::fitting() const noexcept {
  const double w = m_Turns & 1 ? m_PictureH : m_PictureW, h = m_Turns & 1 ? m_PictureW : m_PictureH;
  return std::min({1.0, m_WindowW / w, m_WindowH / h});
}

/// In the middle along the side it does not fill, without a gap along the other.
void View::settle() {
  const auto place = [](double at, double shown, double window) {
    return shown <= window ? (window - shown) / 2 : std::clamp(at, window - shown, 0.0);
  };
  m_X = place(m_X, shown_w(), m_WindowW);
  m_Y = place(m_Y, shown_h(), m_WindowH);
}

void View::show(std::uint32_t width, std::uint32_t height) {
  m_PictureW = std::max(width, 1U);
  m_PictureH = std::max(height, 1U);
  m_Turns = 0;
  fit();
}

void View::resize(std::uint32_t width, std::uint32_t height) {
  // What was in the middle stays there.
  m_X += (static_cast<double>(std::max(width, 1U)) - m_WindowW) / 2;
  m_Y += (static_cast<double>(std::max(height, 1U)) - m_WindowH) / 2;
  m_WindowW = std::max(width, 1U);
  m_WindowH = std::max(height, 1U);
  if (m_Fitted) fit();
  else settle();
}

void View::fit() {
  m_Zoom = fitting();
  m_Fitted = true;
  settle();
}

void View::zoom_to(double zoom, double x, double y) {
  zoom = std::clamp(zoom, std::min(kLeast, fitting()), kMost);
  m_X = x - (x - m_X) * zoom / m_Zoom;
  m_Y = y - (y - m_Y) * zoom / m_Zoom;
  m_Zoom = zoom;
  m_Fitted = false;
  settle();
}

void View::zoom_by(double factor, double x, double y) {
  const double next = m_Zoom * factor;
  const bool passes = (m_Zoom < 1 && next > 1) || (m_Zoom > 1 && next < 1);
  zoom_to(passes ? 1 : next, x, y);
}

void View::rotate(int quarters) {
  // The middle of the window turns around itself.
  const double half_w = m_WindowW / 2.0, half_h = m_WindowH / 2.0;
  for (int i = ((quarters % 4) + 4) % 4; i > 0; --i) {
    const double x = half_w - m_X, y = half_h - m_Y; // of the middle, from the corner
    const double height = shown_h();
    m_Turns = (m_Turns + 1) & 3;
    m_X = half_w - (height - y);
    m_Y = half_h - x;
  }
  if (m_Fitted) fit();
  else settle();
}

bool View::pan(double dx, double dy) {
  const double x = m_X, y = m_Y;
  m_X += dx;
  m_Y += dy;
  settle();
  return std::abs(m_X - x) > 0.01 || std::abs(m_Y - y) > 0.01;
}

void View::clear(std::uint8_t *out, std::uint32_t width, std::uint32_t height, std::size_t stride) {
  for (std::uint32_t y = 0; y < height; ++y) {
    for (std::uint32_t x = 0; x < width; ++x) std::memcpy(out + y * stride + x * std::size_t{4}, &kBack, 4);
  }
}

void View::draw(const Photo &photo, std::uint8_t *out, std::size_t stride) const {
  // On whole pixels of the window: at 1:1 a pixel is a pixel.
  const auto left = std::llround(m_X), top = std::llround(m_Y);
  const auto right = left + std::max(1LL, std::llround(shown_w())), bottom = top + std::max(1LL, std::llround(shown_h()));
  const auto x0 = static_cast<std::uint32_t>(std::clamp<long long>(left, 0, m_WindowW));
  const auto x1 = static_cast<std::uint32_t>(std::clamp<long long>(right, 0, m_WindowW));
  const auto y0 = static_cast<std::uint32_t>(std::clamp<long long>(top, 0, m_WindowH));
  const auto y1 = static_cast<std::uint32_t>(std::clamp<long long>(bottom, 0, m_WindowH));

  // The smallest copy that still has a pixel for each of the window's.
  std::size_t which = 0;
  while (which + 1 < photo.levels().size() && m_Zoom * static_cast<double>(2ULL << which) <= 1) ++which;
  const Photo::Level &from = photo.levels()[which];
  const double step = 1 / (m_Zoom * static_cast<double>(1ULL << which)); // of the copy's pixels, for one of the window
  const bool smooth = step != 1 && m_Zoom < kSquares;

  // A place in the copy is a number with 32 bits after the point. (u, v) goes
  // along the rows of the file, whichever way they lie in the window.
  constexpr double kOne = 4294967296.0;
  const auto fixed = [](double v) { return static_cast<std::int64_t>(std::llround(v * kOne)); };
  const std::int64_t along = fixed(step);
  const std::int64_t du = m_Turns == 0 ? along : m_Turns == 2 ? -along : 0;
  const std::int64_t dv = m_Turns == 1 ? -along : m_Turns == 3 ? along : 0;
  // The copies round odd sizes up, so the far edge is counted from the picture's.
  const double far_u = photo.width() / static_cast<double>(1ULL << which);
  const double far_v = photo.height() / static_cast<double>(1ULL << which);
  const std::int64_t last_x = from.width - 1, last_y = from.height - 1;

  for (std::uint32_t y = 0; y < m_WindowH; ++y) {
    std::uint8_t *row = out + y * stride;
    if (y < y0 || y >= y1) {
      for (std::uint32_t x = 0; x < m_WindowW; ++x) std::memcpy(row + x * std::size_t{4}, &kBack, 4);
      continue;
    }
    for (std::uint32_t x = 0; x < x0; ++x) std::memcpy(row + x * std::size_t{4}, &kBack, 4);
    for (std::uint32_t x = x1; x < m_WindowW; ++x) std::memcpy(row + x * std::size_t{4}, &kBack, 4);

    const double px = (static_cast<double>(x0 - left) + 0.5) * step, py = (static_cast<double>(y - top) + 0.5) * step;
    const double at_u = m_Turns == 0 ? px : m_Turns == 1 ? py : m_Turns == 2 ? far_u - px : far_u - py;
    const double at_v = m_Turns == 0 ? py : m_Turns == 1 ? far_v - px : m_Turns == 2 ? far_v - py : px;
    std::int64_t u = fixed(at_u - (smooth ? 0.5 : 0)), v = fixed(at_v - (smooth ? 0.5 : 0));
    const auto pixel = [&](std::int64_t at_x, std::int64_t at_y) {
      return load(from.rgba.data() + static_cast<std::size_t>(at_y * from.width + at_x) * 4);
    };
    for (std::uint32_t x = x0; x < x1; ++x, u += du, v += dv) {
      const std::int64_t column = u >> 32, line = v >> 32;
      const std::int64_t cx = std::clamp<std::int64_t>(column, 0, last_x), cy = std::clamp<std::int64_t>(line, 0, last_y);
      std::uint32_t c = pixel(cx, cy);
      if (smooth) {
        const std::int64_t nx = std::clamp<std::int64_t>(column + 1, 0, last_x);
        const std::int64_t ny = std::clamp<std::int64_t>(line + 1, 0, last_y);
        const auto tx = static_cast<std::uint32_t>(u >> 24 & 0xFF), ty = static_cast<std::uint32_t>(v >> 24 & 0xFF);
        c = mix(mix(c, pixel(nx, cy), tx), mix(pixel(cx, ny), pixel(nx, ny), tx), ty);
      }
      if (!photo.opaque()) {
        c = over(c, (x / kCheck + y / kCheck) % 2 == 0 ? kLightCheck : kDarkCheck);
      }
      std::memcpy(row + x * std::size_t{4}, &c, 4);
    }
  }
}

// ---- The folder ----

Album Album::around(const std::string &path) {
  Album out;
  std::set<std::string> known;
  for (const auto &kind : foundation::DataTypes::shared().all()) {
    if (kind.family == "image/*") known.insert(kind.extensions.begin(), kind.extensions.end());
  }
  const std::string name = foundation::files::name_of(path);
  const std::string folder = path.size() > name.size() ? path.substr(0, path.size() - name.size()) : "";
  if (const auto files = foundation::files::list(folder.empty() ? "." : folder)) {
    for (const auto &file : *files) {
      const bool opened = file.name == name;
      if (file.directory || (!opened && (file.name.starts_with('.') || !known.contains(foundation::files::extension_of(file.name))))) continue;
      if (opened) out.m_At = out.m_Paths.size();
      out.m_Paths.push_back(opened ? path : folder + file.name);
    }
  }
  // A folder that is not shown, or a file that is gone: it is alone.
  if (out.m_Paths.empty() || out.path() != path) {
    out.m_Paths = {path};
    out.m_At = 0;
  }
  return out;
}

void Album::move(std::ptrdiff_t by) noexcept {
  const auto n = static_cast<std::ptrdiff_t>(m_Paths.size());
  if (n > 0) m_At = static_cast<std::size_t>(((static_cast<std::ptrdiff_t>(m_At) + by) % n + n) % n);
}

} // namespace giraffa::viewer
