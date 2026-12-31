#include <giraffa/backend/software_renderer.hxx>

#include <lunasvg.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <string>
#include <string_view>

namespace giraffa::backend {
namespace {

using raster::RectI;

constexpr int kPointerSize = 24;

/// A pointer drawn in a 24x24 box; the hot spot is the pixel that points.
struct PointerArt {
  std::string_view shape; // SVG elements
  int hot_x;
  int hot_y;
};

// White with a dark edge: seen on any background.
constexpr std::string_view kArrow =
    R"(<path d="M4 2v17l4.2-3.9 2.7 6.2 3-1.3-2.7-6.1H17z"/>)";
constexpr std::string_view kHand =
    R"(<path d="M9 2.5c1 0 1.7.8 1.7 1.7V10c.3-.5.8-.8 1.4-.8.8 0 1.4.5 1.6 1.2.3-.3.7-.5 1.1-.5.8 0 1.4.5 1.6 1.2.2-.1.5-.2.8-.2.9 0 1.6.7 1.6 1.6v4.3c0 3-2 5-5 5h-1.6c-1.900 0-3.200-.8-4.200-2.300L4.200 14.400c-.5-.8-.3-1.700.4-2.200.7-.4 1.500-.3 2.100.3l.6.7V4.200c0-.9.7-1.700 1.700-1.700z"/>)";
constexpr std::string_view kBeam =
    R"(<path d="M8 3h3l1 1 1-1h3v2h-2.500l-.5.5v13l.5.5H16v2h-3l-1-1-1 1H8v-2h2.500l.5-.5v-13l-.5-.5H8z"/>)";
constexpr std::string_view kMove =
    R"(<path d="M12 1.500l3.500 4H13V11h5.500V8.500l4 3.500-4 3.500V13H13v5.500h2.500l-3.500 4-3.500-4H11V13H5.500v2.500l-4-3.500 4-3.500V11H11V5.500H8.500z"/>)";
constexpr std::string_view kVertical =
    R"(<path d="M12 2l4.500 5H13.300v10h3.200L12 22l-4.500-5h3.200V7H7.500z"/>)";
constexpr std::string_view kHorizontal =
    R"(<path d="M2 12l5-4.500v3.200h10V7.500l5 4.500-5 4.500v-3.200H7v3.200z"/>)";
constexpr std::string_view kDiagonalDown = // north-west to south-east
    R"(<path d="M4.500 4.500h7L9.200 6.800l8 8 2.300-2.300v7h-7l2.300-2.300-8-8-2.300 2.300z"/>)";
constexpr std::string_view kDiagonalUp =
    R"(<path d="M19.500 4.500v7l-2.300-2.300-8 8 2.300 2.300h-7v-7l2.300 2.300 8-8-2.300-2.300z"/>)";
constexpr std::string_view kNo =
    R"(<path fill-rule="evenodd" d="M12 3a9 9 0 100 18 9 9 0 000-18zm0 2.600c1.400 0 2.700.4 3.700 1.200l-8.900 8.900A6.400 6.400 0 0112 5.600zm0 12.800c-1.400 0-2.700-.4-3.700-1.200l8.900-8.900A6.400 6.400 0 0112 18.400z"/>)";
constexpr std::string_view kCross =
    R"(<path d="M11 2h2v9h9v2h-9v9h-2v-9H2v-2h9z"/>)";

PointerArt art_of(input::CursorShape shape) {
  using enum input::CursorShape;
  switch (shape) {
  case Pointer:
  case Grab:
  case Grabbing:
    return {kHand, 9, 3};
  case Text:
    return {kBeam, 12, 12};
  case Move:
    return {kMove, 12, 12};
  case ResizeN:
  case ResizeS:
    return {kVertical, 12, 12};
  case ResizeE:
  case ResizeW:
    return {kHorizontal, 12, 12};
  case ResizeNW:
  case ResizeSE:
    return {kDiagonalDown, 12, 12};
  case ResizeNE:
  case ResizeSW:
    return {kDiagonalUp, 12, 12};
  case NotAllowed:
    return {kNo, 12, 12};
  case Crosshair:
    return {kCross, 12, 12};
  case Default:
    break;
  }
  return {kArrow, 4, 2};
}

inline std::uint32_t over(std::uint32_t src, std::uint32_t dst) noexcept {
  const std::uint32_t k = 255U - (src >> 24U);
  std::uint32_t out = 0xFF000000U;
  for (const unsigned shift : {0U, 8U, 16U}) {
    const std::uint32_t t = (dst >> shift & 0xFFU) * k + 128U;
    out |= std::min(255U, (src >> shift & 0xFFU) + ((t + (t >> 8U)) >> 8U)) << shift;
  }
  return out;
}

} // namespace

bool SoftwareRenderer::register_font(raster::FontId font_id, std::span<const std::uint8_t> font_bytes) {
  return m_Canvas.register_font(font_id, font_bytes);
}

void SoftwareRenderer::resize(int width, int height) {
  m_Width = std::max(width, 0);
  m_Height = std::max(height, 0);
  m_Scene.assign(static_cast<std::size_t>(m_Width) * static_cast<std::size_t>(m_Height), 0xFF000000U);
  m_Row.assign(static_cast<std::size_t>(m_Width), 0);
  m_Damage.reset();
  m_OutputLost = true;
}

void SoftwareRenderer::set_cursor(input::CursorShape shape) { m_Shape = shape; }

void SoftwareRenderer::move_cursor(float x, float y) {
  m_PointerX = x;
  m_PointerY = y;
}

const SoftwareRenderer::Pointer &SoftwareRenderer::pointer_picture() {
  const auto [it, fresh] = m_Pointers.try_emplace(m_Shape);
  Pointer &p = it->second;
  if (!fresh) {
    return p;
  }
  const PointerArt art = art_of(m_Shape);
  std::string svg = R"(<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><g fill="#fff" stroke="#10151f" stroke-width="1.6" stroke-linejoin="round" paint-order="stroke">)";
  // A wide dark line first, the white shape on it.
  svg.append(art.shape).append(R"(</g><g fill="#fff">)").append(art.shape).append("</g></svg>");
  if (const auto doc = lunasvg::Document::loadFromData(svg)) {
    const auto bitmap = doc->renderToBitmap(kPointerSize, kPointerSize);
    if (!bitmap.isNull()) {
      p.width = bitmap.width();
      p.height = bitmap.height();
      p.hot_x = art.hot_x;
      p.hot_y = art.hot_y;
      p.pixels.resize(static_cast<std::size_t>(p.width) * static_cast<std::size_t>(p.height));
      for (int y = 0; y < p.height; ++y) {
        std::memcpy(p.pixels.data() + static_cast<std::ptrdiff_t>(y) * p.width,
                    bitmap.data() + static_cast<std::ptrdiff_t>(y) * bitmap.stride(),
                    static_cast<std::size_t>(p.width) * 4);
      }
    }
  }
  return p;
}

RectI SoftwareRenderer::pointer_rect() {
  const Pointer &p = pointer_picture();
  const int x = static_cast<int>(std::floor(m_PointerX)) - p.hot_x;
  const int y = static_cast<int>(std::floor(m_PointerY)) - p.hot_y;
  return RectI{x, y, x + p.width, y + p.height}.intersect({0, 0, m_Width, m_Height});
}

void SoftwareRenderer::set_post_process(const raster::PostProcessParams &params) {
  const auto same = [](const raster::PostProcessParams &a, const raster::PostProcessParams &b) {
    return a.warmth == b.warmth && a.brightness == b.brightness && a.contrast == b.contrast &&
           a.saturation == b.saturation && a.vignette == b.vignette;
  };
  if (same(params, m_Post)) {
    return;
  }
  m_Post = params;
  m_OutputLost = true;
  if (m_ToLinear[255] == 0.0f) {
    for (std::size_t i = 0; i < m_ToLinear.size(); ++i) {
      const float c = static_cast<float>(i) / 255.0f;
      m_ToLinear[i] = c < 0.04045f ? c / 12.92f : std::pow((c + 0.055f) / 1.055f, 2.4f);
    }
    // Indexed by the square root: dark tones need the finer steps.
    for (std::size_t i = 0; i < m_FromLinear.size(); ++i) {
      const float root = static_cast<float>(i) / static_cast<float>(m_FromLinear.size() - 1);
      const float c = root * root;
      const float s = c < 0.0031308f ? c * 12.92f : 1.055f * std::pow(c, 1.0f / 2.4f) - 0.055f;
      m_FromLinear[i] = static_cast<std::uint8_t>(std::clamp(s, 0.0f, 1.0f) * 255.0f + 0.5f);
    }
  }
  // Without these two every channel goes its own way: three tables say it all.
  m_ByChannel = params.saturation == 1.0f && params.vignette <= 1e-4f;
  if (m_ByChannel) {
    std::array<std::uint32_t, 256> greys{};
    for (std::uint32_t i = 0; i < 256; ++i) {
      greys[i] = i * 0x010101U;
    }
    correct_exactly(greys.data(), 0, 0, 256);
    for (std::size_t i = 0; i < 256; ++i) {
      m_Red[i] = greys[i] & 0xFFFF0000U;
      m_Green[i] = greys[i] & 0xFF00U;
      m_Blue[i] = greys[i] & 0xFFU;
    }
  }
}

void SoftwareRenderer::correct(std::uint32_t *row, int x0, int y, int count) const {
  if (!m_ByChannel) {
    correct_exactly(row, x0, y, count);
    return;
  }
  for (int i = 0; i < count; ++i) {
    const std::uint32_t v = row[i];
    row[i] = m_Red[v >> 16U & 0xFFU] | m_Green[v >> 8U & 0xFFU] | m_Blue[v & 0xFFU];
  }
}

/// The same steps as shaders/post_process.frag.
void SoftwareRenderer::correct_exactly(std::uint32_t *row, int x0, int y, int count) const {
  const float warmth = std::clamp(m_Post.warmth, 0.0f, 1.0f);
  const float bright = std::pow(std::clamp(m_Post.brightness, 0.05f, 2.0f), 1.6f);
  const float gain[3] = {bright, bright * (1.0f - 0.20f * warmth), bright * (1.0f - 0.46f * warmth)};
  const float saturation = std::clamp(m_Post.saturation, 0.0f, 2.5f);
  const float contrast = std::clamp(m_Post.contrast, 0.25f, 2.5f);
  const float vignette = std::clamp(m_Post.vignette, 0.0f, 1.0f);
  const float cy = (static_cast<float>(y) + 0.5f) / static_cast<float>(m_Height) * 2.0f - 1.0f;
  const auto encode = [&](float v) {
    const float s = m_FromLinear[static_cast<std::size_t>(std::sqrt(std::clamp(v, 0.0f, 1.0f)) * 4095.0f + 0.5f)];
    return static_cast<std::uint32_t>(std::clamp((s - 127.5f) * contrast + 127.5f, 0.0f, 255.0f) + 0.5f);
  };
  for (int i = 0; i < count; ++i) {
    float r = m_ToLinear[row[i] >> 16U & 0xFFU] * gain[0];
    float g = m_ToLinear[row[i] >> 8U & 0xFFU] * gain[1];
    float b = m_ToLinear[row[i] & 0xFFU] * gain[2];
    const float luma = r * 0.2126f + g * 0.7152f + b * 0.0722f;
    r = luma + (r - luma) * saturation;
    g = luma + (g - luma) * saturation;
    b = luma + (b - luma) * saturation;
    if (vignette > 1e-4f) {
      const float cx = (static_cast<float>(x0 + i) + 0.5f) / static_cast<float>(m_Width) * 2.0f - 1.0f;
      const float edge = std::clamp(1.0f - (cx * cx + cy * cy) * 0.35f, 0.4f, 1.0f);
      const float k = 1.0f + (edge - 1.0f) * vignette;
      r *= k, g *= k, b *= k;
    }
    row[i] = 0xFF000000U | encode(r) << 16U | encode(g) << 8U | encode(b);
  }
}

std::vector<RectI> SoftwareRenderer::render(const raster::DisplayList *list) {
  const RectI screen{0, 0, m_Width, m_Height};
  std::vector<RectI> changed;
  if (screen.empty()) {
    return changed;
  }
  if (list != nullptr) {
    set_post_process(list->post_process());
    changed = m_Damage.update(*list, screen);
    m_Canvas.sweep_unused_images();
    list->upload_images(m_Canvas); // all of them: the frame's images are in use
    for (const RectI &rect : changed) {
      for (int y = rect.y0; y < rect.y1; ++y) {
        std::fill_n(m_Scene.data() + static_cast<std::ptrdiff_t>(y) * m_Width + rect.x0, rect.width(), 0xFF000000U);
      }
      m_Canvas.begin_frame({m_Scene.data(), m_Width, m_Height, m_Width}, rect);
      list->replay_commands(m_Canvas);
      m_Canvas.end_frame();
    }
  }
  const RectI pointer = pointer_rect();
  if (m_OutputLost) {
    changed.assign(1, screen);
  } else if (!(pointer == m_PointerShown) || m_Shape != m_ShapeShown) {
    for (const RectI &r : {m_PointerShown, pointer}) {
      if (!r.empty()) changed.push_back(r);
    }
  }
  m_PointerShown = pointer;
  m_ShapeShown = m_Shape;
  m_OutputLost = false;
  return changed;
}

void SoftwareRenderer::copy_out(RectI rect, std::uint32_t *screen, int pitch, PixelOrder order) {
  rect = rect.intersect({0, 0, m_Width, m_Height});
  const Pointer &p = pointer_picture();
  const int px = static_cast<int>(std::floor(m_PointerX)) - p.hot_x;
  const int py = static_cast<int>(std::floor(m_PointerY)) - p.hot_y;
  const RectI on = m_PointerShown.intersect(rect);
  const bool plain = m_Post.is_identity();
  for (int y = rect.y0; y < rect.y1; ++y) {
    const std::uint32_t *from = m_Scene.data() + static_cast<std::ptrdiff_t>(y) * m_Width + rect.x0;
    std::uint32_t *to = screen + static_cast<std::ptrdiff_t>(y) * pitch + rect.x0;
    const auto count = static_cast<std::size_t>(rect.width());
    const bool with_pointer = !on.empty() && y >= on.y0 && y < on.y1;
    if (plain && !with_pointer && order == PixelOrder::Bgrx) {
      std::memcpy(to, from, count * 4);
      continue;
    }
    // Finished in ordinary memory: reading a screen buffer back is slow.
    std::uint32_t *row = m_Row.data();
    std::memcpy(row, from, count * 4);
    if (!plain) {
      correct(row, rect.x0, y, rect.width());
    }
    if (with_pointer) {
      const std::uint32_t *art = p.pixels.data() + static_cast<std::ptrdiff_t>(y - py) * p.width - px;
      for (int x = on.x0; x < on.x1; ++x) {
        row[x - rect.x0] = over(art[x], row[x - rect.x0]);
      }
    }
    if (order == PixelOrder::Rgbx) {
      for (std::size_t i = 0; i < count; ++i) {
        const std::uint32_t v = row[i];
        row[i] = (v & 0xFF00FF00U) | (v >> 16U & 0xFFU) | (v & 0xFFU) << 16U;
      }
    }
    std::memcpy(to, row, count * 4);
  }
}

} // namespace giraffa::backend
