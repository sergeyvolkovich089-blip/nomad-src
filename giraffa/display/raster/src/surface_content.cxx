#include <giraffa/raster/surface_content.hxx>

#include <algorithm>
#include <cmath>
#include <cstring>

namespace giraffa::raster {

// ============================================================================
// PixelSurfaceContent
// ============================================================================

bool PixelSurfaceContent::commit_pixels(std::uint32_t width,
                                        std::uint32_t height,
                                        std::uint32_t stride,
                                        protocol::PixelFormat format,
                                        std::span<const std::uint8_t> bytes) {
  if (width == 0 || height == 0 || format == protocol::PixelFormat::Unknown) {
    return false;
  }
  const std::size_t row_bytes = static_cast<std::size_t>(width) * 4U;
  if (stride < row_bytes) {
    return false;
  }
  const std::size_t required =
      static_cast<std::size_t>(stride) * static_cast<std::size_t>(height - 1) +
      row_bytes;
  if (bytes.size() < required) {
    return false;
  }

  m_Frame.width = width;
  m_Frame.height = height;
  m_Frame.stride = stride;
  m_Frame.format = format;
  m_Frame.data.assign(bytes.data(), bytes.data() + required);
  ++m_Frame.generation;
  find_edge();
  return true;
}

void PixelSurfaceContent::find_edge() {
  // A few pixels of the first row, a margin away from its ends.
  constexpr std::uint32_t kLook = 32;
  m_Edge.reset();
  const bool bgr = m_Frame.format == protocol::PixelFormat::BGRA8888 || m_Frame.format == protocol::PixelFormat::XRGB8888;
  const bool solid = m_Frame.format == protocol::PixelFormat::XRGB8888;
  const auto at = [&](std::uint32_t i) {
    const std::uint32_t x = (2 * i + 1) * m_Frame.width / (2 * kLook);
    const std::uint8_t *p = m_Frame.data.data() + static_cast<std::size_t>(x) * 4U;
    return Color{p[bgr ? 2 : 0], p[1], p[bgr ? 0 : 2], solid ? std::uint8_t{255} : p[3]};
  };
  const auto near = [](Color a, Color b) {
    return std::abs(a.r - b.r) + std::abs(a.g - b.g) + std::abs(a.b - b.b) < 24;
  };
  for (const std::uint32_t pick : {kLook / 2, kLook / 4, kLook * 3 / 4}) {
    const Color c = at(pick);
    if (c.a < 250) continue;
    std::uint32_t same = 0;
    for (std::uint32_t i = 0; i < kLook; ++i) same += near(at(i), c) ? 1U : 0U;
    if (same * 4 >= kLook * 3) {
      m_Edge = Color{c.r, c.g, c.b, 255};
      return;
    }
  }
}

const ImageBitmap &PixelSurfaceContent::rgba_bitmap() const {
  if (!m_Frame.valid()) {
    m_RgbaCache = {};
    return m_RgbaCache;
  }
  if (m_RgbaCacheGen == m_Frame.generation && m_RgbaCache.valid()) {
    return m_RgbaCache;
  }

  const std::size_t row_bytes = static_cast<std::size_t>(m_Frame.width) * 4U;
  m_RgbaCache.width = m_Frame.width;
  m_RgbaCache.height = m_Frame.height;
  m_RgbaCache.rgba.resize(row_bytes * m_Frame.height);
  m_RgbaCache.generation = m_Frame.generation;
  m_RgbaCache.premultiplied = m_WaylandPixels;

  for (std::uint32_t y = 0; y < m_Frame.height; ++y) {
    const std::uint8_t *srow =
        m_Frame.data.data() + static_cast<std::size_t>(y) * m_Frame.stride;
    std::uint8_t *drow =
        m_RgbaCache.rgba.data() + static_cast<std::size_t>(y) * row_bytes;

    if (m_Frame.format == protocol::PixelFormat::RGBA8888) {
      std::memcpy(drow, srow, row_bytes);
      continue;
    }

    for (std::uint32_t x = 0; x < m_Frame.width; ++x) {
      const std::uint8_t *sp = srow + x * 4U;
      std::uint8_t *dp = drow + x * 4U;
      switch (m_Frame.format) {
      case protocol::PixelFormat::BGRA8888:
        dp[0] = sp[2];
        dp[1] = sp[1];
        dp[2] = sp[0];
        dp[3] = sp[3];
        break;
      case protocol::PixelFormat::RGBX8888:
        dp[0] = sp[0];
        dp[1] = sp[1];
        dp[2] = sp[2];
        dp[3] = 255;
        break;
      case protocol::PixelFormat::BGRX8888:
        dp[0] = sp[2];
        dp[1] = sp[1];
        dp[2] = sp[0];
        dp[3] = 255;
        break;
      case protocol::PixelFormat::ARGB8888:
        dp[0] = sp[1];
        dp[1] = sp[2];
        dp[2] = sp[3];
        dp[3] = sp[0];
        break;
      case protocol::PixelFormat::XRGB8888:
        dp[0] = sp[1];
        dp[1] = sp[2];
        dp[2] = sp[3];
        dp[3] = 255;
        break;
      case protocol::PixelFormat::RGBA8888:
      case protocol::PixelFormat::Unknown:
      default:
        break;
      }
    }
  }

  m_RgbaCacheGen = m_Frame.generation;
  return m_RgbaCache;
}

void PixelSurfaceContent::paint(ICanvas2D &canvas, RectF dst_rect,
                                Radii clip_radius) {
  if (!m_Frame.valid() || dst_rect.empty()) {
    return;
  }
  const auto &bmp = rgba_bitmap();
  if (!bmp.valid()) {
    return;
  }
  canvas.upload_image(m_ImageId, bmp);
  const float w = static_cast<float>(m_Frame.width);
  const float h = static_cast<float>(m_Frame.height);
  if (m_WaylandPixels &&
      (std::abs(w - dst_rect.width) >= 1.0f || std::abs(h - dst_rect.height) >= 1.0f)) {
    canvas.draw_image_region(m_ImageId, RectF{dst_rect.x, dst_rect.y, w, h},
                             RectF{dst_rect.x, dst_rect.y, std::min(w, dst_rect.width),
                                   std::min(h, dst_rect.height)},
                             clip_radius);
    return;
  }
  canvas.draw_image(m_ImageId, dst_rect, clip_radius, 1.0f);
}

// ============================================================================
// DocumentSurfaceContent
// ============================================================================

DocumentSurfaceContent::DocumentSurfaceContent(FontEngine &fonts,
                                               ResourceStore *shared_resources)
    : m_Document(fonts, shared_resources) {}

void DocumentSurfaceContent::set_viewport(std::uint32_t width,
                                          std::uint32_t height,
                                          float scale_factor) {
  m_Document.set_viewport(width, height, scale_factor);
}

void DocumentSurfaceContent::set_locale(const i18n::LocaleId &locale) {
  m_Document.set_locale(locale);
}

void DocumentSurfaceContent::set_theme_css(std::string_view css) {
  m_Document.set_theme_css(std::string(css));
}

void DocumentSurfaceContent::set_presentation_mode(
    protocol::SurfacePresentationMode mode) {
  m_Document.set_presentation_mode(mode);
}

void DocumentSurfaceContent::set_focused(bool focused) {
  m_Document.set_focused(focused);
}

void DocumentSurfaceContent::update_presentation_state(
    std::string_view object_uri, bool stale, std::string_view new_label) {
  m_Document.update_presentation_state(object_uri, stale, new_label);
}

std::shared_ptr<const objects::PresentationSnapshot>
DocumentSurfaceContent::presentation_snapshot() {
  return m_Document.ensure_presentation_snapshot();
}

namespace {

/// Thin forwarding canvas that applies window bottom-corner `Radii` to
/// full-viewport / edge-touching fills in Mode 2 documents so client
/// backgrounds never poke out past rounded window corners under scissor clip.
class ViewportCornerCanvas final : public ICanvas2D {
public:
  ViewportCornerCanvas(ICanvas2D &dst, float vp_w, float vp_h, Radii rad)
      : m_Dst(dst), m_W(vp_w), m_H(vp_h), m_Rad(rad) {}

  void save() override { m_Dst.save(); }
  void restore() override { m_Dst.restore(); }
  void clip_rect(RectF rect, Radii radius = {}) override {
    m_Dst.clip_rect(rect, radius);
  }
  void concat_transform(Transform2D matrix) override {
    m_Dst.concat_transform(matrix);
  }
  void multiply_opacity(float alpha) override { m_Dst.multiply_opacity(alpha); }
  void push_layer(RectF bounds, float opacity = 1.0f,
                  Radii clip_radius = {}) override {
    m_Dst.push_layer(bounds, opacity, clip_radius);
  }
  void pop_layer() override { m_Dst.pop_layer(); }
  void draw_backdrop_blur(const BackdropBlur &blur) override {
    m_Dst.draw_backdrop_blur(blur);
  }
  void set_post_process(const PostProcessParams &params) override {
    m_Dst.set_post_process(params);
  }
  void draw_gradient_border(RectF rect, Radii radius, float width,
                            const LinearGradient &gradient) override {
    m_Dst.draw_gradient_border(rect, radius, width, gradient);
  }
  void fill_inverted_corner(RectF corner_box, Corner corner,
                            Color color) override {
    m_Dst.fill_inverted_corner(corner_box, corner, color);
  }
  void draw_image_region(ImageId image_id, RectF image_rect, RectF dst,
                         Radii radii = {}) override {
    m_Dst.draw_image_region(image_id, image_rect, dst, radii);
  }
  void draw_image_inverted_corner(ImageId image_id, RectF image_rect,
                                  RectF corner_box, Corner corner) override {
    m_Dst.draw_image_inverted_corner(image_id, image_rect, corner_box, corner);
  }

  void fill_rect(RectF rect, Radii radius, Color color) override {
    if (rect.y + rect.height >= m_H - 2.0f) {
      if (rect.x <= 2.0f) {
        radius.bottom_left = std::max(radius.bottom_left, m_Rad.bottom_left);
      }
      if (rect.x + rect.width >= m_W - 2.0f) {
        radius.bottom_right = std::max(radius.bottom_right, m_Rad.bottom_right);
      }
    }
    m_Dst.fill_rect(rect, radius, color);
  }

  void fill_linear_gradient(RectF rect, Radii radius,
                            const LinearGradient &gradient) override {
    m_Dst.fill_linear_gradient(rect, radius, gradient);
  }
  void fill_radial_gradient(RectF rect, Radii radius,
                            const RadialGradient &gradient) override {
    m_Dst.fill_radial_gradient(rect, radius, gradient);
  }
  void draw_borders(RectF rect, const Borders &borders) override {
    m_Dst.draw_borders(rect, borders);
  }
  void draw_box_shadow(const BoxShadow &shadow) override {
    m_Dst.draw_box_shadow(shadow);
  }
  void draw_text(const TextDrawParams &params) override {
    m_Dst.draw_text(params);
  }
  void draw_image(ImageId image_id, RectF dst_rect, Radii clip_radius = {},
                  float opacity = 1.0f) override {
    m_Dst.draw_image(image_id, dst_rect, clip_radius, opacity);
  }
  void upload_image(ImageId image_id, const ImageBitmap &bitmap) override {
    m_Dst.upload_image(image_id, bitmap);
  }
  void release_image(ImageId image_id) override {
    m_Dst.release_image(image_id);
  }
  void draw_scrollbar(RectF track_rect, RectF thumb_rect, Color track_color,
                      Color thumb_color, bool thin = false) override {
    m_Dst.draw_scrollbar(track_rect, thumb_rect, track_color, thumb_color, thin);
  }
  void draw_checkbox_mark(RectF rect, Color color) override {
    m_Dst.draw_checkbox_mark(rect, color);
  }
  void draw_combobox_chevron(RectF rect, Color color) override {
    m_Dst.draw_combobox_chevron(rect, color);
  }

private:
  ICanvas2D &m_Dst;
  float m_W = 0.0f;
  float m_H = 0.0f;
  Radii m_Rad;
};

} // namespace

void DocumentSurfaceContent::paint(ICanvas2D &canvas, RectF dst_rect,
                                   Radii clip_radius) {
  if (!m_Document.has_document() || dst_rect.empty()) {
    return;
  }
  canvas.save();
  canvas.clip_rect(dst_rect, clip_radius);
  canvas.concat_transform(
      Transform2D{1.0f, 0.0f, 0.0f, 1.0f, dst_rect.x, dst_rect.y});
  if (clip_radius.bottom_left > 0.0f || clip_radius.bottom_right > 0.0f) {
    ViewportCornerCanvas wrapped(canvas, dst_rect.width, dst_rect.height,
                                 clip_radius);
    m_Document.paint(wrapped);
  } else {
    m_Document.paint(canvas);
  }
  canvas.restore();
}

std::vector<SemanticUiEvent>
DocumentSurfaceContent::on_pointer_move(float x, float y, std::uint32_t mods) {
  m_Document.on_pointer_move(x, y, mods);
  return m_Document.drain_ui_events();
}

std::vector<SemanticUiEvent>
DocumentSurfaceContent::on_pointer_button(std::uint32_t button, bool pressed,
                                          float x, float y,
                                          std::uint32_t mods) {
  m_Document.on_pointer_button(button, pressed, x, y, mods);
  return m_Document.drain_ui_events();
}

std::vector<SemanticUiEvent> DocumentSurfaceContent::on_pointer_leave() {
  m_Document.on_pointer_leave();
  return m_Document.drain_ui_events();
}

bool DocumentSurfaceContent::on_scroll(float dx, float dy, float x, float y) {
  return m_Document.on_scroll(dx, dy, x, y);
}

// ============================================================================
// WorkerSurfaceContent
// ============================================================================

void WorkerSurfaceContent::set_viewport(std::uint32_t width,
                                        std::uint32_t height,
                                        float scale_factor) {
  if (m_Worker != nullptr) {
    m_Worker->post_set_viewport(width, height, scale_factor);
  }
}

void WorkerSurfaceContent::set_locale(const i18n::LocaleId &locale) {
  if (m_Worker != nullptr) {
    m_Worker->post_set_locale(locale);
  }
}

void WorkerSurfaceContent::update_presentation_state(
    std::string_view object_uri, bool stale, std::string_view new_label) {
  if (m_Worker != nullptr) {
    m_Worker->post_update_presentation_state(std::string(object_uri), stale,
                                             std::string(new_label));
  }
}

std::shared_ptr<const objects::PresentationSnapshot>
WorkerSurfaceContent::presentation_snapshot() {
  if (m_Worker == nullptr) {
    return nullptr;
  }
  if (auto frame = m_Worker->latest_snapshot()) {
    return frame->presentations;
  }
  return nullptr;
}

void WorkerSurfaceContent::paint(ICanvas2D &canvas, RectF dst_rect,
                                 Radii clip_radius) {
  if (m_Worker == nullptr || dst_rect.empty()) {
    return;
  }
  if (auto frame = m_Worker->latest_snapshot(); frame && frame->display_list) {
    canvas.save();
    canvas.clip_rect(dst_rect, clip_radius);
    canvas.concat_transform(
        Transform2D{1.0f, 0.0f, 0.0f, 1.0f, dst_rect.x, dst_rect.y});
    frame->display_list->replay(canvas);
    canvas.restore();
  }
}

std::vector<SemanticUiEvent>
WorkerSurfaceContent::on_pointer_move(float x, float y, std::uint32_t mods) {
  if (m_Worker != nullptr) {
    m_Worker->post_pointer_move(x, y, mods);
  }
  return {};
}

std::vector<SemanticUiEvent>
WorkerSurfaceContent::on_pointer_button(std::uint32_t button, bool pressed,
                                        float x, float y, std::uint32_t mods) {
  if (m_Worker != nullptr) {
    m_Worker->post_pointer_button(button, pressed, x, y, mods);
  }
  return {};
}

bool WorkerSurfaceContent::on_scroll(float dx, float dy, float x, float y) {
  if (m_Worker != nullptr) {
    m_Worker->post_scroll(dx, dy, x, y);
    return true;
  }
  return false;
}

} // namespace giraffa::raster
