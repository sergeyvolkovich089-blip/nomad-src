#pragma once

#include <giraffa/raster/canvas.hxx>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace giraffa::raster {

/// A rectangle of whole pixels: x0 <= x < x1, y0 <= y < y1.
struct RectI {
  int x0 = 0;
  int y0 = 0;
  int x1 = 0;
  int y1 = 0;

  [[nodiscard]] bool empty() const noexcept { return x0 >= x1 || y0 >= y1; }
  [[nodiscard]] int width() const noexcept { return x1 - x0; }
  [[nodiscard]] int height() const noexcept { return y1 - y0; }
  [[nodiscard]] std::int64_t area() const noexcept {
    return empty() ? 0 : std::int64_t{width()} * height();
  }
  [[nodiscard]] RectI intersect(const RectI &o) const noexcept {
    return {std::max(x0, o.x0), std::max(y0, o.y0), std::min(x1, o.x1),
            std::min(y1, o.y1)};
  }
  [[nodiscard]] RectI unite(const RectI &o) const noexcept {
    if (empty()) return o;
    if (o.empty()) return *this;
    return {std::min(x0, o.x0), std::min(y0, o.y0), std::max(x1, o.x1),
            std::max(y1, o.y1)};
  }
  [[nodiscard]] RectI inflate(int by) const noexcept {
    return {x0 - by, y0 - by, x1 + by, y1 + by};
  }
  bool operator==(const RectI &) const noexcept = default;
};

/// The smallest pixel rectangle that covers `r` under `m`.
[[nodiscard]] RectI device_bounds(const Transform2D &m, RectF r) noexcept;
/// `inner` first, then `outer`.
[[nodiscard]] Transform2D concat(const Transform2D &outer,
                                 const Transform2D &inner) noexcept;

/// A picture in memory: words 0xAARRGGBB with colours multiplied by alpha,
/// rows from top to bottom, `stride` words apart.
struct PixelView {
  std::uint32_t *pixels = nullptr;
  int width = 0;
  int height = 0;
  int stride = 0;
};

/// ICanvas2D on the CPU, for systems without a GPU driver. Shapes are exact
/// coverage formulas, text is shaped by HarfBuzz with the same advances
/// FontEngine measures by, blur and shadows are box blurs of small pictures.
/// One thread at a time.
class SoftwareCanvas final : public ICanvas2D {
public:
  SoftwareCanvas();
  ~SoftwareCanvas() override;

  SoftwareCanvas(const SoftwareCanvas &) = delete;
  SoftwareCanvas &operator=(const SoftwareCanvas &) = delete;

  /// `font_id` is what TextDrawParams::font_id names. Copies the bytes.
  bool register_font(FontId font_id, std::span<const std::uint8_t> font_bytes);

  /// Starts drawing into `target`. Nothing outside `clip` changes.
  void begin_frame(PixelView target, RectI clip);
  void end_frame();

  /// Forgets images that were not drawn or uploaded for `max_unused` frames.
  void sweep_unused_images(std::uint64_t max_unused = 120);
  [[nodiscard]] std::size_t image_bytes() const noexcept;

  void save() override;
  void restore() override;
  void clip_rect(RectF rect, Radii radius = {}) override;
  void concat_transform(Transform2D matrix) override;
  void multiply_opacity(float alpha) override;
  void push_layer(RectF bounds, float opacity = 1.0f,
                  Radii clip_radius = {}) override;
  void pop_layer() override;
  void draw_backdrop_blur(const BackdropBlur &blur) override;
  void fill_rect(RectF rect, Radii radius, Color color) override;
  void fill_linear_gradient(RectF rect, Radii radius,
                            const LinearGradient &gradient) override;
  void fill_radial_gradient(RectF rect, Radii radius,
                            const RadialGradient &gradient) override;
  void draw_borders(RectF rect, const Borders &borders) override;
  void draw_gradient_border(RectF rect, Radii radius, float width,
                            const LinearGradient &gradient) override;
  void fill_inverted_corner(RectF corner_box, Corner corner,
                            Color color) override;
  void draw_box_shadow(const BoxShadow &shadow) override;
  void draw_text(const TextDrawParams &params) override;
  void draw_image(ImageId image_id, RectF dst_rect, Radii clip_radius = {},
                  float opacity = 1.0f) override;
  void draw_image_region(ImageId image_id, RectF image_rect, RectF dst,
                         Radii radii = {}) override;
  void draw_image_inverted_corner(ImageId image_id, RectF image_rect,
                                  RectF corner_box, Corner corner) override;
  void upload_image(ImageId image_id, const ImageBitmap &bitmap) override;
  void release_image(ImageId image_id) override;
  void draw_scrollbar(RectF track_rect, RectF thumb_rect, Color track_color,
                      Color thumb_color, bool thin) override;
  void draw_checkbox_mark(RectF rect, Color color) override;
  void draw_combobox_chevron(RectF rect, Color color) override;

private:
  struct Impl;
  std::unique_ptr<Impl> m;
};

} // namespace giraffa::raster
