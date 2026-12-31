#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::raster {

using FontId = std::uint64_t;
using ImageId = std::uint64_t;

struct Color {
  std::uint8_t r = 0;
  std::uint8_t g = 0;
  std::uint8_t b = 0;
  std::uint8_t a = 255;

  [[nodiscard]] bool is_transparent() const noexcept { return a == 0; }
};

struct RectF {
  float x = 0.0f;
  float y = 0.0f;
  float width = 0.0f;
  float height = 0.0f;

  [[nodiscard]] bool empty() const noexcept {
    return width <= 0.0f || height <= 0.0f;
  }
};

struct Radii {
  float top_left = 0.0f;
  float top_right = 0.0f;
  float bottom_right = 0.0f;
  float bottom_left = 0.0f;

  [[nodiscard]] bool is_zero() const noexcept {
    return top_left <= 0.0f && top_right <= 0.0f && bottom_right <= 0.0f &&
           bottom_left <= 0.0f;
  }
};

struct Transform2D {
  float xx = 1.0f;
  float yx = 0.0f;
  float xy = 0.0f;
  float yy = 1.0f;
  float x0 = 0.0f;
  float y0 = 0.0f;
};

struct GradientStop {
  float offset = 0.0f;
  Color color;
};

struct LinearGradient {
  float x0 = 0.0f;
  float y0 = 0.0f;
  float x1 = 0.0f;
  float y1 = 0.0f;
  std::vector<GradientStop> stops;
};

struct RadialGradient {
  float cx = 0.0f;
  float cy = 0.0f;
  float radius = 0.0f;
  std::vector<GradientStop> stops;
};

enum class Corner : std::uint8_t {
  TopLeft = 0,
  TopRight,
  BottomRight,
  BottomLeft,
};

enum class BorderStyle : std::uint8_t {
  None = 0,
  Solid,
  Dashed,
  Dotted,
  Double,
};

struct BorderEdge {
  float width = 0.0f;
  BorderStyle style = BorderStyle::None;
  Color color;
};

struct Borders {
  BorderEdge top;
  BorderEdge right;
  BorderEdge bottom;
  BorderEdge left;
  Radii radius;
};

struct BoxShadow {
  RectF box;
  Radii radius;
  float offset_x = 0.0f;
  float offset_y = 0.0f;
  float blur = 0.0f;
  float spread = 0.0f;
  Color color;
  bool inset = false;
};

struct BackdropBlur {
  RectF rect;
  Radii radius;
  float blur_radius = 18.0f;
  Color tint;
  float saturation = 1.18f;
  float rim_alpha = 0.14f;
  /// Optional pre-blurred fallback image (e.g. Glass wallpaper pane) used when
  /// the active canvas backend does not perform live GPU framebuffer blur.
  ImageId fallback_image = 0;
  RectF fallback_image_rect{};
};

struct PostProcessParams {
  float warmth = 0.0f;           // 0.0 = neutral 6500K, 1.0 = warm ~3600K Night Light
  float brightness = 1.0f;       // 0.15..1.0 perceptual linear dimming
  float contrast = 1.0f;         // 1.0 = neutral
  float saturation = 1.0f;       // 1.0 = neutral
  float vignette = 0.0f;         // 0.0 = off
  float dither = 0.5f / 255.0f;  // subtle triangular 8-bit debanding

  [[nodiscard]] bool is_identity() const noexcept {
    return warmth <= 1e-4f && brightness >= 0.9999f && brightness <= 1.0001f &&
           contrast >= 0.9999f && contrast <= 1.0001f &&
           saturation >= 0.9999f && saturation <= 1.0001f &&
           vignette <= 1e-4f;
  }
};

struct ImageBitmap {
  std::uint32_t width = 0;
  std::uint32_t height = 0;
  /// RGBA8888 pixel data (width * height * 4 bytes), not multiplied by alpha
  /// unless `premultiplied` says so.
  std::vector<std::uint8_t> rgba;
  bool premultiplied = false;
  /// Monotonically incremented when pixels change (used by GPU texture caches).
  std::uint64_t generation = 1;
  /// Set by ResourceStore: the id to upload and draw these pixels under. Every
  /// size of an image has its own, so two of them can be in one picture.
  ImageId id = 0;

  [[nodiscard]] bool valid() const noexcept {
    return width > 0 && height > 0 &&
           rgba.size() >= static_cast<std::size_t>(width) * height * 4U;
  }
};

struct TextDrawParams {
  FontId font_id = 0;
  float font_size = 16.0f;
  RectF bounds;
  float baseline_y = 0.0f;
  Color color;
  std::string text;
  bool underline = false;
  bool line_through = false;
  bool overline = false;
  Color decoration_color;
};

/// Backend-agnostic 2D vector & compositing canvas interface.
/// Implemented by DisplayList (recording), NanoVGCanvas (Vulkan/GL), and
/// future custom GPU or software rasterizers.
class ICanvas2D {
public:
  virtual ~ICanvas2D() = default;

  virtual void save() = 0;
  virtual void restore() = 0;

  virtual void clip_rect(RectF rect, Radii radius = {}) = 0;
  virtual void concat_transform(Transform2D matrix) = 0;
  virtual void multiply_opacity(float alpha) = 0;

  /// Begins an offscreen compositing layer (for true group opacity and/or
  /// rounded masking). Default falls back to save() + clip_rect() + opacity.
  virtual void push_layer(RectF bounds, float opacity = 1.0f,
                          Radii clip_radius = {}) {
    save();
    if (!bounds.empty()) {
      clip_rect(bounds, clip_radius);
    }
    if (opacity < 1.0f) {
      multiply_opacity(opacity);
    }
  }
  /// Finishes and composites the most recent offscreen layer onto its parent.
  virtual void pop_layer() { restore(); }

  /// Renders a live frosted-glass backdrop blur of everything already painted
  /// behind `blur.rect`, tinted with `blur.tint` and masked to `blur.radius`.
  /// Default falls back to `fallback_image` (if set) or solid `tint`.
  virtual void draw_backdrop_blur(const BackdropBlur &blur) {
    if (blur.rect.empty()) {
      return;
    }
    if (blur.fallback_image != 0 && !blur.fallback_image_rect.empty()) {
      draw_image_region(blur.fallback_image, blur.fallback_image_rect,
                        blur.rect, blur.radius);
    } else if (!blur.tint.is_transparent()) {
      fill_rect(blur.rect, blur.radius, blur.tint);
    }
  }

  /// Configures full-frame GPU post-processing (Night Light warmth, brightness,
  /// contrast, saturation, vignette) applied on final swapchain presentation.
  virtual void set_post_process(const PostProcessParams &params) {
    (void)params;
  }

  virtual void fill_rect(RectF rect, Radii radius, Color color) = 0;
  virtual void fill_linear_gradient(RectF rect, Radii radius,
                                    const LinearGradient &gradient) = 0;
  virtual void fill_radial_gradient(RectF rect, Radii radius,
                                    const RadialGradient &gradient) = 0;
  virtual void draw_borders(RectF rect, const Borders &borders) = 0;
  /// Draws a uniform-width rounded border stroked with a linear gradient
  /// (e.g. directional top-lit rim light). Default falls back to solid border.
  virtual void draw_gradient_border(RectF rect, Radii radius, float width,
                                    const LinearGradient &gradient) {
    if (width <= 0.0f || gradient.stops.empty()) {
      return;
    }
    Borders b;
    const BorderEdge edge{width, BorderStyle::Solid, gradient.stops.front().color};
    b.top = edge;
    b.right = edge;
    b.bottom = edge;
    b.left = edge;
    b.radius = radius;
    draw_borders(rect, b);
  }
  /// Fills the outer concave fillet outside a rounded corner inside `corner_box`.
  /// Used to cleanly mask underlying surfaces behind an inverted panel corner.
  virtual void fill_inverted_corner(RectF corner_box, Corner corner,
                                    Color color) {
    (void)corner_box;
    (void)corner;
    (void)color;
  }
  virtual void draw_box_shadow(const BoxShadow &shadow) = 0;

  virtual void draw_text(const TextDrawParams &params) = 0;

  /// Draws an image identified by `image_id` (registered via upload_image or
  /// looked up by the backend from a ResourceStore).
  virtual void draw_image(ImageId image_id, RectF dst_rect,
                          Radii clip_radius = {}, float opacity = 1.0f) = 0;

  /// Draws the part of an image that falls into `dst`, the whole image being
  /// laid over `image_rect`.
  virtual void draw_image_region(ImageId image_id, RectF image_rect, RectF dst,
                                 Radii radii = {}) {
    save();
    clip_rect(dst, radii);
    draw_image(image_id, image_rect);
    restore();
  }

  /// fill_inverted_corner() with an image laid over `image_rect`.
  virtual void draw_image_inverted_corner(ImageId image_id, RectF image_rect,
                                          RectF corner_box, Corner corner) {
    (void)image_id;
    (void)image_rect;
    (void)corner_box;
    (void)corner;
  }

  /// Uploads or updates an RGBA8888 image backing `image_id` in the backend.
  virtual void upload_image(ImageId image_id, const ImageBitmap &bitmap) = 0;
  virtual void release_image(ImageId image_id) = 0;

  virtual void draw_scrollbar(RectF track_rect, RectF thumb_rect,
                              Color track_color, Color thumb_color,
                              bool thin) = 0;
  virtual void draw_checkbox_mark(RectF rect, Color color) = 0;
  virtual void draw_combobox_chevron(RectF rect, Color color) = 0;
};

} // namespace giraffa::raster
