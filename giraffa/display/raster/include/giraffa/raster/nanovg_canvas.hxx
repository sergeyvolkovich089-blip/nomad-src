#pragma once

#include <giraffa/raster/canvas.hxx>

#include <nanovg.h>

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace giraffa::raster {

struct RoundedClipState {
  Transform2D transform;
  RectF rect;
  Radii radii;
};

/// Optional GPU compositor hooks wired by VulkanCompositor so NanoVGCanvas
/// (which stays Vulkan-free inside display/raster) can drive analytical
/// rounded clips, SDF Gaussian shadows, offscreen layers, Dual-Kawase
/// backdrop blur, and post-processing.
struct NanoVGBackendHooks {
  void *user_data = nullptr;
  void (*set_rounded_clips)(void *user_data,
                            std::span<const RoundedClipState> clips) = nullptr;
  void (*set_shadow_mode)(void *user_data, int mode, Radii radii) = nullptr;
  void (*on_push_layer)(void *user_data, RectF bounds, float opacity,
                        Radii clip_radius) = nullptr;
  void (*on_pop_layer)(void *user_data) = nullptr;
  void (*on_backdrop_blur)(void *user_data, const BackdropBlur &blur) = nullptr;
  void (*on_post_process)(void *user_data,
                          const PostProcessParams &params) = nullptr;
};

/// NanoVG implementation of ICanvas2D.
/// Works identically with nanovg::vk (Vulkan) and nanovg::gl (OpenGL).
/// Caller owns the NVGcontext* and must destroy NanoVGCanvas before nvgDelete*.
class NanoVGCanvas final : public ICanvas2D {
public:
  explicit NanoVGCanvas(NVGcontext *ctx) noexcept;
  ~NanoVGCanvas() override;

  NanoVGCanvas(const NanoVGCanvas &) = delete;
  NanoVGCanvas &operator=(const NanoVGCanvas &) = delete;

  void set_backend_hooks(NanoVGBackendHooks hooks) noexcept { m_Hooks = hooks; }

  /// Resets the tracked transform/clip/opacity stack at the start of a frame.
  void reset_frame_state() noexcept;
  /// Re-applies the tracked transform, scissor, rounded clip, and opacity state
  /// onto `m_Ctx` after a compositor subpass boundary restarts `nvgBeginFrame`.
  void reapply_state() noexcept;
  /// Pushes/pops tracked state for an offscreen GPU layer (opacity resets to 1.0
  /// inside the layer because the layer's opacity is applied once on pop).
  void begin_offscreen_layer_state() noexcept;
  void end_offscreen_layer_state() noexcept;

  [[nodiscard]] Transform2D current_transform() const noexcept {
    return m_StateStack.back().transform;
  }
  [[nodiscard]] float current_opacity() const noexcept {
    return m_StateStack.back().opacity;
  }
  [[nodiscard]] std::span<const RoundedClipState>
  active_rounded_clips() const noexcept {
    return m_StateStack.back().rounded_clips;
  }
  /// Returns the conservative screen-space axis-aligned bounding box of all
  /// active scissor clips, or std::nullopt if unclipped.
  [[nodiscard]] std::optional<RectF> screen_scissor_bounds() const noexcept;

  /// Registers a font face in NanoVG mapped to `font_id` so draw_text() uses it.
  /// Copies `font_bytes` into an owned buffer kept alive for NanoVG's lifetime.
  bool register_font(FontId font_id, std::string_view name,
                     std::span<const std::uint8_t> font_bytes);

  void clear_cached_images() noexcept;
  /// Frees GPU textures not touched for more than `max_unused_frames` frames, and
  /// the oldest of those not in this frame when they take more than
  /// `max_unused_bytes` (every step of resizing makes a new wallpaper).
  /// Must be called outside any active Vulkan command buffer recording.
  void sweep_unused_images(std::uint64_t max_unused_frames = 120,
                           std::size_t max_unused_bytes = std::size_t{64} << 20U) noexcept;
  [[nodiscard]] std::size_t image_bytes() const noexcept;

  // ICanvas2D overrides
  void save() override;
  void restore() override;
  void clip_rect(RectF rect, Radii radius = {}) override;
  void concat_transform(Transform2D matrix) override;
  void multiply_opacity(float alpha) override;
  void push_layer(RectF bounds, float opacity = 1.0f,
                  Radii clip_radius = {}) override;
  void pop_layer() override;
  void draw_backdrop_blur(const BackdropBlur &blur) override;
  void set_post_process(const PostProcessParams &params) override;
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
  void inverted_corner_path(RectF corner_box, Corner corner);
  struct CachedImage {
    int nvg_handle = 0;
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    std::uint64_t generation = 0;
    std::uint64_t last_used_frame = 0;
  };

  struct CachedFont {
    int nvg_font = -1;
    std::vector<std::uint8_t> data;
  };

  struct ClipOp {
    Transform2D transform;
    RectF rect;
  };

  struct CanvasState {
    Transform2D transform;
    float opacity = 1.0f;
    std::vector<ClipOp> clips;
    std::vector<RoundedClipState> rounded_clips;
  };

  void add_rounded_rect_path(RectF rect, Radii radius);
  void sync_rounded_clips() noexcept;

  NVGcontext *m_Ctx = nullptr;
  NanoVGBackendHooks m_Hooks;
  std::unordered_map<ImageId, CachedImage> m_Images;
  std::unordered_map<FontId, CachedFont> m_Fonts;
  std::vector<std::vector<std::uint8_t>> m_RetiredFontData;
  std::uint64_t m_FrameIndex = 0;
  int m_DefaultNvgFont = -1;
  std::vector<CanvasState> m_StateStack{CanvasState{}};
};

} // namespace giraffa::raster
