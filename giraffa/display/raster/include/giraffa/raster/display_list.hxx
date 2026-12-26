#pragma once

#include <giraffa/raster/canvas.hxx>

#include <cstddef>
#include <unordered_map>
#include <variant>
#include <vector>

namespace giraffa::raster {

struct CmdSave {};
struct CmdRestore {};
struct CmdClipRect {
  RectF rect;
  Radii radius;
};
struct CmdConcatTransform {
  Transform2D matrix;
};
struct CmdMultiplyOpacity {
  float alpha = 1.0f;
};
struct CmdPushLayer {
  RectF bounds;
  float opacity = 1.0f;
  Radii clip_radius;
};
struct CmdPopLayer {};
struct CmdBackdropBlur {
  BackdropBlur blur;
};
struct CmdSetPostProcess {
  PostProcessParams params;
};
struct CmdFillRect {
  RectF rect;
  Radii radius;
  Color color;
};
struct CmdFillLinearGradient {
  RectF rect;
  Radii radius;
  LinearGradient gradient;
};
struct CmdFillRadialGradient {
  RectF rect;
  Radii radius;
  RadialGradient gradient;
};
struct CmdDrawBorders {
  RectF rect;
  Borders borders;
};
struct CmdDrawGradientBorder {
  RectF rect;
  Radii radius;
  float width = 1.0f;
  LinearGradient gradient;
};
struct CmdFillInvertedCorner {
  RectF corner_box;
  Corner corner = Corner::TopRight;
  Color color;
  ImageId image_id = 0; // set: filled with this image instead of `color`
  RectF image_rect{};
};
struct CmdDrawBoxShadow {
  BoxShadow shadow;
};
struct CmdDrawText {
  TextDrawParams params;
};
struct CmdDrawImage {
  ImageId image_id = 0;
  RectF dst_rect;
  Radii clip_radius;
  float opacity = 1.0f;
  RectF image_rect{}; // where the whole image lies; empty = dst_rect
};
struct CmdDrawScrollbar {
  RectF track_rect;
  RectF thumb_rect;
  Color track_color;
  Color thumb_color;
  bool thin = false;
};
struct CmdDrawCheckboxMark {
  RectF rect;
  Color color;
};
struct CmdDrawComboboxChevron {
  RectF rect;
  Color color;
};

using DrawCommand =
    std::variant<CmdSave, CmdRestore, CmdClipRect, CmdConcatTransform,
                 CmdMultiplyOpacity, CmdPushLayer, CmdPopLayer, CmdBackdropBlur,
                 CmdSetPostProcess, CmdFillRect, CmdFillLinearGradient,
                 CmdFillRadialGradient, CmdDrawBorders, CmdDrawGradientBorder,
                 CmdFillInvertedCorner, CmdDrawBoxShadow, CmdDrawText,
                 CmdDrawImage, CmdDrawScrollbar, CmdDrawCheckboxMark,
                 CmdDrawComboboxChevron>;

/// Recorded, backend-agnostic sequence of 2D draw commands.
/// Cached per DocumentSurface so static HTML+CSS frames do not re-run litehtml
/// paint traversal on every compositor VSync.
class DisplayList final : public ICanvas2D {
public:
  void clear() noexcept;

  [[nodiscard]] bool empty() const noexcept { return m_Commands.empty(); }
  [[nodiscard]] std::size_t command_count() const noexcept {
    return m_Commands.size();
  }
  [[nodiscard]] const std::vector<DrawCommand> &commands() const noexcept {
    return m_Commands;
  }
  [[nodiscard]] const PostProcessParams &post_process() const noexcept {
    return m_PostProcess;
  }

  /// Uploads all recorded bitmaps to `target` (call BEFORE Vulkan command buffer recording).
  void upload_images(ICanvas2D &target) const;

  /// Replays recorded draw commands onto `target` (call INSIDE active frame / render pass).
  void replay_commands(ICanvas2D &target) const;

  /// Convenience helper: uploads images then replays all recorded commands onto `target`.
  void replay(ICanvas2D &target) const;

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
  std::vector<DrawCommand> m_Commands;
  std::unordered_map<ImageId, ImageBitmap> m_Images;
  PostProcessParams m_PostProcess;
};

} // namespace giraffa::raster
