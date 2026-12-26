#include <giraffa/raster/display_list.hxx>

#include <utility>

namespace giraffa::raster {

void DisplayList::clear() noexcept {
  m_Commands.clear();
  m_Images.clear();
  m_PostProcess = {};
}

void DisplayList::upload_images(ICanvas2D &target) const {
  for (const auto &[id, bitmap] : m_Images) {
    target.upload_image(id, bitmap);
  }
}

void DisplayList::replay_commands(ICanvas2D &target) const {
  for (const auto &cmd : m_Commands) {
    std::visit(
        [&target](const auto &c) {
          using T = std::decay_t<decltype(c)>;
          if constexpr (std::is_same_v<T, CmdSave>) {
            target.save();
          } else if constexpr (std::is_same_v<T, CmdRestore>) {
            target.restore();
          } else if constexpr (std::is_same_v<T, CmdClipRect>) {
            target.clip_rect(c.rect, c.radius);
          } else if constexpr (std::is_same_v<T, CmdConcatTransform>) {
            target.concat_transform(c.matrix);
          } else if constexpr (std::is_same_v<T, CmdMultiplyOpacity>) {
            target.multiply_opacity(c.alpha);
          } else if constexpr (std::is_same_v<T, CmdPushLayer>) {
            target.push_layer(c.bounds, c.opacity, c.clip_radius);
          } else if constexpr (std::is_same_v<T, CmdPopLayer>) {
            target.pop_layer();
          } else if constexpr (std::is_same_v<T, CmdBackdropBlur>) {
            target.draw_backdrop_blur(c.blur);
          } else if constexpr (std::is_same_v<T, CmdSetPostProcess>) {
            target.set_post_process(c.params);
          } else if constexpr (std::is_same_v<T, CmdFillRect>) {
            target.fill_rect(c.rect, c.radius, c.color);
          } else if constexpr (std::is_same_v<T, CmdFillLinearGradient>) {
            target.fill_linear_gradient(c.rect, c.radius, c.gradient);
          } else if constexpr (std::is_same_v<T, CmdFillRadialGradient>) {
            target.fill_radial_gradient(c.rect, c.radius, c.gradient);
          } else if constexpr (std::is_same_v<T, CmdDrawBorders>) {
            target.draw_borders(c.rect, c.borders);
          } else if constexpr (std::is_same_v<T, CmdDrawGradientBorder>) {
            target.draw_gradient_border(c.rect, c.radius, c.width, c.gradient);
          } else if constexpr (std::is_same_v<T, CmdFillInvertedCorner>) {
            if (c.image_id == 0) {
              target.fill_inverted_corner(c.corner_box, c.corner, c.color);
            } else {
              target.draw_image_inverted_corner(c.image_id, c.image_rect,
                                                c.corner_box, c.corner);
            }
          } else if constexpr (std::is_same_v<T, CmdDrawBoxShadow>) {
            target.draw_box_shadow(c.shadow);
          } else if constexpr (std::is_same_v<T, CmdDrawText>) {
            target.draw_text(c.params);
          } else if constexpr (std::is_same_v<T, CmdDrawImage>) {
            if (c.image_rect.empty()) {
              target.draw_image(c.image_id, c.dst_rect, c.clip_radius, c.opacity);
            } else {
              target.draw_image_region(c.image_id, c.image_rect, c.dst_rect,
                                       c.clip_radius);
            }
          } else if constexpr (std::is_same_v<T, CmdDrawScrollbar>) {
            target.draw_scrollbar(c.track_rect, c.thumb_rect, c.track_color,
                                  c.thumb_color, c.thin);
          } else if constexpr (std::is_same_v<T, CmdDrawCheckboxMark>) {
            target.draw_checkbox_mark(c.rect, c.color);
          } else if constexpr (std::is_same_v<T, CmdDrawComboboxChevron>) {
            target.draw_combobox_chevron(c.rect, c.color);
          }
        },
        cmd);
  }
}

void DisplayList::replay(ICanvas2D &target) const {
  upload_images(target);
  replay_commands(target);
}

void DisplayList::save() { m_Commands.emplace_back(CmdSave{}); }

void DisplayList::restore() { m_Commands.emplace_back(CmdRestore{}); }

void DisplayList::clip_rect(RectF rect, Radii radius) {
  m_Commands.emplace_back(CmdClipRect{rect, radius});
}

void DisplayList::concat_transform(Transform2D matrix) {
  m_Commands.emplace_back(CmdConcatTransform{matrix});
}

void DisplayList::multiply_opacity(float alpha) {
  m_Commands.emplace_back(CmdMultiplyOpacity{alpha});
}

void DisplayList::push_layer(RectF bounds, float opacity, Radii clip_radius) {
  m_Commands.emplace_back(CmdPushLayer{bounds, opacity, clip_radius});
}

void DisplayList::pop_layer() { m_Commands.emplace_back(CmdPopLayer{}); }

void DisplayList::draw_backdrop_blur(const BackdropBlur &blur) {
  m_Commands.emplace_back(CmdBackdropBlur{blur});
}

void DisplayList::set_post_process(const PostProcessParams &params) {
  m_PostProcess = params;
  m_Commands.emplace_back(CmdSetPostProcess{params});
}

void DisplayList::fill_rect(RectF rect, Radii radius, Color color) {
  m_Commands.emplace_back(CmdFillRect{rect, radius, color});
}

void DisplayList::fill_linear_gradient(RectF rect, Radii radius,
                                       const LinearGradient &gradient) {
  m_Commands.emplace_back(CmdFillLinearGradient{rect, radius, gradient});
}

void DisplayList::fill_radial_gradient(RectF rect, Radii radius,
                                       const RadialGradient &gradient) {
  m_Commands.emplace_back(CmdFillRadialGradient{rect, radius, gradient});
}

void DisplayList::draw_borders(RectF rect, const Borders &borders) {
  m_Commands.emplace_back(CmdDrawBorders{rect, borders});
}

void DisplayList::draw_gradient_border(RectF rect, Radii radius, float width,
                                       const LinearGradient &gradient) {
  m_Commands.emplace_back(CmdDrawGradientBorder{rect, radius, width, gradient});
}

void DisplayList::fill_inverted_corner(RectF corner_box, Corner corner,
                                       Color color) {
  m_Commands.emplace_back(CmdFillInvertedCorner{corner_box, corner, color, 0, {}});
}

void DisplayList::draw_image_inverted_corner(ImageId image_id, RectF image_rect,
                                             RectF corner_box, Corner corner) {
  m_Commands.emplace_back(
      CmdFillInvertedCorner{corner_box, corner, {}, image_id, image_rect});
}

void DisplayList::draw_box_shadow(const BoxShadow &shadow) {
  m_Commands.emplace_back(CmdDrawBoxShadow{shadow});
}

void DisplayList::draw_text(const TextDrawParams &params) {
  m_Commands.emplace_back(CmdDrawText{params});
}

void DisplayList::draw_image(ImageId image_id, RectF dst_rect,
                             Radii clip_radius, float opacity) {
  m_Commands.emplace_back(CmdDrawImage{image_id, dst_rect, clip_radius, opacity, {}});
}

void DisplayList::draw_image_region(ImageId image_id, RectF image_rect, RectF dst,
                                    Radii radii) {
  m_Commands.emplace_back(CmdDrawImage{image_id, dst, radii, 1.0f, image_rect});
}

void DisplayList::upload_image(ImageId image_id, const ImageBitmap &bitmap) {
  if (!bitmap.valid()) {
    return;
  }
  auto it = m_Images.find(image_id);
  if (it != m_Images.end() && it->second.generation == bitmap.generation) {
    return;
  }
  m_Images[image_id] = bitmap;
}

void DisplayList::release_image(ImageId image_id) { m_Images.erase(image_id); }

void DisplayList::draw_scrollbar(RectF track_rect, RectF thumb_rect,
                                 Color track_color, Color thumb_color,
                                 bool thin) {
  m_Commands.emplace_back(
      CmdDrawScrollbar{track_rect, thumb_rect, track_color, thumb_color, thin});
}

void DisplayList::draw_checkbox_mark(RectF rect, Color color) {
  m_Commands.emplace_back(CmdDrawCheckboxMark{rect, color});
}

void DisplayList::draw_combobox_chevron(RectF rect, Color color) {
  m_Commands.emplace_back(CmdDrawComboboxChevron{rect, color});
}

} // namespace giraffa::raster
