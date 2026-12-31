#include <giraffa/raster/nanovg_canvas.hxx>

#include <algorithm>
#include <cmath>

namespace giraffa::raster {

namespace {

NVGcolor to_nvg_color(Color c) noexcept {
  return nvgRGBA(c.r, c.g, c.b, c.a);
}

Transform2D read_nvg_transform(NVGcontext *ctx) noexcept {
  float xf[6]{1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f};
  if (ctx != nullptr) {
    nvgCurrentTransform(ctx, xf);
  }
  return Transform2D{xf[0], xf[1], xf[2], xf[3], xf[4], xf[5]};
}

RectF transform_aabb(const Transform2D &m, RectF r) noexcept {
  const float xs[4] = {r.x, r.x + r.width, r.x + r.width, r.x};
  const float ys[4] = {r.y, r.y, r.y + r.height, r.y + r.height};
  float min_x = 1e30f, min_y = 1e30f, max_x = -1e30f, max_y = -1e30f;
  for (int i = 0; i < 4; ++i) {
    const float tx = m.xx * xs[i] + m.xy * ys[i] + m.x0;
    const float ty = m.yx * xs[i] + m.yy * ys[i] + m.y0;
    min_x = std::min(min_x, tx);
    min_y = std::min(min_y, ty);
    max_x = std::max(max_x, tx);
    max_y = std::max(max_y, ty);
  }
  return RectF{min_x, min_y, std::max(0.0f, max_x - min_x),
               std::max(0.0f, max_y - min_y)};
}

} // namespace

NanoVGCanvas::NanoVGCanvas(NVGcontext *ctx) noexcept : m_Ctx(ctx) {}

NanoVGCanvas::~NanoVGCanvas() { clear_cached_images(); }

void NanoVGCanvas::sync_rounded_clips() noexcept {
  if (m_Hooks.set_rounded_clips != nullptr) {
    const auto &rc = m_StateStack.back().rounded_clips;
    // Keep the 2 innermost active rounded clips for the shader's 2 analytical slots.
    if (rc.size() <= 2) {
      m_Hooks.set_rounded_clips(m_Hooks.user_data, rc);
    } else {
      m_Hooks.set_rounded_clips(
          m_Hooks.user_data,
          std::span<const RoundedClipState>(rc.data() + (rc.size() - 2), 2));
    }
  }
}

void NanoVGCanvas::reset_frame_state() noexcept {
  m_StateStack.clear();
  m_StateStack.push_back(CanvasState{});
  sync_rounded_clips();
}

void NanoVGCanvas::reapply_state() noexcept {
  if (m_Ctx == nullptr) {
    return;
  }
  // nvgBeginFrame() dropped every saved state, so lay all levels out again:
  // with only the top one, a later restore() would find nothing to return to
  // and keep the clip, transform and opacity of the level it leaves.
  for (std::size_t level = 0; level < m_StateStack.size(); ++level) {
    const CanvasState &st = m_StateStack[level];
    if (level > 0) {
      nvgSave(m_Ctx);
    }
    nvgResetScissor(m_Ctx);
    for (const auto &op : st.clips) {
      nvgResetTransform(m_Ctx);
      nvgTransform(m_Ctx, op.transform.xx, op.transform.yx, op.transform.xy,
                   op.transform.yy, op.transform.x0, op.transform.y0);
      nvgIntersectScissor(m_Ctx, op.rect.x, op.rect.y,
                          std::max(0.0f, op.rect.width),
                          std::max(0.0f, op.rect.height));
    }
    nvgResetTransform(m_Ctx);
    nvgTransform(m_Ctx, st.transform.xx, st.transform.yx, st.transform.xy,
                 st.transform.yy, st.transform.x0, st.transform.y0);
    nvgGlobalAlpha(m_Ctx, st.opacity);
  }
  sync_rounded_clips();
}

void NanoVGCanvas::begin_offscreen_layer_state() noexcept {
  m_StateStack.push_back(m_StateStack.back());
  m_StateStack.back().opacity = 1.0f;
}

void NanoVGCanvas::end_offscreen_layer_state() noexcept {
  if (m_StateStack.size() > 1) {
    m_StateStack.pop_back();
  }
  sync_rounded_clips();
}

std::optional<RectF> NanoVGCanvas::screen_scissor_bounds() const noexcept {
  const auto &clips = m_StateStack.back().clips;
  if (clips.empty()) {
    return std::nullopt;
  }
  RectF out = transform_aabb(clips.front().transform, clips.front().rect);
  for (std::size_t i = 1; i < clips.size(); ++i) {
    const RectF b = transform_aabb(clips[i].transform, clips[i].rect);
    const float x0 = std::max(out.x, b.x);
    const float y0 = std::max(out.y, b.y);
    const float x1 = std::min(out.x + out.width, b.x + b.width);
    const float y1 = std::min(out.y + out.height, b.y + b.height);
    out = RectF{x0, y0, std::max(0.0f, x1 - x0), std::max(0.0f, y1 - y0)};
  }
  return out;
}

bool NanoVGCanvas::register_font(FontId font_id, std::string_view name,
                                 std::span<const std::uint8_t> font_bytes) {
  if (m_Ctx == nullptr || font_bytes.empty()) {
    return false;
  }

  CachedFont entry;
  entry.data.assign(font_bytes.begin(), font_bytes.end());
  std::string nvg_name =
      name.empty() ? ("font_" + std::to_string(font_id)) : std::string(name);
  entry.nvg_font = nvgCreateFontMem(
      m_Ctx, nvg_name.c_str(), entry.data.data(),
      static_cast<int>(entry.data.size()), /*freeData=*/0);
  if (entry.nvg_font < 0) {
    return false;
  }

  if (m_DefaultNvgFont < 0) {
    m_DefaultNvgFont = entry.nvg_font;
  }
  if (auto it = m_Fonts.find(font_id); it != m_Fonts.end()) {
    // NanoVG keeps a raw pointer to the previous font bytes until nvgDelete*.
    m_RetiredFontData.push_back(std::move(it->second.data));
    it->second = std::move(entry);
  } else {
    m_Fonts.emplace(font_id, std::move(entry));
  }
  return true;
}

std::size_t NanoVGCanvas::image_bytes() const noexcept {
  std::size_t sum = 0;
  for (const auto &[id, img] : m_Images) {
    sum += std::size_t{img.width} * img.height * 4U;
  }
  return sum;
}

void NanoVGCanvas::sweep_unused_images(std::uint64_t max_unused_frames,
                                       std::size_t max_unused_bytes) noexcept {
  const std::uint64_t this_frame = m_FrameIndex++;
  if (m_Ctx == nullptr) {
    return;
  }
  for (auto it = m_Images.begin(); it != m_Images.end();) {
    if (m_FrameIndex > it->second.last_used_frame &&
        (m_FrameIndex - it->second.last_used_frame) > max_unused_frames) {
      if (it->second.nvg_handle != 0) {
        nvgDeleteImage(m_Ctx, it->second.nvg_handle);
      }
      it = m_Images.erase(it);
    } else {
      ++it;
    }
  }

  std::size_t unused = 0;
  for (const auto &[id, img] : m_Images) {
    if (img.last_used_frame != this_frame) {
      unused += std::size_t{img.width} * img.height * 4U;
    }
  }
  while (unused > max_unused_bytes) {
    auto oldest = m_Images.end();
    for (auto it = m_Images.begin(); it != m_Images.end(); ++it) {
      if (it->second.last_used_frame != this_frame &&
          (oldest == m_Images.end() ||
           it->second.last_used_frame < oldest->second.last_used_frame)) {
        oldest = it;
      }
    }
    if (oldest == m_Images.end()) {
      break;
    }
    unused -= std::size_t{oldest->second.width} * oldest->second.height * 4U;
    if (oldest->second.nvg_handle != 0) {
      nvgDeleteImage(m_Ctx, oldest->second.nvg_handle);
    }
    m_Images.erase(oldest);
  }
}

void NanoVGCanvas::clear_cached_images() noexcept {
  if (m_Ctx != nullptr) {
    for (auto &[id, img] : m_Images) {
      if (img.nvg_handle != 0) {
        nvgDeleteImage(m_Ctx, img.nvg_handle);
      }
    }
  }
  m_Images.clear();
}

void NanoVGCanvas::add_rounded_rect_path(RectF rect, Radii r) {
  if (r.is_zero()) {
    nvgRect(m_Ctx, rect.x, rect.y, rect.width, rect.height);
  } else {
    nvgRoundedRectVarying(m_Ctx, rect.x, rect.y, rect.width, rect.height,
                          r.top_left, r.top_right, r.bottom_right,
                          r.bottom_left);
  }
}

void NanoVGCanvas::save() {
  if (m_Ctx == nullptr) {
    return;
  }
  nvgSave(m_Ctx);
  m_StateStack.push_back(m_StateStack.back());
}

void NanoVGCanvas::restore() {
  if (m_Ctx == nullptr) {
    return;
  }
  nvgRestore(m_Ctx);
  if (m_StateStack.size() > 1) {
    m_StateStack.pop_back();
  }
  sync_rounded_clips();
}

void NanoVGCanvas::clip_rect(RectF rect, Radii radius) {
  if (m_Ctx == nullptr) {
    return;
  }
  const RectF clamped{rect.x, rect.y, std::max(0.0f, rect.width),
                      std::max(0.0f, rect.height)};
  nvgIntersectScissor(m_Ctx, clamped.x, clamped.y, clamped.width, clamped.height);
  const Transform2D xf = read_nvg_transform(m_Ctx);
  m_StateStack.back().transform = xf;
  m_StateStack.back().clips.push_back(ClipOp{xf, clamped});
  if (!radius.is_zero()) {
    m_StateStack.back().rounded_clips.push_back(
        RoundedClipState{xf, clamped, radius});
    sync_rounded_clips();
  }
}

void NanoVGCanvas::concat_transform(Transform2D m) {
  if (m_Ctx == nullptr) {
    return;
  }
  // NanoVG affine order: (a, b, c, d, e, f) where
  // x' = a*x + c*y + e, y' = b*x + d*y + f
  nvgTransform(m_Ctx, m.xx, m.yx, m.xy, m.yy, m.x0, m.y0);
  m_StateStack.back().transform = read_nvg_transform(m_Ctx);
}

void NanoVGCanvas::multiply_opacity(float alpha) {
  if (m_Ctx == nullptr) {
    return;
  }
  const float clamped = std::clamp(alpha, 0.0f, 1.0f);
  m_StateStack.back().opacity *= clamped;
  nvgGlobalAlpha(m_Ctx, m_StateStack.back().opacity);
}

void NanoVGCanvas::push_layer(RectF bounds, float opacity, Radii clip_radius) {
  if (m_Ctx == nullptr) {
    return;
  }
  if (m_Hooks.on_push_layer != nullptr) {
    m_Hooks.on_push_layer(m_Hooks.user_data, bounds, opacity, clip_radius);
    return;
  }
  ICanvas2D::push_layer(bounds, opacity, clip_radius);
}

void NanoVGCanvas::pop_layer() {
  if (m_Ctx == nullptr) {
    return;
  }
  if (m_Hooks.on_pop_layer != nullptr) {
    m_Hooks.on_pop_layer(m_Hooks.user_data);
    return;
  }
  ICanvas2D::pop_layer();
}

void NanoVGCanvas::draw_backdrop_blur(const BackdropBlur &blur) {
  if (m_Ctx == nullptr || blur.rect.empty()) {
    return;
  }
  if (m_Hooks.on_backdrop_blur != nullptr) {
    m_Hooks.on_backdrop_blur(m_Hooks.user_data, blur);
    return;
  }
  ICanvas2D::draw_backdrop_blur(blur);
}

void NanoVGCanvas::set_post_process(const PostProcessParams &params) {
  if (m_Hooks.on_post_process != nullptr) {
    m_Hooks.on_post_process(m_Hooks.user_data, params);
  }
}

void NanoVGCanvas::fill_rect(RectF rect, Radii radius, Color color) {
  if (m_Ctx == nullptr || rect.empty() || color.is_transparent()) {
    return;
  }
  nvgBeginPath(m_Ctx);
  add_rounded_rect_path(rect, radius);
  nvgFillColor(m_Ctx, to_nvg_color(color));
  nvgFill(m_Ctx);
}

void NanoVGCanvas::fill_linear_gradient(RectF rect, Radii radius,
                                        const LinearGradient &gradient) {
  if (m_Ctx == nullptr || rect.empty() || gradient.stops.empty()) {
    return;
  }
  if (gradient.stops.size() == 1) {
    fill_rect(rect, radius, gradient.stops.front().color);
    return;
  }

  if (gradient.stops.size() == 2) {
    const Color c0 = gradient.stops.front().color;
    const Color c1 = gradient.stops.back().color;
    NVGpaint paint =
        nvgLinearGradient(m_Ctx, gradient.x0, gradient.y0, gradient.x1,
                          gradient.y1, to_nvg_color(c0), to_nvg_color(c1));
    nvgBeginPath(m_Ctx);
    add_rounded_rect_path(rect, radius);
    nvgFillPaint(m_Ctx, paint);
    nvgFill(m_Ctx);
    return;
  }

  // Multi-stop linear gradient: clip to `rect` and paint contiguous bands.
  const float dx = gradient.x1 - gradient.x0;
  const float dy = gradient.y1 - gradient.y0;
  const float len = std::hypot(dx, dy);
  if (len < 1e-4f) {
    fill_rect(rect, radius, gradient.stops.back().color);
    return;
  }
  const float ux = dx / len;
  const float uy = dy / len;
  const float px = -uy;
  const float py = ux;
  const float diag = std::hypot(rect.width, rect.height) + 4.0f;
  const float cx = rect.x + rect.width * 0.5f;
  const float cy = rect.y + rect.height * 0.5f;
  const float proj_center = (cx - gradient.x0) * ux + (cy - gradient.y0) * uy;

  // For axis-aligned rects we can scissor cleanly; for rounded rects clip via
  // bounding scissor and draw full-width bands only when radius is zero, or
  // paint the base shape with the middle stop and blend sub-bands cleanly.
  const bool no_radius = (radius.top_left <= 0.01f && radius.top_right <= 0.01f &&
                          radius.bottom_right <= 0.01f && radius.bottom_left <= 0.01f);
  if (no_radius) {
    nvgSave(m_Ctx);
    nvgIntersectScissor(m_Ctx, rect.x, rect.y, rect.width, rect.height);
    for (std::size_t i = 0; i + 1 < gradient.stops.size(); ++i) {
      const float t0 = std::clamp(gradient.stops[i].offset, 0.0f, 1.0f);
      const float t1 = std::clamp(gradient.stops[i + 1].offset, t0, 1.0f);
      const float ax = gradient.x0 + dx * t0;
      const float ay = gradient.y0 + dy * t0;
      const float bx = gradient.x0 + dx * t1;
      const float by = gradient.y0 + dy * t1;
      const float s0 = (i == 0) ? std::min(t0 * len, proj_center - diag) : t0 * len;
      const float s1 = (i + 2 == gradient.stops.size())
                           ? std::max(t1 * len, proj_center + diag)
                           : t1 * len;
      const float mx0 = gradient.x0 + ux * s0;
      const float my0 = gradient.y0 + uy * s0;
      const float mx1 = gradient.x0 + ux * s1;
      const float my1 = gradient.y0 + uy * s1;
      NVGpaint paint = nvgLinearGradient(
          m_Ctx, ax, ay, bx, by,
          to_nvg_color(gradient.stops[i].color),
          to_nvg_color(gradient.stops[i + 1].color));
      nvgBeginPath(m_Ctx);
      nvgMoveTo(m_Ctx, mx0 - px * diag, my0 - py * diag);
      nvgLineTo(m_Ctx, mx1 - px * diag, my1 - py * diag);
      nvgLineTo(m_Ctx, mx1 + px * diag, my1 + py * diag);
      nvgLineTo(m_Ctx, mx0 + px * diag, my0 + py * diag);
      nvgClosePath(m_Ctx);
      nvgFillPaint(m_Ctx, paint);
      nvgFill(m_Ctx);
    }
    nvgRestore(m_Ctx);
    return;
  }

  // Rounded-rect multi-stop gradient (common for vertical gloss & Aqua gems):
  // split along vertical axis when vertical, otherwise average middle color
  // via two-half scissor passes so rounded corners stay crisp.
  nvgSave(m_Ctx);
  for (std::size_t i = 0; i + 1 < gradient.stops.size(); ++i) {
    const float t0 = std::clamp(gradient.stops[i].offset, 0.0f, 1.0f);
    const float t1 = std::clamp(gradient.stops[i + 1].offset, t0, 1.0f);
    const float ax = gradient.x0 + dx * t0;
    const float ay = gradient.y0 + dy * t0;
    const float bx = gradient.x0 + dx * t1;
    const float by = gradient.y0 + dy * t1;
    nvgSave(m_Ctx);
    if (std::abs(dx) <= std::abs(dy)) {
      const float y_lo = (i == 0) ? rect.y : std::min(ay, by);
      const float y_hi = (i + 2 == gradient.stops.size())
                             ? (rect.y + rect.height)
                             : std::max(ay, by);
      nvgIntersectScissor(m_Ctx, rect.x, y_lo, rect.width, std::max(0.0f, y_hi - y_lo));
    } else {
      const float x_lo = (i == 0) ? rect.x : std::min(ax, bx);
      const float x_hi = (i + 2 == gradient.stops.size())
                             ? (rect.x + rect.width)
                             : std::max(ax, bx);
      nvgIntersectScissor(m_Ctx, x_lo, rect.y, std::max(0.0f, x_hi - x_lo), rect.height);
    }
    NVGpaint paint = nvgLinearGradient(
        m_Ctx, ax, ay, bx, by,
        to_nvg_color(gradient.stops[i].color),
        to_nvg_color(gradient.stops[i + 1].color));
    nvgBeginPath(m_Ctx);
    add_rounded_rect_path(rect, radius);
    nvgFillPaint(m_Ctx, paint);
    nvgFill(m_Ctx);
    nvgRestore(m_Ctx);
  }
  nvgRestore(m_Ctx);
}

void NanoVGCanvas::fill_radial_gradient(RectF rect, Radii radius,
                                        const RadialGradient &gradient) {
  if (m_Ctx == nullptr || rect.empty() || gradient.stops.empty()) {
    return;
  }
  if (gradient.stops.size() == 1) {
    fill_rect(rect, radius, gradient.stops.front().color);
    return;
  }

  const Color c0 = gradient.stops.front().color;
  const Color c1 = gradient.stops.back().color;
  NVGpaint paint = nvgRadialGradient(
      m_Ctx, gradient.cx, gradient.cy, 0.0f, std::max(1.0f, gradient.radius),
      to_nvg_color(c0), to_nvg_color(c1));
  nvgBeginPath(m_Ctx);
  add_rounded_rect_path(rect, radius);
  nvgFillPaint(m_Ctx, paint);
  nvgFill(m_Ctx);
}

void NanoVGCanvas::draw_borders(RectF rect, const Borders &borders) {
  if (m_Ctx == nullptr || rect.empty()) {
    return;
  }

  const auto same_edge = [](const BorderEdge &a, const BorderEdge &b) {
    return a.style == b.style && std::abs(a.width - b.width) < 0.01f &&
           a.color.r == b.color.r && a.color.g == b.color.g &&
           a.color.b == b.color.b && a.color.a == b.color.a;
  };

  // Fast path: uniform border around all 4 sides (supports border-radius cleanly)
  if (borders.top.style != BorderStyle::None && borders.top.width > 0.0f &&
      same_edge(borders.top, borders.right) &&
      same_edge(borders.top, borders.bottom) &&
      same_edge(borders.top, borders.left)) {
    const float w = borders.top.width;
    const float half = w * 0.5f;
    RectF inset{rect.x + half, rect.y + half, std::max(0.0f, rect.width - w),
                std::max(0.0f, rect.height - w)};
    Radii r{std::max(0.0f, borders.radius.top_left - half),
            std::max(0.0f, borders.radius.top_right - half),
            std::max(0.0f, borders.radius.bottom_right - half),
            std::max(0.0f, borders.radius.bottom_left - half)};
    nvgBeginPath(m_Ctx);
    add_rounded_rect_path(inset, r);
    nvgStrokeWidth(m_Ctx, w);
    nvgStrokeColor(m_Ctx, to_nvg_color(borders.top.color));
    nvgStroke(m_Ctx);
    return;
  }

  // Per-edge path for asymmetric borders
  auto stroke_line = [this](const BorderEdge &edge, float x0, float y0,
                            float x1, float y1) {
    if (edge.style == BorderStyle::None || edge.width <= 0.0f ||
        edge.color.is_transparent()) {
      return;
    }
    nvgBeginPath(m_Ctx);
    nvgMoveTo(m_Ctx, x0, y0);
    nvgLineTo(m_Ctx, x1, y1);
    nvgStrokeWidth(m_Ctx, edge.width);
    nvgStrokeColor(m_Ctx, to_nvg_color(edge.color));
    nvgStroke(m_Ctx);
  };

  stroke_line(borders.top, rect.x, rect.y + borders.top.width * 0.5f,
              rect.x + rect.width, rect.y + borders.top.width * 0.5f);
  stroke_line(borders.bottom, rect.x,
              rect.y + rect.height - borders.bottom.width * 0.5f,
              rect.x + rect.width,
              rect.y + rect.height - borders.bottom.width * 0.5f);
  stroke_line(borders.left, rect.x + borders.left.width * 0.5f, rect.y,
              rect.x + borders.left.width * 0.5f, rect.y + rect.height);
  stroke_line(borders.right, rect.x + rect.width - borders.right.width * 0.5f,
              rect.y, rect.x + rect.width - borders.right.width * 0.5f,
              rect.y + rect.height);
}

void NanoVGCanvas::draw_gradient_border(RectF rect, Radii radius, float width,
                                        const LinearGradient &gradient) {
  if (m_Ctx == nullptr || rect.empty() || width <= 0.0f ||
      gradient.stops.empty()) {
    return;
  }
  const Color c0 = gradient.stops.front().color;
  const Color c1 = gradient.stops.back().color;
  if (c0.is_transparent() && c1.is_transparent()) {
    return;
  }

  const float half = width * 0.5f;
  const RectF inset{rect.x + half, rect.y + half,
                    std::max(0.0f, rect.width - width),
                    std::max(0.0f, rect.height - width)};
  const Radii r{std::max(0.0f, radius.top_left - half),
                std::max(0.0f, radius.top_right - half),
                std::max(0.0f, radius.bottom_right - half),
                std::max(0.0f, radius.bottom_left - half)};

  NVGpaint paint =
      nvgLinearGradient(m_Ctx, gradient.x0, gradient.y0, gradient.x1,
                        gradient.y1, to_nvg_color(c0), to_nvg_color(c1));
  nvgBeginPath(m_Ctx);
  add_rounded_rect_path(inset, r);
  nvgStrokeWidth(m_Ctx, width);
  nvgStrokePaint(m_Ctx, paint);
  nvgStroke(m_Ctx);
}

void NanoVGCanvas::fill_inverted_corner(RectF corner_box, Corner corner,
                                        Color color) {
  if (m_Ctx == nullptr || corner_box.empty() || color.is_transparent()) {
    return;
  }
  inverted_corner_path(corner_box, corner);
  nvgFillColor(m_Ctx, to_nvg_color(color));
  nvgFill(m_Ctx);
}

void NanoVGCanvas::draw_image_inverted_corner(ImageId image_id, RectF image_rect,
                                              RectF corner_box, Corner corner) {
  auto it = m_Images.find(image_id);
  if (m_Ctx == nullptr || corner_box.empty() || image_rect.empty() ||
      it == m_Images.end() || it->second.nvg_handle == 0) {
    return;
  }
  it->second.last_used_frame = m_FrameIndex;
  inverted_corner_path(corner_box, corner);
  nvgFillPaint(m_Ctx, nvgImagePattern(m_Ctx, image_rect.x, image_rect.y, image_rect.width,
                                      image_rect.height, 0.0f, it->second.nvg_handle, 1.0f));
  nvgFill(m_Ctx);
}

void NanoVGCanvas::inverted_corner_path(RectF corner_box, Corner corner) {
  const float r = std::min(corner_box.width, corner_box.height);
  const float x = corner_box.x;
  const float y = corner_box.y;
  constexpr float kHalfPi = NVG_PI * 0.5f;

  nvgBeginPath(m_Ctx);
  switch (corner) {
  case Corner::TopLeft:
    nvgMoveTo(m_Ctx, x, y + r);
    nvgLineTo(m_Ctx, x, y);
    nvgLineTo(m_Ctx, x + r, y);
    nvgArc(m_Ctx, x + r, y + r, r, -kHalfPi, -NVG_PI, NVG_CCW);
    break;
  case Corner::TopRight:
    nvgMoveTo(m_Ctx, x, y);
    nvgLineTo(m_Ctx, x + r, y);
    nvgLineTo(m_Ctx, x + r, y + r);
    nvgArc(m_Ctx, x, y + r, r, 0.0f, -kHalfPi, NVG_CCW);
    break;
  case Corner::BottomRight:
    nvgMoveTo(m_Ctx, x + r, y);
    nvgLineTo(m_Ctx, x + r, y + r);
    nvgLineTo(m_Ctx, x, y + r);
    nvgArc(m_Ctx, x, y, r, kHalfPi, 0.0f, NVG_CCW);
    break;
  case Corner::BottomLeft:
    nvgMoveTo(m_Ctx, x + r, y + r);
    nvgLineTo(m_Ctx, x, y + r);
    nvgLineTo(m_Ctx, x, y);
    nvgArc(m_Ctx, x + r, y, r, NVG_PI, kHalfPi, NVG_CCW);
    break;
  }
  nvgClosePath(m_Ctx);
}

void NanoVGCanvas::draw_box_shadow(const BoxShadow &shadow) {
  if (m_Ctx == nullptr || shadow.box.empty() || shadow.color.is_transparent()) {
    return;
  }

  const float avg_radius =
      (shadow.radius.top_left + shadow.radius.top_right +
       shadow.radius.bottom_right + shadow.radius.bottom_left) *
      0.25f;
  const float feather = std::max(1.0f, shadow.blur);
  const float delta = shadow.inset ? shadow.spread : -shadow.spread;
  const float sx = shadow.box.x + shadow.offset_x + delta;
  const float sy = shadow.box.y + shadow.offset_y + delta;
  const float sw = std::max(0.0f, shadow.box.width - delta * 2.0f);
  const float sh = std::max(0.0f, shadow.box.height - delta * 2.0f);

  NVGcolor col = to_nvg_color(shadow.color);
  NVGcolor transparent = col;
  transparent.a = 0.0f;

  const bool use_sdf = (m_Hooks.set_shadow_mode != nullptr);
  const float spread_adj = shadow.inset ? -shadow.spread : shadow.spread;
  const Radii sdf_radii{
      std::max(0.0f, shadow.radius.top_left + spread_adj),
      std::max(0.0f, shadow.radius.top_right + spread_adj),
      std::max(0.0f, shadow.radius.bottom_right + spread_adj),
      std::max(0.0f, shadow.radius.bottom_left + spread_adj),
  };

  const float outer_r = std::max(0.0f, avg_radius + shadow.spread);
  const float inner_r = std::max(0.0f, avg_radius - shadow.spread);
  NVGpaint paint =
      shadow.inset
          ? nvgBoxGradient(m_Ctx, sx, sy, sw, sh, inner_r, feather,
                           use_sdf ? col : transparent,
                           use_sdf ? transparent : col)
          : nvgBoxGradient(m_Ctx, sx, sy, sw, sh, outer_r, feather, col,
                           transparent);

  const float pad = use_sdf ? std::max(feather * 1.6f, 2.0f) : feather;
  nvgBeginPath(m_Ctx);
  if (shadow.inset) {
    add_rounded_rect_path(shadow.box, shadow.radius);
  } else {
    nvgRect(m_Ctx, sx - pad, sy - pad, sw + pad * 2.0f, sh + pad * 2.0f);
    add_rounded_rect_path(shadow.box, shadow.radius);
    nvgPathWinding(m_Ctx, NVG_HOLE);
  }
  nvgFillPaint(m_Ctx, paint);
  if (use_sdf) {
    m_Hooks.set_shadow_mode(m_Hooks.user_data, shadow.inset ? 2 : 1, sdf_radii);
  }
  nvgFill(m_Ctx);
  if (use_sdf) {
    m_Hooks.set_shadow_mode(m_Hooks.user_data, 0, {});
  }
}

void NanoVGCanvas::draw_text(const TextDrawParams &params) {
  if (m_Ctx == nullptr || params.text.empty() || params.color.is_transparent()) {
    return;
  }

  int font_handle = m_DefaultNvgFont;
  if (auto it = m_Fonts.find(params.font_id); it != m_Fonts.end()) {
    font_handle = it->second.nvg_font;
  }
  if (font_handle < 0) {
    return;
  }

  nvgFontFaceId(m_Ctx, font_handle);
  nvgFontSize(m_Ctx, params.font_size);
  nvgTextAlign(m_Ctx, NVG_ALIGN_LEFT | NVG_ALIGN_BASELINE);
  nvgFillColor(m_Ctx, to_nvg_color(params.color));
  nvgText(m_Ctx, params.bounds.x, params.baseline_y, params.text.c_str(),
          params.text.c_str() + params.text.size());

  const Color deco_col =
      params.decoration_color.is_transparent() ? params.color
                                               : params.decoration_color;
  auto draw_line = [&](float y) {
    nvgBeginPath(m_Ctx);
    nvgMoveTo(m_Ctx, params.bounds.x, y);
    nvgLineTo(m_Ctx, params.bounds.x + params.bounds.width, y);
    nvgStrokeWidth(m_Ctx, std::max(1.0f, params.font_size * 0.06f));
    nvgStrokeColor(m_Ctx, to_nvg_color(deco_col));
    nvgStroke(m_Ctx);
  };
  if (params.underline) {
    draw_line(params.baseline_y + std::max(1.5f, params.font_size * 0.12f));
  }
  if (params.line_through) {
    draw_line(params.baseline_y - params.font_size * 0.30f);
  }
  if (params.overline) {
    draw_line(params.bounds.y + 1.0f);
  }
}

void NanoVGCanvas::upload_image(ImageId image_id, const ImageBitmap &bitmap) {
  if (m_Ctx == nullptr || !bitmap.valid()) {
    return;
  }

  auto it = m_Images.find(image_id);
  if (it != m_Images.end()) {
    it->second.last_used_frame = m_FrameIndex;
    if (it->second.generation == bitmap.generation &&
        it->second.width == bitmap.width &&
        it->second.height == bitmap.height) {
      return;
    }
    if (it->second.width == bitmap.width &&
        it->second.height == bitmap.height && it->second.nvg_handle != 0) {
      nvgUpdateImage(m_Ctx, it->second.nvg_handle, bitmap.rgba.data());
      it->second.generation = bitmap.generation;
      return;
    }
    if (it->second.nvg_handle != 0) {
      nvgDeleteImage(m_Ctx, it->second.nvg_handle);
    }
    m_Images.erase(it);
  }

  const int handle = nvgCreateImageRGBA(
      m_Ctx, static_cast<int>(bitmap.width), static_cast<int>(bitmap.height),
      bitmap.premultiplied ? NVG_IMAGE_PREMULTIPLIED : 0, bitmap.rgba.data());
  if (handle != 0) {
    m_Images[image_id] =
        CachedImage{handle, bitmap.width, bitmap.height, bitmap.generation,
                    m_FrameIndex};
  }
}

void NanoVGCanvas::release_image(ImageId image_id) {
  auto it = m_Images.find(image_id);
  if (it != m_Images.end()) {
    if (m_Ctx != nullptr && it->second.nvg_handle != 0) {
      nvgDeleteImage(m_Ctx, it->second.nvg_handle);
    }
    m_Images.erase(it);
  }
}

void NanoVGCanvas::draw_image(ImageId image_id, RectF dst_rect,
                              Radii clip_radius, float opacity) {
  if (m_Ctx == nullptr || dst_rect.empty() || opacity <= 0.0f) {
    return;
  }
  auto it = m_Images.find(image_id);
  if (it == m_Images.end() || it->second.nvg_handle == 0) {
    return;
  }
  it->second.last_used_frame = m_FrameIndex;

  NVGpaint paint =
      nvgImagePattern(m_Ctx, dst_rect.x, dst_rect.y, dst_rect.width,
                      dst_rect.height, 0.0f, it->second.nvg_handle, opacity);
  nvgBeginPath(m_Ctx);
  add_rounded_rect_path(dst_rect, clip_radius);
  nvgFillPaint(m_Ctx, paint);
  nvgFill(m_Ctx);
}

void NanoVGCanvas::draw_image_region(ImageId image_id, RectF image_rect, RectF dst,
                                     Radii radii) {
  auto it = m_Images.find(image_id);
  if (m_Ctx == nullptr || dst.empty() || image_rect.empty() || it == m_Images.end() ||
      it->second.nvg_handle == 0) {
    return;
  }
  it->second.last_used_frame = m_FrameIndex;
  nvgBeginPath(m_Ctx);
  add_rounded_rect_path(dst, radii);
  nvgFillPaint(m_Ctx, nvgImagePattern(m_Ctx, image_rect.x, image_rect.y, image_rect.width,
                                      image_rect.height, 0.0f, it->second.nvg_handle, 1.0f));
  nvgFill(m_Ctx);
}

void NanoVGCanvas::draw_scrollbar(RectF track_rect, RectF thumb_rect,
                                  Color track_color, Color thumb_color,
                                  bool thin) {
  if (m_Ctx == nullptr) {
    return;
  }
  if (!thin && !track_rect.empty() && !track_color.is_transparent()) {
    fill_rect(track_rect, {}, track_color);
  }
  if (!thumb_rect.empty() && !thumb_color.is_transparent()) {
    const float r = std::min(thumb_rect.width, thumb_rect.height) * 0.5f;
    fill_rect(thumb_rect, Radii{r, r, r, r}, thumb_color);
  }
}

void NanoVGCanvas::draw_checkbox_mark(RectF rect, Color color) {
  if (m_Ctx == nullptr || rect.empty() || color.is_transparent()) {
    return;
  }
  nvgBeginPath(m_Ctx);
  nvgMoveTo(m_Ctx, rect.x + rect.width * 0.2f, rect.y + rect.height * 0.52f);
  nvgLineTo(m_Ctx, rect.x + rect.width * 0.42f, rect.y + rect.height * 0.76f);
  nvgLineTo(m_Ctx, rect.x + rect.width * 0.82f, rect.y + rect.height * 0.26f);
  nvgStrokeColor(m_Ctx, to_nvg_color(color));
  nvgStrokeWidth(m_Ctx, std::max(1.5f, std::min(rect.width, rect.height) * 0.14f));
  nvgLineCap(m_Ctx, NVG_ROUND);
  nvgLineJoin(m_Ctx, NVG_ROUND);
  nvgStroke(m_Ctx);
}

void NanoVGCanvas::draw_combobox_chevron(RectF rect, Color color) {
  if (m_Ctx == nullptr || rect.empty() || color.is_transparent()) {
    return;
  }
  nvgBeginPath(m_Ctx);
  nvgMoveTo(m_Ctx, rect.x + rect.width * 0.25f, rect.y + rect.height * 0.38f);
  nvgLineTo(m_Ctx, rect.x + rect.width * 0.50f, rect.y + rect.height * 0.65f);
  nvgLineTo(m_Ctx, rect.x + rect.width * 0.75f, rect.y + rect.height * 0.38f);
  nvgStrokeColor(m_Ctx, to_nvg_color(color));
  nvgStrokeWidth(m_Ctx, std::max(1.5f, std::min(rect.width, rect.height) * 0.12f));
  nvgLineCap(m_Ctx, NVG_ROUND);
  nvgLineJoin(m_Ctx, NVG_ROUND);
  nvgStroke(m_Ctx);
}

} // namespace giraffa::raster
