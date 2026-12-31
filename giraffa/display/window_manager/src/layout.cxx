#include <giraffa/wm/layout.hxx>

#include <algorithm>
#include <cmath>

namespace giraffa::wm {

SnapZone detect_snap_zone(float pointer_x, float pointer_y,
                          raster::RectF workarea,
                          const LayoutConfig &cfg) noexcept {
  if (workarea.empty()) {
    return SnapZone::None;
  }

  const float rel_x = pointer_x - workarea.x;
  const float rel_y = pointer_y - workarea.y;
  const bool near_left = rel_x <= cfg.snap_edge_margin;
  const bool near_right = rel_x >= workarea.width - cfg.snap_edge_margin;
  const bool near_top = rel_y <= cfg.snap_edge_margin;
  const bool near_bottom = rel_y >= workarea.height - cfg.snap_edge_margin;

  if (near_left) {
    if (rel_y <= cfg.snap_corner_margin) {
      return SnapZone::TopLeft;
    }
    if (rel_y >= workarea.height - cfg.snap_corner_margin) {
      return SnapZone::BottomLeft;
    }
    return SnapZone::LeftHalf;
  }
  if (near_right) {
    if (rel_y <= cfg.snap_corner_margin) {
      return SnapZone::TopRight;
    }
    if (rel_y >= workarea.height - cfg.snap_corner_margin) {
      return SnapZone::BottomRight;
    }
    return SnapZone::RightHalf;
  }
  if (near_top && !near_bottom) {
    return SnapZone::Maximize;
  }
  return SnapZone::None;
}

raster::RectF compute_snap_rect(SnapZone zone, raster::RectF workarea,
                                const LayoutConfig &cfg) noexcept {
  if (zone == SnapZone::None || workarea.empty()) {
    return {};
  }
  if (zone == SnapZone::Maximize) {
    return workarea;
  }

  const float ox = workarea.x + cfg.outer_gap;
  const float oy = workarea.y + cfg.outer_gap;
  const float avail_w = std::max(1.0f, workarea.width - cfg.outer_gap * 2.0f);
  const float avail_h = std::max(1.0f, workarea.height - cfg.outer_gap * 2.0f);
  const float half_w = std::max(1.0f, (avail_w - cfg.inner_gap) * 0.5f);
  const float half_h = std::max(1.0f, (avail_h - cfg.inner_gap) * 0.5f);
  const float right_x = ox + half_w + cfg.inner_gap;
  const float bottom_y = oy + half_h + cfg.inner_gap;

  switch (zone) {
  case SnapZone::LeftHalf:
    return raster::RectF{ox, oy, half_w, avail_h};
  case SnapZone::RightHalf:
    return raster::RectF{right_x, oy, half_w, avail_h};
  case SnapZone::TopLeft:
    return raster::RectF{ox, oy, half_w, half_h};
  case SnapZone::TopRight:
    return raster::RectF{right_x, oy, half_w, half_h};
  case SnapZone::BottomLeft:
    return raster::RectF{ox, bottom_y, half_w, half_h};
  case SnapZone::BottomRight:
    return raster::RectF{right_x, bottom_y, half_w, half_h};
  case SnapZone::Maximize:
  case SnapZone::None:
  default:
    return workarea;
  }
}

std::vector<raster::RectF>
compute_master_stack_layout(std::size_t window_count, raster::RectF workarea,
                            const LayoutConfig &cfg) {
  std::vector<raster::RectF> out;
  if (window_count == 0 || workarea.empty()) {
    return out;
  }

  const float ox = workarea.x + cfg.outer_gap;
  const float oy = workarea.y + cfg.outer_gap;
  const float avail_w = std::max(1.0f, workarea.width - cfg.outer_gap * 2.0f);
  const float avail_h = std::max(1.0f, workarea.height - cfg.outer_gap * 2.0f);

  if (window_count == 1) {
    out.push_back(raster::RectF{ox, oy, avail_w, avail_h});
    return out;
  }

  const float ratio = std::clamp(cfg.master_ratio, 0.25f, 0.80f);
  const float master_w = std::max(1.0f, (avail_w - cfg.inner_gap) * ratio);
  const float stack_w = std::max(1.0f, avail_w - cfg.inner_gap - master_w);
  const float stack_x = ox + master_w + cfg.inner_gap;

  out.reserve(window_count);
  out.push_back(raster::RectF{ox, oy, master_w, avail_h});

  const std::size_t stack_n = window_count - 1;
  const float total_gaps =
      cfg.inner_gap * static_cast<float>(stack_n > 0 ? stack_n - 1 : 0);
  const float cell_h =
      std::max(1.0f, (avail_h - total_gaps) / static_cast<float>(stack_n));

  for (std::size_t i = 0; i < stack_n; ++i) {
    const float y = oy + static_cast<float>(i) * (cell_h + cfg.inner_gap);
    out.push_back(raster::RectF{stack_x, y, stack_w, cell_h});
  }
  return out;
}

std::vector<raster::RectF> compute_overview_layout(std::size_t window_count,
                                                   raster::RectF workarea,
                                                   const LayoutConfig &cfg) {
  std::vector<raster::RectF> out;
  if (window_count == 0 || workarea.empty()) {
    return out;
  }

  const float pad = std::max(cfg.outer_gap * 2.0f, 32.0f);
  const float gap = std::max(cfg.inner_gap * 1.5f, 18.0f);
  const float ox = workarea.x + pad;
  const float oy = workarea.y + pad;
  const float avail_w = std::max(1.0f, workarea.width - pad * 2.0f);
  const float avail_h = std::max(1.0f, workarea.height - pad * 2.0f);

  const std::size_t cols =
      static_cast<std::size_t>(std::ceil(std::sqrt(static_cast<double>(window_count))));
  const std::size_t rows = (window_count + cols - 1) / cols;

  const float cell_w =
      std::max(1.0f, (avail_w - gap * static_cast<float>(cols - 1)) /
                         static_cast<float>(cols));
  const float cell_h =
      std::max(1.0f, (avail_h - gap * static_cast<float>(rows - 1)) /
                         static_cast<float>(rows));

  out.reserve(window_count);
  for (std::size_t i = 0; i < window_count; ++i) {
    const std::size_t r = i / cols;
    const std::size_t c = i % cols;
    const float x = ox + static_cast<float>(c) * (cell_w + gap);
    const float y = oy + static_cast<float>(r) * (cell_h + gap);
    out.push_back(raster::RectF{x, y, cell_w, cell_h});
  }
  return out;
}

std::vector<raster::RectF>
compute_overview_layout(const std::vector<raster::RectF> &window_rects,
                        raster::RectF workarea, const LayoutConfig &cfg) {
  auto cells = compute_overview_layout(window_rects.size(), workarea, cfg);
  for (std::size_t i = 0; i < cells.size(); ++i) {
    const auto &src = window_rects[i];
    if (src.width <= 0.0f || src.height <= 0.0f) {
      continue; // unknown size: keep the cell
    }
    const auto &cell = cells[i];
    const float s = std::min({cell.width / src.width, cell.height / src.height, 1.0f});
    const float w = src.width * s;
    const float h = src.height * s;
    cells[i] = raster::RectF{cell.x + (cell.width - w) * 0.5f,
                             cell.y + (cell.height - h) * 0.5f, w, h};
  }
  return cells;
}

} // namespace giraffa::wm
