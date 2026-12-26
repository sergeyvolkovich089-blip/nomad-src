#pragma once

#include <giraffa/raster/canvas.hxx>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace giraffa::wm {

enum class LayoutMode : std::uint8_t {
  Floating = 0,
  TilingMasterStack = 1,
  Overview = 2,
};

enum class SnapZone : std::uint8_t {
  None = 0,
  LeftHalf,
  RightHalf,
  Maximize,
  TopLeft,
  TopRight,
  BottomLeft,
  BottomRight,
};

struct LayoutConfig {
  float outer_gap = 12.0f;
  float inner_gap = 10.0f;
  float master_ratio = 0.58f;
  float snap_edge_margin = 16.0f;
  float snap_corner_margin = 64.0f;
};

/// Detects magnetic edge/corner snap zone from pointer screen coordinates.
[[nodiscard]] SnapZone detect_snap_zone(float pointer_x, float pointer_y,
                                        raster::RectF workarea,
                                        const LayoutConfig &cfg = {}) noexcept;

/// Computes target window geometry for a given SnapZone inside `workarea`.
[[nodiscard]] raster::RectF
compute_snap_rect(SnapZone zone, raster::RectF workarea,
                  const LayoutConfig &cfg = {}) noexcept;

/// Computes Master-Stack tiling rectangles for `window_count` windows.
[[nodiscard]] std::vector<raster::RectF>
compute_master_stack_layout(std::size_t window_count, raster::RectF workarea,
                            const LayoutConfig &cfg = {});

/// Computes a clean centered Overview / Exposé grid for `window_count` windows.
[[nodiscard]] std::vector<raster::RectF>
compute_overview_layout(std::size_t window_count, raster::RectF workarea,
                        const LayoutConfig &cfg = {});

/// Overview grid for windows of the given sizes: each window is fitted into
/// its cell with its own aspect ratio, centred, and never scaled above 1:1
/// (stretching or upscaling makes previews look squashed and blurry).
[[nodiscard]] std::vector<raster::RectF>
compute_overview_layout(const std::vector<raster::RectF> &window_rects,
                        raster::RectF workarea, const LayoutConfig &cfg = {});

} // namespace giraffa::wm
