#pragma once

#include <giraffa/raster/display_list.hxx>
#include <giraffa/raster/software_canvas.hxx>

#include <cstdint>
#include <vector>

namespace giraffa::raster {

/// Finds where a frame differs from the one before it, by comparing what the
/// two display lists draw. A renderer that keeps its picture between frames
/// draws only there.
class FrameDamage {
public:
  struct Item {
    std::uint64_t hash = 0;
    RectI bounds;
    /// Backdrop blur: the pixels its result depends on. Empty for the rest.
    RectI reads;
  };

  /// The rectangles to draw again; they do not overlap. Remembers `list`.
  [[nodiscard]] std::vector<RectI> update(const DisplayList &list, RectI viewport);

  /// The next frame is drawn whole.
  void reset() noexcept { m_Known = false; }

private:
  std::vector<Item> m_Items;
  RectI m_Viewport;
  bool m_Known = false;
};

} // namespace giraffa::raster
