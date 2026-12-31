#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace giraffa::imaging {

struct Bitmap {
  std::uint32_t width = 0;
  std::uint32_t height = 0;
  /// RGBA8888 pixel data (width * height * 4 bytes), not multiplied by alpha
  /// unless `premultiplied` says so.
  std::vector<std::uint8_t> rgba;
  bool premultiplied = false;
  /// Monotonically incremented when pixels change (used by GPU texture caches).
  std::uint64_t generation = 1;
  /// Set by raster::ResourceStore: the id to upload and draw these pixels under.
  /// Every size of an image has its own, so two of them can be in one picture.
  std::uint64_t id = 0;

  [[nodiscard]] bool valid() const noexcept {
    return width > 0 && height > 0 &&
           rgba.size() >= static_cast<std::size_t>(width) * height * 4U;
  }
};

} // namespace giraffa::imaging
