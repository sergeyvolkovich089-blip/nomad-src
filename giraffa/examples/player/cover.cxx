#include "cover.hxx"

#include <foundation/files.hxx>

#include <algorithm>
#include <array>

namespace giraffa::player {

using foundation::Data;
namespace files = foundation::files;

namespace {

/// Larger ones are photographs, and take their time and memory.
constexpr std::uint64_t kMostPixels = 24'000'000;
constexpr std::uint64_t kMostBytes = 32U << 20;

Data drawn(const foundation::Result<foundation::Ref<foundation::DataObject>> &object, std::uint32_t size) {
  if (!object) return {};
  const auto picture = foundation::object_cast<foundation::PictureObject>(*object);
  if (!picture || std::uint64_t{picture->width()} * picture->height() > kMostPixels) return {};
  if (!picture->decode()) return {};
  return square(picture->pixels().data(), picture->width(), picture->height(), size);
}

} // namespace

Data square(const std::uint8_t *rgba, std::uint32_t width, std::uint32_t height, std::uint32_t size) {
  const std::uint32_t side = std::min(width, height);
  if (side == 0) return {};
  size = std::min(size, side);
  const std::uint64_t left = (width - side) / 2, top = (height - side) / 2;
  const std::uint32_t stride = (size * 3 + 3) / 4 * 4, bytes = stride * size;
  Data out(54 + std::size_t{bytes});
  const auto put = [&](std::size_t at, std::uint32_t v, int n) {
    for (int i = 0; i < n; ++i) out[at + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(v >> (8 * i));
  };
  out[0] = 'B', out[1] = 'M';
  put(2, 54 + bytes, 4);
  put(10, 54, 4);
  put(14, 40, 4);
  put(18, size, 4);
  put(22, size, 4);
  put(26, 1, 2);
  put(28, 24, 2);
  put(34, bytes, 4);
  for (std::uint32_t y = 0; y < size; ++y) {
    const std::uint64_t y0 = top + std::uint64_t{y} * side / size, y1 = std::max(y0 + 1, top + std::uint64_t{y + 1} * side / size);
    std::uint8_t *row = &out[54 + std::size_t{stride} * (size - 1 - y)];
    for (std::uint32_t x = 0; x < size; ++x) {
      const std::uint64_t x0 = left + std::uint64_t{x} * side / size, x1 = std::max(x0 + 1, left + std::uint64_t{x + 1} * side / size);
      std::array<std::uint64_t, 3> sum{};
      for (std::uint64_t v = y0; v < y1; ++v) {
        const std::uint8_t *p = rgba + (v * width + x0) * 4;
        for (std::uint64_t u = x0; u < x1; ++u, p += 4) {
          for (int c = 0; c < 3; ++c) sum[static_cast<std::size_t>(c)] += p[c] * std::uint32_t{p[3]}; // on black
        }
      }
      const std::uint64_t n = (y1 - y0) * (x1 - x0) * 255;
      for (int c = 0; c < 3; ++c) *row++ = static_cast<std::uint8_t>((sum[static_cast<std::size_t>(2 - c)] + n / 2) / n);
    }
  }
  return out;
}

Data cover_of(const foundation::SoundObject &sound, const std::string &path, std::uint32_t size) {
  const auto &types = foundation::DataTypes::shared();
  if (const Data own = sound.cover(); !own.empty()) {
    if (Data out = drawn(types.read(own), size); !out.empty()) return out;
  }
  const std::string folder = path.substr(0, path.size() - files::name_of(path).size());
  const auto beside = files::list(folder.empty() ? "." : folder);
  if (!beside) return {};
  static constexpr std::array<std::string_view, 6> names = {"cover.jpg", "cover.png", "folder.jpg", "folder.png", "front.jpg", "front.png"};
  for (const auto name : names) {
    for (const auto &file : *beside) {
      if (file.directory || file.size > kMostBytes || file.name.size() != name.size() ||
          !std::ranges::equal(file.name, name, [](char a, char b) { return (a >= 'A' && a <= 'Z' ? a + 32 : a) == b; })) {
        continue;
      }
      if (Data out = drawn(types.open(file.path), size); !out.empty()) return out;
    }
  }
  return {};
}

} // namespace giraffa::player
