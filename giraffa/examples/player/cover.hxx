#pragma once

#include <foundation/datatypes.hxx>

#include <string>

namespace giraffa::player {

/// The picture of the album: from the file, or `cover.jpg` and the like beside
/// it; a square of `size` pixels as a BMP file. Empty: there is none.
[[nodiscard]] foundation::Data cover_of(const foundation::SoundObject &sound, const std::string &path, std::uint32_t size);

/// `rgba` of any size as such a square, its middle.
[[nodiscard]] foundation::Data square(const std::uint8_t *rgba, std::uint32_t width, std::uint32_t height, std::uint32_t size);

} // namespace giraffa::player
