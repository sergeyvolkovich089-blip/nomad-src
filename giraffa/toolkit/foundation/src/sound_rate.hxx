#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>

namespace foundation::sound {

/// Sound of any rate as SoundOutput takes it (sound_nomad.cxx, sound_posix.cxx).
class Rate {
public:
  /// Null: a rate nobody plays, or no memory.
  static std::unique_ptr<Rate> make(std::uint32_t rate, std::uint32_t channels);
  virtual ~Rate() = default;
  /// Takes frames from `in` (`left`, both moved on), makes up to `max`. After
  /// the last frame call it with `end` until it returns 0.
  virtual std::size_t run(const std::int16_t *&in, std::size_t &left, bool end, std::int16_t *out, std::size_t max) = 0;
};

} // namespace foundation::sound
