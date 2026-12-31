#pragma once

#include <foundation/result.hxx>
#include <foundation/value.hxx>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace foundation {

/// Sound as it comes out of a file, piece by piece: 16-bit samples of one or
/// two channels in turn. A file with more is mixed down to two. One thread's
/// at a time.
class SoundReader {
public:
  virtual ~SoundReader() = default;

  [[nodiscard]] std::uint32_t rate() const noexcept { return m_Rate; }
  [[nodiscard]] std::uint32_t channels() const noexcept { return m_Channels; } ///< 1 or 2
  /// A frame is a sample of each channel. 0: nobody knows; and see exact().
  [[nodiscard]] std::uint64_t frames() const noexcept { return m_Frames; }
  /// Whether frames() is what the file says, or an estimate from its size.
  [[nodiscard]] bool exact() const noexcept { return m_Exact; }

  /// Up to `frames` of them; less is the end, or see failed().
  virtual std::size_t read(std::int16_t *out, std::size_t frames) = 0;
  /// False: the file cannot be read there, and reading goes on nowhere.
  virtual bool seek(std::uint64_t frame) = 0;
  /// The disk refused, not the end of the sound.
  [[nodiscard]] virtual bool failed() const = 0;

  /// What a format without a table of contents (MP3) knows only once it is
  /// read to its end: its length, and where its seconds are. Without it a seek
  /// goes through all that lies before. Another reader of the same sound can
  /// make it on another thread; `stop` ends that early.
  /// That reader is good for nothing afterwards.
  struct Index {
    std::uint64_t frames = 0;
    std::shared_ptr<void> table;
    std::uint32_t count = 0;
  };
  [[nodiscard]] virtual bool wants_index() const { return false; }
  virtual std::optional<Index> index(const std::atomic<bool> &stop) {
    (void)stop;
    return std::nullopt;
  }
  virtual void use(const Index &index) { (void)index; }

protected:
  std::uint32_t m_Rate = 0, m_Channels = 0;
  std::uint64_t m_Frames = 0;
  bool m_Exact = true;
};

/// What a file says about its sound. Empty: nothing.
struct SoundTags {
  std::string title, artist, album;
  unsigned track = 0;
  /// The picture of the album as a file of its own (DataTypes reads it); it is
  /// fetched when somebody asks.
  std::function<Data()> cover;
};

/// A sound that is not opened yet: each call is another reader, at its beginning.
using SoundSource = std::function<Result<std::unique_ptr<SoundReader>>()>;

} // namespace foundation
