#pragma once

#include <foundation/sound.hxx>

#include <cstdio>
#include <memory>
#include <span>
#include <string>

/// The sound files DataTypes knows (datatypes.cxx).
namespace foundation::sound {

using Bytes = std::span<const std::uint8_t>;

/// Where a file's bytes are: on a disk, or in memory.
struct Place {
  std::string path;
  std::shared_ptr<const Data> bytes; ///< null: at `path`
};

/// What is known without decoding: enough for a list of files.
struct Sound {
  std::uint32_t rate = 0, channels = 0;
  std::uint64_t frames = 0;
  SoundTags tags;
  SoundSource open;
};

/// As DataType::match.
int match_wav(Bytes head);
int match_mp3(Bytes head);
int match_flac(Bytes head);
int match_ogg(Bytes head);

Result<Sound> open_wav(const Place &place);
Result<Sound> open_mp3(const Place &place);
Result<Sound> open_flac(const Place &place);
Result<Sound> open_ogg(const Place &place);

/// A file read in large pieces, wherever a decoder jumps to.
class Source {
public:
  static Result<std::unique_ptr<Source>> open(const Place &place);

  /// Less than `n`: the end, or failed().
  std::size_t read(void *out, std::size_t n);
  bool seek(std::uint64_t at);
  [[nodiscard]] std::uint64_t at() const noexcept { return m_At; }
  [[nodiscard]] std::uint64_t size() const noexcept { return m_Size; }
  [[nodiscard]] bool failed() const noexcept { return m_Failed; }
  /// While it is true the file reads as if it ended here.
  void stop_at(const std::atomic<bool> *stop) noexcept { m_Stop = stop; }

private:
  struct Closer {
    void operator()(std::FILE *f) const { (void)std::fclose(f); }
  };
  static constexpr std::size_t kBlock = 65536;

  std::unique_ptr<std::FILE, Closer> m_File;
  std::shared_ptr<const Data> m_Bytes;
  Data m_Block;
  std::uint64_t m_BlockAt = 0, m_FileAt = 0;
  std::uint64_t m_At = 0, m_Size = 0;
  const std::atomic<bool> *m_Stop = nullptr;
  bool m_Failed = false;
};

/// The tags of an MP3 file: ID3v2 at its beginning, ID3v1 at its end.
SoundTags read_id3(const Place &place, Source &file);
/// One "KEY=value" of the comments FLAC and Ogg files carry.
void add_comment(SoundTags &tags, std::string_view comment);
/// A picture block of FLAC at `at` of `place`, or decoded from a comment.
void add_flac_picture(SoundTags &tags, const Place &place, Source &file, std::uint64_t at, std::uint64_t size, bool &front);
/// The bytes a tag takes at the beginning of a file; 0: there is none.
std::uint64_t id3_size(Bytes head);

} // namespace foundation::sound
