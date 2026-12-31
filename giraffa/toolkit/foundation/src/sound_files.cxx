// WAV, MP3, FLAC and Ogg Vorbis: how long they are, and their samples.
#include "sound_files.hxx"

#include "dr_flac.h"
#include "dr_mp3.h"
#define STB_VORBIS_HEADER_ONLY
#include "stb_vorbis.c"
#undef STB_VORBIS_HEADER_ONLY

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <string_view>
#include <utility>
#include <vector>

extern "C" drmp3_uint64 sound_mp3_index(drmp3 *mp3, drmp3_seek_point *points, drmp3_uint32 *count); // sound_libs.c

namespace foundation::sound {

namespace {

constexpr std::uint32_t kRateLimit = 768000;
constexpr std::uint32_t kChannelLimit = 32;

Error damaged(const char *what) { return {Error::Kind::BadData, "the file is damaged", what}; }

bool has(Bytes b, std::size_t at, std::string_view mark) {
  return b.size() >= at + mark.size() && std::memcmp(b.data() + at, mark.data(), mark.size()) == 0;
}

std::uint32_t little(const std::uint8_t *p, unsigned n) {
  std::uint32_t v = 0;
  for (unsigned i = 0; i < n; ++i) v |= static_cast<std::uint32_t>(p[i]) << (8 * i);
  return v;
}

/// Two channels from more. A letter for each channel in the file's order: L R
/// front, C front centre, l r beside or behind, c behind in the middle, E bass
/// (left out, as everywhere).
class Mixer {
public:
  Mixer(std::uint32_t channels, bool vorbis) : m_Channels(channels) {
    if (channels <= 2) return;
    static constexpr std::string_view wav[] = {"LRC", "LRlr", "LRClr", "LRCElr", "LRCEclr", "LRCElrlr"};
    static constexpr std::string_view ogg[] = {"LCR", "LRlr", "LCRlr", "LCRlrE", "LCRlrcE", "LCRlrlrE"};
    const std::string_view order = channels > 8 ? "LR" : vorbis ? ogg[channels - 3] : wav[channels - 3];
    double left = 0, right = 0;
    for (std::size_t i = 0; i < order.size(); ++i) {
      const char c = order[i];
      const double side = c == 'l' || c == 'r' || c == 'C' ? std::sqrt(0.5) : c == 'c' ? 0.5 : 1;
      m_Left[i] = c == 'E' || c == 'R' || c == 'r' ? 0 : side;
      m_Right[i] = c == 'E' || c == 'L' || c == 'l' ? 0 : side;
      left += m_Left[i];
      right += m_Right[i];
    }
    for (auto &g : m_Left) g /= left;
    for (auto &g : m_Right) g /= right;
  }

  [[nodiscard]] std::uint32_t out() const noexcept { return std::min(m_Channels, 2U); }

  /// `take(out, frames)` brings frames of the file as they are.
  template <class Take> std::size_t read(std::int16_t *out, std::size_t frames, Take take) {
    if (m_Channels <= 2) return take(out, frames);
    std::size_t done = 0;
    m_Wide.resize(kPiece * m_Channels);
    while (done < frames) {
      const std::size_t want = std::min(frames - done, kPiece), got = take(m_Wide.data(), want);
      for (std::size_t f = 0; f < got; ++f) {
        double l = 0, r = 0;
        for (std::uint32_t c = 0; c < std::min(m_Channels, 8U); ++c) {
          l += m_Wide[f * m_Channels + c] * m_Left[c];
          r += m_Wide[f * m_Channels + c] * m_Right[c];
        }
        out[2 * (done + f)] = static_cast<std::int16_t>(std::lrint(l));
        out[2 * (done + f) + 1] = static_cast<std::int16_t>(std::lrint(r));
      }
      done += got;
      if (got < want) break;
    }
    return done;
  }

private:
  static constexpr std::size_t kPiece = 1024;
  std::uint32_t m_Channels;
  std::array<double, 8> m_Left{}, m_Right{};
  std::vector<std::int16_t> m_Wide;
};

/// From an opened reader: all but the tags.
Sound about(const SoundReader &reader, SoundTags tags, SoundSource open) {
  return {reader.rate(), reader.channels(), reader.frames(), std::move(tags), std::move(open)};
}

template <class Reader> SoundSource again(const Place &place) {
  return [place]() -> Result<std::unique_ptr<SoundReader>> {
    auto reader = Reader::open(place);
    if (!reader) return reader.error();
    return std::unique_ptr<SoundReader>(std::move(*reader));
  };
}

// ---- WAV ----

class Wave final : public SoundReader {
public:
  static Result<std::unique_ptr<Wave>> open(const Place &place) {
    auto file = Source::open(place);
    if (!file) return file.error();
    std::unique_ptr<Wave> w(new Wave(std::move(*file)));
    Source &in = *w->m_File;
    std::uint8_t head[12];
    if (in.read(head, 12) != 12) return damaged("WAV");
    std::uint32_t channels = 0;
    for (;;) {
      std::uint8_t chunk[8], format[26] = {};
      if (in.read(chunk, 8) != 8) return damaged("WAV");
      const std::uint64_t size = little(chunk + 4, 4), at = in.at();
      if (has(chunk, 0, "fmt ")) {
        if (size < 16 || in.read(format, static_cast<std::size_t>(std::min<std::uint64_t>(size, sizeof format))) < 16) return damaged("WAV");
        std::uint32_t kind = little(format, 2);
        if (kind == 0xFFFE && size >= 26) kind = little(format + 24, 2);
        channels = little(format + 2, 2);
        w->m_Rate = little(format + 4, 4);
        w->m_Width = little(format + 14, 2) / 8;
        w->m_Float = kind == 3;
        const bool known = kind == 1 ? w->m_Width >= 1 && w->m_Width <= 4 : kind == 3 && (w->m_Width == 4 || w->m_Width == 8);
        if (!known || little(format + 14, 2) % 8 != 0) {
          return Error{Error::Kind::Unsupported, "only WAV files with plain samples are read", {}};
        }
      } else if (has(chunk, 0, "data")) {
        if (channels == 0 || channels > kChannelLimit || w->m_Rate == 0 || w->m_Rate > kRateLimit) return damaged("WAV");
        w->m_Wide = channels * w->m_Width;
        w->m_Begin = at;
        // A recording that was cut off is played as far as it goes.
        w->m_Frames = std::min(size, in.size() - at) / w->m_Wide;
        w->m_Mixer = Mixer(channels, false);
        w->m_Channels = w->m_Mixer.out();
        w->m_Source = channels;
        return w;
      }
      if (!in.seek(at + size + (size & 1))) return damaged("WAV");
    }
  }

  std::size_t read(std::int16_t *out, std::size_t frames) override {
    return m_Mixer.read(out, frames, [this](std::int16_t *to, std::size_t n) { return take(to, n); });
  }

  bool seek(std::uint64_t frame) override {
    m_At = std::min(frame, m_Frames);
    return m_File->seek(m_Begin + m_At * m_Wide);
  }

  [[nodiscard]] bool failed() const override { return m_File->failed(); }

private:
  explicit Wave(std::unique_ptr<Source> file) : m_File(std::move(file)) {}

  std::size_t take(std::int16_t *out, std::size_t frames) {
    std::size_t done = 0;
    while (done < frames && m_At < m_Frames) {
      std::uint8_t raw[16384];
      const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>({frames - done, sizeof raw / m_Wide, m_Frames - m_At}));
      const std::size_t got = m_File->read(raw, want * m_Wide) / m_Wide;
      for (std::size_t i = 0; i < got * m_Source; ++i) out[done * m_Source + i] = sample(raw + i * m_Width);
      done += got;
      m_At += got;
      if (got < want) break;
    }
    return done;
  }

  [[nodiscard]] std::int16_t sample(const std::uint8_t *p) const {
    if (m_Float) {
      double v;
      if (m_Width == 4) {
        float f;
        std::memcpy(&f, p, 4);
        v = f;
      } else {
        std::memcpy(&v, p, 8);
      }
      return v == v ? static_cast<std::int16_t>(std::lrint(std::clamp(v, -1.0, 1.0) * 32767)) : std::int16_t{0};
    }
    return m_Width == 1 ? static_cast<std::int16_t>((static_cast<int>(*p) - 128) * 256)
                        : static_cast<std::int16_t>(little(p + m_Width - 2, 2));
  }

  std::unique_ptr<Source> m_File;
  Mixer m_Mixer{2, false};
  std::uint32_t m_Source = 0, m_Width = 0, m_Wide = 1;
  bool m_Float = false;
  std::uint64_t m_Begin = 0, m_At = 0;
};

// ---- MP3 ----

/// The header of one MPEG frame, layers I to III.
struct Frame {
  std::uint32_t rate = 0, kbps = 0, bytes = 0, samples = 0, kind = 0;
};

Frame frame_at(const std::uint8_t *h) {
  if (h[0] != 0xFF || (h[1] & 0xE0) != 0xE0) return {};
  const unsigned version = h[1] >> 3 & 3, layer = h[1] >> 1 & 3, rate = h[2] >> 2 & 3, bits = h[2] >> 4;
  if (version == 1 || layer == 0 || rate == 3 || bits == 0 || bits == 15 || (h[3] & 3) == 2) return {};
  static constexpr std::uint16_t kbps[5][15] = {
      {0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448}, // 1, I
      {0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384},    // 1, II
      {0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320},     // 1, III
      {0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256},    // 2, I
      {0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160}};        // 2, II and III
  static constexpr std::uint32_t rates[3] = {44100, 48000, 32000};
  const bool first = version == 3;
  Frame f;
  f.rate = rates[rate] >> (first ? 0 : version == 2 ? 1 : 2);
  f.kbps = kbps[first ? 3 - layer : layer == 3 ? 3 : 4][bits];
  f.samples = layer == 3 ? 384 : layer == 1 && !first ? 576 : 1152;
  const std::uint32_t pad = h[2] >> 1 & 1;
  f.bytes = layer == 3 ? (12 * f.kbps * 1000 / f.rate + pad) * 4 : f.samples / 8 * f.kbps * 1000 / f.rate + pad;
  f.kind = version << 4 | layer << 2 | rate;
  return f;
}

/// How many frames of one kind follow each other from `at`, up to `enough`.
unsigned frames_from(Bytes b, std::size_t at, unsigned enough) {
  unsigned n = 0;
  for (std::uint32_t kind = 0; n < enough && at + 4 <= b.size(); ++n) {
    const Frame f = frame_at(b.data() + at);
    if (f.bytes < 4 || (n != 0 && f.kind != kind)) return 0;
    kind = f.kind;
    at += f.bytes;
  }
  return n;
}

class Mp3 final : public SoundReader {
public:
  static Result<std::unique_ptr<Mp3>> open(const Place &place) {
    auto file = Source::open(place);
    if (!file) return file.error();
    std::unique_ptr<Mp3> m(new Mp3(std::move(*file)));
    if (drmp3_init(&m->m_Mp3, on_read, on_seek, on_tell, nullptr, m->m_File.get(), nullptr) == DRMP3_FALSE) {
      return m->failed() ? Error{Error::Kind::Io, "the file cannot be read", {}} : damaged("MP3");
    }
    m->m_Open = true;
    m->m_Rate = m->m_Mp3.sampleRate;
    m->m_Channels = m->m_Mp3.channels;
    if (m->m_Rate == 0 || m->m_Channels == 0 || m->m_Channels > 2) return damaged("MP3");
    m->measure();
    return m;
  }

  ~Mp3() override {
    if (m_Open) drmp3_uninit(&m_Mp3);
  }

  std::size_t read(std::int16_t *out, std::size_t frames) override {
    return static_cast<std::size_t>(drmp3_read_pcm_frames_s16(&m_Mp3, frames, out));
  }

  bool seek(std::uint64_t frame) override {
    // To the end is no place to go on from: the next read says it is over.
    if (m_Exact && frame >= m_Frames) frame = m_Frames;
    return drmp3_seek_to_pcm_frame(&m_Mp3, frame) != DRMP3_FALSE;
  }

  [[nodiscard]] bool failed() const override { return m_File->failed(); }

  [[nodiscard]] bool wants_index() const override { return m_Index.count == 0; }

  std::optional<Index> index(const std::atomic<bool> &stop) override {
    m_File->stop_at(&stop);
    const auto table = std::make_shared<std::vector<drmp3_seek_point>>(4096);
    Index out;
    out.count = static_cast<std::uint32_t>(table->size());
    out.frames = sound_mp3_index(&m_Mp3, table->data(), &out.count);
    m_File->stop_at(nullptr);
    if (out.frames == 0 || stop || failed()) return std::nullopt;
    table->resize(out.count);
    table->shrink_to_fit();
    out.table = std::shared_ptr<void>(table, table->data());
    return out;
  }

  void use(const Index &index) override {
    if (drmp3_bind_seek_table(&m_Mp3, index.count, static_cast<drmp3_seek_point *>(index.table.get())) == DRMP3_FALSE) return;
    m_Index = index;
    m_Frames = index.frames;
    m_Exact = true;
  }

private:
  explicit Mp3(std::unique_ptr<Source> file) : m_File(std::move(file)) {}

  /// The length the first frame tells (Xing, Info, VBRI), or one that fits the
  /// size of the file.
  void measure() {
    if (m_Mp3.totalPCMFrameCount != DRMP3_UINT64_MAX) {
      m_Frames = drmp3_get_pcm_frame_count(&m_Mp3);
      return;
    }
    m_Exact = false;
    const std::uint64_t at = m_File->at();
    std::uint8_t head[4] = {};
    if (m_File->seek(m_Mp3.streamStartOffset) && m_File->read(head, 4) == 4) {
      const Frame f = frame_at(head);
      const std::uint64_t end = m_Mp3.streamLength != DRMP3_UINT64_MAX ? m_Mp3.streamLength : m_File->size();
      if (f.bytes != 0 && end > m_Mp3.streamStartOffset) {
        m_Frames = static_cast<std::uint64_t>(static_cast<double>(end - m_Mp3.streamStartOffset) * 8 / (f.kbps * 1000.0) * f.rate);
      }
    }
    (void)m_File->seek(at);
  }

  static std::size_t on_read(void *user, void *out, std::size_t n) { return static_cast<Source *>(user)->read(out, n); }
  static drmp3_bool32 on_seek(void *user, int by, drmp3_seek_origin from) {
    auto *file = static_cast<Source *>(user);
    const auto base = static_cast<std::int64_t>(from == DRMP3_SEEK_SET ? 0 : from == DRMP3_SEEK_CUR ? file->at() : file->size());
    return base + by >= 0 && file->seek(static_cast<std::uint64_t>(base + by)) ? DRMP3_TRUE : DRMP3_FALSE;
  }
  static drmp3_bool32 on_tell(void *user, drmp3_int64 *at) {
    *at = static_cast<drmp3_int64>(static_cast<Source *>(user)->at());
    return DRMP3_TRUE;
  }

  std::unique_ptr<Source> m_File;
  drmp3 m_Mp3{};
  Index m_Index; ///< the decoder looks into its table
  bool m_Open = false;
};

// ---- FLAC ----

class Flac final : public SoundReader {
public:
  static Result<std::unique_ptr<Flac>> open(const Place &place) {
    auto file = Source::open(place);
    if (!file) return file.error();
    std::unique_ptr<Flac> f(new Flac(std::move(*file)));
    f->m_Flac.reset(drflac_open(on_read, on_seek, on_tell, f->m_File.get(), nullptr));
    if (!f->m_Flac) return f->failed() ? Error{Error::Kind::Io, "the file cannot be read", {}} : damaged("FLAC");
    if (f->m_Flac->sampleRate == 0 || f->m_Flac->channels == 0 || f->m_Flac->channels > 8) return damaged("FLAC");
    f->m_Rate = f->m_Flac->sampleRate;
    f->m_Mixer = Mixer(f->m_Flac->channels, false);
    f->m_Channels = f->m_Mixer.out();
    f->m_Frames = f->m_Flac->totalPCMFrameCount;
    return f;
  }

  std::size_t read(std::int16_t *out, std::size_t frames) override {
    return m_Mixer.read(out, frames, [this](std::int16_t *to, std::size_t n) {
      return static_cast<std::size_t>(drflac_read_pcm_frames_s16(m_Flac.get(), n, to));
    });
  }

  bool seek(std::uint64_t frame) override {
    if (m_Frames != 0) frame = std::min(frame, m_Frames);
    return drflac_seek_to_pcm_frame(m_Flac.get(), frame) != DRFLAC_FALSE;
  }

  [[nodiscard]] bool failed() const override { return m_File->failed(); }

private:
  struct Closer {
    void operator()(drflac *f) const { drflac_close(f); }
  };

  explicit Flac(std::unique_ptr<Source> file) : m_File(std::move(file)) {}

  static std::size_t on_read(void *user, void *out, std::size_t n) { return static_cast<Source *>(user)->read(out, n); }
  static drflac_bool32 on_seek(void *user, int by, drflac_seek_origin from) {
    auto *file = static_cast<Source *>(user);
    const auto base = static_cast<std::int64_t>(from == DRFLAC_SEEK_SET ? 0 : from == DRFLAC_SEEK_CUR ? file->at() : file->size());
    return base + by >= 0 && file->seek(static_cast<std::uint64_t>(base + by)) ? DRFLAC_TRUE : DRFLAC_FALSE;
  }
  static drflac_bool32 on_tell(void *user, drflac_int64 *at) {
    *at = static_cast<drflac_int64>(static_cast<Source *>(user)->at());
    return DRFLAC_TRUE;
  }

  std::unique_ptr<Source> m_File;
  std::unique_ptr<drflac, Closer> m_Flac;
  Mixer m_Mixer{2, false};
};

/// The blocks before the sound: comments and pictures.
SoundTags flac_tags(const Place &place, Source &file) {
  SoundTags tags;
  std::uint8_t head[10];
  (void)file.seek(0);
  std::uint64_t at = file.read(head, 10) == 10 ? id3_size(head) : 0;
  at += 4;
  bool front = false;
  for (unsigned n = 0; n < 1000; ++n) {
    std::uint8_t h[4];
    if (!file.seek(at) || file.read(h, 4) != 4) break;
    const std::uint64_t size = static_cast<std::uint32_t>(h[1]) << 16 | h[2] << 8 | h[3];
    at += 4;
    if ((h[0] & 0x7F) == 4 && size >= 8) {
      Data b(static_cast<std::size_t>(std::min<std::uint64_t>(size, 1U << 20)));
      b.resize(file.read(b.data(), b.size()));
      std::size_t i = 0;
      const auto part = [&]() -> std::string_view {
        if (i + 4 > b.size()) return i = b.size(), std::string_view{};
        const std::size_t len = little(&b[i], 4);
        i += 4;
        if (len > b.size() - i) return i = b.size(), std::string_view{};
        i += len;
        return {reinterpret_cast<const char *>(b.data()) + i - len, len};
      };
      (void)part(); // the program that wrote it
      if (i + 4 <= b.size()) i += 4; // how many
      while (i + 4 <= b.size()) add_comment(tags, part());
    } else if ((h[0] & 0x7F) == 6) {
      add_flac_picture(tags, place, file, at, size, front);
    }
    if ((h[0] & 0x80) != 0) break;
    at += size;
  }
  return tags;
}

// ---- Ogg Vorbis ----

class Vorbis final : public SoundReader {
public:
  static Result<std::unique_ptr<Vorbis>> open(const Place &place) {
    std::unique_ptr<Vorbis> v(new Vorbis);
    if (place.bytes) {
      if (place.bytes->size() > 0x7FFFFFFF) return Error{Error::Kind::TooLarge, "the file is too large", {}};
      v->m_Bytes = place.bytes;
    } else {
      v->m_File.reset(std::fopen(place.path.c_str(), "rb"));
      if (!v->m_File) return Error{Error::Kind::Denied, "the file cannot be opened", place.path};
      (void)std::setvbuf(v->m_File.get(), nullptr, _IOFBF, 65536);
    }
    // The decoder lives in a buffer of ours: a damaged file asks for gigabytes.
    // Sound takes some hundred KiB, and a cover among the comments its size.
    int error = VORBIS_outofmem;
    for (int size = 512 << 10; !v->m_Vorbis && error == VORBIS_outofmem && size <= 32 << 20; size *= 8) {
      v->m_Memory = std::make_unique_for_overwrite<char[]>(static_cast<std::size_t>(size));
      const stb_vorbis_alloc memory{v->m_Memory.get(), size};
      error = 0;
      if (v->m_File) {
        std::rewind(v->m_File.get());
        v->m_Vorbis.reset(stb_vorbis_open_file(v->m_File.get(), 0, &error, &memory));
      } else {
        v->m_Vorbis.reset(stb_vorbis_open_memory(v->m_Bytes->data(), static_cast<int>(v->m_Bytes->size()), &error, &memory));
      }
    }
    if (!v->m_Vorbis) return error == VORBIS_outofmem ? Error{Error::Kind::NoMemory, "not enough memory", {}} : damaged("Ogg Vorbis");
    const stb_vorbis_info info = stb_vorbis_get_info(v->m_Vorbis.get());
    if (info.sample_rate == 0 || info.sample_rate > kRateLimit || info.channels < 1) return damaged("Ogg Vorbis");
    v->m_Rate = info.sample_rate;
    v->m_Source = info.channels;
    v->m_Mixer = Mixer(static_cast<std::uint32_t>(info.channels), true);
    v->m_Channels = v->m_Mixer.out();
    const auto length = stb_vorbis_stream_length_in_samples64(v->m_Vorbis.get());
    v->m_Frames = length > 0 ? static_cast<std::uint64_t>(length) : 0;
    return v;
  }

  std::size_t read(std::int16_t *out, std::size_t frames) override {
    return m_Mixer.read(out, frames, [this](std::int16_t *to, std::size_t n) {
      std::size_t done = 0;
      while (done < n) {
        const auto want = static_cast<int>(std::min<std::size_t>(n - done, 65536) * static_cast<std::size_t>(m_Source));
        const int got = stb_vorbis_get_samples_short_interleaved(m_Vorbis.get(), m_Source, to + done * static_cast<std::size_t>(m_Source), want);
        if (got <= 0) break;
        done += static_cast<std::size_t>(got);
      }
      return done;
    });
  }

  bool seek(std::uint64_t frame) override {
    if (frame == 0) return stb_vorbis_seek_start(m_Vorbis.get()) != 0;
    if (m_Frames != 0) frame = std::min(frame, m_Frames - 1);
    return stb_vorbis_seek64(m_Vorbis.get(), static_cast<stb_vorbis_int64>(frame)) != 0;
  }

  [[nodiscard]] bool failed() const override { return m_File && std::ferror(m_File.get()) != 0; }

  [[nodiscard]] SoundTags tags() const {
    SoundTags out;
    const stb_vorbis_comment list = stb_vorbis_get_comment(m_Vorbis.get());
    for (int i = 0; i < list.comment_list_length; ++i) {
      if (list.comment_list[i] != nullptr) add_comment(out, list.comment_list[i]);
    }
    return out;
  }

private:
  struct Closer {
    void operator()(stb_vorbis *v) const { stb_vorbis_close(v); }
    void operator()(std::FILE *f) const { (void)std::fclose(f); }
  };

  Vorbis() = default;

  std::shared_ptr<const Data> m_Bytes;
  std::unique_ptr<std::FILE, Closer> m_File; ///< these outlive the decoder
  std::unique_ptr<char[]> m_Memory;
  std::unique_ptr<stb_vorbis, Closer> m_Vorbis;
  int m_Source = 2;
  Mixer m_Mixer{2, true};
};

} // namespace

// ---- The file ----

Result<std::unique_ptr<Source>> Source::open(const Place &place) {
  std::unique_ptr<Source> s(new Source);
  if (place.bytes) {
    s->m_Bytes = place.bytes;
    s->m_Size = place.bytes->size();
    return s;
  }
  s->m_File.reset(std::fopen(place.path.c_str(), "rb"));
  if (!s->m_File) return Error{Error::Kind::Denied, "the file cannot be opened", place.path};
  const long size = std::fseek(s->m_File.get(), 0, SEEK_END) == 0 ? std::ftell(s->m_File.get()) : -1;
  if (size < 0) return Error{Error::Kind::Io, "the file cannot be read", place.path};
  // The blocks are this large already.
  (void)std::setvbuf(s->m_File.get(), nullptr, _IONBF, 0);
  s->m_Size = s->m_FileAt = static_cast<std::uint64_t>(size);
  return s;
}

bool Source::seek(std::uint64_t at) {
  if (at > m_Size) return false;
  m_At = at;
  return true;
}

std::size_t Source::read(void *out, std::size_t n) {
  if (m_Stop != nullptr && *m_Stop) return 0;
  auto *to = static_cast<std::uint8_t *>(out);
  n = static_cast<std::size_t>(std::min<std::uint64_t>(n, m_Size - m_At));
  if (m_Bytes) {
    if (n != 0) std::memcpy(to, m_Bytes->data() + m_At, n);
    m_At += n;
    return n;
  }
  std::size_t done = 0;
  while (done < n) {
    if (m_At < m_BlockAt || m_At >= m_BlockAt + m_Block.size()) {
      const std::uint64_t at = m_At / kBlock * kBlock;
      m_Block.resize(kBlock);
      if (m_FileAt != at && std::fseek(m_File.get(), static_cast<long>(at), SEEK_SET) != 0) m_Failed = true;
      const std::size_t got = m_Failed ? 0 : std::fread(m_Block.data(), 1, kBlock, m_File.get());
      m_Failed = m_Failed || std::ferror(m_File.get()) != 0;
      m_Block.resize(got);
      m_BlockAt = at;
      m_FileAt = at + got;
      if (m_At >= at + got) break; // the file has become shorter
    }
    const auto from = static_cast<std::size_t>(m_At - m_BlockAt);
    const std::size_t part = std::min(n - done, m_Block.size() - from);
    std::memcpy(to + done, m_Block.data() + from, part);
    done += part;
    m_At += part;
  }
  return done;
}

// ---- Which of them it is ----

int match_wav(Bytes b) { return has(b, 0, "RIFF") && has(b, 8, "WAVE") ? 2 : 0; }

int match_flac(Bytes b) {
  if (has(b, 0, "fLaC")) return 2;
  const std::uint64_t tag = id3_size(b);
  return tag != 0 && tag < b.size() && has(b, static_cast<std::size_t>(tag), "fLaC") ? 2 : 0;
}

int match_ogg(Bytes b) { return has(b, 0, "OggS") ? 2 : 0; }

int match_mp3(Bytes b) {
  if (match_flac(b) != 0) return 0;
  if (id3_size(b) != 0 || frames_from(b, 0, 3) == 3) return 2;
  // Something else may lie before the first frame; the name tells the rest.
  for (std::size_t at = 1; at + 4 <= b.size() && at < 16384; ++at) {
    if (b[at] == 0xFF && frames_from(b, at, 4) == 4) return 1;
  }
  return 0;
}

Result<Sound> open_wav(const Place &place) {
  const auto reader = Wave::open(place);
  if (!reader) return reader.error();
  return about(**reader, {}, again<Wave>(place));
}

Result<Sound> open_mp3(const Place &place) {
  const auto reader = Mp3::open(place);
  if (!reader) return reader.error();
  auto file = Source::open(place);
  if (!file) return file.error();
  return about(**reader, read_id3(place, **file), again<Mp3>(place));
}

Result<Sound> open_flac(const Place &place) {
  const auto reader = Flac::open(place);
  if (!reader) return reader.error();
  auto file = Source::open(place);
  if (!file) return file.error();
  return about(**reader, flac_tags(place, **file), again<Flac>(place));
}

Result<Sound> open_ogg(const Place &place) {
  auto file = Source::open(place);
  if (!file) return file.error();
  // The first page holds one packet, which names what follows.
  std::uint8_t page[64];
  const std::size_t n = (*file)->read(page, sizeof page);
  if (!has({page, n}, 28, "\x01vorbis")) {
    return Error{Error::Kind::Unsupported, has({page, n}, 28, "OpusHead") ? "Opus sound is not read yet" : "of Ogg files only Vorbis ones are read", {}};
  }
  const auto reader = Vorbis::open(place);
  if (!reader) return reader.error();
  return about(**reader, (*reader)->tags(), again<Vorbis>(place));
}

} // namespace foundation::sound
