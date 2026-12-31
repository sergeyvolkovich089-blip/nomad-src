// Sound files of DataTypes: lengths, samples, seeking, titles and covers, and
// files that are cut off or damaged. The samples in sounds/ were made with
// ffmpeg: a tone of 437 Hz on the left (stereo) or a rising one (mono).
#include <foundation/foundation.hxx>

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <numbers>

using namespace foundation;

namespace {

int g_Failed = 0;

void check(bool good, const std::string &what, int line) {
  if (!good) {
    ++g_Failed;
    std::cerr << "sound_test.cxx:" << line << ": " << what << "\n";
  }
}
#define CHECK(x) check((x), #x, __LINE__)
#define CHECK_IN(x, where) check((x), std::string(#x) + " in " + (where), __LINE__)

const std::string kSounds = SOUND_FILES;
const char *const kNames[] = {"vbr.mp3", "cbr.mp3", "mono.flac", "six.flac", "stereo.ogg"};

Ref<SoundObject> open(const DataTypes &types, const std::string &path) {
  auto o = types.open(path);
  return o ? object_cast<SoundObject>(*o) : nullptr;
}

std::vector<std::int16_t> take(SoundReader &in, std::size_t frames, std::size_t step = 1000) {
  std::vector<std::int16_t> out(frames * in.channels());
  std::size_t done = 0;
  while (done < frames) {
    const std::size_t want = std::min(step, frames - done), got = in.read(out.data() + done * in.channels(), want);
    done += got;
    if (got < want) break;
  }
  out.resize(done * in.channels());
  return out;
}

int apart(const std::int16_t *a, const std::int16_t *b, std::size_t n) {
  int most = 0;
  for (std::size_t i = 0; i < n; ++i) most = std::max(most, std::abs(a[i] - b[i]));
  return most;
}

/// Where in its wave a tone of 437 Hz on the left is at `at`, in frames.
double lag(const std::vector<std::int16_t> &s, std::size_t at, std::size_t n) {
  double c = 0, q = 0;
  for (std::size_t i = at; i < at + n; ++i) {
    const double w = 2 * std::numbers::pi * 437 * static_cast<double>(i) / 44100;
    c += s[2 * i] * std::sin(w);
    q += s[2 * i] * std::cos(w);
  }
  return std::atan2(-q, c) / (2 * std::numbers::pi * 437) * 44100;
}

void files_of_each_kind(const DataTypes &types) {
  struct Known {
    const char *name, *mime;
    std::uint32_t rate, channels;
    double seconds;
    bool exact, tags, cover;
  };
  for (const Known &k : {Known{"vbr.mp3", "audio/mpeg", 44100, 2, 3, true, true, true},
                         Known{"cbr.mp3", "audio/mpeg", 44100, 2, 3.03, false, true, false},
                         Known{"mono.flac", "audio/flac", 22050, 1, 1, true, true, true},
                         Known{"six.flac", "audio/flac", 8000, 2, 0.25, true, false, false},
                         Known{"stereo.ogg", "audio/ogg", 44100, 2, 3, true, true, false}}) {
    const auto s = open(types, kSounds + k.name);
    CHECK_IN(s != nullptr, k.name);
    if (!s) continue;
    CHECK_IN(s->mime() == k.mime && s->rate() == k.rate && s->channels() == k.channels, k.name);
    CHECK_IN(std::abs(s->seconds() - k.seconds) < (k.exact ? 1e-9 : 0.03), k.name);
    CHECK_IN(!k.tags || (s->title() == "Тиха ніч" && s->artist() == "Гурт Їжак" && s->album() == "Ґанок" && s->track() == 7), k.name);
    CHECK_IN(k.tags || (s->title().empty() && s->track() == 0), k.name);
    const Data cover = s->cover();
    CHECK_IN(cover.empty() != k.cover, k.name);
    if (k.cover) {
      const auto picture = types.read(cover);
      CHECK_IN(picture && object_cast<PictureObject>(*picture)->width() == 64, k.name);
    }
    // From memory it is the same file.
    const auto bytes = files::read(kSounds + k.name);
    const auto again = types.read(*bytes);
    CHECK_IN(again && object_cast<SoundObject>(*again)->samples() == s->samples(), k.name);
    CHECK_IN(again && object_cast<SoundObject>(*again)->title() == s->title() && object_cast<SoundObject>(*again)->cover() == cover, k.name);

    auto reader = s->reader();
    CHECK_IN(reader.ok(), k.name);
    if (!reader) continue;
    SoundReader &in = **reader;
    CHECK_IN(in.exact() == k.exact, k.name);
    const auto all = take(in, 1000000);
    const std::size_t frames = all.size() / k.channels;
    CHECK_IN(all == s->samples() && !in.failed(), k.name);
    CHECK_IN(!k.exact || frames == in.frames(), k.name);

    for (int round = 0; round < 2; ++round) {
      for (std::size_t i = 0; i < 40; ++i) {
        const std::size_t at = i * 7919 % frames, n = std::min<std::size_t>(700, frames - at);
        CHECK_IN(in.seek(at), k.name);
        const auto part = take(in, n);
        CHECK_IN(part.size() == n * k.channels && apart(part.data(), &all[at * k.channels], part.size()) <= 1, std::string(k.name) + " at " + std::to_string(at));
      }
      CHECK_IN(in.seek(frames) && (std::string_view(k.name).ends_with("ogg") || take(in, 10).empty()), k.name);
      CHECK_IN(in.seek(0) && take(in, 1000000) == all, k.name);
      // The second time through the table another reader has made.
      auto other = s->reader();
      std::atomic<bool> stop = false;
      const auto index = (*other)->index(stop);
      CHECK_IN(index.has_value() == std::string_view(k.name).ends_with("mp3"), k.name);
      if (!index) break;
      CHECK_IN(index->frames == frames, k.name);
      in.use(*index);
      CHECK_IN(in.exact() && in.frames() == frames, k.name);
      stop = true;
      CHECK_IN(!(*s->reader())->index(stop).has_value(), k.name);
    }
    if (k.rate == 44100) {
      const double late = std::string_view(k.name) == "cbr.mp3" ? 1105 : 0; // nobody told what the encoder put before
      for (const std::size_t at : {8000U, 60000U, 120000U}) {
        const double period = 44100.0 / 437, off = std::remainder(lag(all, at, 4410) - late, period);
        CHECK_IN(std::abs(off) < 0.2, std::string(k.name) + " by " + std::to_string(off));
      }
    }
  }
  const auto mono = open(types, kSounds + "mono.flac");
  int worst = 0;
  for (std::size_t i = 0; mono && i < mono->samples().size(); ++i) {
    const double t = static_cast<double>(i) / 22050;
    worst = std::max(worst, std::abs(mono->samples()[i] - static_cast<int>(0.4 * 32767 * std::sin(2 * std::numbers::pi * (300 * t + 900 * t * t)))));
  }
  CHECK(worst <= 2);
  // Six channels: 100 Hz in front on the left, 200 Hz behind on the right.
  const auto six = open(types, kSounds + "six.flac");
  if (six) {
    int left = 0, right = 0;
    for (std::size_t i = 0; i < six->samples().size(); i += 2) {
      left = std::max<int>(left, six->samples()[i]);
      right = std::max<int>(right, six->samples()[i + 1]);
    }
    CHECK(left > 6500 && left < 7200 && right > 4500 && right < 5200);
  }
  CHECK(types.open(kSounds + "opus.ogg").error().kind == Error::Kind::Unsupported);
  CHECK(types.open(kSounds + "vbr.mp3").value()->summary() == "MP3 sound, 0:03");
}

std::string le(std::uint32_t v, int n) {
  std::string s;
  for (int i = 0; i < n; ++i) s += static_cast<char>(v >> (8 * i));
  return s;
}

std::string wave(int kind, int channels, int bits, const std::string &data) {
  return "RIFF" + le(static_cast<std::uint32_t>(36 + 12 + data.size()), 4) + "WAVEJUNK" + le(3, 4) + std::string("abc\0", 4) + "fmt " + le(16, 4) +
         le(static_cast<std::uint32_t>(kind), 2) + le(static_cast<std::uint32_t>(channels), 2) + le(48000, 4) +
         le(static_cast<std::uint32_t>(48000 * channels * bits / 8), 4) + le(static_cast<std::uint32_t>(channels * bits / 8), 2) +
         le(static_cast<std::uint32_t>(bits), 2) + "data" + le(static_cast<std::uint32_t>(data.size()), 4) + data;
}

Result<Ref<DataObject>> read(const DataTypes &types, const std::string &s, std::string_view name = {}) {
  return types.read({reinterpret_cast<const std::uint8_t *>(s.data()), s.size()}, name);
}

void waves(const DataTypes &types) {
  const auto samples = [&](const std::string &file) {
    const auto o = read(types, file);
    return o ? object_cast<SoundObject>(*o)->samples() : std::vector<std::int16_t>{-1};
  };
  using V = std::vector<std::int16_t>;
  CHECK(samples(wave(1, 1, 8, std::string("\x80\xFF\x00", 3))) == (V{0, 127 * 256, -32768}));
  CHECK(samples(wave(1, 2, 16, le(5, 2) + le(0xFFFF, 2))) == (V{5, -1}));
  CHECK(samples(wave(1, 1, 24, std::string("\x00\x34\x12\xFF\xFF\xFF", 6))) == (V{0x1234, -1}));
  CHECK(samples(wave(1, 1, 32, le(0x12345678, 4))) == (V{0x1234}));
  std::string floats;
  for (const float f : {0.0F, 1.0F, -2.0F, std::nanf("")}) floats.append(reinterpret_cast<const char *>(&f), 4);
  CHECK(samples(wave(3, 1, 32, floats)) == (V{0, 32767, -32767, 0}));
  std::string cut = wave(1, 1, 16, le(1, 2) + le(2, 2) + le(3, 2));
  cut.resize(cut.size() - 3);
  CHECK(samples(cut) == (V{1}));
  CHECK(read(types, wave(2, 1, 8, "abcd")).error().kind == Error::Kind::Unsupported); // ADPCM
  CHECK(!read(types, wave(1, 0, 16, "abcd")).ok() && !read(types, wave(1, 1, 12, "abcd")).ok());
}

/// Two seconds or so of frames with silence.
std::string silence(int frames) {
  std::string out;
  for (int i = 0; i < frames; ++i) out += std::string("\xFF\xFB\x90\xC4", 4) + std::string(413, '\0');
  return out;
}

std::string wide(std::string_view latin, bool little) {
  std::string out = little ? "\xFF\xFE" : "\xFE\xFF";
  for (const char c : latin) out += little ? std::string{c, '\0'} : std::string{'\0', c};
  return out;
}

std::string id3(int version, int flags, const std::string &body) {
  const auto n = static_cast<std::uint32_t>(body.size());
  return std::string("ID3") + static_cast<char>(version) + '\0' + static_cast<char>(flags) + static_cast<char>(n >> 21 & 127) +
         static_cast<char>(n >> 14 & 127) + static_cast<char>(n >> 7 & 127) + static_cast<char>(n & 127) + body;
}

std::string frame(int version, const char *id, const std::string &text) {
  const auto n = static_cast<std::uint32_t>(text.size());
  std::string size{static_cast<char>(n >> 24), static_cast<char>(n >> 16), static_cast<char>(n >> 8), static_cast<char>(n)};
  if (version == 2) return id + size.substr(1) + text;
  if (version == 4) size = {static_cast<char>(n >> 21 & 127), static_cast<char>(n >> 14 & 127), static_cast<char>(n >> 7 & 127), static_cast<char>(n & 127)};
  return id + size + std::string(2, '\0') + text;
}

void tags(const DataTypes &types) {
  const std::string sound = silence(40);
  const auto of = [&](const std::string &file) -> Ref<SoundObject> {
    const auto o = read(types, file, "a.mp3");
    return o ? object_cast<SoundObject>(*o) : make<SoundObject>();
  };
  const std::string latin(1, '\0'), utf16(1, '\1'), utf16be(1, '\2'), utf8(1, '\3');
  // "Їжак" and "Гурт" in Windows-1251, called Latin-1.
  const std::string hedgehog = "\xAF\xE6\xE0\xEA", band = "\xC3\xF3\xF0\xF2";

  CHECK(of(sound)->title().empty() && of(sound)->seconds() > 1);
  CHECK(of(id3(2, 0, frame(2, "TT2", latin + "Old") + frame(2, "TRK", latin + "3/9")) + sound)->title() == "Old");
  CHECK(of(id3(3, 0, frame(3, "TIT2", utf16 + wide("Wide", true)) + frame(3, "TPE1", utf16 + wide("Big", false))) + sound)->artist() == "Big");
  CHECK(of(id3(3, 0, frame(3, "TIT2", utf16 + wide("Wide", true))) + sound)->title() == "Wide");
  CHECK(of(id3(3, 0, frame(3, "TIT2", latin + hedgehog) + frame(3, "TPE1", latin + band)) + sound)->title() == "Їжак");
  CHECK(of(id3(3, 0, frame(3, "TIT2", latin + "Bj\xF6rk")) + sound)->title() == "Björk");
  CHECK(of(id3(3, 0, frame(3, "TIT2", latin + "Ґанок")) + sound)->title() == "Ґанок"); // UTF-8 called Latin-1
  CHECK(of(id3(4, 0, frame(4, "TIT2", utf8 + std::string("One\0Two\0", 8))) + sound)->title() == "One, Two");
  CHECK(of(id3(4, 0, frame(4, "TIT2", utf16be + wide("Be", false).substr(2))) + sound)->title() == "Be");
  // 2.4 with sizes as in 2.3.
  const std::string longer(200, 'x');
  CHECK(of(id3(4, 0, frame(3, "TIT2", latin + longer) + frame(4, "TPE1", latin + "Next")) + sound)->artist() == "Next");
  CHECK(of(id3(4, 0, frame(4, "TIT2", latin + longer) + frame(4, "TPE1", latin + "Next")) + sound)->artist() == "Next");
  // Guarded: FF 00 for FF, and the size without it.
  std::string guarded = frame(3, "TIT2", utf16 + wide("Safe", true));
  guarded.insert(guarded.find("\xFF\xFE") + 1, 1, '\0');
  CHECK(of(id3(3, 0x80, guarded + frame(3, "TPE1", latin + "After")) + sound)->title() == "Safe");
  CHECK(of(id3(3, 0x80, guarded + frame(3, "TPE1", latin + "After")) + sound)->artist() == "After");
  // The front cover, not the first picture.
  const auto picture = [&](char kind, const std::string &bytes) {
    return frame(3, "APIC", latin + std::string("image/png\0", 10) + kind + std::string("d\0", 2) + bytes);
  };
  CHECK(of(id3(3, 0, picture(4, "back") + picture(3, "front") + picture(3, "more")) + sound)->cover() == Data({'f', 'r', 'o', 'n', 't'}));
  CHECK(of(id3(3, 0, picture(4, "back")) + sound)->cover().size() == 4);

  std::string old = "TAG" + hedgehog;
  old.resize(33);
  old += band;
  old.resize(126);
  old += '\5';
  old += '\0';
  CHECK(of(sound + old)->title() == "Їжак" && of(sound + old)->artist() == "Гурт" && of(sound + old)->track() == 5);
  CHECK(of(id3(3, 0, frame(3, "TIT2", latin + "New")) + sound + old)->title() == "New");
}

/// Three hours of the shortest frames: more seconds than places in the table.
void long_one(const DataTypes &types) {
  std::string frames;
  for (int i = 0; i < 413000; ++i) frames += std::string("\xFF\xFB\x10\xC4", 4) + std::string(100, '\0');
  const auto o = read(types, frames);
  CHECK(o.ok());
  if (!o) return;
  auto reader = object_cast<SoundObject>(*o)->reader(), other = object_cast<SoundObject>(*o)->reader();
  const std::atomic<bool> stop = false;
  const auto index = (*other)->index(stop);
  CHECK(index && index->frames == 413000ULL * 1152 && index->count > 2048 && index->count <= 4096);
  if (!index) return;
  (*reader)->use(*index);
  std::vector<std::int16_t> out(2 * 2000);
  for (const std::uint64_t back : {1000U, 500000U, 400000000U}) {
    CHECK((*reader)->seek(index->frames - back) && (*reader)->read(out.data(), 2000) == std::min<std::uint64_t>(back, 2000));
  }
}

void other_files(const DataTypes &types) {
  const auto mime = [&](const std::string &s, std::string_view name = {}) {
    const auto o = read(types, s, name);
    return o ? (*o)->mime() : std::string();
  };
  CHECK(mime(silence(40)) == "audio/mpeg" && mime(std::string(300, '\0') + silence(40), "x.mp3") == "audio/mpeg");
  CHECK(mime(wide("some text of a text file", true)) != "audio/mpeg");
  CHECK(mime(std::string(5000, '\xFF')) != "audio/mpeg" && mime("ID3 is a kind of tag.\n") == "text/plain");
  // A large cover puts the first frame beyond what is looked at.
  CHECK(mime(id3(3, 0, frame(3, "APIC", std::string(100000, 'a'))) + silence(40)) == "audio/mpeg");
}

/// Nothing may break, whatever the file has become.
void damage(const DataTypes &types, unsigned rounds, unsigned seed) {
  std::srand(seed);
  const auto play = [&](const Data &bytes) {
    const auto o = types.read(bytes);
    const auto s = o ? object_cast<SoundObject>(*o) : nullptr;
    if (!s) return;
    (void)s->cover();
    auto reader = s->reader();
    if (!reader) return;
    SoundReader &in = **reader;
    CHECK(in.rate() != 0 && in.channels() >= 1 && in.channels() <= 2);
    (void)take(in, 20000);
    const std::uint64_t frames = in.frames();
    for (const std::uint64_t at : {frames / 2, frames, frames / 7, std::uint64_t{0}}) {
      if (in.seek(at)) (void)take(in, 3000);
    }
    const std::atomic<bool> stop = false;
    if (const auto index = in.index(stop)) {
      in.use(*index);
      if (in.seek(index->frames / 3)) (void)take(in, 3000);
    }
  };
  for (const char *name : kNames) {
    const Data whole = files::read(kSounds + name).value();
    for (unsigned i = 0; i < rounds; ++i) {
      Data bytes = whole;
      // Most of what can go wrong is said at the beginning.
      const std::size_t part = i % 2 == 0 ? std::min<std::size_t>(bytes.size(), 600) : bytes.size();
      for (int n = std::rand() % 6; n >= 0; --n) bytes[static_cast<std::size_t>(std::rand()) % part] = static_cast<std::uint8_t>(std::rand());
      if (i % 3 == 0) bytes.resize(static_cast<std::size_t>(std::rand()) % bytes.size());
      play(bytes);
    }
  }
}

} // namespace

int main(int argc, char **argv) {
  const DataTypes types;
  if (argc == 3) {
    damage(types, static_cast<unsigned>(std::atoi(argv[1])), static_cast<unsigned>(std::atoi(argv[2])));
    return g_Failed != 0;
  }
  files_of_each_kind(types);
  waves(types);
  tags(types);
  long_one(types);
  other_files(types);
  damage(types, 40, 1);
  if (g_Failed == 0) std::cout << "sound: all is well\n";
  return g_Failed != 0;
}
