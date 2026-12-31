// Titles, artists and covers: ID3 of MP3 files, comments of FLAC and Ogg.
#include "sound_files.hxx"

#include <foundation/json.hxx>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <vector>

namespace foundation::sound {

namespace {

constexpr std::uint64_t kCoverLimit = 32U << 20;
constexpr std::uint64_t kTextLimit = 64U << 10;

std::uint32_t big(const std::uint8_t *p, unsigned n) {
  std::uint32_t v = 0;
  for (unsigned i = 0; i < n; ++i) v = v << 8 | p[i];
  return v;
}

/// Seven bits of each byte.
std::uint32_t calm(const std::uint8_t *p) {
  return static_cast<std::uint32_t>(p[0] & 0x7F) << 21 | static_cast<std::uint32_t>(p[1] & 0x7F) << 14 |
         static_cast<std::uint32_t>(p[2] & 0x7F) << 7 | static_cast<std::uint32_t>(p[3] & 0x7F);
}

// ---- Letters ----

void put(std::string &out, std::uint32_t c) {
  if (c < 0x80) {
    out += static_cast<char>(c);
  } else if (c < 0x800) {
    out += {static_cast<char>(0xC0 | c >> 6), static_cast<char>(0x80 | (c & 63))};
  } else if (c < 0x10000) {
    out += {static_cast<char>(0xE0 | c >> 12), static_cast<char>(0x80 | (c >> 6 & 63)), static_cast<char>(0x80 | (c & 63))};
  } else {
    out += {static_cast<char>(0xF0 | c >> 18), static_cast<char>(0x80 | (c >> 12 & 63)),
            static_cast<char>(0x80 | (c >> 6 & 63)), static_cast<char>(0x80 | (c & 63))};
  }
}

/// The letter at `i`, which moves on; 0xFFFFFFFF: this is no UTF-8.
std::uint32_t next(std::string_view s, std::size_t &i) {
  const auto c = static_cast<std::uint8_t>(s[i++]);
  if (c < 0x80) return c;
  const unsigned more = c >= 0xC2 && c < 0xE0 ? 1 : c >= 0xE0 && c < 0xF0 ? 2 : c >= 0xF0 && c < 0xF5 ? 3 : 0;
  if (more == 0 || i + more > s.size()) return ~0U;
  std::uint32_t v = c & (0x3FU >> more);
  for (unsigned k = 0; k < more; ++k) {
    const auto d = static_cast<std::uint8_t>(s[i++]);
    if ((d & 0xC0) != 0x80) return ~0U;
    v = v << 6 | (d & 63U);
  }
  constexpr std::uint32_t least[] = {0, 0x80, 0x800, 0x10000};
  return v < least[more] || v > 0x10FFFF || (v >= 0xD800 && v < 0xE000) ? ~0U : v;
}

bool is_utf8(std::string_view s) {
  for (std::size_t i = 0; i < s.size();) {
    if (next(s, i) == ~0U) return false;
  }
  return true;
}

/// Windows-1251 above 0x7F.
constexpr std::array<std::uint16_t, 128> kCyrillic = {
    0x0402, 0x0403, 0x201A, 0x0453, 0x201E, 0x2026, 0x2020, 0x2021, 0x20AC, 0x2030, 0x0409, 0x2039, 0x040A, 0x040C, 0x040B, 0x040F,
    0x0452, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x0098, 0x2122, 0x0459, 0x203A, 0x045A, 0x045C, 0x045B, 0x045F,
    0x00A0, 0x040E, 0x045E, 0x0408, 0x00A4, 0x0490, 0x00A6, 0x00A7, 0x0401, 0x00A9, 0x0404, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x0407,
    0x00B0, 0x00B1, 0x0406, 0x0456, 0x0491, 0x00B5, 0x00B6, 0x00B7, 0x0451, 0x2116, 0x0454, 0x00BB, 0x0458, 0x0405, 0x0455, 0x0457,
    0x0410, 0x0411, 0x0412, 0x0413, 0x0414, 0x0415, 0x0416, 0x0417, 0x0418, 0x0419, 0x041A, 0x041B, 0x041C, 0x041D, 0x041E, 0x041F,
    0x0420, 0x0421, 0x0422, 0x0423, 0x0424, 0x0425, 0x0426, 0x0427, 0x0428, 0x0429, 0x042A, 0x042B, 0x042C, 0x042D, 0x042E, 0x042F,
    0x0430, 0x0431, 0x0432, 0x0433, 0x0434, 0x0435, 0x0436, 0x0437, 0x0438, 0x0439, 0x043A, 0x043B, 0x043C, 0x043D, 0x043E, 0x043F,
    0x0440, 0x0441, 0x0442, 0x0443, 0x0444, 0x0445, 0x0446, 0x0447, 0x0448, 0x0449, 0x044A, 0x044B, 0x044C, 0x044D, 0x044E, 0x044F};

/// Whether text that calls itself Latin-1 is Windows-1251, as programs wrote it
/// for years: accented letters stand alone among plain ones ("Björk"), Cyrillic
/// ones stand together.
bool is_cyrillic(std::string_view s) {
  unsigned run = 0, longest = 0, high = 0, plain = 0;
  for (const char ch : s) {
    const auto c = static_cast<std::uint8_t>(ch);
    const bool letter = c >= 0xC0 || c == 0xA8 || c == 0xB8 || c == 0xAA || c == 0xBA || c == 0xAF || c == 0xBF || c == 0xB2 ||
                        c == 0xB3 || c == 0xA5 || c == 0xB4;
    run = letter ? run + 1 : 0;
    longest = std::max(longest, run);
    high += letter;
    plain += (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
  }
  return longest >= 3 || (high > 1 && high > plain);
}

/// Text that does not say what it is in.
std::string from_bytes(std::string_view s, bool cyrillic) {
  if (is_utf8(s)) return std::string(s);
  std::string out;
  for (const char ch : s) {
    const auto c = static_cast<std::uint8_t>(ch);
    put(out, c < 0x80 || !cyrillic ? c : kCyrillic[c - 0x80]);
  }
  return out;
}

std::string from_utf16(std::string_view s, bool little) {
  std::string out;
  const auto unit = [&](std::size_t i) {
    const auto a = static_cast<std::uint8_t>(s[i]), b = static_cast<std::uint8_t>(s[i + 1]);
    return static_cast<std::uint32_t>(little ? a | b << 8 : b | a << 8);
  };
  for (std::size_t i = 0; i + 2 <= s.size(); i += 2) {
    std::uint32_t c = unit(i);
    if (c == 0xFEFF) continue;
    if (c >= 0xD800 && c < 0xDC00 && i + 4 <= s.size()) {
      if (const auto d = unit(i + 2); d >= 0xDC00 && d < 0xE000) {
        c = 0x10000 + ((c - 0xD800) << 10) + (d - 0xDC00);
        i += 2;
      }
    }
    put(out, c >= 0xD800 && c < 0xE000 ? 0xFFFD : c);
  }
  return out;
}

/// One line without the spaces around it. Several values of one tag are parted
/// by zeros.
std::string clean(std::string_view s) {
  std::string out;
  bool gap = false;
  for (std::size_t i = 0; i < s.size() && out.size() < 1000;) {
    const std::uint32_t c = next(s, i);
    if (c == 0) {
      while (!out.empty() && out.back() == ' ') out.pop_back();
      if (!out.empty() && out.back() != ',') out += ',';
      gap = !out.empty();
      continue;
    }
    if (c <= 0x20 || (c >= 0x7F && c < 0xA0) || c == ~0U) {
      gap = !out.empty();
      continue;
    }
    if (gap) out += ' ';
    gap = false;
    put(out, c);
  }
  while (!out.empty() && (out.back() == ' ' || out.back() == ',')) out.pop_back();
  return out;
}

unsigned number(std::string_view s) {
  unsigned v = 0;
  while (!s.empty() && s.front() == ' ') s.remove_prefix(1);
  (void)std::from_chars(s.data(), s.data() + s.size(), v);
  return v < 10000 ? v : 0;
}

// ---- ID3 ----

/// FF 00 stands for FF, so that no player takes a tag for sound.
Data settled(const Data &in) {
  Data out;
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    out.push_back(in[i]);
    if (in[i] == 0xFF && i + 1 < in.size() && in[i + 1] == 0) ++i;
  }
  return out;
}

Data piece(Source &file, std::uint64_t at, std::uint64_t size) {
  Data out;
  if (!file.seek(at)) return out;
  out.resize(static_cast<std::size_t>(std::min(size, file.size() - at)));
  out.resize(file.read(out.data(), out.size()));
  return out;
}

/// A tag's text before anybody knows what letters it is in.
struct Field {
  std::string text;
  bool guess = false;
};

struct Tag {
  Field title, artist, album, track;
  std::uint64_t cover_at = 0, cover_size = 0;
  bool cover_front = false, cover_unsettled = false;
};

struct Walk {
  Source &file;
  unsigned version;
  std::uint64_t end;
  Tag &tag;

  [[nodiscard]] unsigned head() const { return version == 2 ? 6 : 10; }

  /// A frame may begin at `at`, or nothing more comes.
  bool good(std::uint64_t at) {
    if (at == end) return true;
    if (at > end) return false;
    const Data id = piece(file, at, version == 2 ? 3 : 4);
    return std::ranges::all_of(id, [](std::uint8_t c) { return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'); }) ||
           std::ranges::all_of(id, [](std::uint8_t c) { return c == 0; });
  }

  void run(std::uint64_t at) {
    for (unsigned n = 0; at + head() < end && n < 1000; ++n) {
      const Data h = piece(file, at, head());
      if (h.size() < head() || h[0] < 'A' || h[0] > 'Z') return;
      std::uint64_t size = version == 2 ? big(&h[3], 3) : version == 3 ? big(&h[4], 4) : calm(&h[4]);
      // Some programs wrote the sizes of 2.4 as those of 2.3.
      if (const std::uint64_t plain = big(&h[4], version == 2 ? 2 : 4);
          version == 4 && plain != size && !good(at + head() + size) && good(at + head() + plain)) {
        size = plain;
      }
      at += head();
      if (size > end - at) return;
      frame({reinterpret_cast<const char *>(h.data()), version == 2 ? 3U : 4U}, version == 2 ? 0 : h[9], at, size);
      at += size;
    }
  }

  void frame(std::string_view id, unsigned flags, std::uint64_t at, std::uint64_t size) {
    bool unsettled = false;
    std::uint64_t skip = 0;
    if (version == 3) {
      if ((flags & 0xC0) != 0) return; // packed or locked
      if ((flags & 0x20) != 0) skip = 1;
    } else if (version == 4) {
      if ((flags & 0x0C) != 0) return;
      if ((flags & 0x40) != 0) skip = 1;
      if ((flags & 0x01) != 0) skip += 4;
      unsettled = (flags & 0x02) != 0;
    }
    if (skip >= size) return;
    at += skip;
    size -= skip;
    if (id == "APIC" || id == "PIC") return picture(at, size, unsettled);
    Field *field = id == "TIT2" || id == "TT2"   ? &tag.title
                   : id == "TPE1" || id == "TP1" ? &tag.artist
                   : id == "TALB" || id == "TAL" ? &tag.album
                   : id == "TRCK" || id == "TRK" ? &tag.track
                                                 : nullptr;
    if (field == nullptr || !field->text.empty()) return;
    Data bytes = piece(file, at, std::min(size, kTextLimit));
    if (unsettled) bytes = settled(bytes);
    if (bytes.size() < 2) return;
    const std::string_view text(reinterpret_cast<const char *>(bytes.data()) + 1, bytes.size() - 1);
    switch (bytes[0]) {
    case 0: *field = {std::string(text), true}; break;
    case 1: field->text = from_utf16(text, !text.starts_with("\xFE\xFF")); break;
    case 2: field->text = from_utf16(text, false); break;
    case 3: *field = {std::string(text), true}; break; // not each of them is
    default: break;
    }
  }

  void picture(std::uint64_t at, std::uint64_t size, bool unsettled) {
    const Data head = piece(file, at, std::min<std::uint64_t>(size, 1024));
    if (head.size() < 8) return;
    const bool wide = head[0] == 1 || head[0] == 2;
    std::size_t i = 1;
    if (version == 2) i += 3;
    else {
      while (i < head.size() && head[i] != 0) ++i;
      ++i;
    }
    if (i >= head.size()) return;
    const bool front = head[i++] == 3;
    for (; i < head.size(); i += wide ? 2 : 1) {
      if (head[i] == 0 && (!wide || (i + 1 < head.size() && head[i + 1] == 0))) break;
    }
    i += wide ? 2 : 1;
    if (i >= size || i >= head.size() || (tag.cover_size != 0 && (tag.cover_front || !front))) return;
    tag.cover_at = at + i;
    tag.cover_size = size - i;
    tag.cover_front = front;
    tag.cover_unsettled = unsettled;
  }
};

std::function<Data()> cover_at(Place place, std::uint64_t at, std::uint64_t size, bool unsettled) {
  if (size == 0 || size > kCoverLimit) return {};
  return [place = std::move(place), at, size, unsettled]() -> Data {
    auto file = Source::open(place);
    if (!file) return {};
    Data out = piece(**file, at, size);
    return unsettled ? settled(out) : out;
  };
}

/// "ALBUM" for "album".
bool same(std::string_view a, std::string_view b) {
  return std::ranges::equal(a, b, [](char x, char y) { return (x >= 'a' && x <= 'z' ? x - 32 : x) == y; });
}

} // namespace

std::uint64_t id3_size(Bytes b) {
  if (b.size() < 10 || std::memcmp(b.data(), "ID3", 3) != 0 || b[3] < 2 || b[3] > 4 || b[4] == 0xFF) return 0;
  if ((b[6] | b[7] | b[8] | b[9]) >= 0x80) return 0;
  return 10 + std::uint64_t{calm(&b[6])} + ((b[5] & 0x10) != 0 ? 10 : 0);
}

SoundTags read_id3(const Place &place, Source &file) {
  Tag tag;
  std::function<Data()> cover;
  const Data h = piece(file, 0, 10);
  if (const auto size = id3_size(h); size != 0) {
    const unsigned version = h[3];
    const std::uint64_t end = std::min<std::uint64_t>(10 + calm(&h[6]), file.size());
    Place from = place;
    Source *in = &file;
    std::unique_ptr<Source> own;
    std::uint64_t at = 10, last = end;
    // Before 2.4 the whole tag is guarded, and its sizes count what is inside.
    if ((h[5] & 0x80) != 0 && version < 4 && end <= kCoverLimit) {
      from = {{}, std::make_shared<const Data>(settled(piece(file, 10, end - 10)))};
      if (auto opened = Source::open(from)) own = std::move(*opened);
      in = own.get();
      at = 0;
      last = from.bytes->size();
    }
    if (in != nullptr && (h[5] & 0x40) != 0) {
      const Data more = piece(*in, at, 4);
      if (version == 2) in = nullptr; // packed in a way nobody defined
      else if (more.size() == 4) at += version == 3 ? 4 + std::uint64_t{big(more.data(), 4)} : calm(more.data());
    }
    if (in != nullptr) {
      Walk{*in, version, last, tag}.run(at);
      cover = cover_at(from, tag.cover_at, tag.cover_size, tag.cover_unsettled);
    }
  }
  if (file.size() >= 128) {
    const Data old = piece(file, file.size() - 128, 128);
    if (old.size() == 128 && std::memcmp(old.data(), "TAG", 3) == 0) {
      const auto text = [&](Field &field, std::size_t at) {
        if (!field.text.empty()) return;
        const auto *p = reinterpret_cast<const char *>(old.data()) + at;
        field = {std::string(p, std::find(p, p + 30, '\0')), true};
      };
      text(tag.title, 3);
      text(tag.artist, 33);
      text(tag.album, 63);
      if (tag.track.text.empty() && old[125] == 0 && old[126] != 0) tag.track.text = std::to_string(old[126]);
    }
  }
  // They were all written by one program.
  std::string all;
  for (const Field *f : {&tag.title, &tag.artist, &tag.album}) {
    if (f->guess && !is_utf8(f->text)) all += f->text + " ";
  }
  const bool cyrillic = is_cyrillic(all);
  const auto text = [&](const Field &f) { return clean(f.guess ? from_bytes(f.text, cyrillic) : f.text); };
  return {text(tag.title), text(tag.artist), text(tag.album), number(tag.track.text), std::move(cover)};
}

void add_comment(SoundTags &tags, std::string_view comment) {
  const auto eq = comment.find('=');
  if (eq == std::string_view::npos) return;
  const auto key = comment.substr(0, eq);
  const auto value = comment.substr(eq + 1);
  std::string *field = same(key, "TITLE") ? &tags.title : same(key, "ARTIST") ? &tags.artist : same(key, "ALBUM") ? &tags.album : nullptr;
  if (field != nullptr) {
    const std::string text = clean(from_bytes(value.substr(0, kTextLimit), is_cyrillic(value)));
    if (!text.empty() && field->size() < 1000) *field += (field->empty() ? "" : ", ") + text;
  } else if (same(key, "TRACKNUMBER") && tags.track == 0) {
    tags.track = number(value);
  } else if (same(key, "METADATA_BLOCK_PICTURE") && !tags.cover && value.size() < kCoverLimit) {
    auto bytes = parse_base64(value);
    if (!bytes) return;
    const Place place{{}, std::make_shared<const Data>(std::move(*bytes))};
    auto file = Source::open(place);
    bool front = false;
    if (file) add_flac_picture(tags, place, **file, 0, place.bytes->size(), front);
  }
}

void add_flac_picture(SoundTags &tags, const Place &place, Source &file, std::uint64_t at, std::uint64_t size, bool &front) {
  const std::uint64_t end = at + size;
  const auto word = [&]() -> std::uint32_t {
    const Data b = piece(file, at, 4);
    at += 4;
    return b.size() == 4 ? big(b.data(), 4) : 0;
  };
  if (size < 32) return;
  const bool is_front = word() == 3;
  if (tags.cover && (front || !is_front)) return;
  for (int i = 0; i < 2; ++i) { // its kind and its description
    const std::uint32_t n = word();
    if (at > end || n > end - at) return;
    at += n;
  }
  at += 16; // width, height, depth, colours
  const std::uint32_t n = word();
  if (at > end || n > end - at) return;
  tags.cover = cover_at(place, at, n, false);
  front = is_front;
}

} // namespace foundation::sound
