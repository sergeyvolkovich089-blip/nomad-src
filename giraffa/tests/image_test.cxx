// The decoders of shared/imaging: every format, photos held any way, and files
// that are cut off, changed, or lie about their size.
#include "pictures.hxx"

#include <giraffa/imaging/decoder.hxx>

#include <array>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <new>
#include <span>
#include <string>

namespace {

using namespace giraffa;
using Bytes = std::vector<std::uint8_t>;

int g_Failed = 0;
void check(bool good, const char *what, int line) {
  if (!good) {
    ++g_Failed;
    std::cerr << "image_test.cxx:" << line << ": " << what << "\n";
  }
}
#define CHECK(x) check((x), #x, __LINE__)

const std::uint8_t *at(const imaging::Bitmap &b, std::uint32_t x, std::uint32_t y) {
  return b.rgba.data() + (static_cast<std::size_t>(y) * b.width + x) * 4;
}

char square(const std::uint8_t *p) {
  struct Named {
    char name;
    int r, g, b;
  };
  constexpr Named kColors[] = {{'R', 230, 30, 30}, {'G', 30, 200, 40}, {'B', 30, 40, 220},
                               {'Y', 230, 220, 30}, {'C', 30, 210, 220}, {'M', 210, 30, 210}};
  if (p[3] == 0) return '-';
  for (const auto &c : kColors) {
    if (std::abs(p[0] - c.r) + std::abs(p[1] - c.g) + std::abs(p[2] - c.b) < 40) return c.name;
  }
  return '?';
}

/// "RGB/YCM": the squares by rows.
std::string squares(const imaging::Bitmap &b) {
  std::string out;
  for (std::uint32_t y = 8; y < b.height; y += 16) {
    if (!out.empty()) out += '/';
    for (std::uint32_t x = 8; x < b.width; x += 16) out += square(at(b, x, y));
  }
  return out;
}

/// The same with an EXIF segment as a camera writes it.
Bytes held(const Bytes &jpeg, std::uint8_t orientation, bool little) {
  const Bytes exif = little ? Bytes{0xFF, 0xE1, 0, 34, 'E', 'x', 'i', 'f', 0, 0, 'I', 'I', 42, 0, 8, 0, 0, 0, 1, 0,
                                    0x12, 1, 3, 0, 1, 0, 0, 0, orientation, 0, 0, 0, 0, 0, 0, 0}
                            : Bytes{0xFF, 0xE1, 0, 34, 'E', 'x', 'i', 'f', 0, 0, 'M', 'M', 0, 42, 0, 0, 0, 8, 0, 1,
                                    1, 0x12, 0, 3, 0, 0, 0, 1, 0, orientation, 0, 0, 0, 0, 0, 0};
  Bytes out(jpeg.begin(), jpeg.begin() + 2);
  out.insert(out.end(), exif.begin(), exif.end());
  out.insert(out.end(), jpeg.begin() + 2, jpeg.end());
  return out;
}

void formats() {
  const std::pair<std::string_view, std::string_view> all[] = {{pictures::kPng, "RGB/YC-"},
                                                               {pictures::kGif, "RGB/YCM"},
                                                               {pictures::kBmp, "RGB/YCM"},
                                                               {pictures::kWebp, "RGB/YC-"},
                                                               {pictures::kJpeg, "RGB/YCM"}};
  for (const auto &[text, layout] : all) {
    const auto bytes = pictures::bytes(text);
    std::uint32_t w = 0, h = 0;
    imaging::Bitmap out;
    CHECK(imaging::measure(bytes, w, h) && w == 48 && h == 32);
    CHECK(imaging::decode(bytes, out) && out.width == 48 && out.height == 32 && squares(out) == layout);
  }
}

void photos() {
  const auto jpeg = pictures::bytes(pictures::kJpeg);
  for (std::uint8_t how = 1; how <= 8; ++how) {
    for (const bool little : {false, true}) {
      const auto bytes = held(jpeg, how, little);
      std::uint32_t w = 0, h = 0;
      imaging::Bitmap out;
      CHECK(imaging::measure(bytes, w, h) && imaging::decode(bytes, out) && out.width == w && out.height == h);
      CHECK(w == (how < 5 ? 48u : 32u) && h == (how < 5 ? 32u : 48u) && squares(out) == pictures::kUpright[how - 1]);
    }
  }
  imaging::Bitmap out;
  CHECK(imaging::decode(held(jpeg, 0, true), out) && squares(out) == "RGB/YCM"); // no such way: as it is
  CHECK(imaging::decode(held(jpeg, 9, false), out) && squares(out) == "RGB/YCM");
  auto wild = held(jpeg, 6, true);
  wild[17] = 0xF0; // the list of tags beyond the segment
  CHECK(imaging::decode(wild, out) && squares(out) == "RGB/YCM");
}

void damaged() {
  std::uint32_t random = 1;
  for (const auto text : {pictures::kPng, pictures::kGif, pictures::kBmp, pictures::kWebp, pictures::kJpeg}) {
    const auto whole = pictures::bytes(text);
    // In a vector of its own size, so that a sanitizer sees a read past the end.
    for (std::size_t n = 0; n < whole.size(); n += whole.size() > 1000 ? 7 : 1) {
      const Bytes part(whole.begin(), whole.begin() + static_cast<std::ptrdiff_t>(n));
      imaging::Bitmap out;
      std::uint32_t w = 0, h = 0;
      (void)imaging::measure(part, w, h);
      if (imaging::decode(part, out)) CHECK(out.valid());
    }
    for (int i = 0; i < 400; ++i) {
      Bytes changed = whole;
      for (int k = 0; k < 3; ++k) {
        random = random * 1664525 + 1013904223;
        changed[(random >> 8) % changed.size()] = static_cast<std::uint8_t>(random >> 24);
      }
      imaging::Bitmap out;
      if (imaging::decode(changed, out)) CHECK(out.valid());
    }
  }
  imaging::Bitmap out;
  std::uint32_t w = 0, h = 0;
  auto huge = pictures::bytes(pictures::kPng);
  huge[18] = 0x20, huge[22] = 0x40; // 540 MB of pixels
  CHECK(imaging::measure(huge, w, h) && w == 8240 && h == 16416 && !imaging::decode(huge, out));
  CHECK(!imaging::decode({}, out) && !imaging::measure({}, w, h) && !imaging::decode(Bytes{'h', 'i'}, out));
}

/// "HUNGRY": a good picture, for which there is never enough memory.
class Hungry final : public imaging::IDecoder {
public:
  std::string_view name() const noexcept override { return "hungry"; }
  bool sniff(std::span<const std::uint8_t> bytes) const override {
    return std::string_view(reinterpret_cast<const char *>(bytes.data()), bytes.size()) == "HUNGRY";
  }
  bool decode(std::span<const std::uint8_t>, imaging::Bitmap &) const override { throw std::bad_alloc(); }
};

void memory() {
  imaging::DecoderRegistry::instance().add(std::make_shared<Hungry>());
  const std::string_view word = "HUNGRY";
  imaging::Bitmap out;
  bool no_memory = false;
  CHECK(!imaging::decode({reinterpret_cast<const std::uint8_t *>(word.data()), word.size()}, out, &no_memory) && no_memory);
  CHECK(!imaging::decode(Bytes{1, 2, 3}, out, &no_memory) && !no_memory);
}

} // namespace

int main() {
  formats();
  photos();
  damaged();
  memory();
  if (g_Failed == 0) std::cout << "image_test: all passed\n";
  return g_Failed == 0 ? 0 : 1;
}
