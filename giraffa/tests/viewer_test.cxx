// The picture viewer without its window: how a picture lies in it, what is
// drawn, and which files of the folder it goes through.
#include "photo.hxx"
#include "pictures.hxx"

#include <foundation/files.hxx>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

using namespace giraffa::viewer;
using Bytes = std::vector<std::uint8_t>;

int g_Failed = 0;
void check(bool good, const char *what, int line) {
  if (!good) {
    ++g_Failed;
    std::cerr << "viewer_test.cxx:" << line << ": " << what << "\n";
  }
}
#define CHECK(x) check((x), #x, __LINE__)

bool near(double a, double b, double by = 1e-6) { return std::abs(a - b) <= by; }

/// Every pixel tells its place.
Bytes numbered(std::uint32_t w, std::uint32_t h) {
  Bytes out;
  for (std::uint32_t y = 0; y < h; ++y) {
    for (std::uint32_t x = 0; x < w; ++x) {
      out.insert(out.end(), {static_cast<std::uint8_t>(x), static_cast<std::uint8_t>(y), 77, 255});
    }
  }
  return out;
}

struct Window {
  std::uint32_t w, h;
  std::size_t stride;
  Bytes rgba;
  Window(std::uint32_t w, std::uint32_t h) : w(w), h(h), stride(w * 4 + 12), rgba(stride * h, 0xEE) {}
  const std::uint8_t *at(std::uint32_t x, std::uint32_t y) const { return rgba.data() + y * stride + x * 4; }
  bool is(std::uint32_t x, std::uint32_t y, int r, int g, int b) const {
    const auto *p = at(x, y);
    return p[0] == r && p[1] == g && p[2] == b && p[3] == 255;
  }
  /// Whole rows are opaque, and nothing is written past them.
  bool sound() const {
    for (std::uint32_t y = 0; y < h; ++y) {
      for (std::uint32_t x = 0; x < w; ++x) if (at(x, y)[3] != 255) return false;
      for (std::size_t i = w * 4; i < stride; ++i) if (rgba[y * stride + i] != 0xEE) return false;
    }
    return true;
  }
};

Window drawn(const View &view, const Photo &photo) {
  Window out(view.width(), view.height());
  view.draw(photo, out.rgba.data(), out.stride);
  return out;
}

void levels() {
  const Photo photo(5, 3, numbered(5, 3));
  CHECK(photo.opaque());
  CHECK(photo.levels().size() == 4); // 5x3, 3x2, 2x1, 1x1
  CHECK(photo.levels()[1].width == 3 && photo.levels()[1].height == 2);
  CHECK(photo.levels()[1].rgba[2] == 77 && photo.levels()[1].rgba[3] == 255);
  CHECK(photo.levels().back().width == 1 && photo.levels().back().height == 1);

  // Half transparent red: the colour carries its alpha; the invisible has none.
  const Photo glass(2, 1, {200, 0, 0, 128, 255, 255, 255, 0});
  CHECK(!glass.opaque());
  const auto &p = glass.levels().front().rgba;
  CHECK(p[0] == 100 && p[3] == 128 && p[4] == 0 && p[5] == 0 && p[7] == 0);
}

void fitting() {
  View view;
  view.resize(400, 300);
  view.show(4000, 1000);
  CHECK(view.fitted() && near(view.zoom(), 0.1));
  view.show(40, 30); // small: as it is, not enlarged
  CHECK(near(view.zoom(), 1));
  view.show(4000, 1000);
  view.rotate(1); // 1000 wide, 4000 high
  CHECK(near(view.zoom(), 300.0 / 4000));
  view.resize(800, 4000);
  CHECK(near(view.zoom(), 0.8));
  view.zoom_to(0.5, 0, 0);
  CHECK(!view.fitted());
  view.resize(400, 300);
  CHECK(near(view.zoom(), 0.5)); // chosen by hand: it stays
  view.fit();
  CHECK(view.fitted() && near(view.zoom(), 0.075));
}

void exact() {
  // At 1:1 a pixel is a pixel, whichever way the picture is turned.
  constexpr std::uint32_t kW = 7, kH = 4;
  const Photo photo(kW, kH, numbered(kW, kH));
  for (int turns = 0; turns < 4; ++turns) {
    View view;
    view.show(kW, kH);
    view.rotate(turns);
    const std::uint32_t w = turns & 1 ? kH : kW, h = turns & 1 ? kW : kH;
    view.resize(w + 6, h + 2);
    const auto out = drawn(view, photo);
    CHECK(out.sound());
    bool same = true;
    for (std::uint32_t y = 0; y < h; ++y) {
      for (std::uint32_t x = 0; x < w; ++x) {
        const std::uint32_t u = turns == 0 ? x : turns == 1 ? y : turns == 2 ? kW - 1 - x : kW - 1 - y;
        const std::uint32_t v = turns == 0 ? y : turns == 1 ? kH - 1 - x : turns == 2 ? kH - 1 - y : x;
        same = same && out.is(x + 3, y + 1, static_cast<int>(u), static_cast<int>(v), 77);
      }
    }
    CHECK(same);
    CHECK(out.is(0, 0, 0x1A, 0x1A, 0x1C) && out.is(w + 5, h + 1, 0x1A, 0x1A, 0x1C));
  }

  // From three times on, squares.
  View view;
  view.show(kW, kH);
  view.resize(70, 40);
  view.zoom_to(10, 0, 0);
  const auto out = drawn(view, photo);
  CHECK(out.is(0, 0, 0, 0, 77) && out.is(9, 9, 0, 0, 77) && out.is(10, 9, 1, 0, 77) && out.is(69, 39, 6, 3, 77));
}

void smaller() {
  // A smooth ramp stays one at every size, both ways, with no seam at the edge.
  constexpr std::uint32_t kW = 256, kH = 256;
  const Photo photo(kW, kH, numbered(kW, kH));
  for (const double zoom : {0.9, 0.5, 0.37, 0.25, 0.11, 0.05, 1.7}) {
    for (int turns = 0; turns < 4; ++turns) {
      View view;
      view.show(kW, kH);
      view.rotate(turns);
      const auto side = static_cast<std::uint32_t>(std::lround(kW * zoom));
      view.resize(side, side);
      view.zoom_to(zoom, 0, 0);
      const auto out = drawn(view, photo);
      CHECK(out.sound());
      double worst = 0;
      for (std::uint32_t y = 0; y < side; ++y) {
        for (std::uint32_t x = 0; x < side; ++x) {
          const double px = (x + 0.5) / zoom - 0.5, py = (y + 0.5) / zoom - 0.5;
          const double u = turns == 0 ? px : turns == 1 ? py : turns == 2 ? 255 - px : 255 - py;
          const double v = turns == 0 ? py : turns == 1 ? 255 - px : turns == 2 ? 255 - py : px;
          worst = std::max({worst, std::abs(out.at(x, y)[0] - u), std::abs(out.at(x, y)[1] - v)});
        }
      }
      // Half a pixel of the copy it is drawn from, and rounding.
      CHECK(worst <= 0.5 / zoom + 2);
    }
  }
}

void zooming() {
  constexpr std::uint32_t kW = 200, kH = 100;
  const Photo photo(kW, kH, numbered(kW, kH));
  View view;
  view.resize(200, 100);
  view.show(kW, kH);
  // What is under the pointer stays under it.
  view.zoom_to(8, 60.5, 30.5);
  CHECK(drawn(view, photo).is(60, 30, 60, 30, 77));
  view.zoom_by(2, 60.5, 30.5);
  CHECK(near(view.zoom(), 16) && drawn(view, photo).is(60, 30, 60, 30, 77));
  // On its way it stops at 1:1, from either side.
  view.zoom_to(1.1, 0, 0);
  view.zoom_by(1 / 1.25, 0, 0);
  CHECK(view.zoom() == 1);
  view.zoom_by(1 / 1.25, 0, 0);
  CHECK(near(view.zoom(), 0.8));
  view.zoom_by(1.5, 0, 0);
  CHECK(view.zoom() == 1);
  for (int i = 0; i < 100; ++i) view.zoom_by(1.25, 5, 5);
  CHECK(near(view.zoom(), 64) && drawn(view, photo).sound());
  for (int i = 0; i < 100; ++i) view.zoom_by(1 / 1.25, 5, 5);
  CHECK(near(view.zoom(), 1.0 / 64) && drawn(view, photo).sound());
}

void moving() {
  constexpr std::uint32_t kW = 100, kH = 50;
  const Photo photo(kW, kH, numbered(kW, kH));
  View view;
  view.resize(40, 80);
  view.show(kW, kH);
  view.zoom_to(1, 0, 0);
  CHECK(drawn(view, photo).is(0, 15, 0, 0, 77)); // 50 of 80: in the middle
  CHECK(view.pan(-10, -10));
  CHECK(drawn(view, photo).is(0, 15, 10, 0, 77));
  CHECK(!view.pan(0, 25)); // it fits that way
  CHECK(view.pan(-1000, 0));
  CHECK(drawn(view, photo).is(39, 15, 99, 0, 77));
  CHECK(!view.pan(-5, 0));
  CHECK(view.pan(1000, 0) && drawn(view, photo).is(0, 15, 0, 0, 77));

  // Turning keeps what is in the middle, and four turns are none.
  view.resize(41, 41);
  view.zoom_to(8, 0, 0);
  view.pan(-200, -100);
  const auto before = drawn(view, photo);
  view.rotate(1);
  const auto turned = drawn(view, photo);
  CHECK(std::memcmp(before.at(20, 20), turned.at(20, 20), 4) == 0);
  view.rotate(3);
  CHECK(drawn(view, photo).rgba == before.rgba);
  view.rotate(-1);
  view.rotate(1);
  CHECK(drawn(view, photo).rgba == before.rgba);
}

void transparent() {
  // Nothing at all shows the board; what is opaque hides it.
  Bytes rgba(32 * 32 * 4, 0);
  for (std::size_t i = 0; i < 16 * 32 * 4; i += 4) rgba[i] = 250, rgba[i + 3] = 255;
  const Photo photo(32, 32, std::move(rgba));
  View view;
  view.resize(32, 32);
  view.show(32, 32);
  const auto out = drawn(view, photo);
  CHECK(out.sound());
  CHECK(out.is(0, 0, 250, 0, 0) && out.is(31, 15, 250, 0, 0));
  CHECK(out.is(0, 16, 0x9A, 0x9A, 0x9A) && out.is(8, 16, 0x6E, 0x6E, 0x6E) && out.is(8, 24, 0x9A, 0x9A, 0x9A));
}

void corners() {
  // Odd and tiny ones, larger and smaller than the window: no byte past the end.
  constexpr std::array<std::array<std::uint32_t, 2>, 6> kSizes = {{{1, 1}, {1, 300}, {300, 1}, {3, 5}, {257, 131}, {64, 64}}};
  for (const auto &[pw, ph] : kSizes) {
    const Photo photo(pw, ph, numbered(pw, ph));
    for (const auto &[ww, wh] : kSizes) {
      for (int turns = 0; turns < 4; ++turns) {
        for (const double zoom : {0.0, 0.016, 0.3, 1.0, 1.9, 5.5, 64.0}) {
          View view;
          view.resize(ww, wh);
          view.show(pw, ph);
          view.rotate(turns);
          if (zoom > 0) view.zoom_to(zoom, ww / 3.0, wh / 2.0);
          CHECK(drawn(view, photo).sound());
          view.pan(-1e9, 1e9);
          CHECK(drawn(view, photo).sound());
        }
      }
    }
  }
}

void album() {
  namespace files = foundation::files;
  const std::string folder = files::join(files::folder(files::Place::Temporary), "viewer-test-" + std::to_string(std::rand()));
  (void)files::remove(folder);
  CHECK(files::make_folder(files::join(folder, "deep.png")).ok()); // a folder with such a name
  const auto put = [&](const char *name, const Bytes &bytes) {
    CHECK(files::write(files::join(folder, name), foundation::Data(bytes.begin(), bytes.end())).ok());
  };
  put("b.PNG", pictures::bytes(pictures::kPng));
  put("a.jpg", pictures::bytes(pictures::kJpeg));
  put("c.gif", pictures::bytes(pictures::kGif));
  put("broken.png", {1, 2, 3});
  put("notes.txt", {'h', 'i'});
  put(".hidden.png", pictures::bytes(pictures::kPng));

  auto one = Album::around(files::join(folder, "b.PNG"));
  CHECK(one.size() == 4);
  CHECK(files::name_of(one.path()) == "b.PNG");
  std::vector<std::string> names;
  for (std::size_t i = 0; i < one.size(); ++i) {
    names.push_back(files::name_of(one.path()));
    one.move(1);
  }
  CHECK(files::name_of(one.path()) == "b.PNG"); // round
  std::sort(names.begin(), names.end());
  CHECK((names == std::vector<std::string>{"a.jpg", "b.PNG", "broken.png", "c.gif"}));
  one.to_end(false);
  const auto first = one.path();
  one.move(-1);
  const auto last = one.path();
  one.to_end(true);
  CHECK(one.path() == last && first != last);

  // It was asked for by name, whatever the name is.
  CHECK(Album::around(files::join(folder, ".hidden.png")).size() == 5);
  CHECK(Album::around(files::join(folder, "notes.txt")).size() == 5);
  const auto gone = Album::around(files::join(folder, "gone.png"));
  CHECK(gone.size() == 1 && files::name_of(gone.path()) == "gone.png");
  Album none;
  none.move(1);
  none.to_end(true);
  CHECK(none.empty());

  const auto good = open_photo(files::join(folder, "b.PNG"));
  CHECK(good.ok() && (*good)->width() == 48 && (*good)->height() == 32);
  CHECK(!open_photo(files::join(folder, "broken.png")).ok());
  CHECK(!open_photo(files::join(folder, "notes.txt")).ok());
  CHECK(!open_photo(files::join(folder, "gone.png")).ok());
  CHECK(files::remove(folder).ok());
}

} // namespace

int main() {
  levels();
  fitting();
  exact();
  smaller();
  zooming();
  moving();
  transparent();
  corners();
  album();
  if (g_Failed == 0) std::cout << "viewer_test: all passed\n";
  return g_Failed == 0 ? 0 : 1;
}
