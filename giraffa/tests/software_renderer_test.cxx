// The CPU renderer: a frame drawn over the previous one, only where it differs,
// must be the frame drawn from nothing, whatever the display list holds.
#include <giraffa/backend/software_renderer.hxx>

#include <cstdlib>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <random>
#include <string>
#include <vector>

namespace {

using namespace giraffa;
using backend::SoftwareRenderer;
using raster::RectF;

void require(bool cond, const char *expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] line " << line << ": " << expr << '\n';
    std::exit(1);
  }
}
#define CHECK(expr) require((expr), #expr, __LINE__)

constexpr int kWidth = 320;
constexpr int kHeight = 200;

std::vector<std::uint8_t> font_bytes() {
  std::ifstream in(GIRAFFA_TEST_FONT_PATH, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), {}};
}

struct Screen {
  SoftwareRenderer renderer;
  std::vector<std::uint32_t> pixels = std::vector<std::uint32_t>(kWidth * kHeight, 0xDEADBEEFU);

  explicit Screen(const std::vector<std::uint8_t> &font) {
    CHECK(renderer.register_font(1, font));
    renderer.resize(kWidth, kHeight);
  }
  /// The share of the screen this frame wrote, in percent.
  long show(const raster::DisplayList &list) {
    long area = 0;
    for (const auto &r : renderer.render(&list)) {
      renderer.copy_out(r, pixels.data(), kWidth, SoftwareRenderer::PixelOrder::Bgrx);
      area += static_cast<long>(r.area());
    }
    return area * 100 / (kWidth * kHeight);
  }
};

using Item = std::function<void(raster::DisplayList &)>;

class Scene {
public:
  explicit Scene(unsigned seed) : m_Random(seed) {
    m_Picture.width = 40;
    m_Picture.height = 30;
    for (int i = 0; i < 40 * 30; ++i) {
      for (const int c : {i * 7, i * 3, 255 - i, i % 5 == 0 ? 90 : 255}) {
        m_Picture.rgba.push_back(static_cast<std::uint8_t>(c));
      }
    }
  }

  float number(float lo, float hi) { return std::uniform_real_distribution<float>(lo, hi)(m_Random); }
  int choice(int count) { return std::uniform_int_distribution<int>(0, count - 1)(m_Random); }

  Item item() {
    const RectF r{number(-30, kWidth), number(-30, kHeight), number(1, 120), number(1, 90)};
    const float k = number(0, 20);
    const raster::Radii radii{k, choice(2) != 0 ? k : 0.0f, k, number(0, 9)};
    const raster::Color a = color(), b = color();
    const float n = number(0, 1);
    const raster::LinearGradient linear{r.x, r.y, r.x + r.width * n, r.y + r.height, {{0.0f, a}, {n, b}, {1.0f, a}}};
    switch (choice(15)) {
    case 0: return [=](auto &c) { c.fill_rect(r, radii, a); };
    case 1: return [=](auto &c) { c.fill_linear_gradient(r, radii, linear); };
    case 2: return [=](auto &c) { c.fill_radial_gradient(r, radii, {r.x + 9, r.y + 9, r.width, {{0.0f, a}, {1.0f, b}}}); };
    case 3: return [=](auto &c) {
      const raster::BorderEdge edge{1.0f + 3 * n, raster::BorderStyle::Solid, a};
      c.draw_borders(r, {edge, edge, edge, edge, radii});
    };
    case 4: return [=](auto &c) { c.draw_gradient_border(r, radii, 1 + 2 * n, linear); };
    case 5: return [=](auto &c) { c.draw_box_shadow({r, radii, 8 * n - 4, 6 * n, 24 * n, 3 * n, a, n > 0.6f}); };
    case 6: return [=](auto &c) {
      raster::TextDrawParams p;
      p.font_id = 1;
      p.font_size = 9 + 20 * n;
      p.bounds = r;
      p.baseline_y = r.y + r.height * 0.7f;
      p.color = a;
      p.text = "Привіт, їжаче! AVATAR";
      p.bounds.width = p.font_size * 14;
      p.underline = n > 0.5f;
      c.draw_text(p);
    };
    case 7: return [=, this](auto &c) {
      c.upload_image(5, m_Picture);
      c.draw_image(5, r, radii, n);
    };
    case 8: return [=](auto &c) { c.fill_inverted_corner(r, static_cast<raster::Corner>(static_cast<int>(n * 3.9f)), a); };
    case 9: return [=](auto &c) { c.draw_checkbox_mark(r, a); };
    case 10: return [=](auto &c) { c.draw_combobox_chevron(r, a); };
    case 11: return [=](auto &c) { // turned
      c.save();
      const float s = n, q = 1 - n * n;
      c.concat_transform({q, s, -s, q, 60 * n, -20 * n});
      c.fill_rect(r, radii, a);
      c.fill_rect({r.x, r.y, r.width, 0.7f}, {}, b);
      c.restore();
    };
    case 12: return [=](auto &c) { // a translucent group, cut round
      c.push_layer(r, n, radii);
      c.fill_rect({r.x - 5, r.y - 5, r.width, r.height}, {}, a);
      c.fill_linear_gradient({r.x + 10, r.y + 5, r.width, r.height}, {}, linear);
      c.pop_layer();
    };
    case 13: return [=](auto &c) { // a clip and a scale
      c.save();
      c.clip_rect(r, radii);
      c.concat_transform({1 + n, 0, 0, 1 + n, -20, 5});
      c.multiply_opacity(1 - n * 0.7f);
      c.fill_rect({r.x, r.y, 60, 40}, {6, 6, 6, 6}, a);
      c.restore();
    };
    default: return [=](auto &c) { c.draw_backdrop_blur({r, radii, 4 + 14 * n, {a.r, a.g, a.b, 90}, 1.2f, n * 0.4f}); };
    }
  }

private:
  raster::Color color() {
    const auto byte = [this] { return static_cast<std::uint8_t>(choice(256)); };
    return {byte(), byte(), byte(), choice(3) == 0 ? byte() : std::uint8_t{255}};
  }
  std::mt19937 m_Random;
  raster::ImageBitmap m_Picture;
};

raster::DisplayList record(const std::vector<Item> &items) {
  raster::DisplayList list;
  list.fill_rect({0, 0, kWidth, kHeight}, {}, {24, 32, 44, 255});
  for (const Item &item : items) item(list);
  return list;
}

void test_partial_frames(const std::vector<std::uint8_t> &font) {
  std::cout << "1) Partial frames equal whole ones...\n";
  long partial = 0, frames = 0;
  for (unsigned seed = 1; seed <= 200; ++seed) {
    Scene scene(seed);
    std::vector<Item> items;
    for (int i = 0; i < 12; ++i) items.push_back(scene.item());
    Screen kept(font);
    (void)kept.show(record(items));
    for (int step = 0; step < 16; ++step) {
      const auto at = static_cast<std::size_t>(scene.choice(static_cast<int>(items.size())));
      switch (scene.choice(4)) {
      case 0: items.insert(items.begin() + static_cast<std::ptrdiff_t>(at), scene.item()); break;
      case 1: if (items.size() > 4) items.erase(items.begin() + static_cast<std::ptrdiff_t>(at)); break;
      case 2: std::swap(items[at], items[items.size() - 1 - at]); break;
      default: items[at] = scene.item(); break;
      }
      const float x = scene.number(-5, kWidth + 5), y = scene.number(-5, kHeight + 5);
      const auto list = record(items);
      kept.renderer.move_cursor(x, y);
      partial += kept.show(list);
      ++frames;
      Screen fresh(font);
      fresh.renderer.move_cursor(x, y);
      (void)fresh.show(list);
      for (std::size_t i = 0; i < fresh.pixels.size(); ++i) {
        if (kept.pixels[i] != fresh.pixels[i]) {
          std::cerr << "seed " << seed << " step " << step << " at " << i % kWidth << ',' << i / kWidth << ": "
                    << std::hex << kept.pixels[i] << " instead of " << fresh.pixels[i] << '\n';
          CHECK(!"a partial frame differs");
        }
      }
    }
  }
  std::cout << "   " << frames << " frames, " << partial / frames << "% of the screen on average\n";
}

void test_nothing_changed(const std::vector<std::uint8_t> &font) {
  std::cout << "2) An unchanged frame costs nothing, a moved pointer little...\n";
  Scene scene(7);
  std::vector<Item> items;
  for (int i = 0; i < 12; ++i) items.push_back(scene.item());
  const auto list = record(items);
  Screen screen(font);
  CHECK(screen.show(list) == 100);
  CHECK(screen.renderer.render(&list).empty());
  screen.renderer.move_cursor(100, 100);
  CHECK(screen.show(list) <= 2);
  screen.renderer.invalidate_output();
  CHECK(screen.show(list) == 100);
}

void test_exact_pixels(const std::vector<std::uint8_t> &font) {
  std::cout << "3) Colours, order of bytes, edges and brightness...\n";
  raster::DisplayList list;
  list.fill_rect({0, 0, kWidth, kHeight}, {}, {10, 20, 30, 255});
  list.fill_rect({50, 50, 20, 20}, {}, {255, 0, 0, 255});
  list.fill_rect({100.5f, 50, 20, 20}, {}, {255, 255, 255, 255});
  list.fill_rect({150, 50, 20, 20}, {}, {255, 255, 255, 128});
  list.fill_rect({200, 50, 40, 40}, {20, 20, 20, 20}, {0, 255, 0, 255});
  Screen screen(font);
  screen.renderer.move_cursor(300, 180);
  (void)screen.show(list);
  const auto at = [&](int x, int y) { return screen.pixels[static_cast<std::size_t>(y * kWidth + x)] & 0xFFFFFFU; };
  CHECK(at(0, 0) == 0x0A141EU);
  CHECK(at(50, 50) == 0xFF0000U && at(69, 69) == 0xFF0000U && at(70, 69) == 0x0A141EU);
  CHECK((at(100, 60) >> 16U) > 0x7CU && (at(100, 60) >> 16U) < 0x8CU); // half covered
  CHECK((at(160, 60) >> 16U) > 0x82U && (at(160, 60) >> 16U) < 0x88U); // half transparent
  CHECK(at(220, 70) == 0x00FF00U && at(201, 51) == 0x0A141EU);         // a circle
  screen.renderer.copy_out({50, 50, 51, 51}, screen.pixels.data(), kWidth, SoftwareRenderer::PixelOrder::Rgbx);
  CHECK(at(50, 50) == 0x0000FFU);

  raster::PostProcessParams dim;
  dim.brightness = 0.5f;
  list.set_post_process(dim);
  CHECK(screen.show(list) == 100);
  CHECK((at(60, 60) >> 16U) < 0xC0U && (at(60, 60) >> 16U) > 0x60U && (at(60, 60) & 0xFFFFU) == 0);

  // Dimming and Night Light come from tables; a trace of saturation takes
  // the long way. Nobody may see which way a frame went.
  std::cout << "4) Colour tables agree with the formula...\n";
  raster::DisplayList picture;
  for (int i = 0; i < kWidth; ++i) {
    const auto c = [&](int k) { return static_cast<std::uint8_t>(i * k % 256); };
    picture.fill_rect({static_cast<float>(i), 0, 1, kHeight}, {}, {c(1), c(3), c(7), 255});
  }
  dim.warmth = 0.85f;
  dim.contrast = 1.1f;
  picture.set_post_process(dim);
  (void)screen.show(picture);
  const auto quick = screen.pixels;
  dim.saturation = 1.000001f;
  picture.set_post_process(dim);
  CHECK(screen.show(picture) == 100);
  for (std::size_t i = 0; i < quick.size(); ++i) {
    for (const unsigned shift : {0U, 8U, 16U}) {
      CHECK(std::abs(static_cast<int>(quick[i] >> shift & 0xFFU) - static_cast<int>(screen.pixels[i] >> shift & 0xFFU)) <= 1);
    }
  }
}

} // namespace

int main() {
  const auto font = font_bytes();
  CHECK(!font.empty());
  test_exact_pixels(font);
  test_nothing_changed(font);
  test_partial_frames(font);
  std::cout << "software_renderer_test: ok\n";
  return 0;
}
