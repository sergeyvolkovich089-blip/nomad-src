#include <giraffa/imaging/decoder.hxx>

#define STB_IMAGE_STATIC
#define STB_IMAGE_IMPLEMENTATION
#define STBI_NO_STDIO
#include <plutovg-stb-image.h>
#if defined(GIRAFFA_HAS_WEBP)
#include <webp/decode.h>
#endif

#include <algorithm>
#include <climits>
#include <cmath>
#include <cstring>
#include <exception>
#include <new>
#include <string_view>
#include <utility>

namespace giraffa::imaging {

namespace {

/// How a camera held the picture: 1 upright, 2-8 as in EXIF's tag 0x0112.
int orientation(std::span<const std::uint8_t> b) {
  if (b.size() < 4 || b[0] != 0xFF || b[1] != 0xD8) {
    return 1; // not a JPEG
  }
  for (std::size_t at = 2; at + 4 <= b.size() && b[at] == 0xFF;) {
    const std::uint8_t kind = b[at + 1];
    if (kind == 0xFF) {
      ++at;
      continue;
    }
    if (kind == 0xD9 || kind == 0xDA) {
      break;
    }
    const std::size_t size = static_cast<std::size_t>(b[at + 2]) << 8 | b[at + 3];
    if (size < 2 || size > b.size() - at - 2) {
      break;
    }
    const auto body = b.subspan(at + 4, size - 2);
    at += 2 + size;
    if (kind != 0xE1 || body.size() < 14 || std::memcmp(body.data(), "Exif\0\0", 6) != 0) {
      continue;
    }
    const auto tiff = body.subspan(6);
    const bool little = tiff[0] == 'I';
    const auto number = [&](std::size_t from, unsigned n) {
      std::uint32_t v = 0;
      for (unsigned i = 0; i < n; ++i) {
        v |= static_cast<std::uint32_t>(tiff[from + i]) << 8 * (little ? i : n - 1 - i);
      }
      return v;
    };
    const std::size_t list = number(4, 4);
    if (list > tiff.size() || tiff.size() - list < 2) {
      break;
    }
    const std::size_t count = std::min<std::size_t>(number(list, 2), (tiff.size() - list - 2) / 12);
    for (std::size_t i = 0; i < count; ++i) {
      const std::size_t entry = list + 2 + i * 12;
      if (number(entry, 2) == 0x0112) {
        const auto value = static_cast<int>(number(entry + 8, 2));
        return value >= 1 && value <= 8 ? value : 1;
      }
    }
    break;
  }
  return 1;
}

/// `src` of w x h, upright. From 5 on its sides change places.
void turn(const std::uint8_t *src, std::uint32_t w, std::uint32_t h, int how, Bitmap &out) {
  const bool sides = how >= 5;
  out.width = sides ? h : w;
  out.height = sides ? w : h;
  out.rgba.resize(static_cast<std::size_t>(w) * h * 4U);
  // Where the pixel at (0, 0) comes from, and how far apart its neighbours are.
  const bool from_right = how == 2 || how == 3 || how == 7 || how == 8;
  const bool from_below = how == 3 || how == 4 || how == 6 || how == 7;
  const std::ptrdiff_t right = from_right ? -4 : 4;
  const std::ptrdiff_t down = (from_below ? -4 : 4) * static_cast<std::ptrdiff_t>(w);
  const std::uint8_t *first = src + (from_right ? (w - 1) * std::size_t{4} : 0) +
                              (from_below ? static_cast<std::size_t>(h - 1) * w * 4U : 0);
  const std::ptrdiff_t dx = sides ? down : right;
  const std::ptrdiff_t dy = sides ? right : down;
  // In squares, so that the source's rows stay in the cache.
  constexpr std::uint32_t kSide = 64;
  for (std::uint32_t top = 0; top < out.height; top += kSide) {
    for (std::uint32_t left = 0; left < out.width; left += kSide) {
      for (std::uint32_t y = top; y < std::min(top + kSide, out.height); ++y) {
        std::uint8_t *to = out.rgba.data() + (static_cast<std::size_t>(y) * out.width + left) * 4U;
        for (std::uint32_t x = left; x < std::min(left + kSide, out.width); ++x, to += 4) {
          std::memcpy(to, first + static_cast<std::ptrdiff_t>(x) * dx + static_cast<std::ptrdiff_t>(y) * dy, 4);
        }
      }
    }
  }
}

/// stb_image: PNG, JPEG, BMP, GIF (first frame), TGA, PSD, HDR, PNM.
class StbImageDecoder final : public IDecoder {
public:
  std::string_view name() const noexcept override { return "stb_image"; }

  bool sniff(std::span<const std::uint8_t> bytes) const override {
    std::uint32_t w = 0;
    std::uint32_t h = 0;
    return measure(bytes, w, h);
  }

  bool measure(std::span<const std::uint8_t> bytes, std::uint32_t &out_w,
               std::uint32_t &out_h) const override {
    if (bytes.empty() || bytes.size() > static_cast<std::size_t>(INT_MAX)) {
      return false;
    }
    int w = 0;
    int h = 0;
    int n = 0;
    if (stbi_info_from_memory(bytes.data(), static_cast<int>(bytes.size()), &w, &h,
                              &n) == 0 ||
        w <= 0 || h <= 0) {
      return false;
    }
    out_w = static_cast<std::uint32_t>(w);
    out_h = static_cast<std::uint32_t>(h);
    if (orientation(bytes) >= 5) {
      std::swap(out_w, out_h);
    }
    return true;
  }

  bool decode(std::span<const std::uint8_t> bytes,
              Bitmap &out) const override {
    if (bytes.empty() || bytes.size() > static_cast<std::size_t>(INT_MAX)) {
      return false;
    }
    int w = 0;
    int h = 0;
    int channels = 0;
    const std::unique_ptr<stbi_uc, decltype(&stbi_image_free)> px(
        stbi_load_from_memory(bytes.data(), static_cast<int>(bytes.size()), &w, &h, &channels, 4),
        &stbi_image_free);
    if (const char *why = stbi_failure_reason();
        px == nullptr && why != nullptr && std::string_view(why) == "outofmem") {
      throw std::bad_alloc();
    }
    if (px == nullptr || w <= 0 || h <= 0) {
      return false;
    }
    out.width = static_cast<std::uint32_t>(w);
    out.height = static_cast<std::uint32_t>(h);
    out.generation = 1;
    if (const int how = orientation(bytes); how != 1) {
      turn(px.get(), out.width, out.height, how, out);
    } else {
      out.rgba.assign(px.get(), px.get() + static_cast<std::size_t>(w) * h * 4U);
    }
    return true;
  }
};

#if defined(GIRAFFA_HAS_WEBP)
/// libwebp decoder: lossy & lossless WebP (RGBA8888).
class WebpImageDecoder final : public IDecoder {
public:
  std::string_view name() const noexcept override { return "libwebp"; }

  bool sniff(std::span<const std::uint8_t> bytes) const override {
    std::uint32_t w = 0, h = 0;
    return measure(bytes, w, h);
  }

  bool measure(std::span<const std::uint8_t> bytes, std::uint32_t &out_w,
               std::uint32_t &out_h) const override {
    int w = 0, h = 0;
    if (bytes.size() < 12 || WebPGetInfo(bytes.data(), bytes.size(), &w, &h) == 0 ||
        w <= 0 || h <= 0) {
      return false;
    }
    out_w = static_cast<std::uint32_t>(w);
    out_h = static_cast<std::uint32_t>(h);
    return true;
  }

  bool decode(std::span<const std::uint8_t> bytes,
              Bitmap &out) const override {
    int w = 0, h = 0;
    if (WebPGetInfo(bytes.data(), bytes.size(), &w, &h) == 0 || w <= 0 || h <= 0) {
      return false;
    }
    std::vector<std::uint8_t> rgba(static_cast<std::size_t>(w) * h * 4U);
    WebPDecoderConfig config;
    if (WebPInitDecoderConfig(&config) == 0) {
      return false;
    }
    config.output.colorspace = MODE_RGBA;
    config.output.is_external_memory = 1;
    config.output.u.RGBA = {rgba.data(), w * 4, rgba.size()};
    const auto status = WebPDecode(bytes.data(), bytes.size(), &config);
    if (status == VP8_STATUS_OUT_OF_MEMORY) {
      throw std::bad_alloc();
    }
    if (status != VP8_STATUS_OK) {
      return false;
    }
    out.width = static_cast<std::uint32_t>(w);
    out.height = static_cast<std::uint32_t>(h);
    out.rgba = std::move(rgba);
    out.generation = 1;
    return true;
  }
};
#endif

} // namespace

DecoderRegistry::DecoderRegistry() {
#if defined(GIRAFFA_HAS_WEBP)
  m_Decoders.push_back(std::make_shared<WebpImageDecoder>());
#endif
  m_Decoders.push_back(std::make_shared<StbImageDecoder>());
}

DecoderRegistry &DecoderRegistry::instance() {
  static DecoderRegistry registry;
  return registry;
}

void DecoderRegistry::add(std::shared_ptr<const IDecoder> decoder) {
  if (!decoder) {
    return;
  }
  std::lock_guard lock(m_Mutex);
  m_Decoders.insert(m_Decoders.begin(), std::move(decoder));
}

std::shared_ptr<const IDecoder>
DecoderRegistry::find(std::span<const std::uint8_t> bytes) const {
  std::lock_guard lock(m_Mutex);
  for (const auto &d : m_Decoders) {
    if (d->sniff(bytes)) {
      return d;
    }
  }
  return nullptr;
}

bool measure(std::span<const std::uint8_t> bytes, std::uint32_t &w, std::uint32_t &h) {
  const auto decoder = DecoderRegistry::instance().find(bytes);
  return decoder && decoder->measure(bytes, w, h);
}

bool decode(std::span<const std::uint8_t> bytes, Bitmap &out, bool *no_memory) {
  if (no_memory != nullptr) {
    *no_memory = false;
  }
  const auto decoder = DecoderRegistry::instance().find(bytes);
  std::uint32_t w = 0;
  std::uint32_t h = 0;
  if (!decoder || (decoder->measure(bytes, w, h) && static_cast<std::uint64_t>(w) * h > kMaxPixels)) {
    return false;
  }
  try {
    return decoder->decode(bytes, out) && out.valid();
  } catch (const std::exception &e) {
    out = {};
    if (no_memory != nullptr) {
      *no_memory = dynamic_cast<const std::bad_alloc *>(&e) != nullptr;
    }
    return false;
  }
}

bool looks_like_svg(std::span<const std::uint8_t> bytes) noexcept {
  std::string_view s(reinterpret_cast<const char *>(bytes.data()),
                     std::min<std::size_t>(bytes.size(), 4096));
  if (s.starts_with("\xEF\xBB\xBF")) {
    s.remove_prefix(3);
  }
  const auto first = s.find_first_not_of(" \t\r\n");
  if (first == std::string_view::npos || s[first] != '<') {
    return false;
  }
  s.remove_prefix(first);
  // Skip prolog / comments / doctype until the first element.
  while (true) {
    if (s.starts_with("<svg")) {
      return s.size() > 4 &&
             (s[4] == ' ' || s[4] == '>' || s[4] == '\t' || s[4] == '\n' ||
              s[4] == '\r' || s[4] == '/');
    }
    std::string_view close;
    if (s.starts_with("<?")) {
      close = "?>";
    } else if (s.starts_with("<!--")) {
      close = "-->";
    } else if (s.starts_with("<!")) {
      close = ">";
    } else {
      return false; // some other root element (e.g. HTML)
    }
    const auto end = s.find(close);
    if (end == std::string_view::npos) {
      return false;
    }
    s.remove_prefix(end + close.size());
    const auto next = s.find_first_not_of(" \t\r\n");
    if (next == std::string_view::npos || s[next] != '<') {
      return false;
    }
    s.remove_prefix(next);
  }
}

bool downscale(const Bitmap &src, std::uint32_t dst_w,
                    std::uint32_t dst_h, Bitmap &out) {
  if (!src.valid() || dst_w == 0 || dst_h == 0 ||
      dst_w > src.width || dst_h > src.height) {
    return false;
  }
  if (dst_w == src.width && dst_h == src.height) {
    out.width = src.width;
    out.height = src.height;
    out.rgba = src.rgba;
    out.generation = std::max<std::uint64_t>(1, out.generation + 1);
    return true;
  }

  out.width = dst_w;
  out.height = dst_h;
  out.rgba.resize(static_cast<std::size_t>(dst_w) * dst_h * 4U);
  out.generation = std::max<std::uint64_t>(1, out.generation + 1);

  const float sx = static_cast<float>(src.width) / static_cast<float>(dst_w);
  const float sy = static_cast<float>(src.height) / static_cast<float>(dst_h);
  const std::uint8_t *sp = src.rgba.data();
  std::uint8_t *dp = out.rgba.data();

  // Area-box filter: averages all source texels mapped into each output pixel,
  // avoiding aliasing when shrinking 4K wallpapers or thumbnails.
  for (std::uint32_t y = 0; y < dst_h; ++y) {
    const std::uint32_t y0 = static_cast<std::uint32_t>(y * sy);
    const std::uint32_t y1 = std::min(
        src.height, std::max(y0 + 1, static_cast<std::uint32_t>(std::ceil((y + 1) * sy))));
    for (std::uint32_t x = 0; x < dst_w; ++x) {
      const std::uint32_t x0 = static_cast<std::uint32_t>(x * sx);
      const std::uint32_t x1 = std::min(
          src.width, std::max(x0 + 1, static_cast<std::uint32_t>(std::ceil((x + 1) * sx))));
      std::uint64_t r = 0, g = 0, b = 0, a = 0, cnt = 0;
      for (std::uint32_t yy = y0; yy < y1; ++yy) {
        const std::uint8_t *row = sp + static_cast<std::size_t>(yy) * src.width * 4U;
        for (std::uint32_t xx = x0; xx < x1; ++xx) {
          const std::uint8_t *px = row + static_cast<std::size_t>(xx) * 4U;
          r += px[0];
          g += px[1];
          b += px[2];
          a += px[3];
          ++cnt;
        }
      }
      std::uint8_t *o = dp + (static_cast<std::size_t>(y) * dst_w + x) * 4U;
      o[0] = static_cast<std::uint8_t>(r / cnt);
      o[1] = static_cast<std::uint8_t>(g / cnt);
      o[2] = static_cast<std::uint8_t>(b / cnt);
      o[3] = static_cast<std::uint8_t>(a / cnt);
    }
  }
  return true;
}

} // namespace giraffa::imaging
