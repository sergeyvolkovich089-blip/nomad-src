#include <giraffa/raster/image_decoder.hxx>

#include <stb_image.h>
#if defined(GIRAFFA_HAS_WEBP)
#include <webp/decode.h>
#endif

#include <algorithm>
#include <climits>
#include <cmath>
#include <cstring>
#include <string_view>

namespace giraffa::raster {

namespace {

/// stb_image: PNG, JPEG, BMP, GIF (first frame), TGA, PSD, HDR, PNM.
class StbImageDecoder final : public IImageDecoder {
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
    return true;
  }

  bool decode(std::span<const std::uint8_t> bytes,
              ImageBitmap &out) const override {
    if (bytes.empty() || bytes.size() > static_cast<std::size_t>(INT_MAX)) {
      return false;
    }
    int w = 0;
    int h = 0;
    int channels = 0;
    unsigned char *px = stbi_load_from_memory(
        bytes.data(), static_cast<int>(bytes.size()), &w, &h, &channels, 4);
    if (px == nullptr || w <= 0 || h <= 0) {
      if (px != nullptr) {
        stbi_image_free(px);
      }
      return false;
    }
    out.width = static_cast<std::uint32_t>(w);
    out.height = static_cast<std::uint32_t>(h);
    out.rgba.assign(px, px + static_cast<std::size_t>(w) * h * 4U);
    out.generation = 1;
    stbi_image_free(px);
    return true;
  }
};

#if defined(GIRAFFA_HAS_WEBP)
/// libwebp decoder: lossy & lossless WebP (RGBA8888).
class WebpImageDecoder final : public IImageDecoder {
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
              ImageBitmap &out) const override {
    int w = 0, h = 0;
    if (WebPGetInfo(bytes.data(), bytes.size(), &w, &h) == 0 || w <= 0 || h <= 0) {
      return false;
    }
    std::vector<std::uint8_t> rgba(static_cast<std::size_t>(w) * h * 4U);
    if (WebPDecodeRGBAInto(bytes.data(), bytes.size(), rgba.data(), rgba.size(),
                           w * 4) == nullptr) {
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

ImageDecoderRegistry::ImageDecoderRegistry() {
#if defined(GIRAFFA_HAS_WEBP)
  m_Decoders.push_back(std::make_shared<WebpImageDecoder>());
#endif
  m_Decoders.push_back(std::make_shared<StbImageDecoder>());
}

ImageDecoderRegistry &ImageDecoderRegistry::instance() {
  static ImageDecoderRegistry registry;
  return registry;
}

void ImageDecoderRegistry::add(std::shared_ptr<const IImageDecoder> decoder) {
  if (!decoder) {
    return;
  }
  std::lock_guard lock(m_Mutex);
  m_Decoders.insert(m_Decoders.begin(), std::move(decoder));
}

std::shared_ptr<const IImageDecoder>
ImageDecoderRegistry::find(std::span<const std::uint8_t> bytes) const {
  std::lock_guard lock(m_Mutex);
  for (const auto &d : m_Decoders) {
    if (d->sniff(bytes)) {
      return d;
    }
  }
  return nullptr;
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

bool downscale_rgba(const ImageBitmap &src, std::uint32_t dst_w,
                    std::uint32_t dst_h, ImageBitmap &out) {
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

} // namespace giraffa::raster
