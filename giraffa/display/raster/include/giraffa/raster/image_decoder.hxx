#pragma once

#include <giraffa/raster/canvas.hxx>

#include <memory>
#include <mutex>
#include <span>
#include <string_view>
#include <vector>

namespace giraffa::raster {

/// Raster image codec. Formats are recognised by CONTENT (magic bytes), never by
/// file extension or a client-supplied kind: GiraffaOS icon forks like
/// `::active.ico` may hold PNG, SVG or any format a decoder is registered for.
class IImageDecoder {
public:
  virtual ~IImageDecoder() = default;
  [[nodiscard]] virtual std::string_view name() const noexcept = 0;
  /// Cheap header check; must not fully decode.
  [[nodiscard]] virtual bool sniff(std::span<const std::uint8_t> bytes) const = 0;
  /// The size of the picture from its header alone. False: only decode() knows.
  [[nodiscard]] virtual bool measure(std::span<const std::uint8_t> /*bytes*/,
                                     std::uint32_t & /*w*/, std::uint32_t & /*h*/) const {
    return false;
  }
  /// Decodes to unpremultiplied RGBA8888. Returns false on failure.
  virtual bool decode(std::span<const std::uint8_t> bytes,
                      ImageBitmap &out) const = 0;
};

/// Process-wide decoder list (PNG/JPEG/BMP/GIF/TGA/PSD via stb_image built in).
/// Platforms register extra codecs at startup, e.g. a native GiraffaOS format.
/// Later registrations are tried first. Thread-safe.
class ImageDecoderRegistry {
public:
  [[nodiscard]] static ImageDecoderRegistry &instance();

  void add(std::shared_ptr<const IImageDecoder> decoder);

  /// First decoder whose sniff() accepts `bytes`, or nullptr.
  [[nodiscard]] std::shared_ptr<const IImageDecoder>
  find(std::span<const std::uint8_t> bytes) const;

private:
  ImageDecoderRegistry();
  mutable std::mutex m_Mutex;
  std::vector<std::shared_ptr<const IImageDecoder>> m_Decoders;
};

/// True if `bytes` is SVG markup (optional UTF-8 BOM, whitespace, XML prolog,
/// comments or doctype before the `<svg` root). Vector images are handled by
/// LunaSVG separately because they are re-rasterized per target size.
[[nodiscard]] bool looks_like_svg(std::span<const std::uint8_t> bytes) noexcept;

/// Dependency-free high-quality box/bilinear RGBA8888 downscaler.
/// Produces `dst_w x dst_h` into `out` (returns false if invalid or not a downscale).
bool downscale_rgba(const ImageBitmap &src, std::uint32_t dst_w,
                    std::uint32_t dst_h, ImageBitmap &out);

} // namespace giraffa::raster
