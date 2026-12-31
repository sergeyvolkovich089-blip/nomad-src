#pragma once

#include <giraffa/imaging/bitmap.hxx>

#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <string_view>
#include <vector>

/// Pictures from their files, for the desktop and for programs (Foundation's
/// DataTypes stand on it).
namespace giraffa::imaging {

/// Raster image codec. Formats are recognised by CONTENT (magic bytes), never by
/// file extension or a client-supplied kind: GiraffaOS icon forks like
/// `::active.ico` may hold PNG, SVG or any format a decoder is registered for.
class IDecoder {
public:
  virtual ~IDecoder() = default;
  [[nodiscard]] virtual std::string_view name() const noexcept = 0;
  /// Cheap header check; must not fully decode.
  [[nodiscard]] virtual bool sniff(std::span<const std::uint8_t> bytes) const = 0;
  /// The size of the picture from its header alone. False: only decode() knows.
  [[nodiscard]] virtual bool measure(std::span<const std::uint8_t> /*bytes*/,
                                     std::uint32_t & /*w*/, std::uint32_t & /*h*/) const {
    return false;
  }
  /// Decodes to unpremultiplied RGBA8888. Returns false on failure, and throws
  /// std::bad_alloc when it is the memory that is missing.
  virtual bool decode(std::span<const std::uint8_t> bytes, Bitmap &out) const = 0;
};

/// Process-wide decoder list (PNG/JPEG/BMP/GIF/TGA/PSD via stb_image and WebP
/// via libwebp built in). Platforms register extra codecs at startup, e.g. a
/// native GiraffaOS format. Later registrations are tried first. Thread-safe.
class DecoderRegistry {
public:
  [[nodiscard]] static DecoderRegistry &instance();

  void add(std::shared_ptr<const IDecoder> decoder);

  /// First decoder whose sniff() accepts `bytes`, or nullptr.
  [[nodiscard]] std::shared_ptr<const IDecoder>
  find(std::span<const std::uint8_t> bytes) const;

private:
  DecoderRegistry();
  mutable std::mutex m_Mutex;
  std::vector<std::shared_ptr<const IDecoder>> m_Decoders;
};

/// A larger picture is refused: the header of a small file may name any size.
/// Its pixels take 256 MiB, as many as a datatype plugin may give.
inline constexpr std::uint64_t kMaxPixels = 64ULL << 20;

/// Both through the registry. A photo is upright already: the turn a camera
/// wrote into its JPEG (EXIF) is made here.
[[nodiscard]] bool measure(std::span<const std::uint8_t> bytes, std::uint32_t &w, std::uint32_t &h);
/// `no_memory`: whether that was the reason: the picture may be a good one.
[[nodiscard]] bool decode(std::span<const std::uint8_t> bytes, Bitmap &out, bool *no_memory = nullptr);

/// True if `bytes` is SVG markup (optional UTF-8 BOM, whitespace, XML prolog,
/// comments or doctype before the `<svg` root). Vector images are handled by
/// LunaSVG separately because they are re-rasterized per target size.
[[nodiscard]] bool looks_like_svg(std::span<const std::uint8_t> bytes) noexcept;

/// Dependency-free high-quality box/bilinear RGBA8888 downscaler.
/// Produces `dst_w x dst_h` into `out` (returns false if invalid or not a downscale).
bool downscale(const Bitmap &src, std::uint32_t dst_w, std::uint32_t dst_h, Bitmap &out);

} // namespace giraffa::imaging
