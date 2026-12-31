#pragma once

#include <giraffa/protocol/document_mode_generated.h>
#include <giraffa/raster/canvas.hxx>
#include <giraffa/raster/glass.hxx>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace lunasvg {
class Document;
}

namespace giraffa::raster {

/// Stores binary resources registered by clients (images, SVGs, CSS stylesheets,
/// fonts) and decodes/rasterizes images & inline SVGs on demand into RGBA8888.
///
/// An ImageId stays good for as long as the image is known: pixels not drawn for
/// a while are dropped past a limit and made again when they are needed.
class ResourceStore {
public:
  ResourceStore();
  ~ResourceStore();

  ResourceStore(const ResourceStore &) = delete;
  ResourceStore &operator=(const ResourceStore &) = delete;

  /// Registers or replaces a URI resource (Image, Svg, Stylesheet, Font).
  bool register_resource(std::string_view uri, protocol::ResourceKind kind,
                         std::span<const std::uint8_t> data);

  void unregister_resource(std::string_view uri);

  /// Makes the next resolve_image() read `uri` afresh from the URI loader. Until
  /// then the picture stays as it was.
  void invalidate_uri(std::string_view uri);

  /// Looks up a stylesheet registered at `uri`.
  [[nodiscard]] const std::string *find_stylesheet(std::string_view uri) const;

  /// Resolves or decodes an image/SVG resource by `uri` and returns an ImageId
  /// (0 if not found or decoding failed).
  [[nodiscard]] ImageId resolve_image(std::string_view uri,
                                      std::string_view base_uri = {});

  /// Parses an inline `<svg>...</svg>` snippet via LunaSVG and returns an ImageId
  /// (the same one for the same markup).
  [[nodiscard]] ImageId load_inline_svg(std::string_view svg_markup);

  /// Another document takes the place of the current one: forgets the inline
  /// SVGs that the current one did not use either.
  void next_document();

  /// Returns intrinsic size (in CSS pixels) of a loaded image or inline SVG.
  [[nodiscard]] bool get_image_size(ImageId id, std::uint32_t &out_w,
                                    std::uint32_t &out_h) const noexcept;

  /// Returns decoded RGBA8888 bitmap for `id`, made for the requested physical
  /// pixel size (cached per size). Upload and draw it under its own `id`.
  [[nodiscard]] std::shared_ptr<const ImageBitmap>
  acquire_bitmap(ImageId id, std::uint32_t target_w = 0,
                 std::uint32_t target_h = 0,
                 std::string_view svg_override_css = {});

  /// Loads bytes for URIs nobody registered (e.g. `app://giraffa-filer/icon/active`).
  using UriLoader = std::function<std::optional<std::vector<std::uint8_t>>(
      std::string_view uri)>;

  /// Tells one state of the bytes behind a URI from another (e.g. by the time and
  /// size of the file); 0 when there is nothing to tell.
  using UriStamp = std::function<std::uint64_t(std::string_view uri)>;

  /// Installs the platform URI loader used by resolve_image() on a miss.
  /// Results (including misses) are kept per URI until its stamp changes, so the
  /// loader's I/O runs once per state on the calling (WM / raster) thread. Stamps
  /// are asked for no more often than once in `check_every` per URI.
  void set_uri_loader(UriLoader loader, UriStamp stamp = {},
                      std::chrono::milliseconds check_every = std::chrono::seconds(1));

  /// How many bytes of pixels to keep; the ones not used for longest go first.
  void set_pixel_limit(std::size_t bytes);
  [[nodiscard]] std::size_t pixel_bytes() const noexcept { return m_PixelBytes; }

  /// The wallpaper as glass shows it; the shell keeps it up to date.
  [[nodiscard]] Glass &glass() noexcept { return m_Glass; }
  [[nodiscard]] const Glass &glass() const noexcept { return m_Glass; }

  /// Resolves a relative `uri` against `base_uri`.
  [[nodiscard]] static std::string resolve_uri(std::string_view uri,
                                               std::string_view base_uri);

private:
  using Clock = std::chrono::steady_clock;

  /// Pixels of an image at one size (and, for an SVG, in one coloring).
  struct Rendition {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    std::string css;
    std::shared_ptr<const ImageBitmap> bitmap;
    std::uint64_t used = 0;
  };

  struct ImageEntry {
    std::string uri; // empty: an inline SVG
    bool is_svg = false;
    bool unreadable = false; // the bytes were there once and are not any more
    std::uint32_t intrinsic_w = 0;
    std::uint32_t intrinsic_h = 0;
    std::unique_ptr<lunasvg::Document> svg_doc;
    std::string svg_source;
    std::string svg_css;        // applied to svg_doc
    std::uint64_t document = 0; // inline SVG: the last document that used it
    std::vector<Rendition> renditions;
  };

  struct UriEntry {
    ImageId id = 0;
    bool tried = false; // `id` is what came of the bytes with this stamp
    std::uint64_t stamp = 0;
    Clock::time_point checked{};
  };

  /// `measure_only`: the size is enough for now, if the header tells it.
  [[nodiscard]] std::optional<ImageEntry> load(const std::string &uri, bool measure_only);
  void put(ImageId id, ImageEntry entry);
  void erase_image(ImageId id);
  void drop_pixels(ImageEntry &entry);
  [[nodiscard]] Rendition *find_rendition(ImageEntry &entry, std::uint32_t w,
                                          std::uint32_t h, std::string_view css);
  std::shared_ptr<const ImageBitmap> add_rendition(ImageEntry &entry, std::uint32_t w,
                                                   std::uint32_t h, std::string_view css,
                                                   ImageBitmap bitmap);
  void trim_pixels();

  Glass m_Glass;
  UriLoader m_UriLoader;
  UriStamp m_UriStamp;
  std::chrono::milliseconds m_CheckEvery{1000};
  std::unordered_map<std::string, std::string> m_Stylesheets;
  /// Bytes given by clients. Those from the loader are not kept.
  std::unordered_map<std::string, std::vector<std::uint8_t>> m_Registered;
  std::unordered_map<std::string, UriEntry> m_Uris;
  std::unordered_map<std::string, ImageId> m_InlineSvgs; // by markup
  std::unordered_map<ImageId, ImageEntry> m_Images;
  std::size_t m_PixelBytes = 0;
  std::size_t m_PixelLimit = std::size_t{192} << 20U;
  std::uint64_t m_UseCount = 0;
  std::uint64_t m_Document = 0;
  ImageId m_NextImageId = 1;
};

} // namespace giraffa::raster
