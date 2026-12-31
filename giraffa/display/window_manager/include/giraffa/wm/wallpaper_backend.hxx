#pragma once

#include <giraffa/vfs/vfs_backend.hxx>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::wm {

/// Resolved wallpaper descriptor returned by an `IWallpaperBackend`.
struct WallpaperEntry {
  std::string uri;          // e.g. "file:///path/to/bg.png"
  std::string display_name; // e.g. "bg.png"
  std::string codec_name;   // e.g. "stb_image", "svg", or custom codec name
};

/// Pluggable, OS-agnostic wallpaper backend (follows the same contract style
/// as `IVfsBackend`, `ITrashPolicy`, and `raster::IImageDecoder`).
///
/// Supported image formats are NEVER hardcoded to file extensions: the default
/// VFS backend inspects file bytes via `raster::ImageDecoderRegistry` (PNG,
/// JPEG, BMP, GIF, ...) and `raster::looks_like_svg`. Programmers may swap in
/// a custom `IWallpaperBackend` (e.g. remote/gallery, procedural, custom OS
/// fork store) or register extra `raster::IImageDecoder` codecs at startup.
class IWallpaperBackend {
public:
  virtual ~IWallpaperBackend() = default;

  [[nodiscard]] virtual std::string_view backend_name() const noexcept = 0;

  /// Lists valid wallpapers discovered across the backend's configured sources.
  [[nodiscard]] virtual std::vector<WallpaperEntry> list() const = 0;

  /// Validates and normalizes a candidate path or URI (e.g. dropped onto the
  /// desktop or chosen in Filer). Returns std::nullopt if unreadable or no
  /// registered decoder accepts its content.
  [[nodiscard]] virtual std::optional<WallpaperEntry>
  resolve(std::string_view path_or_uri) const = 0;

  /// Reads raw image bytes for a resolved wallpaper URI.
  [[nodiscard]] virtual std::optional<std::vector<std::uint8_t>>
  load_bytes(std::string_view uri) const = 0;
};

/// Default VFS-backed wallpaper backend: scans `search_dirs` through `vfs` and
/// validates content via `raster::ImageDecoderRegistry` + `raster::looks_like_svg`.
[[nodiscard]] std::unique_ptr<IWallpaperBackend>
create_vfs_wallpaper_backend(vfs::IVfsBackend &vfs,
                             std::vector<std::string> search_dirs);

} // namespace giraffa::wm
