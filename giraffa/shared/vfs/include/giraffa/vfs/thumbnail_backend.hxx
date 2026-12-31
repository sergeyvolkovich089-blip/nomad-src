#pragma once

#include <giraffa/vfs/vfs_backend.hxx>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::vfs {

/// Representation kind returned by an isolated IThumbnailBackend.
enum class ThumbnailKind : std::uint8_t {
  /// No preview available; caller should fall back to generic icon.
  None = 0,
  /// URI loadable by the UI/resource layer (e.g. "file://...", "thumb://...").
  ImageUri = 1,
  /// Raw RGBA8888 pixel buffer produced by a platform/sandboxed thumbnailer.
  RgbaBitmap = 2,
  /// Lightweight portable badge/stub preview (extension + category accent + snippet).
  Badge = 3,
};

/// Result of a file thumbnail request.
struct ThumbnailResult {
  ThumbnailKind kind = ThumbnailKind::None;
  std::string uri;
  std::string badge;
  std::string accent_hex;
  std::string snippet;
  std::uint32_t width = 0;
  std::uint32_t height = 0;
  std::vector<std::uint8_t> rgba;

  [[nodiscard]] bool valid() const noexcept {
    return kind != ThumbnailKind::None;
  }
};

/// Single child item thumbnail displayed inside a folder preview tile.
struct FolderPreviewItem {
  std::string name;
  EntryKind kind = EntryKind::File;
  ThumbnailResult thumbnail;
};

/// Aggregated preview of a folder's contents (mini thumbnails of files inside).
struct FolderPreview {
  std::size_t total_items = 0;
  std::vector<FolderPreviewItem> items;
};

/// Isolated, OS-agnostic thumbnailer backend interface.
///
/// Designed so the UI (`giraffa_filer`, desktop stage, etc.) never couples to
/// platform-specific thumbnail caches, image decoders, or IPC workers.
/// Implementations can be swapped freely across Linux (XDG/freedesktop),
/// custom OS kernels (file forks / dedicated thumbnail service), or pure stubs.
class IThumbnailBackend {
public:
  virtual ~IThumbnailBackend() = default;

  /// Human-readable backend identifier (e.g. "stub", "xdg-cache", "fork-thumb").
  [[nodiscard]] virtual std::string_view backend_name() const noexcept = 0;

  /// Generates or retrieves a thumbnail for a single file or directory entry.
  [[nodiscard]] virtual ThumbnailResult
  request_thumbnail(const IVfsBackend &vfs, const DirEntry &entry,
                    std::uint32_t max_width = 96,
                    std::uint32_t max_height = 72) const = 0;

  /// Builds a miniature preview of up to `max_items` files inside `dir_path`.
  /// Pictures come first, in a stable pseudo-random order per folder (so the
  /// folder icon shows "a couple of random photos" that stay put), then other
  /// files by name, then subfolders.
  [[nodiscard]] virtual FolderPreview
  preview_folder(const IVfsBackend &vfs, std::string_view dir_path,
                 std::size_t max_items = 4,
                 std::uint32_t thumb_size = 48) const = 0;

  /// Invalidates any cached thumbnail for `path` (no-op for stateless backends).
  virtual void invalidate(std::string_view /*path*/) {}

  /// Clears all cached thumbnails (no-op for stateless backends).
  virtual void clear_cache() {}
};

/// Portable zero-dependency stub thumbnailer backend.
/// Produces clean category badges/accents for files, image URIs for supported
/// image formats, and 2x2 folder content previews via IVfsBackend::list_dir().
[[nodiscard]] std::unique_ptr<IThumbnailBackend> create_stub_thumbnail_backend();

} // namespace giraffa::vfs
