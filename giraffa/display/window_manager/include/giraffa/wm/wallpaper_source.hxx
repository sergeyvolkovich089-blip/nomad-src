#pragma once

// Where the desktop-wide wallpaper comes from: one file, a carousel of files,
// or an image downloaded from a web address (SessionConfig [wallpaper]).
// OS-agnostic: files go through IWallpaperBackend / IVfsBackend, downloads
// through IUrlFetcher (Linux: libcurl; the custom OS brings its own).

#include <giraffa/config/session_config.hxx>
#include <giraffa/vfs/vfs_backend.hxx>
#include <giraffa/wm/wallpaper_backend.hxx>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::wm {

enum class WallpaperMode : std::uint8_t { Manual, File, Carousel, Url };

struct WallpaperSourceConfig {
  WallpaperMode mode = WallpaperMode::Manual;
  std::string file;
  std::string carousel_dir;
  std::vector<std::string> carousel_files;
  std::chrono::minutes interval{15};
  bool shuffle = false;
  std::string url;
  std::chrono::hours url_refresh{0}; // 0 = download once

  bool operator==(const WallpaperSourceConfig &) const = default;
};

[[nodiscard]] WallpaperSourceConfig wallpaper_source_from(const config::SessionConfig &cfg);

// ---- Downloads (HAL) --------------------------------------------------------

struct FetchResult {
  std::optional<std::vector<std::uint8_t>> bytes;
  std::string error;
};

/// Downloads a URL. Implementations must only follow http(s), honour the
/// size limit and time out; they run on a worker thread.
class IUrlFetcher {
public:
  virtual ~IUrlFetcher() = default;
  [[nodiscard]] virtual FetchResult fetch(std::string_view url, std::size_t max_bytes) = 0;
};

/// The platform's fetcher, or nullptr when downloads are unavailable
/// (Linux: libcurl loaded at run time).
[[nodiscard]] std::unique_ptr<IUrlFetcher> create_platform_url_fetcher();

/// http:// or https://, a host, no whitespace / control characters, < 2 KiB.
[[nodiscard]] bool is_allowed_wallpaper_url(std::string_view url) noexcept;

/// `<cache_dir>/url-<hash>`: one cached download per address.
[[nodiscard]] std::string wallpaper_cache_path(std::string_view cache_dir, std::string_view url);

/// Order of a shuffled carousel: a permutation of [0, n) from `seed`.
[[nodiscard]] std::vector<std::size_t> shuffled_order(std::size_t n, std::uint64_t seed);

// ---- Controller -------------------------------------------------------------

/// Drives the configured source. The session calls tick() from its loop;
/// a returned URI is the new desktop-wide wallpaper. Downloads run on a
/// detached worker and nothing here ever waits for them.
///
/// Thread-safe: configure() / request_next() may be called from any thread
/// (they only queue); the work happens in tick().
class WallpaperController {
public:
  using Clock = std::chrono::steady_clock;

  WallpaperController(const IWallpaperBackend &backend, vfs::IVfsBackend &vfs,
                      std::shared_ptr<IUrlFetcher> fetcher, std::string cache_dir);
  ~WallpaperController();

  /// Queues `cfg`; the next tick() applies it. Returns false (and changes
  /// nothing) when the source is the same as now, so unrelated settings
  /// changes don't restart a carousel or download again.
  bool configure(WallpaperSourceConfig cfg, std::uint64_t seed = 0);

  /// Carousel: show the next image at the next tick (panel button).
  void request_next();

  /// The wallpaper to apply now, if it changed.
  [[nodiscard]] std::optional<std::string> tick(Clock::time_point now);

  [[nodiscard]] WallpaperMode mode() const;
  /// Human-readable state for the status line ("Carousel 3/12", errors).
  [[nodiscard]] std::string status() const;
  /// Images the carousel cycles through (resolved URIs, in configured order).
  [[nodiscard]] std::vector<std::string> carousel() const;
  [[nodiscard]] bool download_pending() const;

  static constexpr std::size_t kMaxDownloadBytes = 32u * 1024u * 1024u;

private:
  struct Job;
  void apply_config(WallpaperSourceConfig cfg, std::uint64_t seed, Clock::time_point now);
  void start_download(Clock::time_point now);
  std::optional<std::string> finish_download(FetchResult result);
  std::optional<std::string> cached_url_image() const;

  mutable std::mutex m_Mu;
  std::optional<std::pair<WallpaperSourceConfig, std::uint64_t>> m_Queued;
  WallpaperSourceConfig m_Wanted; // last accepted by configure()
  bool m_NextRequested = false;

  const IWallpaperBackend &m_Backend;
  vfs::IVfsBackend &m_Vfs;
  std::shared_ptr<IUrlFetcher> m_Fetcher;
  std::string m_CacheDir;

  WallpaperSourceConfig m_Cfg;
  bool m_Pending = false; // apply on next tick
  std::string m_Status;

  std::vector<std::string> m_Carousel;
  std::vector<std::size_t> m_Order;
  std::size_t m_Pos = 0;
  std::uint64_t m_Seed = 0;
  Clock::time_point m_NextSwitch{};

  std::shared_ptr<Job> m_Download; // the current download, if any
  Clock::time_point m_NextDownload{};
};

} // namespace giraffa::wm
