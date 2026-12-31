#include <giraffa/wm/wallpaper_source.hxx>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <thread>
#include <utility>

namespace giraffa::wm {
namespace {

std::uint64_t splitmix(std::uint64_t &state) {
  std::uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31);
}

std::string file_name(std::string_view uri) {
  if (uri.starts_with("file://")) uri.remove_prefix(7);
  const auto slash = uri.find_last_of('/');
  return std::string(slash == std::string_view::npos ? uri : uri.substr(slash + 1));
}

} // namespace

WallpaperSourceConfig wallpaper_source_from(const config::SessionConfig &cfg) {
  WallpaperSourceConfig s;
  if (cfg.wallpaper_mode == "file") s.mode = WallpaperMode::File;
  else if (cfg.wallpaper_mode == "carousel") s.mode = WallpaperMode::Carousel;
  else if (cfg.wallpaper_mode == "url") s.mode = WallpaperMode::Url;
  s.file = cfg.wallpaper_file;
  s.carousel_dir = cfg.wallpaper_carousel_dir;
  s.carousel_files = cfg.wallpaper_carousel_files;
  s.interval = std::chrono::minutes(std::max<std::uint32_t>(1, cfg.wallpaper_interval_min));
  s.shuffle = cfg.wallpaper_shuffle;
  s.url = cfg.wallpaper_url;
  s.url_refresh = std::chrono::hours(cfg.wallpaper_url_refresh_hours);
  return s;
}

bool is_allowed_wallpaper_url(std::string_view url) noexcept {
  std::string_view rest;
  if (url.starts_with("https://")) rest = url.substr(8);
  else if (url.starts_with("http://")) rest = url.substr(7);
  else return false;
  if (url.size() >= 2048 || rest.empty() || rest.front() == '/') return false;
  return std::none_of(url.begin(), url.end(), [](char c) {
    return static_cast<unsigned char>(c) <= 0x20 || c == 0x7F;
  });
}

std::string wallpaper_cache_path(std::string_view cache_dir, std::string_view url) {
  std::uint64_t h = 1469598103934665603ULL; // FNV-1a
  for (const char c : url) {
    h ^= static_cast<unsigned char>(c);
    h *= 1099511628211ULL;
  }
  char hex[17];
  std::snprintf(hex, sizeof(hex), "%016llx", static_cast<unsigned long long>(h));
  std::string out(cache_dir);
  if (!out.empty() && out.back() != '/') out.push_back('/');
  return out + "url-" + hex;
}

std::vector<std::size_t> shuffled_order(std::size_t n, std::uint64_t seed) {
  std::vector<std::size_t> order(n);
  for (std::size_t i = 0; i < n; ++i) order[i] = i;
  std::uint64_t st = seed;
  for (std::size_t i = n; i > 1; --i) {
    const std::size_t j = static_cast<std::size_t>(splitmix(st) % i);
    std::swap(order[i - 1], order[j]);
  }
  return order;
}

/// A download on a detached thread. Results of jobs that are no longer
/// current are simply dropped; nobody waits for a job.
struct WallpaperController::Job {
  std::mutex mu;
  bool done = false;
  FetchResult result;
};

WallpaperController::WallpaperController(const IWallpaperBackend &backend,
                                         vfs::IVfsBackend &vfs,
                                         std::shared_ptr<IUrlFetcher> fetcher,
                                         std::string cache_dir)
    : m_Backend(backend), m_Vfs(vfs), m_Fetcher(std::move(fetcher)),
      m_CacheDir(std::move(cache_dir)) {}

WallpaperController::~WallpaperController() = default; // workers own their state

bool WallpaperController::configure(WallpaperSourceConfig cfg, std::uint64_t seed) {
  std::lock_guard lk(m_Mu);
  if (cfg == m_Wanted) return false; // same source: keep the carousel / cache going
  m_Wanted = cfg;
  m_Queued.emplace(std::move(cfg), seed);
  return true;
}

void WallpaperController::request_next() {
  std::lock_guard lk(m_Mu);
  m_NextRequested = true;
}

WallpaperMode WallpaperController::mode() const {
  std::lock_guard lk(m_Mu);
  return m_Wanted.mode;
}

std::string WallpaperController::status() const {
  std::lock_guard lk(m_Mu);
  return m_Status;
}

std::vector<std::string> WallpaperController::carousel() const {
  std::lock_guard lk(m_Mu);
  return m_Carousel;
}

bool WallpaperController::download_pending() const {
  std::lock_guard lk(m_Mu);
  return m_Download != nullptr;
}

void WallpaperController::apply_config(WallpaperSourceConfig cfg, std::uint64_t seed,
                                       Clock::time_point now) {
  // A download for the previous address may still run; keep it only if the
  // address is unchanged, otherwise forget it (its thread finishes alone).
  const bool same_url = cfg.mode == WallpaperMode::Url && m_Cfg.mode == WallpaperMode::Url &&
                        cfg.url == m_Cfg.url;
  m_Cfg = std::move(cfg);
  m_Pending = true;
  m_Status.clear();
  m_Carousel.clear();
  m_Order.clear();
  m_Pos = 0;
  m_Seed = seed;
  if (!same_url) m_Download.reset();
  if (m_Cfg.mode == WallpaperMode::Carousel) {
    std::vector<std::string> seen;
    auto add = [&](const std::string &uri) {
      if (std::find(seen.begin(), seen.end(), uri) == seen.end()) {
        seen.push_back(uri);
        m_Carousel.push_back(uri);
      }
    };
    for (const auto &f : m_Cfg.carousel_files) {
      if (const auto e = m_Backend.resolve(f)) add(e->uri);
    }
    if (!m_Cfg.carousel_dir.empty()) {
      const auto dir_backend = create_vfs_wallpaper_backend(m_Vfs, {m_Cfg.carousel_dir});
      for (const auto &e : dir_backend->list()) add(e.uri);
    }
    m_Order.resize(m_Carousel.size());
    for (std::size_t i = 0; i < m_Order.size(); ++i) m_Order[i] = i;
    if (m_Cfg.shuffle) m_Order = shuffled_order(m_Carousel.size(), seed);
    m_NextSwitch = now; // first image right away
    if (m_Carousel.empty()) m_Status = "Carousel: no images found";
  }
  if (m_Cfg.mode == WallpaperMode::Url) {
    m_NextDownload = now;
    if (!is_allowed_wallpaper_url(m_Cfg.url)) {
      m_Status = m_Cfg.url.empty() ? "Wallpaper address is empty"
                                   : "Wallpaper address must start with http:// or https://";
    } else if (!m_Fetcher) {
      m_Status = "Downloading wallpapers is not available on this system";
    }
  }
}

std::optional<std::string> WallpaperController::cached_url_image() const {
  const std::string path = wallpaper_cache_path(m_CacheDir, m_Cfg.url);
  if (!m_Vfs.exists(path)) return std::nullopt;
  if (const auto e = m_Backend.resolve(path)) return e->uri;
  return std::nullopt;
}

void WallpaperController::start_download(Clock::time_point now) {
  m_NextDownload = m_Cfg.url_refresh.count() > 0 ? now + m_Cfg.url_refresh
                                                 : Clock::time_point::max();
  auto job = std::make_shared<Job>();
  m_Download = job;
  std::thread([job, fetcher = m_Fetcher, url = m_Cfg.url] {
    FetchResult r = fetcher->fetch(url, kMaxDownloadBytes);
    std::lock_guard lk(job->mu);
    job->result = std::move(r);
    job->done = true;
  }).detach();
  m_Status = "Downloading wallpaper...";
}

std::optional<std::string> WallpaperController::finish_download(FetchResult result) {
  const std::string path = wallpaper_cache_path(m_CacheDir, m_Cfg.url);
  if (result.bytes && !result.bytes->empty()) {
    const std::string tmp = path + ".part";
    (void)m_Vfs.mkdir_p(m_CacheDir);
    if (m_Vfs.write_bytes(tmp, *result.bytes)) {
      // Validate before replacing a good cached image with a bad download.
      if (m_Backend.resolve(tmp) && m_Vfs.rename(tmp, path)) {
        if (const auto e = m_Backend.resolve(path)) {
          m_Status = "Wallpaper downloaded";
          return e->uri;
        }
      }
      (void)m_Vfs.remove_file(tmp);
      m_Status = "The address did not return an image";
    } else {
      m_Status = "Could not save the downloaded wallpaper";
    }
  } else {
    m_Status = "Download failed" + (result.error.empty() ? "" : ": " + result.error);
  }
  return std::nullopt; // keep showing the cached copy, if any
}

std::optional<std::string> WallpaperController::tick(Clock::time_point now) {
  std::lock_guard lk(m_Mu);
  if (m_Queued) {
    auto [cfg, seed] = std::move(*m_Queued);
    m_Queued.reset();
    apply_config(std::move(cfg), seed, now);
  }
  if (m_NextRequested) {
    m_NextRequested = false;
    if (m_Cfg.mode == WallpaperMode::Carousel) m_NextSwitch = now;
  }
  switch (m_Cfg.mode) {
  case WallpaperMode::Manual:
    m_Pending = false;
    return std::nullopt;

  case WallpaperMode::File: {
    if (!m_Pending) return std::nullopt;
    m_Pending = false;
    if (const auto e = m_Backend.resolve(m_Cfg.file)) {
      m_Status = "Wallpaper: " + e->display_name;
      return e->uri;
    }
    m_Status = m_Cfg.file.empty() ? "No wallpaper file chosen"
                                  : "Not an image: " + file_name(m_Cfg.file);
    return std::nullopt;
  }

  case WallpaperMode::Carousel: {
    if (m_Carousel.empty() || now < m_NextSwitch) return std::nullopt;
    m_Pending = false;
    if (m_Pos >= m_Order.size()) {
      m_Pos = 0;
      if (m_Cfg.shuffle && m_Order.size() > 1) {
        // New round, new order; never repeat the image just shown.
        const std::size_t last = m_Order.back();
        m_Order = shuffled_order(m_Order.size(), ++m_Seed);
        if (m_Order.front() == last) std::swap(m_Order.front(), m_Order.back());
      }
    }
    const std::string &uri = m_Carousel[m_Order[m_Pos]];
    ++m_Pos;
    m_NextSwitch = now + m_Cfg.interval;
    m_Status = "Carousel " + std::to_string(m_Pos) + "/" + std::to_string(m_Order.size()) +
               ": " + file_name(uri);
    return uri;
  }

  case WallpaperMode::Url: {
    std::optional<std::string> out;
    if (m_Pending) {
      m_Pending = false;
      out = cached_url_image(); // show the last download right away
    }
    if (m_Download) {
      std::optional<FetchResult> res;
      {
        std::lock_guard jl(m_Download->mu);
        if (m_Download->done) res = std::move(m_Download->result);
      }
      if (res) {
        m_Download.reset();
        if (auto fresh = finish_download(std::move(*res))) out = std::move(fresh);
      }
      return out;
    }
    if (m_Fetcher && is_allowed_wallpaper_url(m_Cfg.url) && now >= m_NextDownload) {
      start_download(now);
    }
    return out;
  }
  }
  return std::nullopt;
}

} // namespace giraffa::wm
