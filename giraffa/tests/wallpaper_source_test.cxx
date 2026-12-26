// Wallpaper sources: one file, a carousel of files, an image from a web
// address (downloads faked; the real libcurl fetcher is smoke-tested by hand).

#include <giraffa/config/session_config.hxx>
#include <giraffa/vfs/vfs_backend.hxx>
#include <giraffa/wm/wallpaper_backend.hxx>
#include <giraffa/wm/wallpaper_source.hxx>

#include <algorithm>
#include <iostream>
#include <condition_variable>
#include <mutex>
#include <set>
#include <string>
#include <thread>

namespace {

using namespace giraffa;
using Clock = wm::WallpaperController::Clock;
using namespace std::chrono_literals;

int g_failures = 0;
void require(bool cond, const char *expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}
#define CHECK(expr) require((expr), #expr, __LINE__)

std::vector<std::uint8_t> bytes(std::string_view s) { return {s.begin(), s.end()}; }
const std::string kSvg = R"(<svg xmlns="http://www.w3.org/2000/svg" width="4" height="4"/>)";

struct FakeFetcher final : wm::IUrlFetcher {
  std::mutex mu;
  std::vector<std::string> urls;
  wm::FetchResult next;
  wm::FetchResult fetch(std::string_view url, std::size_t max_bytes) override {
    std::lock_guard lk(mu);
    urls.emplace_back(url);
    (void)max_bytes;
    return next;
  }
  std::size_t calls() {
    std::lock_guard lk(mu);
    return urls.size();
  }
};

/// tick() until a download finishes (they run on a worker thread).
std::optional<std::string> tick_until_done(wm::WallpaperController &c, Clock::time_point t) {
  std::optional<std::string> out = c.tick(t);
  for (int i = 0; i < 200 && c.download_pending(); ++i) {
    std::this_thread::sleep_for(5ms);
    if (auto r = c.tick(t)) out = r;
  }
  return out;
}

void test_config_and_helpers() {
  std::cout << "1) Config, URL checks, cache names, shuffle...\n";
  config::ConfigDocument d;
  (void)d.parse("[wallpaper]\nmode = \"carousel\"\ncarousel_dir = \"/wp\"\ninterval_min = 0\n"
                "shuffle = true\nurl_refresh_hours = 999\n");
  const auto cfg = config::SessionConfig::from_document(d);
  CHECK(cfg.wallpaper_mode == "carousel" && cfg.wallpaper_interval_min == 1); // clamped
  CHECK(cfg.wallpaper_url_refresh_hours == 168);
  const auto src = wm::wallpaper_source_from(cfg);
  CHECK(src.mode == wm::WallpaperMode::Carousel && src.shuffle && src.interval == 1min);
  config::ConfigDocument bad;
  (void)bad.parse("[wallpaper]\nmode = \"rocket\"\n");
  CHECK(config::SessionConfig::from_document(bad).wallpaper_mode == "manual");

  CHECK(wm::is_allowed_wallpaper_url("https://example.org/a.jpg"));
  CHECK(wm::is_allowed_wallpaper_url("http://10.0.0.2:8080/x"));
  CHECK(!wm::is_allowed_wallpaper_url("file:///etc/passwd"));
  CHECK(!wm::is_allowed_wallpaper_url("ftp://x/y") && !wm::is_allowed_wallpaper_url("https://"));
  CHECK(!wm::is_allowed_wallpaper_url("https:///path") &&
        !wm::is_allowed_wallpaper_url("https://a b/c"));
  const auto p1 = wm::wallpaper_cache_path("/c", "https://a/1");
  CHECK(p1.starts_with("/c/url-") && p1 != wm::wallpaper_cache_path("/c", "https://a/2"));
  CHECK(p1 == wm::wallpaper_cache_path("/c/", "https://a/1"));

  const auto o = wm::shuffled_order(10, 42);
  CHECK(std::set<std::size_t>(o.begin(), o.end()).size() == 10);
  CHECK(o == wm::shuffled_order(10, 42) && o != wm::shuffled_order(10, 43));
  std::cout << "   [PASS]\n";
}

void test_file_and_carousel() {
  std::cout << "2) One file, then a carousel of files...\n";
  auto fs = vfs::create_in_memory_vfs();
  (void)fs->mkdir_p("/wp");
  for (const char *n : {"/wp/a.svg", "/wp/b.svg", "/wp/c.svg"}) (void)fs->write_bytes(n, bytes(kSvg));
  (void)fs->write_bytes("/wp/notes.txt", bytes("not an image"));
  (void)fs->write_bytes("/one.svg", bytes(kSvg));
  auto backend = wm::create_vfs_wallpaper_backend(*fs, {});
  wm::WallpaperController c(*backend, *fs, nullptr, "/cache");
  const auto t0 = Clock::now();

  // Manual: never touches the wallpaper.
  CHECK(!c.tick(t0));

  wm::WallpaperSourceConfig file;
  file.mode = wm::WallpaperMode::File;
  file.file = "/one.svg";
  (void)c.configure(file);
  const auto f = c.tick(t0);
  CHECK(f && *f == "file:///one.svg");
  CHECK(!c.tick(t0 + 1h)); // applied once
  CHECK(!c.configure(file)); // unchanged: not re-applied
  file.file = "/wp/notes.txt";
  CHECK(c.configure(file));
  CHECK(!c.tick(t0) && c.status().find("Not an image") != std::string::npos);

  wm::WallpaperSourceConfig car;
  car.mode = wm::WallpaperMode::Carousel;
  car.carousel_dir = "/wp";
  car.carousel_files = {"/one.svg", "/wp/a.svg", "/missing.svg"}; // explicit first, no dupes
  car.interval = 10min;
  (void)c.configure(car);
  std::vector<std::string> seen;
  auto t = t0;
  if (auto w = c.tick(t)) seen.push_back(*w); // applies the queued config
  CHECK(c.carousel().size() == 4); // one, a, b, c (txt and missing skipped)
  CHECK(!c.tick(t + 9min)); // not yet
  for (int i = 0; i < 4; ++i) {
    t += 10min;
    if (auto w = c.tick(t)) seen.push_back(*w);
  }
  CHECK(seen.size() == 5);
  CHECK(seen[0] == "file:///one.svg" && seen[1] == "file:///wp/a.svg");
  CHECK(seen[4] == seen[0]); // wraps around
  CHECK(c.status().find("Carousel 1/4") != std::string::npos);
  CHECK(!c.configure(car));        // same source: keeps going, no restart
  CHECK(!c.tick(t + 1min));
  c.request_next();                // panel button
  const auto nx = c.tick(t + 1min);
  CHECK(nx && *nx == "file:///wp/a.svg");

  // Shuffle: every image once per round, no immediate repeat across rounds.
  car.shuffle = true;
  (void)c.configure(car, 7);
  std::vector<std::string> shuffled;
  t = t0;
  for (int i = 0; i < 12; ++i, t += 10min) {
    if (auto w = c.tick(t)) shuffled.push_back(*w);
  }
  CHECK(shuffled.size() == 12);
  for (int r = 0; r < 3; ++r) {
    std::set<std::string> round(shuffled.begin() + r * 4, shuffled.begin() + r * 4 + 4);
    CHECK(round.size() == 4);
  }
  for (std::size_t i = 1; i < shuffled.size(); ++i) CHECK(shuffled[i] != shuffled[i - 1]);

  car.carousel_dir = "/nowhere";
  car.carousel_files.clear();
  (void)c.configure(car);
  CHECK(!c.tick(t0) && c.status() == "Carousel: no images found");
  std::cout << "   [PASS]\n";
}

void test_url() {
  std::cout << "3) Image from a web address: download, cache, refresh, errors...\n";
  auto fs = vfs::create_in_memory_vfs();
  auto backend = wm::create_vfs_wallpaper_backend(*fs, {});
  auto fetcher = std::make_shared<FakeFetcher>();
  fetcher->next.bytes = bytes(kSvg);
  wm::WallpaperController c(*backend, *fs, fetcher, "/cache");
  const auto t0 = Clock::now();

  wm::WallpaperSourceConfig u;
  u.mode = wm::WallpaperMode::Url;
  u.url = "https://example.org/pic.svg";
  u.url_refresh = 2h;
  (void)c.configure(u);
  const auto got = tick_until_done(c, t0);
  const std::string cached = "file://" + wm::wallpaper_cache_path("/cache", u.url);
  CHECK(got && *got == cached);
  CHECK(fetcher->calls() == 1 && c.status() == "Wallpaper downloaded");
  CHECK(!tick_until_done(c, t0 + 1h) && fetcher->calls() == 1); // not due yet

  // Refresh returns garbage: the good cached image stays.
  fetcher->next.bytes = bytes("<html>error page</html>");
  CHECK(!tick_until_done(c, t0 + 2h + 1s));
  CHECK(fetcher->calls() == 2 && c.status() == "The address did not return an image");
  CHECK(fs->exists(wm::wallpaper_cache_path("/cache", u.url)));

  // Saving the same source again (e.g. a theme change) restarts nothing.
  CHECK(!c.configure(u));

  // Session restart while offline: the cached copy shows at once.
  fetcher->next = {};
  fetcher->next.error = "Could not resolve host";
  wm::WallpaperController restarted(*backend, *fs, fetcher, "/cache");
  CHECK(restarted.configure(u));
  const auto offline = tick_until_done(restarted, t0 + 3h);
  CHECK(offline && *offline == cached);
  CHECK(restarted.status() == "Download failed: Could not resolve host");

  // Bad address / no fetcher: nothing is downloaded.
  u.url = "file:///etc/passwd";
  (void)c.configure(u);
  const auto before = fetcher->calls();
  CHECK(!tick_until_done(c, t0) && fetcher->calls() == before);
  CHECK(c.status().find("http://") != std::string::npos);
  wm::WallpaperController none(*backend, *fs, nullptr, "/cache");
  u.url = "https://example.org/x.png";
  (void)none.configure(u);
  CHECK(!none.tick(t0) && none.status().find("not available") != std::string::npos);
  std::cout << "   [PASS]\n";
}

struct BlockingFetcher final : wm::IUrlFetcher {
  std::mutex mu;
  std::condition_variable cv;
  bool release = false;
  wm::FetchResult fetch(std::string_view, std::size_t) override {
    std::unique_lock lk(mu);
    cv.wait(lk, [&] { return release; });
    wm::FetchResult r;
    r.bytes = bytes(kSvg);
    return r;
  }
};

void test_never_blocks() {
  std::cout << "4) A hanging download never blocks the session...\n";
  auto fs = vfs::create_in_memory_vfs();
  (void)fs->write_bytes("/one.svg", bytes(kSvg));
  auto backend = wm::create_vfs_wallpaper_backend(*fs, {});
  auto fetcher = std::make_shared<BlockingFetcher>();
  const auto t0 = Clock::now();
  {
    wm::WallpaperController c(*backend, *fs, fetcher, "/cache");
    wm::WallpaperSourceConfig u;
    u.mode = wm::WallpaperMode::Url;
    u.url = "https://slow.example/a.svg";
    (void)c.configure(u);
    (void)c.tick(t0);
    CHECK(c.download_pending());
    const auto start = Clock::now();
    // Another address, then a file, while the first download still hangs.
    u.url = "https://slow.example/b.svg";
    CHECK(c.configure(u));
    (void)c.tick(t0);
    wm::WallpaperSourceConfig f;
    f.mode = wm::WallpaperMode::File;
    f.file = "/one.svg";
    CHECK(c.configure(f));
    const auto got = c.tick(t0);
    CHECK(got && *got == "file:///one.svg");
    CHECK(Clock::now() - start < 500ms);
  } // destroyed with downloads still hanging: must not wait either
  {
    std::lock_guard lk(fetcher->mu);
    fetcher->release = true;
  }
  fetcher->cv.notify_all();
  std::this_thread::sleep_for(50ms); // let the workers finish before the fakes go
  std::cout << "   [PASS]\n";
}

} // namespace

int main() {
  test_config_and_helpers();
  test_file_and_carousel();
  test_url();
  test_never_blocks();
  if (g_failures != 0) return 1;
  std::cout << "[wallpaper_source_test] All checks passed!\n";
  return 0;
}
