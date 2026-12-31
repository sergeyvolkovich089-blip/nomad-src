// IUrlFetcher for Linux: libcurl, loaded at run time so the build needs no
// curl headers and a system without libcurl simply has no URL wallpapers.
// Other platforms (the custom OS) provide their own create_platform_url_fetcher.

#include <giraffa/wm/wallpaper_source.hxx>

#if defined(__linux__)
#include <dlfcn.h>
#endif

#include <mutex>

namespace giraffa::wm {

#if defined(__linux__)
namespace {

// The few libcurl entry points and option numbers used here. These values
// are part of libcurl's stable ABI (curl/curl.h: CURLOPTTYPE_* + n).
using CURL = void;
using CurlCode = int;
constexpr int kOptWriteData = 10001;
constexpr int kOptUrl = 10002;
constexpr int kOptTimeout = 13;
constexpr int kOptUserAgent = 10018;
constexpr int kOptFailOnError = 45;
constexpr int kOptFollowLocation = 52;
constexpr int kOptMaxRedirs = 68;
constexpr int kOptConnectTimeout = 78;
constexpr int kOptNoSignal = 99;
constexpr int kOptWriteFunction = 20011;
constexpr int kOptMaxFileSizeLarge = 30117;
constexpr int kOptProtocols = 181;
constexpr int kOptRedirProtocols = 182;
constexpr int kOptProtocolsStr = 10318;
constexpr int kOptRedirProtocolsStr = 10319;
constexpr long kProtoHttpHttps = (1L << 0) | (1L << 1); // CURLPROTO_HTTP | CURLPROTO_HTTPS
constexpr long kGlobalDefault = 3;
constexpr int kErrWriteError = 23;

struct CurlApi {
  void *lib = nullptr;
  CurlCode (*global_init)(long) = nullptr;
  CURL *(*easy_init)() = nullptr;
  CurlCode (*easy_setopt)(CURL *, int, ...) = nullptr;
  CurlCode (*easy_perform)(CURL *) = nullptr;
  void (*easy_cleanup)(CURL *) = nullptr;
  const char *(*easy_strerror)(CurlCode) = nullptr;

  bool load() {
    for (const char *name : {"libcurl.so.4", "libcurl.so"}) {
      lib = dlopen(name, RTLD_NOW | RTLD_LOCAL);
      if (lib != nullptr) break;
    }
    if (lib == nullptr) return false;
    global_init = reinterpret_cast<decltype(global_init)>(dlsym(lib, "curl_global_init"));
    easy_init = reinterpret_cast<decltype(easy_init)>(dlsym(lib, "curl_easy_init"));
    easy_setopt = reinterpret_cast<decltype(easy_setopt)>(dlsym(lib, "curl_easy_setopt"));
    easy_perform = reinterpret_cast<decltype(easy_perform)>(dlsym(lib, "curl_easy_perform"));
    easy_cleanup = reinterpret_cast<decltype(easy_cleanup)>(dlsym(lib, "curl_easy_cleanup"));
    easy_strerror = reinterpret_cast<decltype(easy_strerror)>(dlsym(lib, "curl_easy_strerror"));
    return global_init && easy_init && easy_setopt && easy_perform && easy_cleanup &&
           easy_strerror && global_init(kGlobalDefault) == 0;
  }
};

struct Sink {
  std::vector<std::uint8_t> data;
  std::size_t max_bytes = 0;
  bool too_big = false;
};

extern "C" std::size_t giraffa_curl_write(char *ptr, std::size_t size, std::size_t n,
                                          void *user) {
  auto *sink = static_cast<Sink *>(user);
  const std::size_t len = size * n;
  if (sink->data.size() + len > sink->max_bytes) {
    sink->too_big = true;
    return 0; // abort the transfer
  }
  sink->data.insert(sink->data.end(), reinterpret_cast<std::uint8_t *>(ptr),
                    reinterpret_cast<std::uint8_t *>(ptr) + len);
  return len;
}

class CurlFetcher final : public IUrlFetcher {
public:
  explicit CurlFetcher(CurlApi api) : m_Api(api) {}

  FetchResult fetch(std::string_view url, std::size_t max_bytes) override {
    FetchResult out;
    if (!is_allowed_wallpaper_url(url)) {
      out.error = "not an http(s) address";
      return out;
    }
    CURL *h = m_Api.easy_init();
    if (h == nullptr) {
      out.error = "libcurl init failed";
      return out;
    }
    const std::string u(url);
    Sink sink;
    sink.max_bytes = max_bytes;
    m_Api.easy_setopt(h, kOptUrl, u.c_str());
    const bool proto_ok =
        (m_Api.easy_setopt(h, kOptProtocolsStr, "http,https") == 0 &&
         m_Api.easy_setopt(h, kOptRedirProtocolsStr, "http,https") == 0) ||
        (m_Api.easy_setopt(h, kOptProtocols, kProtoHttpHttps) == 0 &&
         m_Api.easy_setopt(h, kOptRedirProtocols, kProtoHttpHttps) == 0);
    if (!proto_ok) {
      m_Api.easy_cleanup(h);
      out.error = "libcurl refused protocol restrictions";
      return out;
    }
    m_Api.easy_setopt(h, kOptFollowLocation, 1L);
    m_Api.easy_setopt(h, kOptMaxRedirs, 5L);
    m_Api.easy_setopt(h, kOptConnectTimeout, 15L);
    m_Api.easy_setopt(h, kOptTimeout, 60L);
    m_Api.easy_setopt(h, kOptNoSignal, 1L);
    m_Api.easy_setopt(h, kOptFailOnError, 1L);
    m_Api.easy_setopt(h, kOptUserAgent, "GiraffaDesktop-Wallpaper/1");
    m_Api.easy_setopt(h, kOptMaxFileSizeLarge, static_cast<long long>(max_bytes));
    m_Api.easy_setopt(h, kOptWriteFunction, &giraffa_curl_write);
    m_Api.easy_setopt(h, kOptWriteData, &sink);
    const CurlCode rc = m_Api.easy_perform(h);
    m_Api.easy_cleanup(h);
    if (rc == 0) {
      out.bytes = std::move(sink.data);
    } else if (sink.too_big || rc == kErrWriteError) {
      out.error = "image is larger than " + std::to_string(max_bytes / (1024 * 1024)) + " MiB";
    } else {
      out.error = m_Api.easy_strerror(rc);
    }
    return out;
  }

private:
  CurlApi m_Api;
};

} // namespace

std::unique_ptr<IUrlFetcher> create_platform_url_fetcher() {
  static std::once_flag once;
  static CurlApi api;
  static bool ok = false;
  std::call_once(once, [] { ok = api.load(); });
  if (!ok) return nullptr;
  return std::make_unique<CurlFetcher>(api);
}

#else

std::unique_ptr<IUrlFetcher> create_platform_url_fetcher() { return nullptr; }

#endif

} // namespace giraffa::wm
