#pragma once

#include <foundation/net.hxx>
#include <foundation/result.hxx>
#include <foundation/url.hxx>
#include <foundation/value.hxx>

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

/// HTTP/1.1 over TCP. There is no TLS here yet: an https address answers
/// Error::Unsupported, and what must not be changed on the way needs a
/// signature of its own (as packages have).
namespace foundation::http {

using Headers = std::vector<std::pair<std::string, std::string>>;

struct Request {
  std::string method = "GET";
  std::string url;
  Headers headers;
  Data body;
  std::chrono::milliseconds timeout = std::chrono::seconds(15); ///< of one wait, not of all
  std::uint64_t limit = 64U << 20; ///< of the answer's body
  int redirects = 5;
  std::shared_ptr<const CancelFlag> cancel;
  /// Bytes so far and in all (0: unknown), on the thread that works.
  std::function<void(std::uint64_t, std::uint64_t)> progress;
};

struct Response {
  int status = 0;
  std::string url; ///< after redirects
  Headers headers;
  Data body;

  [[nodiscard]] bool good() const noexcept { return status >= 200 && status < 300; }
  /// The first header of that name, whatever its letters' case; or "".
  [[nodiscard]] std::string header(std::string_view name) const;
  [[nodiscard]] std::string text() const { return {body.begin(), body.end()}; }
};

/// Waits for the whole answer. An answer such as 404 is a Response.
[[nodiscard]] Result<Response> send(const Request &request);

/// Writes the body to a file, which appears only when it is whole. An answer
/// that is not a good one is an error here. Gives the number of bytes.
[[nodiscard]] Result<std::uint64_t> download(const Request &request, const std::string &path);

/// What `send` and `download` talk through; tests give their own.
using Opener = std::function<Result<std::unique_ptr<Connection>>(
    const std::string &host, std::uint16_t port, std::chrono::milliseconds timeout,
    std::shared_ptr<const CancelFlag> cancel)>;
void set_opener(Opener opener); ///< an empty one: the network again

} // namespace foundation::http
