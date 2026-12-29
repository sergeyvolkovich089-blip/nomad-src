#include <foundation/http.hxx>

#include <foundation/files.hxx>

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <filesystem>
#include <mutex>

namespace foundation::http {

namespace {

/// Lines and all headers of an answer.
constexpr std::size_t kHeadLimit = 64 * 1024;

std::mutex g_OpenerMutex;
Opener g_Opener;

bool same_name(std::string_view a, std::string_view b) {
  const auto low = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; };
  return a.size() == b.size() &&
         std::equal(a.begin(), a.end(), b.begin(), [&](char x, char y) { return low(x) == low(y); });
}

std::string_view trimmed(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
  return s;
}

/// Takes the body as it comes. False: stop with `error`.
struct Sink {
  std::function<bool(std::span<const std::uint8_t>)> take;
  Error error;
};

class Exchange {
public:
  Exchange(const Request &request, const Url &url, std::unique_ptr<Connection> connection)
      : m_Request(request), m_Url(url), m_Connection(std::move(connection)) {}

  Result<Response> run(Sink &sink, const std::function<bool(const Response &)> &wants_body) {
    if (auto sent = m_Connection->send(head()); !sent) return sent.error();
    if (!m_Request.body.empty()) {
      if (auto sent = m_Connection->send(m_Request.body); !sent) return sent.error();
    }
    Response out;
    out.url = m_Url.text();
    do { // "100 Continue" and its like come before the answer
      out.headers.clear();
      if (auto read = read_head(out); !read) return read.error();
    } while (out.status < 200);
    const bool none = m_Request.method == "HEAD" || out.status == 204 || out.status == 304;
    if (none || !wants_body(out)) return out;
    if (auto read = read_body(out, sink); !read) return read.error();
    return out;
  }

private:
  Data head() const {
    std::string text = m_Request.method + " " + (m_Url.path.empty() ? "/" : m_Url.path) +
                       (m_Url.query.empty() ? "" : "?" + m_Url.query) + " HTTP/1.1\r\nHost: " + m_Url.host +
                       (m_Url.port != 0 ? ":" + std::to_string(m_Url.port) : "") +
                       "\r\nConnection: close\r\nAccept-Encoding: identity\r\n";
    bool agent = false;
    for (const auto &[name, value] : m_Request.headers) {
      text += name + ": " + value + "\r\n";
      agent = agent || same_name(name, "User-Agent");
    }
    if (!agent) text += "User-Agent: Nomad\r\n";
    if (!m_Request.body.empty()) text += "Content-Length: " + std::to_string(m_Request.body.size()) + "\r\n";
    text += "\r\n";
    return {text.begin(), text.end()};
  }

  /// More bytes into the buffer. False with no error: the other side is done.
  Result<bool> more() {
    if (m_Request.cancel && m_Request.cancel->cancelled()) {
      return Error{Error::Kind::Cancelled, "stopped", m_Url.text()};
    }
    if (m_From > 0) {
      m_Buffer.erase(m_Buffer.begin(), m_Buffer.begin() + static_cast<std::ptrdiff_t>(m_From));
      m_From = 0;
    }
    const std::size_t had = m_Buffer.size();
    m_Buffer.resize(had + 16384);
    auto got = m_Connection->receive(std::span(m_Buffer).subspan(had));
    m_Buffer.resize(had + (got ? *got : 0));
    if (!got) return got.error();
    return *got > 0;
  }

  Error broken(const char *why) const { return {Error::Kind::BadData, why, m_Url.text()}; }

  Result<std::string> line() {
    for (std::size_t looked = m_From;;) {
      const auto end = std::find(m_Buffer.begin() + static_cast<std::ptrdiff_t>(looked), m_Buffer.end(), '\n');
      if (end != m_Buffer.end()) {
        const auto first = m_Buffer.begin() + static_cast<std::ptrdiff_t>(m_From);
        std::string out(first, end);
        m_From = static_cast<std::size_t>(end - m_Buffer.begin()) + 1;
        if (out.ends_with('\r')) out.pop_back();
        return out;
      }
      const std::size_t kept = m_Buffer.size() - m_From;
      if (kept > kHeadLimit) return broken("a line of the answer is too long");
      const auto got = more();
      if (!got) return got.error();
      if (!*got) return broken("the answer ends too early");
      looked = m_From + kept;
    }
  }

  Result<void> read_head(Response &out) {
    const auto status = line();
    if (!status) return status.error();
    // "HTTP/1.1 200 OK"
    const auto space = status->find(' ');
    if (!status->starts_with("HTTP/1.") || space == std::string::npos ||
        std::from_chars(status->data() + space + 1, status->data() + status->size(), out.status).ec != std::errc{} ||
        out.status < 100 || out.status > 999) {
      return broken("this is not an HTTP answer");
    }
    std::size_t total = 0;
    for (;;) {
      const auto row = line();
      if (!row) return row.error();
      if (row->empty()) return {};
      total += row->size();
      const auto colon = row->find(':');
      if (total > kHeadLimit) return broken("the answer's headers are too long");
      if (colon == std::string::npos || colon == 0) return broken("a header without a name");
      out.headers.emplace_back(row->substr(0, colon), trimmed(std::string_view(*row).substr(colon + 1)));
    }
  }

  Result<void> pass(std::uint64_t count, bool to_end, Sink &sink, std::uint64_t total) {
    while (to_end || count > 0) {
      if (m_From == m_Buffer.size()) {
        const auto got = more();
        if (!got) return got.error();
        if (!*got) {
          if (to_end) return {};
          return broken("the answer ends too early");
        }
      }
      std::size_t n = m_Buffer.size() - m_From;
      if (!to_end) n = static_cast<std::size_t>(std::min<std::uint64_t>(n, count));
      m_Done += n;
      if (m_Done > m_Request.limit) return Error{Error::Kind::TooLarge, "the answer is too large", m_Url.text()};
      if (!sink.take(std::span(m_Buffer).subspan(m_From, n))) return sink.error;
      m_From += n;
      if (!to_end) count -= n;
      if (m_Request.progress) m_Request.progress(m_Done, total);
    }
    return {};
  }

  Result<void> read_body(const Response &out, Sink &sink) {
    if (const std::string coding = out.header("Transfer-Encoding"); !coding.empty()) {
      if (!same_name(coding, "chunked")) return broken("an unknown transfer encoding");
      for (;;) {
        const auto size = line();
        if (!size) return size.error();
        std::uint64_t n = 0;
        const auto r = std::from_chars(size->data(), size->data() + size->size(), n, 16);
        if (r.ec != std::errc{} || (r.ptr != size->data() + size->size() && *r.ptr != ';' && *r.ptr != ' ')) {
          return broken("a chunk without a size");
        }
        if (n == 0) return {}; // trailers go with the connection
        if (auto done = pass(n, false, sink, 0); !done) return done;
        const auto end = line();
        if (!end) return end.error();
        if (!end->empty()) return broken("a chunk longer than it says");
      }
    }
    if (const std::string length = out.header("Content-Length"); !length.empty()) {
      std::uint64_t n = 0;
      const auto r = std::from_chars(length.data(), length.data() + length.size(), n);
      if (r.ec != std::errc{} || r.ptr != length.data() + length.size()) return broken("a wrong length");
      if (n > m_Request.limit) return Error{Error::Kind::TooLarge, "the answer is too large", m_Url.text()};
      return pass(n, false, sink, n);
    }
    return pass(0, true, sink, 0);
  }

  const Request &m_Request;
  const Url &m_Url;
  std::unique_ptr<Connection> m_Connection;
  Data m_Buffer;
  std::size_t m_From = 0;
  std::uint64_t m_Done = 0;
};

bool clean(std::string_view s) {
  return std::none_of(s.begin(), s.end(), [](char c) { return c == '\r' || c == '\n' || c == '\0'; });
}

Result<Response> exchange(const Request &request, Sink &sink,
                          const std::function<bool(const Response &)> &wants_body) {
  auto url = Url::parse(request.url);
  if (!url) return url.error();
  bool good = !request.method.empty() && request.method.find(' ') == std::string::npos && clean(request.method);
  for (const auto &[name, value] : request.headers) {
    good = good && !name.empty() && name.find(':') == std::string::npos && clean(name) && clean(value);
  }
  if (!good) return Error{Error::Kind::BadData, "a header or a method that cannot be sent", request.url};

  Opener opener;
  {
    std::lock_guard lock(g_OpenerMutex);
    opener = g_Opener;
  }
  for (int left = request.redirects;; --left) {
    if (url->scheme != "http") {
      return Error{Error::Kind::Unsupported,
                   url->scheme == "https" ? "https is not supported yet" : "not an http address", url->text()};
    }
    auto connection = opener ? opener(url->host, url->port_or_default(), request.timeout, request.cancel)
                             : Connection::open(url->host, url->port_or_default(), request.timeout, request.cancel);
    if (!connection) return connection.error();
    const auto moved = [](const Response &r) {
      return (r.status == 301 || r.status == 302 || r.status == 303 || r.status == 307 || r.status == 308) &&
             !r.header("Location").empty();
    };
    const bool follow = request.redirects > 0 && (request.method == "GET" || request.method == "HEAD");
    auto answer = Exchange(request, *url, std::move(*connection)).run(sink, [&](const Response &r) {
      return !(follow && moved(r)) && wants_body(r);
    });
    if (!answer || !follow || !moved(*answer)) return answer;
    if (left <= 0) return Error{Error::Kind::BadData, "sent from address to address", request.url};
    auto next = url->resolve(answer->header("Location"));
    if (!next) return next.error();
    next->fragment.clear();
    url = std::move(next);
  }
}

} // namespace

std::string Response::header(std::string_view name) const {
  for (const auto &[key, value] : headers) {
    if (same_name(key, name)) return value;
  }
  return {};
}

void set_opener(Opener opener) {
  std::lock_guard lock(g_OpenerMutex);
  g_Opener = std::move(opener);
}

Result<Response> send(const Request &request) {
  Data body;
  Sink sink{[&](std::span<const std::uint8_t> bytes) {
              body.insert(body.end(), bytes.begin(), bytes.end());
              return true;
            },
            {}};
  auto answer = exchange(request, sink, [](const Response &) { return true; });
  if (answer) answer->body = std::move(body);
  return answer;
}

Result<std::uint64_t> download(const Request &request, const std::string &path) {
  if (const auto slash = path.rfind('/'); slash != std::string::npos && slash > 0) {
    if (auto made = files::make_folder(path.substr(0, slash)); !made) return made.error();
  }
  const std::string part = path + ".part";
  std::FILE *file = std::fopen(part.c_str(), "wb");
  if (file == nullptr) return Error{Error::Kind::Denied, "the file cannot be written", path};
  std::uint64_t written = 0;
  Sink sink{[&](std::span<const std::uint8_t> bytes) {
              written += bytes.size();
              return std::fwrite(bytes.data(), 1, bytes.size(), file) == bytes.size();
            },
            {Error::Kind::Io, "the file cannot be written", path}};
  auto answer = exchange(request, sink, [](const Response &r) { return r.good(); });
  const bool closed = std::fclose(file) == 0;
  std::error_code ec;
  std::optional<Error> error;
  if (!answer) error = answer.error();
  else if (!answer->good()) {
    error = Error{answer->status == 404 ? Error::Kind::NotFound : Error::Kind::Refused,
                  "the server answered " + std::to_string(answer->status), answer->url};
  } else if (!closed) error = sink.error;
  if (!error) {
    std::filesystem::rename(part, path, ec);
    if (!ec) return written;
    error = Error{Error::Kind::Io, ec.message(), path};
  }
  std::filesystem::remove(part, ec);
  return *error;
}

} // namespace foundation::http
