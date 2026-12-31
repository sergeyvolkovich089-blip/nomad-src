#include <foundation/url.hxx>

#include <algorithm>
#include <charconv>

namespace foundation {

namespace {

bool plain(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' ||
         c == '_' || c == '~';
}

int hex(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string lower(std::string_view s) {
  std::string out(s);
  for (char &c : out) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

bool scheme_name(std::string_view s) {
  if (s.empty() || !((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z'))) return false;
  return std::all_of(s.begin(), s.end(), [](char c) { return (plain(c) && c != '_' && c != '~') || c == '+'; });
}

/// RFC 3986, 5.2.4.
std::string without_dots(std::string_view path) {
  std::vector<std::string_view> kept;
  bool folder = false;
  std::size_t at = 0;
  const bool absolute = path.starts_with('/');
  while (at < path.size()) {
    if (path[at] == '/') ++at;
    const auto end = std::min(path.find('/', at), path.size());
    const auto part = path.substr(at, end - at);
    folder = part.empty() || part == "." || part == "..";
    if (part == "..") {
      if (!kept.empty()) kept.pop_back();
    } else if (part != "." && !(part.empty() && end == path.size())) {
      kept.push_back(part);
    }
    at = end;
  }
  std::string out;
  for (const auto part : kept) {
    if (!out.empty() || absolute) out += '/';
    out += part;
  }
  if (folder || out.empty()) out += '/';
  return out;
}

} // namespace

std::string percent_encode(std::string_view text, std::string_view keep) {
  constexpr std::string_view kHex = "0123456789ABCDEF";
  std::string out;
  for (const char c : text) {
    if (plain(c) || keep.find(c) != std::string_view::npos) {
      out += c;
    } else {
      const auto b = static_cast<unsigned char>(c);
      out += '%';
      out += kHex[b >> 4];
      out += kHex[b & 15];
    }
  }
  return out;
}

std::string percent_decode(std::string_view text) {
  std::string out;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '%' && i + 2 < text.size() && hex(text[i + 1]) >= 0 && hex(text[i + 2]) >= 0) {
      out += static_cast<char>(hex(text[i + 1]) << 4 | hex(text[i + 2]));
      i += 2;
    } else {
      out += text[i];
    }
  }
  return out;
}

Result<Url> Url::parse(std::string_view text) {
  const auto bad = [&](const char *why) { return Error{Error::Kind::BadData, why, std::string(text)}; };
  // A space or a line's end in an address would become part of a request.
  if (std::any_of(text.begin(), text.end(), [](char c) { return static_cast<unsigned char>(c) <= 0x20 || c == 0x7F; })) {
    return bad("an address has no spaces");
  }
  Url out;
  std::string_view rest = text;
  const auto colon = rest.find(':');
  if (colon == std::string_view::npos || !scheme_name(rest.substr(0, colon))) return bad("an address without a scheme");
  out.scheme = lower(rest.substr(0, colon));
  rest.remove_prefix(colon + 1);
  if (const auto hash = rest.find('#'); hash != std::string_view::npos) {
    out.fragment = std::string(rest.substr(hash + 1));
    rest = rest.substr(0, hash);
  }
  if (const auto mark = rest.find('?'); mark != std::string_view::npos) {
    out.query = std::string(rest.substr(mark + 1));
    rest = rest.substr(0, mark);
  }
  if (rest.starts_with("//")) {
    out.has_authority = true;
    rest.remove_prefix(2);
    const auto slash = std::min(rest.find('/'), rest.size());
    std::string_view authority = rest.substr(0, slash);
    rest.remove_prefix(slash);
    if (authority.find('@') != std::string_view::npos) return bad("an address with a name or a password in it");
    if (const auto port = authority.rfind(':');
        port != std::string_view::npos && authority.find(']', port) == std::string_view::npos) {
      const auto digits = authority.substr(port + 1);
      const auto *end = digits.data() + digits.size();
      if (!digits.empty()) {
        const auto r = std::from_chars(digits.data(), end, out.port);
        if (r.ec != std::errc{} || r.ptr != end || out.port == 0) return bad("not a port");
      }
      authority = authority.substr(0, port);
    }
    out.host = lower(authority);
    if (out.host.empty() && out.scheme != "file") return bad("an address without a host");
  }
  out.path = std::string(rest);
  return out;
}

Url Url::file(std::string_view path) {
  Url out;
  out.scheme = "file";
  out.has_authority = true;
  out.path = percent_encode(path, "/");
  return out;
}

std::string Url::text() const {
  std::string out = scheme + ":";
  if (has_authority) out += "//" + host;
  if (port != 0) out += ":" + std::to_string(port);
  out += path;
  if (!query.empty()) out += "?" + query;
  if (!fragment.empty()) out += "#" + fragment;
  return out;
}

std::uint16_t Url::port_or_default() const {
  if (port != 0) return port;
  return scheme == "http" ? 80 : scheme == "https" ? 443 : 0;
}

Result<Url> Url::resolve(std::string_view reference) const {
  const auto colon = reference.find(':');
  if (colon != std::string_view::npos && scheme_name(reference.substr(0, colon)) &&
      reference.find_first_of("/?#") > colon) {
    return parse(reference);
  }
  if (reference.starts_with("//")) return parse(scheme + ":" + std::string(reference));
  // Everything the reference does not say is as here. Any host will do to take
  // the reference apart.
  const auto out = parse("x://h" + std::string(reference.starts_with('/') ? "" : "/") + std::string(reference));
  if (!out) return Error{Error::Kind::BadData, out.error().message, std::string(reference)};
  Url made = *this;
  made.fragment = out->fragment;
  const auto path_end = std::min(reference.find_first_of("?#"), reference.size());
  if (path_end == 0) {
    if (reference.starts_with('?')) made.query = out->query;
    return made;
  }
  made.query = out->query;
  const std::string_view asked = reference.substr(0, path_end);
  if (asked.starts_with('/')) {
    made.path = without_dots(asked);
  } else {
    const auto slash = path.rfind('/');
    made.path = without_dots((slash == std::string::npos ? "/" : path.substr(0, slash + 1)) + std::string(asked));
  }
  return made;
}

std::string Url::file_path() const { return scheme == "file" ? percent_decode(path) : std::string(); }

std::vector<std::pair<std::string, std::string>> Url::query_items() const {
  std::vector<std::pair<std::string, std::string>> out;
  std::string_view rest = query;
  while (!rest.empty()) {
    const auto amp = std::min(rest.find('&'), rest.size());
    const auto item = rest.substr(0, amp);
    rest.remove_prefix(std::min(amp + 1, rest.size()));
    if (item.empty()) continue;
    const auto eq = item.find('=');
    std::string value(eq == std::string_view::npos ? std::string_view() : item.substr(eq + 1));
    std::replace(value.begin(), value.end(), '+', ' ');
    out.emplace_back(percent_decode(item.substr(0, eq)), percent_decode(value));
  }
  return out;
}

} // namespace foundation
