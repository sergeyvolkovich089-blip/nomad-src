#include "catalog.hxx"

#include <foundation/digest.hxx>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <utility>

namespace giraffa::store {

using foundation::Error;
using foundation::Result;

namespace {

constexpr std::string_view kHead = "nomad-index 1";

bool is_digit(char c) { return c >= '0' && c <= '9'; }

char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; }

/// Small letters of the Latin alphabet, and of the Cyrillic one in UTF-8.
std::string folded(std::string_view text) {
  std::string out(text);
  for (std::size_t i = 0; i < out.size(); ++i) {
    const auto c = static_cast<unsigned char>(out[i]);
    out[i] = lower(out[i]);
    if (c != 0xD0 || i + 1 == out.size()) continue;
    const auto next = static_cast<unsigned char>(out[i + 1]);
    if (next >= 0x90 && next <= 0x9F) {
      out[i + 1] = static_cast<char>(next + 0x20);
    } else if (next >= 0xA0 && next <= 0xAF) {
      out[i] = static_cast<char>(0xD1), out[i + 1] = static_cast<char>(next - 0x20);
    } else if (next >= 0x80 && next <= 0x8F) {
      out[i] = static_cast<char>(0xD1), out[i + 1] = static_cast<char>(next + 0x10);
    }
    ++i;
  }
  return out;
}

std::vector<std::string_view> split(std::string_view text, char by) {
  std::vector<std::string_view> out;
  while (!text.empty()) {
    const auto at = text.find(by);
    if (at != 0) out.push_back(text.substr(0, at));
    if (at == std::string_view::npos) break;
    text.remove_prefix(at + 1);
  }
  return out;
}

/// Every one, the empty ones too.
std::vector<std::string_view> columns(std::string_view line) {
  std::vector<std::string_view> out;
  for (;;) {
    const auto at = line.find('\t');
    out.push_back(line.substr(0, at));
    if (at == std::string_view::npos) return out;
    line.remove_prefix(at + 1);
  }
}

bool number(std::string_view text, std::uint64_t &out) {
  const auto [end, fault] = std::from_chars(text.data(), text.data() + text.size(), out);
  return fault == std::errc{} && end == text.data() + text.size();
}

bool is_hex(std::string_view text, std::size_t digits) {
  return text.size() == digits &&
         std::ranges::all_of(text, [](char c) { return is_digit(c) || (c >= 'a' && c <= 'f'); });
}

/// A file in the repository's own folder.
bool is_inner(std::string_view path) {
  const auto parts = split(path, '/');
  return !path.empty() && path.front() != '/' &&
         std::ranges::none_of(parts, [](std::string_view p) { return p == ".." || p == "."; });
}

bool is_name(std::string_view name) {
  return !name.empty() && name.front() != '.' && std::ranges::all_of(name, [](char c) {
    return is_digit(c) || (lower(c) >= 'a' && lower(c) <= 'z') || c == '-' || c == '_' || c == '.' || c == '+';
  });
}

bool set(Entry &e, std::string_view key, std::string_view value) {
  if (key == "version") e.version = value;
  else if (key == "kind") e.kind = value;
  else if (key == "file") e.file = value;
  else if (key == "size") return number(value, e.size);
  else if (key == "sha256") e.sha256 = value;
  else if (key == "title") e.title = value;
  else if (key == "summary") e.summary = value;
  else if (key == "developer") e.developer = value;
  else if (key == "category") e.category = value;
  else if (key == "grants") return number(value, e.grants);
  else if (key == "featured") e.featured = value == "1";
  else if (key == "needs") {
    for (const auto need : split(value, ' ')) e.needs.emplace_back(need);
  } else if (key == "icon") {
    const auto at = value.rfind(' ');
    if (at == std::string_view::npos) return false;
    e.icon = value.substr(0, at);
    e.icon_sha256 = value.substr(at + 1);
    return is_inner(e.icon) && is_hex(e.icon_sha256, 64);
  } else if (key == "description") {
    for (std::size_t i = 0; i < value.size(); ++i) {
      const bool line = value.substr(i).starts_with("\\n");
      e.description += line ? '\n' : value[i];
      i += line ? 1 : 0;
    }
  }
  return true; // later versions may know more words
}

} // namespace

Result<Index> parse_index(std::string_view text) {
  const auto fault = [](std::string_view what) {
    return Error{Error::Kind::BadData, "This is not a list of packages", std::string(what)};
  };
  Index out;
  std::size_t at = 0, line_number = 0;
  while (at < text.size()) {
    const auto end = std::min(text.find('\n', at), text.size());
    std::string_view line = text.substr(at, end - at);
    at = end + 1;
    if (line_number++ == 0) {
      if (line != kHead) return fault(line.substr(0, 40));
      continue;
    }
    if (line.empty()) continue;
    if (line.front() == '[' && line.back() == ']') {
      line = line.substr(1, line.size() - 2);
      if (!is_name(line)) return fault(line);
      out.entries.push_back({.name = std::string(line)});
      continue;
    }
    const auto eq = line.find('=');
    if (eq == std::string_view::npos) return fault(line.substr(0, 40));
    const auto key = line.substr(0, eq), value = line.substr(eq + 1);
    if (key == "signature") break; // the last line
    bool good = true;
    if (!out.entries.empty()) good = set(out.entries.back(), key, value);
    else if (key == "name") out.name = value;
    else if (key == "about") out.about = value;
    else if (key == "key") out.key = value;
    else if (key == "serial") good = number(value, out.serial);
    else if (key == "time") good = number(value, out.time);
    if (!good) return fault(line.substr(0, 40));
  }
  if (!is_hex(out.key, 64)) return fault("no key");
  for (auto &e : out.entries) {
    if (!is_inner(e.file) || !is_hex(e.sha256, 64) || e.version.empty()) return fault(e.name);
    if (e.title.empty()) e.title = e.name;
    e.repository = out.key;
  }
  return out;
}

std::vector<Repository> parse_repositories(std::string_view text) {
  std::vector<Repository> out;
  for (const auto line : split(text, '\n')) {
    const auto c = columns(line);
    Repository r;
    if (c.size() < 8 || !number(c[1], r.serial) || !number(c[2], r.made) || !number(c[3], r.seen) ||
        !number(c[4], r.packages)) {
      continue;
    }
    r.key = c[0], r.url = c[5], r.name = c[6], r.about = c[7];
    if (r.name.empty()) r.name = r.url;
    out.push_back(std::move(r));
  }
  return out;
}

InstalledList parse_installed(std::string_view text) {
  InstalledList out;
  for (const auto line : split(text, '\n')) {
    if (const auto c = columns(line); c.size() >= 4) {
      out[std::string(c[0])] = {std::string(c[1]), std::string(c[2]), std::string(c[3])};
    }
  }
  return out;
}

int compare_versions(std::string_view a, std::string_view b) {
  const auto digits = [](std::string_view &text) {
    const auto end = std::min(text.find_first_not_of("0123456789"), text.size());
    auto number = text.substr(0, end);
    text.remove_prefix(end);
    number.remove_prefix(std::min(number.find_first_not_of('0'), number.size()));
    return number;
  };
  for (;;) {
    if (a.empty() || b.empty()) {
      if (a.empty() && b.empty()) return 0;
      const bool before = (a.empty() ? b : a).front() == '-'; // of what is longer
      return a.empty() == before ? 1 : -1;
    }
    if (is_digit(a.front()) && is_digit(b.front())) {
      const auto x = digits(a), y = digits(b);
      if (x.size() != y.size()) return x.size() < y.size() ? -1 : 1;
      if (const int order = x.compare(y); order != 0) return order;
    } else if (a.front() == b.front()) {
      a.remove_prefix(1), b.remove_prefix(1);
    } else {
      if (a.front() == '-' || b.front() == '-') return a.front() == '-' ? -1 : 1;
      return static_cast<unsigned char>(a.front()) < static_cast<unsigned char>(b.front()) ? -1 : 1;
    }
  }
}

std::string fingerprint(std::string_view key) {
  if (!is_hex(key, 64)) return {};
  std::vector<std::uint8_t> bytes;
  const auto half = [](char c) { return is_digit(c) ? c - '0' : c - 'a' + 10; };
  for (std::size_t i = 0; i < key.size(); i += 2) {
    bytes.push_back(static_cast<std::uint8_t>(half(key[i]) << 4 | half(key[i + 1])));
  }
  const std::string sum = foundation::Sha256::of(bytes);
  std::string out;
  for (std::size_t i = 0; i < 32; i += 4) out += (out.empty() ? "" : " ") + sum.substr(i, 4);
  return out;
}

std::string address(std::string_view url, std::string_view file) {
  while (url.ends_with('/')) url.remove_suffix(1);
  std::string out(url);
  out += '/';
  if (out.front() == '/') return out += file;
  for (const char c : file) {
    if (is_digit(c) || (lower(c) >= 'a' && lower(c) <= 'z') || std::string_view("-._~/+").find(c) != std::string_view::npos) {
      out += c;
    } else {
      const auto byte = static_cast<unsigned char>(c);
      out += '%', out += "0123456789ABCDEF"[byte >> 4], out += "0123456789ABCDEF"[byte & 15];
    }
  }
  return out;
}

std::string repository_address(std::string_view typed) {
  constexpr std::string_view kSpace = " \t";
  const auto from = typed.find_first_not_of(kSpace);
  if (from == std::string_view::npos) return {};
  typed = typed.substr(from, typed.find_last_not_of(kSpace) - from + 1);
  if (typed.ends_with("/index")) typed.remove_suffix(6);
  while (typed.size() > 1 && typed.ends_with('/')) typed.remove_suffix(1);
  if (typed.empty() || typed.find_first_of(kSpace) != std::string_view::npos) return {};
  return (typed.front() == '/' || typed.find("://") != std::string_view::npos ? "" : "http://") + std::string(typed);
}

// ---- Catalog -----------------------------------------------------------------

Catalog::Catalog(const std::vector<Index> &indexes) {
  for (const auto &index : indexes) {
    for (const auto &entry : index.entries) {
      const auto [at, fresh] = m_Entries.try_emplace(entry.name, entry);
      if (!fresh && compare_versions(at->second.version, entry.version) < 0) at->second = entry;
    }
  }
}

const Entry *Catalog::find(std::string_view name) const {
  const auto at = m_Entries.find(name);
  return at == m_Entries.end() ? nullptr : &at->second;
}

Catalog::Entries Catalog::shown() const {
  std::vector<std::pair<std::string, const Entry *>> order;
  for (const auto &[name, e] : m_Entries) {
    if (e.kind != "library") order.emplace_back(folded(e.title), &e);
  }
  std::ranges::sort(order, {}, [](const auto &p) { return std::pair(p.first, p.second->name); });
  Entries out;
  for (const auto &[title, e] : order) out.push_back(e);
  return out;
}

Catalog::Entries Catalog::featured() const {
  auto out = shown();
  std::erase_if(out, [](const Entry *e) { return !e->featured; });
  return out;
}

Catalog::Entries Catalog::in(std::string_view category) const {
  auto out = shown();
  std::erase_if(out, [&](const Entry *e) { return e->category != category; });
  return out;
}

std::vector<std::string> Catalog::categories() const {
  std::vector<std::string> out;
  for (const auto *e : shown()) {
    if (!e->category.empty() && std::ranges::find(out, e->category) == out.end()) out.push_back(e->category);
  }
  std::ranges::sort(out);
  return out;
}

Catalog::Entries Catalog::search(std::string_view words) const {
  const std::string wanted = folded(words);
  const auto parts = split(wanted, ' ');
  Entries first, others;
  if (parts.empty()) return first;
  for (const auto *e : shown()) {
    const auto has = [&](const std::string &text) {
      return std::ranges::all_of(parts, [&](std::string_view w) { return text.find(w) != std::string::npos; });
    };
    if (has(folded(e->title))) first.push_back(e);
    else if (has(folded(e->name + '\n' + e->title + '\n' + e->summary + '\n' + e->category + '\n' + e->developer)))
      others.push_back(e);
  }
  first.insert(first.end(), others.begin(), others.end());
  return first;
}

Catalog::Entries Catalog::updates(const InstalledList &installed) const {
  Entries out;
  for (const auto &[name, have] : installed) {
    const auto *e = find(name);
    if (e != nullptr && e->kind != "library" && compare_versions(have.version, e->version) < 0) out.push_back(e);
  }
  return out;
}

Result<Catalog::Entries> Catalog::plan(const std::vector<std::string> &names, const InstalledList &installed) const {
  const auto missing = [&](const std::string &name) {
    const auto have = installed.find(name);
    if (have == installed.end()) return true;
    const auto *e = find(name);
    return e != nullptr && e->kind == "library" && e->version != have->second.version;
  };
  Entries out;
  std::vector<std::string> seen;
  std::vector<std::pair<std::string, bool>> open; // a package comes after all it needs
  for (auto name = names.rbegin(); name != names.rend(); ++name) open.emplace_back(*name, false);
  while (!open.empty()) {
    const auto [name, ready] = std::move(open.back());
    open.pop_back();
    const auto *e = find(name);
    if (e == nullptr) return Error{Error::Kind::NotFound, "No repository has the package", name};
    if (ready) {
      out.push_back(e);
    } else if (std::ranges::find(seen, name) == seen.end()) {
      seen.push_back(name);
      open.emplace_back(name, true);
      for (const auto &need : e->needs) {
        if (missing(need)) open.emplace_back(need, false);
      }
    }
  }
  return out;
}

} // namespace giraffa::store
