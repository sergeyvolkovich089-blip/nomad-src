#include <foundation/files.hxx>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>

namespace foundation::files {

namespace fs = std::filesystem;

namespace {

Error failure(const std::error_code &ec, const std::string &path) {
  using K = Error::Kind;
  K kind = K::Io;
  if (ec == std::errc::no_such_file_or_directory) kind = K::NotFound;
  else if (ec == std::errc::permission_denied || ec == std::errc::operation_not_permitted ||
           ec == std::errc::read_only_file_system) kind = K::Denied;
  else if (ec == std::errc::file_exists) kind = K::Exists;
  return {kind, ec.message(), path};
}

struct Closer {
  void operator()(std::FILE *f) const { (void)std::fclose(f); }
};
using File = std::unique_ptr<std::FILE, Closer>;

template <class Bytes> Result<Bytes> slurp(const std::string &path, std::uint64_t limit, bool whole = true) {
  std::error_code ec;
  const auto status = fs::status(path, ec);
  if (!fs::exists(status)) return Error{Error::Kind::NotFound, "no such file", path};
  if (fs::is_directory(status)) return Error{Error::Kind::Io, "this is a folder", path};
  const File file(std::fopen(path.c_str(), "rb"));
  if (!file) return Error{Error::Kind::Denied, "the file cannot be opened", path};
  Bytes out;
  std::uint8_t chunk[16384];
  for (;;) {
    std::size_t n = std::fread(chunk, 1, sizeof chunk, file.get());
    if (!whole && n >= limit - out.size()) {
      out.insert(out.end(), chunk, chunk + (limit - out.size()));
      return out;
    }
    if (n > limit - out.size()) return Error{Error::Kind::TooLarge, "the file is too large", path};
    out.insert(out.end(), chunk, chunk + n);
    if (n < sizeof chunk) break;
  }
  if (std::ferror(file.get()) != 0) return Error{Error::Kind::Io, "the file cannot be read", path};
  return out;
}

Result<void> put(const std::string &path, const void *bytes, std::size_t size) {
  static std::atomic<unsigned> counter{0};
  std::error_code ec;
  if (const auto parent = fs::path(path).parent_path(); !parent.empty()) {
    fs::create_directories(parent, ec);
    if (ec) return failure(ec, parent.string());
  }
  // The clock keeps two programs apart, the counter two threads.
  const std::string fresh = path + "." + std::to_string(Date::now().unix_ns() & 0xFFFFFFFF) + "-" +
                            std::to_string(counter++) + ".new";
  File file(std::fopen(fresh.c_str(), "wb"));
  if (!file) return Error{Error::Kind::Denied, "the file cannot be written", path};
  bool good = std::fwrite(bytes, 1, size, file.get()) == size && std::fflush(file.get()) == 0;
  good = std::fclose(file.release()) == 0 && good;
  if (good) {
    fs::rename(fresh, path, ec);
    if (!ec) return {};
  }
  std::error_code ignored;
  fs::remove(fresh, ignored);
  return ec ? failure(ec, path) : Error{Error::Kind::Io, "the file cannot be written", path};
}

Info describe(const fs::directory_entry &entry) {
  std::error_code ec;
  Info out;
  out.path = entry.path().string();
  out.name = entry.path().filename().string();
  out.directory = entry.is_directory(ec);
  if (!out.directory) out.size = entry.file_size(ec);
  if (ec) out.size = 0;
  const auto time = entry.last_write_time(ec);
  if (!ec) {
    // file_clock has no fixed epoch of its own: measure from now.
    out.modified = Date::now() + std::chrono::duration_cast<Duration>(time - fs::file_time_type::clock::now());
  }
  return out;
}

std::string env(const char *name) {
  const char *v = std::getenv(name);
  return v != nullptr ? v : "";
}

} // namespace

Result<Data> read(const std::string &path, std::uint64_t limit) { return slurp<Data>(path, limit); }
Result<Data> read_head(const std::string &path, std::size_t limit) { return slurp<Data>(path, limit, false); }
Result<std::string> read_text(const std::string &path, std::uint64_t limit) {
  return slurp<std::string>(path, limit);
}
Result<void> write(const std::string &path, const Data &bytes) { return put(path, bytes.data(), bytes.size()); }
Result<void> write(const std::string &path, std::string_view text) { return put(path, text.data(), text.size()); }

bool exists(const std::string &path) {
  std::error_code ec;
  return fs::exists(path, ec);
}

Result<Info> info(const std::string &path) {
  std::error_code ec;
  const fs::directory_entry entry(path, ec);
  if (ec) return failure(ec, path);
  if (!entry.exists(ec)) return Error{Error::Kind::NotFound, "no such file", path};
  return describe(entry);
}

Result<std::vector<Info>> list(const std::string &folder) {
  std::error_code ec;
  fs::directory_iterator at(folder, ec);
  std::vector<Info> out;
  for (; !ec && at != fs::directory_iterator(); at.increment(ec)) out.push_back(describe(*at));
  if (ec) return failure(ec, folder);
  std::sort(out.begin(), out.end(), [](const Info &a, const Info &b) { return a.name < b.name; });
  return out;
}

Result<void> make_folder(const std::string &path) {
  std::error_code ec;
  fs::create_directories(path, ec);
  if (ec) return failure(ec, path);
  return {};
}

Result<void> move(const std::string &from, const std::string &to) {
  std::error_code ec;
  fs::rename(from, to, ec);
  if (ec) return failure(ec, from);
  return {};
}

Result<void> remove(const std::string &path) {
  std::error_code ec;
  if (fs::remove_all(path, ec) == 0 && !ec) return Error{Error::Kind::NotFound, "no such file", path};
  if (ec) return failure(ec, path);
  return {};
}

std::string folder(Place place) {
  std::string home = env("HOME");
  if (home.empty()) home = "/";
  // The desktop tells its programs where the session keeps its state.
  std::string state = env("GIRAFFA_STATE_DIR");
  if (state.empty()) state = join(home, ".giraffa");
  switch (place) {
  case Place::Home: return home;
  case Place::Documents: return join(home, "Documents");
  case Place::Downloads: return join(home, "Downloads");
  case Place::State: return state;
  case Place::Settings: return join(state, "settings");
  case Place::Cache: return join(state, "cache");
  case Place::Temporary: {
    const std::string tmp = env("TMPDIR");
    return tmp.empty() ? "/tmp" : tmp;
  }
  }
  return home;
}

std::string join(std::string_view folder, std::string_view name) {
  if (folder.empty() || name.starts_with('/')) return std::string(name);
  std::string out(folder);
  if (!out.ends_with('/')) out += '/';
  return out += name;
}

std::string name_of(std::string_view path) {
  while (path.size() > 1 && path.ends_with('/')) path.remove_suffix(1);
  const auto slash = path.rfind('/');
  return std::string(slash == std::string_view::npos || path.size() == 1 ? path : path.substr(slash + 1));
}

std::string extension_of(std::string_view path) {
  const std::string name = name_of(path);
  const auto dot = name.rfind('.');
  if (dot == std::string::npos || dot == 0) return {};
  std::string out = name.substr(dot);
  for (char &c : out) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

} // namespace foundation::files
