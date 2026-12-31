#include <giraffa/vfs/vfs_backend.hxx>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <unordered_map>
#include <unordered_set>

#if defined(__linux__)
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#endif

namespace giraffa::vfs {

namespace {

std::string normalize_path(std::string_view raw) {
  if (raw.empty()) {
    return "/";
  }
  std::string p(raw);
  // Collapse repeated slashes
  std::string out;
  out.reserve(p.size());
  bool prev_slash = false;
  for (char c : p) {
    if (c == '/') {
      if (!prev_slash) {
        out.push_back(c);
      }
      prev_slash = true;
    } else {
      out.push_back(c);
      prev_slash = false;
    }
  }
  while (out.size() > 1 && out.back() == '/') {
    out.pop_back();
  }
  return out;
}

std::string parent_of(std::string_view norm_path) {
  const std::size_t slash = norm_path.rfind('/');
  if (slash == std::string_view::npos) {
    return {};
  }
  if (slash == 0) {
    return "/";
  }
  return std::string(norm_path.substr(0, slash));
}

std::string basename_of(std::string_view norm_path) {
  const std::size_t slash = norm_path.rfind('/');
  if (slash == std::string_view::npos) {
    return std::string(norm_path);
  }
  return std::string(norm_path.substr(slash + 1));
}

std::string lower_ext(std::string_view filename) {
  const std::size_t dot = filename.rfind('.');
  if (dot == std::string_view::npos || dot + 1 >= filename.size()) {
    return {};
  }
  std::string ext(filename.substr(dot + 1));
  for (char &c : ext) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return ext;
}

// ============================================================================
// Pure C++ InMemoryVfsBackend (zero syscalls, full xattr support)
// ============================================================================
class InMemoryVfsBackend final : public IVfsBackend {
public:
  InMemoryVfsBackend() { m_Dirs.insert("/"); }

  bool exists(std::string_view path) const override {
    const std::string p = normalize_path(path);
    return m_Dirs.contains(p) || m_Files.contains(p);
  }

  bool is_directory(std::string_view path) const override {
    return m_Dirs.contains(normalize_path(path));
  }

  std::vector<DirEntry> list_dir(std::string_view dir_path) const override {
    const std::string dir = normalize_path(dir_path);
    std::vector<DirEntry> out;
    if (!m_Dirs.contains(dir)) {
      return out;
    }

    for (const auto &d : m_Dirs) {
      if (d == dir) {
        continue;
      }
      if (parent_of(d) == dir) {
        DirEntry e;
        e.name = basename_of(d);
        e.full_path = d;
        e.kind = EntryKind::Directory;
        e.size_bytes = 0;
        e.mime_type = infer_mime_type(e.name, e.kind);
        out.push_back(std::move(e));
      }
    }

    for (const auto &[fp, node] : m_Files) {
      if (parent_of(fp) == dir) {
        DirEntry e;
        e.name = basename_of(fp);
        e.full_path = fp;
        e.kind = EntryKind::File;
        e.size_bytes = node.data.size();
        e.mime_type = infer_mime_type(e.name, e.kind);
        out.push_back(std::move(e));
      }
    }

    std::sort(out.begin(), out.end(), [](const DirEntry &a, const DirEntry &b) {
      if (a.kind != b.kind) {
        return a.kind == EntryKind::Directory;
      }
      return a.name < b.name;
    });
    return out;
  }

  std::optional<std::vector<std::uint8_t>>
  read_bytes(std::string_view path) const override {
    const std::string p = normalize_path(path);
    auto it = m_Files.find(p);
    if (it == m_Files.end()) {
      return std::nullopt;
    }
    return it->second.data;
  }

  bool write_bytes(std::string_view path,
                   std::span<const std::uint8_t> data) override {
    const std::string p = normalize_path(path);
    if (m_Dirs.contains(p)) {
      return false;
    }
    const std::string par = parent_of(p);
    if (!par.empty()) {
      mkdir_p(par);
    }
    auto &node = m_Files[p];
    node.data.assign(data.begin(), data.end());
    return true;
  }

  bool mkdir_p(std::string_view dir_path) override {
    const std::string p = normalize_path(dir_path);
    if (m_Files.contains(p)) {
      return false;
    }
    std::size_t pos = 1;
    m_Dirs.insert("/");
    while (pos <= p.size()) {
      const std::size_t slash = p.find('/', pos);
      const std::string sub =
          (slash == std::string::npos) ? p : p.substr(0, slash);
      if (!sub.empty()) {
        m_Dirs.insert(sub);
      }
      if (slash == std::string::npos) {
        break;
      }
      pos = slash + 1;
    }
    return true;
  }

  bool rename(std::string_view from_path, std::string_view to_path) override {
    const std::string src = normalize_path(from_path);
    const std::string dst = normalize_path(to_path);
    if (src == dst) {
      return exists(src);
    }
    if (auto it = m_Files.find(src); it != m_Files.end()) {
      const std::string par = parent_of(dst);
      if (!par.empty()) {
        mkdir_p(par);
      }
      m_Files[dst] = std::move(it->second);
      m_Files.erase(it);
      return true;
    }
    return false;
  }

  bool remove_file(std::string_view path) override {
    const std::string p = normalize_path(path);
    return m_Files.erase(p) > 0;
  }

  bool shred_file(std::string_view path, std::uint32_t passes) override {
    const std::string p = normalize_path(path);
    auto it = m_Files.find(p);
    if (it == m_Files.end()) {
      return false;
    }
    const std::uint32_t n = std::max<std::uint32_t>(1, passes);
    for (std::uint32_t pass = 0; pass < n; ++pass) {
      const std::uint8_t pattern =
          (pass + 1 == n) ? 0x00U : static_cast<std::uint8_t>(0xA5U ^ (pass * 37U));
      std::fill(it->second.data.begin(), it->second.data.end(), pattern);
      // Forks hold data too (icons, manifests, app state): wipe them all.
      for (auto &[name, bytes] : it->second.forks) {
        std::fill(bytes.begin(), bytes.end(), pattern);
      }
    }
    m_Files.erase(it);
    return true;
  }

  bool set_xattr(std::string_view path, std::string_view name,
                 std::string_view value) override {
    const std::string p = normalize_path(path);
    auto it = m_Files.find(p);
    if (it == m_Files.end()) {
      return false;
    }
    it->second.xattrs[std::string(name)] = std::string(value);
    return true;
  }

  std::optional<std::string> get_xattr(std::string_view path,
                                       std::string_view name) const override {
    const std::string p = normalize_path(path);
    auto it = m_Files.find(p);
    if (it == m_Files.end()) {
      return std::nullopt;
    }
    auto xit = it->second.xattrs.find(std::string(name));
    if (xit == it->second.xattrs.end()) {
      return std::nullopt;
    }
    return xit->second;
  }

  bool remove_xattr(std::string_view path, std::string_view name) override {
    const std::string p = normalize_path(path);
    auto it = m_Files.find(p);
    if (it == m_Files.end()) {
      return false;
    }
    return it->second.xattrs.erase(std::string(name)) > 0;
  }

  bool supports_forks() const noexcept override { return true; }

  std::vector<std::string> list_forks(std::string_view path) const override {
    std::vector<std::string> out;
    auto it = m_Files.find(normalize_path(path));
    if (it == m_Files.end()) {
      return out;
    }
    for (const auto &[name, bytes] : it->second.forks) {
      out.push_back(name);
    }
    std::sort(out.begin(), out.end());
    return out;
  }

  std::optional<std::vector<std::uint8_t>>
  read_fork(std::string_view path, std::string_view fork) const override {
    auto it = m_Files.find(normalize_path(path));
    if (it == m_Files.end()) {
      return std::nullopt;
    }
    auto fit = it->second.forks.find(std::string(fork));
    if (fit == it->second.forks.end()) {
      return std::nullopt;
    }
    return fit->second;
  }

  bool write_fork(std::string_view path, std::string_view fork,
                  std::span<const std::uint8_t> data) override {
    if (!valid_fork_name(fork)) {
      return false;
    }
    auto it = m_Files.find(normalize_path(path));
    if (it == m_Files.end()) {
      return false;
    }
    it->second.forks[std::string(fork)].assign(data.begin(), data.end());
    return true;
  }

  bool remove_fork(std::string_view path, std::string_view fork) override {
    auto it = m_Files.find(normalize_path(path));
    if (it == m_Files.end()) {
      return false;
    }
    return it->second.forks.erase(std::string(fork)) > 0;
  }

private:
  static bool valid_fork_name(std::string_view fork) {
    return !fork.empty() && fork.find('/') == std::string_view::npos &&
           fork.find("::") == std::string_view::npos;
  }

  struct FileNode {
    std::vector<std::uint8_t> data;
    std::unordered_map<std::string, std::string> xattrs;
    std::unordered_map<std::string, std::vector<std::uint8_t>> forks;
  };

  std::unordered_set<std::string> m_Dirs;
  std::unordered_map<std::string, FileNode> m_Files;
};

enum class WriteResult : std::uint8_t { Ok, Forbidden, Failed };

/// Truncates and writes. Success is known only after close(): until then the
/// data may sit in the stream's buffer.
WriteResult write_stream(const std::filesystem::path &p,
                         std::span<const std::uint8_t> data) {
  errno = 0;
  std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
  if (!ofs) {
    return errno == EACCES || errno == EPERM || errno == EROFS
               ? WriteResult::Forbidden
               : WriteResult::Failed;
  }
  if (!data.empty()) {
    ofs.write(reinterpret_cast<const char *>(data.data()),
              static_cast<std::streamsize>(data.size()));
  }
  ofs.close();
  return ofs.fail() ? WriteResult::Failed : WriteResult::Ok;
}

/// False for what a new file cannot stand in for: devices and pipes, files with
/// several names, files of another user.
bool can_replace(const std::filesystem::path &p) {
  std::error_code ec;
  if (!std::filesystem::is_regular_file(p, ec) ||
      std::filesystem::hard_link_count(p, ec) != 1 || ec) {
    return false;
  }
#if defined(__linux__)
  struct stat st {};
  return ::stat(p.c_str(), &st) == 0 && st.st_uid == ::geteuid();
#else
  return true;
#endif
}

/// Permissions and extended attributes (tags, ACLs), as far as they can be set.
void copy_attributes(const std::filesystem::path &from,
                     const std::filesystem::path &to) {
  std::error_code ec;
  const auto st = std::filesystem::status(from, ec);
  if (!ec) {
    std::filesystem::permissions(to, st.permissions(), ec);
  }
#if defined(__linux__)
  const ssize_t size = ::listxattr(from.c_str(), nullptr, 0);
  if (size <= 0) {
    return;
  }
  std::string names(static_cast<std::size_t>(size), '\0');
  const ssize_t got = ::listxattr(from.c_str(), names.data(), names.size());
  for (ssize_t at = 0; at < got;) {
    const char *name = names.data() + at;
    at += static_cast<ssize_t>(std::char_traits<char>::length(name)) + 1;
    const ssize_t len = ::getxattr(from.c_str(), name, nullptr, 0);
    if (len < 0) {
      continue;
    }
    std::string value(static_cast<std::size_t>(len), '\0');
    if (::getxattr(from.c_str(), name, value.data(), value.size()) == len) {
      (void)::setxattr(to.c_str(), name, value.data(), value.size(), 0);
    }
  }
#endif
}

long process_id() {
#if defined(__linux__)
  return static_cast<long>(::getpid());
#else
  return 0;
#endif
}

// ============================================================================
// Host LocalFsBackend (std::filesystem + POSIX xattr when supported)
// ============================================================================
class LocalFsBackend final : public IVfsBackend {
public:
  bool exists(std::string_view path) const override {
    std::error_code ec;
    return std::filesystem::exists(std::filesystem::path(path), ec);
  }

  bool is_directory(std::string_view path) const override {
    std::error_code ec;
    return std::filesystem::is_directory(std::filesystem::path(path), ec);
  }

  std::vector<DirEntry> list_dir(std::string_view dir_path) const override {
    std::vector<DirEntry> out;
    std::error_code ec;
    // increment(ec), not range-for: a disk or network error halfway through
    // must end the list, not throw out of the program.
    std::filesystem::directory_iterator pos(std::filesystem::path(dir_path), ec);
    for (; !ec && pos != std::filesystem::directory_iterator(); pos.increment(ec)) {
      const auto &it = *pos;
      DirEntry e;
      e.name = it.path().filename().string();
      e.full_path = it.path().string();
      std::error_code tec;
      e.kind = it.is_directory(tec) ? EntryKind::Directory : EntryKind::File;
      if (e.kind == EntryKind::File) {
        e.size_bytes = static_cast<std::uint64_t>(it.file_size(tec));
        if (tec) {
          e.size_bytes = 0;
        }
      }
      e.mime_type = infer_mime_type(e.name, e.kind);
      out.push_back(std::move(e));
    }
    std::sort(out.begin(), out.end(), [](const DirEntry &a, const DirEntry &b) {
      if (a.kind != b.kind) {
        return a.kind == EntryKind::Directory;
      }
      return a.name < b.name;
    });
    return out;
  }

  std::optional<std::vector<std::uint8_t>>
  read_bytes(std::string_view path) const override {
    std::filesystem::path p(path);
    std::error_code ec;
    const auto st = std::filesystem::status(p, ec);
    if (ec || std::filesystem::is_directory(st)) {
      return std::nullopt;
    }
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) {
      return std::nullopt;
    }
    std::vector<std::uint8_t> buf;
    if (std::filesystem::is_regular_file(st)) {
      const auto fsz = std::filesystem::file_size(p, ec);
      if (!ec && fsz > 0) {
        if (fsz > 512ULL * 1024ULL * 1024ULL) {
          return std::nullopt;
        }
        buf.resize(static_cast<std::size_t>(fsz));
        ifs.read(reinterpret_cast<char *>(buf.data()),
                 static_cast<std::streamsize>(fsz));
        if (ifs.bad() || static_cast<std::uint64_t>(ifs.gcount()) != fsz) {
          return std::nullopt;
        }
        return buf;
      }
      if (!ec && fsz == 0) {
        return buf;
      }
    }
    char chunk[8192];
    while (ifs.read(chunk, sizeof(chunk)) || ifs.gcount() > 0) {
      const auto got = static_cast<std::size_t>(ifs.gcount());
      buf.insert(buf.end(), reinterpret_cast<const std::uint8_t *>(chunk),
                 reinterpret_cast<const std::uint8_t *>(chunk) + got);
      if (ifs.eof()) {
        break;
      }
    }
    if (ifs.bad()) {
      return std::nullopt;
    }
    return buf;
  }

  bool write_bytes(std::string_view path,
                   std::span<const std::uint8_t> data) override {
    std::filesystem::path p(path);
    std::error_code ec;
    if (p.has_parent_path()) {
      std::filesystem::create_directories(p.parent_path(), ec);
    }
    ec.clear();
    if (std::filesystem::is_symlink(p, ec)) { // replace the target, not the link
      if (auto real = std::filesystem::weakly_canonical(p, ec); !ec) {
        p = std::move(real);
      }
    }
    const bool there = std::filesystem::exists(p, ec);
    if (there && !can_replace(p)) {
      return write_stream(p, data) == WriteResult::Ok;
    }

    // Write beside the file and swap: a full disk or a crash halfway leaves
    // the old contents, never an empty file.
    static std::atomic<std::uint64_t> counter{0};
    const auto temp =
        p.parent_path() / (".giraffa-" + std::to_string(process_id()) + "-" +
                           std::to_string(counter.fetch_add(1)) + ".tmp");
    switch (write_stream(temp, data)) {
    case WriteResult::Ok:
      break;
    case WriteResult::Forbidden: // a file we may change in a folder we may not
      return there && write_stream(p, data) == WriteResult::Ok;
    case WriteResult::Failed:
      std::filesystem::remove(temp, ec);
      return false;
    }
    if (there) {
      copy_attributes(p, temp);
    }
    std::filesystem::rename(temp, p, ec);
    if (ec) {
      std::error_code rm_ec;
      std::filesystem::remove(temp, rm_ec);
      return false;
    }
    return true;
  }

  bool mkdir_p(std::string_view dir_path) override {
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(dir_path), ec);
    return !ec;
  }

  bool rename(std::string_view from_path, std::string_view to_path) override {
    std::error_code ec;
    std::filesystem::path dst(to_path);
    if (dst.has_parent_path()) {
      std::filesystem::create_directories(dst.parent_path(), ec);
    }
    ec.clear();
    std::filesystem::rename(std::filesystem::path(from_path), dst, ec);
    return !ec;
  }

  bool remove_file(std::string_view path) override {
    std::error_code ec;
    return std::filesystem::remove(std::filesystem::path(path), ec) && !ec;
  }

  bool shred_file(std::string_view path, std::uint32_t passes) override {
    std::filesystem::path p(path);
    std::error_code ec;
    // Never follow symlinks: shredding a symlink must not overwrite its target.
    const auto lst = std::filesystem::symlink_status(p, ec);
    if (ec || std::filesystem::is_symlink(lst) ||
        !std::filesystem::is_regular_file(lst)) {
      return false;
    }
    const auto sz = std::filesystem::file_size(p, ec);
    if (ec) {
      return false;
    }
    if (sz > 0) {
      const std::uint32_t n = std::max<std::uint32_t>(1, passes);
      std::vector<std::uint8_t> chunk(
          static_cast<std::size_t>(std::min<std::uint64_t>(sz, 65536)));
#if defined(__linux__)
      const std::string pstr = p.string();
      const int fd = ::open(pstr.c_str(), O_RDWR | O_NOFOLLOW | O_CLOEXEC);
      if (fd < 0) {
        return false;
      }
      bool wiped = true;
      for (std::uint32_t pass = 0; pass < n && wiped; ++pass) {
        const std::uint8_t fill =
            (pass + 1 == n) ? 0U : static_cast<std::uint8_t>(0x5AU ^ (pass * 41U));
        std::fill(chunk.begin(), chunk.end(), fill);
        if (::lseek(fd, 0, SEEK_SET) != 0) {
          wiped = false;
          break;
        }
        std::uint64_t rem = sz;
        while (rem > 0) {
          const std::size_t step =
              static_cast<std::size_t>(std::min<std::uint64_t>(rem, chunk.size()));
          std::size_t written = 0;
          while (written < step) {
            const ssize_t w = ::write(fd, chunk.data() + written, step - written);
            if (w > 0) {
              written += static_cast<std::size_t>(w);
              continue;
            }
            if (w < 0 && errno == EINTR) continue;
            wiped = false;
            break;
          }
          if (!wiped) break;
          rem -= step;
        }
        if (wiped) {
          (void)::fsync(fd);
        }
      }
      ::close(fd);
      if (!wiped) {
        return false;
      }
#else
      for (std::uint32_t pass = 0; pass < n; ++pass) {
        const std::uint8_t fill =
            (pass + 1 == n) ? 0U : static_cast<std::uint8_t>(0x5AU ^ (pass * 41U));
        std::fill(chunk.begin(), chunk.end(), fill);
        std::fstream fs(p, std::ios::binary | std::ios::in | std::ios::out);
        if (!fs) {
          return false;
        }
        std::uint64_t rem = sz;
        while (rem > 0) {
          const std::size_t step =
              static_cast<std::size_t>(std::min<std::uint64_t>(rem, chunk.size()));
          fs.write(reinterpret_cast<const char *>(chunk.data()),
                   static_cast<std::streamsize>(step));
          if (!fs) {
            return false;
          }
          rem -= step;
        }
        fs.flush();
        if (!fs) {
          return false;
        }
      }
#endif
    }
    return std::filesystem::remove(p, ec) && !ec;
  }

  bool set_xattr(std::string_view path, std::string_view name,
                 std::string_view value) override {
#if defined(__linux__)
    std::string p(path);
    std::string n(name);
    // The l-calls never touch the target of a symlink. Links cannot carry user
    // attributes, so this fails for them and the caller takes another way.
    return ::lsetxattr(p.c_str(), n.c_str(), value.data(), value.size(), 0) == 0;
#else
    (void)path;
    (void)name;
    (void)value;
    return false;
#endif
  }

  std::optional<std::string> get_xattr(std::string_view path,
                                       std::string_view name) const override {
#if defined(__linux__)
    std::string p(path);
    std::string n(name);
    const ssize_t sz = ::lgetxattr(p.c_str(), n.c_str(), nullptr, 0);
    if (sz < 0) {
      return std::nullopt;
    }
    std::string val(static_cast<std::size_t>(sz), '\0');
    if (sz > 0 && ::lgetxattr(p.c_str(), n.c_str(), val.data(), val.size()) < 0) {
      return std::nullopt;
    }
    return val;
#else
    (void)path;
    (void)name;
    return std::nullopt;
#endif
  }

  bool remove_xattr(std::string_view path, std::string_view name) override {
#if defined(__linux__)
    std::string p(path);
    std::string n(name);
    return ::lremovexattr(p.c_str(), n.c_str()) == 0;
#else
    (void)path;
    (void)name;
    return false;
#endif
  }
};

} // namespace

std::string infer_mime_type(std::string_view filename, EntryKind kind) {
  if (kind == EntryKind::Directory) {
    return "giraffa/fs.dir";
  }
  const std::string ext = lower_ext(filename);
  if (ext == "md" || ext == "markdown") {
    return "text/markdown";
  }
  if (ext == "css") {
    return "text/css";
  }
  if (ext == "html" || ext == "htm") {
    return "text/html";
  }
  if (ext == "svg") {
    return "image/svg+xml";
  }
  if (ext == "png") {
    return "image/png";
  }
  if (ext == "jpg" || ext == "jpeg") {
    return "image/jpeg";
  }
  if (ext == "webp") {
    return "image/webp";
  }
  if (ext == "gif") {
    return "image/gif";
  }
  if (ext == "bmp") {
    return "image/bmp";
  }
  if (ext == "mp3" || ext == "mp2" || ext == "mpga") {
    return "audio/mpeg";
  }
  if (ext == "flac") {
    return "audio/flac";
  }
  if (ext == "ogg" || ext == "oga") {
    return "audio/ogg";
  }
  if (ext == "wav") {
    return "audio/wav";
  }
  if (ext == "json") {
    return "application/json";
  }
  if (ext == "giraffa-project") {
    return "giraffa/project.snapshot";
  }
  if (ext == "cxx" || ext == "cpp" || ext == "hxx" || ext == "h" ||
      ext == "txt" || ext == "conf") {
    return "text/plain";
  }
  return "giraffa/fs.file";
}

ForkPath split_fork_path(std::string_view path) {
  const auto pos = path.rfind("::");
  if (pos == std::string_view::npos) {
    return ForkPath{std::string(path), {}};
  }
  return ForkPath{std::string(path.substr(0, pos)),
                  std::string(path.substr(pos + 2))};
}

std::unique_ptr<IVfsBackend> create_in_memory_vfs() {
  return std::make_unique<InMemoryVfsBackend>();
}

std::unique_ptr<IVfsBackend> create_local_fs_vfs() {
  return std::make_unique<LocalFsBackend>();
}

} // namespace giraffa::vfs
