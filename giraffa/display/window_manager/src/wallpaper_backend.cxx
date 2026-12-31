#include <giraffa/wm/wallpaper_backend.hxx>

#include <giraffa/raster/image_decoder.hxx>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <unordered_set>

namespace giraffa::wm {
namespace {

constexpr std::uint64_t kMaxWallpaperBytes = 64ULL * 1024ULL * 1024ULL;
constexpr std::size_t kSniffBytes = 65536;

std::string strip_file_scheme(std::string_view raw) {
  if (raw.starts_with("file://")) {
    raw.remove_prefix(7);
  }
  return std::string(raw);
}

std::string to_file_uri(const std::string &path) {
  if (path.find("://") != std::string::npos) {
    return path;
  }
  return "file://" + path;
}

std::string sniff_codec(std::span<const std::uint8_t> bytes) {
  if (bytes.empty()) {
    return {};
  }
  if (raster::looks_like_svg(bytes)) {
    return "svg";
  }
  if (const auto dec = raster::ImageDecoderRegistry::instance().find(bytes)) {
    return std::string(dec->name());
  }
  return {};
}

std::optional<std::vector<std::uint8_t>>
read_sniff_bytes(const vfs::IVfsBackend &vfs, const std::string &path,
                 std::uint64_t known_size) {
  if (known_size > kSniffBytes) {
    std::error_code ec;
    if (std::filesystem::is_regular_file(path, ec)) {
      std::ifstream ifs(path, std::ios::binary);
      if (ifs) {
        std::vector<std::uint8_t> buf(kSniffBytes);
        ifs.read(reinterpret_cast<char *>(buf.data()),
                 static_cast<std::streamsize>(buf.size()));
        const auto got = ifs.gcount();
        if (got > 0) {
          buf.resize(static_cast<std::size_t>(got));
          return buf;
        }
      }
    }
  }
  return vfs.read_bytes(path);
}

class VfsWallpaperBackend final : public IWallpaperBackend {
public:
  VfsWallpaperBackend(vfs::IVfsBackend &vfs,
                      std::vector<std::string> search_dirs)
      : m_Vfs(vfs), m_SearchDirs(std::move(search_dirs)) {}

  [[nodiscard]] std::string_view backend_name() const noexcept override {
    return "vfs";
  }

  [[nodiscard]] std::vector<WallpaperEntry> list() const override {
    std::vector<WallpaperEntry> out;
    std::unordered_set<std::string> seen;

    for (const auto &dir : m_SearchDirs) {
      if (dir.empty() || !m_Vfs.is_directory(dir)) {
        continue;
      }
      auto entries = m_Vfs.list_dir(dir);
      std::sort(entries.begin(), entries.end(),
                [](const vfs::DirEntry &a, const vfs::DirEntry &b) {
                  return a.name < b.name;
                });
      for (const auto &e : entries) {
        if (e.kind != vfs::EntryKind::File || e.name.empty() ||
            e.name.front() == '.' || e.size_bytes == 0 ||
            e.size_bytes > kMaxWallpaperBytes) {
          continue;
        }
        const std::string uri = to_file_uri(e.full_path);
        if (!seen.insert(uri).second) {
          continue;
        }
        const auto hdr = read_sniff_bytes(m_Vfs, e.full_path, e.size_bytes);
        if (!hdr) {
          continue;
        }
        const std::string codec = sniff_codec(*hdr);
        if (codec.empty()) {
          continue;
        }
        out.push_back(WallpaperEntry{uri, e.name, codec});
      }
    }
    return out;
  }

  [[nodiscard]] std::optional<WallpaperEntry>
  resolve(std::string_view path_or_uri) const override {
    if (path_or_uri.empty()) {
      return std::nullopt;
    }
    const std::string path = strip_file_scheme(path_or_uri);
    if (path.empty() || !m_Vfs.exists(path) || m_Vfs.is_directory(path)) {
      return std::nullopt;
    }
    const auto hdr = read_sniff_bytes(m_Vfs, path, kSniffBytes + 1);
    std::string codec = hdr ? sniff_codec(*hdr) : std::string{};
    if (codec.empty() && hdr && hdr->size() == kSniffBytes) {
      // Retry full file in case a JPEG carries a large EXIF/ICC block > 64 KB.
      if (const auto full = m_Vfs.read_bytes(path)) {
        codec = sniff_codec(*full);
      }
    }
    if (codec.empty()) {
      return std::nullopt;
    }
    std::string name = std::filesystem::path(path).filename().string();
    if (name.empty()) {
      name = path;
    }
    return WallpaperEntry{to_file_uri(path), std::move(name), std::move(codec)};
  }

  [[nodiscard]] std::optional<std::vector<std::uint8_t>>
  load_bytes(std::string_view uri) const override {
    const std::string path = strip_file_scheme(uri);
    if (path.empty()) {
      return std::nullopt;
    }
    return m_Vfs.read_bytes(path);
  }

private:
  vfs::IVfsBackend &m_Vfs;
  std::vector<std::string> m_SearchDirs;
};

} // namespace

std::unique_ptr<IWallpaperBackend>
create_vfs_wallpaper_backend(vfs::IVfsBackend &vfs,
                             std::vector<std::string> search_dirs) {
  return std::make_unique<VfsWallpaperBackend>(vfs, std::move(search_dirs));
}

} // namespace giraffa::wm
