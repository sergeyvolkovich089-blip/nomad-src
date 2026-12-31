#include <giraffa/vfs/thumbnail_backend.hxx>

#include <algorithm>
#include <cctype>
#include <filesystem>

namespace giraffa::vfs {

namespace {

std::string to_upper_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char ch : s) {
    out.push_back(static_cast<char>(std::toupper(ch)));
  }
  return out;
}

std::string to_lower_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char ch : s) {
    out.push_back(static_cast<char>(std::tolower(ch)));
  }
  return out;
}

bool is_previewable_image(std::string_view mime, std::string_view ext_lower) {
  return mime == "image/png" || mime == "image/jpeg" ||
         mime == "image/svg+xml" || mime == "image/bmp" ||
         ext_lower == ".png" || ext_lower == ".jpg" || ext_lower == ".jpeg" ||
         mime == "image/webp" || ext_lower == ".svg" || ext_lower == ".bmp" ||
         ext_lower == ".webp" || mime == "image/gif" || ext_lower == ".gif";
}

/// FNV-1a: a stable "random" order of a folder's pictures. The same folder
/// always shows the same pictures, so previews do not jump on every repaint.
std::uint64_t stable_hash(std::string_view a, std::string_view b) {
  std::uint64_t h = 1469598103934665603ULL;
  for (const auto part : {a, std::string_view("/"), b}) {
    for (const char c : part) {
      h ^= static_cast<unsigned char>(c);
      h *= 1099511628211ULL;
    }
  }
  // splitmix64 finalizer: spreads small input differences over all bits so
  // folders with similar paths still get unrelated orders.
  h ^= h >> 30U;
  h *= 0xBF58476D1CE4E5B9ULL;
  h ^= h >> 27U;
  h *= 0x94D049BB133111EBULL;
  h ^= h >> 31U;
  return h;
}

bool is_hidden_or_trashed(std::string_view name) {
  return name.empty() || name.front() == '.' || name.ends_with(".trashed");
}

class StubThumbnailBackend final : public IThumbnailBackend {
public:
  [[nodiscard]] std::string_view backend_name() const noexcept override {
    return "stub";
  }

  [[nodiscard]] ThumbnailResult
  request_thumbnail(const IVfsBackend & /*vfs*/, const DirEntry &entry,
                    std::uint32_t max_width,
                    std::uint32_t max_height) const override {
    ThumbnailResult res;
    res.width = max_width;
    res.height = max_height;

    if (entry.kind == EntryKind::Directory) {
      res.kind = ThumbnailKind::Badge;
      res.badge = "DIR";
      res.accent_hex = "#EAD39C";
      return res;
    }

    const std::string ext =
        std::filesystem::path(entry.name).extension().string();
    const std::string ext_lower = to_lower_ascii(ext);
    const std::string ext_tag =
        ext.size() > 1 ? to_upper_ascii(ext.substr(1, 5)) : "FILE";

    if (is_previewable_image(entry.mime_type, ext_lower) &&
        !entry.full_path.empty()) {
      res.kind = ThumbnailKind::ImageUri;
      res.uri = (entry.full_path.find("://") != std::string::npos)
                    ? entry.full_path
                    : ("file://" + entry.full_path);
      res.badge = ext_tag;
      res.accent_hex = "#7DC399";
      return res;
    }

    res.kind = ThumbnailKind::Badge;
    res.badge = ext_tag;

    if (ext_lower == ".giraffa-project" ||
        entry.mime_type == "giraffa/project.snapshot") {
      res.badge = "PROJ";
      res.accent_hex = "#7798BD";
    } else if (ext_lower == ".md" || ext_lower == ".txt" ||
               entry.mime_type == "text/markdown") {
      res.accent_hex = "#C2DEC9";
    } else if (ext_lower == ".cxx" || ext_lower == ".cpp" ||
               ext_lower == ".hxx" || ext_lower == ".hpp" ||
               ext_lower == ".c" || ext_lower == ".h" ||
               ext_lower == ".py" || ext_lower == ".rs") {
      res.accent_hex = "#ADA8CE";
    } else if (ext_lower == ".html" || ext_lower == ".css" ||
               ext_lower == ".json" || ext_lower == ".conf" ||
               ext_lower == ".toml") {
      res.accent_hex = "#E5B887";
    } else {
      res.accent_hex = "#96A3B8";
    }
    return res;
  }

  [[nodiscard]] FolderPreview
  preview_folder(const IVfsBackend &vfs, std::string_view dir_path,
                 std::size_t max_items,
                 std::uint32_t thumb_size) const override {
    FolderPreview out;
    if (!vfs.is_directory(dir_path)) {
      return out;
    }

    auto entries = vfs.list_dir(dir_path);
    std::vector<DirEntry> visible;
    visible.reserve(entries.size());
    for (auto &e : entries) {
      if (!is_hidden_or_trashed(e.name)) {
        visible.push_back(std::move(e));
      }
    }
    out.total_items = visible.size();

    // Pictures first, in a stable pseudo-random order (the folder icon shows a
    // couple of them peeking out), then other files by name, then folders.
    auto rank = [](const DirEntry &e) {
      if (e.kind != EntryKind::File) return 2;
      const std::string ext =
          to_lower_ascii(std::filesystem::path(e.name).extension().string());
      return is_previewable_image(e.mime_type, ext) ? 0 : 1;
    };
    const std::string dir(dir_path);
    std::stable_sort(visible.begin(), visible.end(),
                     [&](const DirEntry &a, const DirEntry &b) {
                       const int ra = rank(a);
                       const int rb = rank(b);
                       if (ra != rb) {
                         return ra < rb;
                       }
                       if (ra == 0) {
                         return stable_hash(dir, a.name) < stable_hash(dir, b.name);
                       }
                       return a.name < b.name;
                     });

    const std::size_t take = std::min(max_items, visible.size());
    out.items.reserve(take);
    for (std::size_t i = 0; i < take; ++i) {
      FolderPreviewItem item;
      item.name = visible[i].name;
      item.kind = visible[i].kind;
      item.thumbnail =
          request_thumbnail(vfs, visible[i], thumb_size, thumb_size);
      out.items.push_back(std::move(item));
    }
    return out;
  }
};

} // namespace

std::unique_ptr<IThumbnailBackend> create_stub_thumbnail_backend() {
  return std::make_unique<StubThumbnailBackend>();
}

} // namespace giraffa::vfs
