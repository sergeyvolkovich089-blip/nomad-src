#include <giraffa/vfs/trash_policy.hxx>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <unordered_set>
#include <utility>

namespace giraffa::vfs {

namespace {

std::string_view strip_trailing_slashes(std::string_view path) {
  while (path.size() > 1 && path.back() == '/') {
    path.remove_suffix(1);
  }
  return path;
}

std::string parent_dir_str(std::string_view path) {
  path = strip_trailing_slashes(path);
  const std::size_t pos = path.rfind('/');
  if (pos == std::string_view::npos) return {};
  if (pos == 0) return "/";
  return std::string(path.substr(0, pos));
}

std::string basename_str(std::string_view path) {
  path = strip_trailing_slashes(path);
  const std::size_t pos = path.rfind('/');
  return (pos == std::string_view::npos) ? std::string(path)
                                         : std::string(path.substr(pos + 1));
}

// ============================================================================
// 1. SuffixTrashPolicy: `file.txt` -> `file.txt.trashed` (100% portable!)
// ============================================================================
class SuffixTrashPolicy final : public ITrashPolicy {
public:
  SuffixTrashPolicy(IVfsBackend &vfs, std::string suffix)
      : m_Vfs(vfs), m_Suffix(std::move(suffix)) {}

  std::string_view policy_name() const noexcept override { return "suffix"; }

  std::optional<TrashedItem> move_to_trash(std::string_view path) override {
    path = strip_trailing_slashes(path);
    if (path.empty() || path == "/" || !m_Vfs.exists(path) || is_trashed(path)) {
      return std::nullopt;
    }
    // A second `file.txt` becomes `file.txt.~1.trashed`. A name that ends like
    // that by itself always gets a number, so original_of() can take one off.
    std::string dst;
    if (split_number(path).size() == path.size()) {
      dst = std::string(path) + m_Suffix;
    }
    for (std::uint64_t n = 1; (dst.empty() || m_Vfs.exists(dst)) && n < 10000; ++n) {
      dst = std::string(path) + ".~" + std::to_string(n) + m_Suffix;
    }
    if (m_Vfs.exists(dst)) {
      return std::nullopt;
    }
    if (!m_Vfs.rename(path, dst)) {
      return std::nullopt;
    }
    TrashedItem item;
    item.original_path = std::string(path);
    item.storage_path = std::move(dst);
    item.display_name = basename_str(path);
    item.policy_name = "suffix";
    return item;
  }

  bool restore(const TrashedItem &item) override {
    if (!m_Vfs.exists(item.storage_path) || m_Vfs.exists(item.original_path)) {
      return false;
    }
    return m_Vfs.rename(item.storage_path, item.original_path);
  }

  bool is_trashed(std::string_view path) const override {
    return path.size() > m_Suffix.size() && path.ends_with(m_Suffix);
  }

  std::vector<TrashedItem>
  list_trashed(std::string_view dir_path) const override {
    std::vector<TrashedItem> out;
    for (const auto &e : m_Vfs.list_dir(dir_path)) {
      if (is_trashed(e.full_path)) {
        out.push_back(item_at(e.full_path));
      }
    }
    return out;
  }

  /// The item stored at `storage_path`, for which is_trashed() holds.
  TrashedItem item_at(const std::string &storage_path) const {
    TrashedItem item;
    item.storage_path = storage_path;
    item.original_path = std::string(split_number(
        std::string_view(storage_path).substr(0, storage_path.size() - m_Suffix.size())));
    item.display_name = basename_str(item.original_path);
    item.policy_name = "suffix";
    return item;
  }

private:
  /// `path` without a `.~<number>` at its end.
  static std::string_view split_number(std::string_view path) {
    const auto last = path.find_last_not_of("0123456789");
    if (last == std::string_view::npos || last + 1 == path.size() || last < 2 ||
        path.substr(last - 1, 2) != ".~" || path[last - 2] == '/') {
      return path;
    }
    return path.substr(0, last - 1);
  }

  IVfsBackend &m_Vfs;
  std::string m_Suffix;
};

// ============================================================================
// 2. XattrTrashPolicy: tags `user.giraffa.trashed=1` (fallback to `.trashed`)
// ============================================================================
class XattrTrashPolicy final : public ITrashPolicy {
public:
  XattrTrashPolicy(IVfsBackend &vfs, std::string attr_name)
      : m_Vfs(vfs), m_AttrName(std::move(attr_name)),
        m_Fallback(vfs, ".trashed") {}

  std::string_view policy_name() const noexcept override { return "xattr"; }

  std::optional<TrashedItem> move_to_trash(std::string_view path) override {
    if (!m_Vfs.exists(path) || is_trashed(path)) {
      return std::nullopt;
    }
    if (m_Vfs.set_xattr(path, m_AttrName, "1")) {
      TrashedItem item;
      item.original_path = std::string(path);
      item.storage_path = std::string(path);
      item.display_name = basename_str(path);
      item.policy_name = "xattr";
      return item;
    }
    // Portable fallback if host FS (e.g. tmpfs without xattr) rejects setxattr
    return m_Fallback.move_to_trash(path);
  }

  bool restore(const TrashedItem &item) override {
    if (item.policy_name == "suffix") {
      return m_Fallback.restore(item);
    }
    if (!m_Vfs.exists(item.storage_path)) {
      return false;
    }
    return m_Vfs.remove_xattr(item.storage_path, m_AttrName);
  }

  bool is_trashed(std::string_view path) const override {
    if (auto v = m_Vfs.get_xattr(path, m_AttrName); v && *v == "1") {
      return true;
    }
    return m_Fallback.is_trashed(path);
  }

  std::vector<TrashedItem>
  list_trashed(std::string_view dir_path) const override {
    std::vector<TrashedItem> out;
    for (const auto &e : m_Vfs.list_dir(dir_path)) {
      if (auto v = m_Vfs.get_xattr(e.full_path, m_AttrName); v && *v == "1") {
        TrashedItem item;
        item.original_path = e.full_path;
        item.storage_path = e.full_path;
        item.display_name = e.name;
        item.policy_name = "xattr";
        out.push_back(std::move(item));
      } else if (m_Fallback.is_trashed(e.full_path)) {
        out.push_back(m_Fallback.item_at(e.full_path));
      }
    }
    return out;
  }

private:
  IVfsBackend &m_Vfs;
  std::string m_AttrName;
  SuffixTrashPolicy m_Fallback;
};

// ============================================================================
// 3. VaultTrashPolicy: relocates into dedicated vault dir + `.meta` sidecar
// ============================================================================
class VaultTrashPolicy final : public ITrashPolicy {
public:
  VaultTrashPolicy(IVfsBackend &vfs, std::string vault_dir)
      : m_Vfs(vfs), m_VaultDir(std::move(vault_dir)), m_Fallback(vfs, ".trashed") {
    while (m_VaultDir.size() > 1 && m_VaultDir.back() == '/') {
      m_VaultDir.pop_back();
    }
  }

  std::string_view policy_name() const noexcept override { return "vault"; }

  std::optional<TrashedItem> move_to_trash(std::string_view path) override {
    path = strip_trailing_slashes(path);
    if (path.empty() || path == "/" || !m_Vfs.exists(path) || is_trashed(path)) {
      return std::nullopt;
    }
    m_Vfs.mkdir_p(m_VaultDir);
    const std::string name = basename_str(path);
    if (name.empty()) {
      return std::nullopt;
    }
    const auto ts = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
    std::string dst;
    for (int attempt = 0; attempt < 1000; ++attempt) {
      const std::uint64_t id = s_Counter.fetch_add(1, std::memory_order_relaxed);
      std::string cand = m_VaultDir + "/" + std::to_string(ts) + "_" +
                         std::to_string(id) + "_" + name;
      if (!m_Vfs.exists(cand) && !m_Vfs.exists(cand + ".meta")) {
        dst = std::move(cand);
        break;
      }
    }
    if (dst.empty()) {
      return std::nullopt;
    }

    // The note about where the file belongs goes first: without it the file
    // could never be offered for restoring.
    const std::string meta_path = dst + ".meta";
    const std::string meta_txt(path);
    const std::span<const std::uint8_t> bytes(
        reinterpret_cast<const std::uint8_t *>(meta_txt.data()),
        meta_txt.size());
    if (!m_Vfs.write_bytes(meta_path, bytes) || !m_Vfs.rename(path, dst)) {
      // The vault is full or on another disk (a USB stick, /tmp): keep the
      // file where it is, under the suffix.
      (void)m_Vfs.remove_file(meta_path);
      return m_Fallback.move_to_trash(path);
    }

    TrashedItem item;
    item.original_path = std::string(path);
    item.storage_path = dst;
    item.display_name = name;
    item.policy_name = "vault";
    return item;
  }

  bool restore(const TrashedItem &item) override {
    if (item.policy_name == "suffix") {
      return m_Fallback.restore(item);
    }
    if (!m_Vfs.exists(item.storage_path) || m_Vfs.exists(item.original_path)) {
      return false;
    }
    const bool ok = m_Vfs.rename(item.storage_path, item.original_path);
    if (ok) {
      (void)m_Vfs.remove_file(item.storage_path + ".meta");
    }
    return ok;
  }

  bool is_trashed(std::string_view path) const override {
    return path.starts_with(m_VaultDir + "/") || m_Fallback.is_trashed(path);
  }

  std::vector<TrashedItem>
  list_trashed(std::string_view dir_path) const override {
    const std::string filter_dir(strip_trailing_slashes(dir_path));
    std::vector<TrashedItem> out;
    if (!filter_dir.empty()) {
      out = m_Fallback.list_trashed(filter_dir);
    }
    if (!m_Vfs.exists(m_VaultDir)) {
      return out;
    }
    const auto entries = m_Vfs.list_dir(m_VaultDir);
    std::unordered_set<std::string_view> names;
    for (const auto &e : entries) {
      names.insert(e.name);
    }
    for (const auto &e : entries) {
      // `x.meta` is the note about `x`; a file of the user may be called so too.
      constexpr std::string_view kMeta = ".meta";
      if (e.name.ends_with(kMeta) &&
          names.contains(std::string_view(e.name).substr(0, e.name.size() - kMeta.size()))) {
        continue;
      }
      TrashedItem item;
      item.storage_path = e.full_path;
      item.policy_name = "vault";
      if (auto meta = m_Vfs.read_bytes(e.full_path + ".meta")) {
        item.original_path.assign(reinterpret_cast<const char *>(meta->data()),
                                  meta->size());
        item.display_name = basename_str(item.original_path);
      } else {
        item.original_path = e.full_path;
        item.display_name = e.name;
      }
      if (!filter_dir.empty() && parent_dir_str(item.original_path) != filter_dir) {
        continue;
      }
      out.push_back(std::move(item));
    }
    return out;
  }

private:
  IVfsBackend &m_Vfs;
  std::string m_VaultDir;
  SuffixTrashPolicy m_Fallback;
  static inline std::atomic<std::uint64_t> s_Counter{1};
};

} // namespace

void sort_by_trashing(std::vector<TrashedItem> &items,
                      const std::vector<std::string> &order) {
  // A storage path can come twice (trashed, restored, trashed): the last counts.
  const auto when = [&](const TrashedItem &item) {
    const auto it = std::find(order.rbegin(), order.rend(), item.storage_path);
    return order.rend() - it;
  };
  std::stable_sort(items.begin(), items.end(),
                   [&](const TrashedItem &a, const TrashedItem &b) {
                     return when(a) < when(b);
                   });
}

std::unique_ptr<ITrashPolicy> create_suffix_trash_policy(IVfsBackend &vfs,
                                                         std::string suffix) {
  return std::make_unique<SuffixTrashPolicy>(vfs, std::move(suffix));
}

std::unique_ptr<ITrashPolicy>
create_xattr_trash_policy(IVfsBackend &vfs, std::string attr_name) {
  return std::make_unique<XattrTrashPolicy>(vfs, std::move(attr_name));
}

std::unique_ptr<ITrashPolicy>
create_vault_trash_policy(IVfsBackend &vfs, std::string vault_dir) {
  return std::make_unique<VaultTrashPolicy>(vfs, std::move(vault_dir));
}

std::unique_ptr<ITrashPolicy> make_trash_policy(std::string_view policy_name,
                                                IVfsBackend &vfs,
                                                std::string vault_dir) {
  if (policy_name == "xattr") {
    return create_xattr_trash_policy(vfs);
  }
  if (policy_name == "vault") {
    return create_vault_trash_policy(vfs, std::move(vault_dir));
  }
  return create_suffix_trash_policy(vfs);
}

} // namespace giraffa::vfs
