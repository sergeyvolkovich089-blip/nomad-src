#pragma once

#include <giraffa/vfs/vfs_backend.hxx>

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::vfs {

struct TrashedItem {
  std::string original_path;
  std::string storage_path;
  std::string display_name;
  std::string policy_name;
};

/// Portable, OS-agnostic Trash abstraction.
/// Decouples Filer/UI gestures from how soft-deleted files are marked on disk.
class ITrashPolicy {
public:
  virtual ~ITrashPolicy() = default;

  [[nodiscard]] virtual std::string_view policy_name() const noexcept = 0;

  /// Soft-deletes `path` and returns the stored trash handle/path on success.
  [[nodiscard]] virtual std::optional<TrashedItem>
  move_to_trash(std::string_view path) = 0;

  /// Restores a previously trashed item back to its original visible path.
  virtual bool restore(const TrashedItem &item) = 0;

  /// Returns true if `path` is currently marked as trashed under this policy.
  [[nodiscard]] virtual bool is_trashed(std::string_view path) const = 0;

  /// Lists trashed items inside `dir_path` (or inside the vault for VaultTrashPolicy).
  [[nodiscard]] virtual std::vector<TrashedItem>
  list_trashed(std::string_view dir_path) const = 0;
};

/// Puts the items named in `order` (storage paths, oldest first) at the end, in
/// that order, so that back() is the one trashed last. The rest stay in front:
/// the policies do not record when they were trashed.
void sort_by_trashing(std::vector<TrashedItem> &items,
                      const std::vector<std::string> &order);

/// Strategy 1 (100% portable): appends `.trashed` suffix (`file.txt` -> `file.txt.trashed`).
[[nodiscard]] std::unique_ptr<ITrashPolicy>
create_suffix_trash_policy(IVfsBackend &vfs,
                           std::string suffix = ".trashed");

/// Strategy 2 (preserves filename): tags `user.giraffa.trashed=1` xattr;
/// safely falls back to `.trashed` suffix if the underlying FS rejects xattr.
[[nodiscard]] std::unique_ptr<ITrashPolicy>
create_xattr_trash_policy(IVfsBackend &vfs,
                          std::string attr_name = "user.giraffa.trashed");

/// Strategy 3: moves files into a dedicated vault directory (`vault_dir`)
/// with companion `.meta` records storing original paths.
[[nodiscard]] std::unique_ptr<ITrashPolicy>
create_vault_trash_policy(IVfsBackend &vfs, std::string vault_dir);

/// Factory selecting policy by config name: `"suffix"`, `"xattr"`, or `"vault"`.
[[nodiscard]] std::unique_ptr<ITrashPolicy>
make_trash_policy(std::string_view policy_name, IVfsBackend &vfs,
                  std::string vault_dir = {});

} // namespace giraffa::vfs
