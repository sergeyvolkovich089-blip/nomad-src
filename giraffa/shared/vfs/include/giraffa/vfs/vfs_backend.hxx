#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::vfs {

enum class EntryKind : std::uint8_t {
  File = 0,
  Directory = 1,
};

struct DirEntry {
  std::string name;
  std::string full_path;
  EntryKind kind = EntryKind::File;
  std::uint64_t size_bytes = 0;
  std::string mime_type;
};

/// OS-agnostic Virtual File System HAL.
/// Allows Giraffa Filer, ITrashPolicy, Shredder, and ProjectSnapshot to run
/// identically on POSIX/Linux, custom OS kernels, or pure in-memory tests.
class IVfsBackend {
public:
  virtual ~IVfsBackend() = default;

  [[nodiscard]] virtual bool exists(std::string_view path) const = 0;
  [[nodiscard]] virtual bool is_directory(std::string_view path) const = 0;
  [[nodiscard]] virtual std::vector<DirEntry>
  list_dir(std::string_view dir_path) const = 0;

  [[nodiscard]] virtual std::optional<std::vector<std::uint8_t>>
  read_bytes(std::string_view path) const = 0;

  virtual bool write_bytes(std::string_view path,
                           std::span<const std::uint8_t> data) = 0;

  virtual bool mkdir_p(std::string_view dir_path) = 0;
  virtual bool rename(std::string_view from_path, std::string_view to_path) = 0;
  virtual bool remove_file(std::string_view path) = 0;

  /// Permanent wipe: overwrites file payload `passes` times before unlinking.
  virtual bool shred_file(std::string_view path, std::uint32_t passes = 3) = 0;

  /// Optional extended attributes (xattr). Returns false if unsupported by FS.
  virtual bool set_xattr(std::string_view path, std::string_view name,
                         std::string_view value) = 0;
  [[nodiscard]] virtual std::optional<std::string>
  get_xattr(std::string_view path, std::string_view name) const = 0;
  virtual bool remove_xattr(std::string_view path, std::string_view name) = 0;

  // ---- Named file forks (flat list of extra data streams per file) ----
  //
  // GiraffaOS stores e.g. an app's manifest and state icons as forks of its
  // executable: `//applications/PGZip/PGZIP.exec::file.mf`, `::active.ico`.
  // The fork name is always a separate argument: `path` never contains `::`
  // (`:` is a legal filename character on Linux). Only the URI layer and the
  // custom-OS backend parse `file::fork` strings, see split_fork_path().
  //
  // Contract for backends that support forks: rename() moves all forks with
  // the file, remove_file() drops them, shred_file() overwrites and drops
  // every fork as well as the main stream.
  // Backends without forks (e.g. Linux LocalFs) keep these defaults.

  [[nodiscard]] virtual bool supports_forks() const noexcept { return false; }

  /// Fork names of `path`, sorted. Empty if none or unsupported.
  [[nodiscard]] virtual std::vector<std::string>
  list_forks(std::string_view /*path*/) const {
    return {};
  }

  [[nodiscard]] virtual std::optional<std::vector<std::uint8_t>>
  read_fork(std::string_view /*path*/, std::string_view /*fork*/) const {
    return std::nullopt;
  }

  /// Creates or replaces a fork. The file itself must already exist.
  virtual bool write_fork(std::string_view /*path*/, std::string_view /*fork*/,
                          std::span<const std::uint8_t> /*data*/) {
    return false;
  }

  virtual bool remove_fork(std::string_view /*path*/,
                           std::string_view /*fork*/) {
    return false;
  }
};

/// `file::fork` split at the LAST `::` (fork names are flat). `fork` is empty
/// when the string has no fork part. Use only for GiraffaOS-style paths and
/// URIs, never for host (Linux) paths.
struct ForkPath {
  std::string file;
  std::string fork;
};
[[nodiscard]] ForkPath split_fork_path(std::string_view path);

/// Infers a Giraffa semantic/MIME type from filename extension and entry kind.
[[nodiscard]] std::string infer_mime_type(std::string_view filename,
                                          EntryKind kind);

/// Pure C++ in-memory VFS (zero OS syscalls, full xattr support for tests/bring-up).
[[nodiscard]] std::unique_ptr<IVfsBackend> create_in_memory_vfs();

/// Host filesystem VFS backed by std::filesystem (and POSIX xattr when available).
[[nodiscard]] std::unique_ptr<IVfsBackend> create_local_fs_vfs();

} // namespace giraffa::vfs
