#pragma once

#include <memory>
#include <string>
#include <string_view>

namespace giraffa::objects {

/// Handle to a single dynamically loaded plugin/library module.
/// Unloads the underlying module on destruction (when supported by the OS).
class IDynamicLibrary {
public:
  virtual ~IDynamicLibrary() = default;

  /// Resolves an exported symbol by C name; returns nullptr if absent.
  [[nodiscard]] virtual void *symbol(std::string_view name) noexcept = 0;

  [[nodiscard]] virtual std::string_view path() const noexcept = 0;
};

/// OS-agnostic dynamic library loader HAL.
///
/// Decouples plugin registries (such as AmigaOS-style DataTypes) from how the
/// host OS loads executable modules:
///   - Linux / POSIX: `dlopen` / `dlsym` / `dlclose` (`create_posix_library_loader`)
///   - GiraffaOS: custom kernel/exec `OpenLibrary` / module loader implementation
///   - Unit tests / static builds: pure in-memory mock loader
class IDynamicLibraryLoader {
public:
  virtual ~IDynamicLibraryLoader() = default;

  [[nodiscard]] virtual std::string_view loader_name() const noexcept = 0;

  /// Loads the library at `path` and returns a handle, or nullptr on failure.
  [[nodiscard]] virtual std::unique_ptr<IDynamicLibrary>
  open(std::string_view path, std::string *out_error = nullptr) const = 0;
};

/// Default POSIX (`dlopen`) loader. Returns nullptr on platforms without `dlopen`.
[[nodiscard]] std::unique_ptr<IDynamicLibraryLoader>
create_posix_library_loader();

} // namespace giraffa::objects
