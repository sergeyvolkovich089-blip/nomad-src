#pragma once

#include <giraffa/objects/datatype_abi.h>
#include <giraffa/objects/library_loader.hxx>
#include <giraffa/objects/presentations.hxx>

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::objects {

struct LoadedDatatype {
  std::string id;
  std::string name;
  std::string mime_type;
  std::string superclass;
  std::string extension_hint;
  std::string module_path;
  const GiraffaDatatypeVTable *vtable = nullptr;
  std::shared_ptr<IDynamicLibrary> library; // keeps module mapped while referenced
};

struct DecodedRgba {
  std::uint32_t width = 0;
  std::uint32_t height = 0;
  std::vector<std::uint8_t> rgba;
};

/// AmigaOS-style DataTypes registry: loads external `.datatype` plugin modules
/// through a pluggable `IDynamicLibraryLoader` (POSIX `dlopen`, GiraffaOS
/// `OpenLibrary`, or an in-memory mock loader).
///
/// Loaded plugins stay alive via `shared_ptr<IDynamicLibrary>` so callers that
/// wrap a datatype in e.g. `raster::IImageDecoder` cannot dangle.
class DatatypeRegistry {
public:
  explicit DatatypeRegistry(std::shared_ptr<const IDynamicLibraryLoader> loader);
  ~DatatypeRegistry() = default;

  /// Loads a single `.datatype` module by path. Returns false if ABI mismatches
  /// or loading fails (populates optional `out_error`).
  bool load_module(std::string_view path, std::string *out_error = nullptr);

  /// Registers a static/built-in vtable directly (no dynamic library needed).
  bool register_vtable(const GiraffaDatatypeVTable *vtable,
                       std::string module_path = "<builtin>",
                       std::shared_ptr<IDynamicLibrary> library = nullptr);

  /// Registers every loaded datatype's `mime_type -> superclass` edge into `types`.
  void register_subtypes_into(TypeRegistry &types) const;

  [[nodiscard]] const std::vector<LoadedDatatype> &all() const noexcept {
    return m_Datatypes;
  }

  /// Finds the first datatype whose `sniff()` accepts `bytes` (latest-loaded first).
  [[nodiscard]] const LoadedDatatype *
  identify(std::span<const std::uint8_t> bytes) const noexcept;

  /// Finds a loaded datatype by `id` or `mime_type`.
  [[nodiscard]] const LoadedDatatype *find(std::string_view id_or_mime) const noexcept;

  /// Decodes `bytes` to RGBA8888 using `dt` (returns std::nullopt if unsupported).
  [[nodiscard]] static std::optional<DecodedRgba>
  decode_rgba(const LoadedDatatype &dt, std::span<const std::uint8_t> bytes);

  /// Produces a short human-readable summary using `dt` (empty if unsupported).
  [[nodiscard]] static std::string
  summarize(const LoadedDatatype &dt, std::span<const std::uint8_t> bytes);

private:
  std::shared_ptr<const IDynamicLibraryLoader> m_Loader;
  std::vector<LoadedDatatype> m_Datatypes;
};

} // namespace giraffa::objects
