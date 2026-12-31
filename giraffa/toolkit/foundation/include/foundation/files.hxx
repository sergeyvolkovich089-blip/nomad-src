#pragma once

#include <foundation/date.hxx>
#include <foundation/result.hxx>
#include <foundation/value.hxx>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

/// Files by paths in UTF-8 with "/".
namespace foundation::files {

struct Info {
  std::string name;
  std::string path;
  bool directory = false;
  std::uint64_t size = 0;
  Date modified;
};

/// Reading stops with Error::TooLarge at `limit` bytes.
[[nodiscard]] Result<Data> read(const std::string &path, std::uint64_t limit = 256U << 20);
/// Its first `limit` bytes, or all of a shorter one.
[[nodiscard]] Result<Data> read_head(const std::string &path, std::size_t limit);
[[nodiscard]] Result<std::string> read_text(const std::string &path, std::uint64_t limit = 64U << 20);
/// The file changes whole or not at all: the new one is written beside it and
/// takes its name. Missing folders are made.
[[nodiscard]] Result<void> write(const std::string &path, const Data &bytes);
[[nodiscard]] Result<void> write(const std::string &path, std::string_view text);

[[nodiscard]] bool exists(const std::string &path);
[[nodiscard]] Result<Info> info(const std::string &path);
/// By name.
[[nodiscard]] Result<std::vector<Info>> list(const std::string &folder);
[[nodiscard]] Result<void> make_folder(const std::string &path); ///< with those above it
[[nodiscard]] Result<void> move(const std::string &from, const std::string &to);
/// A folder with all that is in it.
[[nodiscard]] Result<void> remove(const std::string &path);

enum class Place {
  Home,
  Documents,
  Downloads,
  State,    ///< what a program keeps for itself
  Settings, ///< files of `Preferences`
  Cache,    ///< may be deleted at any time
  Temporary,
};
/// The user's folder of that kind; it may not be there yet.
[[nodiscard]] std::string folder(Place place);

/// "a/b" + "c" -> "a/b/c"; an absolute `name` stays as it is.
[[nodiscard]] std::string join(std::string_view folder, std::string_view name);
[[nodiscard]] std::string name_of(std::string_view path);
[[nodiscard]] std::string extension_of(std::string_view path); ///< ".txt", in small letters

} // namespace foundation::files
