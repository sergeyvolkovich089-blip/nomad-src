#pragma once

#include <foundation/result.hxx>

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

/// What the repositories offer. The texts are srv-pkg's (proto/pkg.nidl), the
/// index is described in npkg/format/src/index.rs; srv-pkg has checked its
/// signature before it gives it out.
namespace giraffa::store {

/// A package of a repository.
struct Entry {
  std::string name; ///< of the package; `title` is for people
  std::string version;
  std::string kind; ///< app, library, widget, datatype, theme
  std::string file; ///< from the folder of the index
  std::uint64_t size = 0;
  std::string sha256;
  std::string icon; ///< a file as well; ""
  std::string icon_sha256;
  std::string title, summary, description, developer, category;
  std::uint64_t grants = 0; ///< services its programs ask for, a bit each
  std::vector<std::string> needs;
  bool featured = false;
  std::string repository; ///< its key

  bool operator==(const Entry &) const = default;
};

struct Index {
  std::string name, about, key;
  std::uint64_t serial = 0, time = 0;
  std::vector<Entry> entries;
};

struct Repository {
  std::string key; ///< hexadecimal; it is the repository
  std::uint64_t serial = 0, made = 0, seen = 0, packages = 0;
  std::string url, name, about;

  bool operator==(const Repository &) const = default;
};

struct Installed {
  std::string version, kind, id;

  bool operator==(const Installed &) const = default;
};
using InstalledList = std::map<std::string, Installed>;

[[nodiscard]] foundation::Result<Index> parse_index(std::string_view text);
[[nodiscard]] std::vector<Repository> parse_repositories(std::string_view text);
[[nodiscard]] InstalledList parse_installed(std::string_view text);

/// Below, at or above 0. As the package manager compares: numbers count as
/// numbers, and `2.0-rc1` is before `2.0`.
[[nodiscard]] int compare_versions(std::string_view a, std::string_view b);
/// A key as people compare it: `1a2b 3c4d ...`; "" for what is no key.
[[nodiscard]] std::string fingerprint(std::string_view key);
/// The address of `file` in the repository at `url`, a folder or http://.
[[nodiscard]] std::string address(std::string_view url, std::string_view file);
/// What the user typed as a repository's address; "" if it cannot be one.
[[nodiscard]] std::string repository_address(std::string_view typed);

/// The latest version of each package of all repositories. Of two that have the
/// same one the earlier repository counts.
class Catalog {
public:
  Catalog() = default;
  explicit Catalog(const std::vector<Index> &indexes);

  using Entries = std::vector<const Entry *>;

  [[nodiscard]] const Entry *find(std::string_view name) const;
  /// What people look for, in the order of their titles: no libraries.
  [[nodiscard]] Entries shown() const;
  [[nodiscard]] Entries featured() const;
  [[nodiscard]] Entries in(std::string_view category) const;
  [[nodiscard]] std::vector<std::string> categories() const;
  /// Those with all of the words, the ones that have them in the title first.
  [[nodiscard]] Entries search(std::string_view words) const;
  /// Installed packages with a later version here. A library's comes with the
  /// program that wants it.
  [[nodiscard]] Entries updates(const InstalledList &installed) const;
  /// What to fetch to have `names`, what they need first. Installed ones are
  /// left alone, unless named, or a library in another version: a program is
  /// tied to the very library it was built with.
  [[nodiscard]] foundation::Result<Entries> plan(const std::vector<std::string> &names,
                                                 const InstalledList &installed) const;

private:
  std::map<std::string, Entry, std::less<>> m_Entries;
};

} // namespace giraffa::store
