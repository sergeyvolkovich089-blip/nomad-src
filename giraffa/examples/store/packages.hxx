#pragma once

#include "catalog.hxx"

#include <foundation/net.hxx>
#include <foundation/result.hxx>

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace giraffa::store {

/// The package manager. Used on one thread; what changes something waits until
/// it is done.
class IPackages {
public:
  enum class May { Nothing, Look, Change };
  /// The part of the work that is done, 0..1; below 0 when nobody knows.
  using Progress = std::function<void(double)>;
  using Cancel = std::shared_ptr<const foundation::CancelFlag>;

  virtual ~IPackages() = default;

  [[nodiscard]] virtual May may() const = 0;
  /// Both as texts of srv-pkg.
  [[nodiscard]] virtual foundation::Result<std::string> repositories() = 0;
  [[nodiscard]] virtual foundation::Result<std::string> installed() = 0;
  /// The list of the repository with this key.
  [[nodiscard]] virtual foundation::Result<std::string> index(const std::string &key) = 0;

  /// The downloaded index `file` of the repository `key`, found at `url`.
  virtual foundation::Result<void> set_repository(const std::string &file, const std::string &url,
                                                  const std::string &key) = 0;
  virtual foundation::Result<void> remove_repository(const std::string &key) = 0;
  /// Puts in the archives and takes out the packages named, all or nothing.
  virtual foundation::Result<void> change(const std::vector<std::string> &files, const std::vector<std::string> &names,
                                          const Progress &progress, const Cancel &cancel) = 0;

  /// The folder an installed program lies in.
  [[nodiscard]] virtual std::string folder_of(const std::string &name) const { return "/apps/" + name; }
};

/// This system's; null where there is none.
[[nodiscard]] std::unique_ptr<IPackages> system_packages();

} // namespace giraffa::store
