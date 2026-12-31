#pragma once

#include "packages.hxx"

#include <chrono>
#include <map>
#include <string>

namespace giraffa::store {

/// Writes a repository of made-up packages to `folder`. Gives its key.
std::string make_demo_repository(const std::string &folder, unsigned edition = 1);

/// In memory; an archive's first line says what it is.
class DemoPackages final : public IPackages {
public:
  DemoPackages(May may, std::chrono::milliseconds pause) : m_May(may), m_Pause(pause) {}

  May may() const override { return m_May; }
  foundation::Result<std::string> repositories() override;
  foundation::Result<std::string> installed() override;
  foundation::Result<std::string> index(const std::string &key) override;
  foundation::Result<void> set_repository(const std::string &file, const std::string &url,
                                          const std::string &key) override;
  foundation::Result<void> remove_repository(const std::string &key) override;
  foundation::Result<void> change(const std::vector<std::string> &files, const std::vector<std::string> &names,
                                  const Progress &progress, const Cancel &cancel) override;
  std::string folder_of(const std::string &name) const override { return m_Root + "/" + name; }

  /// A line of `installed()`.
  void put(const std::string &name, const std::string &version, const std::string &kind) {
    m_Installed[name] = name + "\t" + version + "\t" + kind + "\tdemo-" + name;
  }
  void set_root(std::string root) { m_Root = std::move(root); }

private:
  struct Kept {
    std::string url, body;
  };
  May m_May;
  std::chrono::milliseconds m_Pause;
  std::string m_Root = "/apps";
  std::map<std::string, Kept> m_Repositories;
  std::map<std::string, std::string> m_Installed;
};

} // namespace giraffa::store
