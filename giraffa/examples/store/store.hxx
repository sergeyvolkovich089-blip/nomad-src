#pragma once

#include "catalog.hxx"
#include "packages.hxx"

#include <foundation/net.hxx>
#include <foundation/run_loop.hxx>
#include <foundation/value.hxx>

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace giraffa::store {

/// What is being done to a package.
struct Task {
  enum class Phase { Waiting, Download, Install, Remove };
  Phase phase = Phase::Waiting;
  double part = -1; ///< 0..1; below 0: nobody knows
  std::shared_ptr<foundation::CancelFlag> cancel;
};

/// A repository as it answered, before it is added.
struct Offer {
  Index index;
  std::string url;
};

/// All that a window shows.
struct State {
  IPackages::May may = IPackages::May::Nothing;
  bool known = false; ///< the package manager answered at least once
  std::vector<Repository> repositories;
  Catalog catalog;
  InstalledList installed;
  std::map<std::string, std::string> windows; ///< installed program -> the id of its app
  std::map<std::string, Task> tasks;          ///< by package
  std::set<std::string> pictures;             ///< addresses that are loaded
  std::optional<Offer> offer;
  bool looking = false;    ///< for a repository
  bool refreshing = false; ///< the lists
  std::string note;
  bool note_bad = false;

  [[nodiscard]] Catalog::Entries updates() const { return catalog.updates(installed); }
  [[nodiscard]] const Repository *repository(std::string_view key) const;
};

/// The address an entry's picture is drawn by; "" for none.
[[nodiscard]] std::string picture_address(const Entry &entry);

/// The store without its window. It answers at once: what takes long is done on
/// threads of its own, one thing after another, and told on the loop's thread.
class Store {
public:
  struct Listener {
    std::function<void()> changed;
    std::function<void(const std::string &address, const foundation::Data &bytes, bool svg)> picture;
    std::function<void()> programs_changed; ///< for the desktop
  };

  /// `cache`: a folder for what is downloaded.
  Store(foundation::RunLoop &loop, std::unique_ptr<IPackages> packages, std::string cache, Listener listener);
  ~Store();
  Store(const Store &) = delete;

  [[nodiscard]] const State &state() const noexcept { return m_State; }

  /// Reads what is here, and gets new lists.
  void start();
  /// Whether another program changed something; for a timer.
  void look();
  void refresh(bool asked);

  /// The latest version of each, with what it needs.
  void install(const std::vector<std::string> &names);
  void remove(const std::string &name);
  void cancel(const std::string &name);

  void ask_repository(std::string_view typed);
  void accept_offer();
  void drop_offer();
  void forget(const std::string &key);

  void want_picture(const Entry &entry);
  void say(std::string note, bool bad);
  /// What was said is over: the user went on.
  void hush();

private:
  struct Reading {
    foundation::Result<void> outcome;
    std::string repositories_text, installed_text;
    std::vector<Repository> repositories;
    std::vector<Index> indexes;
    InstalledList installed;
    std::map<std::string, std::string> windows;
  };

  void work(std::function<foundation::Result<void>()> job, std::function<void(const foundation::Result<void> &)> done);
  static std::optional<Reading> read(IPackages &packages, const std::optional<std::string> &repositories,
                                     const std::optional<std::string> &installed);
  void take(std::optional<Reading> reading);
  void read_again();

  foundation::RunLoop &m_Loop;
  std::shared_ptr<IPackages> m_Packages; ///< used on m_Work's thread
  std::string m_Cache;
  Listener m_Listener;
  State m_State;
  std::optional<std::string> m_RepositoriesText, m_InstalledText; ///< as they were read last
  unsigned m_Busy = 0; ///< jobs given to m_Work
  std::shared_ptr<foundation::CancelFlag> m_Ending = std::make_shared<foundation::CancelFlag>();
  std::set<std::string> m_Asked; ///< pictures
  // The last ones: their threads end first.
  foundation::TaskQueue m_Work;
  foundation::TaskQueue m_Pictures;
};

} // namespace giraffa::store
