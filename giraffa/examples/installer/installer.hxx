#pragma once

#include <foundation/run_loop.hxx>
#include <nomad/install.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace giraffa::installer {

/// Where the engine's calls go (user-servers/native/libinstall): to the file
/// server, or off Nomad to disks in memory. Both run on the installer's thread.
struct System {
  std::function<bool(nm_install_io &)> open; ///< false: this is no installer's system
  std::function<void(nm_install_io &)> close;
};
#if defined(__nomad__)
[[nodiscard]] System this_system();
#endif

/// One reading of the disks.
struct Disks {
  std::vector<nm_fs_disk_row> rows;
  std::vector<nm_install_place> places;
  /// The places' numbers: a place that is still what it was keeps its own in
  /// the next reading, and no other ever gets it. From 1.
  std::vector<unsigned> ids;
  std::uint64_t least = 0; ///< bytes a place needs

  /// The index of the place with that number, or places.size().
  [[nodiscard]] std::size_t index_of(unsigned id) const;
};

struct State {
  enum class Phase {
    Looking,
    Choice,
    Work,
    Done,
    Failed, ///< `why`, `path`, `touched`
    Absent, ///< no installer here
  };
  Phase phase = Phase::Looking;
  Disks disks;
  nm_install_place place{}; ///< that is or was worked on, of `disks`
  bool by_default = true;
  nm_install_stage stage = NM_INSTALL_PLACE;
  std::uint64_t done = 0, total = 0;
  std::string path;

  bool stopping = false;
  bool stopped = false; ///< Failed because the user said so
  bool touched = false; ///< the place is no longer what it was
  std::string why;
};

/// The installation without its window. It answers at once: the engine works on
/// a thread of its own, and what comes of it is told on the loop's thread.
class Installer {
public:
  Installer(foundation::RunLoop &loop, System system, std::function<void()> changed);
  /// Ends an installation at its next step and waits for that.
  ~Installer();

  [[nodiscard]] const State &state() const noexcept { return m_Live->state; }

  void look();
  /// Reads the disks again while a place is being chosen; `changed` only when
  /// they are not what they were. Disks come when their drivers are ready.
  void refresh();
  /// Installs to the place `id`, if the disk still is what was shown.
  void install(unsigned id, bool by_default);
  void stop();

private:
  struct Live {
    State state;
    std::function<void()> changed;
    unsigned last_id = 0;
    bool refreshing = false;

    void take(Disks disks);
  };
  class Engine;

  foundation::RunLoop &m_Loop;
  std::shared_ptr<Live> m_Live; ///< the loop's; what comes late finds it gone
  std::shared_ptr<std::atomic<bool>> m_Stop = std::make_shared<std::atomic<bool>>(false);
  std::shared_ptr<Engine> m_Engine; ///< the queue's thread's
  std::unique_ptr<foundation::TaskQueue> m_Queue;
};

} // namespace giraffa::installer
