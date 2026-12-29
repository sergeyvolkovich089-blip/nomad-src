#include "installer.hxx"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <utility>

namespace giraffa::installer {

namespace {

using Phase = State::Phase;

/// The same disk or partition. Whether it is mounted, and as what, is no matter.
bool same_row(nm_fs_disk_row a, nm_fs_disk_row b) {
  for (auto *row : {&a, &b}) {
    row->flags &= ~static_cast<std::uint32_t>(NM_FS_DISK_MOUNTED);
    std::ranges::fill(row->volume, std::uint8_t{0});
  }
  return std::memcmp(&a, &b, sizeof a) == 0;
}

/// The same disk with the same partitions as when it was shown.
bool same_disk(const Disks &a, unsigned from, unsigned end, const Disks &b, unsigned at) {
  if (b.rows.size() - at < end - from) return false;
  const auto after = at + (end - from);
  if (after < b.rows.size() && b.rows[after].kind != NM_FS_DISK_WHOLE) return false; // it has more now
  return std::equal(a.rows.begin() + from, a.rows.begin() + end, b.rows.begin() + at, same_row);
}

/// `place` of the earlier reading in the later one, or null.
const nm_install_place *find_again(const Disks &before, const nm_install_place &place, const Disks &now) {
  const auto it = std::ranges::find_if(now.places, [&](const auto &p) {
    return p.kind == place.kind && p.row - p.disk == place.row - place.disk && p.start == place.start && p.bytes == place.bytes &&
           same_disk(before, place.disk, place.end, now, p.disk);
  });
  return it == now.places.end() ? nullptr : &*it;
}

struct Outcome {
  Phase phase = Phase::Failed;
  Disks disks; ///< for a new choice
  std::string why, path;
  bool stopped = false, touched = false;
};

} // namespace

class Installer::Engine {
public:
  explicit Engine(System system) : m_System(std::move(system)) {}
  ~Engine() {
    nm_install_abandon(&m_Work);
    if (m_Open) m_System.close(m_Io);
  }

  /// Phase::Choice with the disks, Absent, or Failed.
  Outcome look() {
    Outcome out;
    if (!m_Open && !(m_Open = m_System.open(m_Io))) {
      out.phase = Phase::Absent;
      return out;
    }
    // A new beginning: what a failure left behind does not matter.
    nm_install_abandon(&m_Work);
    auto status = nm_install_init(&m_Work, &m_Io);
    unsigned count = 0;
    out.disks.rows.resize(NM_INSTALL_ROWS);
    if (status == NM_FS_OK) status = nm_install_disks(&m_Work, out.disks.rows.data(), &count);
    out.disks.rows.resize(count);
    if (status != NM_FS_OK) return failed(std::move(out), status);
    out.disks.least = nm_install_least(&m_Work);
    out.disks.places.resize(NM_INSTALL_PLACES);
    out.disks.places.resize(
        nm_install_places(out.disks.rows.data(), count, out.disks.least, out.disks.places.data(), NM_INSTALL_PLACES));
    out.phase = Phase::Choice;
    return out;
  }

  /// `tell(engine)` now and then.
  template <class Tell>
  Outcome install(const Disks &shown, const nm_install_place &wanted, bool by_default, const std::atomic<bool> &stop, Tell tell) {
    using Clock = std::chrono::steady_clock;
    auto out = look();
    if (out.phase != Phase::Choice) return out;
    const auto *place = find_again(shown, wanted, out.disks);
    if (place == nullptr) return out; // the choice again, over what there is now
    out.phase = Phase::Failed;
    auto status = nm_install_choose(&m_Work, out.disks.rows.data(), place, by_default ? 1 : 0);
    auto said = Clock::now();
    tell(m_Work);
    while (status == NM_FS_OK && m_Work.stage != NM_INSTALL_DONE) {
      if (stop) {
        out.stopped = true;
        nm_install_abandon(&m_Work);
        return out;
      }
      const auto stage = m_Work.stage;
      status = nm_install_step(&m_Work);
      // These come before the first write (servers/fs/src/install.rs).
      const bool refused = status == NM_FS_E_NOT_FOUND || status == NM_FS_E_BUSY || status == NM_FS_E_READ_ONLY || status == NM_FS_E_PERM;
      out.touched = out.touched || stage != NM_INSTALL_PLACE || !refused;
      if (const auto now = Clock::now(); m_Work.stage != stage || now - said >= std::chrono::milliseconds(100)) {
        said = now;
        tell(m_Work);
      }
    }
    if (status != NM_FS_OK) return failed(std::move(out), status);
    out.phase = Phase::Done;
    return out;
  }

private:
  Outcome failed(Outcome out, std::uint64_t status) const {
    out.phase = Phase::Failed;
    out.why = nm_install_why(status);
    out.path = m_Work.path;
    return out;
  }

  System m_System;
  bool m_Open = false;
  nm_install_io m_Io{};
  nm_install m_Work{};
};

std::size_t Disks::index_of(unsigned id) const { return static_cast<std::size_t>(std::ranges::find(ids, id) - ids.begin()); }

void Installer::Live::take(Disks disks) {
  disks.ids.assign(disks.places.size(), 0);
  for (std::size_t i = 0; i < state.disks.places.size(); ++i) {
    if (const auto *same = find_again(state.disks, state.disks.places[i], disks)) {
      disks.ids[static_cast<std::size_t>(same - disks.places.data())] = state.disks.ids[i];
    }
  }
  for (auto &id : disks.ids) id = id != 0 ? id : ++last_id;
  state.phase = Phase::Choice;
  state.disks = std::move(disks);
}

Installer::Installer(foundation::RunLoop &loop, System system, std::function<void()> changed)
    : m_Loop(loop), m_Live(std::make_shared<Live>(Live{{}, std::move(changed), 0, false})), m_Engine(std::make_shared<Engine>(std::move(system))),
      m_Queue(std::make_unique<foundation::TaskQueue>(1)) {}

Installer::~Installer() {
  *m_Stop = true;
  m_Queue.reset();
}

void Installer::look() {
  if (state().phase == Phase::Work) return;
  m_Live->state.phase = Phase::Looking;
  m_Queue->run(m_Loop, [engine = m_Engine] { return engine->look(); },
               [weak = std::weak_ptr(m_Live)](Outcome out) {
                 const auto live = weak.lock();
                 if (!live) return;
                 auto &state = live->state;
                 if (out.phase == Phase::Choice) {
                   live->take(std::move(out.disks));
                 } else {
                   state.phase = out.phase;
                   state.why = std::move(out.why);
                   state.path = std::move(out.path);
                   state.stopped = state.touched = false;
                 }
                 live->changed();
               });
  m_Live->changed();
}

void Installer::refresh() {
  if (state().phase != Phase::Choice || std::exchange(m_Live->refreshing, true)) return;
  m_Queue->run(m_Loop, [engine = m_Engine] { return engine->look(); },
               [weak = std::weak_ptr(m_Live)](Outcome out) {
                 const auto live = weak.lock();
                 if (!live) return;
                 live->refreshing = false;
                 const auto same = [](const auto &a, const auto &b) { return std::memcmp(&a, &b, sizeof a) == 0; };
                 if (live->state.phase != Phase::Choice || out.phase != Phase::Choice ||
                     std::ranges::equal(live->state.disks.rows, out.disks.rows, same)) {
                   return;
                 }
                 live->take(std::move(out.disks));
                 live->changed();
               });
}

void Installer::install(unsigned id, bool by_default) {
  auto &state = m_Live->state;
  const auto place = state.disks.index_of(id);
  if (state.phase != Phase::Choice || place >= state.disks.places.size()) return;
  state.phase = Phase::Work;
  state.place = state.disks.places[place];
  state.by_default = by_default;
  state.stage = NM_INSTALL_PLACE;
  state.done = state.total = 0;
  state.path.clear();
  state.stopping = false;
  *m_Stop = false;
  const auto weak = std::weak_ptr(m_Live);
  auto tell = [weak, post = m_Loop.poster()](const nm_install &work) {
    post([weak, stage = work.stage, done = work.done, total = work.total, path = std::string(work.path)] {
      const auto live = weak.lock();
      if (!live || live->state.phase != Phase::Work) return;
      live->state.stage = stage;
      live->state.done = done;
      live->state.total = total;
      live->state.path = path;
      live->changed();
    });
  };
  m_Queue->run(m_Loop,
               [engine = m_Engine, stop = m_Stop, disks = state.disks, wanted = state.place, by_default, tell = std::move(tell)] {
                 return engine->install(disks, wanted, by_default, *stop, tell);
               },
               [weak](Outcome out) {
                 const auto live = weak.lock();
                 if (!live) return;
                 auto &state = live->state;
                 if (out.phase == Phase::Choice) {
                   live->take(std::move(out.disks)); // nothing was written
                 } else {
                   state.phase = out.phase;
                   state.why = std::move(out.why);
                   if (!out.path.empty()) state.path = std::move(out.path);
                   state.stopped = out.stopped;
                   state.touched = out.touched;
                 }
                 live->changed();
               });
  m_Live->changed();
}

void Installer::stop() {
  if (state().phase != Phase::Work) return;
  *m_Stop = true;
  m_Live->state.stopping = true;
  m_Live->changed();
}

} // namespace giraffa::installer
