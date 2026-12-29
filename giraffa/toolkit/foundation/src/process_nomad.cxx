#include <foundation/process.hxx>

#include "nomad_windows.hxx"

#include <nomad.h>
#include <nomad/launch.h>

#include <mutex>

namespace foundation {

namespace {

constexpr std::uint64_t kTerminate = 15;
/// How a program ended (abi/permabi): the kind above bit 60, its code below.
constexpr std::uint64_t kKill = 2, kFault = 4;
constexpr std::uint64_t kSignalled = std::uint64_t{1} << 30;

/// This process's sessions with srv-exec and its files, made at the first use
/// and kept: srv-exec knows the children by the session that started them.
struct Manager {
  std::mutex mutex;
  nm_fs files{};
  nm_pm door{};
  bool open = false;

  bool ready() {
    if (!open && nm_fs_connect(&files, windows::kFiles) == 0) {
      if (nm_pm_open(&door, windows::kManager) == 0) open = true;
      else nm_fs_disconnect(&files);
    }
    return open;
  }
};

Manager &manager() {
  static Manager m;
  return m;
}

int code_of(std::uint64_t word) {
  if (word >> 60 == kKill) return 128 + 9;
  if (word >> 60 == kFault) return 128 + 11;
  return (word & kSignalled) != 0 ? 128 + static_cast<int>(word & 0x7F) : static_cast<int>(word & 0xFF);
}

} // namespace

Result<Process> Process::start(const Start &what) {
  std::vector<const char *> argv{what.program.c_str()}, envp;
  for (const auto &a : what.arguments) argv.push_back(a.c_str());
  for (const auto &e : what.environment) envp.push_back(e.c_str());
  argv.push_back(nullptr);
  envp.push_back(nullptr);

  Manager &m = manager();
  std::lock_guard lock(m.mutex);
  if (!m.ready()) return Error{Error::Kind::Unsupported, "no process manager in this session", what.program};
  nm_launch_request request{};
  request.image = what.program.c_str();
  request.argv = argv.data();
  request.envp = envp.data();
  request.op = NM_PM_OP_LAUNCH;
  request.sender = NM_VOID_CAP;
  request.seat = NM_VOID_CAP;
  request.withheld = ~nm_services_held();
  const std::int64_t pid = nm_launch(&m.door, &m.files, NM_VOID_CAP, &request);
  if (pid <= 0) {
    return Error{Error::Kind::Denied, "the program was not started, code " + std::to_string(-pid), what.program};
  }
  return Process(static_cast<std::uint64_t>(pid));
}

std::optional<int> Process::ended() {
  if (m_Ended) return m_Ended;
  Manager &m = manager();
  std::lock_guard lock(m.mutex);
  std::uint64_t out[2]{};
  const std::int64_t status = nm_pm_call(&m.door, NM_PM_OP_WAIT, m_Id, NM_PM_WAIT_NOHANG, out);
  if (status > 0) m_Ended = -1; // srv-exec does not know it: it was started anew
  else if (status == 0 && out[0] != 0) m_Ended = code_of(out[1]);
  return m_Ended;
}

Result<void> Process::stop() {
  if (ended()) return {};
  Manager &m = manager();
  std::lock_guard lock(m.mutex);
  std::uint64_t out[2]{};
  if (nm_pm_call(&m.door, NM_PM_OP_SIGNAL, m_Id, kTerminate, out) != 0) {
    return Error{Error::Kind::Denied, "the program cannot be asked to stop", "process " + std::to_string(m_Id)};
  }
  return {};
}

} // namespace foundation
