#include <giraffa/apps/launcher.hxx>

#include <nomad.h>
#include <nomad/launch.h>
#include <nomad/ring.h>
#include <nomad/fsfile.h>
#include <nomad/pkg.h>
#include <nomad/proto/fs.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace giraffa::apps {

namespace {

/// This process's windows for the two sessions, beside the display's (0x5A..).
constexpr std::uint64_t kFileSessionVa = 0x5A6000000000;
constexpr std::uint64_t kManagerSessionVa = 0x5A6100000000;
constexpr std::uint64_t kPackagesVa = 0x5A6200000000;

/// Programs through srv-exec: each runs in the session of the user who logged
/// in, as the desktop does, on a part of the desktop's memory pool. It has the
/// services its signed manifest names, as far as the desktop has them itself.
///
/// srv-exec has one loop, and a program is read, checked and mapped whole
/// before it answers. The desktop launches with its state locked and asks for
/// ended programs on every frame, so only a thread of its own speaks to
/// srv-exec: launch() answers at once, and a program that did not start is
/// reported by reap_exited(), as one that ended. ProcessIds are the
/// launcher's own numbers.
class NomadAppLauncher final : public IAppLauncher {
public:
  ~NomadAppLauncher() override {
    if (m_Worker.joinable()) {
      m_Stop = true;
      wake();
      m_Worker.join();
      nm_pm_close(&m_Manager);
      nm_fs_disconnect(&m_Files);
    }
    if (m_Waiter.sync != NM_VOID_CAP) {
      (void)nomad_cap_destroy_owned(m_Waiter.sync);
    }
  }

  /// False: this session was started without a process manager.
  bool open() {
    if (nm_waiter_init(&m_Waiter) != 0) {
      m_Waiter.sync = NM_VOID_CAP;
      return false;
    }
    if (nm_fs_connect(&m_Files, kFileSessionVa) != 0) {
      return false;
    }
    if (nm_pm_open(&m_Manager, kManagerSessionVa) != 0) {
      nm_fs_disconnect(&m_Files);
      return false;
    }
    m_Worker = std::thread([this] { work(); });
    return true;
  }

  std::optional<ProcessId> launch(const LaunchRequest &request) override {
    std::error_code ec;
    if (request.argv.empty() || !std::filesystem::is_regular_file(request.argv.front(), ec)) {
      return std::nullopt;
    }
    Job job;
    job.app_id = request.app_id;
    job.argv = request.argv;
    for (const auto &[key, value] : request.env) { // of one name the last stays
      if (key.empty() || key.find('=') != std::string::npos) {
        continue;
      }
      std::erase_if(job.env, [&](const std::string &v) { return v.starts_with(key + "="); });
      job.env.push_back(key + "=" + value);
    }
    ProcessId id = 0;
    {
      std::lock_guard lock(m_Mutex);
      id = job.id = ++m_LastId;
      m_Queue.push_back(std::move(job));
    }
    wake();
    return id;
  }

  std::vector<ProcessId> reap_exited() override {
    std::lock_guard lock(m_Mutex);
    return std::exchange(m_Ended, {});
  }

  std::vector<std::string> take_failed() override {
    std::lock_guard lock(m_Mutex);
    return std::exchange(m_Failed, {});
  }

private:
  struct Job {
    ProcessId id = 0;
    std::string app_id;
    std::vector<std::string> argv;
    std::vector<std::string> env;
  };

  /// Bits of the worker's sleeper; srv-exec rings it with a child's pid.
  static constexpr std::uint64_t kWake = 1;
  /// A lost wake costs no more than this.
  static constexpr unsigned kLookAgainMs = 5000;

  void wake() { (void)nomad_sleep_wake(m_Waiter.sync, NOMAD_CAP_OWNED, kWake); }

  // ---- The worker's side ----

  void work() {
    while (!m_Stop) {
      std::deque<Job> jobs;
      {
        std::lock_guard lock(m_Mutex);
        jobs.swap(m_Queue);
      }
      for (const Job &job : jobs) {
        start(job);
      }
      std::erase_if(m_Children, [this](const auto &child) { return ended(child.first, child.second); });
      if (jobs.empty()) {
        (void)nm_waiter_wait(&m_Waiter,
                             m_Children.empty() ? NM_WAIT_FOREVER : nm_deadline_ms(kLookAgainMs));
      }
    }
  }

  void report(ProcessId id) {
    std::lock_guard lock(m_Mutex);
    m_Ended.push_back(id);
  }

  /// Whether the child is gone. One that lives leaves a wake-up with srv-exec.
  bool ended(std::uint64_t pid, ProcessId id) {
    const std::int64_t wake = nomad_cap_mint(m_Waiter.sync, NOMAD_CAP_OWNED,
                                             NOMAD_RIGHT_SIGNAL | NOMAD_RIGHT_TRANSFER, 0);
    const std::uint64_t caps[4] = {wake < 0 ? NM_VOID_CAP : static_cast<std::uint64_t>(wake),
                                   NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    std::uint64_t out[2]{};
    const std::int64_t status = nm_pm_call_caps(
        &m_Manager, NM_PM_OP_WAIT, pid, wake < 0 ? NM_PM_WAIT_NOHANG : NM_PM_WAIT_PARK, caps, out, nullptr);
    // Unknown to srv-exec: a new one, the old one's programs are gone.
    const bool gone = status > 0 || (status == 0 && out[0] != 0);
    if (gone) {
      std::cout << "[apps] pid " << pid << " ended, pool " << pool_pages() << "\n";
      report(id);
    }
    return gone;
  }

  /// What srv-pkg says about a program under /apps: whether it may run (its
  /// author's key may have been revoked since) and where its own libraries are,
  /// "" for none. A refusal is nothing.
  static std::optional<std::string> libraries_of(const std::string &image) {
    constexpr std::string_view kRoot = "/apps/";
    if (!image.starts_with(kRoot)) {
      return "";
    }
    std::string query = image.substr(kRoot.size()); // <package>/<file>
    nm_pkg packages{};
    if (nm_pkg_open(&packages, kPackagesVa) != 0) {
      return ""; // the user has no such service; srv-exec checks the signature all the same
    }
    char *text = nullptr;
    std::int64_t status = nm_pkg_text(&packages, NM_PKG_OP_PREPARE_RUN, 0, query.c_str(), &text);
    for (int i = 0; i < 200 && status == NM_PKG_E_BUSY; ++i) { // programs are changing places
      nm_sleep_ms(10);
      status = nm_pkg_text(&packages, NM_PKG_OP_PREPARE_RUN, 0, query.c_str(), &text);
    }
    nm_pkg_close(&packages);
    if (status != NM_PKG_OK) {
      std::cerr << "[apps] " << image << ": srv-pkg refuses, status " << status << "\n";
      return std::nullopt;
    }
    const std::string answer(text); // store id, program, libraries
    std::free(text);
    return answer.substr(answer.rfind('\n') + 1);
  }

  /// Puts `folder` in the place of /lib, or (nullptr) what was there. The view
  /// of the files is this whole program's; the one it starts inherits it.
  bool bind_libraries(const char *folder) {
    static constexpr char kLib[] = "/lib";
    std::uint64_t handle = 0;
    std::uint64_t result[2]{};
    if (folder != nullptr && nm_fs_open(&m_Files, nullptr, folder, std::strlen(folder), &handle) != NM_FS_OK) {
      return false;
    }
    std::memcpy(m_Files.page, kLib, sizeof kLib);
    const std::uint64_t status = nm_fs_request(&m_Files, folder != nullptr ? NM_FS_OP_MOUNT : NM_FS_OP_UMOUNT,
                                               handle, 0, true, result, nullptr);
    if (folder != nullptr) {
      nm_fs_close(&m_Files, handle);
    }
    return status == NM_FS_OK;
  }

  void start(const Job &job) {
    const auto pointers = [](const std::vector<std::string> &strings) {
      std::vector<const char *> list;
      for (const auto &s : strings) {
        list.push_back(s.c_str());
      }
      list.push_back(nullptr);
      return list;
    };
    const auto argv = pointers(job.argv);
    const auto envp = pointers(job.env);
    nm_launch_request what{};
    what.image = argv.front();
    what.argv = argv.data();
    what.envp = envp.data();
    what.op = NM_PM_OP_LAUNCH;
    what.sender = NM_VOID_CAP;
    what.withheld = ~nm_services_held();

    const std::int64_t begun = nomad_time_now();
    const auto libraries = libraries_of(job.argv.front());
    std::int64_t pid = 0;
    if (libraries && (libraries->empty() || bind_libraries(libraries->c_str()))) {
      pid = nm_launch(&m_Manager, &m_Files, NM_VOID_CAP, &what);
      if (!libraries->empty() && !bind_libraries(nullptr)) {
        std::cerr << "[apps] /lib did not come back\n";
      }
    }
    if (pid <= 0) {
      std::cerr << "[apps] " << job.argv.front() << ": not started, code " << -pid << "\n";
      std::lock_guard lock(m_Mutex);
      m_Ended.push_back(job.id);
      m_Failed.push_back(job.app_id);
      return;
    }
    m_Children.emplace(static_cast<std::uint64_t>(pid), job.id);
    std::cout << "[apps] pid " << pid << " in " << (nomad_time_now() - begun) / 1'000'000 << " ms: "
              << job.argv.front() << "\n";
  }

  static std::int64_t pool_pages() {
    const nm_entry *pool = nm_tranche_find(NM_ROLE_POOL, 0, 0);
    return pool != nullptr ? nomad_pool_query(pool->handle, NOMAD_CAP_REF) : -1;
  }

  std::mutex m_Mutex; // the queue, the ended, the failed, the last id
  std::deque<Job> m_Queue;
  std::vector<ProcessId> m_Ended;
  std::vector<std::string> m_Failed;
  ProcessId m_LastId = 0;

  nm_waiter m_Waiter{NM_VOID_CAP};
  std::atomic<bool> m_Stop{false};
  std::thread m_Worker;

  // The worker's own.
  nm_fs m_Files{};
  nm_pm m_Manager{};
  std::unordered_map<std::uint64_t, ProcessId> m_Children; // by srv-exec's pid
};

} // namespace

std::unique_ptr<IAppLauncher> create_session_launcher() {
  auto launcher = std::make_unique<NomadAppLauncher>();
  return launcher->open() ? std::move(launcher) : nullptr;
}

} // namespace giraffa::apps
