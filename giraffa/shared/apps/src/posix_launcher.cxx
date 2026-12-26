#include <giraffa/apps/launcher.hxx>

#include <signal.h>
#include <spawn.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

extern char **environ;

namespace giraffa::apps {

namespace {

class PosixAppLauncher final : public IAppLauncher {
public:
  std::optional<ProcessId> launch(const LaunchRequest &request) override {
    if (request.argv.empty() || request.argv.front().empty()) {
      return std::nullopt;
    }

    // argv: plain strings, no shell interpretation at all.
    std::vector<char *> argv;
    argv.reserve(request.argv.size() + 1);
    for (const auto &a : request.argv) {
      argv.push_back(const_cast<char *>(a.c_str()));
    }
    argv.push_back(nullptr);

    // Environment: inherited, with deduplicated request.env overrides (last wins).
    std::unordered_map<std::string, std::string> overrides;
    for (const auto &[k, v] : request.env) {
      if (k.empty() || k.find('=') != std::string::npos) {
        continue;
      }
      overrides[k] = v;
    }

    std::vector<std::string> env_storage;
    for (char **e = environ; e != nullptr && *e != nullptr; ++e) {
      const std::string_view kv(*e);
      const auto eq = kv.find('=');
      const std::string key(kv.substr(0, eq));
      if (!overrides.contains(key)) {
        env_storage.emplace_back(kv);
      }
    }
    for (const auto &[k, v] : overrides) {
      env_storage.push_back(k + "=" + v);
    }
    std::vector<char *> envp;
    envp.reserve(env_storage.size() + 1);
    for (auto &s : env_storage) {
      envp.push_back(s.data());
    }
    envp.push_back(nullptr);

    posix_spawnattr_t attr{};
    bool has_attr = (::posix_spawnattr_init(&attr) == 0);
    if (has_attr) {
      sigset_t empty_mask{};
      sigemptyset(&empty_mask);
      sigset_t def_sigs{};
      sigemptyset(&def_sigs);
      sigaddset(&def_sigs, SIGPIPE);
      sigaddset(&def_sigs, SIGINT);
      sigaddset(&def_sigs, SIGTERM);
      ::posix_spawnattr_setsigmask(&attr, &empty_mask);
      ::posix_spawnattr_setsigdefault(&attr, &def_sigs);
      ::posix_spawnattr_setpgroup(&attr, 0);
      ::posix_spawnattr_setflags(
          &attr,
          static_cast<short>(POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF |
                             POSIX_SPAWN_SETPGROUP));
    }

    pid_t pid = 0;
    const int rc = ::posix_spawnp(&pid, argv[0], nullptr,
                                  has_attr ? &attr : nullptr, argv.data(),
                                  envp.data());
    if (has_attr) {
      ::posix_spawnattr_destroy(&attr);
    }
    if (rc != 0) {
      return std::nullopt;
    }
    {
      std::lock_guard lock(m_Mutex);
      m_Children.push_back(pid);
    }
    return static_cast<ProcessId>(pid);
  }

  std::vector<ProcessId> reap_exited() override {
    std::lock_guard lock(m_Mutex);
    std::vector<ProcessId> reaped;
    std::erase_if(m_Children, [&](pid_t pid) {
      int status = 0;
      const pid_t r = ::waitpid(pid, &status, WNOHANG);
      if (r == pid || (r < 0 && errno == ECHILD)) {
        reaped.push_back(static_cast<ProcessId>(pid));
        return true;
      }
      return false;
    });
    return reaped;
  }

private:
  std::mutex m_Mutex;
  std::vector<pid_t> m_Children;
};

} // namespace

std::unique_ptr<IAppLauncher> create_posix_launcher() {
  return std::make_unique<PosixAppLauncher>();
}

} // namespace giraffa::apps
