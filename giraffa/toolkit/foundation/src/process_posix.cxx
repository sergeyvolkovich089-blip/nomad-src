#include <foundation/process.hxx>

#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>

#include <cerrno>
#include <cstring>

extern char **environ;

namespace foundation {

Result<Process> Process::start(const Start &what) {
  std::vector<std::string> environment;
  for (char **e = environ; e != nullptr && *e != nullptr; ++e) {
    const std::string held = *e;
    const std::string name = held.substr(0, held.find('=') + 1);
    bool given = false;
    for (const auto &v : what.environment) given = given || v.starts_with(name);
    if (!given) environment.push_back(held);
  }
  environment.insert(environment.end(), what.environment.begin(), what.environment.end());

  std::vector<char *> argv{const_cast<char *>(what.program.c_str())}, envp;
  for (const auto &a : what.arguments) argv.push_back(const_cast<char *>(a.c_str()));
  for (const auto &e : environment) envp.push_back(const_cast<char *>(e.c_str()));
  argv.push_back(nullptr);
  envp.push_back(nullptr);
  pid_t pid = 0;
  if (const int code = ::posix_spawn(&pid, argv[0], nullptr, nullptr, argv.data(), envp.data()); code != 0) {
    return Error{code == ENOENT ? Error::Kind::NotFound : Error::Kind::Denied, std::strerror(code), what.program};
  }
  return Process(static_cast<std::uint64_t>(pid));
}

std::optional<int> Process::ended() {
  if (!m_Ended) {
    int status = 0;
    const pid_t got = ::waitpid(static_cast<pid_t>(m_Id), &status, WNOHANG);
    if (got > 0) m_Ended = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    else if (got < 0) m_Ended = -1; // somebody else waited for it
  }
  return m_Ended;
}

Result<void> Process::stop() {
  if (!ended() && ::kill(static_cast<pid_t>(m_Id), SIGTERM) != 0) {
    return Error{Error::Kind::Denied, std::strerror(errno), "process " + std::to_string(m_Id)};
  }
  return {};
}

} // namespace foundation
