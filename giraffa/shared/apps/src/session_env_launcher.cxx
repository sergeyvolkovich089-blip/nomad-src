#include <giraffa/apps/launcher.hxx>

#include <algorithm>
#include <utility>

namespace giraffa::apps {
namespace {

class SessionEnvLauncher final : public IAppLauncher {
public:
  SessionEnvLauncher(std::unique_ptr<IAppLauncher> inner,
                     std::vector<std::pair<std::string, std::string>> env)
      : m_Inner(std::move(inner)), m_Env(std::move(env)) {}

  std::optional<ProcessId> launch(const LaunchRequest &request) override {
    LaunchRequest rq = request;
    for (const auto &kv : m_Env) {
      const bool set_by_request =
          std::any_of(rq.env.begin(), rq.env.end(),
                      [&](const auto &p) { return p.first == kv.first; });
      if (!set_by_request) {
        rq.env.push_back(kv);
      }
    }
    return m_Inner->launch(rq);
  }

  std::vector<ProcessId> reap_exited() override { return m_Inner->reap_exited(); }
  std::vector<std::string> take_failed() override { return m_Inner->take_failed(); }

private:
  std::unique_ptr<IAppLauncher> m_Inner;
  std::vector<std::pair<std::string, std::string>> m_Env;
};

} // namespace

std::unique_ptr<IAppLauncher>
with_session_env(std::unique_ptr<IAppLauncher> inner,
                 std::vector<std::pair<std::string, std::string>> env) {
  if (!inner) {
    return nullptr;
  }
  return std::make_unique<SessionEnvLauncher>(std::move(inner), std::move(env));
}

} // namespace giraffa::apps
