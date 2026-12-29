// The live pages' servers on Nomad.
#include "network_page.hxx"

#include "users_page.hxx"

#include <nomad/accounts.h>
#include <nomad/net.h>

#include <cstdlib>

namespace giraffa::settings {
namespace {

// Beside foundation::windows (toolkit/foundation/src/nomad_windows.hxx).
constexpr std::uint64_t kNetworkWindow = 0x5C2000000000;
constexpr std::uint64_t kAccountsWindow = 0x5C2100000000;

class NomadNetwork final : public INetwork {
public:
  ~NomadNetwork() override {
    if (m_Open) nm_net_close(&m_Net);
  }
  std::optional<struct nm_net_state> state() override {
    struct nm_net_state state;
    if (!open()) return std::nullopt;
    if (nm_net_state(&m_Net, &state) != 0) {
      // The server ended, or was started anew: the next look opens again.
      nm_net_close(&m_Net);
      m_Open = false;
      return std::nullopt;
    }
    return state;
  }
  bool may_configure() const override { return nm_net_may_configure() != 0; }
  Answer configure(const nm_net_config &config) override {
    int kept = 0;
    if (!open()) return Answer::Failed;
    switch (nm_net_configure(&m_Net, &config, &kept)) {
    case 0: return kept != 0 ? Answer::Kept : Answer::UntilRestart;
    case NM_NET_E_DENIED: return Answer::Denied;
    default: return Answer::Failed;
    }
  }

private:
  bool open() {
    if (!m_Open) m_Open = nm_net_open(&m_Net, kNetworkWindow) == 0;
    return m_Open;
  }
  nm_net m_Net{};
  bool m_Open = false;
};

class NomadAccounts final : public IAccounts {
public:
  ~NomadAccounts() override { close(); }
  std::string me() const override {
    const char *user = std::getenv("USER");
    return user != nullptr ? user : "";
  }
  std::optional<std::vector<nm_users_user_info>> list() override {
    std::vector<nm_users_user_info> all;
    std::uint64_t cursor = 0;
    do {
      nm_users_user_info info;
      if (!open() || answered(nm_accounts_list(&m_Accounts, cursor, &info, &cursor)) != NM_USERS_OK) return std::nullopt;
      all.push_back(info);
    } while (cursor != 0 && all.size() < 4096);
    return all;
  }
  std::uint64_t propose(std::uint64_t kind, std::uint64_t fields, const nm_users_user_edit &edit, std::uint64_t &id) override {
    return open() ? answered(nm_accounts_propose(&m_Accounts, kind, fields, &edit, &id)) : NM_USERS_E_IO;
  }
  std::optional<std::uint64_t> outcome(std::uint64_t id) override {
    int done = 0;
    std::uint64_t outcome = 0;
    // A server that was started again has forgotten the change.
    if (!open() || answered(nm_accounts_outcome(&m_Accounts, id, &done, &outcome)) != NM_USERS_OK)
      return NM_USERS_E_CANCELLED;
    return done != 0 ? std::optional(outcome) : std::nullopt;
  }
  void withdraw(std::uint64_t id) override {
    if (open()) (void)answered(nm_accounts_withdraw(&m_Accounts, id));
  }

private:
  bool open() {
    if (!m_Open) m_Open = nm_accounts_open(&m_Accounts, kAccountsWindow) == 0;
    return m_Open;
  }
  void close() {
    if (m_Open) nm_accounts_close(&m_Accounts);
    m_Open = false;
  }
  /// No answer: the next call opens the door again.
  std::uint64_t answered(std::int64_t status) {
    if (status >= 0) return static_cast<std::uint64_t>(status);
    close();
    return NM_USERS_E_IO;
  }
  nm_accounts m_Accounts{};
  bool m_Open = false;
};

} // namespace

std::unique_ptr<INetwork> system_network() { return std::make_unique<NomadNetwork>(); }

std::unique_ptr<IAccounts> system_accounts() {
  return nm_accounts_granted() != 0 ? std::make_unique<NomadAccounts>() : nullptr;
}

} // namespace giraffa::settings
