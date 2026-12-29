// The live pages without a Nomad under them: made-up servers, to look at the
// pages on another system.
#include "network_page.hxx"
#include "users_page.hxx"

#include <cstdlib>
#include <cstring>
#include <string_view>

namespace giraffa::settings {
namespace {

constexpr std::uint32_t ip(std::uint32_t a, std::uint32_t b, std::uint32_t c, std::uint32_t d) {
  return a | b << 8U | c << 16U | d << 24U;
}

class DemoNetwork final : public INetwork {
public:
  explicit DemoNetwork(bool admin) : m_Admin(admin) {
    constexpr unsigned char kMac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
    std::memcpy(m_State.mac, kMac, sizeof kMac);
    (void)configure({});
  }
  std::optional<nm_net_state> state() override { return m_State; }
  bool may_configure() const override { return m_Admin; }
  Answer configure(const nm_net_config &config) override {
    m_State.config = config;
    m_State.configured = 1;
    m_State.address = config.manual != 0 ? config.address : ip(192, 168, 1, 20);
    m_State.prefix = config.manual != 0 ? config.prefix : 24;
    m_State.gateway = config.manual != 0 ? config.gateway : ip(192, 168, 1, 1);
    std::memcpy(m_State.dns, config.dns, sizeof config.dns);
    if (config.manual == 0 && config.dns[0] == 0) m_State.dns[0] = m_State.gateway;
    return Answer::Kept;
  }

private:
  nm_net_state m_State{};
  bool m_Admin;
};

nm_users_user_info user(std::uint32_t uid, std::string_view name, std::string_view display, std::uint32_t rights,
                        std::uint32_t flags = 0) {
  nm_users_user_info u{};
  u.uid = u.gid = uid;
  u.rights = rights;
  u.flags = flags;
  std::memcpy(u.name, name.data(), name.size());
  std::memcpy(u.display, display.data(), display.size());
  return u;
}

/// Every change is confirmed after a few looks at it.
class DemoAccounts final : public IAccounts {
public:
  explicit DemoAccounts(bool admin) : m_Admin(admin) {}
  std::string me() const override { return m_Admin ? "olena" : "taras"; }
  std::optional<std::vector<nm_users_user_info>> list() override { return m_Users; }
  std::uint64_t propose(std::uint64_t, std::uint64_t, const nm_users_user_edit &, std::uint64_t &id) override {
    id = ++m_Last;
    m_Looks = 0;
    return NM_USERS_OK;
  }
  std::optional<std::uint64_t> outcome(std::uint64_t) override {
    return ++m_Looks > 6 ? std::optional<std::uint64_t>(NM_USERS_OK) : std::nullopt;
  }
  void withdraw(std::uint64_t) override {}

private:
  bool m_Admin;
  std::uint64_t m_Last = 0;
  int m_Looks = 0;
  std::vector<nm_users_user_info> m_Users{
      user(1000, "olena", "Олена Коваль", NM_USERS_RIGHTS_SERVICES | NM_USERS_RIGHT_USERS),
      user(1001, "taras", "Тарас", NM_USERS_RIGHTS_DEFAULT),
      user(1002, "guest", "", NM_USERS_RIGHTS_DEFAULT & ~NM_USERS_RIGHT_NET, NM_USERS_FLAG_LOCKED),
  };
};

/// GIRAFFA_DEMO_SYSTEM: "admin", "user"; not set: no such pages.
std::string_view demo() {
  const char *v = std::getenv("GIRAFFA_DEMO_SYSTEM");
  return v != nullptr ? v : "";
}

} // namespace

std::unique_ptr<INetwork> system_network() {
  if (demo().empty()) return nullptr;
  return std::make_unique<DemoNetwork>(demo() == "admin");
}

std::unique_ptr<IAccounts> system_accounts() {
  if (demo().empty()) return nullptr;
  return std::make_unique<DemoAccounts>(demo() == "admin");
}

} // namespace giraffa::settings
