// The settings' live pages: the network by hand, and the text field they and
// other apps type into.

#include "network_page.hxx"
#include "settings_view.hxx"
#include "users_page.hxx"

#include <cstring>
#include <iostream>
#include <string>

namespace {

using namespace giraffa;
using ui::Key;

int g_failures = 0;
void require(bool cond, const char *expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}
#define CHECK(expr) require((expr), #expr, __LINE__)

constexpr std::uint32_t ip(std::uint32_t a, std::uint32_t b, std::uint32_t c, std::uint32_t d) {
  return a | b << 8U | c << 16U | d << 24U;
}

void text_field() {
  ui::TextField f({.placeholder = "a <b>", .limit = 12});
  CHECK(f.html("x", false).find("a &lt;b&gt;") != std::string::npos);
  CHECK(f.type("Ки") && f.type("їв") && f.text() == "Київ");
  CHECK(!f.type("\t") && !f.type("") && !f.type("12345") && f.text() == "Київ");
  CHECK(f.key(Key::Left) && f.key(Key::Left) && f.type("-") && f.text() == "Ки-їв");
  CHECK(f.key(Key::Backspace) && f.key(Key::Backspace) && f.text() == "Кїв");
  CHECK(f.key(Key::Delete) && f.text() == "Кв" && f.key(Key::Home) && !f.key(Key::Home) && !f.key(Key::Left));
  CHECK(!f.key(Key::Backspace) && f.key(Key::End) && !f.key(Key::Right) && !f.key(Key::Delete) && !f.key(Key::Up));
  CHECK(f.html("x", true).find("Кв</span><span class=\"g-caret\">") != std::string::npos);
  ui::TextField secret({.secret = true});
  secret.set_text("пароль");
  const auto drawn = secret.html("p", true) + secret.html("p", false);
  CHECK(drawn.find("п") == std::string::npos && drawn.find("\u2022\u2022\u2022\u2022\u2022\u2022<") != std::string::npos);
  CHECK(drawn.find("\u2022\u2022\u2022\u2022\u2022\u2022\u2022") == std::string::npos);

  ui::Form form;
  form.add("one");
  form.add("two");
  form.add("three");
  CHECK(!form.type("x") && !form.key(Key::Tab) && form.focused().empty());
  CHECK(form.click("two") && form.focused() == "two" && !form.click("two") && form.type("x") && form["two"].text() == "x");
  CHECK(form.key(Key::Tab) && form.key(Key::Tab) && form.focused() == "one");
  CHECK(form.key(Key::BackTab) && form.focused() == "three" && form.key(Key::Escape) && form.focused().empty());
  CHECK(form.click("one") && form.click("elsewhere") && form.focused().empty() && !form.click("elsewhere"));
  CHECK(ui::key_of(0x2B, 0) == Key::Tab && ui::key_of(0x2B, 1) == Key::BackTab && ui::key_of(4, 0) == Key::Other);
}

struct Server {
  std::optional<nm_net_state> state = nm_net_state{};
  bool admin = true;
  settings::INetwork::Answer answer = settings::INetwork::Answer::Kept;
  int asked = 0;
  nm_net_config last{};
};

class Network final : public settings::INetwork {
public:
  explicit Network(Server &s) : m_S(s) {}
  std::optional<nm_net_state> state() override { return m_S.state; }
  bool may_configure() const override { return m_S.admin; }
  Answer configure(const nm_net_config &c) override {
    ++m_S.asked;
    m_S.last = c;
    if (m_S.answer == Answer::Kept || m_S.answer == Answer::UntilRestart) m_S.state->config = c;
    return m_S.answer;
  }

private:
  Server &m_S;
};

void network() {
  Server server;
  auto &now = *server.state;
  now.configured = 1;
  now.address = ip(10, 0, 2, 15);
  now.prefix = 24;
  now.gateway = ip(10, 0, 2, 2);
  now.dns[0] = ip(10, 0, 2, 3);
  settings::NetworkPage page(std::make_unique<Network>(server));
  const auto shows = [&](std::string_view text) { return page.html().find(text) != std::string::npos; };
  const auto fill = [&](const char *id, std::string_view text) {
    (void)page.click(id);
    (void)page.key(Key::End);
    while (page.key(Key::Backspace)) {}
    if (!text.empty()) CHECK(page.type(text));
  };
  CHECK(shows("10.0.2.15/24") && shows("Given by the network") && shows("10.0.2.3") && !shows("net-address"));
  CHECK(!page.refresh() && !shows("net-apply") && shows("net-renew"));
  CHECK(!page.click("net-apply") && server.asked == 0);

  // By hand: it starts from what the network gave.
  CHECK(page.click("net-manual") && shows("net-address") && shows("net-apply") && !shows("net-renew"));
  fill("net-address", "10.0.2.300");
  CHECK(page.click("net-apply") && server.asked == 0 && shows("four numbers") && shows("g-input focused bad"));
  fill("net-address", "10.0.2.255");
  CHECK(page.key(Key::Enter) && server.asked == 0 && shows("No computer can have"));
  fill("net-address", " 10.0.2.77 ");
  fill("net-gateway", "10.0.3.1");
  CHECK(page.click("net-apply") && server.asked == 0 && shows("same network"));
  fill("net-gateway", "");
  fill("net-prefix", "255.255.254.0");
  fill("net-dns-0", "");
  fill("net-dns-1", "9.9.9.9");
  fill("net-dns-2", "0.0.0.0");
  CHECK(page.click("net-apply") && server.asked == 0 && shows("name server"));
  fill("net-dns-2", "1.1.1.1");
  CHECK(page.click("net-apply") && server.asked == 1 && shows("The network is set up."));
  const auto &c = server.last;
  CHECK(c.manual && c.address == ip(10, 0, 2, 77) && c.prefix == 23 && c.gateway == 0);
  CHECK(c.dns[0] == ip(9, 9, 9, 9) && c.dns[1] == ip(1, 1, 1, 1) && c.dns[2] == 0);
  CHECK(!shows("net-apply") && shows("Set by hand"));

  for (const char *bad : {"255.0.255.0", "0", "33", "", "x", "0.0.0.0", "24 5"}) {
    fill("net-prefix", bad);
    CHECK(page.click("net-apply") && server.asked == 1 && shows("The network is a number"));
  }
  // What the server says meanwhile stays out of the fields; Cancel brings it.
  server.state->config.address = ip(10, 0, 2, 78);
  CHECK(page.refresh() && shows("10.0.2.77</span>"));
  CHECK(page.click("net-revert") && shows("10.0.2.78</span>") && !shows("net-apply") && !shows("a number from"));

  // Back to the network's own: only the name servers have fields.
  CHECK(page.click("net-auto") && !shows("id=\"net-address\"") && shows("net-dns-0"));
  (void)page.click("net-dns-0");
  CHECK(page.key(Key::Tab) && page.key(Key::Tab) && shows("id=\"net-dns-2\" class=\"g-input focused\""));
  CHECK(page.key(Key::Tab) && shows("id=\"net-dns-0\" class=\"g-input focused\""));
  CHECK(page.key(Key::BackTab) && shows("id=\"net-dns-2\" class=\"g-input focused\""));
  server.answer = settings::INetwork::Answer::UntilRestart;
  CHECK(page.click("net-apply") && server.asked == 2 && !server.last.manual && !server.last.address && !server.last.prefix);
  CHECK(shows("until the next start"));
  CHECK(page.click("net-renew") && server.asked == 3 && !server.last.manual);

  server.answer = settings::INetwork::Answer::Denied;
  CHECK(page.click("net-manual") && page.click("net-apply") && shows("Only an administrator") && shows("net-apply"));

  // Somebody without the right looks, and nothing they press does a thing.
  server.admin = false;
  settings::NetworkPage guest(std::make_unique<Network>(server));
  const auto html = guest.html();
  CHECK(html.find("Only an administrator can change") != std::string::npos && html.find("net-manual") == std::string::npos);
  const int asked = server.asked;
  CHECK(!guest.click("net-auto") && !guest.click("net-renew") && !guest.click("net-dns-0") && !guest.type("1"));
  CHECK(server.asked == asked);

  // The network goes away and comes back.
  const auto kept = server.state;
  server.state.reset();
  CHECK(guest.refresh() && guest.html().find("No network here") != std::string::npos && !guest.refresh());
  server.state = kept;
  CHECK(guest.refresh() && guest.html().find("No network here") == std::string::npos);
}

nm_users_user_info user(std::uint32_t uid, std::string_view name, std::string_view display, std::uint32_t rights,
                        std::uint32_t flags = 0) {
  nm_users_user_info u{};
  u.uid = uid;
  u.rights = rights;
  u.flags = flags;
  std::memcpy(u.name, name.data(), name.size());
  std::memcpy(u.display, display.data(), display.size());
  return u;
}

struct Auth {
  std::string me = "olena";
  std::optional<std::vector<nm_users_user_info>> users = std::vector{
      user(1000, "olena", "Олена <К>", NM_USERS_RIGHTS_SERVICES | NM_USERS_RIGHT_USERS),
      user(1001, "taras", "", NM_USERS_RIGHTS_DEFAULT, NM_USERS_FLAG_LOCKED_OUT),
  };
  std::uint64_t refuse = NM_USERS_OK;
  std::optional<std::uint64_t> outcome;
  std::uint64_t kind = 0, fields = 0, last = 0, withdrawn = 0;
  nm_users_user_edit edit{};
};

class Accounts final : public settings::IAccounts {
public:
  explicit Accounts(Auth &a) : m_A(a) {}
  std::string me() const override { return m_A.me; }
  std::optional<std::vector<nm_users_user_info>> list() override { return m_A.users; }
  std::uint64_t propose(std::uint64_t kind, std::uint64_t fields, const nm_users_user_edit &edit, std::uint64_t &id) override {
    if (m_A.refuse != NM_USERS_OK) return m_A.refuse;
    m_A.kind = kind;
    m_A.fields = fields;
    m_A.edit = edit;
    id = ++m_A.last;
    m_A.outcome.reset();
    return NM_USERS_OK;
  }
  std::optional<std::uint64_t> outcome(std::uint64_t id) override {
    return id == m_A.last ? m_A.outcome : std::optional<std::uint64_t>(NM_USERS_E_CANCELLED);
  }
  void withdraw(std::uint64_t id) override {
    m_A.withdrawn = id;
    m_A.outcome = NM_USERS_E_CANCELLED;
  }

private:
  Auth &m_A;
};

void users() {
  Auth auth;
  settings::UsersPage page(std::make_unique<Accounts>(auth));
  const auto shows = [&](std::string_view text) { return page.html().find(text) != std::string::npos; };
  const auto ends = [&](std::uint64_t outcome) {
    auth.outcome = outcome;
    return page.refresh();
  };
  CHECK(shows("Олена &lt;К&gt;") && shows("olena \u00b7 Administrator") && shows("taras \u00b7 User \u00b7 Too many"));
  CHECK(shows(">You<") && shows("user-add") && !page.refresh() && !page.click("user-9") && !page.click("user-1000x"));

  // A new one: the name's rule first, then the user confirms elsewhere.
  CHECK(page.click("user-add") && page.type("Taras") && page.click("user-create") && auth.last == 0 && shows("small Latin"));
  while (page.key(Key::Backspace)) {}
  CHECK(page.type("ivan") && page.key(Key::Tab) && page.type("Іван") && page.click("user-net"));
  CHECK(page.key(Key::Enter) && auth.kind == NM_USERS_PROPOSE_ADD && auth.edit.uid == 0);
  CHECK(!std::strcmp(reinterpret_cast<char *>(auth.edit.name), "ivan") && !std::strcmp(reinterpret_cast<char *>(auth.edit.display), "Іван"));
  CHECK(auth.edit.rights == (NM_USERS_RIGHTS_DEFAULT & ~NM_USERS_RIGHT_NET) && auth.edit.password[0] == 0);
  CHECK(shows("Add ivan") && shows(">Delete<") && !page.type("x") && !page.key(Key::Tab) && !page.click("user-back") && !page.refresh());
  // Refused there: what was filled in is still here.
  CHECK(ends(NM_USERS_E_EXISTS) && shows("already a user") && shows("Іван"));
  CHECK(page.click("user-create") && page.click("user-cancel") && auth.withdrawn == auth.last && shows("Nothing was changed") && shows("Іван"));
  CHECK(page.click("user-kind-admin") && page.click("user-create") && (auth.edit.rights & NM_USERS_RIGHT_MEDIA) && (auth.edit.rights & NM_USERS_RIGHT_USERS));
  auth.users->push_back(user(1002, "ivan", "Іван", auth.edit.rights));
  CHECK(ends(NM_USERS_OK) && shows("The change was made") && shows("ivan \u00b7 Administrator"));

  // A change says only what differs.
  CHECK(page.click("user-1001") && !shows("user-save") && !page.click("user-save") && shows("user-remove") && shows("user-lock"));
  CHECK(page.click("user-lock") && shows("user-save") && page.click("user-save"));
  CHECK(auth.kind == NM_USERS_PROPOSE_UPDATE && auth.fields == NM_USERS_FIELD_FLAGS && auth.edit.uid == 1001);
  CHECK(auth.edit.flags == (NM_USERS_FLAG_LOCKED | NM_USERS_FLAG_LOCKED_OUT)); // the lockout is another matter
  CHECK(ends(NM_USERS_E_CANCELLED) && page.click("user-unlock") && auth.edit.flags == 0 && auth.fields == NM_USERS_FIELD_FLAGS);
  CHECK(ends(NM_USERS_E_CANCELLED) && page.click("user-password") && auth.kind == NM_USERS_PROPOSE_PASSWORD);
  CHECK(ends(NM_USERS_OK) && shows("user-password")); // stays with the account
  CHECK(page.click("user-lock") && !shows("user-save")); // back as it was
  CHECK(page.click("user-disks") && page.click("user-kind-admin") && page.click("user-full") && page.type("Т") && page.key(Key::Enter));
  CHECK(auth.fields == (NM_USERS_FIELD_RIGHTS | NM_USERS_FIELD_DISPLAY));
  CHECK(auth.edit.rights == (NM_USERS_RIGHTS_DEFAULT | NM_USERS_RIGHT_MEDIA | NM_USERS_RIGHT_USERS));
  auth.refuse = NM_USERS_E_BUSY;
  CHECK(ends(NM_USERS_E_LAST_ADMIN) && shows("without an administrator") && page.click("user-save") && shows("Another change"));
  auth.refuse = NM_USERS_OK;

  // The account changes behind the page: what the user typed stays, an
  // untouched page follows, a removed account closes.
  (*auth.users)[1].rights |= NM_USERS_RIGHT_INSTALL;
  CHECK(page.refresh() && shows("user-save") && shows(">Т<"));
  CHECK(page.click("user-back") && page.click("user-1001") && !shows("user-save"));
  (*auth.users)[1].rights &= ~NM_USERS_RIGHT_NET;
  CHECK(page.refresh() && !shows("user-save") && shows("id=\"user-net\" class=\"set-switch\""));
  auth.users->erase(auth.users->begin() + 1);
  CHECK(page.refresh() && shows("user-add") && !shows("taras"));

  // One's own: no way to lock oneself out.
  CHECK(page.click("user-1000") && !shows("user-remove") && !shows("user-lock") && !page.click("user-remove") && !page.click("user-lock"));
  // The server is away for a while: what is known stays.
  const auto kept = auth.users;
  auth.users.reset();
  CHECK(!page.refresh() && shows("olena"));
  auth.users = kept;

  // Without the right: one's own name and password.
  auth.me = "taras";
  auth.users->push_back(user(1001, "taras", "", NM_USERS_RIGHTS_DEFAULT));
  settings::UsersPage mine(std::make_unique<Accounts>(auth));
  CHECK(mine.html().find("user-add") == std::string::npos && !mine.click("user-add") && !mine.click("user-1000"));
  CHECK(mine.click("user-1001") && mine.html().find("user-kind") == std::string::npos && !mine.click("user-kind-admin") && !mine.click("user-net"));
  CHECK(mine.click("user-full") && mine.type("Тарас") && mine.click("user-save") && auth.fields == NM_USERS_FIELD_DISPLAY);
}

/// The window's part: the sidebar and the page take turns.
void in_the_window() {
  Server server;
  settings::SettingsModel m;
  for (const char *title : {"Files", "Network"}) {
    settings::PageStore ps;
    ps.page.id = ps.page.title = title;
    ps.page.category = config::kSettingsClassSystem;
    m.pages.push_back(std::move(ps));
  }
  m.pages[1].live = std::make_shared<settings::NetworkPage>(std::make_unique<Network>(server));
  settings::ViewState st;
  using enum settings::CommandKind;
  CHECK(settings::handle_text(m, st, "1").kind == None);
  CHECK(settings::handle_click(m, st, "nav-1").kind == Redraw && st.page == 1);
  CHECK(settings::build_settings_html(m, st).find("net-manual") != std::string::npos);
  CHECK(settings::handle_click(m, st, "net-manual").kind == Redraw);
  CHECK(settings::handle_text(m, st, "7").kind == Redraw && settings::handle_click(m, st, "f0-edit").kind == Redraw);
  CHECK(settings::handle_text(m, st, "7").kind == None); // that click took the keyboard away
  CHECK(settings::handle_key(m, st, Key::Up).kind == Redraw && st.page == 0);
}

} // namespace

int main() {
  text_field();
  network();
  users();
  in_the_window();
  std::cout << (g_failures == 0 ? "system pages: all good\n" : "system pages: FAILED\n");
  return g_failures == 0 ? 0 : 1;
}
