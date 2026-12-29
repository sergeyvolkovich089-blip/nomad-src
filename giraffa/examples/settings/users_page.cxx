#include "users_page.hxx"

#include <algorithm>
#include <charconv>
#include <cstring>

namespace giraffa::settings {
namespace {

using ui::escape_html;

constexpr std::string_view kName = "user-name", kFull = "user-full";

template <std::size_t N> std::string text_of(const std::uint8_t (&field)[N]) {
  return {reinterpret_cast<const char *>(field), static_cast<std::size_t>(std::find(field, field + N, 0) - field)};
}

/// Of a field that holds it: the form's limits are the fields'.
template <std::size_t N> void put(std::uint8_t (&field)[N], const std::string &text) {
  std::memcpy(field, text.data(), std::min(text.size(), N - 1));
}

/// srv-auth's rule for a login name.
bool good_name(const std::string &name) {
  const auto small = [](char c) { return c >= 'a' && c <= 'z'; };
  return !name.empty() && name.size() <= NM_USERS_NAME_MAX && small(name.front()) &&
         std::all_of(name.begin(), name.end(), [&](char c) { return small(c) || (c >= '0' && c <= '9') || c == '_' || c == '-'; });
}

std::string shown_name(const nm_users_user_info &u) {
  const std::string full = text_of(u.display);
  return full.empty() ? text_of(u.name) : full;
}

/// The first letter in a circle.
std::string face(const std::string &name, bool off) {
  std::size_t n = name.empty() ? 0 : 1;
  while (n < name.size() && (static_cast<unsigned char>(name[n]) & 0xC0U) == 0x80U) ++n;
  std::string letter = name.substr(0, n);
  if (n == 1 && letter[0] >= 'a' && letter[0] <= 'z') letter[0] = static_cast<char>(letter[0] - 'a' + 'A');
  return std::string("<div class=\"set-face") + (off ? " off" : "") + "\">" + escape_html(letter) + "</div>";
}

std::string switch_html(std::string_view id, bool on) {
  return "<div id=\"" + std::string(id) + "\" class=\"set-switch" + (on ? " on" : "") + "\"><div class=\"set-knob\"></div></div>";
}

std::string button(std::string_view id, std::string_view text, std::string_view kind = {}) {
  return "<div id=\"" + std::string(id) + "\" class=\"g-btn " + std::string(kind) + "\">" + std::string(text) + "</div>";
}

/// What a switch gives.
struct Right {
  const char *id, *label, *hint;
  std::uint32_t bit;
};
constexpr Right kRights[] = {
    {"user-net", "Use the network", "", NM_USERS_RIGHT_NET},
    {"user-disks", "Work with whole disks", "Format, check and partition them", NM_USERS_RIGHT_MEDIA},
    {"user-install", "Install Nomad", "On another disk, where the system can do it", NM_USERS_RIGHT_INSTALL},
};
/// Those an administrator starts with and nobody else.
constexpr std::uint32_t kAdminRights = NM_USERS_RIGHT_USERS | NM_USERS_RIGHT_MEDIA | NM_USERS_RIGHT_INSTALL;

std::string told(std::uint64_t outcome) {
  switch (outcome) {
  case NM_USERS_OK: return "The change was made.";
  case NM_USERS_E_CANCELLED: return "Nothing was changed.";
  case NM_USERS_E_BUSY: return "Another change is being confirmed. Try again after it.";
  case NM_USERS_E_EXISTS: return "There is already a user with this name.";
  case NM_USERS_E_LAST_ADMIN: return "The system would be left without an administrator.";
  case NM_USERS_E_DENIED: return "Only an administrator can do this.";
  case NM_USERS_E_NO_STORE: return "On this system the accounts cannot be changed.";
  case NM_USERS_E_NO_USER: return "This account is gone.";
  case NM_USERS_E_FULL: return "There is no room for another account.";
  case NM_USERS_E_LOCKED: return "Too many wrong passwords. Try again in a while.";
  default: return "The change was refused (error " + std::to_string(outcome) + ").";
  }
}

} // namespace

UsersPage::UsersPage(std::unique_ptr<IAccounts> accounts) : m_Accounts(std::move(accounts)) { (void)refresh(); }

UsersPage::~UsersPage() {
  if (m_Waiting) m_Accounts->withdraw(m_Waiting->id);
}

const nm_users_user_info *UsersPage::account(std::uint32_t uid) const {
  const auto it = std::find_if(m_Users.begin(), m_Users.end(), [&](const auto &u) { return u.uid == uid; });
  return it != m_Users.end() ? &*it : nullptr;
}

const nm_users_user_info *UsersPage::own() const {
  const auto it = std::find_if(m_Users.begin(), m_Users.end(), [me = m_Accounts->me()](const auto &u) { return text_of(u.name) == me; });
  return it != m_Users.end() ? &*it : nullptr;
}

bool UsersPage::admin() const {
  const auto *u = own();
  return u != nullptr && (u->rights & NM_USERS_RIGHT_USERS) != 0;
}

void UsersPage::say(std::string text, bool bad) {
  m_Note = std::move(text);
  m_NoteBad = bad;
}

bool UsersPage::changed() const {
  const auto *u = account(m_Uid);
  return u != nullptr && (m_Form[kFull].text() != text_of(u->display) || m_Rights != u->rights ||
                          m_Locked != ((u->flags & NM_USERS_FLAG_LOCKED) != 0));
}

void UsersPage::open(View view, const nm_users_user_info *user) {
  m_View = view;
  m_Form.clear();
  m_NameWrong = false;
  m_Uid = user != nullptr ? user->uid : 0;
  m_Rights = user != nullptr ? user->rights : NM_USERS_RIGHTS_DEFAULT;
  m_Locked = user != nullptr && (user->flags & NM_USERS_FLAG_LOCKED) != 0;
  if (view == View::List) return;
  if (view == View::Fresh) m_Form.add(std::string(kName), {.placeholder = "olena", .limit = NM_USERS_NAME_MAX});
  m_Form.add(std::string(kFull), {.placeholder = "None", .limit = sizeof(nm_users_user_info::display) - 1});
  if (user != nullptr) m_Form[kFull].set_text(text_of(user->display));
  if (view == View::Fresh) m_Form.focus(kName);
}

bool UsersPage::refresh() {
  bool draw = false;
  if (m_Waiting) {
    if (const auto outcome = m_Accounts->outcome(m_Waiting->id)) {
      const bool done = *outcome == NM_USERS_OK;
      say(told(*outcome), !done && *outcome != NM_USERS_E_CANCELLED);
      // A refusal leaves the form as it was filled in.
      const bool leave = done && m_Waiting->kind != NM_USERS_PROPOSE_PASSWORD;
      m_Waiting.reset();
      if (leave) open(View::List, nullptr);
      draw = true;
    }
  }
  auto now = m_Accounts->list();
  if (!now) return draw; // srv-auth is starting again: what was read stays
  const auto same = [](const nm_users_user_info &a, const nm_users_user_info &b) {
    return a.uid == b.uid && a.rights == b.rights && a.flags == b.flags && text_of(a.name) == text_of(b.name) &&
           text_of(a.display) == text_of(b.display);
  };
  if (m_Known && std::equal(now->begin(), now->end(), m_Users.begin(), m_Users.end(), same)) return draw;
  const auto *before = m_View == View::Account ? account(m_Uid) : nullptr;
  const bool untouched = before != nullptr && !changed();
  m_Users = std::move(*now);
  m_Known = true;
  if (m_View == View::Account && !m_Waiting) {
    const auto *user = account(m_Uid);
    if (user == nullptr) open(View::List, nullptr);
    else if (untouched) open(View::Account, user);
  }
  return true;
}

void UsersPage::propose(std::uint64_t kind, std::uint64_t fields, const nm_users_user_edit &edit, std::string title) {
  std::uint64_t id = 0;
  m_Form.focus("");
  if (const auto status = m_Accounts->propose(kind, fields, edit, id); status != NM_USERS_OK) return say(told(status), true);
  say("", false);
  m_Waiting = Waiting{id, kind, std::move(title)};
}

void UsersPage::save() {
  const auto *u = account(m_Uid);
  if (u == nullptr) return;
  nm_users_user_edit edit{};
  std::uint64_t fields = 0;
  edit.uid = m_Uid;
  if (m_Form[kFull].text() != text_of(u->display)) {
    fields |= NM_USERS_FIELD_DISPLAY;
    put(edit.display, m_Form[kFull].text());
  }
  if (m_Rights != u->rights) {
    fields |= NM_USERS_FIELD_RIGHTS;
    edit.rights = m_Rights;
  }
  if (m_Locked != ((u->flags & NM_USERS_FLAG_LOCKED) != 0)) {
    fields |= NM_USERS_FIELD_FLAGS;
    edit.flags = u->flags ^ NM_USERS_FLAG_LOCKED;
  }
  propose(NM_USERS_PROPOSE_UPDATE, fields, edit, "Change " + text_of(u->name));
}

void UsersPage::add() {
  const std::string name = m_Form[kName].text();
  m_NameWrong = !good_name(name);
  if (m_NameWrong) {
    m_Form.focus(kName);
    return say("A login name is made of small Latin letters, digits, - and _. It starts with a letter and has no more than 15.",
               true);
  }
  nm_users_user_edit edit{};
  put(edit.name, name);
  put(edit.display, m_Form[kFull].text());
  edit.rights = m_Rights;
  propose(NM_USERS_PROPOSE_ADD, 0, edit, "Add " + name);
}

bool UsersPage::click(std::string_view target) {
  if (m_Waiting) {
    if (target != "user-cancel") return false;
    m_Accounts->withdraw(m_Waiting->id);
    return refresh();
  }
  const auto *mine = own();
  const bool admin = this->admin();
  if (m_View == View::List) {
    if (target == "user-add" && admin) {
      say("", false);
      open(View::Fresh, nullptr);
      return true;
    }
    std::uint32_t uid = 0;
    if (!target.starts_with("user-")) return false;
    const char *end = target.data() + target.size();
    if (const auto r = std::from_chars(target.data() + 5, end, uid); r.ec != std::errc{} || r.ptr != end) return false;
    const auto *u = account(uid);
    if (u == nullptr || (!admin && u != mine)) return false;
    say("", false);
    open(View::Account, u);
    return true;
  }
  if (target == "user-back") {
    say("", false);
    open(View::List, nullptr);
    return true;
  }
  const bool fresh = m_View == View::Fresh;
  const auto *u = fresh ? nullptr : account(m_Uid);
  if (!fresh && u == nullptr) return false;
  if (admin) {
    if (target == "user-kind-admin" || target == "user-kind-user") {
      const bool to_admin = target == "user-kind-admin";
      if (to_admin == ((m_Rights & NM_USERS_RIGHT_USERS) != 0)) return false;
      const std::uint32_t bits = fresh ? kAdminRights : NM_USERS_RIGHT_USERS;
      m_Rights = to_admin ? m_Rights | bits : m_Rights & ~bits;
      return true;
    }
    for (const auto &right : kRights) {
      if (target != right.id) continue;
      m_Rights ^= right.bit;
      return true;
    }
    if (!fresh && u != mine) {
      nm_users_user_edit edit{};
      edit.uid = m_Uid;
      if (target == "user-lock") {
        m_Locked = !m_Locked;
        return true;
      }
      if (target == "user-remove") {
        propose(NM_USERS_PROPOSE_REMOVE, 0, edit, "Remove " + text_of(u->name));
        return true;
      }
    }
    if (!fresh && target == "user-unlock" && (u->flags & NM_USERS_FLAG_LOCKED_OUT) != 0) {
      nm_users_user_edit edit{};
      edit.uid = m_Uid;
      edit.flags = u->flags & ~NM_USERS_FLAG_LOCKED_OUT;
      propose(NM_USERS_PROPOSE_UPDATE, NM_USERS_FIELD_FLAGS, edit, "Let " + text_of(u->name) + " in again");
      return true;
    }
    if (fresh && target == "user-create") {
      add();
      return true;
    }
  }
  if (!fresh && target == "user-password") {
    nm_users_user_edit edit{};
    edit.uid = m_Uid;
    propose(NM_USERS_PROPOSE_PASSWORD, 0, edit, "New password for " + text_of(u->name));
    return true;
  }
  if (!fresh && target == "user-save" && changed()) {
    save();
    return true;
  }
  return m_Form.click(target);
}

bool UsersPage::key(ui::Key key) {
  if (m_Waiting) return false;
  if (key == ui::Key::Enter && !m_Form.focused().empty()) return click(m_View == View::Fresh ? "user-create" : "user-save");
  return m_Form.key(key);
}

bool UsersPage::type(std::string_view utf8) {
  if (m_Waiting || !m_Form.type(utf8)) return false;
  m_NameWrong = false;
  return true;
}

std::string UsersPage::html() const {
  if (!m_Known) return "<div class=\"set-group\"><div class=\"set-empty\">The login service does not answer.</div></div>";
  const std::string note = note_html(m_Note, m_NoteBad);
  if (m_Waiting) return waiting_html();
  return (m_View == View::List ? list_html() : form_html()) + note;
}

std::string UsersPage::list_html() const {
  const auto *mine = own();
  const bool may = admin();
  std::string out = "<div class=\"set-group\">";
  for (const auto &u : m_Users) {
    const std::string name = text_of(u.name);
    const bool locked = (u.flags & NM_USERS_FLAG_LOCKED) != 0, opens = may || &u == mine;
    std::string about = name;
    about += (u.rights & NM_USERS_RIGHT_USERS) != 0 ? " \u00b7 Administrator" : " \u00b7 User";
    if (locked) about += " \u00b7 Locked";
    else if ((u.flags & NM_USERS_FLAG_LOCKED_OUT) != 0) about += " \u00b7 Too many wrong passwords";
    out += "<div id=\"user-" + std::to_string(u.uid) + "\" class=\"set-user" + (opens ? " opens" : "") +
           (&u == &m_Users.back() ? " last" : "") + "\">" + face(shown_name(u), locked) + "<div class=\"set-text\"><div class=\"set-label\">" +
           escape_html(shown_name(u)) + "</div><div class=\"set-hint\">" + escape_html(about) + "</div></div>" +
           (&u == mine ? "<span class=\"g-badge\">You</span>" : "") + "</div>";
  }
  out += "</div>";
  if (may) return out + "<div class=\"set-actions\">" + button("user-add", "Add a user", "g-btn-primary") + "</div>";
  return out + "<div class=\"set-note\">Only an administrator can change other accounts.</div>";
}

std::string UsersPage::form_html() const {
  const bool fresh = m_View == View::Fresh, may = admin();
  const auto *u = fresh ? nullptr : account(m_Uid);
  const bool self = u != nullptr && u == own();
  std::string out = "<div class=\"set-group\">";
  if (fresh) {
    out += row("Login name", "It cannot be changed later", m_Form.html(kName, m_NameWrong ? "bad" : ""));
  } else if (u != nullptr) {
    out += row("Login name", "", "<span class=\"set-value\">" + escape_html(text_of(u->name)) + "</span>");
  }
  out += row("Full name", "", m_Form.html(kFull), !may && fresh);
  if (!fresh) out += row("Password", "", button("user-password", "Change", "g-btn-sm"), !may);
  if (may) {
    const bool admin = (m_Rights & NM_USERS_RIGHT_USERS) != 0;
    out += row("Kind", "An administrator manages accounts, programs and the network",
               std::string("<div class=\"set-seg\"><div id=\"user-kind-user\" class=\"set-seg-item") + (admin ? "" : " active") +
                   "\">User</div><div id=\"user-kind-admin\" class=\"set-seg-item" + (admin ? " active" : "") + "\">Administrator</div></div>",
               true);
    out += "</div><div class=\"set-group\">";
    const bool locks = !fresh && !self;
    for (const auto &right : kRights) {
      out += row(right.label, right.hint, switch_html(right.id, (m_Rights & right.bit) != 0), !locks && &right == std::end(kRights) - 1);
    }
    if (locks) out += row("Locked", "Nobody can log in as this user", switch_html("user-lock", m_Locked), true);
  }
  out += "</div>";
  if (may && u != nullptr && (u->flags & NM_USERS_FLAG_LOCKED_OUT) != 0) {
    out += "<div class=\"set-group\">" +
           row("Too many wrong passwords", "The account opens again by itself in a while", button("user-unlock", "Let in now", "g-btn-sm"), true) + "</div>";
  }
  out += "<div class=\"set-actions\">";
  if (fresh) out += button("user-create", "Add", "g-btn-primary") + button("user-back", "Cancel", "g-btn-ghost");
  else if (changed()) out += button("user-save", "Save", "g-btn-primary") + button("user-back", "Cancel", "g-btn-ghost");
  else out += button("user-back", "All users");
  if (may && !fresh && !self) out += button("user-remove", "Remove this user", "g-btn-danger");
  return out + "</div>";
}

std::string UsersPage::waiting_html() const {
  return "<div class=\"set-group\"><div class=\"set-ask\"><div class=\"set-ask-title\">" + escape_html(m_Waiting->title) +
         "</div><div class=\"set-keys\"><span>Press</span><span class=\"set-key\">Ctrl</span><span class=\"set-key\">Alt</span>"
         "<span class=\"set-key\">Delete</span><span>to confirm.</span></div>"
         "<div class=\"set-note\">The system will show the change and ask for your password on its own screen. "
         "No program ever needs it: do not type it anywhere else.</div></div></div>"
         "<div class=\"set-actions\">" + button("user-cancel", "Cancel") + "</div>";
}

} // namespace giraffa::settings
