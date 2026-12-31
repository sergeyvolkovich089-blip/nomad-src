#pragma once

#include "live_page.hxx"

#include <nomad/proto/users.h>

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace giraffa::settings {

/// The accounts at srv-auth. A program changes nothing itself: it proposes, and
/// the user confirms on the login program's screen, with a password that never
/// comes here.
class IAccounts {
public:
  virtual ~IAccounts() = default;
  /// The login name of whoever runs this program.
  [[nodiscard]] virtual std::string me() const = 0;
  [[nodiscard]] virtual std::optional<std::vector<nm_users_user_info>> list() = 0;
  /// NM_USERS_OK and the proposal's id, or the refusal.
  virtual std::uint64_t propose(std::uint64_t kind, std::uint64_t fields, const nm_users_user_edit &edit,
                                std::uint64_t &id) = 0;
  /// The status it ended with; nothing while the user has not decided.
  virtual std::optional<std::uint64_t> outcome(std::uint64_t id) = 0;
  virtual void withdraw(std::uint64_t id) = 0;
};

/// This system's; null where the program has no such service.
[[nodiscard]] std::unique_ptr<IAccounts> system_accounts();

class UsersPage final : public ILivePage {
public:
  explicit UsersPage(std::unique_ptr<IAccounts> accounts);
  ~UsersPage() override;

  [[nodiscard]] std::string html() const override;
  bool refresh() override;
  bool click(std::string_view target) override;
  bool key(ui::Key key) override;
  bool type(std::string_view utf8) override;

private:
  enum class View { List, Account, Fresh };
  struct Waiting {
    std::uint64_t id;
    std::uint64_t kind;
    std::string title;
  };

  [[nodiscard]] const nm_users_user_info *account(std::uint32_t uid) const;
  [[nodiscard]] const nm_users_user_info *own() const;
  [[nodiscard]] bool admin() const;
  [[nodiscard]] bool changed() const;
  void open(View view, const nm_users_user_info *user);
  void say(std::string text, bool bad);
  void propose(std::uint64_t kind, std::uint64_t fields, const nm_users_user_edit &edit, std::string title);
  void save();
  void add();
  [[nodiscard]] std::string list_html() const;
  [[nodiscard]] std::string form_html() const;
  [[nodiscard]] std::string waiting_html() const;

  std::unique_ptr<IAccounts> m_Accounts;
  std::vector<nm_users_user_info> m_Users;
  bool m_Known = false; ///< the server answered at least once
  View m_View = View::List;
  std::uint32_t m_Uid = 0;    ///< the account that is open
  std::uint32_t m_Rights = 0; ///< as the switches of the open account stand
  bool m_Locked = false;
  ui::Form m_Form;
  bool m_NameWrong = false;
  std::optional<Waiting> m_Waiting;
  std::string m_Note;
  bool m_NoteBad = false;
};

} // namespace giraffa::settings
