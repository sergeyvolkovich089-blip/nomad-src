#pragma once

#include "live_page.hxx"

#include <nomad/netconf.h>

#include <memory>
#include <optional>
#include <string>

namespace giraffa::settings {

/// The network service, as far as the page needs it.
class INetwork {
public:
  virtual ~INetwork() = default;
  /// Nothing: the system has no network (no card, no server).
  [[nodiscard]] virtual std::optional<nm_net_state> state() = 0;
  [[nodiscard]] virtual bool may_configure() const = 0;

  enum class Answer { Kept, UntilRestart, Denied, Failed };
  virtual Answer configure(const nm_net_config &config) = 0;
};

/// This system's; null where a program cannot set the network up.
[[nodiscard]] std::unique_ptr<INetwork> system_network();

/// The address of the interface: the network's own, or set by hand.
class NetworkPage final : public ILivePage {
public:
  explicit NetworkPage(std::unique_ptr<INetwork> network);

  [[nodiscard]] std::string html() const override;
  bool refresh() override;
  bool click(std::string_view target) override;
  bool key(ui::Key key) override;
  bool type(std::string_view utf8) override;

private:
  struct Reading {
    nm_net_config config{};
    std::string field; ///< the first one that is wrong; "": the configuration is good
    std::string why;
  };
  [[nodiscard]] Reading read() const;
  void show(const nm_net_config &config);
  void apply(const nm_net_config &config);

  std::unique_ptr<INetwork> m_Network;
  std::optional<nm_net_state> m_State;
  bool m_May = false;
  ui::Form m_Form;
  bool m_Manual = false;
  /// The user is changing something: what the server says stays out of the fields.
  bool m_Changed = false;
  std::string m_Wrong; ///< the field to mark after a try to apply
  std::string m_Note;
  bool m_NoteBad = false;
};

} // namespace giraffa::settings
