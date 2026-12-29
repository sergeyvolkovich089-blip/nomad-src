#include "network_page.hxx"

#include <array>
#include <charconv>
#include <cstdio>
#include <cstring>

namespace giraffa::settings {
namespace {

using ui::escape_html;

constexpr std::array<const char *, NM_NET_DNS_MAX> kDns{"net-dns-0", "net-dns-1", "net-dns-2"};

std::string address_text(std::uint32_t address) {
  if (address == 0) return {};
  char text[16];
  nm_net_format_address(address, text);
  return text;
}

std::optional<std::uint32_t> address_of(const std::string &text) {
  std::uint32_t address = 0;
  if (nm_net_parse_address(text.c_str(), &address) == 0) return std::nullopt;
  return address;
}

/// "24", or the same as a mask, "255.255.255.0". 0: neither.
unsigned prefix_of(const std::string &text) {
  unsigned number = 0;
  const char *end = text.data() + text.size();
  if (const auto r = std::from_chars(text.data(), end, number); r.ec == std::errc{} && r.ptr == end) return number <= 32 ? number : 0;
  const auto mask = address_of(text);
  if (!mask) return 0;
  std::uint32_t bits = 0; // in the order of reading
  for (unsigned part = 0; part < 4; ++part) bits = bits << 8U | (*mask >> (8U * part) & 0xFFU);
  unsigned n = 0;
  while (n < 32 && (bits & 0x80000000U) != 0) {
    bits <<= 1U;
    ++n;
  }
  return bits == 0 ? n : 0;
}

/// Without the spaces that come with a copied address.
std::string trimmed(const std::string &text) {
  const auto from = text.find_first_not_of(' ');
  return from == std::string::npos ? std::string() : text.substr(from, text.find_last_not_of(' ') - from + 1);
}

std::string said(std::string_view text) {
  return "<span class=\"set-value\">" + escape_html(text.empty() ? "None" : text) + "</span>";
}

} // namespace

NetworkPage::NetworkPage(std::unique_ptr<INetwork> network) : m_Network(std::move(network)) {
  m_Form.add("net-address", {.placeholder = "192.168.1.20", .limit = 32});
  m_Form.add("net-prefix", {.placeholder = "24", .limit = 32});
  m_Form.add("net-gateway", {.placeholder = "None", .limit = 32});
  for (const char *id : kDns) m_Form.add(id, {.limit = 32});
  (void)refresh();
}

void NetworkPage::show(const nm_net_config &config) {
  m_Manual = config.manual != 0;
  m_Form["net-address"].set_text(address_text(config.address));
  m_Form["net-prefix"].set_text(config.prefix != 0 ? std::to_string(config.prefix) : "");
  m_Form["net-gateway"].set_text(address_text(config.gateway));
  for (std::size_t i = 0; i < kDns.size(); ++i) m_Form[kDns[i]].set_text(address_text(config.dns[i]));
  m_Changed = false;
  m_Wrong.clear();
}

bool NetworkPage::refresh() {
  auto now = m_Network->state();
  const bool may = m_Network->may_configure();
  const auto same = [](const nm_net_state &a, const nm_net_state &b) {
    const auto config = [](const nm_net_config &x, const nm_net_config &y) {
      return x.manual == y.manual && x.address == y.address && x.prefix == y.prefix && x.gateway == y.gateway &&
             std::memcmp(x.dns, y.dns, sizeof x.dns) == 0;
    };
    return config(a.config, b.config) && a.configured == b.configured && a.address == b.address &&
           a.prefix == b.prefix && a.gateway == b.gateway && std::memcmp(a.dns, b.dns, sizeof a.dns) == 0 &&
           std::memcmp(a.mac, b.mac, sizeof a.mac) == 0 && a.kept == b.kept;
  };
  if (may == m_May && now.has_value() == m_State.has_value() && (!now || same(*now, *m_State))) return false;
  m_May = may;
  m_State = now;
  if (now && !m_Changed) show(now->config);
  return true;
}

NetworkPage::Reading NetworkPage::read() const {
  Reading r;
  const auto wrong = [&](const char *field, const char *why) {
    r.field = field;
    r.why = why;
    return r;
  };
  const auto text = [&](const char *id) { return trimmed(m_Form[id].text()); };
  if (m_Manual) {
    r.config.manual = 1;
    const auto address = address_of(text("net-address"));
    if (!address) return wrong("net-address", "An address is four numbers from 0 to 255, like 192.168.1.20.");
    r.config.address = *address;
    r.config.prefix = prefix_of(text("net-prefix"));
    if (r.config.prefix == 0) return wrong("net-prefix", "The network is a number from 1 to 32, or a mask like 255.255.255.0.");
    if (const auto gateway = text("net-gateway"); !gateway.empty()) {
      const auto parsed = address_of(gateway);
      if (!parsed) return wrong("net-gateway", "The router is an address like 192.168.1.1, or nothing.");
      r.config.gateway = *parsed;
    }
  }
  std::size_t count = 0;
  for (const char *id : kDns) {
    const auto server = text(id);
    if (server.empty()) continue; // a gap in the fields is no gap in the list
    const auto parsed = address_of(server);
    if (!parsed || *parsed == 0) return wrong(id, "A name server is an address like 9.9.9.9.");
    r.config.dns[count++] = *parsed;
  }
  switch (nm_net_config_check(&r.config)) {
  case NM_NET_CONFIG_GOOD: break;
  case NM_NET_CONFIG_ADDRESS: return wrong("net-address", "No computer can have this address in its network.");
  case NM_NET_CONFIG_PREFIX: return wrong("net-prefix", "The network is a number from 1 to 32.");
  case NM_NET_CONFIG_GATEWAY: return wrong("net-gateway", "The router must be another address of the same network.");
  case NM_NET_CONFIG_DNS:
    for (const char *id : kDns) {
      nm_net_config alone{};
      alone.dns[0] = address_of(text(id)).value_or(0);
      if (nm_net_config_check(&alone) != NM_NET_CONFIG_GOOD) return wrong(id, "No name server can have this address.");
    }
    return wrong(kDns[0], "No name server can have this address.");
  }
  return r;
}

void NetworkPage::apply(const nm_net_config &config) {
  const auto answer = m_Network->configure(config);
  m_NoteBad = answer == INetwork::Answer::Denied || answer == INetwork::Answer::Failed;
  switch (answer) {
  case INetwork::Answer::Kept: m_Note = "The network is set up."; break;
  case INetwork::Answer::UntilRestart: m_Note = "The network is set up until the next start: it could not be saved."; break;
  case INetwork::Answer::Denied: m_Note = "Only an administrator can set the network up."; break;
  case INetwork::Answer::Failed: m_Note = "The network service did not take the change."; break;
  }
  if (m_NoteBad) return;
  m_Form.focus("");
  m_Changed = false;
  m_State.reset(); // read anew, whatever it was
  (void)refresh();
}

bool NetworkPage::click(std::string_view target) {
  if (!m_State || !m_May) return false;
  if (target == "net-auto" || target == "net-manual") {
    const bool manual = target == "net-manual";
    if (manual == m_Manual) return false;
    m_Manual = manual;
    m_Changed = true;
    m_Wrong.clear();
    m_Note.clear();
    // What the network gave is where a set-up by hand starts from.
    if (manual && m_Form["net-address"].text().empty() && m_State->configured != 0) {
      m_Form["net-address"].set_text(address_text(m_State->address));
      m_Form["net-prefix"].set_text(std::to_string(m_State->prefix));
      m_Form["net-gateway"].set_text(address_text(m_State->gateway));
      if (m_Form[kDns[0]].text().empty()) {
        for (std::size_t i = 0; i < kDns.size(); ++i) m_Form[kDns[i]].set_text(address_text(m_State->dns[i]));
      }
    }
    m_Form.focus(manual ? "net-address" : "");
    return true;
  }
  if (target == "net-apply" && m_Changed) {
    const Reading r = read();
    m_Wrong = r.field;
    if (!r.field.empty()) {
      m_Note = r.why;
      m_NoteBad = true;
      m_Form.focus(r.field);
      return true;
    }
    apply(r.config);
    return true;
  }
  if (target == "net-revert" && m_Changed) {
    show(m_State->config);
    m_Form.focus("");
    m_Note.clear();
    return true;
  }
  if (target == "net-renew" && !m_Changed && !m_Manual) {
    apply(m_State->config);
    return true;
  }
  return m_Form.click(target);
}

bool NetworkPage::key(ui::Key key) {
  if (key == ui::Key::Enter && !m_Form.focused().empty()) return click("net-apply");
  const std::string before = m_Form.focused().empty() ? "" : m_Form[m_Form.focused()].text();
  // The fields of a set-up by hand are not there while the network gives the address.
  bool again = m_Form.key(key);
  while (again && !m_Manual && (key == ui::Key::Tab || key == ui::Key::BackTab) &&
         !m_Form.focused().starts_with("net-dns"))
    again = m_Form.key(key);
  if (again && !m_Form.focused().empty() && key != ui::Key::Tab && key != ui::Key::BackTab &&
      m_Form[m_Form.focused()].text() != before) {
    m_Changed = true;
    m_Wrong.clear();
    m_Note.clear();
  }
  return again;
}

bool NetworkPage::type(std::string_view utf8) {
  if (!m_Form.type(utf8)) return false;
  m_Changed = true;
  m_Wrong.clear();
  m_Note.clear();
  return true;
}

std::string NetworkPage::html() const {
  if (!m_State) {
    return "<div class=\"set-group\"><div class=\"set-empty\">No network here: this computer has no card "
           "the system can drive, or this account may not use it.</div></div>";
  }
  const auto &s = *m_State;
  std::string out = "<div class=\"set-group\">";
  const std::string where =
      s.configured != 0 ? address_text(s.address) + "/" + std::to_string(s.prefix)
      : s.config.manual != 0 ? "Not set"
                             : "Waiting for the network to give an address";
  out += row("Address", s.configured == 0 ? "" : s.config.manual != 0 ? "Set by hand" : "Given by the network",
             said(where) + (m_May && !m_Changed && !m_Manual ? "<div id=\"net-renew\" class=\"g-btn g-btn-sm\">Renew</div>" : ""));
  out += row("Router", "", said(address_text(s.gateway)));
  std::string servers;
  for (const auto server : s.dns) {
    if (server != 0) servers += (servers.empty() ? "" : ", ") + address_text(server);
  }
  out += row("Name servers", "", said(servers));
  char mac[18];
  std::snprintf(mac, sizeof mac, "%02x:%02x:%02x:%02x:%02x:%02x", s.mac[0], s.mac[1], s.mac[2], s.mac[3], s.mac[4], s.mac[5]);
  out += row("Card", "Its own address, the same in every network", said(mac), true) + "</div>";

  if (!m_May) {
    return out + "<div class=\"set-note\">Only an administrator can change these.</div>";
  }
  const auto field = [&](const char *id) { return m_Form.html(id, m_Wrong == id ? "bad" : ""); };
  out += "<div class=\"set-group\">";
  out += row("Set up", "By the network, or with an address of your own",
             std::string("<div class=\"set-seg\"><div id=\"net-auto\" class=\"set-seg-item") + (m_Manual ? "" : " active") +
                 "\">Automatic</div><div id=\"net-manual\" class=\"set-seg-item" + (m_Manual ? " active" : "") +
                 "\">By hand</div></div>");
  if (m_Manual) {
    out += row("Address", "", field("net-address"));
    out += row("Network", "How many bits of the address name it, or a mask", field("net-prefix"));
    out += row("Router", "The way out of the network", field("net-gateway"));
  }
  std::string dns = "<div class=\"set-fields\">";
  for (const char *id : kDns) dns += field(id);
  out += row("Name servers", m_Manual ? "Asked in this order" : "Empty: those of the network", dns + "</div>", true) + "</div>";
  if (m_Changed) {
    out += "<div class=\"set-actions\"><div id=\"net-apply\" class=\"g-btn g-btn-primary\">Apply</div>"
           "<div id=\"net-revert\" class=\"g-btn g-btn-ghost\">Cancel</div></div>";
  }
  return out + note_html(m_Note, m_NoteBad);
}

} // namespace giraffa::settings
