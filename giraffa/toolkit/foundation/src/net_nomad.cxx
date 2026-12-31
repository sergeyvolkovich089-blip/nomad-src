#include <foundation/net.hxx>

#include "nomad_windows.hxx"

#include <nomad.h>
#include <nomad/net.h>

#include <algorithm>
#include <mutex>

namespace foundation {

namespace {

static_assert(NM_NET_SPAN <= windows::kNetSlot);

/// Windows of open connections, one bit each.
class Slots {
public:
  int take() {
    std::lock_guard lock(m_Mutex);
    for (unsigned i = 0; i < windows::kNetSlots; ++i) {
      if ((m_Used >> i & 1) == 0) {
        m_Used |= std::uint64_t{1} << i;
        return static_cast<int>(i);
      }
    }
    return -1;
  }
  void give(int slot) {
    std::lock_guard lock(m_Mutex);
    m_Used &= ~(std::uint64_t{1} << slot);
  }

private:
  std::mutex m_Mutex;
  std::uint64_t m_Used = 0;
};

Slots &slots() {
  static Slots s;
  return s;
}

/// One connection, with a session of its own: no other thread waits for it.
class Stream final : public Connection {
public:
  Stream(std::string peer, std::chrono::milliseconds timeout, std::shared_ptr<const CancelFlag> cancel)
      : m_Peer(std::move(peer)), m_Timeout(timeout), m_Cancel(std::move(cancel)) {}
  ~Stream() override {
    if (m_Open) {
      nm_net_hang_up(&m_Net, m_Handle);
      nm_net_close(&m_Net);
    }
    if (m_Slot >= 0) slots().give(m_Slot);
  }

  Result<void> open(const std::string &host, std::uint16_t port) {
    if (nm_net_granted() == 0) {
      return Error{Error::Kind::Denied, "this program was not given the network (`net` in its manifest)", m_Peer};
    }
    m_Slot = slots().take();
    if (m_Slot < 0) return Error{Error::Kind::Io, "too many connections", m_Peer};
    const std::uint64_t va = windows::kNet + static_cast<std::uint64_t>(m_Slot) * windows::kNetSlot;
    if (nm_net_open(&m_Net, va) != 0) return failure(NM_NET_E_LINK);
    m_Open = true;
    std::uint32_t address = 0;
    if (const auto code = patient([&](std::uint64_t until) {
          return std::int64_t{nm_net_resolve(&m_Net, host.c_str(), &address, until)};
        });
        code != 0) {
      return failure(code);
    }
    // A connection being made is not picked up again by a second call, so its
    // wait is whole; the flag is looked at before it.
    if (m_Cancel && m_Cancel->cancelled()) return failure(kCancelled);
    m_Handle = nm_net_connect(&m_Net, address, port, nm_deadline_ms(static_cast<unsigned>(m_Timeout.count())));
    if (m_Handle <= 0) return failure(m_Handle);
    return {};
  }

  Result<void> send(std::span<const std::uint8_t> bytes) override {
    while (!bytes.empty()) {
      const auto n = patient([&](std::uint64_t until) {
        return nm_net_send(&m_Net, m_Handle, bytes.data(), bytes.size(), until);
      });
      if (n <= 0) return failure(n);
      bytes = bytes.subspan(static_cast<std::size_t>(n));
    }
    return {};
  }

  Result<std::size_t> receive(std::span<std::uint8_t> into) override {
    const auto n = patient([&](std::uint64_t until) {
      return nm_net_recv(&m_Net, m_Handle, into.data(), into.size(), until);
    });
    if (n < 0) return failure(n);
    return static_cast<std::size_t>(n);
  }

private:
  static constexpr std::int64_t kCancelled = -100;

  /// `call(deadline)` in short waits, to look at the flag between them.
  template <class Call> std::int64_t patient(Call call) {
    const std::uint64_t last = nm_deadline_ms(static_cast<unsigned>(m_Timeout.count()));
    for (;;) {
      if (m_Cancel && m_Cancel->cancelled()) return kCancelled;
      const std::uint64_t until = m_Cancel ? std::min(last, nm_deadline_ms(200)) : last;
      const std::int64_t got = call(until);
      if (got != NM_NET_E_TIMEOUT || until == last) return got;
    }
  }

  Error failure(std::int64_t code) const {
    using K = Error::Kind;
    switch (code) {
    case kCancelled: return {K::Cancelled, "stopped", m_Peer};
    case NM_NET_E_TIMEOUT: return {K::TimedOut, "no answer", m_Peer};
    case NM_NET_E_REFUSED: return {K::Refused, "the connection was refused", m_Peer};
    case NM_NET_E_NOT_FOUND: return {K::NotFound, "no such host", m_Peer};
    case NM_NET_E_CLOSED: return {K::Io, "the connection was cut", m_Peer};
    case NM_NET_E_BAD_ARGS: return {K::BadData, "not a host", m_Peer};
    default: return {K::NoNetwork, "the network service does not answer", m_Peer};
    }
  }

  std::string m_Peer;
  std::chrono::milliseconds m_Timeout;
  std::shared_ptr<const CancelFlag> m_Cancel;
  nm_net m_Net{};
  bool m_Open = false;
  int m_Slot = -1;
  std::int64_t m_Handle = 0;
};

} // namespace

Result<std::unique_ptr<Connection>> Connection::open(const std::string &host, std::uint16_t port,
                                                     std::chrono::milliseconds timeout,
                                                     std::shared_ptr<const CancelFlag> cancel) {
  auto stream = std::make_unique<Stream>(host + ":" + std::to_string(port), timeout, std::move(cancel));
  if (auto done = stream->open(host, port); !done) return done.error();
  return std::unique_ptr<Connection>(std::move(stream));
}

} // namespace foundation
