#include <foundation/net.hxx>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

namespace foundation {

namespace {

using Clock = std::chrono::steady_clock;

class Socket final : public Connection {
public:
  Socket(int fd, std::string peer, std::chrono::milliseconds timeout, std::shared_ptr<const CancelFlag> cancel)
      : m_Fd(fd), m_Peer(std::move(peer)), m_Timeout(timeout), m_Cancel(std::move(cancel)) {}
  ~Socket() override { ::close(m_Fd); }

  Result<void> connect(const sockaddr *address, socklen_t length) {
    if (::connect(m_Fd, address, length) != 0) {
      if (errno != EINPROGRESS) return failure(errno);
      if (auto ready = wait(POLLOUT); !ready) return ready;
      int code = 0;
      socklen_t size = sizeof code;
      if (::getsockopt(m_Fd, SOL_SOCKET, SO_ERROR, &code, &size) != 0) code = errno;
      if (code != 0) return failure(code);
    }
    return {};
  }

  Result<void> send(std::span<const std::uint8_t> bytes) override {
    while (!bytes.empty()) {
      const ssize_t n = ::send(m_Fd, bytes.data(), bytes.size(), MSG_NOSIGNAL);
      if (n > 0) {
        bytes = bytes.subspan(static_cast<std::size_t>(n));
      } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
        if (auto ready = wait(POLLOUT); !ready) return ready;
      } else if (errno != EINTR) {
        return failure(errno);
      }
    }
    return {};
  }

  Result<std::size_t> receive(std::span<std::uint8_t> into) override {
    for (;;) {
      const ssize_t n = ::recv(m_Fd, into.data(), into.size(), 0);
      if (n >= 0) return static_cast<std::size_t>(n);
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        if (auto ready = wait(POLLIN); !ready) return ready.error();
      } else if (errno != EINTR) {
        return failure(errno);
      }
    }
  }

private:
  Error failure(int code) const {
    using K = Error::Kind;
    const K kind = code == ECONNREFUSED                              ? K::Refused
                   : code == ENETUNREACH || code == EHOSTUNREACH     ? K::NoNetwork
                   : code == ETIMEDOUT                               ? K::TimedOut
                                                                     : K::Io;
    return {kind, std::strerror(code), m_Peer};
  }

  Result<void> wait(short events) const {
    const auto until = Clock::now() + m_Timeout;
    for (;;) {
      if (m_Cancel && m_Cancel->cancelled()) return Error{Error::Kind::Cancelled, "stopped", m_Peer};
      const auto left = std::chrono::ceil<std::chrono::milliseconds>(until - Clock::now()).count();
      if (left <= 0) return Error{Error::Kind::TimedOut, "no answer", m_Peer};
      pollfd p{m_Fd, events, 0};
      // In parts, to look at the flag.
      if (::poll(&p, 1, static_cast<int>(std::min<long>(left, 100))) > 0) return {};
    }
  }

  int m_Fd;
  std::string m_Peer;
  std::chrono::milliseconds m_Timeout;
  std::shared_ptr<const CancelFlag> m_Cancel;
};

} // namespace

Result<std::unique_ptr<Connection>> Connection::open(const std::string &host, std::uint16_t port,
                                                     std::chrono::milliseconds timeout,
                                                     std::shared_ptr<const CancelFlag> cancel) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo *found = nullptr;
  if (const int code = ::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &found); code != 0) {
    return Error{code == EAI_AGAIN ? Error::Kind::NoNetwork : Error::Kind::NotFound, ::gai_strerror(code), host};
  }
  const std::unique_ptr<addrinfo, void (*)(addrinfo *)> list(found, ::freeaddrinfo);
  Error last{Error::Kind::NotFound, "no address", host};
  for (const addrinfo *a = found; a != nullptr; a = a->ai_next) {
    const int fd = ::socket(a->ai_family, a->ai_socktype, a->ai_protocol);
    if (fd < 0) continue;
    auto socket = std::make_unique<Socket>(fd, host + ":" + std::to_string(port), timeout, cancel);
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    (void)::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK);
    if (auto done = socket->connect(a->ai_addr, a->ai_addrlen); done) {
      return std::unique_ptr<Connection>(std::move(socket));
    } else {
      last = done.error();
      if (last.kind == Error::Kind::Cancelled) break;
    }
  }
  return last;
}

} // namespace foundation
