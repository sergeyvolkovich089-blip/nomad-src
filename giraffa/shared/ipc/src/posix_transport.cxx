#include <giraffa/ipc/posix_transport.hxx>
#include <giraffa/protocol/codec.hxx>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <poll.h>
#include <string>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

#if defined(__linux__)
#include <sys/syscall.h>
#endif

namespace giraffa::ipc::posix {

namespace {

struct WireHeader {
  std::uint32_t payload_size;
  std::uint32_t handle_count;
};
static_assert(sizeof(WireHeader) == 8);

void close_posix_fd(OsHandle::NativeValue raw) noexcept {
  if (raw >= 0) {
    ::close(static_cast<int>(raw));
  }
}

OsHandle::NativeValue dup_posix_fd(OsHandle::NativeValue raw) noexcept {
  if (raw < 0) {
    return OsHandle::kInvalid;
  }
  const int duplicated = ::fcntl(static_cast<int>(raw), F_DUPFD_CLOEXEC, 0);
  if (duplicated < 0) {
    return OsHandle::kInvalid;
  }
  return static_cast<OsHandle::NativeValue>(duplicated);
}

int create_memfd_fd(std::string_view debug_name) {
  std::string name(debug_name.empty() ? "giraffa-shm" : debug_name);
#if defined(__linux__)
  int fd = ::memfd_create(name.c_str(), MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (fd >= 0) {
    return fd;
  }
  fd = ::memfd_create(name.c_str(), MFD_CLOEXEC);
  if (fd >= 0) {
    return fd;
  }
#endif
  return -1;
}

void set_channel_timeouts(int fd) noexcept {
  struct timeval tv {};
  tv.tv_sec = 2;
  tv.tv_usec = 0;
  (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

TransportStatus wait_readable(int fd, std::int32_t timeout_ms) {
  struct pollfd pfd {};
  pfd.fd = fd;
  pfd.events = POLLIN;

  while (true) {
    const int rc = ::poll(&pfd, 1, timeout_ms);
    if (rc > 0) {
      if ((pfd.revents & POLLNVAL) != 0) {
        return TransportStatus::Error;
      }
      return TransportStatus::Ok;
    }
    if (rc == 0) {
      return TransportStatus::Timeout;
    }
    if (errno == EINTR) {
      continue;
    }
    return TransportStatus::Error;
  }
}

bool send_all_plain(int fd, const std::uint8_t *data, std::size_t size) {
  std::size_t sent = 0;
  while (sent < size) {
    const ssize_t n =
        ::send(fd, data + sent, size - sent, MSG_NOSIGNAL);
    if (n > 0) {
      sent += static_cast<std::size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    return false;
  }
  return true;
}

TransportStatus recv_exact_plain(int fd, std::uint8_t *data, std::size_t size) {
  std::size_t received = 0;
  while (received < size) {
    const ssize_t n = ::recv(fd, data + received, size - received, 0);
    if (n > 0) {
      received += static_cast<std::size_t>(n);
      continue;
    }
    if (n == 0) {
      return TransportStatus::Closed;
    }
    if (errno == EINTR) {
      continue;
    }
    return TransportStatus::Error;
  }
  return TransportStatus::Ok;
}

class PosixUnixChannel final : public ITransportChannel {
public:
  explicit PosixUnixChannel(int fd) noexcept : m_Fd(fd) {
    if (m_Fd >= 0) {
      set_channel_timeouts(m_Fd);
    }
  }

  ~PosixUnixChannel() override { close(); }

  TransportStatus send(Packet &&packet) override {
    if (m_Fd < 0) {
      return TransportStatus::Closed;
    }
    if (packet.payload.size() > protocol::kMaxPacketBytes ||
        packet.handles.size() > protocol::kMaxHandlesPerPacket) {
      return TransportStatus::Error;
    }

    WireHeader header{
        static_cast<std::uint32_t>(packet.payload.size()),
        static_cast<std::uint32_t>(packet.handles.size()),
    };
    if (m_MaxQueued > 0) {
      return enqueue(header, std::move(packet));
    }

    // Send header alongside SCM_RIGHTS ancillary data so handle ownership is
    // strictly bound to this exact message header.
    struct iovec iov {};
    iov.iov_base = &header;
    iov.iov_len = sizeof(header);

    struct msghdr msg {};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    std::vector<char> control_buf;
    if (!attach_handles(msg, control_buf, packet.handles)) {
      return TransportStatus::Error;
    }

    std::size_t header_sent = 0;
    while (header_sent < sizeof(header)) {
      iov.iov_base = reinterpret_cast<std::uint8_t *>(&header) + header_sent;
      iov.iov_len = sizeof(header) - header_sent;
      const ssize_t n = ::sendmsg(m_Fd, &msg, MSG_NOSIGNAL);
      if (n > 0) {
        header_sent += static_cast<std::size_t>(n);
        // Ancillary handles are sent once on the first non-zero sendmsg.
        msg.msg_control = nullptr;
        msg.msg_controllen = 0;
        continue;
      }
      if (n < 0 && errno == EINTR) {
        continue;
      }
      if (n < 0 && (errno == EPIPE || errno == ECONNRESET)) {
        close();
        return TransportStatus::Closed;
      }
      if (header_sent > 0) {
        close();
      }
      return TransportStatus::Error;
    }

    if (!packet.payload.empty()) {
      if (!send_all_plain(m_Fd, packet.payload.data(), packet.payload.size())) {
        const bool closed_err = (errno == EPIPE || errno == ECONNRESET);
        close();
        return closed_err ? TransportStatus::Closed : TransportStatus::Error;
      }
    }

    return TransportStatus::Ok;
  }

  TransportStatus recv(Packet &out_packet, std::int32_t timeout_ms) override {
    out_packet.payload.clear();
    out_packet.handles.clear();

    if (m_Fd < 0) {
      return TransportStatus::Closed;
    }

    const auto wait_st = wait_readable(m_Fd, timeout_ms);
    if (wait_st != TransportStatus::Ok) {
      return wait_st;
    }

    WireHeader header{};
    std::size_t header_read = 0;
    std::vector<OsHandle> received_handles;

    // Control buffer sized to fit up to kMaxHandlesPerPacket fds.
    std::vector<char> control_buf(
        CMSG_SPACE(protocol::kMaxHandlesPerPacket * sizeof(int)), 0);

    while (header_read < sizeof(header)) {
      struct iovec iov {};
      iov.iov_base = reinterpret_cast<std::uint8_t *>(&header) + header_read;
      iov.iov_len = sizeof(header) - header_read;

      struct msghdr msg {};
      msg.msg_iov = &iov;
      msg.msg_iovlen = 1;
      msg.msg_control = control_buf.data();
      msg.msg_controllen = control_buf.size();

      const ssize_t n = ::recvmsg(m_Fd, &msg, MSG_CMSG_CLOEXEC);
      if (n == 0) {
        close();
        return TransportStatus::Closed;
      }
      if (n < 0) {
        if (errno == EINTR) {
          continue;
        }
        if (errno == ECONNRESET) {
          close();
          return TransportStatus::Closed;
        }
        if (header_read > 0 || errno == EAGAIN || errno == EWOULDBLOCK) {
          close();
        }
        return TransportStatus::Error;
      }

      header_read += static_cast<std::size_t>(n);

      for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr;
           cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
            cmsg->cmsg_len >= CMSG_LEN(0)) {
          const std::size_t data_len = cmsg->cmsg_len - CMSG_LEN(0);
          const std::size_t fd_count = data_len / sizeof(int);
          const auto *fd_ptr = reinterpret_cast<const int *>(CMSG_DATA(cmsg));
          for (std::size_t i = 0; i < fd_count; ++i) {
            received_handles.push_back(wrap_fd(fd_ptr[i]));
          }
        }
      }

      if ((msg.msg_flags & MSG_CTRUNC) != 0) {
        close();
        return TransportStatus::Error;
      }
    }

    if (header.payload_size > protocol::kMaxPacketBytes ||
        header.handle_count > protocol::kMaxHandlesPerPacket ||
        received_handles.size() != header.handle_count) {
      close();
      return TransportStatus::Error;
    }

    out_packet.payload.resize(header.payload_size);
    if (header.payload_size > 0) {
      const auto body_st =
          recv_exact_plain(m_Fd, out_packet.payload.data(), header.payload_size);
      if (body_st != TransportStatus::Ok) {
        out_packet.payload.clear();
        close();
        return body_st;
      }
    }

    out_packet.handles = std::move(received_handles);
    return TransportStatus::Ok;
  }

  void queue_sends(std::size_t max_bytes) override { m_MaxQueued = max_bytes; }

  std::size_t queued_bytes() const noexcept override { return m_QueuedBytes; }

  TransportStatus flush() override {
    while (!m_Queue.empty()) {
      if (m_Fd < 0) {
        return TransportStatus::Closed;
      }
      Outgoing &out = m_Queue.front();
      struct iovec iov {};
      iov.iov_base = out.bytes.data() + out.sent;
      iov.iov_len = out.bytes.size() - out.sent;
      struct msghdr msg {};
      msg.msg_iov = &iov;
      msg.msg_iovlen = 1;
      std::vector<char> control_buf;
      if (out.sent == 0 && !out.handles.empty()) {
        iov.iov_len = sizeof(WireHeader); // the handles belong to the header
        (void)attach_handles(msg, control_buf, out.handles);
      }
      const ssize_t n = ::sendmsg(m_Fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
      if (n > 0) {
        out.sent += static_cast<std::size_t>(n);
        m_QueuedBytes -= static_cast<std::size_t>(n);
        if (out.sent == out.bytes.size()) {
          m_Queue.pop_front();
        }
        continue;
      }
      if (n < 0 && errno == EINTR) {
        continue;
      }
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        return TransportStatus::Ok; // the peer is busy: next time
      }
      close();
      return TransportStatus::Closed;
    }
    return TransportStatus::Ok;
  }

  bool is_open() const noexcept override { return m_Fd >= 0; }

  void close() noexcept override {
    if (m_Fd >= 0) {
      ::close(m_Fd);
      m_Fd = -1;
    }
    m_Queue.clear();
    m_QueuedBytes = 0;
  }

private:
  struct Outgoing {
    std::vector<std::uint8_t> bytes; // header and payload
    std::vector<OsHandle> handles;
    std::size_t sent = 0;
  };

  /// Puts `handles` into the ancillary data of `msg`; `storage` must outlive it.
  static bool attach_handles(struct msghdr &msg, std::vector<char> &storage,
                             const std::vector<OsHandle> &handles) {
    if (handles.empty()) {
      return true;
    }
    std::vector<int> fds;
    fds.reserve(handles.size());
    for (const auto &h : handles) {
      if (!h.valid()) {
        return false;
      }
      fds.push_back(static_cast<int>(h.raw()));
    }
    const std::size_t fds_bytes = fds.size() * sizeof(int);
    storage.assign(CMSG_SPACE(fds_bytes), 0);
    msg.msg_control = storage.data();
    msg.msg_controllen = storage.size();
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(fds_bytes);
    std::memcpy(CMSG_DATA(cmsg), fds.data(), fds_bytes);
    return true;
  }

  TransportStatus enqueue(const WireHeader &header, Packet &&packet) {
    for (const auto &h : packet.handles) {
      if (!h.valid()) {
        return TransportStatus::Error;
      }
    }
    const std::size_t size = sizeof(header) + packet.payload.size();
    if (m_QueuedBytes + size > m_MaxQueued) {
      close();
      return TransportStatus::Closed;
    }
    Outgoing out;
    out.bytes.resize(size);
    std::memcpy(out.bytes.data(), &header, sizeof(header));
    std::copy(packet.payload.begin(), packet.payload.end(),
              out.bytes.begin() + sizeof(header));
    out.handles = std::move(packet.handles);
    m_Queue.push_back(std::move(out));
    m_QueuedBytes += size;
    return flush();
  }

  int m_Fd = -1;
  std::size_t m_MaxQueued = 0; // 0: send() waits for the peer
  std::deque<Outgoing> m_Queue;
  std::size_t m_QueuedBytes = 0;
};

class PosixUnixServer final : public ITransportServer {
public:
  PosixUnixServer(int listen_fd, std::string socket_path)
      : m_ListenFd(listen_fd), m_SocketPath(std::move(socket_path)) {
    (void)::lstat(m_SocketPath.c_str(), &m_File);
  }

  ~PosixUnixServer() override { close(); }

  std::unique_ptr<ITransportChannel>
  accept(std::int32_t timeout_ms) override {
    if (m_ListenFd < 0) {
      return nullptr;
    }
    if (wait_readable(m_ListenFd, timeout_ms) != TransportStatus::Ok) {
      return nullptr;
    }

    while (true) {
#if defined(__linux__)
      const int client_fd =
          ::accept4(m_ListenFd, nullptr, nullptr, SOCK_CLOEXEC);
#else
      const int client_fd = ::accept(m_ListenFd, nullptr, nullptr);
      if (client_fd >= 0) {
        ::fcntl(client_fd, F_SETFD, FD_CLOEXEC);
      }
#endif
      if (client_fd >= 0) {
        return std::make_unique<PosixUnixChannel>(client_fd);
      }
      if (errno == EINTR) {
        continue;
      }
      return nullptr;
    }
  }

  void close() noexcept override {
    if (m_ListenFd >= 0) {
      ::close(m_ListenFd);
      m_ListenFd = -1;
    }
    if (!m_SocketPath.empty()) {
      struct stat now {}; // only our own file, not one that took its place
      if (::lstat(m_SocketPath.c_str(), &now) == 0 && now.st_dev == m_File.st_dev &&
          now.st_ino == m_File.st_ino) {
        ::unlink(m_SocketPath.c_str());
      }
      m_SocketPath.clear();
    }
  }

private:
  int m_ListenFd = -1;
  std::string m_SocketPath;
  struct stat m_File {};
};

class PosixSharedMemoryAllocator final : public ISharedMemoryAllocator {
public:
  SharedMemoryRegion allocate(std::size_t size,
                              std::string_view debug_name) override {
    if (size == 0) {
      return {};
    }
    const int fd = create_memfd_fd(debug_name);
    if (fd < 0) {
      return {};
    }
    OsHandle handle = wrap_fd(fd);
    if (::ftruncate(fd, static_cast<off_t>(size)) != 0) {
      return {};
    }
#if defined(__linux__) && defined(F_ADD_SEALS) && defined(F_SEAL_SHRINK)
    (void)::fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK);
#endif
    return map(std::move(handle), size, /*writable=*/true);
  }

  SharedMemoryRegion map(OsHandle handle, std::size_t size,
                         bool writable) override {
    if (!handle.valid() || size == 0) {
      return {};
    }
    struct stat st {};
    if (::fstat(static_cast<int>(handle.raw()), &st) != 0 || st.st_size < 0 ||
        static_cast<std::uint64_t>(st.st_size) < static_cast<std::uint64_t>(size)) {
      return {};
    }
    const int prot = writable ? (PROT_READ | PROT_WRITE) : PROT_READ;
    void *mapped = ::mmap(nullptr, size, prot, MAP_SHARED,
                          static_cast<int>(handle.raw()), 0);
    if (mapped == MAP_FAILED) {
      return {};
    }
    return SharedMemoryRegion(
        static_cast<std::uint8_t *>(mapped), size, std::move(handle),
        [](std::uint8_t *ptr, std::size_t len) { ::munmap(ptr, len); });
  }
};

} // namespace

OsHandle wrap_fd(int fd) noexcept {
  if (fd < 0) {
    return {};
  }
  return OsHandle(static_cast<OsHandle::NativeValue>(fd), &close_posix_fd,
                  &dup_posix_fd);
}

std::unique_ptr<ITransportServer>
create_unix_server(std::string_view socket_path) {
  if (socket_path.empty() || socket_path.size() >= sizeof(sockaddr_un::sun_path)) {
    return nullptr;
  }

  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0) {
    return nullptr;
  }

  std::string path_str(socket_path);
  struct sockaddr_un addr {};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path_str.c_str(), path_str.size() + 1);

  // Clear away what a crashed session left, and nothing else: not a file that
  // is no socket, and not the socket of a session that still answers.
  struct stat old {};
  if (::lstat(path_str.c_str(), &old) == 0) {
    const int probe = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    const bool dead =
        S_ISSOCK(old.st_mode) && probe >= 0 &&
        ::connect(probe, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0 &&
        errno == ECONNREFUSED;
    if (probe >= 0) {
      ::close(probe);
    }
    if (!dead) {
      ::close(fd);
      return nullptr;
    }
    ::unlink(path_str.c_str());
  }

  if (::bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return nullptr;
  }

  if (::listen(fd, 16) != 0) {
    ::close(fd);
    ::unlink(path_str.c_str());
    return nullptr;
  }

  return std::make_unique<PosixUnixServer>(fd, std::move(path_str));
}

std::unique_ptr<ITransportChannel>
connect_unix_socket(std::string_view socket_path) {
  if (socket_path.empty() || socket_path.size() >= sizeof(sockaddr_un::sun_path)) {
    return nullptr;
  }

  // Blocking on purpose, like the accepted end: a packet is read and written in
  // several calls, and a non-blocking socket would report "try again" in the
  // middle of one, which costs the client its connection. The timeouts bound
  // connect() and every later call.
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return nullptr;
  }
  set_channel_timeouts(fd);

  struct sockaddr_un addr {};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, socket_path.data(), socket_path.size());
  addr.sun_path[socket_path.size()] = '\0';

  if (::connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) !=
      0) {
    ::close(fd);
    return nullptr;
  }

  return std::make_unique<PosixUnixChannel>(fd);
}

std::shared_ptr<ISharedMemoryAllocator> create_posix_shm_allocator() {
  return std::make_shared<PosixSharedMemoryAllocator>();
}

} // namespace giraffa::ipc::posix
