#include "nomad_memory.hxx"

#include <giraffa/ipc/packet_stream.hxx>
#include <giraffa/ipc/session_transport.hxx>

#include <nomad.h>
#include <nomad/stream.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <mutex>
#include <thread>
#include <utility>

namespace giraffa::ipc {

namespace {

using Clock = std::chrono::steady_clock;
using std::chrono::milliseconds;

/// How long one end waits for the other in the middle of something: connecting,
/// or a packet larger than the room left.
constexpr milliseconds kPeerPatience{2000};
/// Before that the desktop may still be starting (or starting again).
constexpr unsigned kConnectMs = 5000;
constexpr std::size_t kMaxClients = 128;
constexpr std::uint64_t kWake = 1;

/// A sleep object. One thread sleeps on it; others look again by themselves.
struct Waiter {
  nm_waiter waiter{NM_VOID_CAP};
  std::mutex mutex;
  /// Woken with a bit that is not the channel's (session_waiter()).
  std::atomic<bool> other{false};

  Waiter() {
    if (nm_waiter_init(&waiter) != 0) {
      waiter.sync = NM_VOID_CAP;
    }
  }
  ~Waiter() {
    if (ok()) {
      (void)nomad_cap_destroy_owned(waiter.sync);
    }
  }
  Waiter(const Waiter &) = delete;
  Waiter &operator=(const Waiter &) = delete;

  [[nodiscard]] bool ok() const { return waiter.sync != NM_VOID_CAP; }

  /// Sleeps until something comes, `until` at the latest. `ready` is asked
  /// again once no other thread can take the wake-up away.
  template <typename Ready> void wait(Clock::time_point until, Ready &&ready) {
    std::unique_lock lock(mutex, std::try_to_lock);
    if (!lock.owns_lock()) {
      std::this_thread::sleep_for(milliseconds(1));
      return;
    }
    if (ready()) {
      return;
    }
    const auto left = std::chrono::ceil<milliseconds>(until - Clock::now()).count();
    if (left > 0) {
      // An hour is as good as forever: the caller looks again and comes back.
      const std::uint64_t bits = nm_waiter_wait(
          &waiter, nm_deadline_ms(static_cast<unsigned>(std::min<std::int64_t>(left, 3'600'000))));
      if ((bits & ~(kWake | NM_WAIT_TIMEOUT)) != 0) {
        other = true;
      }
    }
  }
};

class NomadStream final : public IByteStream {
public:
  ~NomadStream() override { close(); }

  nm_stream &raw() { return m_Stream; }
  [[nodiscard]] std::uint64_t address() const { return m_Address; }
  [[nodiscard]] bool reserve() {
    m_Address = nomad::take_span(NM_STREAM_SPAN);
    return m_Address != 0;
  }
  void opened() { m_Open = true; }
  [[nodiscard]] bool is_open() const { return m_Open; }

  void close() {
    if (std::exchange(m_Open, false)) {
      nm_stream_close(&m_Stream);
    }
    nomad::give_span(std::exchange(m_Address, 0), NM_STREAM_SPAN);
  }

  std::ptrdiff_t write(std::span<const std::uint8_t> bytes) override {
    return nm_stream_write(&m_Stream, bytes.data(), bytes.size());
  }
  std::ptrdiff_t read(std::span<std::uint8_t> bytes) override {
    return nm_stream_read(&m_Stream, bytes.data(), bytes.size());
  }
  int send_handle(OsHandle &handle) override {
    if ((static_cast<std::uint64_t>(handle.raw()) & nomad::kOwnedTag) != 0) {
      // The peer gets a reference; the frame stays until it lets go.
      OsHandle reference = handle.duplicate();
      const int r = reference.valid() ? send_handle(reference) : -1;
      if (r == 1) {
        handle.reset();
      }
      return r;
    }
    const int r =
        nm_stream_send_cap(&m_Stream, static_cast<std::uint64_t>(handle.raw()), NM_CAP_MOVE_REF);
    if (r == 1) {
      (void)handle.release();
    }
    return r;
  }
  OsHandle take_handle() override {
    std::uint64_t cap = 0;
    return nm_stream_take_cap(&m_Stream, &cap) == 1 ? nomad::wrap_cap(cap) : OsHandle{};
  }

private:
  nm_stream m_Stream{};
  std::uint64_t m_Address = 0;
  bool m_Open = false;
};

class NomadChannel final : public ITransportChannel {
public:
  NomadChannel(std::unique_ptr<NomadStream> stream, std::shared_ptr<Waiter> waiter,
               std::shared_ptr<std::atomic<std::size_t>> count = nullptr)
      : m_Stream(std::move(stream)), m_Waiter(std::move(waiter)), m_Count(std::move(count)) {
    if (m_Count) {
      ++*m_Count;
    }
  }
  ~NomadChannel() override {
    close();
    if (m_Count) {
      --*m_Count;
    }
  }

  TransportStatus send(Packet &&packet) override {
    std::unique_lock lock(m_Mutex);
    if (!m_Stream->is_open()) {
      return TransportStatus::Closed;
    }
    const std::size_t before = m_Writer.queued_bytes();
    if (m_MaxQueued > 0 && before + packet.payload.size() + 8 > m_MaxQueued) {
      close_locked();
      return TransportStatus::Closed;
    }
    if (!m_Writer.enqueue(std::move(packet))) {
      return TransportStatus::Error;
    }
    const auto until = Clock::now() + kPeerPatience;
    while (true) {
      const auto st = m_Writer.flush(*m_Stream);
      if (st == TransportStatus::Closed) {
        close_locked();
        return st;
      }
      if (st == TransportStatus::Ok || m_MaxQueued > 0) {
        return TransportStatus::Ok; // the rest of a queued packet goes with flush()
      }
      if (Clock::now() >= until) {
        close_locked(); // half a packet is there: the stream is of no use now
        return TransportStatus::Error;
      }
      lock.unlock();
      m_Waiter->wait(until, [&] {
        std::lock_guard again(m_Mutex);
        const auto queued = m_Writer.queued_bytes();
        return !m_Stream->is_open() || m_Writer.flush(*m_Stream) != TransportStatus::Timeout ||
               m_Writer.queued_bytes() != queued;
      });
      lock.lock();
      if (!m_Stream->is_open()) {
        return TransportStatus::Closed;
      }
    }
  }

  void queue_sends(std::size_t max_bytes) override {
    std::lock_guard lock(m_Mutex);
    m_MaxQueued = max_bytes;
  }

  std::size_t queued_bytes() const noexcept override {
    std::lock_guard lock(m_Mutex);
    return m_Writer.queued_bytes();
  }

  TransportStatus flush() override {
    std::lock_guard lock(m_Mutex);
    if (!m_Stream->is_open()) {
      return TransportStatus::Closed;
    }
    if (m_Writer.flush(*m_Stream) == TransportStatus::Closed) {
      // What the peer sent before it left is still to be read: recv() closes.
      m_Writer.clear();
    }
    return TransportStatus::Ok;
  }

  TransportStatus recv(Packet &out_packet, std::int32_t timeout_ms) override {
    out_packet.payload.clear();
    out_packet.handles.clear();
    const auto until = timeout_ms < 0 ? Clock::time_point::max()
                                      : Clock::now() + milliseconds(timeout_ms);
    while (true) {
      auto st = poll(out_packet);
      if (st != TransportStatus::Timeout) {
        return st;
      }
      if (timeout_ms == 0 || (timeout_ms > 0 && Clock::now() >= until) ||
          m_Waiter->other.exchange(false)) {
        return st;
      }
      m_Waiter->wait(timeout_ms < 0 ? Clock::now() + std::chrono::hours(1) : until, [&] {
        st = poll(out_packet);
        return st != TransportStatus::Timeout;
      });
      if (st != TransportStatus::Timeout) {
        return st;
      }
    }
  }

  bool is_open() const noexcept override {
    std::lock_guard lock(m_Mutex);
    return m_Stream->is_open();
  }

  void close() noexcept override {
    std::lock_guard lock(m_Mutex);
    close_locked();
  }

  [[nodiscard]] nm_waiter *waiter() noexcept { return &m_Waiter->waiter; }

private:
  TransportStatus poll(Packet &out) {
    std::lock_guard lock(m_Mutex);
    if (!m_Stream->is_open()) {
      return TransportStatus::Closed;
    }
    const auto st = m_Reader.poll(*m_Stream, out);
    if (st == TransportStatus::Closed || st == TransportStatus::Error) {
      close_locked();
    }
    return st;
  }

  void close_locked() noexcept {
    m_Stream->close();
    m_Writer.clear();
  }

  mutable std::mutex m_Mutex;
  std::unique_ptr<NomadStream> m_Stream;
  std::shared_ptr<Waiter> m_Waiter;
  std::shared_ptr<std::atomic<std::size_t>> m_Count;
  PacketWriter m_Writer;
  PacketReader m_Reader;
  std::size_t m_MaxQueued = 0; // 0: send() waits for the peer
};

/// The desktop's end of the door its apps are started with. Every connection
/// wakes the same sleeper, so accept() also returns when a client has written.
class NomadServer final : public ITransportServer {
public:
  NomadServer(std::uint64_t door, std::shared_ptr<Waiter> waiter)
      : m_Door(door), m_Waiter(std::move(waiter)) {}

  std::unique_ptr<ITransportChannel> accept(std::int32_t timeout_ms) override {
    if (auto channel = take()) {
      return channel;
    }
    if (m_Closed || timeout_ms == 0) {
      return nullptr;
    }
    std::unique_ptr<ITransportChannel> channel;
    m_Waiter->wait(Clock::now() + (timeout_ms < 0 ? milliseconds(3'600'000) : milliseconds(timeout_ms)),
                   [&] { return (channel = take()) != nullptr; });
    return channel ? std::move(channel) : take();
  }

  void close() noexcept override { m_Closed = true; }

private:
  std::unique_ptr<ITransportChannel> take() {
    nm_stream_caller caller{};
    while (!m_Closed && nm_stream_listen(m_Door, 0, &caller) == 1) {
      if (caller.dialect != NM_STREAM_DIALECT_GIRAFFA) {
        nm_stream_refuse(&caller, NM_STREAM_REFUSE_DIALECT);
        continue;
      }
      auto stream = std::make_unique<NomadStream>();
      if (*m_Clients >= kMaxClients || !stream->reserve()) {
        nm_stream_refuse(&caller, NM_STREAM_REFUSE_FULL);
        continue;
      }
      if (nm_stream_accept(&stream->raw(), &caller, stream->address(), &m_Waiter->waiter, kWake) == 0) {
        stream->opened();
        return std::make_unique<NomadChannel>(std::move(stream), m_Waiter, m_Clients);
      }
    }
    return nullptr;
  }

  std::uint64_t m_Door;
  std::shared_ptr<Waiter> m_Waiter;
  std::shared_ptr<std::atomic<std::size_t>> m_Clients = std::make_shared<std::atomic<std::size_t>>(0);
  std::atomic<bool> m_Closed{false};
};

} // namespace

std::unique_ptr<ITransportChannel> connect_session(std::string_view) {
  const std::uint64_t door = nm_stream_desktop_door();
  auto waiter = std::make_shared<Waiter>();
  auto stream = std::make_unique<NomadStream>();
  if (door == 0 || !waiter->ok() || !stream->reserve() ||
      nm_stream_connect(&stream->raw(), door, NM_STREAM_DIALECT_GIRAFFA, stream->address(),
                        &waiter->waiter, kWake, nm_deadline_ms(kConnectMs)) != 0) {
    return nullptr;
  }
  stream->opened();
  return std::make_unique<NomadChannel>(std::move(stream), std::move(waiter));
}

std::unique_ptr<ITransportServer> listen_session(std::string_view) {
  const std::uint64_t door = nm_stream_own_door();
  auto waiter = std::make_shared<Waiter>();
  if (door == 0 || !waiter->ok() || nm_waiter_watch(&waiter->waiter, door, 0, kWake) < 0) {
    return nullptr;
  }
  return std::make_unique<NomadServer>(door, std::move(waiter));
}

nm_waiter *session_waiter(ITransportChannel &channel) noexcept {
  auto *session = dynamic_cast<NomadChannel *>(&channel);
  return session != nullptr ? session->waiter() : nullptr;
}

} // namespace giraffa::ipc
