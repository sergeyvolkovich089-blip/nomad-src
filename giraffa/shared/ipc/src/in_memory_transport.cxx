#include <giraffa/ipc/shared_memory.hxx>
#include <giraffa/ipc/transport.hxx>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace giraffa::ipc {

namespace {

// ============================================================================
// In-memory bidirectional transport pair
// ============================================================================

struct Mailbox {
  std::mutex mutex;
  std::condition_variable cv;
  std::deque<Packet> queue;
  bool closed = false;
};

struct SharedChannelState {
  Mailbox c2s;
  Mailbox s2c;
};

class InMemoryChannel final : public ITransportChannel {
public:
  InMemoryChannel(std::shared_ptr<SharedChannelState> state,
                  bool is_client) noexcept
      : m_State(std::move(state)), m_IsClient(is_client) {}

  ~InMemoryChannel() override { close(); }

  TransportStatus send(Packet &&packet) override {
    Mailbox &tx = m_IsClient ? m_State->c2s : m_State->s2c;
    {
      std::lock_guard lock(tx.mutex);
      if (tx.closed) {
        return TransportStatus::Closed;
      }
      tx.queue.push_back(std::move(packet));
    }
    tx.cv.notify_one();
    return TransportStatus::Ok;
  }

  TransportStatus recv(Packet &out_packet, std::int32_t timeout_ms) override {
    Mailbox &rx = m_IsClient ? m_State->s2c : m_State->c2s;
    std::unique_lock lock(rx.mutex);

    auto ready = [&rx]() { return !rx.queue.empty() || rx.closed; };

    if (timeout_ms < 0) {
      rx.cv.wait(lock, ready);
    } else if (timeout_ms == 0) {
      if (!ready()) {
        return TransportStatus::Timeout;
      }
    } else {
      if (!rx.cv.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready)) {
        return TransportStatus::Timeout;
      }
    }

    if (!rx.queue.empty()) {
      out_packet = std::move(rx.queue.front());
      rx.queue.pop_front();
      return TransportStatus::Ok;
    }

    return TransportStatus::Closed;
  }

  bool is_open() const noexcept override {
    Mailbox &tx = m_IsClient ? m_State->c2s : m_State->s2c;
    std::lock_guard lock(tx.mutex);
    return !tx.closed;
  }

  void close() noexcept override {
    if (!m_State) {
      return;
    }
    {
      std::lock_guard lock(m_State->c2s.mutex);
      m_State->c2s.closed = true;
    }
    m_State->c2s.cv.notify_all();
    {
      std::lock_guard lock(m_State->s2c.mutex);
      m_State->s2c.closed = true;
    }
    m_State->s2c.cv.notify_all();
  }

private:
  std::shared_ptr<SharedChannelState> m_State;
  bool m_IsClient;
};

// ============================================================================
// In-memory shared memory registry (pure C++, mirrors kernel handle semantics)
// ============================================================================

struct InMemShmEntry {
  std::shared_ptr<std::vector<std::uint8_t>> storage;
  std::size_t handle_refs = 1;
};

struct InMemShmRegistry {
  std::mutex mutex;
  std::intptr_t next_id = 1;
  std::unordered_map<std::intptr_t, InMemShmEntry> entries;

  static InMemShmRegistry &instance() {
    static InMemShmRegistry reg;
    return reg;
  }
};

void close_in_mem_handle(OsHandle::NativeValue id) noexcept {
  auto &reg = InMemShmRegistry::instance();
  std::lock_guard lock(reg.mutex);
  auto it = reg.entries.find(id);
  if (it != reg.entries.end()) {
    if (it->second.handle_refs <= 1) {
      reg.entries.erase(it);
    } else {
      --it->second.handle_refs;
    }
  }
}

OsHandle::NativeValue dup_in_mem_handle(OsHandle::NativeValue id) noexcept {
  auto &reg = InMemShmRegistry::instance();
  std::lock_guard lock(reg.mutex);
  auto it = reg.entries.find(id);
  if (it == reg.entries.end()) {
    return OsHandle::kInvalid;
  }
  ++it->second.handle_refs;
  return id;
}

class InMemorySharedMemoryAllocator final : public ISharedMemoryAllocator {
public:
  SharedMemoryRegion allocate(std::size_t size,
                              std::string_view /*debug_name*/) override {
    if (size == 0) {
      return {};
    }
    auto storage = std::make_shared<std::vector<std::uint8_t>>(size, 0);
    std::intptr_t id = OsHandle::kInvalid;
    {
      auto &reg = InMemShmRegistry::instance();
      std::lock_guard lock(reg.mutex);
      id = reg.next_id++;
      reg.entries.emplace(id, InMemShmEntry{storage, 1});
    }

    OsHandle handle(id, &close_in_mem_handle, &dup_in_mem_handle);
    auto *ptr = storage->data();
    return SharedMemoryRegion(
        ptr, size, std::move(handle),
        [keep_alive = std::move(storage)](std::uint8_t *, std::size_t) {});
  }

  SharedMemoryRegion map(OsHandle handle, std::size_t size,
                         bool /*writable*/) override {
    if (!handle.valid() || size == 0) {
      return {};
    }
    std::shared_ptr<std::vector<std::uint8_t>> storage;
    {
      auto &reg = InMemShmRegistry::instance();
      std::lock_guard lock(reg.mutex);
      auto it = reg.entries.find(handle.raw());
      if (it == reg.entries.end() || it->second.storage->size() < size) {
        return {};
      }
      storage = it->second.storage;
    }

    auto *ptr = storage->data();
    return SharedMemoryRegion(
        ptr, size, std::move(handle),
        [keep_alive = std::move(storage)](std::uint8_t *, std::size_t) {});
  }
};

} // namespace

TransportPair create_in_memory_transport_pair() {
  auto state = std::make_shared<SharedChannelState>();
  return TransportPair{
      std::make_unique<InMemoryChannel>(state, /*is_client=*/true),
      std::make_unique<InMemoryChannel>(state, /*is_client=*/false),
  };
}

std::shared_ptr<ISharedMemoryAllocator> create_in_memory_shm_allocator() {
  return std::make_shared<InMemorySharedMemoryAllocator>();
}

} // namespace giraffa::ipc
