#include "nomad_memory.hxx"

#include <giraffa/ipc/session_transport.hxx>

#include <nomad.h>
#include <nomad/nm.h>

#include <algorithm>
#include <chrono>
#include <limits>
#include <map>
#include <mutex>
#include <utility>
#include <vector>

namespace giraffa::ipc {

namespace nomad {

namespace {

constexpr std::size_t kPage = 4096;
/// Below the C library's own windows and beside the desktop's (0x5A..).
constexpr std::uint64_t kSpansBegin = 0x5B0000000000;
constexpr std::uint64_t kSpansEnd = 0x5C0000000000;

struct Spans {
  std::mutex mutex;
  std::map<std::size_t, std::vector<std::uint64_t>> free; // by size
  std::uint64_t next = kSpansBegin;
};

Spans &spans() {
  static Spans s;
  return s;
}

std::size_t span_bytes(std::size_t bytes) {
  return (bytes + kPage - 1) / kPage * kPage + kPage;
}

} // namespace

std::uint64_t take_span(std::size_t bytes) {
  const std::size_t size = span_bytes(bytes);
  auto &s = spans();
  std::lock_guard lock(s.mutex);
  if (const auto it = s.free.find(size); it != s.free.end() && !it->second.empty()) {
    const auto address = it->second.back();
    it->second.pop_back();
    return address;
  }
  if (size > kSpansEnd - s.next) {
    return 0;
  }
  return std::exchange(s.next, s.next + size);
}

void give_span(std::uint64_t address, std::size_t bytes) {
  if (address == 0) {
    return;
  }
  auto &s = spans();
  std::lock_guard lock(s.mutex);
  s.free[span_bytes(bytes)].push_back(address);
}

namespace {

/// The kernel's largest run of pages: 4 MiB.
constexpr unsigned kMaxOrder = 10;

using Clock = std::chrono::steady_clock;

/// Frames of ours that somebody still has a handle to. A descriptor lives on
/// its own after the memory's maker has closed it; a frame goes with its
/// owner's capability. So the owner's one stays until the last handle is gone.
struct Lingering {
  std::mutex mutex;
  struct Frame {
    std::uint64_t cap;
    Clock::time_point since;
  };
  std::vector<Frame> frames;
};

Lingering &lingering() {
  static Lingering l;
  return l;
}

/// A peer that keeps a handle this long has mapped the memory (its mapping
/// survives) or never will.
constexpr std::chrono::seconds kLingerLimit{30};

void sweep_lingering_locked(Lingering &l) {
  const auto now = Clock::now();
  std::erase_if(l.frames, [&](const Lingering::Frame &f) {
    if (nomad_cap_destroy_owned(f.cap) >= 0) {
      return true;
    }
    if (now - f.since > kLingerLimit) {
      (void)nomad_cap_revoke(f.cap);
      return true;
    }
    return false;
  });
}

struct Cap {
  std::uint64_t handle;
  nomad_cap_kind kind;

  explicit Cap(OsHandle::NativeValue raw)
      : handle(static_cast<std::uint64_t>(raw) & ~kOwnedTag),
        kind((static_cast<std::uint64_t>(raw) & kOwnedTag) != 0 ? NOMAD_CAP_OWNED : NOMAD_CAP_REF) {}
};

void close_cap(OsHandle::NativeValue raw) noexcept {
  const Cap cap(raw);
  if (cap.kind == NOMAD_CAP_REF) {
    (void)nomad_cap_destroy(cap.handle);
    return;
  }
  auto &l = lingering();
  std::lock_guard lock(l.mutex);
  sweep_lingering_locked(l);
  if (nomad_cap_destroy_owned(cap.handle) < 0) { // refused: handles to it are out
    l.frames.push_back({cap.handle, Clock::now()});
  }
}

constexpr nomad_rights_t kHandleRights = NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE | NOMAD_RIGHT_MAP |
                                         NOMAD_RIGHT_MINT | NOMAD_RIGHT_TRANSFER;

OsHandle::NativeValue dup_cap(OsHandle::NativeValue raw) noexcept {
  const Cap cap(raw);
  const std::int64_t ref = nomad_cap_mint(cap.handle, cap.kind, kHandleRights, 0);
  return ref < 0 ? OsHandle::kInvalid : static_cast<OsHandle::NativeValue>(ref);
}

/// Frames mapped one after another into a span of their own.
class Run {
public:
  explicit Run(std::size_t bytes) : m_Address(take_span(bytes)), m_Bytes(bytes) {}
  Run(const Run &) = delete;
  Run &operator=(const Run &) = delete;
  ~Run() {
    if (m_Address != 0) {
      give(m_Address, m_Bytes, m_Parts);
    }
  }

  explicit operator bool() const { return m_Address != 0; }
  /// `map(address)` puts `bytes` there.
  template <class Map> bool add(std::size_t bytes, Map map) {
    if (m_Address == 0 || bytes > m_Bytes - m_Used || map(m_Address + m_Used) < 0) {
      return false;
    }
    m_Parts.push_back(bytes);
    m_Used += bytes;
    return true;
  }
  SharedMemoryRegion region(std::size_t size, std::vector<OsHandle> handles) && {
    return SharedMemoryRegion(reinterpret_cast<std::uint8_t *>(std::exchange(m_Address, 0)), size, std::move(handles),
                              [bytes = m_Bytes, parts = std::move(m_Parts)](std::uint8_t *at, std::size_t) {
                                give(reinterpret_cast<std::uint64_t>(at), bytes, parts);
                              });
  }

private:
  static void give(std::uint64_t address, std::size_t bytes, const std::vector<std::size_t> &parts) {
    std::uint64_t at = address;
    for (const auto part : parts) {
      nm_unmap(at, part);
      at += part;
    }
    give_span(address, bytes);
  }

  std::uint64_t m_Address;
  std::size_t m_Bytes, m_Used = 0;
  std::vector<std::size_t> m_Parts;
};

/// A handle is one run of pages, of 4 MiB at most.
class NomadSharedMemory final : public ISharedMemoryAllocator {
public:
  SharedMemoryRegion allocate(std::size_t size, std::string_view name) override {
    return allocate_parts(size, 1, name);
  }

  SharedMemoryRegion allocate_parts(std::size_t size, std::size_t max_parts, std::string_view) override {
    if (size == 0 || size > std::numeric_limits<std::size_t>::max() / 2) {
      return {};
    }
    std::vector<OsHandle> handles;
    std::vector<std::size_t> sizes;
    std::size_t got = 0;
    unsigned most = kMaxOrder;
    while (got < size) {
      unsigned order = 0;
      while (order < most && (kPage << order) < size - got) {
        ++order;
      }
      // Not in so few parts: the ones to come are no larger than this.
      if (got + (max_parts - handles.size()) * (kPage << order) < size) {
        return {};
      }
      const std::int64_t frame = nm_frame_alloc(order);
      if (frame < 0) {
        if (order == 0) {
          return {};
        }
        most = order - 1; // memory in small pieces is memory too
        continue;
      }
      handles.push_back(wrap_cap(static_cast<std::uint64_t>(frame) | kOwnedTag));
      sizes.push_back(kPage << order);
      got += kPage << order;
    }
    Run run(got);
    for (std::size_t i = 0; i < handles.size(); ++i) {
      const Cap cap(handles[i].raw());
      if (!run.add(sizes[i], [&](std::uint64_t at) { return nm_map(cap.handle, 1, at, NOMAD_MAP_CACHE_DEFAULT); })) {
        return {};
      }
    }
    return std::move(run).region(size, std::move(handles));
  }

  SharedMemoryRegion map(OsHandle handle, std::size_t size, bool writable) override {
    std::vector<OsHandle> one;
    one.push_back(std::move(handle));
    return map_parts(std::move(one), size, writable);
  }

  SharedMemoryRegion map_parts(std::vector<OsHandle> handles, std::size_t size, bool writable) override {
    const nm_entry *self = nm_tranche_find(NM_ROLE_SELF_AS, 0, 0);
    if (size == 0 || self == nullptr) {
      return {};
    }
    std::vector<std::size_t> sizes;
    std::size_t bytes = 0;
    for (const auto &handle : handles) {
      if (!handle.valid()) {
        return {};
      }
      const Cap cap(handle.raw());
      nomad_cap_info_t info{};
      if (nomad_cap_info(cap.handle, cap.kind, &info, sizeof(info)) < 0 ||
          info.object_type != NOMAD_KOBJ_FRAME_RANGE) {
        return {};
      }
      // The kernel's word for the size, never the peer's.
      const std::size_t part = static_cast<std::size_t>(info.status >> 32) * kPage;
      if (part == 0 || part > (kPage << kMaxOrder)) {
        return {};
      }
      sizes.push_back(part);
      bytes += part;
    }
    if (bytes < size) {
      return {};
    }
    const std::uint64_t rights = NOMAD_RIGHT_READ | (writable ? NOMAD_RIGHT_WRITE : 0U);
    Run run(bytes);
    for (std::size_t i = 0; i < handles.size(); ++i) {
      const Cap cap(handles[i].raw());
      // Pinned: the pages stay when their owner takes them back or dies.
      if (!run.add(sizes[i], [&](std::uint64_t at) {
            return nomad_syscall6(NOMAD_SYS_MEM_MAP, cap.handle, cap.kind, self->handle, NOMAD_CAP_REF, at,
                                  rights | NOMAD_MAP_PIN);
          })) {
        return {};
      }
    }
    return std::move(run).region(size, std::move(handles));
  }
};

} // namespace

OsHandle wrap_cap(std::uint64_t value) noexcept {
  return OsHandle(static_cast<OsHandle::NativeValue>(value), &close_cap, &dup_cap);
}

} // namespace nomad

std::shared_ptr<ISharedMemoryAllocator> create_session_shm_allocator() {
  return std::make_shared<nomad::NomadSharedMemory>();
}

} // namespace giraffa::ipc
