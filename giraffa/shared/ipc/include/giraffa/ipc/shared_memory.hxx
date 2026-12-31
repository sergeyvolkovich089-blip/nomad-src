#pragma once

#include <giraffa/ipc/handle.hxx>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace giraffa::ipc {

/// RAII mapped view over a shared memory region.
/// Works uniformly for POSIX memfd/mmap, custom kernel SHM, or in-memory test buffers.
class SharedMemoryRegion {
public:
  using UnmapFn = std::function<void(std::uint8_t *, std::size_t)>;

  SharedMemoryRegion() noexcept = default;

  SharedMemoryRegion(std::uint8_t *data, std::size_t size, OsHandle handle,
                     UnmapFn unmap_fn)
      : m_Data(data), m_Size(size), m_UnmapFn(std::move(unmap_fn)) {
    m_Handles.push_back(std::move(handle));
  }
  /// `handles`: the memory's parts, one after another.
  SharedMemoryRegion(std::uint8_t *data, std::size_t size,
                     std::vector<OsHandle> handles, UnmapFn unmap_fn) noexcept
      : m_Data(data), m_Size(size), m_Handles(std::move(handles)),
        m_UnmapFn(std::move(unmap_fn)) {}

  ~SharedMemoryRegion() { reset(); }

  SharedMemoryRegion(const SharedMemoryRegion &) = delete;
  SharedMemoryRegion &operator=(const SharedMemoryRegion &) = delete;

  SharedMemoryRegion(SharedMemoryRegion &&other) noexcept
      : m_Data(std::exchange(other.m_Data, nullptr)),
        m_Size(std::exchange(other.m_Size, 0)),
        m_Handles(std::move(other.m_Handles)),
        m_UnmapFn(std::move(other.m_UnmapFn)) {}

  SharedMemoryRegion &operator=(SharedMemoryRegion &&other) noexcept {
    if (this != &other) {
      reset();
      m_Data = std::exchange(other.m_Data, nullptr);
      m_Size = std::exchange(other.m_Size, 0);
      m_Handles = std::move(other.m_Handles);
      m_UnmapFn = std::move(other.m_UnmapFn);
    }
    return *this;
  }

  [[nodiscard]] bool valid() const noexcept {
    return m_Data != nullptr && m_Size > 0;
  }
  explicit operator bool() const noexcept { return valid(); }

  [[nodiscard]] std::uint8_t *data() noexcept { return m_Data; }
  [[nodiscard]] const std::uint8_t *data() const noexcept { return m_Data; }
  [[nodiscard]] std::size_t size() const noexcept { return m_Size; }

  [[nodiscard]] std::span<std::uint8_t> bytes() noexcept {
    return {m_Data, m_Size};
  }
  [[nodiscard]] std::span<const std::uint8_t> bytes() const noexcept {
    return {m_Data, m_Size};
  }

  /// Invalid for memory in several parts: see duplicate_handles().
  [[nodiscard]] OsHandle duplicate_handle() const noexcept {
    return m_Handles.size() == 1 ? m_Handles.front().duplicate() : OsHandle{};
  }

  /// A handle for every part, in order; empty if one could not be made.
  [[nodiscard]] std::vector<OsHandle> duplicate_handles() const {
    std::vector<OsHandle> out;
    for (const auto &handle : m_Handles) {
      out.push_back(handle.duplicate());
      if (!out.back().valid()) {
        return {};
      }
    }
    return out;
  }

  void reset() noexcept {
    if (m_Data != nullptr && m_UnmapFn) {
      m_UnmapFn(m_Data, m_Size);
    }
    m_Data = nullptr;
    m_Size = 0;
    m_UnmapFn = nullptr;
    m_Handles.clear();
  }

private:
  std::uint8_t *m_Data = nullptr;
  std::size_t m_Size = 0;
  std::vector<OsHandle> m_Handles;
  UnmapFn m_UnmapFn;
};

/// Abstract OS-agnostic shared memory factory.
class ISharedMemoryAllocator {
public:
  virtual ~ISharedMemoryAllocator() = default;

  /// Allocates a new writable shared memory region of `size` bytes.
  [[nodiscard]] virtual SharedMemoryRegion
  allocate(std::size_t size, std::string_view debug_name = "giraffa-shm") = 0;

  /// Maps an existing shared memory handle received over IPC.
  [[nodiscard]] virtual SharedMemoryRegion map(OsHandle handle,
                                               std::size_t size,
                                               bool writable = false) = 0;

  /// The two for memory that may be larger than one handle stands for, such as
  /// the pixels of a window: `max_parts` handles at most, in one run of
  /// addresses here and there. A system whose handles have no such limit makes
  /// one.
  [[nodiscard]] virtual SharedMemoryRegion
  allocate_parts(std::size_t size, std::size_t max_parts,
                 std::string_view debug_name = "giraffa-shm") {
    return max_parts == 0 ? SharedMemoryRegion{} : allocate(size, debug_name);
  }
  [[nodiscard]] virtual SharedMemoryRegion
  map_parts(std::vector<OsHandle> handles, std::size_t size, bool writable = false) {
    return handles.size() == 1 ? map(std::move(handles.front()), size, writable)
                               : SharedMemoryRegion{};
  }
};

/// Pure C++ in-process shared memory allocator (no OS syscalls).
/// Useful for unit tests, embedded shell components, and early custom-OS bring-up.
[[nodiscard]] std::shared_ptr<ISharedMemoryAllocator>
create_in_memory_shm_allocator();

} // namespace giraffa::ipc
