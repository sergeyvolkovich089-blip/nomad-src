#pragma once

#include <giraffa/ipc/handle.hxx>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string_view>

namespace giraffa::ipc {

/// RAII mapped view over a shared memory region.
/// Works uniformly for POSIX memfd/mmap, custom kernel SHM, or in-memory test buffers.
class SharedMemoryRegion {
public:
  using UnmapFn = std::function<void(std::uint8_t *, std::size_t)>;

  SharedMemoryRegion() noexcept = default;

  SharedMemoryRegion(std::uint8_t *data, std::size_t size, OsHandle handle,
                     UnmapFn unmap_fn) noexcept
      : m_Data(data), m_Size(size), m_Handle(std::move(handle)),
        m_UnmapFn(std::move(unmap_fn)) {}

  ~SharedMemoryRegion() { reset(); }

  SharedMemoryRegion(const SharedMemoryRegion &) = delete;
  SharedMemoryRegion &operator=(const SharedMemoryRegion &) = delete;

  SharedMemoryRegion(SharedMemoryRegion &&other) noexcept
      : m_Data(std::exchange(other.m_Data, nullptr)),
        m_Size(std::exchange(other.m_Size, 0)),
        m_Handle(std::move(other.m_Handle)),
        m_UnmapFn(std::move(other.m_UnmapFn)) {}

  SharedMemoryRegion &operator=(SharedMemoryRegion &&other) noexcept {
    if (this != &other) {
      reset();
      m_Data = std::exchange(other.m_Data, nullptr);
      m_Size = std::exchange(other.m_Size, 0);
      m_Handle = std::move(other.m_Handle);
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

  [[nodiscard]] const OsHandle &handle() const noexcept { return m_Handle; }

  [[nodiscard]] OsHandle duplicate_handle() const noexcept {
    return m_Handle.duplicate();
  }

  void reset() noexcept {
    if (m_Data != nullptr && m_UnmapFn) {
      m_UnmapFn(m_Data, m_Size);
    }
    m_Data = nullptr;
    m_Size = 0;
    m_UnmapFn = nullptr;
    m_Handle.reset();
  }

private:
  std::uint8_t *m_Data = nullptr;
  std::size_t m_Size = 0;
  OsHandle m_Handle;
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
};

/// Pure C++ in-process shared memory allocator (no OS syscalls).
/// Useful for unit tests, embedded shell components, and early custom-OS bring-up.
[[nodiscard]] std::shared_ptr<ISharedMemoryAllocator>
create_in_memory_shm_allocator();

} // namespace giraffa::ipc
