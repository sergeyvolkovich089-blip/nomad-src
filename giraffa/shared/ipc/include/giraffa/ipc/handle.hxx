#pragma once

#include <cstdint>
#include <utility>

namespace giraffa::ipc {

/// Platform-agnostic RAII wrapper for an OS resource handle
/// (POSIX file descriptor, custom kernel capability/handle, or in-memory handle).
class OsHandle {
public:
  using NativeValue = std::intptr_t;
  using CloseFn = void (*)(NativeValue) noexcept;
  using DupFn = NativeValue (*)(NativeValue) noexcept;

  static constexpr NativeValue kInvalid = -1;

  OsHandle() noexcept = default;

  OsHandle(NativeValue value, CloseFn close_fn, DupFn dup_fn = nullptr) noexcept
      : m_Value(value), m_CloseFn(close_fn), m_DupFn(dup_fn) {}

  ~OsHandle() { reset(); }

  OsHandle(const OsHandle &) = delete;
  OsHandle &operator=(const OsHandle &) = delete;

  OsHandle(OsHandle &&other) noexcept
      : m_Value(std::exchange(other.m_Value, kInvalid)),
        m_CloseFn(std::exchange(other.m_CloseFn, nullptr)),
        m_DupFn(std::exchange(other.m_DupFn, nullptr)) {}

  OsHandle &operator=(OsHandle &&other) noexcept {
    if (this != &other) {
      reset();
      m_Value = std::exchange(other.m_Value, kInvalid);
      m_CloseFn = std::exchange(other.m_CloseFn, nullptr);
      m_DupFn = std::exchange(other.m_DupFn, nullptr);
    }
    return *this;
  }

  [[nodiscard]] bool valid() const noexcept { return m_Value != kInvalid; }
  explicit operator bool() const noexcept { return valid(); }

  [[nodiscard]] NativeValue raw() const noexcept { return m_Value; }

  /// Releases ownership without closing the underlying handle.
  [[nodiscard]] NativeValue release() noexcept {
    m_CloseFn = nullptr;
    m_DupFn = nullptr;
    return std::exchange(m_Value, kInvalid);
  }

  void reset() noexcept {
    if (m_Value != kInvalid && m_CloseFn != nullptr) {
      m_CloseFn(m_Value);
    }
    m_Value = kInvalid;
    m_CloseFn = nullptr;
    m_DupFn = nullptr;
  }

  /// Creates an independent duplicate of this handle if supported by the backend.
  [[nodiscard]] OsHandle duplicate() const noexcept {
    if (!valid() || m_DupFn == nullptr) {
      return {};
    }
    NativeValue dup_val = m_DupFn(m_Value);
    if (dup_val == kInvalid) {
      return {};
    }
    return OsHandle(dup_val, m_CloseFn, m_DupFn);
  }

private:
  NativeValue m_Value = kInvalid;
  CloseFn m_CloseFn = nullptr;
  DupFn m_DupFn = nullptr;
};

} // namespace giraffa::ipc
