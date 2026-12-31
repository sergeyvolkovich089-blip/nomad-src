#pragma once

#include <optional>
#include <string>
#include <utility>
#include <variant>

namespace foundation {

/// Why something could not be done: a kind the program can act on, words for a
/// person, and what it was about (a path, an address, a key).
struct Error {
  enum class Kind {
    Unknown,
    NotFound,
    Exists,
    Denied,
    BadData,     ///< malformed input: JSON, a URL, an archive
    Unsupported, ///< this system or version does not do that
    Io,
    NoNetwork,
    TimedOut,
    Refused,
    Cancelled,
    TooLarge,
    NoMemory, ///< now; it may be there later
  };

  Kind kind = Kind::Unknown;
  std::string message;
  std::string subject;

  /// "message: subject".
  [[nodiscard]] std::string text() const {
    return subject.empty() ? message : message + ": " + subject;
  }
};

/// A value or the error that came instead of it.
template <class T> class [[nodiscard]] Result {
public:
  Result(T value) : m_State(std::in_place_index<0>, std::move(value)) {}
  Result(Error error) : m_State(std::in_place_index<1>, std::move(error)) {}

  [[nodiscard]] bool ok() const noexcept { return m_State.index() == 0; }
  explicit operator bool() const noexcept { return ok(); }

  [[nodiscard]] T &value() & { return std::get<0>(m_State); }
  [[nodiscard]] const T &value() const & { return std::get<0>(m_State); }
  [[nodiscard]] T &&value() && { return std::get<0>(std::move(m_State)); }
  [[nodiscard]] T value_or(T other) const & { return ok() ? value() : std::move(other); }
  T &operator*() & { return value(); }
  const T &operator*() const & { return value(); }
  T &&operator*() && { return std::move(*this).value(); }
  T *operator->() { return &value(); }
  const T *operator->() const { return &value(); }

  [[nodiscard]] const Error &error() const { return std::get<1>(m_State); }

private:
  std::variant<T, Error> m_State;
};

/// Done, or the error.
template <> class [[nodiscard]] Result<void> {
public:
  Result() = default;
  Result(Error error) : m_Error(std::move(error)) {}

  [[nodiscard]] bool ok() const noexcept { return !m_Error; }
  explicit operator bool() const noexcept { return ok(); }
  [[nodiscard]] const Error &error() const { return *m_Error; }

private:
  std::optional<Error> m_Error;
};

} // namespace foundation
