#pragma once

#include <foundation/date.hxx>

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace foundation {

using Data = std::vector<std::uint8_t>;

class Object;
class Value;

/// Shared ownership of an object, and a look at one that does not keep it.
template <class T> using Ref = std::shared_ptr<T>;
template <class T> using WeakRef = std::weak_ptr<T>;

using Array = std::vector<Value>;

/// Keys with values, in the order they were added.
class Dict {
public:
  using Entry = std::pair<std::string, Value>;

  Dict();
  Dict(std::initializer_list<Entry> entries);
  Dict(const Dict &);
  Dict(Dict &&) noexcept;
  Dict &operator=(const Dict &);
  Dict &operator=(Dict &&) noexcept;
  ~Dict();

  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] bool empty() const noexcept { return size() == 0; }
  /// The value, or null if there is none.
  [[nodiscard]] const Value *find(std::string_view key) const noexcept;
  [[nodiscard]] Value *find(std::string_view key) noexcept;
  /// The value, or the empty one.
  [[nodiscard]] const Value &operator[](std::string_view key) const noexcept;
  /// Adds the key if it is not there.
  Value &operator[](std::string_view key);
  bool erase(std::string_view key);

  [[nodiscard]] const Entry *begin() const noexcept;
  [[nodiscard]] const Entry *end() const noexcept;

  bool operator==(const Dict &other) const; ///< the order does not matter

private:
  std::vector<Entry> m_Entries;
};

/// Anything a property, a settings file or a JSON document may hold.
class Value {
public:
  enum class Type { Null, Bool, Int, Real, Text, Data, Date, Array, Dict, Object };

  Value() = default;
  Value(std::nullptr_t) {}
  Value(bool v) : m_Value(v) {}
  template <class T>
    requires(std::integral<T> && !std::same_as<T, bool>)
  Value(T v) : m_Value(static_cast<std::int64_t>(v)) {}
  Value(double v) : m_Value(v) {}
  Value(std::string v) : m_Value(std::move(v)) {}
  Value(std::string_view v) : m_Value(std::string(v)) {}
  Value(const char *v) : m_Value(std::string(v)) {}
  Value(foundation::Data v) : m_Value(std::move(v)) {}
  Value(foundation::Date v) : m_Value(v) {}
  Value(foundation::Array v) : m_Value(std::move(v)) {}
  Value(foundation::Dict v) : m_Value(std::move(v)) {}
  template <class T>
    requires std::derived_from<T, foundation::Object>
  Value(Ref<T> v) {
    if (v) m_Value = Ref<foundation::Object>(std::move(v));
  }

  [[nodiscard]] Type type() const noexcept { return static_cast<Type>(m_Value.index()); }
  [[nodiscard]] bool is_null() const noexcept { return type() == Type::Null; }

  /// The value as that type if it is one; numbers convert when nothing is lost.
  [[nodiscard]] std::optional<bool> boolean() const;
  [[nodiscard]] std::optional<std::int64_t> integer() const;
  [[nodiscard]] std::optional<double> real() const;
  [[nodiscard]] const std::string *text() const { return std::get_if<std::string>(&m_Value); }
  [[nodiscard]] const foundation::Data *data() const { return std::get_if<foundation::Data>(&m_Value); }
  [[nodiscard]] const foundation::Date *date() const { return std::get_if<foundation::Date>(&m_Value); }
  [[nodiscard]] const foundation::Array *array() const { return std::get_if<foundation::Array>(&m_Value); }
  [[nodiscard]] foundation::Array *array() { return std::get_if<foundation::Array>(&m_Value); }
  [[nodiscard]] const foundation::Dict *dict() const { return std::get_if<foundation::Dict>(&m_Value); }
  [[nodiscard]] foundation::Dict *dict() { return std::get_if<foundation::Dict>(&m_Value); }
  [[nodiscard]] Ref<foundation::Object> object() const;

  [[nodiscard]] std::string text_or(std::string_view other) const;
  [[nodiscard]] std::int64_t integer_or(std::int64_t other) const { return integer().value_or(other); }
  [[nodiscard]] bool boolean_or(bool other) const { return boolean().value_or(other); }

  /// A member of a dictionary or of an array; the empty value if there is none.
  [[nodiscard]] const Value &operator[](std::string_view key) const noexcept;
  [[nodiscard]] const Value &at(std::size_t index) const noexcept;

  /// Objects are equal when they are the same object.
  bool operator==(const Value &other) const;

private:
  std::variant<std::monostate, bool, std::int64_t, double, std::string, foundation::Data,
               foundation::Date, foundation::Array, foundation::Dict, Ref<foundation::Object>>
      m_Value;
};

// ---- Between C++ types and values (properties, settings) ----

template <class T> struct Convert;

template <> struct Convert<bool> {
  static Value to(bool v) { return v; }
  static std::optional<bool> from(const Value &v) { return v.boolean(); }
};
template <class T>
  requires(std::integral<T> && !std::same_as<T, bool>)
struct Convert<T> {
  static Value to(T v) { return v; }
  static std::optional<T> from(const Value &v) {
    const auto n = v.integer();
    if (!n || !std::in_range<T>(*n)) return std::nullopt;
    return static_cast<T>(*n);
  }
};
template <class T>
  requires std::is_enum_v<T>
struct Convert<T> {
  using Number = std::underlying_type_t<T>;
  static Value to(T v) { return static_cast<Number>(v); }
  static std::optional<T> from(const Value &v) {
    const auto n = Convert<Number>::from(v);
    return n ? std::optional(static_cast<T>(*n)) : std::nullopt;
  }
};
template <std::floating_point T> struct Convert<T> {
  static Value to(T v) { return static_cast<double>(v); }
  static std::optional<T> from(const Value &v) {
    const auto n = v.real();
    return n ? std::optional(static_cast<T>(*n)) : std::nullopt;
  }
};
template <class T>
  requires(std::same_as<T, std::string> || std::same_as<T, Data> || std::same_as<T, Date> ||
           std::same_as<T, Dict>)
struct Convert<T> {
  static Value to(const T &v) { return v; }
  static std::optional<T> from(const Value &v) {
    const T *held = nullptr;
    if constexpr (std::same_as<T, std::string>) held = v.text();
    else if constexpr (std::same_as<T, Data>) held = v.data();
    else if constexpr (std::same_as<T, Date>) held = v.date();
    else held = v.dict();
    return held != nullptr ? std::optional(*held) : std::nullopt;
  }
};
template <> struct Convert<Value> {
  static Value to(const Value &v) { return v; }
  static std::optional<Value> from(const Value &v) { return v; }
};
template <class T> struct Convert<std::optional<T>> {
  static Value to(const std::optional<T> &v) { return v ? Convert<T>::to(*v) : Value(); }
  static std::optional<std::optional<T>> from(const Value &v) {
    if (v.is_null()) return std::optional<T>();
    auto held = Convert<T>::from(v);
    return held ? std::optional(std::move(held)) : std::nullopt;
  }
};
template <class T>
  requires(!std::same_as<T, std::uint8_t>)
struct Convert<std::vector<T>> {
  static Value to(const std::vector<T> &v) {
    Array out;
    out.reserve(v.size());
    for (const auto &item : v) out.push_back(Convert<T>::to(item));
    return out;
  }
  static std::optional<std::vector<T>> from(const Value &v) {
    const Array *items = v.array();
    if (items == nullptr) return std::nullopt;
    std::vector<T> out;
    out.reserve(items->size());
    for (const auto &item : *items) {
      auto held = Convert<T>::from(item);
      if (!held) return std::nullopt;
      out.push_back(std::move(*held));
    }
    return out;
  }
};
template <class T>
  requires std::derived_from<T, Object>
struct Convert<Ref<T>> {
  static Value to(const Ref<T> &v) { return v; }
  static std::optional<Ref<T>> from(const Value &v) {
    if (v.is_null()) return Ref<T>();
    auto held = std::dynamic_pointer_cast<T>(v.object());
    return held ? std::optional(std::move(held)) : std::nullopt;
  }
};

} // namespace foundation
