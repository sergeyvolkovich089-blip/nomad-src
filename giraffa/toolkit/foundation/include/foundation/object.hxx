#pragma once

#include <foundation/result.hxx>
#include <foundation/value.hxx>

#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace foundation {

/// One property of a class. Without `set` it can only be read.
struct Property {
  std::string name;
  std::function<Value(const Object &)> get;
  /// False: the value has the wrong type or is out of range.
  std::function<bool(Object &, const Value &)> set;
  /// Goes into an archive (see archive.hxx).
  bool stored = false;
};

/// What the program knows of a class while it runs.
class Class {
public:
  std::string name;
  const Class *parent = nullptr;
  std::vector<Property> properties;
  std::function<Ref<Object>()> make; ///< empty: only the program itself makes them

  [[nodiscard]] bool is(const Class &other) const noexcept;
  /// This class's own or an inherited one.
  [[nodiscard]] const Property *property(std::string_view key) const noexcept;
  /// The inherited ones first.
  [[nodiscard]] std::vector<const Property *> all_properties() const;

  /// Among those `register_classes` made known.
  [[nodiscard]] static const Class *find(std::string_view name);
  static void add(const Class &known);
};

struct Change {
  Object &object;
  std::string_view key;
  const Value &before;
  const Value &after;
};

/// Somebody listens for as long as this lives.
class [[nodiscard]] Observation {
public:
  Observation() = default;
  explicit Observation(std::function<void()> end) : m_End(std::move(end)) {}
  Observation(Observation &&other) noexcept : m_End(std::exchange(other.m_End, nullptr)) {}
  Observation &operator=(Observation &&other) noexcept {
    if (this != &other) {
      stop();
      m_End = std::exchange(other.m_End, nullptr);
    }
    return *this;
  }
  ~Observation() { stop(); }

  void stop() {
    if (auto end = std::exchange(m_End, nullptr)) end();
  }
  explicit operator bool() const noexcept { return static_cast<bool>(m_End); }

private:
  std::function<void()> m_End;
};

/// The root of the objects: properties by name, observers, archives.
///
/// Made with `make<T>(...)`, held by `Ref<T>`. An object and its observers
/// belong to one thread at a time.
class Object : public std::enable_shared_from_this<Object> {
public:
  Object();
  virtual ~Object();
  Object(const Object &) = delete;
  Object &operator=(const Object &) = delete;

  [[nodiscard]] static const Class &type();
  [[nodiscard]] virtual const Class &object_class() const { return type(); }
  [[nodiscard]] bool is(const Class &kind) const { return object_class().is(kind); }

  /// A property; the empty value if there is none.
  [[nodiscard]] Value get(std::string_view key) const;
  Result<void> set(std::string_view key, const Value &value);
  /// "owner.address.city": through objects and dictionaries.
  [[nodiscard]] Value get_path(std::string_view path) const;
  Result<void> set_path(std::string_view path, const Value &value);

  using Observer = std::function<void(const Change &)>;
  /// Called after `key` changed; an empty key: after any property did.
  Observation observe(std::string_view key, Observer observer);

  /// Words for a log: "Person(name = Ada)".
  [[nodiscard]] virtual std::string description() const;

protected:
  /// Assigns a property's own field and tells the observers, if it differs.
  template <class T> bool update(std::string_view key, T &field, T value) {
    if (field == value) return false;
    const Value before = Convert<T>::to(field);
    field = std::move(value);
    told(key, before, Convert<T>::to(field));
    return true;
  }
  /// For a property that is counted, not kept.
  void told(std::string_view key, const Value &before, const Value &after);

private:
  template <class T> friend class ClassBuilder;
  struct Observers;
  std::shared_ptr<Observers> m_Observers; // made when somebody listens
};

template <class T, class... Args> [[nodiscard]] Ref<T> make(Args &&...args) {
  return std::make_shared<T>(std::forward<Args>(args)...);
}

template <class T> [[nodiscard]] Ref<T> object_cast(const Ref<Object> &object) {
  return std::dynamic_pointer_cast<T>(object);
}

/// Describes a class once, in its `type()`:
///
///   const Class &Person::type() {
///     static const Class c = ClassBuilder<Person>("Person", Object::type())
///         .property("name", &Person::m_Name)
///         .read_only("initials", &Person::initials)
///         .build();
///     return c;
///   }
template <class T> class ClassBuilder {
public:
  ClassBuilder(std::string name, const Class &parent) {
    m_Class.name = std::move(name);
    m_Class.parent = &parent;
    if constexpr (std::is_default_constructible_v<T> && !std::is_abstract_v<T>) {
      m_Class.make = [] { return Ref<Object>(std::make_shared<T>()); };
    }
  }

  /// A field: read, written, observed and archived.
  template <class V>
    requires std::is_object_v<V>
  ClassBuilder &property(std::string name, V T::*field) {
    Property p;
    p.get = [field](const Object &o) { return Convert<V>::to(static_cast<const T &>(o).*field); };
    p.set = [field, name](Object &o, const Value &value) {
      auto held = Convert<V>::from(value);
      if (!held) return false;
      o.update(name, static_cast<T &>(o).*field, std::move(*held));
      return true;
    };
    p.stored = true;
    return add(std::move(name), std::move(p));
  }

  /// A pair of functions. `set` answers bool ("no" to a value) or nothing, and
  /// tells the observers itself with `update`.
  template <class V, class Set>
  ClassBuilder &property(std::string name, V (T::*get)() const, Set set, bool stored = true) {
    using Held = std::remove_cvref_t<V>;
    Property p;
    p.get = [get](const Object &o) { return Convert<Held>::to((static_cast<const T &>(o).*get)()); };
    p.set = [set](Object &o, const Value &value) {
      auto held = Convert<Held>::from(value);
      if (!held) return false;
      if constexpr (std::is_same_v<decltype((std::declval<T &>().*set)(std::move(*held))), bool>) {
        return (static_cast<T &>(o).*set)(std::move(*held));
      } else {
        (static_cast<T &>(o).*set)(std::move(*held));
        return true;
      }
    };
    p.stored = stored;
    return add(std::move(name), std::move(p));
  }

  template <class V> ClassBuilder &read_only(std::string name, V (T::*get)() const) {
    Property p;
    p.get = [get](const Object &o) {
      return Convert<std::remove_cvref_t<V>>::to((static_cast<const T &>(o).*get)());
    };
    return add(std::move(name), std::move(p));
  }
  template <class V>
    requires std::is_object_v<V>
  ClassBuilder &read_only(std::string name, V T::*field) {
    Property p;
    p.get = [field](const Object &o) { return Convert<V>::to(static_cast<const T &>(o).*field); };
    return add(std::move(name), std::move(p));
  }

  [[nodiscard]] Class build() { return std::move(m_Class); }

private:
  ClassBuilder &add(std::string name, Property p) {
    p.name = std::move(name);
    m_Class.properties.push_back(std::move(p));
    return *this;
  }

  Class m_Class;
};

/// Makes the classes known by name, for archives: `register_classes<A, B>()`.
template <class... T> void register_classes() { (Class::add(T::type()), ...); }

} // namespace foundation
