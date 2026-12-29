#include <foundation/object.hxx>

#include <foundation/json.hxx>

#include <algorithm>
#include <map>
#include <mutex>

namespace foundation {

namespace {

struct Known {
  std::mutex mutex;
  std::map<std::string, const Class *, std::less<>> classes;
};

Known &known() {
  static Known k;
  return k;
}

/// "a.b.c" -> "a", "b.c".
std::pair<std::string_view, std::string_view> split(std::string_view path) {
  const auto dot = path.find('.');
  return dot == std::string_view::npos ? std::pair{path, std::string_view()}
                                       : std::pair{path.substr(0, dot), path.substr(dot + 1)};
}

Value walk(const Value &from, std::string_view path) {
  if (path.empty()) return from;
  if (const auto object = from.object()) return object->get_path(path);
  const auto [key, rest] = split(path);
  return walk(from[key], rest);
}

/// Writes into a dictionary inside a dictionary.
bool put(Dict &into, std::string_view path, const Value &value) {
  const auto [key, rest] = split(path);
  if (rest.empty()) {
    into[key] = value;
    return true;
  }
  Value &next = into[key];
  if (const auto object = next.object()) return object->set_path(rest, value).ok();
  if (next.is_null()) next = Dict();
  Dict *inner = next.dict();
  return inner != nullptr && put(*inner, rest, value);
}

} // namespace

bool Class::is(const Class &other) const noexcept {
  for (const Class *c = this; c != nullptr; c = c->parent) {
    if (c == &other) return true;
  }
  return false;
}

const Property *Class::property(std::string_view key) const noexcept {
  for (const Class *c = this; c != nullptr; c = c->parent) {
    for (const auto &p : c->properties) {
      if (p.name == key) return &p;
    }
  }
  return nullptr;
}

std::vector<const Property *> Class::all_properties() const {
  std::vector<const Property *> all;
  if (parent != nullptr) all = parent->all_properties();
  for (const auto &p : properties) {
    std::erase_if(all, [&](const Property *q) { return q->name == p.name; });
    all.push_back(&p);
  }
  return all;
}

const Class *Class::find(std::string_view name) {
  auto &k = known();
  std::lock_guard lock(k.mutex);
  const auto it = k.classes.find(name);
  return it != k.classes.end() ? it->second : nullptr;
}

void Class::add(const Class &c) {
  auto &k = known();
  std::lock_guard lock(k.mutex);
  k.classes.insert_or_assign(c.name, &c);
}

/// Kept apart from the object: an observation may outlive it, and an observer
/// may stop itself or another one while they are being called.
struct Object::Observers {
  struct One {
    std::uint64_t id;
    std::string key;
    std::shared_ptr<Observer> call;
  };
  std::vector<One> list;
  std::uint64_t last = 0;
};

Object::Object() = default;
Object::~Object() = default;

const Class &Object::type() {
  static const Class c{"Object", nullptr, {}, {}};
  return c;
}

Value Object::get(std::string_view key) const {
  const Property *p = object_class().property(key);
  return p != nullptr ? p->get(*this) : Value();
}

Result<void> Object::set(std::string_view key, const Value &value) {
  const Property *p = object_class().property(key);
  if (p == nullptr) {
    return Error{Error::Kind::NotFound, object_class().name + " has no such property", std::string(key)};
  }
  if (!p->set) {
    return Error{Error::Kind::Denied, object_class().name + ": the property can only be read", std::string(key)};
  }
  if (!p->set(*this, value)) {
    return Error{Error::Kind::BadData, object_class().name + ": not a value for this property", std::string(key)};
  }
  return {};
}

Value Object::get_path(std::string_view path) const {
  const auto [key, rest] = split(path);
  return walk(get(key), rest);
}

Result<void> Object::set_path(std::string_view path, const Value &value) {
  const auto [key, rest] = split(path);
  if (rest.empty()) return set(key, value);
  Value held = get(key);
  if (const auto object = held.object()) return object->set_path(rest, value);
  Dict *inner = held.dict();
  if (inner == nullptr || !put(*inner, rest, value)) {
    return Error{Error::Kind::NotFound, object_class().name + ": the path leads nowhere", std::string(path)};
  }
  return set(key, held);
}

Observation Object::observe(std::string_view key, Observer observer) {
  if (!m_Observers) m_Observers = std::make_shared<Observers>();
  const std::uint64_t id = ++m_Observers->last;
  m_Observers->list.push_back({id, std::string(key), std::make_shared<Observer>(std::move(observer))});
  return Observation([list = std::weak_ptr(m_Observers), id] {
    if (const auto held = list.lock()) {
      std::erase_if(held->list, [id](const Observers::One &o) { return o.id == id; });
    }
  });
}

void Object::told(std::string_view key, const Value &before, const Value &after) {
  if (!m_Observers || m_Observers->list.empty()) return;
  const auto observers = m_Observers;
  std::vector<std::uint64_t> ids;
  for (const auto &o : observers->list) {
    if (o.key.empty() || o.key == key) ids.push_back(o.id);
  }
  for (const auto id : ids) {
    // One of the earlier calls may have ended this one.
    const auto it = std::find_if(observers->list.begin(), observers->list.end(),
                                 [id](const Observers::One &o) { return o.id == id; });
    if (it == observers->list.end()) continue;
    const auto call = it->call;
    (*call)(Change{*this, key, before, after});
  }
}

std::string Object::description() const {
  std::string out = object_class().name + "(";
  bool first = true;
  for (const Property *p : object_class().all_properties()) {
    const Value v = p->get(*this);
    if (!first) out += ", ";
    first = false;
    const auto held = v.object();
    out += p->name + " = " + (held ? held->object_class().name : json::write(v));
  }
  return out + ")";
}

} // namespace foundation
