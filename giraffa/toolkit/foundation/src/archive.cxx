#include <foundation/archive.hxx>

#include <foundation/json.hxx>

#include <unordered_map>

namespace foundation {

namespace {

constexpr std::int64_t kVersion = 1;

// In an archive a dictionary with one key that begins with "$" stands for what
// JSON has no word for; a dictionary's own "$" is written twice.

class Writer {
public:
  std::optional<Error> error;

  Value write(const Value &v) {
    switch (v.type()) {
    case Value::Type::Data: return Dict{{"$data", base64(*v.data())}};
    case Value::Type::Date: return Dict{{"$date", v.date()->unix_ns()}};
    case Value::Type::Object: return Dict{{"$ref", number(v.object())}};
    case Value::Type::Array: {
      Array out;
      for (const auto &item : *v.array()) out.push_back(write(item));
      return out;
    }
    case Value::Type::Dict: {
      Dict out;
      for (const auto &[key, item] : *v.dict()) {
        out[key.starts_with('$') ? "$" + key : key] = write(item);
      }
      return out;
    }
    default: return v;
    }
  }

  std::size_t number(const Ref<Object> &o) {
    const auto [it, fresh] = m_Numbers.try_emplace(o.get(), m_Queue.size());
    if (fresh) m_Queue.push_back(o);
    return it->second;
  }

  /// The objects in the order of their numbers. Not recursive: a long list of
  /// objects must not use up the stack.
  Array objects() {
    Array out;
    for (std::size_t i = 0; i < m_Queue.size(); ++i) {
      const Ref<Object> o = m_Queue[i];
      const Class &c = o->object_class();
      if (Class::find(c.name) != &c) {
        error = Error{Error::Kind::Unsupported, "the class was not registered", c.name};
        return {};
      }
      Dict fields;
      for (const Property *p : c.all_properties()) {
        if (p->stored) fields[p->name] = write(p->get(*o));
      }
      out.push_back(Dict{{"class", c.name}, {"fields", std::move(fields)}});
    }
    return out;
  }

private:
  std::unordered_map<const Object *, std::size_t> m_Numbers;
  std::vector<Ref<Object>> m_Queue;
};

Error broken(std::string about) {
  return Error{Error::Kind::BadData, "the archive is damaged", std::move(about)};
}

Result<Value> read(const Value &v, const std::vector<Ref<Object>> &objects) {
  if (const Array *items = v.array()) {
    Array out;
    for (const auto &item : *items) {
      auto held = read(item, objects);
      if (!held) return held.error();
      out.push_back(std::move(*held));
    }
    return Value(std::move(out));
  }
  const Dict *dict = v.dict();
  if (dict == nullptr) return v;
  Dict out;
  for (const auto &[key, item] : *dict) {
    if (key == "$ref") {
      const auto n = item.integer();
      if (!n || *n < 0 || static_cast<std::size_t>(*n) >= objects.size()) return broken("$ref");
      return Value(objects[static_cast<std::size_t>(*n)]);
    }
    if (key == "$date") {
      const auto ns = item.integer();
      if (!ns) return broken("$date");
      return Value(Date(*ns));
    }
    if (key == "$data") {
      auto bytes = parse_base64(item.text_or("?"));
      if (!bytes) return broken("$data");
      return Value(std::move(*bytes));
    }
    if (key.starts_with('$') && !key.starts_with("$$")) return broken(key);
    auto held = read(item, objects);
    if (!held) return held.error();
    out[key.starts_with('$') ? key.substr(1) : key] = std::move(*held);
  }
  return Value(std::move(out));
}

/// Objects of an archive that turned out to be broken. They may hold each
/// other in a ring, which nobody could let go of later: every stored property
/// goes back to what a new object has.
void take_apart(const std::vector<Ref<Object>> &objects) {
  for (const auto &o : objects) {
    const Class &c = o->object_class();
    const auto fresh = c.make();
    for (const Property *p : c.all_properties()) {
      if (p->stored && p->set) (void)p->set(*o, p->get(*fresh));
    }
  }
}

Result<void> fill(const std::vector<Ref<Object>> &objects, const Array &rows) {
  for (std::size_t i = 0; i < objects.size(); ++i) {
    const Dict *fields = rows[i]["fields"].dict();
    if (fields == nullptr) return broken("fields");
    for (const auto &[key, value] : *fields) {
      const Property *p = objects[i]->object_class().property(key);
      if (p == nullptr || !p->stored || !p->set) continue;
      auto held = read(value, objects);
      if (!held) return held.error();
      if (auto done = objects[i]->set(key, *held); !done) return done;
    }
  }
  return {};
}

} // namespace

Result<std::string> archive(const Ref<Object> &root) {
  if (!root) return Error{Error::Kind::BadData, "nothing to archive", {}};
  Writer w;
  (void)w.number(root);
  Array objects = w.objects();
  if (w.error) return *w.error;
  return json::write(Dict{{"archive", kVersion}, {"objects", std::move(objects)}}, true);
}

Result<Ref<Object>> unarchive(std::string_view text, const Class &kind) {
  const auto document = json::parse(text);
  if (!document) return document.error();
  if ((*document)["archive"].integer_or(0) != kVersion) {
    return Error{Error::Kind::Unsupported, "not an archive of this version", {}};
  }
  const Array *rows = (*document)["objects"].array();
  if (rows == nullptr || rows->empty()) return broken("objects");

  // First every object, then what they hold: they may hold each other.
  std::vector<Ref<Object>> objects;
  for (const auto &row : *rows) {
    const std::string name = row["class"].text_or({});
    const Class *c = Class::find(name);
    if (c == nullptr || !c->make) {
      return Error{Error::Kind::Unsupported, "the archive holds an unknown class", name};
    }
    if (objects.empty() && !c->is(kind)) {
      return Error{Error::Kind::BadData, "the archive holds another kind of object", name};
    }
    objects.push_back(c->make());
  }
  if (auto done = fill(objects, *rows); !done) {
    take_apart(objects);
    return done.error();
  }
  return objects.front();
}

} // namespace foundation
