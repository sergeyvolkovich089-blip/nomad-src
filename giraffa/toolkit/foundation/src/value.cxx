#include <foundation/object.hxx>
#include <foundation/value.hxx>

#include <algorithm>
#include <cmath>

namespace foundation {

namespace {

const Value kEmpty;

} // namespace

Dict::Dict() = default;
Dict::Dict(std::initializer_list<Entry> entries) {
  for (const auto &[key, value] : entries) (*this)[key] = value;
}
Dict::Dict(const Dict &) = default;
Dict::Dict(Dict &&) noexcept = default;
Dict &Dict::operator=(const Dict &) = default;
Dict &Dict::operator=(Dict &&) noexcept = default;
Dict::~Dict() = default;

std::size_t Dict::size() const noexcept { return m_Entries.size(); }
const Dict::Entry *Dict::begin() const noexcept { return m_Entries.data(); }
const Dict::Entry *Dict::end() const noexcept { return m_Entries.data() + m_Entries.size(); }

const Value *Dict::find(std::string_view key) const noexcept {
  for (const auto &e : m_Entries) {
    if (e.first == key) return &e.second;
  }
  return nullptr;
}

Value *Dict::find(std::string_view key) noexcept {
  return const_cast<Value *>(std::as_const(*this).find(key));
}

const Value &Dict::operator[](std::string_view key) const noexcept {
  const Value *v = find(key);
  return v != nullptr ? *v : kEmpty;
}

Value &Dict::operator[](std::string_view key) {
  if (Value *v = find(key)) return *v;
  return m_Entries.emplace_back(std::string(key), Value()).second;
}

bool Dict::erase(std::string_view key) {
  return std::erase_if(m_Entries, [&](const Entry &e) { return e.first == key; }) != 0;
}

bool Dict::operator==(const Dict &other) const {
  return size() == other.size() && std::all_of(begin(), end(), [&](const Entry &e) {
           const Value *v = other.find(e.first);
           return v != nullptr && *v == e.second;
         });
}

std::optional<bool> Value::boolean() const {
  const auto *v = std::get_if<bool>(&m_Value);
  return v != nullptr ? std::optional(*v) : std::nullopt;
}

std::optional<std::int64_t> Value::integer() const {
  if (const auto *v = std::get_if<std::int64_t>(&m_Value)) return *v;
  if (const auto *v = std::get_if<double>(&m_Value)) {
    // 2^63 itself is not an int64.
    if (std::trunc(*v) == *v && *v >= -0x1p63 && *v < 0x1p63) return static_cast<std::int64_t>(*v);
  }
  return std::nullopt;
}

std::optional<double> Value::real() const {
  if (const auto *v = std::get_if<double>(&m_Value)) return *v;
  if (const auto *v = std::get_if<std::int64_t>(&m_Value)) return static_cast<double>(*v);
  return std::nullopt;
}

Ref<Object> Value::object() const {
  const auto *v = std::get_if<Ref<foundation::Object>>(&m_Value);
  return v != nullptr ? *v : nullptr;
}

std::string Value::text_or(std::string_view other) const {
  const auto *v = text();
  return v != nullptr ? *v : std::string(other);
}

const Value &Value::operator[](std::string_view key) const noexcept {
  const auto *d = dict();
  return d != nullptr ? (*d)[key] : kEmpty;
}

const Value &Value::at(std::size_t index) const noexcept {
  const auto *a = array();
  return a != nullptr && index < a->size() ? (*a)[index] : kEmpty;
}

bool Value::operator==(const Value &other) const { return m_Value == other.m_Value; }

} // namespace foundation
