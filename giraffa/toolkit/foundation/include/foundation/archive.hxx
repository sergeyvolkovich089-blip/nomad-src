#pragma once

#include <foundation/object.hxx>

#include <string>
#include <string_view>

namespace foundation {

/// Writes an object with everything it holds as JSON: its stored properties,
/// the objects behind them, each once, so rings and shared objects come back
/// as they were.
[[nodiscard]] Result<std::string> archive(const Ref<Object> &root);

/// Makes the objects again. Only classes made known with `register_classes`
/// are made, whatever the text asks for. Properties the class no longer has are
/// passed over; a value it refuses is an error. `kind`: what the first object
/// must be.
[[nodiscard]] Result<Ref<Object>> unarchive(std::string_view text, const Class &kind = Object::type());

template <class T> [[nodiscard]] Result<Ref<T>> unarchive_as(std::string_view text) {
  auto root = unarchive(text, T::type());
  if (!root) return root.error();
  return std::static_pointer_cast<T>(*root);
}

} // namespace foundation
