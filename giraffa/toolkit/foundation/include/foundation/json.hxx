#pragma once

#include <foundation/result.hxx>
#include <foundation/value.hxx>

#include <string>
#include <string_view>

namespace foundation::json {

/// Strict JSON (RFC 8259) in UTF-8. The error names the line and the column.
[[nodiscard]] Result<Value> parse(std::string_view text);

/// Data becomes base64 text and a date ISO 8601 text, which `parse` gives back
/// as text; an object becomes null (archive.hxx writes objects). A number that
/// is not finite becomes null.
[[nodiscard]] std::string write(const Value &value, bool pretty = false);

} // namespace foundation::json

namespace foundation {

[[nodiscard]] std::string base64(const Data &bytes);
[[nodiscard]] Result<Data> parse_base64(std::string_view text);

} // namespace foundation
