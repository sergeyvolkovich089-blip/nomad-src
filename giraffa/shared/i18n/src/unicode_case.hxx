#pragma once

#include <string>
#include <string_view>

namespace giraffa::i18n {

/// Case conversion by the Unicode simple mappings, the same in every locale.
/// Bytes that are not UTF-8 are kept as they are.
[[nodiscard]] std::string unicode_to_upper(std::string_view utf8);
[[nodiscard]] std::string unicode_to_lower(std::string_view utf8);
/// The first letter of every word in upper case, the others in lower case.
[[nodiscard]] std::string unicode_to_title(std::string_view utf8);

} // namespace giraffa::i18n
