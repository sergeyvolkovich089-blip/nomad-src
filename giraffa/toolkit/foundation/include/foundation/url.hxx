#pragma once

#include <foundation/result.hxx>

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace foundation {

/// An address, in parts. `host` is in small letters; `path` and `query` keep
/// their %-codes, so that writing the address again changes nothing.
struct Url {
  std::string scheme;
  std::string host;
  std::uint16_t port = 0; ///< 0: the scheme's usual one
  std::string path;
  std::string query;
  std::string fragment;
  bool has_authority = false; ///< "//" stood there

  [[nodiscard]] static Result<Url> parse(std::string_view text);
  [[nodiscard]] static Url file(std::string_view path);

  [[nodiscard]] std::string text() const;
  /// The address `reference` means on this page.
  [[nodiscard]] Result<Url> resolve(std::string_view reference) const;
  [[nodiscard]] std::uint16_t port_or_default() const;
  /// The path of a file:// address, without %-codes; empty for others.
  [[nodiscard]] std::string file_path() const;
  /// "a=1&b=2" as pairs, without %-codes.
  [[nodiscard]] std::vector<std::pair<std::string, std::string>> query_items() const;
};

/// `keep`: more characters that stay as they are, besides letters, digits and -._~
[[nodiscard]] std::string percent_encode(std::string_view text, std::string_view keep = {});
/// A broken code stays as it was written.
[[nodiscard]] std::string percent_decode(std::string_view text);

} // namespace foundation
