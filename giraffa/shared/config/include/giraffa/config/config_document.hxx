#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace giraffa::config {

/// Lightweight, OS-agnostic INI/TOML-subset configuration document.
/// Zero external dependencies and zero mandatory filesystem coupling
/// (supports pure in-memory parse/serialize plus optional file helpers).
class ConfigDocument {
public:
  using Section = std::unordered_map<std::string, std::string>;

  ConfigDocument() = default;

  /// Parses INI/TOML-style text (`[section]`, `key = value`, `#` comments,
  /// quoted strings, and string lists `["a", "b"]`).
  bool parse(std::string_view text);

  /// Serializes the document back into deterministic, human-readable text.
  [[nodiscard]] std::string serialize() const;

  bool load_file(std::string_view path);
  bool save_file(std::string_view path) const;

  void clear() noexcept;

  void erase(std::string_view section);

  /// Copies every key of `other` over this document (other wins), keeping
  /// values exactly as stored. Used to layer user overrides over a base file.
  void merge_from(const ConfigDocument &other);

  // ---- Generic getters ----
  [[nodiscard]] bool has(std::string_view section,
                         std::string_view key) const noexcept;

  [[nodiscard]] std::optional<std::string>
  get_string(std::string_view section, std::string_view key) const;

  [[nodiscard]] std::string get_string_or(std::string_view section,
                                          std::string_view key,
                                          std::string_view fallback) const;

  [[nodiscard]] std::optional<std::int64_t>
  get_int(std::string_view section, std::string_view key) const;

  [[nodiscard]] std::int64_t get_int_or(std::string_view section,
                                        std::string_view key,
                                        std::int64_t fallback) const;

  [[nodiscard]] std::optional<bool> get_bool(std::string_view section,
                                             std::string_view key) const;

  [[nodiscard]] bool get_bool_or(std::string_view section, std::string_view key,
                                 bool fallback) const;

  [[nodiscard]] std::vector<std::string>
  get_string_list(std::string_view section, std::string_view key) const;

  [[nodiscard]] std::vector<std::string> sections() const;
  [[nodiscard]] std::vector<std::string> keys(std::string_view section) const;

  // ---- Generic setters ----
  void set_string(std::string_view section, std::string_view key,
                  std::string_view value);
  void set_int(std::string_view section, std::string_view key,
               std::int64_t value);
  void set_bool(std::string_view section, std::string_view key, bool value);
  void set_string_list(std::string_view section, std::string_view key,
                       const std::vector<std::string> &values);

private:
  std::unordered_map<std::string, Section> m_Sections;
  std::vector<std::string> m_SectionOrder;
};

} // namespace giraffa::config
