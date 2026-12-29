#pragma once

#include <giraffa/config/config_document.hxx>

#include <cstdint>
#include <string>

namespace giraffa::config {

/// What the user chose over the theme (`[appearance]` of the session's
/// settings). "theme" or an empty value: as the theme says.
struct ThemeLook {
  std::string accent;            ///< a colour
  std::string scheme = "theme";  ///< theme | light | dark | auto
  std::uint32_t dark_from = 20;  ///< auto: hours of the local time
  std::uint32_t light_from = 7;
  std::uint32_t text_size = 0;   ///< px, 0: the theme's
  std::string density = "theme"; ///< theme | compact | normal | roomy
  std::string corners = "theme"; ///< theme | square | soft | round
  std::string header = "theme";  ///< theme | flow | bar
  bool transparency = true;      ///< false: glass themes become opaque

  bool operator==(const ThemeLook &) const = default;
  [[nodiscard]] static ThemeLook from_document(const ConfigDocument &doc);
  void to_document(ConfigDocument &doc) const;
  /// Whether it is time for the dark one, for `scheme = "auto"`.
  [[nodiscard]] bool night(int hour) const noexcept;
};

} // namespace giraffa::config
