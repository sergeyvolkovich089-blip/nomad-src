#pragma once

#include <giraffa/config/theme_pack.hxx>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

/// How a `theme.conf` becomes the colours and sizes everything is drawn with:
/// inheritance, named colours and colour expressions, the user's own wishes,
/// and whatever the theme left out counted from what it said. The format is
/// described in themes/README.md.
namespace giraffa::config {

struct Rgba {
  std::uint8_t r = 0, g = 0, b = 0, a = 255;
  bool operator==(const Rgba &) const = default;
};

/// "#RGB", "#RRGGBB" or "#RRGGBBAA".
[[nodiscard]] std::optional<Rgba> parse_color(std::string_view text);
[[nodiscard]] std::string to_hex(Rgba c); ///< alpha only if there is some
[[nodiscard]] Rgba mix(Rgba a, Rgba b, float part_of_b);
/// Perceived lightness, 0..1; a theme is dark when its surface is below 0.5.
[[nodiscard]] float lightness(Rgba c);
/// WCAG contrast, 1..21. Text needs 4.5, large text and marks 3.
[[nodiscard]] float contrast(Rgba a, Rgba b);
/// Near-black or near-white, whichever is read better on `ground`.
[[nodiscard]] Rgba ink_on(Rgba ground);
/// `ink`, moved towards black or white only as far as `ground` asks.
[[nodiscard]] Rgba readable(Rgba ink, Rgba ground, float ratio = 4.5f);
/// The same lightness and strength in another hue, `degrees` further.
[[nodiscard]] Rgba turn_hue(Rgba c, float degrees);

/// A colour as a theme writes it: "#1E232C", "@name", "mix(@a, #fff, 20%)",
/// "lighten(@a, 8%)", "darken(@a, 8%)", "alpha(@a, 50%)", "hue(@a, 40)",
/// "on(@a)" (ink for that ground), "readable(@a, @ground)".
/// `named` gives the text behind "@name".
[[nodiscard]] std::optional<Rgba>
eval_color(std::string_view expression,
           const std::function<std::optional<std::string>(std::string_view)> &named);

enum class ThemeOrigin : std::uint8_t {
  System,  ///< came with the desktop
  User,    ///< the user's own folder
  Package, ///< installed: colours and sizes only, never a style sheet
};

struct ThemeInfo {
  std::string id;
  std::string title;
  ThemeOrigin origin = ThemeOrigin::System;
  bool dark = true;
  std::string pair; ///< the same theme in the other scheme, if there is one
  std::string shell, surface, ink, accent; ///< for its picture
};

/// The themes of several folders: `<root>/<id>/theme.conf`.
class ThemeLibrary {
public:
  struct Root {
    std::string dir;
    ThemeOrigin origin = ThemeOrigin::System;
  };
  /// Of two themes with one id the earlier root's counts. The first root holds
  /// `base/`, the style sheet everything shares.
  explicit ThemeLibrary(std::vector<Root> roots = {});
  /// What a session looks through: its own themes, `<state>/themes` of the
  /// user, and the installed ones in /apps/.themes.
  [[nodiscard]] static ThemeLibrary of_session(std::string themes_dir, const std::string &state_dir);

  /// By title.
  [[nodiscard]] std::vector<ThemeInfo> list() const;
  /// `night`: what the clock says, for `look.scheme = "auto"`.
  [[nodiscard]] bool load(std::string_view id, const ThemeLook &look, ThemePack &out,
                          bool night = false) const;
  /// `id`, or its partner in the scheme the user wants.
  [[nodiscard]] std::string choose(std::string_view id, const ThemeLook &look, bool night) const;

  /// The theme with everything it inherits, before any counting.
  [[nodiscard]] std::optional<ConfigDocument> document(std::string_view id) const;

private:
  [[nodiscard]] std::optional<Root> root_of(std::string_view id) const;

  std::vector<Root> m_Roots;
};

/// Tokens of a whole document (see ThemeLibrary::document), nothing missing.
/// False: not a theme.
[[nodiscard]] bool resolve_theme(const ConfigDocument &doc, const ThemeLook &look, ThemeTokens &out);

} // namespace giraffa::config
