#pragma once

#include <giraffa/config/session_config.hxx>

#include <string>
#include <string_view>

namespace giraffa::config {

/// A theme ready to draw with. ThemeLibrary (theme_engine.hxx) makes it.
struct ThemePack {
  ThemeTokens tokens;
  /// The style sheet of what apps show as HTML: the theme's own `kit.css`, or
  /// the one everything shares, `base/kit.css`.
  std::string kit_css;

  [[nodiscard]] bool valid() const noexcept { return !tokens.shell_bg.empty(); }

  /// One theme of one folder, as it is, without the user's wishes.
  [[nodiscard]] static bool load(std::string_view themes_dir, std::string_view id, ThemePack &out);
};

} // namespace giraffa::config
