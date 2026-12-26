#pragma once

#include <giraffa/config/session_config.hxx>

#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace giraffa::config {

/// Replaces `{{key}}` placeholders in `tmpl` using `vars`.
[[nodiscard]] std::string
render_template(std::string_view tmpl,
                const std::unordered_map<std::string, std::string> &vars);

/// Data-driven theme package loaded from `<themes_dir>/<theme_name>/`
/// with automatic HTML/CSS template inheritance from `<themes_dir>/base/`.
struct ThemePack {
  ThemeTokens tokens;
  /// Shared Mode 2 application UI-kit stylesheet (`kit.css`), inherited from
  /// `themes/base/kit.css` unless overridden by the theme directory.
  std::string kit_css;
  /// Optional legacy HTML/CSS templates (no longer required for native chrome/shell).
  std::string window_html_template;
  std::string window_css_template;
  std::string session_html_template;
  std::string session_css_template;

  [[nodiscard]] bool valid() const noexcept {
    return !tokens.shell_bg.empty();
  }

  /// Builds base token variable map for `render_template(...)`.
  [[nodiscard]] std::unordered_map<std::string, std::string>
  make_template_vars(std::string_view app_id = {},
                     std::uint32_t header_height_override = 0) const;

  /// Loads `themes_dir/theme_name/theme.conf` plus HTML/CSS templates
  /// (falling back to `themes_dir/base/` for any template not overridden).
  [[nodiscard]] static bool load(std::string_view themes_dir,
                                 std::string_view theme_name, ThemePack &out);

  /// Discovers all valid theme directories containing `theme.conf` under `themes_dir`.
  [[nodiscard]] static std::vector<std::string>
  list_available_themes(std::string_view themes_dir);
};

} // namespace giraffa::config
