#include <giraffa/raster/window_theme.hxx>

#include <giraffa/raster/shell_surface.hxx> // parse_hex_color

#include <algorithm>
#include <cstdio>
#include <sstream>
#include <utility>

namespace giraffa::raster {

namespace {

Color blend_color(Color a, Color b, float t) {
  auto m = [t](std::uint8_t x, std::uint8_t y) {
    return static_cast<std::uint8_t>(std::clamp(x + (y - x) * t, 0.0f, 255.0f));
  };
  return Color{m(a.r, b.r), m(a.g, b.g), m(a.b, b.b), 255};
}

float luma(Color c) noexcept {
  return (0.299f * c.r + 0.587f * c.g + 0.114f * c.b) / 255.0f;
}

Color contrast_fg(Color bg) noexcept {
  return luma(bg) > 0.56f ? Color{0x16, 0x18, 0x1C, 255}
                          : Color{0xF6, 0xF8, 0xFA, 255};
}

std::string to_hex(Color c) {
  char buf[16];
  std::snprintf(buf, sizeof(buf), "#%02X%02X%02X", c.r, c.g, c.b);
  return std::string(buf);
}

std::string to_rgba(Color c, float a) {
  char buf[48];
  std::snprintf(buf, sizeof(buf), "rgba(%u,%u,%u,%.3f)",
                static_cast<unsigned>(c.r), static_cast<unsigned>(c.g),
                static_cast<unsigned>(c.b),
                static_cast<double>(std::clamp(a, 0.0f, 1.0f)));
  return std::string(buf);
}

std::string build_app_tokens_css(const config::ThemeTokens &tk,
                                 std::string_view app_id,
                                 const config::AppHeaderColors *override_col,
                                 std::string_view kit_css) {
  // The engine left nothing out; the fallbacks are for a theme made by hand.
  const auto color = [](const std::string &hex, const std::string &other) {
    return parse_hex_color(hex.empty() ? other : hex, {0x20, 0x25, 0x2E, 255});
  };
  const Color shell = color(tk.shell_bg, tk.card_bg);
  const Color canvas = color(tk.canvas_bg, tk.card_bg);
  const Color fg = color(tk.fg, "#ECEFF4");
  const Color muted = color(tk.muted_fg, tk.fg);
  const Color accent = color(tk.accent, "#7798BD");
  const Color surface = color(tk.surface, tk.card_bg);
  const Color surface_low = color(tk.surface_sunk, tk.surface_low_bg);
  const Color elevated = color(tk.surface_elevated, tk.card_bg);
  const Color surface_hover = color(tk.surface_hover, tk.card_bg);
  const Color surface_active = color(tk.surface_active, tk.card_bg);
  const Color border = color(tk.line, tk.border);
  const Color border_strong = color(tk.line_strong, tk.border);
  const bool is_dark = luma(surface) < 0.5f;

  const config::AppHeaderColors &ac =
      override_col != nullptr ? *override_col : tk.colors_for_app(app_id);
  const Color win_primary = color(ac.primary_bg, tk.accent);
  const Color win_primary_fg =
      ac.primary_fg.empty() ? contrast_fg(win_primary)
                            : parse_hex_color(ac.primary_fg, contrast_fg(win_primary));
  const Color win_secondary = color(ac.secondary_bg, tk.accent);
  const Color win_secondary_fg =
      ac.secondary_fg.empty()
          ? contrast_fg(win_secondary)
          : parse_hex_color(ac.secondary_fg, contrast_fg(win_secondary));
  const Color win_tint =
      blend_color(surface, win_primary, is_dark ? 0.07f : 0.10f);
  // Readable accent ink on `surface` (never pale yellow on white!).
  const Color win_accent_text =
      is_dark ? (luma(win_primary) > 0.48f ? win_primary
                                           : blend_color(win_primary, fg, 0.35f))
              : (luma(win_secondary) < 0.46f
                     ? win_secondary
                     : blend_color(win_secondary, Color{0, 0, 0, 255}, 0.32f));

  // Glass: the window's sheet is painted below the document, which only lays
  // faint layers of its ink on it.
  const bool glass = !tk.glass_shell.empty();
  auto layer = [&](Color solid, Color ink, float a) {
    return glass ? to_rgba(ink, a) : to_hex(solid);
  };

  // Under a flowing title bar the page shows the window's own ground, and what
  // stands at its top comes out of it softly.
  const bool flow = tk.header_style == "flow";
  const auto low = [&](float part) {
    return glass ? to_rgba(fg, 0.05f * part) : to_rgba(surface_low, part);
  };
  const std::string side = !flow ? "var(--giraffa-surface-low)"
                                 : "linear-gradient(180deg, " + low(0.0f) + " 0px, " + low(0.55f) + " 48px, " +
                                       low(1.0f) + " 128px)";

  const auto space = [&](unsigned px) { return std::max(1U, px * tk.density / 100U); };
  // A state's three colours: its field, a breath of it, and its ink.
  const auto state = [&](std::ostream &o, const char *name, const std::string &bg_hex,
                         const std::string &text_hex) {
    const Color bg = color(bg_hex, tk.accent);
    o << "  --giraffa-" << name << "-bg: " << to_hex(bg) << ";\n"
      << "  --giraffa-" << name << "-fg: " << to_hex(contrast_fg(bg)) << ";\n"
      << "  --giraffa-" << name << "-subtle: " << to_rgba(bg, is_dark ? 0.16f : 0.12f) << ";\n"
      << "  --giraffa-" << name << "-text: " << to_hex(color(text_hex, tk.fg)) << ";\n";
  };

  std::ostringstream app_tok;
  app_tok << ":root {\n"
          << "  --giraffa-shell: " << to_hex(shell) << ";\n"
          << "  --giraffa-bg: " << to_hex(canvas) << ";\n"
          << "  --giraffa-surface-low: " << layer(surface_low, fg, 0.04f) << ";\n"
          << "  --giraffa-surface: " << layer(surface, fg, 0.0f) << ";\n"
          << "  --giraffa-page: " << (flow ? "transparent" : layer(surface, fg, 0.0f)) << ";\n"
          << "  --giraffa-side: " << side << ";\n"
          << "  --giraffa-side-line: " << (flow ? "transparent" : layer(border, fg, 0.15f)) << ";\n"
          << "  --giraffa-bar-line: " << (flow ? "transparent" : layer(border, fg, 0.15f)) << ";\n"
          << "  --giraffa-surface-elevated: " << layer(elevated, fg, 0.06f) << ";\n"
          << "  --giraffa-surface-hover: " << layer(surface_hover, fg, 0.12f) << ";\n"
          << "  --giraffa-surface-active: " << layer(surface_active, fg, 0.18f) << ";\n"
          << "  --giraffa-border: " << layer(border, fg, 0.15f) << ";\n"
          << "  --giraffa-border-strong: " << layer(border_strong, fg, 0.30f) << ";\n"
          << "  --giraffa-fg: " << to_hex(fg) << ";\n"
          << "  --giraffa-muted: " << to_hex(muted) << ";\n"
          << "  --giraffa-accent: " << to_hex(accent) << ";\n"
          << "  --giraffa-on-accent: " << to_hex(contrast_fg(accent)) << ";\n"
          << "  --giraffa-win-primary: " << to_hex(win_primary) << ";\n"
          << "  --giraffa-on-win-primary: " << to_hex(win_primary_fg) << ";\n"
          << "  --giraffa-win-secondary: " << to_hex(win_secondary) << ";\n"
          << "  --giraffa-on-win-secondary: " << to_hex(win_secondary_fg) << ";\n"
          << "  --giraffa-win-tint: " << layer(win_tint, win_primary, 0.22f) << ";\n"
          << "  --giraffa-win-accent-text: " << to_hex(win_accent_text) << ";\n";
  state(app_tok, "ok", tk.ok, tk.ok_text);
  state(app_tok, "warn", tk.warn, tk.warn_text);
  state(app_tok, "danger", tk.danger, tk.danger_text);
  state(app_tok, "info", tk.info, tk.info_text);
  app_tok << "  --giraffa-radius: " << tk.window_radius << "px;\n"
          << "  --giraffa-radius-window: " << tk.window_radius << "px;\n"
          << "  --giraffa-radius-card: " << tk.card_radius << "px;\n"
          << "  --giraffa-radius-control: " << tk.control_radius << "px;\n"
          << "  --giraffa-radius-badge: " << tk.badge_radius << "px;\n"
          << "  --giraffa-radius-pill: 999px;\n";
  // Distances and sizes of text: the theme's, or the user's own.
  for (const auto &[name, px] : {std::pair{"1", 4U}, {"2", 8U}, {"3", 12U}, {"4", 16U}, {"5", 24U}, {"6", 32U}}) {
    app_tok << "  --giraffa-space-" << name << ": " << space(px) << "px;\n";
  }
  app_tok << "  --giraffa-pad-y: " << space(5) << "px;\n"
          << "  --giraffa-pad-x: " << space(11) << "px;\n"
          << "  --giraffa-row-y: " << space(11) << "px;\n";
  const std::uint32_t text = tk.text_size;
  for (const auto &[name, px] : {std::pair{"tiny", text - 2}, {"small", text - 1}, {"body", text}, {"large", text + 2},
                                 {"title", text * 5 / 3}, {"display", text * 7 / 3}}) {
    app_tok << "  --giraffa-text-" << name << ": " << px << "px;\n";
  }
  app_tok << "  --giraffa-font-sans: " << tk.font_sans << ";\n"
          << "  --giraffa-font-mono: " << tk.font_mono << ";\n"
          << "}\n";
  if (!kit_css.empty()) {
    app_tok << kit_css << "\n";
  } else {
    app_tok << ".obj-stale { opacity: 0.45; text-decoration: line-through; }\n";
  }
  return app_tok.str();
}

} // namespace

std::string WindowTheme::app_tokens_css_for(
    std::string_view app_id,
    const config::AppHeaderColors *color_override) const {
  if (tokens.card_bg.empty() && color_override == nullptr &&
      !app_tokens_css.empty()) {
    return app_tokens_css;
  }
  return build_app_tokens_css(tokens, app_id, color_override, kit_css);
}

WindowTheme WindowTheme::default_theme() {
  WindowTheme t;
  t.titlebar_height = 36;
  t.frame_radius = 6.0f;
  t.client_clip_radius = Radii{0.0f, 0.0f, 5.0f, 5.0f};
  t.tokens.shell_bg = "#13161B";
  t.tokens.canvas_bg = "#191D24";
  t.tokens.surface_low_bg = "#161A20";
  t.tokens.card_bg = "#1F242D";
  t.tokens.fg = "#EEF2F7";
  t.tokens.muted_fg = "#A6B3C6";
  t.tokens.border = "#303846";
  t.tokens.accent = "#EAD39C";
  t.tokens.btn_maximize_bg = "#7DC399";
  t.tokens.btn_maximize_fg = "#132B1D";
  t.tokens.btn_close_bg = "#DC8383";
  t.tokens.btn_close_fg = "#FFF8F8";
  t.tokens.window_radius = 6;
  t.tokens.card_radius = 5;
  t.tokens.control_radius = 4;
  t.tokens.badge_radius = 3;
  t.tokens.default_app_colors = {"#EAD39C", "#241D0E", "#C8B37F", "#7798BD", "#F6F9FC"};
  t.app_tokens_css = build_app_tokens_css(t.tokens, {}, nullptr, {});
  return t;
}

WindowTheme WindowTheme::sidebar_theme() {
  WindowTheme t = default_theme();
  t.layout = ChromeLayoutKind::SideBar;
  t.titlebar_height = 0;
  t.sidebar_width = 120.0f;
  t.client_clip_radius = Radii{0.0f, 5.0f, 5.0f, 0.0f};
  return t;
}

WindowTheme WindowTheme::from_theme_pack(const config::ThemePack &pack,
                                         std::uint32_t header_height_override,
                                         std::string_view app_id) {
  WindowTheme t;
  t.titlebar_height = header_height_override > 0
                          ? header_height_override
                          : pack.tokens.default_header_height;
  const float wr = static_cast<float>(pack.tokens.window_radius);
  const float inner_wr = std::max(0.0f, wr - 1.0f);
  t.client_clip_radius = Radii{0.0f, 0.0f, inner_wr, inner_wr};
  t.frame_radius = wr;
  t.tokens = pack.tokens;
  t.kit_css = pack.kit_css;
  t.app_tokens_css = build_app_tokens_css(pack.tokens, app_id, nullptr, pack.kit_css);
  return t;
}

} // namespace giraffa::raster
