#include <giraffa/raster/window_theme.hxx>

#include <giraffa/raster/shell_surface.hxx> // parse_hex_color

#include <algorithm>
#include <cstdio>
#include <sstream>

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
  const Color shell = parse_hex_color(tk.shell_bg, {0x13, 0x16, 0x1B, 255});
  const Color canvas = parse_hex_color(tk.canvas_bg, {0x19, 0x1D, 0x24, 255});
  const Color card_raw = parse_hex_color(tk.card_bg, {0x20, 0x25, 0x2E, 255});
  const Color low_raw =
      parse_hex_color(tk.surface_low_bg, {0x16, 0x1A, 0x20, 255});
  const Color fg = parse_hex_color(tk.fg, {0xEC, 0xEF, 0xF4, 255});
  const Color muted = parse_hex_color(tk.muted_fg, {0x8E, 0x99, 0xAB, 255});
  const Color border_raw = parse_hex_color(tk.border, {0x2E, 0x35, 0x42, 255});
  const Color accent = parse_hex_color(tk.accent, {0x77, 0x98, 0xBD, 255});

  const config::AppHeaderColors &ac =
      override_col != nullptr ? *override_col : tk.colors_for_app(app_id);
  const Color win_primary =
      parse_hex_color(ac.primary_bg, {0xEA, 0xD3, 0x9C, 255});
  const Color win_primary_fg =
      ac.primary_fg.empty() ? contrast_fg(win_primary)
                            : parse_hex_color(ac.primary_fg, contrast_fg(win_primary));
  const Color win_secondary =
      parse_hex_color(ac.secondary_bg, accent);
  const Color win_secondary_fg =
      ac.secondary_fg.empty()
          ? contrast_fg(win_secondary)
          : parse_hex_color(ac.secondary_fg, contrast_fg(win_secondary));

  const bool is_dark = (luma(card_raw) < 0.5f);

  // Guarantee 3 distinct surface steps (low -> surface -> elevated) on BOTH dark and light themes.
  Color surface_low = low_raw;
  Color surface = card_raw;
  Color elevated = card_raw;
  if (is_dark) {
    elevated = blend_color(card_raw, Color{255, 255, 255, 255}, 0.055f);
  } else {
    if (luma(card_raw) > 0.96f) {
      surface = blend_color(card_raw, shell, 0.28f);
      elevated = Color{255, 255, 255, 255};
    } else {
      elevated = blend_color(card_raw, Color{255, 255, 255, 255}, 0.72f);
    }
    if (luma(surface_low) >= luma(surface) - 0.01f) {
      surface_low = blend_color(surface, Color{0, 0, 0, 255}, 0.045f);
    }
  }

  const Color surface_hover =
      is_dark ? blend_color(surface, Color{255, 255, 255, 255}, 0.07f)
              : blend_color(surface, Color{0, 0, 0, 255}, 0.045f);
  const Color surface_active =
      is_dark ? blend_color(surface, Color{255, 255, 255, 255}, 0.12f)
              : blend_color(surface, Color{0, 0, 0, 255}, 0.085f);

  const Color border = is_dark ? blend_color(border_raw, surface, 0.22f)
                               : border_raw;
  const Color border_strong =
      is_dark ? blend_color(border_raw, fg, 0.18f)
              : blend_color(border_raw, Color{0, 0, 0, 255}, 0.16f);

  const Color win_tint =
      blend_color(surface, win_primary, is_dark ? 0.07f : 0.10f);
  // Readable accent ink on `surface` (never pale yellow on white!).
  const Color win_accent_text =
      is_dark ? (luma(win_primary) > 0.48f ? win_primary
                                           : blend_color(win_primary, fg, 0.35f))
              : (luma(win_secondary) < 0.46f
                     ? win_secondary
                     : blend_color(win_secondary, Color{0, 0, 0, 255}, 0.32f));

  const Color ok_bg = is_dark ? Color{0x3E, 0x9B, 0x6B, 255}
                              : Color{0x2F, 0x85, 0x5A, 255};
  const Color warn_bg = is_dark ? Color{0xD1, 0x9A, 0x45, 255}
                                : Color{0xB7, 0x79, 0x1F, 255};
  const Color danger_bg = is_dark ? Color{0xC9, 0x5D, 0x63, 255}
                                  : Color{0xC5, 0x3D, 0x43, 255};

  const Color ok_text = is_dark ? Color{0x7D, 0xC9, 0x9E, 255}
                                : Color{0x22, 0x6B, 0x46, 255};
  const Color warn_text = is_dark ? Color{0xE8, 0xC0, 0x78, 255}
                                  : Color{0x8A, 0x58, 0x12, 255};
  const Color danger_text = is_dark ? Color{0xE5, 0x8B, 0x90, 255}
                                    : Color{0x9E, 0x2A, 0x30, 255};

  // Glass: the window's sheet is painted below the document, which only lays
  // faint layers of its ink on it.
  const bool glass = !tk.glass_shell.empty();
  auto layer = [&](Color solid, Color ink, float a) {
    return glass ? to_rgba(ink, a) : to_hex(solid);
  };

  const int r_win = static_cast<int>(tk.window_radius);
  const int r_card = std::max(2, r_win - 1);
  const int r_ctrl = std::max(2, r_win - 2);
  const int r_badge = std::max(2, r_win - 3);

  std::ostringstream app_tok;
  app_tok << ":root {\n"
          << "  --giraffa-shell: " << to_hex(shell) << ";\n"
          << "  --giraffa-bg: " << to_hex(canvas) << ";\n"
          << "  --giraffa-surface-low: " << layer(surface_low, fg, 0.04f) << ";\n"
          << "  --giraffa-surface: " << layer(surface, fg, 0.0f) << ";\n"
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
          << "  --giraffa-win-accent-text: " << to_hex(win_accent_text) << ";\n"
          << "  --giraffa-ok-bg: " << to_hex(ok_bg) << ";\n"
          << "  --giraffa-ok-fg: " << to_hex(contrast_fg(ok_bg)) << ";\n"
          << "  --giraffa-ok-subtle: " << to_rgba(ok_bg, is_dark ? 0.16f : 0.12f) << ";\n"
          << "  --giraffa-ok-text: " << to_hex(ok_text) << ";\n"
          << "  --giraffa-warn-bg: " << to_hex(warn_bg) << ";\n"
          << "  --giraffa-warn-fg: " << to_hex(contrast_fg(warn_bg)) << ";\n"
          << "  --giraffa-warn-text: " << to_hex(warn_text) << ";\n"
          << "  --giraffa-danger-bg: " << to_hex(danger_bg) << ";\n"
          << "  --giraffa-danger-fg: " << to_hex(contrast_fg(danger_bg)) << ";\n"
          << "  --giraffa-danger-subtle: " << to_rgba(danger_bg, is_dark ? 0.16f : 0.11f) << ";\n"
          << "  --giraffa-danger-text: " << to_hex(danger_text) << ";\n"
          << "  --giraffa-radius: " << r_win << "px;\n"
          << "  --giraffa-radius-window: " << r_win << "px;\n"
          << "  --giraffa-radius-card: " << r_card << "px;\n"
          << "  --giraffa-radius-control: " << r_ctrl << "px;\n"
          << "  --giraffa-radius-badge: " << r_badge << "px;\n"
          << "  --giraffa-radius-pill: 999px;\n"
          << "  --giraffa-space-1: 4px;\n"
          << "  --giraffa-space-2: 8px;\n"
          << "  --giraffa-space-3: 12px;\n"
          << "  --giraffa-space-4: 16px;\n"
          << "  --giraffa-font-sans: Roboto, sans-serif;\n"
          << "  --giraffa-font-mono: monospace, Roboto, sans-serif;\n"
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
  t.tokens.default_header_height = 30;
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
