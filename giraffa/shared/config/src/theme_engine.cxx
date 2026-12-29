#include <giraffa/config/theme_engine.hxx>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace giraffa::config {

namespace {

constexpr Rgba kWhite{255, 255, 255, 255};
constexpr Rgba kBlack{0, 0, 0, 255};
constexpr int kDepth = 8; // of inheritance and of names behind names

float channel(std::uint8_t v) {
  const float c = static_cast<float>(v) / 255.0f;
  return c <= 0.04045f ? c / 12.92f : std::pow((c + 0.055f) / 1.055f, 2.4f);
}

float luminance(Rgba c) { return 0.2126f * channel(c.r) + 0.7152f * channel(c.g) + 0.0722f * channel(c.b); }

std::string_view trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  return s;
}

/// "20%" or "0.2".
std::optional<float> number(std::string_view s) {
  const std::string text(trim(s));
  char *end = nullptr;
  const float v = std::strtof(text.c_str(), &end);
  if (end == text.c_str()) return std::nullopt;
  if (*end == '%' && end[1] == '\0') return v / 100.0f;
  return *end == '\0' && std::isfinite(v) ? std::optional(v) : std::nullopt;
}

struct Evaluator {
  const std::function<std::optional<std::string>(std::string_view)> &named;

  std::optional<Rgba> eval(std::string_view s, int depth) const {
    s = trim(s);
    if (s.empty() || depth > kDepth) return std::nullopt;
    if (s.front() == '#') return parse_color(s);
    if (s.front() == '@') {
      const auto text = named(s.substr(1));
      return text ? eval(*text, depth + 1) : std::nullopt;
    }
    const auto open = s.find('(');
    if (open == std::string_view::npos || s.back() != ')') return std::nullopt;
    const std::string_view fn = s.substr(0, open);
    std::vector<std::string_view> args;
    int nested = 0;
    std::size_t from = open + 1;
    for (std::size_t i = from; i < s.size(); ++i) {
      if (s[i] == '(') ++nested;
      if ((s[i] == ',' && nested == 0) || i + 1 == s.size()) {
        args.push_back(s.substr(from, i - from));
        from = i + 1;
      }
      if (s[i] == ')') --nested;
    }
    if (nested != -1 || args.empty()) return std::nullopt; // -1: the function's own ")"
    const auto a = eval(args[0], depth + 1);
    if (!a) return std::nullopt;
    if (fn == "on" && args.size() == 1) return ink_on(*a);
    if (fn == "readable" && args.size() == 2) {
      const auto ground = eval(args[1], depth + 1);
      return ground ? std::optional(readable(*a, *ground)) : std::nullopt;
    }
    if (fn == "mix" && args.size() == 3) {
      const auto b = eval(args[1], depth + 1);
      const auto t = number(args[2]);
      return b && t ? std::optional(mix(*a, *b, *t)) : std::nullopt;
    }
    if (args.size() != 2) return std::nullopt;
    const auto t = number(args[1]);
    if (!t) return std::nullopt;
    if (fn == "lighten") return mix(*a, kWhite, *t);
    if (fn == "darken") return mix(*a, kBlack, *t);
    if (fn == "hue") return turn_hue(*a, *t);
    if (fn == "alpha") {
      Rgba c = *a;
      c.a = static_cast<std::uint8_t>(std::lround(std::clamp(*t, 0.0f, 1.0f) * 255.0f));
      return c;
    }
    return std::nullopt;
  }
};

std::string read_text(const std::filesystem::path &path) {
  std::ifstream in(path);
  std::ostringstream out;
  if (in) out << in.rdbuf();
  return out.str();
}

bool valid_id(std::string_view id) {
  return !id.empty() && id.size() <= 64 && id != "base" && id.front() != '.' &&
         std::all_of(id.begin(), id.end(), [](char c) {
           return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
                  c == '_' || c == '.';
         });
}

/// A font's name goes into a style sheet.
std::string font_name(std::string_view s, std::string_view otherwise) {
  const bool good = !s.empty() && s.size() <= 120 && std::all_of(s.begin(), s.end(), [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == ' ' ||
           c == ',';
  });
  return std::string(good ? s : otherwise);
}

bool is_app_section(std::string_view s) { return s.starts_with("app."); }
bool is_role_section(std::string_view s) { return s.starts_with("role."); }

std::uint32_t clamped(const ConfigDocument &doc, std::string_view section, std::string_view key, std::int64_t other,
                      std::int64_t low, std::int64_t high) {
  return static_cast<std::uint32_t>(std::clamp(doc.get_int_or(section, key, other), low, high));
}

std::string one_of(std::string value, std::initializer_list<std::string_view> known, std::string_view otherwise) {
  return std::find(known.begin(), known.end(), value) != known.end() ? value : std::string(otherwise);
}

} // namespace

std::optional<Rgba> parse_color(std::string_view s) {
  if (s.empty() || s.front() != '#') return std::nullopt;
  s.remove_prefix(1);
  std::array<int, 8> d{};
  if (s.size() != 3 && s.size() != 6 && s.size() != 8) return std::nullopt;
  for (std::size_t i = 0; i < s.size(); ++i) {
    const char c = s[i];
    d[i] = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
    if (d[i] < 0) return std::nullopt;
  }
  const auto byte = [&](std::size_t i) { return static_cast<std::uint8_t>(d[i] * 16 + d[i + 1]); };
  if (s.size() == 3) {
    const auto twice = [&](std::size_t i) { return static_cast<std::uint8_t>(d[i] * 17); };
    return Rgba{twice(0), twice(1), twice(2), 255};
  }
  return Rgba{byte(0), byte(2), byte(4), s.size() == 8 ? byte(6) : std::uint8_t{255}};
}

std::string to_hex(Rgba c) {
  char buf[16];
  if (c.a == 255) std::snprintf(buf, sizeof buf, "#%02X%02X%02X", c.r, c.g, c.b);
  else std::snprintf(buf, sizeof buf, "#%02X%02X%02X%02X", c.r, c.g, c.b, c.a);
  return buf;
}

Rgba mix(Rgba a, Rgba b, float t) {
  t = std::clamp(t, 0.0f, 1.0f);
  const auto m = [t](std::uint8_t x, std::uint8_t y) {
    return static_cast<std::uint8_t>(std::lround(static_cast<float>(x) + (static_cast<float>(y) - static_cast<float>(x)) * t));
  };
  return {m(a.r, b.r), m(a.g, b.g), m(a.b, b.b), m(a.a, b.a)};
}

float lightness(Rgba c) {
  return (0.299f * static_cast<float>(c.r) + 0.587f * static_cast<float>(c.g) + 0.114f * static_cast<float>(c.b)) / 255.0f;
}

float contrast(Rgba a, Rgba b) {
  const float x = luminance(a), y = luminance(b);
  return (std::max(x, y) + 0.05f) / (std::min(x, y) + 0.05f);
}

Rgba ink_on(Rgba ground) {
  constexpr Rgba dark{0x16, 0x18, 0x1C, 255}, light{0xF6, 0xF8, 0xFA, 255};
  return contrast(dark, ground) >= contrast(light, ground) ? dark : light;
}

Rgba readable(Rgba ink, Rgba ground, float ratio) {
  const Rgba end = contrast(kWhite, ground) > contrast(kBlack, ground) ? kWhite : kBlack;
  for (int step = 0; step <= 20; ++step) {
    const Rgba c = mix(ink, end, static_cast<float>(step) / 20.0f);
    if (contrast(c, ground) >= ratio) return c;
  }
  return end;
}

Rgba turn_hue(Rgba c, float degrees) {
  const float r = static_cast<float>(c.r) / 255, g = static_cast<float>(c.g) / 255, b = static_cast<float>(c.b) / 255;
  const float high = std::max({r, g, b}), low = std::min({r, g, b}), span = high - low, l = (high + low) / 2;
  if (span < 1e-4f) return c;
  const float s = span / (1 - std::fabs(2 * l - 1));
  float h = high == r ? std::fmod((g - b) / span, 6.0f) : high == g ? (b - r) / span + 2 : (r - g) / span + 4;
  h = std::fmod(h * 60 + degrees, 360.0f);
  if (h < 0) h += 360;
  const float chroma = (1 - std::fabs(2 * l - 1)) * s;
  const float x = chroma * (1 - std::fabs(std::fmod(h / 60, 2.0f) - 1)), m = l - chroma / 2;
  constexpr int kSwap[6][3] = {{0, 1, 2}, {1, 0, 2}, {2, 0, 1}, {2, 1, 0}, {1, 2, 0}, {0, 2, 1}};
  const float parts[3] = {chroma, x, 0};
  const auto &order = kSwap[std::min(5, static_cast<int>(h / 60))];
  Rgba out = c;
  std::uint8_t *to[3] = {&out.r, &out.g, &out.b};
  for (int i = 0; i < 3; ++i) {
    *to[i] = static_cast<std::uint8_t>(std::lround(std::clamp(parts[order[i]] + m, 0.0f, 1.0f) * 255));
  }
  return out;
}

std::optional<Rgba> eval_color(std::string_view expression,
                               const std::function<std::optional<std::string>(std::string_view)> &named) {
  return Evaluator{named}.eval(expression, 0);
}

// ---------------------------------------------------------------------------

ThemeLook ThemeLook::from_document(const ConfigDocument &doc) {
  constexpr std::string_view kIn = "appearance";
  ThemeLook look;
  if (const auto c = parse_color(doc.get_string_or(kIn, "accent", ""))) look.accent = to_hex({c->r, c->g, c->b, 255});
  look.scheme = one_of(doc.get_string_or(kIn, "scheme", "theme"), {"theme", "light", "dark", "auto"}, "theme");
  look.dark_from = clamped(doc, kIn, "dark_from", 20, 0, 23);
  look.light_from = clamped(doc, kIn, "light_from", 7, 0, 23);
  if (const auto size = doc.get_int_or(kIn, "text_size", 0); size > 0) {
    look.text_size = static_cast<std::uint32_t>(std::clamp<std::int64_t>(size, 10, 18));
  }
  look.density = one_of(doc.get_string_or(kIn, "density", "theme"), {"theme", "compact", "normal", "roomy"}, "theme");
  look.corners = one_of(doc.get_string_or(kIn, "corners", "theme"), {"theme", "square", "soft", "round"}, "theme");
  look.header = one_of(doc.get_string_or(kIn, "header", "theme"), {"theme", "flow", "bar"}, "theme");
  look.transparency = doc.get_bool_or(kIn, "transparency", true);
  return look;
}

void ThemeLook::to_document(ConfigDocument &doc) const {
  constexpr std::string_view kIn = "appearance";
  doc.set_string(kIn, "accent", accent);
  doc.set_string(kIn, "scheme", scheme);
  doc.set_int(kIn, "dark_from", dark_from);
  doc.set_int(kIn, "light_from", light_from);
  doc.set_int(kIn, "text_size", text_size);
  doc.set_string(kIn, "density", density);
  doc.set_string(kIn, "corners", corners);
  doc.set_string(kIn, "header", header);
  doc.set_bool(kIn, "transparency", transparency);
}

bool ThemeLook::night(int hour) const noexcept {
  const int from = static_cast<int>(dark_from), to = static_cast<int>(light_from);
  return from <= to ? hour >= from && hour < to : hour >= from || hour < to;
}

// ---------------------------------------------------------------------------

bool resolve_theme(const ConfigDocument &doc, const ThemeLook &look, ThemeTokens &out) {
  const auto named = [&](std::string_view name) -> std::optional<std::string> {
    if (auto v = doc.get_string("palette", name)) return v;
    return doc.get_string("colors", name);
  };
  const auto given = [&](std::string_view section, std::string_view key) -> std::optional<Rgba> {
    const auto text = doc.get_string(section, key);
    return text ? eval_color(*text, named) : std::nullopt;
  };
  const auto solid = [&](std::string_view key, Rgba other) {
    Rgba c = given("colors", key).value_or(other);
    c.a = 255;
    return c;
  };

  // A theme says at least one of its colours, or nothing is a theme.
  if (!doc.has("colors", "accent") && !doc.has("colors", "card_bg") && !doc.has("colors", "shell_bg")) return false;

  const std::string scheme = doc.get_string_or("theme", "scheme", "");
  const auto card_said = given("colors", "card_bg");
  const bool dark = scheme == "dark" || (scheme != "light" && (!card_said || lightness(*card_said) < 0.5f));

  ThemeTokens t;
  t.name = doc.get_string_or("theme", "name", "");
  t.title = doc.get_string_or("theme", "title", t.name);
  t.dark = dark;

  // The accent first: what the theme leaves out is a grey with a breath of it.
  const Rgba theme_accent = solid("accent", dark ? Rgba{0x77, 0x98, 0xBD} : Rgba{0x2F, 0x66, 0x9E});
  const auto wished = parse_color(look.accent);
  const Rgba accent = wished ? *wished : theme_accent;
  const auto grey = [&](Rgba plain, float part) { return mix(plain, theme_accent, part); };

  const Rgba card = solid("card_bg", dark ? grey({0x1E, 0x21, 0x27}, 0.05f) : grey({0xF6, 0xF7, 0xF9}, 0.03f));
  const Rgba shell = solid("shell_bg", dark ? mix(card, kBlack, 0.38f) : mix(card, kWhite, 0.35f));
  const Rgba canvas = solid("canvas_bg", dark ? mix(card, kBlack, 0.20f) : mix(card, theme_accent, 0.18f));
  const Rgba low = solid("surface_low_bg", dark ? mix(card, kBlack, 0.28f) : mix(card, kBlack, 0.035f));
  const Rgba fg = solid("fg", dark ? Rgba{0xEE, 0xF1, 0xF6} : Rgba{0x18, 0x1C, 0x22});
  const Rgba muted = solid("muted_fg", readable(mix(fg, card, 0.38f), card));
  const Rgba border = solid("border", mix(card, fg, dark ? 0.13f : 0.18f));

  t.accent = to_hex(accent);
  t.card_bg = to_hex(card);
  t.shell_bg = to_hex(shell);
  t.canvas_bg = to_hex(canvas);
  t.surface_low_bg = to_hex(low);
  t.fg = to_hex(fg);
  t.muted_fg = to_hex(muted);
  t.border = to_hex(border);

  // The steps above the surface. The three of them stay apart in light themes
  // too, where the surface itself is almost white.
  Rgba surface = card, elevated = card, sunk = low;
  if (dark) {
    elevated = mix(card, kWhite, 0.055f);
  } else {
    if (lightness(card) > 0.96f) {
      surface = mix(card, shell, 0.28f);
      elevated = kWhite;
    } else {
      elevated = mix(card, kWhite, 0.72f);
    }
    if (lightness(sunk) >= lightness(surface) - 0.01f) sunk = mix(surface, kBlack, 0.045f);
  }
  t.surface = to_hex(solid("surface", surface));
  t.surface_sunk = to_hex(solid("surface_sunk", sunk));
  t.surface_elevated = to_hex(solid("surface_elevated", elevated));
  t.surface_hover = to_hex(solid("surface_hover", dark ? mix(surface, kWhite, 0.07f) : mix(surface, kBlack, 0.045f)));
  t.surface_active = to_hex(solid("surface_active", dark ? mix(surface, kWhite, 0.12f) : mix(surface, kBlack, 0.085f)));
  t.line = to_hex(solid("line", dark ? mix(border, surface, 0.22f) : border));
  t.line_strong = to_hex(solid("line_strong", dark ? mix(border, fg, 0.18f) : mix(border, kBlack, 0.16f)));

  const auto state = [&](std::string_view key, Rgba other, Rgba text_other, std::string &bg, std::string &text) {
    const auto said = given("states", key);
    bg = to_hex(said.value_or(other));
    const auto text_said = given("states", std::string(key) + "_text");
    text = to_hex(text_said ? *text_said : said ? readable(*said, card) : text_other);
  };
  if (dark) {
    state("ok", {0x3E, 0x9B, 0x6B}, {0x7D, 0xC9, 0x9E}, t.ok, t.ok_text);
    state("warn", {0xD1, 0x9A, 0x45}, {0xE8, 0xC0, 0x78}, t.warn, t.warn_text);
    state("danger", {0xC9, 0x5D, 0x63}, {0xE5, 0x8B, 0x90}, t.danger, t.danger_text);
    state("info", {0x4F, 0x86, 0xB8}, {0x93, 0xBE, 0xE6}, t.info, t.info_text);
  } else {
    state("ok", {0x2F, 0x85, 0x5A}, {0x22, 0x6B, 0x46}, t.ok, t.ok_text);
    state("warn", {0xB7, 0x79, 0x1F}, {0x8A, 0x58, 0x12}, t.warn, t.warn_text);
    state("danger", {0xC5, 0x3D, 0x43}, {0x9E, 0x2A, 0x30}, t.danger, t.danger_text);
    state("info", {0x2F, 0x6F, 0xA8}, {0x22, 0x57, 0x88}, t.info, t.info_text);
  }

  const auto button = [&](std::string_view key, Rgba other, std::string &bg, std::string &ink) {
    const Rgba c = solid("btn_" + std::string(key) + "_bg", other);
    bg = to_hex(c);
    ink = to_hex(solid("btn_" + std::string(key) + "_fg", ink_on(c)));
  };
  button("close", dark ? Rgba{0xDC, 0x83, 0x83} : Rgba{0xCF, 0x66, 0x66}, t.btn_close_bg, t.btn_close_fg);
  button("minimize", dark ? Rgba{0xE6, 0xC0, 0x72} : Rgba{0xE0, 0xAE, 0x3E}, t.btn_minimize_bg, t.btn_minimize_fg);
  button("maximize", dark ? Rgba{0x7D, 0xC3, 0x99} : Rgba{0x5E, 0xAD, 0x7E}, t.btn_maximize_bg, t.btn_maximize_fg);

  // Colours of the apps. One that is the theme's own follows the user's accent.
  const auto app = [&](std::string_view section, const AppHeaderColors &other) {
    AppHeaderColors c = other;
    const auto primary = given(section, "primary_bg");
    if (primary) {
      c.primary_bg = to_hex(*primary);
      c.primary_fg = to_hex(ink_on(*primary));
      c.slash_bg = to_hex(mix(*primary, kBlack, 0.16f));
    }
    if (const auto v = given(section, "primary_fg")) c.primary_fg = to_hex(*v);
    if (const auto v = given(section, "slash_bg")) c.slash_bg = to_hex(*v);
    if (const auto v = given(section, "secondary_bg")) {
      c.secondary_bg = to_hex(*v);
      c.secondary_fg = to_hex(ink_on(*v));
    }
    if (const auto v = given(section, "secondary_fg")) c.secondary_fg = to_hex(*v);
    return c;
  };
  const auto plain = [&](Rgba c) {
    return AppHeaderColors{to_hex(c), to_hex(ink_on(c)), to_hex(mix(c, kBlack, 0.16f)),
                           to_hex(readable(mix(c, fg, 0.15f), card, 3.0f)), {}};
  };
  AppHeaderColors base = plain(theme_accent);
  base.secondary_fg = to_hex(ink_on(*parse_color(base.secondary_bg)));
  const AppHeaderColors said = app("app.default", base);
  AppHeaderColors mine = said;
  if (wished) {
    mine = plain(accent);
    mine.secondary_fg = to_hex(ink_on(*parse_color(mine.secondary_bg)));
  }
  t.default_app_colors = mine;
  for (const auto &section : doc.sections()) {
    const bool is_app = is_app_section(section) && section != "app.default" && section.size() > 4;
    if (!is_app && !(is_role_section(section) && section.size() > 5)) continue;
    AppHeaderColors c = app(section, said);
    if (wished && c.primary_bg == said.primary_bg) c = mine;
    if (is_app) t.app_colors[section.substr(4)] = c;
    else t.role_palette.push_back(c);
  }
  if (t.role_palette.empty()) {
    // Colours that go together: the accent, turned round the circle.
    for (const float degrees : {0.0f, 45.0f, 100.0f, 160.0f, 215.0f, 290.0f}) {
      AppHeaderColors c = plain(turn_hue(wished ? accent : theme_accent, degrees));
      c.secondary_fg = to_hex(ink_on(*parse_color(c.secondary_bg)));
      t.role_palette.push_back(std::move(c));
    }
  }

  // Shape.
  t.default_header_height = clamped(doc, "metrics", "header_height", 30, 22, 56);
  t.window_radius = clamped(doc, "metrics", "window_radius", 8, 0, 24);
  t.inner_corner_radius = clamped(doc, "metrics", "inner_corner_radius", 24, 0, 48);
  const auto r = static_cast<std::int64_t>(t.window_radius);
  t.card_radius = clamped(doc, "metrics", "card_radius", std::clamp<std::int64_t>(r - 1, 2, 12), 0, 24);
  t.control_radius = clamped(doc, "metrics", "control_radius", std::clamp<std::int64_t>(r - 2, 2, 8), 0, 24);
  t.badge_radius = clamped(doc, "metrics", "badge_radius", std::clamp<std::int64_t>(r - 3, 2, 6), 0, 24);
  if (look.corners != "theme") {
    const bool round = look.corners == "round", soft = look.corners == "soft";
    t.window_radius = round ? 14 : soft ? 8 : 0;
    t.card_radius = round ? 12 : soft ? 7 : 0;
    t.control_radius = round ? 8 : soft ? 5 : 0;
    t.badge_radius = round ? 6 : soft ? 4 : 0;
    if (!round && !soft) t.inner_corner_radius = 0;
  }

  t.buttons_style = one_of(doc.get_string_or("style", "buttons_style", "flat"), {"flat", "aqua", "dots"}, "flat");
  t.glossy_chrome = doc.get_bool_or("style", "glossy_chrome", false);
  t.header_style = one_of(look.header != "theme" ? look.header : doc.get_string_or("style", "header", "bar"),
                          {"bar", "flow"}, "bar");

  t.text_size = look.text_size != 0 ? look.text_size : clamped(doc, "type", "size", 12, 10, 18);
  t.font_sans = font_name(doc.get_string_or("type", "font", ""), "Roboto, sans-serif");
  t.font_mono = font_name(doc.get_string_or("type", "mono", ""), "monospace, Roboto, sans-serif");
  const std::string density = look.density != "theme" ? look.density : doc.get_string_or("metrics", "density", "normal");
  t.density = density == "compact" ? 75 : density == "roomy" ? 130 : 100;

  t.shadow_blur = clamped(doc, "shadow", "blur", 20, 0, 60);
  t.shadow_drop = clamped(doc, "shadow", "drop", 6, 0, 30);
  t.shadow_strength = clamped(doc, "shadow", "strength", 36, 0, 100);

  if (look.transparency) {
    const auto pane = [&](std::string_view key, std::string_view other) {
      const auto c = given("glass", key);
      return c ? to_hex(*c) : std::string(other);
    };
    t.glass_shell = pane("shell", "");
    t.glass_sheet = pane("sheet", t.glass_shell);
    t.glass_pop = pane("pop", t.glass_sheet);
    for (std::size_t i = 0; i < t.glass_wall.size(); ++i) {
      t.glass_wall[i] = pane("wall" + std::to_string(i + 1), t.canvas_bg);
    }
  }
  out = std::move(t);
  return true;
}

// ---------------------------------------------------------------------------

bool ThemePack::load(std::string_view themes_dir, std::string_view id, ThemePack &out) {
  return ThemeLibrary({{std::string(themes_dir), ThemeOrigin::System}}).load(id, {}, out);
}

ThemeLibrary::ThemeLibrary(std::vector<Root> roots) : m_Roots(std::move(roots)) {}

ThemeLibrary ThemeLibrary::of_session(std::string themes_dir, const std::string &state_dir) {
  return ThemeLibrary({{std::move(themes_dir), ThemeOrigin::System},
                       {state_dir + "/themes", ThemeOrigin::User},
                       {"/apps/.themes", ThemeOrigin::Package}});
}

std::optional<ThemeLibrary::Root> ThemeLibrary::root_of(std::string_view id) const {
  if (!valid_id(id)) return std::nullopt;
  for (const auto &root : m_Roots) {
    std::error_code ec;
    if (std::filesystem::is_regular_file(std::filesystem::path(root.dir) / id / "theme.conf", ec)) return root;
  }
  return std::nullopt;
}

std::optional<ConfigDocument> ThemeLibrary::document(std::string_view id) const {
  std::vector<ConfigDocument> chain; // the theme itself first
  std::vector<std::string> seen;
  std::string at(id);
  while (!at.empty()) {
    const auto root = root_of(at);
    if (!root || chain.size() >= kDepth || std::find(seen.begin(), seen.end(), at) != seen.end()) return std::nullopt;
    ConfigDocument doc;
    if (!doc.load_file((std::filesystem::path(root->dir) / at / "theme.conf").string())) return std::nullopt;
    seen.push_back(at);
    at = doc.get_string_or("theme", "inherits", "");
    chain.push_back(std::move(doc));
  }
  if (chain.empty()) return std::nullopt;
  ConfigDocument whole = std::move(chain.back());
  for (std::size_t i = chain.size() - 1; i-- > 0;) {
    // A theme's own set of app colours takes the place of the inherited one:
    // half of one and half of the other would be nobody's choice.
    const auto sections = chain[i].sections();
    for (const auto kind : {is_app_section, is_role_section}) {
      if (std::none_of(sections.begin(), sections.end(), kind)) continue;
      for (const auto &s : whole.sections()) {
        if (kind(s)) whole.erase(s);
      }
    }
    // What belongs to the ancestor itself.
    whole.set_string("theme", "title", "");
    whole.set_string("theme", "pair", "");
    if (chain[i].has("colors", "card_bg")) whole.set_string("theme", "scheme", "");
    whole.merge_from(chain[i]);
  }
  whole.set_string("theme", "name", id);
  if (whole.get_string_or("theme", "title", "").empty()) whole.set_string("theme", "title", id);
  return whole;
}

std::vector<ThemeInfo> ThemeLibrary::list() const {
  std::vector<ThemeInfo> out;
  for (const auto &root : m_Roots) {
    std::error_code ec;
    std::filesystem::directory_iterator at(root.dir, ec);
    for (; !ec && at != std::filesystem::directory_iterator(); at.increment(ec)) {
      const std::string id = at->path().filename().string();
      if (std::any_of(out.begin(), out.end(), [&](const ThemeInfo &i) { return i.id == id; })) continue;
      const auto found = root_of(id);
      if (!found || found->dir != root.dir) continue;
      const auto doc = document(id);
      ThemeTokens t;
      if (!doc || !resolve_theme(*doc, {}, t)) continue;
      out.push_back({id, t.title, root.origin, t.dark, doc->get_string_or("theme", "pair", ""), t.shell_bg, t.surface,
                     t.fg, t.accent});
    }
  }
  std::sort(out.begin(), out.end(), [](const ThemeInfo &a, const ThemeInfo &b) {
    return a.title != b.title ? a.title < b.title : a.id < b.id;
  });
  return out;
}

std::string ThemeLibrary::choose(std::string_view id, const ThemeLook &look, bool night) const {
  std::string own(id);
  if (look.scheme == "theme") return own;
  const bool want_dark = look.scheme == "dark" || (look.scheme == "auto" && night);
  const auto doc = document(id);
  ThemeTokens t;
  if (!doc || !resolve_theme(*doc, {}, t) || t.dark == want_dark) return own;
  const std::string pair = doc->get_string_or("theme", "pair", "");
  const auto other = pair.empty() ? std::nullopt : document(pair);
  return other && resolve_theme(*other, {}, t) && t.dark == want_dark ? pair : own;
}

bool ThemeLibrary::load(std::string_view id, const ThemeLook &look, ThemePack &out, bool night) const {
  const std::string chosen = choose(id, look, night);
  const auto doc = document(chosen);
  const auto root = root_of(chosen);
  ThemePack pack;
  if (!doc || !root || !resolve_theme(*doc, look, pack.tokens)) return false;
  if (root->origin != ThemeOrigin::Package) {
    pack.kit_css = read_text(std::filesystem::path(root->dir) / chosen / "kit.css");
  }
  if (pack.kit_css.empty() && !m_Roots.empty()) {
    pack.kit_css = read_text(std::filesystem::path(m_Roots.front().dir) / "base" / "kit.css");
  }
  out = std::move(pack);
  return true;
}

} // namespace giraffa::config
