// The theme engine: colours counted from colours, inheritance, the user's
// wishes, and that every theme that ships can be read.

#include <giraffa/config/theme_engine.hxx>
#include <giraffa/raster/window_theme.hxx>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>

using namespace giraffa;
using config::Rgba;

namespace {

int g_failures = 0;
#define CHECK(x)                                                                                    \
  do {                                                                                              \
    if (!(x)) {                                                                                     \
      std::cerr << "[FAIL] line " << __LINE__ << ": " #x "\n";                                      \
      ++g_failures;                                                                                 \
    }                                                                                               \
  } while (false)

const std::string kThemes = std::string(GIRAFFA_PROJECT_ROOT) + "/themes";

void test_colors() {
  std::cout << "Colours and expressions...\n";
  CHECK(config::parse_color("#abc") == (Rgba{0xAA, 0xBB, 0xCC, 255}));
  CHECK(config::parse_color("#01020304") == (Rgba{1, 2, 3, 4}));
  for (const char *bad : {"", "#", "#12", "#12345", "red", "#GGGGGG", "#1234567"}) CHECK(!config::parse_color(bad));
  CHECK(config::to_hex({1, 0xAB, 3, 255}) == "#01AB03" && config::to_hex({1, 2, 3, 4}) == "#01020304");

  const auto named = [](std::string_view n) -> std::optional<std::string> {
    if (n == "metal") return "#202020";
    if (n == "light") return "lighten(@metal, 50%)";
    if (n == "loop") return "darken(@loop, 1%)";
    return std::nullopt;
  };
  const auto eval = [&](std::string_view s) {
    const auto c = config::eval_color(s, named);
    return c ? config::to_hex(*c) : std::string("-");
  };
  CHECK(eval("@metal") == "#202020" && eval(" mix( #000000 , #ffffff , 50% ) ") == "#808080");
  CHECK(eval("mix(@metal, darken(#FFFFFF, 100%), 0.5)") == "#101010");
  CHECK(eval("@light") == "#909090" && eval("alpha(@metal, 50%)") == "#20202080");
  CHECK(eval("hue(#FF0000, 120)") == "#00FF00" && eval("hue(#00FF00, -120)") == "#FF0000" && eval("hue(#777, 90)") == "#777777");
  CHECK(eval("on(#FFFFFF)") == "#16181C" && eval("on(#000)") == "#F6F8FA");
  CHECK(eval("readable(#777777, #707070)") != "#777777");
  for (const char *bad : {"@none", "@loop", "mix(#000, #fff)", "mix(#000, #fff, x)", "darken(#000", "darken #000, 1%)",
                          "f(#000, 1)", "on()", "mix(#000,,1)", "darken(#000, 1%))", "on(#000)#", "url(x)"}) {
    CHECK(eval(bad) == "-");
  }
  // Readable means readable, from any ink on any ground.
  for (int r = 0; r < 256; r += 51) {
    for (int g = 0; g < 256; g += 51) {
      const Rgba ground{static_cast<std::uint8_t>(r), static_cast<std::uint8_t>(g), 0x60, 255};
      CHECK(config::contrast(config::readable({0x80, 0x40, 0xA0, 255}, ground), ground) >= 4.5f);
      CHECK(config::contrast(config::ink_on(ground), ground) >= 3.0f);
    }
  }
}

/// Whether what the tokens say can be read.
void check_readable(const config::ThemeTokens &t) {
  const auto at = [](const std::string &hex) { return config::parse_color(hex).value_or(Rgba{}); };
  for (const auto *hex : {&t.shell_bg, &t.canvas_bg, &t.card_bg, &t.surface_low_bg, &t.fg, &t.muted_fg, &t.border,
                          &t.accent, &t.surface, &t.surface_sunk, &t.surface_elevated, &t.surface_hover,
                          &t.surface_active, &t.line, &t.line_strong, &t.ok, &t.ok_text, &t.warn, &t.warn_text,
                          &t.danger, &t.danger_text, &t.info, &t.info_text, &t.btn_close_bg, &t.btn_close_fg,
                          &t.btn_minimize_bg, &t.btn_minimize_fg, &t.btn_maximize_bg, &t.btn_maximize_fg}) {
    if (!config::parse_color(*hex)) {
      std::cerr << t.name << ": a colour is missing\n";
      ++g_failures;
    }
  }
  const auto need = [&](const std::string &ink, const std::string &ground, float ratio, const char *what) {
    const float have = config::contrast(at(ink), at(ground));
    if (have < ratio) {
      std::cerr << "[FAIL] " << t.name << ": " << what << " " << ink << " on " << ground << " = " << have << "\n";
      ++g_failures;
    }
  };
  for (const auto *ground : {&t.surface, &t.surface_sunk, &t.surface_elevated, &t.surface_hover}) {
    need(t.fg, *ground, 7.0f, "text");
    need(t.muted_fg, *ground, 4.0f, "quiet text");
  }
  for (const auto *ink : {&t.ok_text, &t.warn_text, &t.danger_text, &t.info_text}) need(*ink, t.surface, 4.3f, "state");
  for (const auto &c : t.role_palette) need(c.primary_fg, c.primary_bg, 4.0f, "role");
  for (const auto &[id, c] : t.app_colors) {
    need(c.primary_fg, c.primary_bg, 4.0f, id.c_str());
    need(c.secondary_fg, c.secondary_bg, 3.0f, id.c_str());
  }
  CHECK(!t.role_palette.empty() && !t.default_app_colors.primary_bg.empty() && !t.default_app_colors.slash_bg.empty());
  CHECK(t.dark == (config::lightness(at(t.surface)) < 0.5f));
}

void test_shipped_themes() {
  std::cout << "Every theme that ships, under every wish...\n";
  const config::ThemeLibrary library({{kThemes, config::ThemeOrigin::System}});
  const auto all = library.list();
  CHECK(all.size() >= 9);
  CHECK(std::is_sorted(all.begin(), all.end(), [](const auto &a, const auto &b) { return a.title < b.title; }));
  std::vector<config::ThemeLook> looks(1);
  for (const char *accent : {"#3D7BE0", "#C9942B", "#000000", "#FFFFFF"}) {
    config::ThemeLook look;
    look.accent = accent;
    look.corners = "round";
    looks.push_back(look);
  }
  looks[2].transparency = false;
  looks[3].text_size = 18;
  looks[3].density = "roomy";
  for (const auto &info : all) {
    CHECK(info.title != info.id && !info.surface.empty() && !info.accent.empty());
    if (!info.pair.empty()) {
      const auto pair = std::find_if(all.begin(), all.end(), [&](const auto &t) { return t.id == info.pair; });
      CHECK(pair != all.end() && pair->dark != info.dark);
    }
    for (const auto &look : looks) {
      config::ThemePack pack;
      CHECK(library.load(info.id, look, pack));
      CHECK(pack.valid() && !pack.kit_css.empty() && pack.tokens.name == info.id);
      check_readable(pack.tokens);
      const std::string css = raster::WindowTheme::from_theme_pack(pack).app_tokens_css_for("x");
      CHECK(css.find("--giraffa-page: ") != std::string::npos && css.find(": ;") == std::string::npos);
    }
  }
}

void write(const std::filesystem::path &path, std::string_view text) {
  std::filesystem::create_directories(path.parent_path());
  std::ofstream(path) << text;
}

void test_library() {
  std::cout << "Inheritance, folders, partners...\n";
  const auto dir = std::filesystem::temp_directory_path() / ("giraffa-themes-" + std::to_string(std::random_device{}()));
  const auto sys = dir / "sys", own = dir / "own", pkg = dir / "pkg";
  write(sys / "base/kit.css", "/* shared */");
  write(sys / "day/theme.conf", "[theme]\ntitle = \"Day\"\npair = \"night\"\n[style]\nheader = \"flow\"\n"
                                "[metrics]\nwindow_radius = 12\n[colors]\ncard_bg = \"#F0F0F0\"\naccent = \"#205080\"\n"
                                "[app.one]\nprimary_bg = \"#112233\"\n[app.two]\nprimary_bg = \"#445566\"\n");
  write(sys / "night/theme.conf", "[theme]\ntitle = \"Night\"\ninherits = \"day\"\npair = \"day\"\n"
                                  "[palette]\nink = \"#101418\"\n[colors]\ncard_bg = \"@ink\"\n"
                                  "[app.one]\nprimary_bg = \"@accent\"\n");
  write(sys / "a/theme.conf", "[theme]\ninherits = \"b\"\n[colors]\naccent = \"#111\"\n");
  write(sys / "b/theme.conf", "[theme]\ninherits = \"a\"\n[colors]\naccent = \"#222\"\n");
  write(sys / "orphan/theme.conf", "[theme]\ninherits = \"gone\"\n[colors]\naccent = \"#222\"\n");
  write(sys / "nothing/theme.conf", "[theme]\ntitle = \"Nothing\"\n");
  write(own / "day/theme.conf", "[theme]\ntitle = \"Not this one\"\n[colors]\naccent = \"#F00\"\n");
  write(own / "mine/theme.conf", "[theme]\ntitle = \"Mine\"\ninherits = \"night\"\n[colors]\naccent = \"#CC8800\"\n");
  write(own / "mine/kit.css", "/* mine */");
  write(pkg / "store/theme.conf", "[theme]\ntitle = \"Store\"\ninherits = \"day\"\n[type]\nfont = \"Evil; } body { x\"\n"
                                  "[colors]\naccent = \"#CC8800\"\n");
  write(pkg / "store/kit.css", "/* smuggled */");

  const config::ThemeLibrary library({{sys.string(), config::ThemeOrigin::System},
                                      {own.string(), config::ThemeOrigin::User},
                                      {pkg.string(), config::ThemeOrigin::Package},
                                      {(dir / "none").string(), config::ThemeOrigin::User}});
  std::string titles;
  for (const auto &t : library.list()) titles += t.title + " ";
  CHECK(titles == "Day Mine Night Store ");

  config::ThemePack p;
  CHECK(library.load("night", {}, p));
  CHECK(p.tokens.dark && p.tokens.card_bg == "#101418" && p.tokens.window_radius == 12 && p.tokens.header_style == "flow");
  CHECK(p.tokens.title == "Night" && p.kit_css == "/* shared */");
  // Its set of app colours took the place of the inherited one.
  CHECK(p.tokens.app_colors.size() == 1 && p.tokens.app_colors["one"].primary_bg == "#205080");
  CHECK(library.load("mine", {}, p) && p.kit_css == "/* mine */" && p.tokens.dark && p.tokens.accent == "#CC8800");
  // An installed theme brings colours and nothing else.
  CHECK(library.load("store", {}, p) && p.kit_css == "/* shared */" && p.tokens.font_sans == "Roboto, sans-serif");
  p.tokens.name = "as it was";
  for (const char *bad : {"a", "orphan", "nothing", "none", "base", "", "..", "../sys/day", "/tmp"}) {
    CHECK(!library.load(bad, {}, p));
  }
  CHECK(p.tokens.name == "as it was");

  config::ThemeLook look;
  look.scheme = "dark";
  CHECK(library.choose("day", look, false) == "night" && library.choose("night", look, false) == "night");
  look.scheme = "auto";
  CHECK(library.choose("day", look, false) == "day" && library.choose("day", look, true) == "night");
  CHECK(library.choose("night", look, false) == "day" && library.choose("mine", look, false) == "mine");
  CHECK(library.choose("gone", look, true) == "gone");

  look = {};
  look.accent = "#00AA55";
  look.corners = "square";
  look.header = "bar";
  look.text_size = 16;
  look.density = "compact";
  CHECK(library.load("night", look, p));
  CHECK(p.tokens.accent == "#00AA55" && p.tokens.window_radius == 0 && p.tokens.header_style == "bar");
  CHECK(p.tokens.text_size == 16 && p.tokens.density == 75);
  CHECK(p.tokens.app_colors["one"].primary_bg == "#00AA55"); // it was the theme's accent
  CHECK(library.load("day", look, p) && p.tokens.app_colors["one"].primary_bg == "#112233"); // this one is its own
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

void test_wishes() {
  std::cout << "What is kept in the settings...\n";
  config::ConfigDocument doc;
  (void)doc.parse("[appearance]\naccent = \"red\"\nscheme = \"purple\"\ndark_from = 99\nlight_from = -3\n"
                  "text_size = 200\ndensity = \"x\"\ntransparency = false\n");
  const auto look = config::ThemeLook::from_document(doc);
  CHECK(look.accent.empty() && look.scheme == "theme" && look.dark_from == 23 && look.light_from == 0);
  CHECK(look.text_size == 18 && look.density == "theme" && !look.transparency);
  config::ConfigDocument saved;
  look.to_document(saved);
  CHECK(config::ThemeLook::from_document(saved) == look);

  config::ThemeLook clock;
  CHECK(clock.night(23) && clock.night(3) && clock.night(20) && !clock.night(7) && !clock.night(12));
  clock.dark_from = 1;
  clock.light_from = 5;
  CHECK(clock.night(1) && clock.night(4) && !clock.night(5) && !clock.night(23) && !clock.night(0));
}

} // namespace

int main() {
  test_colors();
  test_shipped_themes();
  test_library();
  test_wishes();
  if (g_failures != 0) return 1;
  std::cout << "[theme_engine_test] All checks passed!\n";
  return 0;
}
