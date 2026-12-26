#include <giraffa/config/theme_pack.hxx>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace giraffa::config {

namespace {

std::string read_text_file(const std::filesystem::path &path) {
  std::ifstream ifs(path);
  if (!ifs) {
    return {};
  }
  std::ostringstream ss;
  ss << ifs.rdbuf();
  return ss.str();
}

std::string load_with_base_fallback(const std::filesystem::path &theme_dir,
                                    const std::filesystem::path &base_dir,
                                    std::string_view filename) {
  std::string txt = read_text_file(theme_dir / filename);
  if (!txt.empty()) {
    return txt;
  }
  return read_text_file(base_dir / filename);
}

} // namespace

std::string
render_template(std::string_view tmpl,
                const std::unordered_map<std::string, std::string> &vars) {
  std::string out;
  out.reserve(tmpl.size() + 64);
  std::size_t pos = 0;

  while (pos < tmpl.size()) {
    const std::size_t open = tmpl.find("{{", pos);
    if (open == std::string_view::npos) {
      out.append(tmpl.substr(pos));
      break;
    }
    out.append(tmpl.substr(pos, open - pos));
    const std::size_t close = tmpl.find("}}", open + 2);
    if (close == std::string_view::npos) {
      out.append(tmpl.substr(open));
      break;
    }
    const std::string key(tmpl.substr(open + 2, close - (open + 2)));
    if (auto it = vars.find(key); it != vars.end()) {
      out.append(it->second);
    }
    pos = close + 2;
  }

  return out;
}

std::unordered_map<std::string, std::string>
ThemePack::make_template_vars(std::string_view app_id,
                              std::uint32_t header_height_override) const {
  const auto &app = tokens.colors_for_app(app_id);
  const std::uint32_t hdr_h = header_height_override > 0
                                  ? header_height_override
                                  : tokens.default_header_height;

  return {
      {"theme_name", tokens.name},
      {"shell_bg", tokens.shell_bg},
      {"canvas_bg", tokens.canvas_bg},
      {"card_bg", tokens.card_bg},
      {"surface_low_bg", tokens.surface_low_bg},
      {"fg", tokens.fg},
      {"muted_fg", tokens.muted_fg},
      {"border", tokens.border},
      {"accent", tokens.accent},
      {"btn_minimize_bg", tokens.btn_minimize_bg},
      {"btn_minimize_fg", tokens.btn_minimize_fg},
      {"btn_maximize_bg", tokens.btn_maximize_bg},
      {"btn_maximize_fg", tokens.btn_maximize_fg},
      {"btn_close_bg", tokens.btn_close_bg},
      {"btn_close_fg", tokens.btn_close_fg},
      {"inner_corner_radius", std::to_string(tokens.inner_corner_radius)},
      {"header_height", std::to_string(hdr_h)},
      {"app_primary_bg", app.primary_bg},
      {"app_primary_fg", app.primary_fg},
      {"app_slash_bg", app.slash_bg},
      {"app_secondary_bg", app.secondary_bg},
      {"app_secondary_fg", app.secondary_fg},
  };
}

bool ThemePack::load(std::string_view themes_dir, std::string_view theme_name,
                     ThemePack &out) {
  if (theme_name.empty() || theme_name == "." || theme_name == ".." ||
      theme_name.find('/') != std::string_view::npos ||
      theme_name.find('\\') != std::string_view::npos ||
      theme_name.find('\0') != std::string_view::npos) {
    return false;
  }
  const std::filesystem::path root(themes_dir);
  const std::filesystem::path tdir = root / theme_name;
  const std::filesystem::path bdir = root / "base";

  ThemePack pack;
  if (!ThemeTokens::load_file((tdir / "theme.conf").string(), pack.tokens)) {
    return false;
  }
  if (pack.tokens.name.empty()) {
    pack.tokens.name = std::string(theme_name);
  }

  pack.kit_css = load_with_base_fallback(tdir, bdir, "kit.css");
  pack.window_html_template =
      load_with_base_fallback(tdir, bdir, "window.html");
  pack.window_css_template = load_with_base_fallback(tdir, bdir, "window.css");
  pack.session_html_template =
      load_with_base_fallback(tdir, bdir, "session.html");
  pack.session_css_template =
      load_with_base_fallback(tdir, bdir, "session.css");

  if (!pack.valid()) {
    return false;
  }
  out = std::move(pack);
  return true;
}

std::vector<std::string>
ThemePack::list_available_themes(std::string_view themes_dir) {
  std::vector<std::string> names;
  std::error_code ec;
  std::filesystem::directory_iterator pos(std::filesystem::path(themes_dir), ec);
  for (; !ec && pos != std::filesystem::directory_iterator(); pos.increment(ec)) {
    const auto &entry = *pos;
    std::error_code entry_ec;
    if (!entry.is_directory(entry_ec) || entry_ec) {
      continue;
    }
    const std::string dir_name = entry.path().filename().string();
    if (dir_name == "base") {
      continue;
    }
    entry_ec.clear();
    if (std::filesystem::exists(entry.path() / "theme.conf", entry_ec) &&
        !entry_ec) {
      names.push_back(dir_name);
    }
  }
  std::sort(names.begin(), names.end());
  return names;
}

} // namespace giraffa::config
