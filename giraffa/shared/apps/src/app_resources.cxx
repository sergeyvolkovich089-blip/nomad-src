#include <giraffa/apps/app_resources.hxx>

#include <algorithm>
#include <cstdlib>
#include <string>

namespace giraffa::apps {

namespace {

constexpr std::string_view kStateNames[] = {"idle", "active", "on_drag",
                                            "drop_hover", "disabled"};

std::string join(std::string_view dir, std::string_view name) {
  std::string out(dir);
  if (!out.empty() && out.back() != '/') {
    out.push_back('/');
  }
  out.append(name);
  return out;
}

std::string_view stem_of(std::string_view fork) {
  const auto dot = fork.rfind('.');
  return dot == std::string_view::npos ? fork : fork.substr(0, dot);
}

/// Freedesktop icon names use dashes: on_drag -> on-drag.
std::string xdg_state_suffix(IconState s) {
  std::string n(icon_state_name(s));
  std::replace(n.begin(), n.end(), '_', '-');
  return n;
}

/// "48x48" -> 48, "48x48@2" -> 96, anything else -> 0.
std::uint32_t parse_size_dir(std::string_view name) {
  const auto x = name.find('x');
  if (x == std::string_view::npos || x == 0) {
    return 0;
  }
  std::uint32_t w = 0;
  for (char c : name.substr(0, x)) {
    if (c < '0' || c > '9') {
      return 0;
    }
    w = w * 10 + static_cast<std::uint32_t>(c - '0');
  }
  std::uint32_t scale = 1;
  if (const auto at = name.find('@'); at != std::string_view::npos) {
    scale = 0;
    for (char c : name.substr(at + 1)) {
      if (c < '0' || c > '9') {
        return 0;
      }
      scale = scale * 10 + static_cast<std::uint32_t>(c - '0');
    }
  }
  return w * std::max<std::uint32_t>(1, scale);
}

std::optional<IconData> read_file(const vfs::IVfsBackend &vfs,
                                  const std::string &path) {
  if (auto bytes = vfs.read_bytes(path); bytes && !bytes->empty()) {
    return IconData{std::move(*bytes), path};
  }
  return std::nullopt;
}

} // namespace

std::string_view icon_state_name(IconState s) noexcept {
  const auto i = static_cast<std::size_t>(s);
  return i < std::size(kStateNames) ? kStateNames[i] : kStateNames[0];
}

std::optional<IconState> icon_state_from_name(std::string_view name) noexcept {
  for (std::size_t i = 0; i < std::size(kStateNames); ++i) {
    if (kStateNames[i] == name) {
      return static_cast<IconState>(i);
    }
  }
  return std::nullopt;
}

// ============================================================================
// ForkAppResources (GiraffaOS)
// ============================================================================

ForkAppResources::ForkAppResources(const vfs::IVfsBackend &vfs,
                                   std::string applications_root)
    : m_Vfs(vfs), m_Root(std::move(applications_root)) {}

std::vector<AppManifest> ForkAppResources::discover() const {
  std::vector<AppManifest> out;
  if (!m_Vfs.supports_forks()) {
    return out;
  }
  // //applications/<AppDir>/<file with a file.mf fork>
  for (const auto &dir : m_Vfs.list_dir(m_Root)) {
    if (dir.kind != vfs::EntryKind::Directory) {
      continue;
    }
    for (const auto &f : m_Vfs.list_dir(dir.full_path)) {
      if (f.kind != vfs::EntryKind::File) {
        continue;
      }
      const auto mf = m_Vfs.read_fork(f.full_path, kManifestFork);
      if (!mf) {
        continue;
      }
      auto m = AppManifest::parse(
          std::string_view(reinterpret_cast<const char *>(mf->data()),
                           mf->size()),
          f.full_path);
      if (m) {
        m->source_path = f.full_path;
        out.push_back(std::move(*m));
      }
    }
  }
  return out;
}

std::optional<IconData> ForkAppResources::icon(const AppManifest &app,
                                               IconState state,
                                               std::uint32_t /*size_px*/) const {
  if (app.source_path.empty()) {
    return std::nullopt;
  }
  const auto forks = m_Vfs.list_forks(app.source_path);
  for (const IconState s : {state, IconState::Idle}) {
    for (const auto &fork : forks) {
      if (fork != kManifestFork && stem_of(fork) == icon_state_name(s)) {
        if (auto bytes = m_Vfs.read_fork(app.source_path, fork);
            bytes && !bytes->empty()) {
          return IconData{std::move(*bytes), app.source_path + "::" + fork};
        }
      }
    }
  }
  return std::nullopt;
}

std::optional<std::vector<std::uint8_t>>
ForkAppResources::resource(const AppManifest &app, std::string_view name) const {
  if (app.source_path.empty() || name == kManifestFork) {
    return std::nullopt;
  }
  return m_Vfs.read_fork(app.source_path, name);
}

// ============================================================================
// XdgAppResources (Linux / freedesktop)
// ============================================================================

XdgAppResources::XdgAppResources(const vfs::IVfsBackend &vfs,
                                 std::vector<std::string> manifest_dirs,
                                 std::vector<std::string> data_dirs)
    : m_Vfs(vfs), m_ManifestDirs(std::move(manifest_dirs)),
      m_DataDirs(std::move(data_dirs)) {}

std::vector<AppManifest> XdgAppResources::discover() const {
  // AppRegistry::load_dir already implements "*.giraffa-app, first id wins";
  // reuse it so the trust order of m_ManifestDirs is preserved.
  AppRegistry tmp;
  for (const auto &dir : m_ManifestDirs) {
    (void)tmp.load_dir(m_Vfs, dir);
  }
  return tmp.all();
}

std::optional<IconData>
XdgAppResources::find_icon_named(std::string_view name,
                                 std::uint32_t size_px) const {
  const std::string base(name);
  for (const auto &data : m_DataDirs) {
    const std::string hicolor = join(data, "icons/hicolor");

    // 1) scalable SVG.
    if (auto ic = read_file(m_Vfs, join(hicolor, "scalable/apps/" + base + ".svg"))) {
      return ic;
    }

    // 2) Raster sizes: smallest >= requested, otherwise the largest.
    std::vector<std::pair<std::uint32_t, std::string>> sizes;
    for (const auto &e : m_Vfs.list_dir(hicolor)) {
      if (e.kind == vfs::EntryKind::Directory) {
        if (const auto px = parse_size_dir(e.name); px > 0) {
          sizes.emplace_back(px, e.full_path);
        }
      }
    }
    std::sort(sizes.begin(), sizes.end());
    std::vector<std::string> order;
    const auto ge = std::find_if(sizes.begin(), sizes.end(), [&](const auto &p) {
      return size_px == 0 ? false : p.first >= size_px;
    });
    for (auto it = ge; it != sizes.end(); ++it) {
      order.push_back(it->second);
    }
    for (auto it = std::make_reverse_iterator(ge); it != sizes.rend(); ++it) {
      order.push_back(it->second);
    }
    for (const auto &dir : order) {
      for (const char *ext : {".png", ".svg"}) {
        if (auto ic = read_file(m_Vfs, join(dir, "apps/" + base + ext))) {
          return ic;
        }
      }
    }

    // 3) Legacy pixmaps.
    for (const char *ext : {".svg", ".png"}) {
      if (auto ic = read_file(m_Vfs, join(data, "pixmaps/" + base + ext))) {
        return ic;
      }
    }
  }
  return std::nullopt;
}

std::optional<IconData> XdgAppResources::icon(const AppManifest &app,
                                              IconState state,
                                              std::uint32_t size_px) const {
  const std::string name = app.icon.empty() ? app.id : app.icon;
  if (name.empty() || name.find('/') != std::string::npos) {
    return std::nullopt;
  }
  if (state != IconState::Idle) {
    if (auto ic = find_icon_named(name + "-" + xdg_state_suffix(state), size_px)) {
      return ic;
    }
  }
  return find_icon_named(name, size_px);
}

std::optional<std::vector<std::uint8_t>>
XdgAppResources::resource(const AppManifest &app, std::string_view name) const {
  // No path traversal out of the app's own data directory.
  if (name.empty() || name.find("..") != std::string_view::npos ||
      name.front() == '/') {
    return std::nullopt;
  }
  for (const auto &data : m_DataDirs) {
    if (auto bytes = m_Vfs.read_bytes(join(join(data, app.id), name))) {
      return bytes;
    }
  }
  return std::nullopt;
}

std::vector<std::string> XdgAppResources::default_data_dirs() {
  std::vector<std::string> dirs;
  if (const char *home = std::getenv("XDG_DATA_HOME"); home && *home) {
    dirs.emplace_back(home);
  } else if (const char *h = std::getenv("HOME"); h && *h) {
    dirs.push_back(std::string(h) + "/.local/share");
  }
  std::string list = "/usr/local/share:/usr/share";
  if (const char *d = std::getenv("XDG_DATA_DIRS"); d && *d) {
    list = d;
  }
  std::size_t start = 0;
  while (start <= list.size()) {
    const auto colon = list.find(':', start);
    const auto item = list.substr(start, colon == std::string::npos
                                             ? std::string::npos
                                             : colon - start);
    if (!item.empty()) {
      dirs.push_back(item);
    }
    if (colon == std::string::npos) {
      break;
    }
    start = colon + 1;
  }
  return dirs;
}

// ============================================================================
// Installed packages
// ============================================================================

PackageAppResources::PackageAppResources(const vfs::IVfsBackend &vfs, std::string root)
    : m_Vfs(vfs), m_Root(std::move(root)) {}

std::vector<AppManifest> PackageAppResources::discover() const {
  std::vector<AppManifest> out;
  if (!m_Vfs.is_directory(m_Root)) {
    return out;
  }
  auto packages = m_Vfs.list_dir(m_Root);
  std::sort(packages.begin(), packages.end(), [](const auto &a, const auto &b) { return a.name < b.name; });
  for (const auto &package : packages) {
    // A dot: the store itself, and what is being put in its place.
    if (package.kind != vfs::EntryKind::Directory || package.name.starts_with('.')) {
      continue;
    }
    const std::string path = join(package.full_path, "desktop.giraffa-app");
    const auto bytes = m_Vfs.read_bytes(path);
    if (!bytes) {
      continue;
    }
    if (auto m = AppManifest::parse({reinterpret_cast<const char *>(bytes->data()), bytes->size()})) {
      m->source_path = path;
      out.push_back(std::move(*m));
    }
  }
  return out;
}

std::string PackageAppResources::folder_of(const AppManifest &app) const {
  const std::string root = join(m_Root, "");
  const auto slash = app.source_path.rfind('/');
  return app.source_path.starts_with(root) && slash >= root.size() ? app.source_path.substr(0, slash)
                                                                    : std::string();
}

std::optional<IconData> PackageAppResources::icon(const AppManifest &app, IconState state, std::uint32_t) const {
  const std::string folder = folder_of(app);
  if (folder.empty()) {
    return std::nullopt;
  }
  for (const std::string &name : {"res/icon-" + xdg_state_suffix(state), std::string("res/icon")}) {
    for (const char *ext : {".svg", ".png"}) {
      if (auto found = read_file(m_Vfs, join(folder, name + ext))) {
        return found;
      }
    }
  }
  return std::nullopt;
}

std::optional<std::vector<std::uint8_t>>
PackageAppResources::resource(const AppManifest &app, std::string_view name) const {
  const std::string folder = folder_of(app);
  if (folder.empty() || name.empty() || name.front() == '/' || name.find("..") != std::string_view::npos) {
    return std::nullopt;
  }
  return m_Vfs.read_bytes(join(folder, "res/" + std::string(name)));
}

std::unique_ptr<IAppResources> create_session_resources(const vfs::IVfsBackend &vfs,
                                                        std::vector<std::string> manifest_dirs,
                                                        std::vector<std::string> data_dirs) {
  /// The package's own picture goes before one of the same name in a theme;
  /// the ids of the system's apps go before the packages'.
  class Session final : public IAppResources {
  public:
    Session(const vfs::IVfsBackend &vfs, std::vector<std::string> manifests, std::vector<std::string> data)
        : m_System(vfs, std::move(manifests), std::move(data)), m_Packages(vfs) {}

    std::vector<AppManifest> discover() const override {
      auto out = m_System.discover();
      for (auto &app : m_Packages.discover()) {
        if (std::none_of(out.begin(), out.end(), [&](const auto &known) { return known.id == app.id; })) {
          out.push_back(std::move(app));
        }
      }
      return out;
    }
    std::optional<IconData> icon(const AppManifest &app, IconState state, std::uint32_t size) const override {
      auto found = m_Packages.icon(app, state, size);
      return found ? std::move(found) : m_System.icon(app, state, size);
    }
    std::optional<std::vector<std::uint8_t>> resource(const AppManifest &app, std::string_view name) const override {
      auto found = m_Packages.resource(app, name);
      return found ? std::move(found) : m_System.resource(app, name);
    }

  private:
    XdgAppResources m_System;
    PackageAppResources m_Packages;
  };
  return std::make_unique<Session>(vfs, std::move(manifest_dirs), std::move(data_dirs));
}

// ============================================================================
// app:// URIs
// ============================================================================

namespace {

struct AppUri {
  std::string_view app_id;
  std::string_view rest; // after "<app_id>/"
  std::uint32_t size_px = 0;
};

std::optional<AppUri> parse_app_uri(std::string_view uri) {
  constexpr std::string_view kScheme = "app://";
  if (!uri.starts_with(kScheme)) {
    return std::nullopt;
  }
  uri.remove_prefix(kScheme.size());

  AppUri out;
  if (const auto q = uri.find('?'); q != std::string_view::npos) {
    const auto query = uri.substr(q + 1);
    if (query.starts_with("size=")) {
      for (char c : query.substr(5)) {
        if (c < '0' || c > '9') {
          break;
        }
        out.size_px = out.size_px * 10 + static_cast<std::uint32_t>(c - '0');
      }
    }
    uri = uri.substr(0, q);
  }

  const auto slash = uri.find('/');
  if (slash == std::string_view::npos) {
    return std::nullopt;
  }
  out.app_id = uri.substr(0, slash);
  out.rest = uri.substr(slash + 1);
  return out;
}

constexpr std::string_view kIconPart = "icon/";

} // namespace

std::optional<std::vector<std::uint8_t>>
resolve_app_uri(std::string_view uri, const AppRegistry &registry,
                const IAppResources &resources) {
  const auto parsed = parse_app_uri(uri);
  const AppManifest *app = parsed ? registry.find(parsed->app_id) : nullptr;
  if (app == nullptr) {
    return std::nullopt;
  }
  const auto rest = parsed->rest;
  if (rest.starts_with(kIconPart)) {
    const auto state = icon_state_from_name(rest.substr(kIconPart.size()));
    if (!state) {
      return std::nullopt;
    }
    if (auto ic = resources.icon(*app, *state, parsed->size_px)) {
      return std::move(ic->bytes);
    }
    return std::nullopt;
  }
  if (rest.starts_with("res/")) {
    return resources.resource(*app, rest.substr(4));
  }
  return std::nullopt;
}

AppIcons::AppIcons(const AppRegistry &registry, const IAppResources &resources) {
  for (const auto &app : registry.all()) {
    for (const IconState state : {IconState::Idle, IconState::Active}) {
      auto largest = resources.icon(app, state, 0);
      if (largest) {
        // One of several raster sizes is chosen when the size is known.
        if (const auto smallest = resources.icon(app, state, 1); !smallest || smallest->source != largest->source) {
          continue;
        }
      }
      m_Icons.emplace(std::pair(app.id, state),
                      largest ? std::optional(std::move(largest->bytes)) : std::nullopt);
    }
  }
}

const std::optional<std::vector<std::uint8_t>> *AppIcons::find(std::string_view uri) const {
  const auto parsed = parse_app_uri(uri);
  if (!parsed || !parsed->rest.starts_with(kIconPart)) {
    return nullptr;
  }
  const auto state = icon_state_from_name(parsed->rest.substr(kIconPart.size()));
  const auto it = state ? m_Icons.find(std::pair(std::string(parsed->app_id), *state)) : m_Icons.end();
  return it == m_Icons.end() ? nullptr : &it->second;
}

} // namespace giraffa::apps
