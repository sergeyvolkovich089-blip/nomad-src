#include <giraffa/apps/app_registry.hxx>
#include <giraffa/apps/app_resources.hxx>
#include <giraffa/apps/launcher.hxx>
#include <giraffa/backend/libinput_source.hxx>
#include <giraffa/backend/platform_backend.hxx>
#include <giraffa/backend/snapshot_backend.hxx>
#include <giraffa/config/session_config.hxx>
#include <giraffa/config/settings_registry.hxx>
#include <giraffa/config/theme_engine.hxx>
#include <giraffa/ipc/shared_memory.hxx>
#include <giraffa/ipc/transport.hxx>
#include <giraffa/objects/action_registry.hxx>
#include <giraffa/objects/datatype_registry.hxx>
#include <giraffa/objects/flow_transformer.hxx>
#include <giraffa/objects/library_loader.hxx>
#include <giraffa/protocol/codec.hxx>
#include <giraffa/imaging/decoder.hxx>
#include <giraffa/raster/raster_engine.hxx>
#include <giraffa/raster/shell_surface.hxx>
#include <giraffa/raster/window_theme.hxx>
#include <giraffa/vfs/launch_memory.hxx>
#include <giraffa/vfs/trash_policy.hxx>
#include <giraffa/vfs/vfs_backend.hxx>
#include <giraffa/wm/grouping_policy.hxx>
#include <giraffa/wm/project_snapshot.hxx>
#include <giraffa/wm/session_manager.hxx>
#include <giraffa/wm/wallpaper_backend.hxx>
#include <giraffa/wm/wallpaper_source.hxx>
#include <giraffa/wm/wm_thread.hxx>

#if defined(GIRAFFA_HAS_WAYLAND_VULKAN)
#include <giraffa/backend/wayland_vulkan_backend.hxx>
#endif

#if defined(__nomad__)
#include <giraffa/backend/nomad_backend.hxx>
#endif

#if defined(GIRAFFA_HAS_SESSION_IPC)
#include <giraffa/ipc/session_transport.hxx>
#endif

#if defined(GIRAFFA_HAS_WAYLAND_SERVER)
#include <giraffa/wayland/frontend.hxx>
#include <giraffa/wayland/scene_bridge.hxx>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <ctime>
#include <cstdlib>
#include <filesystem>
#include <random>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#if defined(__nomad__)
extern "C" const GiraffaDatatypeVTable *giraffa_datatype_ppm(void);
#endif

namespace {

using namespace giraffa;

constexpr raster::SurfaceId kDesktopSurfaceId = 9000;

std::filesystem::path resolve_project_path(std::string_view raw_path) {
  if (const char *home = std::getenv("HOME"); home && *home && raw_path.starts_with("~/")) {
    return std::filesystem::path(home) / raw_path.substr(2);
  }
  std::filesystem::path p(raw_path);
  if (p.is_absolute() || std::filesystem::exists(p)) {
    return p;
  }
  return std::filesystem::path(GIRAFFA_PROJECT_ROOT) / p;
}

/// For themes that change with the time of day.
int local_hour() {
  const std::time_t now = std::time(nullptr);
  std::tm tm{};
  return localtime_r(&now, &tm) != nullptr ? tm.tm_hour : 12;
}

std::vector<std::uint8_t> read_file_bytes(const std::filesystem::path &path) {
  std::ifstream ifs(path, std::ios::binary | std::ios::ate);
  if (!ifs) {
    return {};
  }
  const auto sz = ifs.tellg();
  if (sz <= 0) {
    return {};
  }
  std::vector<std::uint8_t> buf(static_cast<std::size_t>(sz));
  ifs.seekg(0, std::ios::beg);
  ifs.read(reinterpret_cast<char *>(buf.data()), sz);
  return buf;
}

struct ClientSession {
  std::uint64_t id = 0;
  std::string client_name;
  std::unique_ptr<ipc::ITransportChannel> channel;
  std::vector<raster::SurfaceId> surfaces;
};

/// What an app may leave unread before the shell gives it up.
constexpr std::size_t kMaxUnread = 48U * 1024U * 1024U;

/// Never waits for the app: one that is busy (shredding a big file, a slow
/// network folder) must not stop the desktop. Pointer moves are left out while
/// it is behind; it hears of the next one when it has caught up.
void send_to_app(ipc::ITransportChannel &channel, ipc::Packet &&packet) {
  constexpr std::size_t kBehind = 64U * 1024U;
  if (channel.queued_bytes() > kBehind) {
    const auto *env = protocol::decode_server_envelope(packet.payload);
    const auto *in = env != nullptr ? env->payload_as_InputEvent() : nullptr;
    if (in != nullptr &&
        in->payload_type() == protocol::RawInputPayload::PointerMove) {
      return;
    }
  }
  (void)channel.send(std::move(packet));
}

/// `name`, or `name 2`, `name 3`... in front of the extension: the first that
/// is still free in `dir`.
std::string free_file_name(const vfs::IVfsBackend &fs,
                           const std::filesystem::path &dir, const std::string &name) {
  const std::filesystem::path p(name);
  std::string out = name;
  for (int n = 2; n < 1000 && fs.exists((dir / out).string()); ++n) {
    out = p.stem().string() + " " + std::to_string(n) + p.extension().string();
  }
  return out;
}

/// Thread-safe mailbox between the session controller and the compositor thread.
/// Holds a weak_ptr so ShellSurfaceContent is always destroyed on the compositor
/// thread before RasterEngine/FontEngine tears down.
struct ShellHandle {
  std::mutex mu;
  std::weak_ptr<raster::ShellSurfaceContent> surface;
  std::shared_ptr<const raster::ShellModel> latest;

  void publish(std::shared_ptr<const raster::ShellModel> m) {
    std::lock_guard lock(mu);
    latest = std::move(m);
    if (auto s = surface.lock()) {
      s->set_model(latest);
    }
  }
  void attach(const std::shared_ptr<raster::ShellSurfaceContent> &s) {
    std::lock_guard lock(mu);
    surface = s;
    if (latest && s) {
      s->set_model(latest);
    }
  }
  void detach() {
    std::lock_guard lock(mu);
    surface.reset();
  }
};

} // namespace

int main(int argc, char **argv) {
  bool headless = false;
  bool use_libinput = false;
  bool use_wayland_server = true;
  int max_frames = -1;
  std::string config_path = "config/session.conf";
  std::string theme_override;
  std::string wallpaper_override;
  std::string socket_path = "/tmp/giraffa-display.sock";
  std::string open_project_path;
  std::string snapshot_path; // draw without a display, keep the last frame

  if (const char *env_cfg = std::getenv("GIRAFFA_CONFIG");
      env_cfg != nullptr && env_cfg[0] != '\0') {
    config_path = env_cfg;
  }
  if (const char *env_sock = std::getenv("GIRAFFA_DISPLAY");
      env_sock != nullptr && env_sock[0] != '\0') {
    socket_path = env_sock;
  }

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--headless") {
      headless = true;
    } else if (arg == "--libinput") {
      use_libinput = true;
    } else if (arg == "--no-wayland-apps") {
      use_wayland_server = false;
    } else if (arg == "--config" && i + 1 < argc) {
      config_path = argv[++i];
    } else if (arg == "--theme" && i + 1 < argc) {
      theme_override = argv[++i];
    } else if (arg == "--wallpaper" && i + 1 < argc) {
      wallpaper_override = argv[++i];
    } else if (arg == "--socket" && i + 1 < argc) {
      socket_path = argv[++i];
    } else if (arg == "--frames" && i + 1 < argc) {
      max_frames = std::atoi(argv[++i]);
    } else if (arg == "--snapshot" && i + 1 < argc) {
      snapshot_path = argv[++i];
    } else if (arg == "--open-project" && i + 1 < argc) {
      open_project_path = argv[++i];
    }
  }

  // 1) Load data-driven SessionConfig & ThemePack
  config::SessionConfig cfg;
  const auto resolved_cfg_path = resolve_project_path(config_path);
  if (!config::SessionConfig::load_file(resolved_cfg_path.string(), cfg)) {
    std::cerr << "[WM] Failed to load session config: " << resolved_cfg_path
              << "\n";
    return 1;
  }
  // Settings saved by the Settings app live in <state>/settings/shell.conf
  // and are layered over session.conf, which is never rewritten.
  const auto state_dir = resolve_project_path(cfg.projects_dir).parent_path();
  const std::string shell_overrides = config::shell_overrides_path(state_dir.string());
  const std::string base_theme = cfg.theme; // fallback if an override's theme is gone
  (void)config::SessionConfig::load_layered(resolved_cfg_path.string(), shell_overrides, cfg);
  if (!theme_override.empty()) {
    cfg.theme = theme_override;
  }
  if (!wallpaper_override.empty()) {
    cfg.wallpaper = wallpaper_override;
  }

  const auto themes_dir = resolve_project_path(cfg.themes_dir);
  const config::ThemeLibrary themes = config::ThemeLibrary::of_session(themes_dir.string(), state_dir.string());
  const bool night = cfg.look.night(local_hour());
  config::ThemePack initial_pack;
  bool theme_ok = themes.load(cfg.theme, cfg.look, initial_pack, night);
  if (!theme_ok && cfg.theme != base_theme && theme_override.empty()) {
    std::cerr << "[WM] Theme \"" << cfg.theme << "\" from Settings not found; using \""
              << base_theme << "\" from " << resolved_cfg_path << "\n";
    cfg.theme = base_theme;
    theme_ok = themes.load(cfg.theme, cfg.look, initial_pack, night);
  }
  if (!theme_ok) {
    std::cerr << "[WM] Failed to load theme \"" << cfg.theme << "\" from "
              << themes_dir << "\n";
    return 1;
  }

  wm::SessionManager session(
      std::move(cfg), std::move(initial_pack), themes,
      backend::LibinputSource::is_compiled_with_libinput());
  (void)session.set_hour(local_hour()); // the theme is already of this hour

  const auto font_path = resolve_project_path(session.config().font_path);
  const auto projects_dir = resolve_project_path(session.config().projects_dir);
  const auto flow_exports_dir = projects_dir.parent_path() / "flow_exports";
  const auto dock_pins_path = projects_dir.parent_path() / "dock_pins.conf";
  const auto panel_state_path = projects_dir.parent_path() / "panel.conf";
  const auto wallpapers_state_path = projects_dir.parent_path() / "wallpapers.conf";
  const auto launch_memory_path = projects_dir.parent_path() / "launch_memory.conf";
  auto host_vfs = vfs::create_local_fs_vfs();
  host_vfs->mkdir_p(projects_dir.string());
  host_vfs->mkdir_p(flow_exports_dir.string());
  if (const auto bytes = host_vfs->read_bytes(panel_state_path.string())) {
    config::ConfigDocument doc;
    if (doc.parse(std::string(bytes->begin(), bytes->end()))) {
      session.restore_rail_collapsed(
          doc.get_bool_or("panel", "collapsed", session.rail_collapsed()));
      session.restore_space_names(doc.get_string_list("spaces", "names"));
    }
  }
  const auto flow_transformers =
      objects::FlowTransformerRegistry::create_default();

  // Load AmigaOS-style `.datatype` plugins via pluggable IDynamicLibraryLoader
  // (POSIX dlopen on Linux; custom kernel OpenLibrary loader on GiraffaOS).
  std::shared_ptr<const objects::IDynamicLibraryLoader> lib_loader =
      objects::create_posix_library_loader();
  objects::DatatypeRegistry datatype_registry(lib_loader);
#if defined(__nomad__)
  // Its programs are static: the datatypes are parts of this one.
  (void)datatype_registry.register_vtable(giraffa_datatype_ppm());
#endif
  {
    const std::filesystem::path dt_dir(GIRAFFA_DEFAULT_DATATYPES_DIR);
    std::error_code ec;
    if (std::filesystem::is_directory(dt_dir, ec)) {
      std::filesystem::directory_iterator pos(dt_dir, ec);
      for (; !ec && pos != std::filesystem::directory_iterator(); pos.increment(ec)) {
        const auto &ent = *pos;
        std::error_code file_ec;
        if (!ent.is_regular_file(file_ec)) continue;
        const auto ext = ent.path().extension().string();
        if (ext != ".datatype" && ext != ".so") continue;
        std::string err;
        if (datatype_registry.load_module(ent.path().string(), &err)) {
          std::cout << "[WM] Loaded datatype plugin: "
                    << ent.path().filename().string() << "\n";
        } else {
          std::cerr << "[WM] Skipped datatype "
                    << ent.path().filename().string() << ": " << err << "\n";
        }
      }
    }
    struct DatatypeImageDecoderAdapter final : imaging::IDecoder {
      objects::LoadedDatatype dt;
      explicit DatatypeImageDecoderAdapter(objects::LoadedDatatype d)
          : dt(std::move(d)) {}
      std::string_view name() const noexcept override { return dt.id; }
      bool sniff(std::span<const std::uint8_t> bytes) const override {
        return dt.vtable && dt.vtable->sniff &&
               dt.vtable->sniff(bytes.data(), bytes.size()) != 0;
      }
      bool decode(std::span<const std::uint8_t> bytes,
                  raster::ImageBitmap &out) const override {
        auto dec = objects::DatatypeRegistry::decode_rgba(dt, bytes);
        if (!dec) return false;
        out.width = dec->width;
        out.height = dec->height;
        out.rgba = std::move(dec->rgba);
        out.generation = 1;
        return true;
      }
    };
    for (const auto &dt : datatype_registry.all()) {
      if (dt.vtable && dt.vtable->decode_rgba != nullptr) {
        imaging::DecoderRegistry::instance().add(
            std::make_shared<DatatypeImageDecoderAdapter>(dt));
      }
    }
  }

  // Trusted application manifests: the only source of commands the session runs.
  const std::filesystem::path apps_dir =
      session.config().apps_dir.empty()
          ? std::filesystem::path(GIRAFFA_DEFAULT_APPS_DIR)
          : resolve_project_path(session.config().apps_dir);
  std::unique_ptr<apps::IAppResources> app_resources;
  if (host_vfs->supports_forks()) {
    app_resources = std::make_unique<apps::ForkAppResources>(*host_vfs,
                                                             "//applications");
  } else {
    auto data_dirs = apps::XdgAppResources::default_data_dirs();
    std::vector<std::string> manifest_dirs{apps_dir.string()};
    for (std::size_t i = 1; i < data_dirs.size(); ++i) {
      manifest_dirs.push_back(data_dirs[i] + "/giraffa/apps");
    }
    if (!data_dirs.empty()) {
      manifest_dirs.push_back(data_dirs.front() + "/giraffa/apps");
    }
    // Bundled repo icons (`share/icons/hicolor/scalable/apps`) as fallback.
    data_dirs.push_back(resolve_project_path("share").string());
    app_resources = apps::create_session_resources(
        *host_vfs, std::move(manifest_dirs), std::move(data_dirs));
  }
  apps::AppRegistry app_registry;
  (void)app_registry.load_from(*app_resources);
  // The WM thread's own copies, for the icons; their state's number goes with them.
  apps::AppRegistry icon_apps = app_registry;
  apps::AppIcons app_icons;
  std::atomic<std::uint64_t> icon_epoch{1};
  // Apps learn where the session keeps state (their settings files) and
  // which config the shell runs with (the Settings app edits both).
  std::vector<std::pair<std::string, std::string>> app_env{
      {"GIRAFFA_STATE_DIR", std::filesystem::absolute(state_dir).string()},
      {"GIRAFFA_CONFIG", std::filesystem::absolute(resolved_cfg_path).string()}};
#if defined(__nomad__)
  // A program here is born with the variables its launcher names, no others.
  for (const char *name : {"HOME", "USER"}) {
    if (const char *value = std::getenv(name)) app_env.emplace_back(name, value);
  }
#endif
  auto app_launcher = apps::create_session_launcher();

  auto save_dock_pins = [&](const std::vector<raster::ShellAppLauncher> &pins) {
    config::ConfigDocument doc;
    doc.set_int("dock", "count", static_cast<std::int64_t>(pins.size()));
    for (std::size_t i = 0; i < pins.size(); ++i) {
      const std::string sec = "pin." + std::to_string(i);
      if (!pins[i].app_id.empty()) {
        doc.set_string(sec, "app_id", pins[i].app_id);
      }
      if (!pins[i].name.empty()) {
        doc.set_string(sec, "name", pins[i].name);
      }
      if (!pins[i].uri.empty()) {
        doc.set_string(sec, "uri", pins[i].uri);
      }
      if (pins[i].is_dir) {
        doc.set_bool(sec, "is_dir", true);
      }
    }
    const std::string text = doc.serialize();
    std::vector<std::uint8_t> bytes(text.begin(), text.end());
    (void)host_vfs->write_bytes(dock_pins_path.string(), bytes);
  };

  {
    std::vector<raster::ShellAppLauncher> launchers;
    bool loaded_pins = false;
    if (auto bytes = host_vfs->read_bytes(dock_pins_path.string())) {
      config::ConfigDocument doc;
      const std::string text(bytes->begin(), bytes->end());
      if (doc.parse(text)) {
        const auto count =
            static_cast<std::size_t>(std::max<std::int64_t>(0, doc.get_int_or("dock", "count", 0)));
        for (std::size_t i = 0; i < count; ++i) {
          const std::string sec = "pin." + std::to_string(i);
          raster::ShellAppLauncher l;
          l.app_id = doc.get_string_or(sec, "app_id", "");
          l.name = doc.get_string_or(sec, "name", "");
          l.uri = doc.get_string_or(sec, "uri", "");
          l.is_dir = doc.get_bool_or(sec, "is_dir", false);
          if (!l.app_id.empty() || !l.uri.empty()) {
            launchers.push_back(std::move(l));
          }
        }
        loaded_pins = true;
      }
    }
    if (!loaded_pins) {
      for (const auto &m : app_registry.all()) {
        if (!m.is_widget) launchers.push_back({m.id, m.name.empty() ? m.id : m.name});
      }
    }
    session.set_launchers(std::move(launchers));
  }
  // Ctrl+K search and shell:// requests from the Apps window use this list.
  auto offer_apps = [&] {
    std::vector<wm::SessionAppEntry> installed;
    std::vector<raster::ShellWidgetCatalogItem> widget_catalog;
    for (const auto &m : app_registry.all()) {
      const std::string name = m.name.empty() ? m.id : m.name;
      installed.push_back({m.id, name, m.category, m.is_widget, m.slots, m.size});
      if (m.is_widget) widget_catalog.push_back({m.id, name});
    }
    session.set_widget_catalog(std::move(widget_catalog));
    session.set_installed_apps(std::move(installed));
  };
  offer_apps();

  // Recent apps for the Apps window, kept across sessions.
  vfs::LaunchMemoryStore launch_memory;
  (void)launch_memory.load(*host_vfs, launch_memory_path.string());
  session.set_recent_apps(
      launch_memory.recent_app_ids(wm::SessionManager::kMaxRecentApps));
  std::uint64_t saved_recent_epoch = session.recent_epoch();
  auto persist_recent_locked = [&]() {
    if (session.recent_epoch() == saved_recent_epoch ||
        session.recent_apps().empty()) {
      return;
    }
    saved_recent_epoch = session.recent_epoch();
    launch_memory.record_launch(session.recent_apps().front());
    (void)launch_memory.save(*host_vfs, launch_memory_path.string());
  };

  // Pluggable VFS-backed wallpaper discovery & content validation (PNG/JPEG/SVG/any codec).
  std::vector<std::string> wp_dirs{
      resolve_project_path("share/wallpapers").string()};
  if (const char *home = std::getenv("HOME"); home && home[0] != '\0') {
    const std::filesystem::path hp(home);
    wp_dirs.push_back((hp / "Pictures/Wallpapers").string());
    wp_dirs.push_back((hp / "Pictures").string());
  }
  auto wallpaper_backend =
      wm::create_vfs_wallpaper_backend(*host_vfs, std::move(wp_dirs));
  {
    std::vector<std::string> wallpapers;
    for (const auto &entry : wallpaper_backend->list()) {
      wallpapers.push_back(entry.uri);
    }
    session.set_available_wallpapers(std::move(wallpapers));
  }

  auto save_wallpapers = [&]() {
    config::ConfigDocument doc;
    if (!session.config().wallpaper.empty()) {
      doc.set_string("wallpapers", "default", session.config().wallpaper);
    }
    for (const auto &[id, uri] : session.saved_wallpapers()) {
      doc.set_string("board", id, uri); // of spaces not opened yet this time
    }
    for (const auto &b : session.config().boards) {
      if (!b.wallpaper.empty()) {
        doc.set_string("board", b.id, b.wallpaper);
      }
    }
    const std::string text = doc.serialize();
    std::vector<std::uint8_t> bytes(text.begin(), text.end());
    (void)host_vfs->write_bytes(wallpapers_state_path.string(), bytes);
  };

  if (wallpaper_override.empty()) {
    if (auto bytes = host_vfs->read_bytes(wallpapers_state_path.string())) {
      config::ConfigDocument doc;
      const std::string text(bytes->begin(), bytes->end());
      if (doc.parse(text)) {
        const std::string def_wp = doc.get_string_or("wallpapers", "default", "");
        if (!def_wp.empty()) {
          session.set_board_wallpaper("", def_wp);
          session.add_available_wallpaper(def_wp);
        }
        for (const auto &id : doc.keys("board")) {
          const std::string bw = doc.get_string_or("board", id, "");
          if (!bw.empty()) {
            session.set_board_wallpaper(id, bw);
            session.add_available_wallpaper(bw);
          }
        }
      }
    }
  }

  // Desktop-wide wallpaper source from Settings: file / carousel / web address.
  const std::shared_ptr<wm::IUrlFetcher> url_fetcher = wm::create_platform_url_fetcher();
  wm::WallpaperController wallpaper_ctl(*wallpaper_backend, *host_vfs, url_fetcher,
                                        (state_dir / "wallpapers").string());
  auto wallpaper_seed = [] {
    return static_cast<std::uint64_t>(
        std::chrono::system_clock::now().time_since_epoch().count());
  };
  if (wallpaper_override.empty()) {
    (void)wallpaper_ctl.configure(wm::wallpaper_source_from(session.config()),
                                  wallpaper_seed());
  }
  std::string wallpaper_status;
  auto last_hour_check = std::chrono::steady_clock::now();
  // Setting a wallpaper by hand (drop, "Set as Wallpaper", panel button)
  // while a file / carousel / web source is active switches the source back
  // to "By hand", saved in the Settings overrides like a Settings change.
  auto wallpaper_by_hand_locked = [&]() {
    if (session.config().wallpaper_mode == "manual") return;
    config::ConfigDocument over;
    if (auto bytes = host_vfs->read_bytes(shell_overrides)) {
      (void)over.parse(std::string_view(reinterpret_cast<const char *>(bytes->data()),
                                        bytes->size()));
    }
    over.set_string("wallpaper", "mode", "manual");
    const std::string text = "# Written by Giraffa Settings.\n" + over.serialize();
    (void)host_vfs->mkdir_p(std::filesystem::path(shell_overrides).parent_path().string());
    (void)host_vfs->write_bytes(shell_overrides,
                                std::vector<std::uint8_t>(text.begin(), text.end()));
    session.set_wallpaper_mode("manual");
    auto src = wm::wallpaper_source_from(session.config());
    (void)wallpaper_ctl.configure(src);
  };

  std::cout << "[WM] Apps: " << app_registry.all().size() << " manifest(s) in "
            << apps_dir << (app_launcher ? "" : " (no process launcher)")
            << "\n";
  std::cout << "[WM] Config: " << resolved_cfg_path
            << " | Theme: " << session.theme().tokens.name
            << " | Boards: " << session.config().boards.size() << "\n";

  // The system keyboard layout: one state for every input source and app
  // (native apps get translated text, Wayland apps the same XKB keymap).
  const auto keyboard_setup = [](const config::KeyboardConfig &kb) {
    return input::KeyboardSetup{kb.layouts, kb.switch_by};
  };
  const auto keymap_service = std::make_shared<input::TableKeymap>(keyboard_setup(session.config().keyboard));
  {
    std::string names;
    for (const auto &n : keymap_service->layout_names()) {
      names += (names.empty() ? "" : ", ") + n;
    }
    std::cout << "[WM] Keyboard layouts: " << names << "\n";
  }

  // 2) The screen: srv-display on Nomad, else a nested Wayland + Vulkan window
  std::unique_ptr<backend::IPlatformBackend> display_backend;
  if (!snapshot_path.empty()) {
    display_backend = std::make_unique<backend::SnapshotBackend>(snapshot_path);
    if (!display_backend->initialize(session.viewport_width(), session.viewport_height(), "")) {
      std::cerr << "[WM] Nothing to draw on for --snapshot\n";
      return 1;
    }
  } else if (!headless) {
#if defined(__nomad__)
    display_backend = std::make_unique<backend::NomadBackend>();
    if (!display_backend->initialize(session.viewport_width(), session.viewport_height(), "")) {
      std::cerr << "[WM] No screen from srv-display\n";
      return 1;
    }
    display_backend->set_keymap_service(keymap_service);
    (void)session.set_viewport(display_backend->width(), display_backend->height());
#elif defined(GIRAFFA_HAS_WAYLAND_VULKAN)
    auto wl_vk = std::make_unique<backend::WaylandVulkanBackend>();
    if (wl_vk->initialize(
            session.viewport_width(), session.viewport_height(),
            "GiraffaOS — Hybrid Compositor (" + session.theme().tokens.name +
                ")")) {
      display_backend = std::move(wl_vk);
      display_backend->set_keymap_service(keymap_service);
      (void)session.set_viewport(display_backend->width(),
                                 display_backend->height());
      std::cout << "[WM] Nested Wayland + Vulkan backend active ("
                << session.viewport_width() << "x" << session.viewport_height()
                << ")\n";
    } else {
      std::cerr
          << "[WM] Wayland/Vulkan init failed, falling back to --headless.\n";
      headless = true;
    }
#else
    headless = true;
#endif
  }

  backend::LibinputSource libinput_src(
      keymap_service, static_cast<float>(session.viewport_width()),
      static_cast<float>(session.viewport_height()));
  if (use_libinput && libinput_src.open_udev_seat("seat0")) {
    std::cout << "[WM] libinput udev seat0 active\n";
  }

  struct LoadedFont {
    std::string family;
    std::string backend_name;
    int weight = 400;
    std::vector<std::uint8_t> bytes;
  };
  std::vector<LoadedFont> loaded_fonts;
  auto try_add_font = [&](std::string family, std::string backend_name,
                          int weight, const std::filesystem::path &p) {
    if (p.empty()) {
      return;
    }
    auto bytes = read_file_bytes(p);
    if (!bytes.empty()) {
      loaded_fonts.push_back(LoadedFont{std::move(family),
                                        std::move(backend_name), weight,
                                        std::move(bytes)});
    }
  };
  try_add_font("Roboto", "Roboto", 400, font_path);
  {
    const auto font_dir = font_path.parent_path();
    try_add_font("Roboto", "Roboto-Bold", 700, font_dir / "Roboto-Bold.ttf");
    try_add_font("Roboto", "Roboto-Light", 300, font_dir / "Roboto-Light.ttf");
    for (const char *mono_candidate : {
             "/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf",
             "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
             "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
             "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf"}) {
      if (std::filesystem::exists(mono_candidate)) {
        try_add_font("monospace", "Mono", 400, mono_candidate);
        break;
      }
    }
  }
  if (display_backend) {
    for (std::size_t i = 0; i < loaded_fonts.size(); ++i) {
      display_backend->register_font(static_cast<raster::FontId>(i + 1),
                                     loaded_fonts[i].backend_name,
                                     loaded_fonts[i].bytes);
    }
  }

  // 3) Native ┐-panel shell surface
  ShellHandle shell;
  shell.publish(session.build_shell_model());

  // 4) Launch WindowManagerThread
#if defined(GIRAFFA_HAS_SESSION_IPC)
  auto shm_alloc = ipc::create_session_shm_allocator();
#else
  auto shm_alloc = ipc::create_in_memory_shm_allocator();
#endif

#if defined(GIRAFFA_HAS_WAYLAND_SERVER)
  // Wayland apps (Qt, GTK, ...) get their own socket; only launched apps
  // see it as WAYLAND_DISPLAY (this process may itself be a Wayland client
  // of the host session through the nested backend).
  std::unique_ptr<wayland::WaylandFrontend> wl_frontend;
  wayland::SceneSync wl_sync; // WM thread only
  if (use_wayland_server) {
    wayland::FrontendOptions wl_opts;
    wl_opts.output_width = session.viewport_width();
    wl_opts.output_height = session.viewport_height();
    wl_opts.keymap_text = keymap_service->keymap_text();
    wl_opts.keymap = keymap_service;
    wl_frontend = wayland::WaylandFrontend::create(std::move(wl_opts));
    const std::string wl_socket = wl_frontend ? wl_frontend->add_socket_auto() : "";
    if (wl_socket.empty()) {
      std::cerr << "[WM] Wayland app support unavailable (no socket)\n";
      wl_frontend.reset();
    } else {
      std::cout << "[WM] Wayland apps: WAYLAND_DISPLAY=" << wl_socket << "\n";
      app_env.emplace_back("WAYLAND_DISPLAY", wl_socket);
    }
  }
#else
  (void)use_wayland_server;
#endif
  if (app_launcher) {
    app_launcher = apps::with_session_env(std::move(app_launcher), app_env);
  }

  wm::WindowManagerThread wm_thread(session.compute_workarea(), shm_alloc);
  wm_thread.set_screen_bounds(static_cast<float>(session.viewport_width()),
                              static_cast<float>(session.viewport_height()));
#if defined(GIRAFFA_HAS_WAYLAND_SERVER)
  if (wl_frontend) {
    // After every WM iteration: tell Wayland apps their new sizes / states,
    // and ask them to close windows the compositor removed.
    wm_thread.set_iteration_hook([&](raster::RasterEngine &eng, wm::WindowManager &wm) {
      for (const auto id : wm.take_close_questions()) {
        wl_frontend->post(wayland::CloseToplevel{id});
      }
      for (const auto id : wm.take_abandoned_windows()) {
        wl_frontend->post(wayland::DisconnectClient{id});
      }
      for (auto &rq : wl_sync.poll(eng.scene())) {
        wl_frontend->post(std::move(rq));
      }
    });
    // Pointer / keys the scene routes to a Wayland window.
    wm_thread.set_scene_event_hook(
        [&, router = std::make_shared<wayland::InputRouter>()](
            const input::InputEvent &in, const std::vector<raster::SceneEvent> &evs) {
          for (auto &rq : router->route(in, evs)) {
            wl_frontend->post(std::move(rq));
          }
        });
  }
#endif
  wm_thread.start();

  const auto initial_theme = session.window_theme();

  wm_thread.post_command(
      [&](raster::RasterEngine &engine, wm::WindowManager &wm) {
        bool default_font_set = false;
        for (const auto &lf : loaded_fonts) {
          if (engine.fonts().register_font_memory(lf.family, lf.weight, false,
                                                  lf.bytes) &&
              !default_font_set) {
            engine.fonts().set_default_family(lf.family);
            default_font_set = true;
          }
        }
        engine.scene().set_window_theme(initial_theme);
        engine.scene().shared_resources().set_uri_loader(
            [&](std::string_view uri) -> std::optional<std::vector<std::uint8_t>> {
              if (uri.starts_with("file://")) {
                if (auto bytes = wallpaper_backend->load_bytes(uri);
                    bytes && !bytes->empty()) {
                  return bytes;
                }
                const auto p = resolve_project_path(uri.substr(7));
                auto bytes = read_file_bytes(p);
                if (!bytes.empty()) {
                  return bytes;
                }
                return std::nullopt;
              }
              if (const auto *icon = app_icons.find(uri)) return *icon;
              return apps::resolve_app_uri(uri, icon_apps, *app_resources);
            },
            [&icon_epoch](std::string_view uri) -> std::uint64_t {
              // A picture that is replaced, or was still being written, is read again.
              if (uri.starts_with("app://")) return icon_epoch.load();
              if (!uri.starts_with("file://")) return 0;
              const auto p = resolve_project_path(uri.substr(7));
              std::error_code ec;
              const auto time = std::filesystem::last_write_time(p, ec);
              if (ec) return 0;
              const auto size = std::filesystem::file_size(p, ec);
              return (static_cast<std::uint64_t>(time.time_since_epoch().count()) * 31U +
                      (ec ? 0U : size)) | 1U;
            });
        wm.workspaces().configure_boards(session.config().boards);
        wm.set_grouping_policy(wm::make_window_grouping_policy(
            session.config().window_grouping_policy));
        datatype_registry.register_subtypes_into(engine.scene().types());
        engine.scene().actions().register_actions(
            /*owner_client_id=*/0,
            {
                objects::ObjectAction{
                    "sys.open", "Open", {}, {},
                    {"giraffa/fs.file", "giraffa/fs.dir",
                     "giraffa/project.snapshot", "text/*", "application/*"},
                    false, 0},
                objects::ObjectAction{
                    "sys.pin-dock", "Pin to Panel", {}, {},
                    {"giraffa/app", "giraffa/widget", "giraffa/fs.file",
                     "giraffa/fs.dir", "text/*", "image/*"},
                    false, 0},
                objects::ObjectAction{
                    "sys.set-wallpaper", "Set as Wallpaper", {}, {},
                    {"image/*"}, false, 0},
                objects::ObjectAction{
                    "sys.open-parent", "Open Containing Folder", {}, {},
                    {"giraffa/fs.file", "giraffa/fs.dir"}, false, 0},
            },
            /*replace=*/true);
        auto shell_surface = std::make_shared<raster::ShellSurfaceContent>(
            engine.fonts(), &engine.scene().shared_resources());
        shell.attach(shell_surface);
        // Search, Night Light, brightness and tooltips go above the windows.
        wm.set_topmost_overlay([shell_surface](raster::ICanvas2D &canvas) {
          shell_surface->paint_topmost_overlay(canvas);
        });
        wm.set_overlay_input(kDesktopSurfaceId, [shell_surface](float x, float y) {
          return shell_surface->overlay_captures(x, y);
        });
        wm.set_panel_width_listener(
            [shell_surface](float w) { shell_surface->set_panel_width(w); });
        wm.set_workspace_drop(
            [shell_surface](float x, float y,
                            bool dragging) -> std::optional<wm::WorkspaceId> {
              const auto i = shell_surface->window_drag_over(x, y, dragging);
              if (!i) return std::nullopt;
              return static_cast<wm::WorkspaceId>(*i);
            });
        engine.register_native_surface(
            kDesktopSurfaceId,
            raster::RectF{0.0f, 0.0f,
                          static_cast<float>(session.viewport_width()),
                          static_cast<float>(session.viewport_height())},
            std::move(shell_surface), protocol::SurfaceRole::Desktop);
      });
  wm_thread.wait_idle();

  // 5) Session orchestration & POSIX AF_UNIX IPC server
  std::atomic<bool> stop_ipc{false};
  std::mutex state_mutex;
  std::atomic<bool> keyboard_changed = true; // its settings, since the loop last looked
  std::unordered_map<std::uint64_t, std::unique_ptr<ClientSession>> clients;
  std::unordered_map<raster::SurfaceId, std::uint64_t> surface_owner;
  std::unordered_map<std::uint64_t, ipc::SharedMemoryRegion> drop_shms;
  struct PendingDropMeta {
    std::string target_id;
    std::string mime_type;
    std::string suggested_name;
  };
  std::unordered_map<std::uint64_t, PendingDropMeta> drop_meta;
  std::uint64_t next_client_id = 1;

  // File pickers that run: one that ends without an answer counts as cancelled.
  struct RunningPicker {
    apps::ProcessId pid = 0;
    std::string token;
    std::optional<std::chrono::steady_clock::time_point> exited;
  };
  std::vector<RunningPicker> pickers; // under state_mutex
  auto cancel_pick_locked = [&](const std::string &token) {
    if (token.empty()) return;
    auto cancel = session.complete_file_pick(token, "");
    if (cancel.empty()) return;
    wm_thread.post_command([cancel = std::move(cancel)](raster::RasterEngine &eng,
                                                        wm::WindowManager &wm) {
      for (const auto &a : cancel) {
        (void)wm::apply_wm_action(a, eng, wm, kDesktopSurfaceId);
      }
    });
  };

  struct PendingProjectSave {
    std::string file_name;
    std::string full_path;
  };
  wm::ProjectSnapshotCollector project_collector;
  std::optional<PendingProjectSave> project_save_target;
  std::uint64_t next_snapshot_id = 1;
  std::mutex save_results_mutex;
  std::vector<std::pair<bool, std::string>> save_results;

  bool saved_rail_collapsed = session.rail_collapsed_choice();
  std::vector<std::string> saved_space_names = session.space_names();
  std::uint32_t sent_hidden_spaces = 0;
  // Programs come and go with the package manager. Their list is read on a
  // thread of its own, without the lock: the files may be as slow as a disk
  // that is busy, and neither the pointer nor the picture waits for them.
  using ObjectOpens = decltype(wm_thread.drain_object_open_requests());
  ObjectOpens unknown_opens; // for programs that may be new, until the list is read
  ObjectOpens looked_up;     // the same after that
  std::mutex apps_mutex;
  std::condition_variable apps_wake;
  bool apps_wanted = true; // for the icons
  bool apps_stop = false;
  auto ask_for_apps = [&]() {
    {
      std::lock_guard lock(apps_mutex);
      apps_wanted = true;
    }
    apps_wake.notify_one();
  };
  // When each program's entry was written: another version may have another picture.
  auto written = [](const apps::AppRegistry &registry) {
    std::vector<std::filesystem::file_time_type> out;
    for (const auto &app : registry.all()) {
      std::error_code ec;
      const auto time = std::filesystem::last_write_time(app.source_path, ec);
      out.push_back(ec ? std::filesystem::file_time_type{} : time);
    }
    return out;
  };
  auto same_apps = [&](const apps::AppRegistry &now) {
    return std::equal(now.all().begin(), now.all().end(), app_registry.all().begin(),
                      app_registry.all().end(), [](const auto &a, const auto &b) {
                        return a.id == b.id && a.name == b.name && a.category == b.category &&
                               a.exec == b.exec && a.icon == b.icon && a.slots == b.slots;
                      });
  };
  auto take_apps_locked = [&](apps::AppRegistry now) {
    // A pin of a program that is gone would do nothing.
    auto pins = session.launchers();
    const auto gone = [&](const raster::ShellAppLauncher &pin) {
      return app_registry.find(pin.app_id) != nullptr && now.find(pin.app_id) == nullptr;
    };
    if (std::erase_if(pins, gone) != 0) {
      save_dock_pins(pins);
      session.set_launchers(std::move(pins));
    }
    app_registry = std::move(now);
    offer_apps();
  };

  auto refresh_shell_locked = [&]() {
    if (session.rail_collapsed_choice() != saved_rail_collapsed ||
        session.space_names() != saved_space_names) {
      saved_rail_collapsed = session.rail_collapsed_choice();
      saved_space_names = session.space_names();
      config::ConfigDocument doc;
      doc.set_bool("panel", "collapsed", saved_rail_collapsed);
      doc.set_string_list("spaces", "names", saved_space_names);
      const std::string text = doc.serialize();
      (void)host_vfs->write_bytes(
          panel_state_path.string(),
          std::vector<std::uint8_t>(text.begin(), text.end()));
    }
    if (const auto hidden = session.hidden_spaces(); hidden != sent_hidden_spaces) {
      sent_hidden_spaces = hidden;
      wm_thread.post_command([hidden](raster::RasterEngine &, wm::WindowManager &wm) {
        wm.set_hidden_workspaces(hidden);
      });
    }
    shell.publish(session.build_shell_model());
    // Every state change funnels through here: keep Apps windows current.
    if (auto ups = session.take_app_status_updates(); !ups.empty()) {
      wm_thread.post_command([ups = std::move(ups)](raster::RasterEngine &eng,
                                                    wm::WindowManager &wm) {
        for (const auto &a : ups) {
          (void)wm::apply_wm_action(a, eng, wm, kDesktopSurfaceId);
        }
      });
    }
  };

  auto open_project_locked = [&](const std::filesystem::path &path) {
    const auto snap =
        vfs::ProjectSnapshot::load_from_vfs(*host_vfs, path.string());
    if (!snap) {
      session.set_status("Cannot open project: " + path.filename().string());
      refresh_shell_locked();
      return;
    }
    if (const auto ws = session.select_board_by_name(snap->project_name)) {
      wm_thread.post_command(
          [ws = *ws](raster::RasterEngine &, wm::WindowManager &wm) {
            wm.switch_workspace(ws);
          });
    }
    wm_thread.post_command(
        [snap = *snap](raster::RasterEngine &eng, wm::WindowManager &) {
          (void)wm::queue_project_restore(eng, snap);
        });
    wm_thread.wait_idle();

    const auto plan = apps::plan_project_open(*snap, app_registry, socket_path);
    std::size_t started = 0;
    for (const auto &rq : plan.launches) {
      if (app_launcher && app_launcher->launch(rq)) {
        ++started;
      } else {
        std::cerr << "[WM] Failed to launch " << rq.app_id << "\n";
      }
    }
    std::string status = "Opened " + snap->project_name + ": " +
                         std::to_string(started) + " app(s)";
    if (!plan.unknown_apps.empty()) {
      status += ", not installed:";
      for (const auto &id : plan.unknown_apps) {
        status += " " + id;
      }
    }
    session.set_status(std::move(status));
    std::cout << "[WM] " << session.status_text() << "\n";
    refresh_shell_locked();
  };

  // A program of one window gets the file in the one it has.
  auto hand_over_locked = [&](const apps::LaunchRequest &rq, std::string_view uri) {
    const auto *app = app_registry.find(rq.app_id);
    if (app == nullptr || !app->single_instance || !uri.starts_with("file://")) {
      return false;
    }
    auto actions = session.hand_over_file(rq.app_id, uri);
    if (actions.empty()) {
      return false;
    }
    wm_thread.post_command([actions = std::move(actions)](raster::RasterEngine &eng,
                                                          wm::WindowManager &wm) {
      for (const auto &a : actions) {
        (void)wm::apply_wm_action(a, eng, wm, kDesktopSurfaceId);
      }
    });
    return true;
  };

  auto dispatch_actions_locked = [&](std::vector<wm::SessionAction> actions) {
    if (actions.empty()) {
      return;
    }
    std::vector<wm::SessionAction> wm_actions;
    std::vector<wm::SessionActionSaveProject> saves;
    std::vector<std::string> opens;
    std::vector<wm::SessionActionLaunchApp> launches;
    std::vector<wm::SessionActionOpenUri> open_uris;

    for (auto &act : actions) {
      if (auto *sv = std::get_if<wm::SessionActionSaveProject>(&act)) {
        saves.push_back(std::move(*sv));
      } else if (std::holds_alternative<wm::SessionActionNextLayout>(act)) {
        const auto n = static_cast<std::uint32_t>(keymap_service->layouts().size());
        keymap_service->choose_layout((keymap_service->layout_group() + 1) % n);
      } else if (auto *op =
                     std::get_if<wm::SessionActionOpenProjectFile>(&act)) {
        opens.push_back(std::move(op->filename));
      } else if (auto *la = std::get_if<wm::SessionActionLaunchApp>(&act)) {
        launches.push_back(std::move(*la));
      } else if (auto *ou = std::get_if<wm::SessionActionOpenUri>(&act)) {
        open_uris.push_back(std::move(*ou));
      } else {
        wm_actions.push_back(std::move(act));
      }
    }

    if (!wm_actions.empty()) {
      wm_thread.post_command([wm_actions = std::move(wm_actions)](
                                 raster::RasterEngine &eng,
                                 wm::WindowManager &wm) {
        for (const auto &a : wm_actions) {
          (void)wm::apply_wm_action(a, eng, wm, kDesktopSurfaceId);
        }
      });
    }

    for (auto &sv : saves) {
      const std::string fname = sv.board_id + ".giraffa-project";
      const std::string full_path = (projects_dir / fname).string();
      wm_thread.post_command([&, base = std::move(sv.base_snapshot), fname,
                              full_path, ws_id = sv.workspace](
                                 raster::RasterEngine &eng,
                                 wm::WindowManager &wm) mutable {
        if (project_collector.active()) {
          return;
        }
        auto windows = wm::collect_board_windows(eng, wm, ws_id);
        std::vector<raster::SurfaceId> ids;
        ids.reserve(windows.size());
        for (const auto &w : windows) {
          ids.push_back(w.id);
        }
        const auto sid = next_snapshot_id++;
        auto asked = eng.request_state_snapshots(sid, ids);
        project_collector.begin(sid, std::move(base), std::move(windows),
                                std::move(asked));
        project_save_target = PendingProjectSave{fname, full_path};
      });
    }

    for (const auto &fname : opens) {
      open_project_locked(projects_dir / fname);
    }

    for (const auto &la : launches) {
      if (auto rq = apps::plan_object_open(
              "app://" + la.app_id, "", la.app_id, app_registry, socket_path)) {
        for (const auto &extra : la.extra_args) {
          rq->argv.push_back(extra);
        }
        for (const auto &kv : la.extra_env) {
          rq->env.push_back(kv);
        }
        const auto pid = app_launcher ? app_launcher->launch(*rq) : std::nullopt;
        if (pid) {
          if (!la.pick_token.empty()) {
            pickers.push_back({*pid, la.pick_token, std::nullopt});
          }
          session.set_status("Started " + la.app_id);
          continue;
        }
      }
      session.set_status("Failed to launch " + la.app_id);
      session.cancel_pending_widget_launch(la.app_id);
      cancel_pick_locked(la.pick_token); // the asking app gets a cancel, not silence
    }

    for (const auto &ou : open_uris) {
      std::string_view raw = ou.uri;
      if (raw.starts_with("file://")) {
        raw.remove_prefix(7);
      }
      const std::filesystem::path p(raw);
      if (p.extension() == ".giraffa-project") {
        open_project_locked(resolve_project_path(raw));
        continue;
      }
      if (ou.is_dir || host_vfs->is_directory(raw)) {
        if (auto rq = apps::plan_object_open("app://giraffa-filer", "",
                                             "giraffa-filer", app_registry,
                                             socket_path)) {
          rq->argv.push_back("--root");
          rq->argv.push_back(std::string(raw));
          if (app_launcher && app_launcher->launch(*rq)) {
            session.set_status("Opened folder " + p.filename().string());
          }
        }
      } else {
        const std::string mime =
            ou.mime_type.empty()
                ? vfs::infer_mime_type(p.filename().string(),
                                       vfs::EntryKind::File)
                : ou.mime_type;
        if (auto rq = apps::plan_object_open(ou.uri, mime, "", app_registry,
                                             socket_path)) {
          if (hand_over_locked(*rq, ou.uri) || (app_launcher && app_launcher->launch(*rq))) {
            session.set_status("Opened " + p.filename().string());
          } else {
            session.set_status("Failed to launch " + rq->app_id);
          }
        } else {
          session.set_status("No app for " + p.filename().string());
        }
      }
    }
  };

  // One-time capability for a Powerbox pick: 128 random bits, hex.
  auto make_pick_token = []() {
    std::random_device rd;
    std::string out;
    for (int i = 0; i < 4; ++i) {
      char buf[9];
      std::snprintf(buf, sizeof(buf), "%08x", static_cast<unsigned>(rd()));
      out += buf;
    }
    return out;
  };

  auto drain_shell_hooks_locked = [&]() {
    bool dirty = false;
    const auto hooks = wm_thread.drain_shell_events();
    for (const auto &ev : hooks) {
      dispatch_actions_locked(session.handle_shell_hook(ev));
      dirty = true;
    }
    // Powerbox: apps ask for a file, Filer (pick mode) answers with the token.
    for (auto &pm : wm_thread.drain_file_pick_messages()) {
      // The picker answers and quits at once, so its connection is usually
      // gone by now: the one-time token vouches for the answer.
      if (!pm.complete && pm.client != 0 && !clients.contains(pm.client)) continue;
      if (pm.complete) {
        dispatch_actions_locked(session.complete_file_pick(pm.token, std::move(pm.uri)));
      } else {
        dispatch_actions_locked(session.begin_file_pick(pm.client, pm.request_id,
                                                        std::move(pm.title),
                                                        std::move(pm.accept), pm.folder,
                                                        make_pick_token()));
      }
      dirty = true;
    }
    for (const auto &up : wm_thread.drain_shell_item_updates()) {
      // Ignore late updates from a connection that is already gone.
      if (up.client != 0 && !clients.contains(up.client)) continue;
      if (!session.apply_shell_item(up) && !up.remove) {
        std::cerr << "[WM] Client #" << up.client << ": shell item '" << up.item_id
                  << "' refused (limit " << wm::SessionManager::kMaxShellItemsPerClient
                  << " per app)\n";
      }
      dirty = true;
    }
    auto opens = wm_thread.drain_object_open_requests();
    const auto fresh = opens.size();
    opens.insert(opens.end(), std::make_move_iterator(looked_up.begin()), std::make_move_iterator(looked_up.end()));
    looked_up.clear();
    for (std::size_t i = 0; i < opens.size(); ++i) {
      const auto &req = opens[i];
      std::string_view uri = req.target_uri;
      if (uri.starts_with("wallpaper://")) {
        uri.remove_prefix(12);
        if (const auto wp = wallpaper_backend->resolve(uri)) {
          wallpaper_by_hand_locked();
          session.set_wallpaper(wp->uri, /*current_workspace_only=*/true);
          session.add_available_wallpaper(wp->uri);
          save_wallpapers();
        } else {
          session.set_status("Unsupported wallpaper image");
        }
        dirty = true;
        continue;
      }
      if (uri == "shell://apps/changed") {
        ask_for_apps();
        continue;
      }
      if (i < fresh && uri.starts_with("app://") && app_registry.find(uri.substr(6)) == nullptr) {
        unknown_opens.push_back(req); // it may be new
        ask_for_apps();
        continue;
      }
      if (uri == "shell://settings/reload") {
        config::SessionConfig next;
        if (config::SessionConfig::load_layered(resolved_cfg_path.string(),
                                                shell_overrides, next)) {
          dispatch_actions_locked(session.apply_settings(next));
          (void)wallpaper_ctl.configure(wm::wallpaper_source_from(next), wallpaper_seed());
          keymap_service->configure(keyboard_setup(next.keyboard));
          keyboard_changed = true;
          wm_thread.post_command(
              [policy = next.window_grouping_policy](raster::RasterEngine &,
                                                     wm::WindowManager &wm) {
                wm.set_grouping_policy(wm::make_window_grouping_policy(policy));
              });
        }
        dirty = true;
        continue;
      }
      if (auto shell_acts = session.handle_shell_uri(uri)) {
        dispatch_actions_locked(std::move(*shell_acts));
        dirty = true;
        continue;
      }
      if (uri.starts_with("file://")) {
        uri.remove_prefix(7);
      }
      const std::filesystem::path target_path(uri);
      if (target_path.extension() == ".giraffa-project") {
        open_project_locked(resolve_project_path(uri));
        dirty = true;
        continue;
      }
      if (const auto launch_rq = apps::plan_object_open(
              req.target_uri, req.mime_type, req.preferred_app_id, app_registry,
              socket_path)) {
        if (hand_over_locked(*launch_rq, req.target_uri) ||
            (app_launcher && app_launcher->launch(*launch_rq))) {
          session.set_status("Opened " + target_path.filename().string() +
                             " via " + launch_rq->app_id);
        } else {
          session.set_status("Failed to launch " + launch_rq->app_id);
        }
        dirty = true;
      } else {
        session.set_status("No trusted app for " +
                           target_path.filename().string());
        dirty = true;
      }
    }
    if (dirty) {
      refresh_shell_locked();
    }
  };

#if defined(GIRAFFA_HAS_WAYLAND_SERVER)
  // Wayland thread: libwayland-server lives here only. Its events become
  // scene changes on the WM thread and session updates under state_mutex.
  std::thread wl_thread;
  if (wl_frontend) {
    wl_thread = std::thread([&]() {
      while (!stop_ipc.load(std::memory_order_relaxed)) {
        wl_frontend->dispatch(16);
        auto evs = wl_frontend->take_events();
        if (evs.empty()) {
          continue;
        }
        struct SessionNote {
          int kind = 0; // 0 created, 1 retitled, 2 destroyed
          raster::SurfaceId id = 0;
          std::string title;
          std::string app_id;
        };
        std::vector<SessionNote> notes;
        for (const auto &ev : evs) {
          if (const auto *m = std::get_if<wayland::ToplevelMapped>(&ev)) {
            notes.push_back({0, m->id, m->title.empty() ? m->app_id : m->title,
                             m->app_id});
          } else if (const auto *t = std::get_if<wayland::ToplevelTitleChanged>(&ev)) {
            notes.push_back({1, t->id, t->title, {}});
          } else if (const auto *u = std::get_if<wayland::ToplevelUnmapped>(&ev)) {
            notes.push_back({2, u->id, {}, {}});
          } else if (const auto *a =
                         std::get_if<wayland::ToplevelAttentionRequested>(&ev)) {
            notes.push_back({3, a->id, {}, {}});
          }
        }
        // Scene first, so session actions posted below find the windows.
        wm_thread.post_command([evs = std::move(evs), &wl_frontend, &wl_sync](
                                   raster::RasterEngine &eng, wm::WindowManager &wm) {
          for (const auto &ev : evs) {
            if (const auto *u = std::get_if<wayland::ToplevelUnmapped>(&ev)) {
              wl_sync.forget(u->id);
              if (wm.visual_state(u->id) != nullptr) { // not a popup: fades out
                wm.close_window_now(u->id);
                continue;
              }
            } else if (const auto *m = std::get_if<wayland::ToplevelMapped>(&ev)) {
              // Back while its old window still fades out.
              if (const auto *v = wm.visual_state(m->id); v != nullptr && v->closing) {
                wm.unmanage_window(m->id);
                eng.scene().destroy_window(m->id);
              }
              wl_sync.welcome(m->id);
            } else if (const auto *a = std::get_if<wayland::ToplevelAnswered>(&ev)) {
              wm.app_answered(a->id);
            } else if (const auto *st = std::get_if<wayland::ToplevelStateRequested>(&ev)) {
              using What = wayland::ToplevelStateRequested::What;
              if (st->what == What::Minimize) {
                wm.ask_minimized(st->id);
              } else {
                wm.ask_maximized(st->id, st->what == What::Maximize);
              }
            }
            // Popups (menus) are kept inside the workarea; they are not
            // managed (no workspace / task bar / focus).
            const auto out = wayland::apply_frontend_event(
                eng.scene(), ev, wm.workarea(),
                [&wm](raster::SurfaceId id) { return wm.is_floating(id); });
            if (out.resized) {
              wm.sync_window_visual(*out.resized, /*snap=*/true, /*update_saved_floating=*/true);
            }
            if (out.created) wm.manage_window(*out.created);
            if (out.retitled) wm.refresh_group_tabs(*out.retitled);
            if (out.reply) wl_frontend->post(*out.reply);
          }
        });
        if (!notes.empty()) {
          std::lock_guard lock(state_mutex);
          for (const auto &n : notes) {
            if (n.kind == 0) {
              std::cout << "[WM] Wayland window \"" << n.title << "\" (" << n.app_id
                        << ")\n";
              dispatch_actions_locked(session.on_window_created(
                  n.id, n.title.empty() ? "Wayland app" : n.title, n.app_id, false));
              persist_recent_locked();
            } else if (n.kind == 1) {
              session.on_window_title_changed(n.id, n.title);
            } else if (n.kind == 3) {
              (void)session.set_attention(n.id, true);
            } else {
              dispatch_actions_locked(session.on_window_destroyed(n.id));
            }
          }
          refresh_shell_locked();
        }
      }
    });
  }
#endif

  // Only this thread changes `app_registry` from here on.
  std::thread apps_thread([&]() {
    std::optional<std::vector<std::filesystem::file_time_type>> apps_written;
    for (;;) {
      ObjectOpens asked;
      {
        std::unique_lock lock(apps_mutex);
        apps_wake.wait(lock, [&] { return apps_wanted || apps_stop; });
        if (apps_stop) return;
        apps_wanted = false;
      }
      {
        std::lock_guard lock(state_mutex);
        asked = std::exchange(unknown_opens, {});
      }
      apps::AppRegistry now;
      (void)now.load_from(*app_resources);
      const bool same = same_apps(now);
      if (auto now_written = written(now); !same || now_written != apps_written) {
        apps_written = std::move(now_written);
        wm_thread.post_command([&icon_apps, &app_icons, &icon_epoch, now, icons = apps::AppIcons(now, *app_resources)](
                                   raster::RasterEngine &, wm::WindowManager &) mutable {
          icon_apps = std::move(now);
          app_icons = std::move(icons);
          ++icon_epoch;
        });
      }
      std::lock_guard lock(state_mutex);
      if (!same) {
        take_apps_locked(std::move(now));
        refresh_shell_locked();
      }
      looked_up.insert(looked_up.end(), std::make_move_iterator(asked.begin()), std::make_move_iterator(asked.end()));
    }
  });

  std::thread ipc_thread;
  std::unique_ptr<ipc::ITransportServer> ipc_server; // none: no apps can come
#if defined(GIRAFFA_HAS_SESSION_IPC)
  ipc_server = ipc::listen_session(socket_path);
  // Another session listens there already: take the next free name. Apps get
  // it from their environment.
  for (int n = 1; !ipc_server && n < 10; ++n) {
    const std::string next = socket_path + "-" + std::to_string(n);
    if ((ipc_server = ipc::listen_session(next))) {
      socket_path = next;
    }
  }
  if (!ipc_server) {
    std::cerr << "[WM] Cannot listen on " << socket_path
              << ": Giraffa apps will not be able to connect\n";
  }
  if (ipc_server) {
    std::cout << "[WM] Listening for Giraffa libdisplay clients on "
              << socket_path << "\n";
  }
#endif
  // The thread carries the shell's own clicks and drops too, so it runs
  // without a server as well.
  {
    ipc_thread = std::thread([&]() {
      while (!stop_ipc.load(std::memory_order_relaxed)) {
        if (!ipc_server) {
          std::this_thread::sleep_for(std::chrono::milliseconds(5));
        } else if (auto ch = ipc_server->accept(5)) {
          std::lock_guard lock(state_mutex);
          const auto cid = next_client_id++;
          auto sess = std::make_unique<ClientSession>();
          sess->id = cid;
          sess->channel = std::move(ch);
          sess->channel->queue_sends(kMaxUnread);
          clients.emplace(cid, std::move(sess));
          std::cout << "[WM] Client #" << cid << " connected\n";
        }

        std::vector<std::uint64_t> disconnected;
        {
          std::lock_guard lock(state_mutex);
          bool shell_dirty = false;
          for (auto &[cid, sess] : clients) {
            (void)sess->channel->flush();
            ipc::Packet pkt;
            while (true) {
              const auto st = sess->channel->recv(pkt, 0);
              if (st == ipc::TransportStatus::Ok) {
                  std::vector<wm::SessionAction> post_packet_actions;
                  if (const auto *env =
                          protocol::decode_client_envelope(pkt.payload)) {
                    if (env->payload_type() == protocol::ClientMessage::Hello) {
                      if (const auto *h = env->payload_as_Hello();
                          h && h->client_name()) {
                        sess->client_name = h->client_name()->str();
                      }
                    } else if (env->payload_type() ==
                               protocol::ClientMessage::CreateSurface) {
                      if (const auto *cs = env->payload_as_CreateSurface();
                          cs && raster::client_of_surface(cs->surface_id()) ==
                                    cid &&
                          !surface_owner.contains(cs->surface_id())) {
                        surface_owner[cs->surface_id()] = cid;
                        sess->surfaces.push_back(cs->surface_id());
                        if (cs->role() == protocol::SurfaceRole::Toplevel ||
                            cs->role() == protocol::SurfaceRole::Widget) {
                          const bool is_widget =
                              (cs->role() == protocol::SurfaceRole::Widget);
                          post_packet_actions = session.on_window_created(
                              cs->surface_id(),
                              cs->title() ? cs->title()->str()
                                          : sess->client_name,
                              cs->app_id() ? cs->app_id()->str() : std::string{},
                              is_widget);
                          if (cs->want_app_status()) {
                            session.subscribe_app_status(cs->surface_id());
                          }
                          persist_recent_locked();
                          shell_dirty = true;
                        }
                      }
                    } else if (env->payload_type() ==
                               protocol::ClientMessage::SetSurfaceTitle) {
                      if (const auto *st_msg = env->payload_as_SetSurfaceTitle();
                          st_msg &&
                          raster::client_of_surface(st_msg->surface_id()) ==
                              cid &&
                          st_msg->title()) {
                        session.on_window_title_changed(st_msg->surface_id(),
                                                        st_msg->title()->str());
                        shell_dirty = true;
                      }
                    } else if (env->payload_type() ==
                               protocol::ClientMessage::RequestAttention) {
                      if (const auto *at = env->payload_as_RequestAttention();
                          at && raster::client_of_surface(at->surface_id()) == cid &&
                          session.set_attention(at->surface_id(), at->active())) {
                        shell_dirty = true;
                      }
                    } else if (env->payload_type() ==
                               protocol::ClientMessage::DestroySurface) {
                      if (const auto *ds = env->payload_as_DestroySurface();
                          ds && raster::client_of_surface(ds->surface_id()) ==
                                    cid) {
                        const auto sid = ds->surface_id();
                        surface_owner.erase(sid);
                        sess->surfaces.erase(
                            std::remove(sess->surfaces.begin(),
                                        sess->surfaces.end(), sid),
                            sess->surfaces.end());
                        post_packet_actions = session.on_window_destroyed(sid);
                        shell_dirty = true;
                      }
                    }
                  }
                  wm_thread.post_client_packet(std::move(pkt), cid);
                  if (!post_packet_actions.empty()) {
                    dispatch_actions_locked(std::move(post_packet_actions));
                  }
                  continue;
              }
              if (st == ipc::TransportStatus::Closed ||
                  st == ipc::TransportStatus::Error) {
                disconnected.push_back(cid);
              }
              break;
            }
          }

          for (const auto cid : disconnected) {
            if (auto it = clients.find(cid); it != clients.end()) {
              for (const auto sid : it->second->surfaces) {
                surface_owner.erase(sid);
                dispatch_actions_locked(session.on_window_destroyed(sid));
                shell_dirty = true;
                wm_thread.post_command([sid](raster::RasterEngine &eng,
                                             wm::WindowManager &wm) {
                  wm.unmanage_window(sid);
                  eng.destroy_surface_host(sid);
                });
              }
              wm_thread.post_command([cid](raster::RasterEngine &eng,
                                           wm::WindowManager &) {
                eng.unregister_client_actions(cid);
              });
              session.remove_client_shell_items(cid);
              session.forget_client_file_picks(cid);
              shell_dirty = true;
              clients.erase(it);
              std::cout << "[WM] Client #" << cid << " disconnected\n";
            }
          }

          if (shell_dirty) {
            refresh_shell_locked();
          }
          drain_shell_hooks_locked();
        }

        auto outgoing = wm_thread.drain_outgoing_packets();
        if (!outgoing.empty()) {
          std::lock_guard lock(state_mutex);
          for (auto &rp : outgoing) {
            if (rp.destination_surface == kDesktopSurfaceId) {
              if (const auto *env =
                      protocol::decode_server_envelope(rp.packet.payload)) {
                if (env->payload_type() == protocol::ServerMessage::UiEvent) {
                  if (const auto *ui = env->payload_as_UiEvent();
                      ui && ui->kind() == protocol::UiEventKind::Click &&
                      ui->target_id()) {
                    const std::string tid = ui->target_id()->str();
                    const std::size_t pins_before = session.launchers().size();
                    if (tid == "btn-cycle-wallpaper" &&
                        wallpaper_ctl.mode() == wm::WallpaperMode::Carousel) {
                      wallpaper_ctl.request_next(); // next carousel image
                      refresh_shell_locked();
                      continue;
                    }
                    if (tid == "btn-cycle-wallpaper") {
                      wallpaper_by_hand_locked();
                    }
                    dispatch_actions_locked(
                        session.handle_shell_click(tid, ui->modifiers()));
                    if (session.launchers().size() != pins_before) {
                      save_dock_pins(session.launchers());
                    }
                    if (tid == "btn-cycle-wallpaper") {
                      save_wallpapers();
                    }
                    refresh_shell_locked();
                  }
                } else if (env->payload_type() ==
                           protocol::ServerMessage::PresentationActionInvoked) {
                  if (const auto *pa =
                          env->payload_as_PresentationActionInvoked();
                      pa && pa->action_id() && pa->object() &&
                      pa->object()->object_uri()) {
                    const std::string aid = pa->action_id()->str();
                    const std::string uri = pa->object()->object_uri()->str();
                    const std::string otype = pa->object()->object_type()
                                                  ? pa->object()->object_type()->str()
                                                  : std::string{};
                    const std::string lbl = pa->object()->label()
                                                ? pa->object()->label()->str()
                                                : std::string{};
                    if (aid == "sys.open") {
                      dispatch_actions_locked({wm::SessionActionOpenUri{
                          uri, otype, otype == "giraffa/fs.dir"}});
                    } else if (aid == "sys.open-parent" && uri.starts_with("file://")) {
                      std::filesystem::path p(uri.substr(7));
                      if (!p.has_filename()) p = p.parent_path(); // "/a/b/"
                      dispatch_actions_locked({wm::SessionActionOpenUri{
                          "file://" + p.parent_path().string(), "giraffa/fs.dir", true}});
                    } else if (aid == "sys.set-wallpaper") {
                      if (const auto wp = wallpaper_backend->resolve(uri)) {
                        wallpaper_by_hand_locked();
                        session.set_wallpaper(wp->uri,
                                              /*current_workspace_only=*/true);
                        session.add_available_wallpaper(wp->uri);
                        save_wallpapers();
                      } else {
                        session.set_status("Unsupported wallpaper image");
                      }
                    } else if (aid == "sys.pin-dock") {
                      bool changed = false;
                      if (uri.starts_with("app://")) {
                        const std::string app_id = uri.substr(6);
                        std::string name = lbl;
                        if (name.empty()) {
                          if (const auto *m = app_registry.find(app_id)) {
                            name = m->name;
                          } else {
                            name = app_id;
                          }
                        }
                        changed = session.pin_launcher(
                            raster::ShellAppLauncher{app_id, name});
                      } else if (uri.starts_with("file://")) {
                        const std::string fpath = uri.substr(7);
                        const bool is_dir = (otype == "giraffa/fs.dir") ||
                                            host_vfs->is_directory(fpath);
                        raster::ShellAppLauncher pin;
                        pin.app_id = is_dir ? "giraffa-filer" : "";
                        pin.name = lbl.empty()
                                       ? std::filesystem::path(fpath).filename().string()
                                       : lbl;
                        pin.uri = uri;
                        pin.is_dir = is_dir;
                        changed = session.pin_launcher(std::move(pin));
                      }
                      if (changed) {
                        save_dock_pins(session.launchers());
                      }
                    }
                    refresh_shell_locked();
                  }
                } else if (env->payload_type() ==
                           protocol::ServerMessage::PresentationDropped) {
                  if (const auto *pd = env->payload_as_PresentationDropped()) {
                    const std::string tgt_id =
                        pd->target_element_id()
                            ? pd->target_element_id()->str()
                            : "shelf-drop";
                    const std::string obj_type =
                        (pd->object() && pd->object()->object_type())
                            ? pd->object()->object_type()->str()
                            : std::string{};
                    const std::string dropped_uri =
                        (pd->object() && pd->object()->object_uri())
                            ? pd->object()->object_uri()->str()
                            : std::string{};
                    const std::string dropped_label =
                        (pd->object() && pd->object()->label())
                            ? pd->object()->label()->str()
                            : std::string{};
                    const float drop_x =
                        pd->local_pos() ? pd->local_pos()->x() : 0.0f;
                    const float drop_y =
                        pd->local_pos() ? pd->local_pos()->y() : 0.0f;

                    auto parse_surface_ref =
                        [](std::string_view uri) -> std::optional<raster::SurfaceId> {
                      constexpr std::string_view kPrefix = "widget-surface://";
                      if (!uri.starts_with(kPrefix)) return std::nullopt;
                      uri.remove_prefix(kPrefix.size());
                      if (uri.empty()) return std::nullopt;
                      raster::SurfaceId val = 0;
                      for (char c : uri) {
                        if (c < '0' || c > '9') return std::nullopt;
                        val = val * 10 + static_cast<raster::SurfaceId>(c - '0');
                      }
                      return val;
                    };

                    if (obj_type == "giraffa/window" &&
                        (tgt_id.starts_with("board-drop-") ||
                         tgt_id.starts_with("rail-tab-") ||
                         tgt_id.starts_with("rail-gap-"))) {
                      if (const auto sid = parse_surface_ref(dropped_uri)) {
                        dispatch_actions_locked(session.drop_window_row(tgt_id, *sid));
                      }
                      refresh_shell_locked();
                      continue;
                    }

                    if (tgt_id == "dock-drop" && !dropped_uri.empty()) {
                      const std::size_t insert_idx =
                          session.compute_pin_insert_index(drop_y);
                      bool changed = false;
                      if (obj_type == "giraffa/window") {
                        // A running program: pin it here, or move its pin.
                        const auto sid = parse_surface_ref(dropped_uri);
                        const std::string app_id = sid ? session.app_id_of(*sid) : "";
                        if (!app_id.empty()) {
                          const auto *m = app_registry.find(app_id);
                          changed = session.pin_launcher(
                              raster::ShellAppLauncher{
                                  app_id, m != nullptr ? m->name : app_id},
                              insert_idx);
                        }
                      } else if (obj_type == "giraffa/dock-pin") {
                        if (const auto from =
                                session.find_launcher_by_ref(dropped_uri)) {
                          changed = session.move_launcher(*from, insert_idx);
                        }
                      } else if ((obj_type == "giraffa/app" ||
                                  obj_type == "giraffa/widget") &&
                                 dropped_uri.starts_with("app://")) {
                        const std::string app_id = dropped_uri.substr(6);
                        std::string name = dropped_label;
                        if (name.empty()) {
                          if (const auto *m = app_registry.find(app_id)) {
                            name = m->name;
                          } else {
                            name = app_id;
                          }
                        }
                        changed = session.pin_launcher(
                            raster::ShellAppLauncher{app_id, name}, insert_idx);
                      } else if (dropped_uri.starts_with("file://")) {
                        const std::string fpath = dropped_uri.substr(7);
                        const bool is_dir = (obj_type == "giraffa/fs.dir") ||
                                            host_vfs->is_directory(fpath);
                        std::string name = dropped_label;
                        if (name.empty()) {
                          name = std::filesystem::path(fpath).filename().string();
                        }
                        raster::ShellAppLauncher pin;
                        pin.app_id = is_dir ? "giraffa-filer" : "";
                        pin.name = name;
                        pin.uri = dropped_uri;
                        pin.is_dir = is_dir;
                        changed = session.pin_launcher(std::move(pin), insert_idx);
                      }
                      if (changed) {
                        save_dock_pins(session.launchers());
                      }
                      refresh_shell_locked();
                      continue;
                    }

                    if (tgt_id == "rail-drop" && !dropped_uri.empty()) {
                      if (obj_type == "giraffa/rail-widget") {
                        if (const auto sid = parse_surface_ref(dropped_uri)) {
                          const auto idx = session.compute_rail_insert_index(drop_y);
                          dispatch_actions_locked(
                              session.reorder_morphed_widget(*sid, idx));
                          refresh_shell_locked();
                        }
                      } else if ((obj_type == "giraffa/widget" ||
                                  obj_type == "giraffa/app") &&
                                 dropped_uri.starts_with("app://")) {
                        const std::string app_id = dropped_uri.substr(6);
                        dispatch_actions_locked(
                            session.handle_shell_click("add-widget-" + app_id));
                        refresh_shell_locked();
                      }
                      continue;
                    }

                    if (tgt_id == "stage-wallpaper" && !dropped_uri.empty()) {
                      if (obj_type == "giraffa/window") {
                        const auto sid = parse_surface_ref(dropped_uri);
                        if (sid && session.unpin_launcher_by_ref(
                                       "app://" + session.app_id_of(*sid))) {
                          save_dock_pins(session.launchers());
                        }
                        refresh_shell_locked();
                        continue;
                      }
                      if (obj_type == "giraffa/dock-pin") {
                        if (session.unpin_launcher_by_ref(dropped_uri)) {
                          save_dock_pins(session.launchers());
                        }
                        refresh_shell_locked();
                        continue;
                      }
                      if (obj_type == "giraffa/rail-widget") {
                        if (const auto sid = parse_surface_ref(dropped_uri)) {
                          dispatch_actions_locked(
                              session.pin_widget_at(*sid, drop_x, drop_y));
                          refresh_shell_locked();
                        }
                        continue;
                      }
                      if (const auto wp = wallpaper_backend->resolve(dropped_uri)) {
                        wallpaper_by_hand_locked();
                        session.set_wallpaper(wp->uri,
                                              /*current_workspace_only=*/true);
                        session.add_available_wallpaper(wp->uri);
                        save_wallpapers();
                        refresh_shell_locked();
                      }
                      continue;
                    }
                    auto region = shm_alloc->allocate(65536, "giraffa-drop");
                    if (region.valid()) {
                      std::string neg_mime = "text/plain";
                      std::string suggested_name;
                      if (pd->object()) {
                        if (pd->object()->label()) {
                          suggested_name = pd->object()->label()->str();
                        }
                        if (pd->object()->offered_types() &&
                            pd->object()->offered_types()->size() > 0 &&
                            pd->object()->offered_types()->Get(0) != nullptr) {
                          neg_mime =
                              pd->object()->offered_types()->Get(0)->str();
                        }
                      }
                      flatbuffers::FlatBufferBuilder b(256);
                      const auto neg = b.CreateString(neg_mime);
                      const auto tgt =
                          b.CreateString("giraffa://session/" + tgt_id);
                      const auto acc = protocol::CreateAcceptTransfer(
                          b, pd->transfer_id(), true, neg, tgt, 0);
                      const auto cenv = protocol::CreateClientEnvelope(
                          b, 1, protocol::ClientMessage::AcceptTransfer,
                          acc.Union());
                      b.Finish(cenv);
                      ipc::Packet acc_pkt;
                      acc_pkt.payload = protocol::extract_bytes(b);
                      acc_pkt.handles.push_back(region.duplicate_handle());
                      drop_shms[pd->transfer_id()] = std::move(region);
                      drop_meta[pd->transfer_id()] =
                          PendingDropMeta{tgt_id, neg_mime, suggested_name};
                      wm_thread.post_client_packet(std::move(acc_pkt));
                    }
                  }
                } else if (env->payload_type() ==
                           protocol::ServerMessage::TransferFinished) {
                  if (const auto *tf = env->payload_as_TransferFinished()) {
                    if (auto it = drop_shms.find(tf->transfer_id());
                        it != drop_shms.end()) {
                      const auto meta = drop_meta[tf->transfer_id()];
                      if (tf->status() == protocol::TransferStatus::Ok) {
                        const auto *raw = it->second.data();
                        std::size_t len = 0;
                        const bool is_text = meta.mime_type.starts_with("text/") ||
                                             meta.mime_type == "application/json";
                        if (is_text) {
                          while (len < it->second.size() && raw[len] != '\0') {
                            ++len;
                          }
                        } else {
                          len = it->second.size();
                          while (len > 0 && raw[len - 1] == '\0') {
                            --len;
                          }
                        }
                        objects::FlowPayload payload;
                        payload.mime_type = meta.mime_type;
                        payload.suggested_name = meta.suggested_name;
                        payload.bytes.assign(raw, raw + len);

                        auto sanitize_filename = [](std::string_view raw_name,
                                                    std::uint64_t tid) {
                          std::string base =
                              std::filesystem::path(raw_name).filename().string();
                          if (base.empty() || base == "." || base == "..") {
                            return "object_" + std::to_string(tid) + ".txt";
                          }
                          for (char &ch : base) {
                            if (ch == '/' || ch == '\\' || ch == '\0') ch = '_';
                          }
                          return base;
                        };

                        if (meta.target_id == "transformer-drop") {
                          if (auto res = flow_transformers.transform(payload)) {
                            const std::string safe_out = free_file_name(
                                *host_vfs, flow_exports_dir,
                                sanitize_filename(res->output_filename,
                                                  tf->transfer_id()));
                            const auto out_path =
                                (flow_exports_dir / safe_out).string();
                            if (host_vfs->write_bytes(out_path, res->output_bytes)) {
                              session.on_flow_item_received(safe_out, res->summary);
                            } else {
                              session.set_status("Could not save " + safe_out);
                            }
                          } else {
                            session.on_flow_transfer_finished(tf->transfer_id(),
                                                              meta.target_id);
                          }
                        } else {
                          const std::string fname = free_file_name(
                              *host_vfs, flow_exports_dir,
                              sanitize_filename(meta.suggested_name,
                                                tf->transfer_id()));
                          const auto out_path =
                              (flow_exports_dir / fname).string();
                          if (host_vfs->write_bytes(out_path, payload.bytes)) {
                            session.on_flow_item_received(fname,
                                                          "Shelf saved: " + fname);
                          } else {
                            session.set_status("Could not save " + fname);
                          }
                        }
                      } else {
                        session.set_status("Transfer cancelled or failed");
                      }
                      drop_shms.erase(it);
                      drop_meta.erase(tf->transfer_id());
                      refresh_shell_locked();
                    }
                  }
                }
              }
              continue;
            }

            if (rp.destination_client != 0) {
              if (auto cit = clients.find(rp.destination_client);
                  cit != clients.end()) {
                send_to_app(*cit->second->channel, std::move(rp.packet));
              }
            } else if (rp.destination_surface != 0) {
              if (auto oit = surface_owner.find(rp.destination_surface);
                  oit != surface_owner.end()) {
                if (auto cit = clients.find(oit->second);
                    cit != clients.end()) {
                  send_to_app(*cit->second->channel, std::move(rp.packet));
                }
              }
            } else {
              for (auto &[cid, sess] : clients) {
                ipc::Packet copy;
                copy.payload = rp.packet.payload;
                send_to_app(*sess->channel, std::move(copy));
              }
            }
          }
        }
      }
    });
  }

  if (!open_project_path.empty()) {
    std::lock_guard lock(state_mutex);
    open_project_locked(resolve_project_path(open_project_path));
  }

  if (ipc_server && app_launcher) {
    std::lock_guard lock(state_mutex);
    for (const auto *app : app_registry.autostart(apps_dir.string())) {
      const auto rq = apps::plan_object_open("app://" + app->id, "", app->id, app_registry, socket_path);
      if (!rq || !app_launcher->launch(*rq)) {
        std::cerr << "[WM] Failed to open " << app->id << " with the session\n";
      }
    }
  }

  // 6) Main Presentation Loop
  input::InputQueue host_input(static_cast<float>(session.viewport_width()),
                               static_cast<float>(session.viewport_height()));
  input::KeyRepeat key_repeat;
  // Which layout each window was left with ([keyboard] per_window).
  std::map<raster::SurfaceId, std::uint32_t> window_layouts;
  raster::SurfaceId keyboard_window = 0;
  bool search_was_open = false;
  auto last_time = std::chrono::steady_clock::now();
  int frames = 0;

  while (true) {
    if (display_backend && display_backend->should_close()) {
      break;
    }
    if (max_frames >= 0 && frames >= max_frames) {
      break;
    }

    const auto now = std::chrono::steady_clock::now();
    const float dt = std::chrono::duration<float>(now - last_time).count();
    last_time = now;

    if (display_backend) {
      display_backend->poll_events(host_input);
      const std::uint32_t bw = display_backend->width();
      const std::uint32_t bh = display_backend->height();
      if (bw > 0 && bh > 0 &&
          (bw != session.viewport_width() || bh != session.viewport_height())) {
        std::lock_guard lock(state_mutex);
        auto actions = session.set_viewport(bw, bh);
        if (!actions.empty()) {
          host_input.set_screen_bounds(static_cast<float>(bw),
                                       static_cast<float>(bh));
          wm_thread.set_screen_bounds(static_cast<float>(bw),
                                      static_cast<float>(bh));
          dispatch_actions_locked(std::move(actions));
          refresh_shell_locked();
        }
      }
    }
    if (now - last_hour_check > std::chrono::seconds(20)) {
      last_hour_check = now;
      std::lock_guard lock(state_mutex);
      if (auto actions = session.set_hour(local_hour()); !actions.empty()) {
        dispatch_actions_locked(std::move(actions));
        refresh_shell_locked();
      }
    }
    if (auto wp = wallpaper_ctl.tick(now)) {
      std::lock_guard lock(state_mutex);
      if (session.config().wallpaper_mode != "manual") {
        wm_thread.post_command([uri = *wp](raster::RasterEngine &eng,
                                           wm::WindowManager &) {
          eng.scene().shared_resources().invalidate_uri(uri);
        });
        session.set_source_wallpaper(*wp);
        session.add_available_wallpaper(*wp);
        refresh_shell_locked();
      }
    }
    if (wallpaper_ctl.status() != wallpaper_status) {
      wallpaper_status = wallpaper_ctl.status();
      if (!wallpaper_status.empty()) {
        std::cout << "[WM] " << wallpaper_status << "\n";
        std::lock_guard lock(state_mutex);
        session.set_status(wallpaper_status);
        refresh_shell_locked();
      }
    }
    if (libinput_src.is_open()) {
      host_input.ingest(libinput_src);
    }
    auto input_events = host_input.drain();
    for (const auto &ev : input_events) {
      key_repeat.note(ev, now);
    }
    key_repeat.tick(now, *keymap_service, input_events);
    {
      std::lock_guard lock(state_mutex);
      if (const bool open = session.is_search_open(); open != search_was_open) {
        search_was_open = open;
        // Whoever installs an app does not have to tell the desktop.
        if (open) ask_for_apps();
      }
      const auto &kb = session.config().keyboard;
      if (keyboard_changed.exchange(false)) {
        key_repeat.set(std::chrono::milliseconds(kb.repeat_delay_ms), kb.repeat_rate);
        window_layouts.clear();
#if defined(GIRAFFA_HAS_WAYLAND_SERVER)
        if (wl_frontend) wl_frontend->post(wayland::KeymapChanged{keymap_service->keymap_text()});
#endif
      }
      const auto front = session.focused_window();
      if (front != keyboard_window) {
        if (kb.per_window && front != 0) {
          window_layouts[keyboard_window] = keymap_service->layout_group();
          const auto it = window_layouts.find(front);
          keymap_service->choose_layout(it != window_layouts.end() ? it->second : 0);
        }
        keyboard_window = front != 0 || !kb.per_window ? front : keyboard_window;
      }
      const auto layouts = keymap_service->layouts();
      const auto &active = layouts[std::min<std::size_t>(keymap_service->layout_group(), layouts.size() - 1)];
      if (layouts.size() > 1 ? session.set_keyboard_layout(active.label, active.name)
                             : session.set_keyboard_layout({}, {})) {
        refresh_shell_locked();
      }
    }
    bool keys_kept = false; // by the shell: no app saw them
    for (auto &ev : input_events) {
      bool consumed = false;
      {
        std::lock_guard lock(state_mutex);
        // Renaming a workspace, the launcher, and Ctrl+K itself.
        std::vector<wm::SessionAction> input_actions;
        const bool was_renaming = session.is_renaming_workspace();
        consumed = session.handle_global_input(ev, input_actions);
        if (!input_actions.empty()) {
          dispatch_actions_locked(std::move(input_actions));
        }
        if (consumed || was_renaming != session.is_renaming_workspace()) {
          refresh_shell_locked();
        }
      }
      if (!consumed) {
        wm_thread.post_input(std::move(ev));
      } else {
        keys_kept |= std::holds_alternative<input::KeyInputEvent>(ev);
      }
    }

    const float tick_dt = std::max(1.0f / 240.0f, std::min(dt, 0.05f));
    wm_thread.post_command(
        [&, tick_dt](raster::RasterEngine &eng, wm::WindowManager &) {
          auto replies = eng.take_submitted_snapshots();
          if (!project_collector.active()) {
            return;
          }
          for (const auto &r : replies) {
            (void)project_collector.offer(r);
          }
          if (!project_collector.tick(tick_dt)) {
            return;
          }
          eng.cancel_state_snapshot(project_collector.snapshot_id());
          const auto snap = project_collector.finish();
          const auto target = std::exchange(project_save_target, std::nullopt);
          if (!target) {
            return;
          }
          const bool ok = snap.save_to_vfs(*host_vfs, target->full_path);
          std::lock_guard lock(save_results_mutex);
          save_results.emplace_back(ok, target->file_name);
        });
    wm_thread.post_tick(tick_dt);
    wm_thread.wait_idle();
#if defined(GIRAFFA_HAS_WAYLAND_SERVER)
    if (keys_kept && wl_frontend) {
      wl_frontend->post(wayland::RefreshModifiers{});
    }
#else
    (void)keys_kept;
#endif
    if (app_launcher) {
      const auto exited = app_launcher->reap_exited();
      const auto failed = app_launcher->take_failed();
      std::lock_guard lock(state_mutex);
      for (const auto &app_id : failed) {
        session.set_status("Failed to launch " + app_id);
        session.cancel_pending_widget_launch(app_id);
      }
      if (!pickers.empty()) {
        for (auto &p : pickers) {
          if (std::find(exited.begin(), exited.end(), p.pid) != exited.end()) {
            p.exited = now;
          }
        }
        // A moment later: its answer may still be on the way. After an answer
        // the token is spent and this does nothing.
        std::erase_if(pickers, [&](const RunningPicker &p) {
          const bool over = p.exited && now - *p.exited > std::chrono::seconds(1);
          if (over) cancel_pick_locked(p.token);
          return over;
        });
      }
    }

    {
      std::vector<std::pair<bool, std::string>> done;
      {
        std::lock_guard lock(save_results_mutex);
        done.swap(save_results);
      }
      if (!done.empty()) {
        std::lock_guard lock(state_mutex);
        for (const auto &[ok, fname] : done) {
          session.on_project_save_finished(ok, fname);
        }
        refresh_shell_locked();
      }
    }

    if (auto frame = wm_thread.latest_frame(); frame && frame->display_list) {
      if (display_backend) {
        display_backend->set_cursor(frame->cursor);
        if (!display_backend->present_display_list(*frame->display_list)) {
          // No picture (yet): nothing paces this loop now.
          std::this_thread::sleep_for(std::chrono::milliseconds(16));
        }
      }
    }

    ++frames;
    {
      std::lock_guard lock(state_mutex);
      session.set_frame_counter(static_cast<std::uint64_t>(frames));
      drain_shell_hooks_locked();
    }
    if (headless) {
      std::this_thread::sleep_for(std::chrono::milliseconds(16));
    }
  }

  {
    std::lock_guard lock(apps_mutex);
    apps_stop = true;
  }
  apps_wake.notify_one();
  apps_thread.join();
  stop_ipc.store(true);
  if (ipc_thread.joinable()) {
    ipc_thread.join();
  }
#if defined(GIRAFFA_HAS_WAYLAND_SERVER)
  if (wl_thread.joinable()) {
    wl_thread.join();
  }
#endif
  if (ipc_server) {
    ipc_server->close();
  }
  shell.detach();
  wm_thread.stop();
  if (display_backend) {
    display_backend->shutdown();
  }
  return 0;
}
