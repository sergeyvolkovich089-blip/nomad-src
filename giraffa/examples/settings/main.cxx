// Giraffa Settings: one window for the shell's settings and every page
// installed apps register (see settings_view.hxx).

#include "network_page.hxx"
#include "settings_view.hxx"
#include "users_page.hxx"

#include <giraffa/apps/app_registry.hxx>
#include <giraffa/apps/app_resources.hxx>
#include <giraffa/config/session_config.hxx>
#include <giraffa/config/settings_registry.hxx>
#include <giraffa/config/theme_engine.hxx>
#include <giraffa/display/connection.hxx>
#include <giraffa/display/surface.hxx>
#include <giraffa/input/events.hxx>
#include <giraffa/input/input_source.hxx>
#include <giraffa/vfs/vfs_backend.hxx>

#if defined(GIRAFFA_HAS_SESSION_IPC)
#include <giraffa/ipc/session_transport.hxx>
#endif

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace giraffa;

std::filesystem::path resolve_project_path(const std::filesystem::path &p) {
  if (p.is_absolute()) return p;
  return std::filesystem::path(GIRAFFA_PROJECT_ROOT) / p;
}

std::string env_or(const char *name, std::string fallback) {
  const char *v = std::getenv(name);
  return (v != nullptr && v[0] != '\0') ? std::string(v) : std::move(fallback);
}

config::ConfigDocument read_doc(const vfs::IVfsBackend &fs, const std::string &path) {
  config::ConfigDocument doc;
  if (const auto bytes = fs.read_bytes(path)) {
    (void)doc.parse(std::string_view(reinterpret_cast<const char *>(bytes->data()),
                                     bytes->size()));
  }
  return doc;
}

bool write_doc(vfs::IVfsBackend &fs, const std::string &path,
               const config::ConfigDocument &doc) {
  const auto dir = std::filesystem::path(path).parent_path().string();
  if (!dir.empty()) (void)fs.mkdir_p(dir);
  const std::string text = "# Written by Giraffa Settings.\n" + doc.serialize();
  return fs.write_bytes(path, std::span<const std::uint8_t>(
                                  reinterpret_cast<const std::uint8_t *>(text.data()),
                                  text.size()));
}

/// A page that talks to a server of the system.
settings::PageStore live_page(std::string id, std::string title, std::string description,
                              std::shared_ptr<settings::ILivePage> page) {
  settings::PageStore ps;
  ps.page.id = std::move(id);
  ps.page.title = std::move(title);
  ps.page.description = std::move(description);
  ps.page.category = config::kSettingsClassSystem;
  ps.live = std::move(page);
  return ps;
}

} // namespace

int main(int argc, char **argv) {
  std::string socket_path = env_or("GIRAFFA_DISPLAY", "/tmp/giraffa-display.sock");
  std::string config_path = env_or("GIRAFFA_CONFIG", "config/session.conf");
  bool run_once = false;
  std::string first_page; // an id, as "shell.keyboard"
  std::vector<std::string> pressed; // on it, before the first picture: to look at a page as it is in use
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--socket" && i + 1 < argc) {
      socket_path = argv[++i];
    } else if (arg == "--config" && i + 1 < argc) {
      config_path = argv[++i];
    } else if (arg == "--page" && i + 1 < argc) {
      first_page = argv[++i];
    } else if (arg == "--press" && i + 1 < argc) {
      pressed.emplace_back(argv[++i]);
    } else if (arg == "--once") {
      run_once = true;
    }
  }

#if !defined(GIRAFFA_HAS_SESSION_IPC)
  std::cerr << "[giraffa_settings] Built without IPC support.\n";
  return 1;
#else
  auto fs = vfs::create_local_fs_vfs();

  // ---- The shell's pages: session.conf below, overrides on top ----------
  const auto cfg_path = resolve_project_path(config_path).string();
  const config::ConfigDocument session_doc = read_doc(*fs, cfg_path);
  const auto cfg = config::SessionConfig::from_document(session_doc);
  const std::string pdir =
      cfg.projects_dir.empty() ? ".giraffa_state/projects" : cfg.projects_dir;
  const std::string state_dir = env_or(
      "GIRAFFA_STATE_DIR",
      resolve_project_path(pdir).lexically_normal().parent_path().string());
  const std::string overrides_path = config::shell_overrides_path(state_dir);
  const config::ConfigDocument overrides = read_doc(*fs, overrides_path);

  settings::SettingsModel model;
  const std::string tdir = cfg.themes_dir.empty() ? "themes" : cfg.themes_dir;
  const auto themes = config::ThemeLibrary::of_session(resolve_project_path(tdir).string(), state_dir).list();
  config::ShellChoices offered{themes, {}};
  for (auto &l : input::all_layouts()) offered.layouts.emplace_back(std::move(l.id), std::move(l.name));
  for (auto &page : config::shell_settings_pages(offered)) {
    settings::PageStore ps;
    ps.base = session_doc;
    ps.path = overrides_path;
    ps.page = std::move(page);
    settings::load_page(ps, overrides);
    model.pages.push_back(std::move(ps));
  }

  // ---- What the system's servers keep -------------------------------------
  if (auto network = settings::system_network()) {
    model.pages.push_back(live_page("shell.network", "Network", "The address of this computer.",
                                    std::make_shared<settings::NetworkPage>(std::move(network))));
  }

  if (auto accounts = settings::system_accounts()) {
    model.pages.push_back(live_page("shell.users", "Users", "Who may log in here, and what their programs may do.",
                                    std::make_shared<settings::UsersPage>(std::move(accounts))));
  }

  // ---- Pages installed apps register -------------------------------------
  apps::AppRegistry registry;
  std::vector<std::pair<std::string, std::string>> sidecars;
  {
    const std::filesystem::path apps_dir =
        cfg.apps_dir.empty() ? std::filesystem::path(GIRAFFA_DEFAULT_APPS_DIR)
                             : resolve_project_path(cfg.apps_dir);
    auto data_dirs = apps::XdgAppResources::default_data_dirs();
    std::vector<std::string> manifest_dirs{apps_dir.string()};
    for (std::size_t i = 1; i < data_dirs.size(); ++i) {
      manifest_dirs.push_back(data_dirs[i] + "/giraffa/apps");
    }
    if (!data_dirs.empty()) {
      manifest_dirs.push_back(data_dirs.front() + "/giraffa/apps");
    }
    for (const auto &dir : manifest_dirs) {
      if (!fs->is_directory(dir)) continue;
      for (const auto &e : fs->list_dir(dir)) {
        constexpr std::string_view kExt = ".giraffa-settings";
        if (e.kind != vfs::EntryKind::File || e.name.size() <= kExt.size() ||
            !e.name.ends_with(kExt)) {
          continue;
        }
        if (const auto bytes = fs->read_bytes(e.full_path); bytes && bytes->size() < 64 * 1024) {
          sidecars.emplace_back(e.name.substr(0, e.name.size() - kExt.size()),
                                std::string(bytes->begin(), bytes->end()));
        }
      }
    }
    apps::XdgAppResources res(*fs, std::move(manifest_dirs), std::move(data_dirs));
    (void)registry.load_from(res);
  }
  for (auto &page : settings::collect_app_pages(registry.all(), sidecars)) {
    settings::PageStore ps;
    ps.path = config::settings_store_path(state_dir, page.id);
    ps.page = std::move(page);
    settings::load_page(ps, read_doc(*fs, ps.path));
    model.pages.push_back(std::move(ps));
  }

  // ---- Window --------------------------------------------------------------
  auto channel = ipc::connect_session(socket_path);
  if (!channel) {
    std::cerr << "[giraffa_settings] Failed to connect to " << socket_path << "\n";
    return 1;
  }
  auto shm = ipc::create_session_shm_allocator();
  display::Connection conn(std::move(channel), shm);
  if (!conn.handshake("giraffa-settings")) {
    std::cerr << "[giraffa_settings] Handshake failed.\n";
    return 1;
  }
  display::SurfaceCreateDesc desc;
  desc.mode = protocol::SurfaceMode::Document;
  desc.role = protocol::SurfaceRole::Toplevel;
  desc.decoration = protocol::DecorationMode::Themed;
  desc.width = 780;
  desc.height = 540;
  desc.title = "Settings";
  desc.app_id = "giraffa-settings";
  desc.want_raw_input = true;
  auto surf_opt = conn.create_surface(desc);
  if (!surf_opt) {
    std::cerr << "[giraffa_settings] create_surface failed.\n";
    return 1;
  }
  display::Surface surface = std::move(*surf_opt);

  settings::ViewState view;
  if (!model.pages.empty()) view.page = settings::sidebar_order(model).front();
  for (std::size_t i = 0; i < model.pages.size(); ++i) {
    if (model.pages[i].page.id == first_page) view.page = i;
  }
  for (const auto &id : pressed) (void)settings::handle_click(model, view, id);
  std::uint64_t frame_token = 1;
  bool running = true;
  bool got_frame_done = false;
  const std::string css(settings::settings_css());

  auto repaint = [&]() {
    if (view.page < model.pages.size()) { // others write these files too
      auto &ps = model.pages[view.page];
      if (!ps.live) settings::load_page(ps, read_doc(*fs, ps.path));
    }
    (void)surface.load_document(settings::build_settings_html(model, view), css, {},
                                std::nullopt, "page " + std::to_string(view.page));
    (void)surface.commit(frame_token++);
  };

  auto save_page = [&](std::size_t i) {
    if (i >= model.pages.size()) return;
    const auto &ps = model.pages[i];
    const bool ok =
        !ps.path.empty() &&
        write_doc(*fs, ps.path, settings::with_changes(ps, read_doc(*fs, ps.path)));
    if (!ok) {
      view.note = "Could not save " + ps.page.title;
      return;
    }
    (void)conn.open_object(settings::notify_uri_for(ps));
  };

  // Powerbox requests in flight: request id -> (page, field).
  std::uint64_t next_pick = 1;
  std::vector<std::pair<std::uint64_t, std::pair<std::size_t, std::size_t>>> picks;

  auto run = [&](settings::Command cmd) {
    if (cmd.kind == settings::CommandKind::None) return;
    if (cmd.kind == settings::CommandKind::Save) save_page(cmd.page);
    if (cmd.kind == settings::CommandKind::Pick) {
      const auto &f = model.pages[cmd.page].page.fields[cmd.field];
      std::vector<std::string> accept;
      if (f.picker != "folder" && f.picker != "*") {
        std::string_view rest = f.picker;
        while (!rest.empty()) {
          const auto comma = rest.find(',');
          std::string_view tok = rest.substr(0, comma);
          while (!tok.empty() && (tok.front() == ' ' || tok.front() == '\t')) tok.remove_prefix(1);
          while (!tok.empty() && (tok.back() == ' ' || tok.back() == '\t')) tok.remove_suffix(1);
          if (!tok.empty()) accept.emplace_back(tok);
          if (comma == std::string_view::npos) break;
          rest.remove_prefix(comma + 1);
        }
      }
      const std::uint64_t id = next_pick++;
      picks.push_back({id, {cmd.page, cmd.field}});
      (void)conn.request_file_pick(id, f.label, accept, f.picker == "folder");
      view.note = "Choose in the window that opened...";
    }
    repaint();
  };

  display::EventCallbacks cb;
  cb.on_frame_done = [&](const display::FrameDoneInfo &fd) {
    if (fd.surface_id == surface.id()) got_frame_done = true;
  };
  cb.on_configure = [&](const display::ConfigureInfo &ci) {
    if (ci.surface_id == surface.id()) {
      (void)surface.ack_configure(ci.serial);
      (void)surface.commit(frame_token++);
    }
  };
  cb.on_surface_closed = [&](display::SurfaceId sid) {
    if (sid == surface.id()) running = false;
  };
  cb.on_ui_event = [&](const display::UiEventInfo &ev) {
    if (ev.surface_id == surface.id() && ev.kind == protocol::UiEventKind::Click) {
      run(settings::handle_click(model, view, ev.target_id));
    }
  };
  cb.on_input_event = [&](const protocol::InputEvent &ev) {
    if (const auto *ke = ev.payload_as_KeyEvent()) {
      const auto key = ui::key_of(ke->key(), ke->modifiers());
      const bool once = key == settings::Key::Enter || key == settings::Key::Escape;
      if (ke->state() == protocol::KeyState::Pressed ||
          (ke->state() == protocol::KeyState::Repeat && !once)) {
        run(settings::handle_key(model, view, key));
      }
    } else if (const auto *ti = ev.payload_as_TextInput(); ti && ti->utf8()) {
      run(settings::handle_text(model, view, ti->utf8()->string_view()));
    }
  };
  cb.on_file_picked = [&](std::uint64_t id, const std::string &uri) {
    const auto it = std::find_if(picks.begin(), picks.end(),
                                 [id](const auto &p) { return p.first == id; });
    if (it == picks.end()) return;
    const auto [page, field] = it->second;
    picks.erase(it);
    view.note.clear();
    const auto cmd = settings::apply_picked(model, view, page, field, uri);
    run(cmd);
    if (cmd.kind == settings::CommandKind::None) repaint();
  };
  conn.set_callbacks(std::move(cb));
  repaint();

  const auto start = std::chrono::steady_clock::now();
  constexpr auto kAskAgain = std::chrono::milliseconds(700);
  auto asked = start;
  while (running && conn.is_open()) {
    if (const auto now = std::chrono::steady_clock::now(); now - asked >= kAskAgain && view.page < model.pages.size()) {
      asked = now;
      if (const auto &live = model.pages[view.page].live; live && live->refresh()) repaint();
    }
    const auto st = conn.poll_once(16);
    if (st == ipc::TransportStatus::Closed || st == ipc::TransportStatus::Error) break;
    (void)conn.dispatch_pending();
    if (run_once) {
      if (got_frame_done) {
        std::cout << "[giraffa_settings] --once completed (" << model.pages.size()
                  << " pages).\n";
        break;
      }
      if (std::chrono::steady_clock::now() - start > std::chrono::seconds(5)) {
        std::cerr << "[giraffa_settings] Timed out waiting for FrameDone.\n";
        return 2;
      }
    }
  }
  surface.destroy();
  conn.close();
  return 0;
#endif
}
