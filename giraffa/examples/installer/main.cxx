// The installer: puts Nomad on a disk, over the file server's plane for it.

#include "installer_view.hxx"
#if !defined(__nomad__)
#include "system_demo.hxx"
#endif

#include <foundation/run_loop.hxx>
#include <giraffa/display/connection.hxx>
#include <giraffa/display/surface.hxx>
#if defined(GIRAFFA_HAS_SESSION_IPC)
#include <giraffa/ipc/session_transport.hxx>
#endif

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

int main(int argc, char **argv) {
  using namespace giraffa;
  using namespace std::chrono_literals;
  const char *display = std::getenv("GIRAFFA_DISPLAY");
  std::string socket_path = display != nullptr && *display != '\0' ? display : "/tmp/giraffa-display.sock";
  for (int i = 1; i + 1 < argc; ++i) {
    if (std::string_view(argv[i]) == "--socket") socket_path = argv[++i];
  }

#if !defined(GIRAFFA_HAS_SESSION_IPC)
  std::cerr << "[giraffa_installer] Built without IPC support.\n";
  return 1;
#else
#if defined(__nomad__)
  auto system = installer::this_system();
#else
  installer::DemoSystem demo(60ms);
  demo.add_machine();
  auto system = demo.system();
  // What to press once the disks are there: to look at a page as it is in use.
  std::vector<std::string> steps;
  for (int i = 1; i + 1 < argc; ++i) {
    if (std::string_view(argv[i]) == "--press") steps.emplace_back(argv[++i]);
  }
#endif
  auto channel = ipc::connect_session(socket_path);
  if (!channel) {
    std::cerr << "[giraffa_installer] Failed to connect to " << socket_path << "\n";
    return 1;
  }
  display::Connection conn(std::move(channel), ipc::create_session_shm_allocator());
  if (!conn.handshake("giraffa-installer")) {
    std::cerr << "[giraffa_installer] Handshake failed.\n";
    return 1;
  }
  display::SurfaceCreateDesc desc;
  desc.mode = protocol::SurfaceMode::Document;
  desc.role = protocol::SurfaceRole::Toplevel;
  desc.decoration = protocol::DecorationMode::Themed;
  desc.width = 780;
  desc.height = 660;
  desc.title = "Install Nomad";
  desc.app_id = "giraffa-installer";
  desc.want_raw_input = true;
  auto made = conn.create_surface(desc);
  if (!made) {
    std::cerr << "[giraffa_installer] create_surface failed.\n";
    return 1;
  }
  display::Surface surface = std::move(*made);

  foundation::RunLoop loop;
  installer::InstallerView view;
  bool dirty = true;
  std::uint64_t frame = 1;
  installer::Installer installer(loop, std::move(system), [&] { dirty = true; });

  const auto run = [&](const installer::Command &command) {
    using Kind = installer::Command::Kind;
    switch (command.kind) {
    case Kind::None: return;
    case Kind::Redraw: break;
    case Kind::Look: installer.look(); break;
    case Kind::Install: installer.install(command.id, command.by_default); break;
    case Kind::Stop: installer.stop(); break;
    case Kind::Close: loop.stop(); break;
    }
    dirty = true;
  };

  display::EventCallbacks on;
  on.on_configure = [&](const display::ConfigureInfo &info) {
    if (info.surface_id != surface.id()) return;
    (void)surface.ack_configure(info.serial);
    (void)surface.commit(frame++);
  };
  on.on_surface_closed = [&](display::SurfaceId id) {
    if (id == surface.id()) loop.stop();
  };
  on.on_ui_event = [&](const display::UiEventInfo &event) {
    if (event.surface_id == surface.id() && event.kind == protocol::UiEventKind::Click) run(view.click(installer.state(), event.target_id));
  };
  on.on_input_event = [&](const protocol::InputEvent &event) {
    if (const auto *key = event.payload_as_KeyEvent(); key != nullptr && key->state() != protocol::KeyState::Released) {
      run(view.press(installer.state(), ui::key_of(key->key(), key->modifiers())));
    }
  };
  conn.set_callbacks(std::move(on));

  loop.set_wait([&](int ms) {
    const auto status = conn.poll_once(std::min(ms, 50));
    if (status == ipc::TransportStatus::Closed || status == ipc::TransportStatus::Error || !conn.is_open()) return false;
    (void)conn.dispatch_pending();
    return true;
  });
  const auto drawing = loop.every(16ms, [&] {
    if (!std::exchange(dirty, false)) return;
    (void)surface.load_document(view.html(installer.state()), installer::InstallerView::css(), {}, std::nullopt, view.key(installer.state()));
    (void)surface.commit(frame++);
  });
  const auto looking = loop.every(2s, [&] { installer.refresh(); });
#if !defined(__nomad__)
  const auto acting = loop.every(300ms, [&] {
    if (steps.empty()) return;
    const auto what = steps.front();
    steps.erase(steps.begin());
    run(view.click(installer.state(), what));
  });
#endif
  installer.look();
  loop.run();

  surface.destroy();
  conn.close();
  return 0;
#endif
}
