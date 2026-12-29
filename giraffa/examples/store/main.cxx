// The store: programs, widgets and themes from repositories, over srv-pkg.

#include "store.hxx"
#include "store_view.hxx"
#if !defined(__nomad__)
#include "packages_demo.hxx"
#endif

#include <foundation/files.hxx>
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

namespace {

using namespace giraffa;
using namespace std::chrono_literals;

std::unique_ptr<store::IPackages> packages() {
#if defined(__nomad__)
  return store::system_packages();
#else
  const char *role = std::getenv("GIRAFFA_DEMO_SYSTEM");
  if (role == nullptr) return nullptr;
  using May = store::IPackages::May;
  auto demo = std::make_unique<store::DemoPackages>(std::string_view(role) == "admin" ? May::Change : May::Look, 1500ms);
  const auto folder = foundation::files::join(foundation::files::folder(foundation::files::Place::Temporary), "giraffa-store-demo");
  const auto key = store::make_demo_repository(folder);
  if (std::string_view(std::getenv("GIRAFFA_DEMO_EMPTY") ? "1" : "") != "1") {
    (void)demo->set_repository(foundation::files::join(folder, "index"), folder, key);
    demo->put("notebook", "1.9", "app");
    demo->put("ledger", "3.0", "app");
    demo->put("chalk", "1.0", "theme");
  }
  return demo;
#endif
}

} // namespace

int main(int argc, char **argv) {
  const char *display = std::getenv("GIRAFFA_DISPLAY");
  std::string socket_path = display != nullptr && *display != '\0' ? display : "/tmp/giraffa-display.sock";
  // What to press and type once the lists are there: to look at a page as it is in use.
  std::vector<std::pair<bool, std::string>> steps;
  for (int i = 1; i + 1 < argc; ++i) {
    const std::string_view arg = argv[i];
    if (arg == "--socket") socket_path = argv[++i];
    else if (arg == "--press" || arg == "--type") steps.emplace_back(arg == "--press", argv[i + 1]), ++i;
  }

#if !defined(GIRAFFA_HAS_SESSION_IPC)
  std::cerr << "[giraffa_store] Built without IPC support.\n";
  return 1;
#else
  auto channel = ipc::connect_session(socket_path);
  if (!channel) {
    std::cerr << "[giraffa_store] Failed to connect to " << socket_path << "\n";
    return 1;
  }
  display::Connection conn(std::move(channel), ipc::create_session_shm_allocator());
  if (!conn.handshake("giraffa-store")) {
    std::cerr << "[giraffa_store] Handshake failed.\n";
    return 1;
  }
  display::SurfaceCreateDesc desc;
  desc.mode = protocol::SurfaceMode::Document;
  desc.role = protocol::SurfaceRole::Toplevel;
  desc.decoration = protocol::DecorationMode::Themed;
  desc.width = 960;
  desc.height = 660;
  desc.title = "Store";
  desc.app_id = "giraffa-store";
  desc.want_raw_input = true;
  auto made = conn.create_surface(desc);
  if (!made) {
    std::cerr << "[giraffa_store] create_surface failed.\n";
    return 1;
  }
  display::Surface surface = std::move(*made);

  foundation::RunLoop loop;
  store::StoreView view;
  bool dirty = true;
  std::uint64_t frame = 1;

  store::Store::Listener listener;
  listener.changed = [&] { dirty = true; };
  listener.picture = [&](const std::string &address, const foundation::Data &bytes, bool svg) {
    (void)surface.register_resource_inline(address, svg ? protocol::ResourceKind::Svg : protocol::ResourceKind::Image, bytes);
  };
  listener.programs_changed = [&] { (void)conn.open_object("shell://apps/changed"); };
  store::Store store(loop, packages(), foundation::files::join(foundation::files::folder(foundation::files::Place::Cache), "giraffa-store"),
                     std::move(listener));

  const auto draw = [&] {
    dirty = false;
    store::Catalog::Entries wanted;
    const auto page = view.html(store.state(), wanted);
    (void)surface.load_document(page, store::StoreView::css(), {}, std::nullopt, view.key());
    (void)surface.commit(frame++);
    for (const auto *entry : wanted) store.want_picture(*entry);
  };

  std::string page = view.key();
  const auto run = [&](const store::Command &command) {
    if (auto now = view.key(); now != page) {
      page = std::move(now);
      store.hush();
    }
    using Kind = store::Command::Kind;
    switch (command.kind) {
    case Kind::None: return;
    case Kind::Redraw: break;
    case Kind::Install: store.install(command.names); break;
    case Kind::Remove: store.remove(command.what); break;
    case Kind::Cancel: store.cancel(command.what); break;
    case Kind::Open: (void)conn.open_object("app://" + command.what, "", command.what); break;
    case Kind::Place: (void)conn.open_object("shell://widget/" + command.what); break;
    case Kind::Themes: (void)conn.open_object("app://giraffa-settings", "", "giraffa-settings"); break;
    case Kind::Ask: store.ask_repository(command.what); break;
    case Kind::Accept: store.accept_offer(); break;
    case Kind::Drop: store.drop_offer(); break;
    case Kind::Forget: store.forget(command.what); break;
    case Kind::Refresh: store.refresh(true); break;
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
    if (event.surface_id == surface.id() && event.kind == protocol::UiEventKind::Click) run(view.click(store.state(), event.target_id));
  };
  on.on_input_event = [&](const protocol::InputEvent &event) {
    if (const auto *key = event.payload_as_KeyEvent()) {
      if (key->state() != protocol::KeyState::Released) run(view.press(store.state(), ui::key_of(key->key(), key->modifiers())));
    } else if (const auto *text = event.payload_as_TextInput(); text != nullptr && text->utf8() != nullptr) {
      run(view.type(text->utf8()->string_view()));
    }
  };
  conn.set_callbacks(std::move(on));

  loop.set_wait([&](int ms) {
    const auto status = conn.poll_once(std::min(ms, 50));
    if (status == ipc::TransportStatus::Closed || status == ipc::TransportStatus::Error || !conn.is_open()) return false;
    (void)conn.dispatch_pending();
    return true;
  });
  // Drawn at this pace at most, whatever happens in between.
  const auto drawing = loop.every(16ms, [&] {
    if (dirty) draw();
  });
  const auto looking = loop.every(3s, [&] { store.look(); });
  const auto acting = loop.every(300ms, [&] {
    if (steps.empty()) return;
    const auto [press, what] = steps.front();
    steps.erase(steps.begin());
    run(press ? view.click(store.state(), what) : view.type(what));
  });
  store.start();
  loop.run();

  surface.destroy();
  conn.close();
  return 0;
#endif
}
