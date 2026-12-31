// Multi-client isolation: per-connection surface id ranges, ownership checks
// and direct (non-broadcast) replies.
#include <algorithm>
#include <giraffa/display.hxx>
#include <giraffa/ipc/shared_memory.hxx>
#include <giraffa/ipc/transport.hxx>
#include <giraffa/protocol/codec.hxx>
#include <giraffa/raster.hxx>

#include <cstdlib>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace {

using namespace giraffa;

void require(bool cond, const char *expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] line " << line << ": " << expr << '\n';
    std::exit(1);
  }
}

#define CHECK(expr) require((expr), #expr, __LINE__)

struct Client {
  raster::ClientId id = 0;
  std::unique_ptr<ipc::ITransportChannel> server_end;
  std::unique_ptr<display::Connection> conn;
  std::vector<display::Surface> surfaces;
  std::vector<display::ErrorInfo> errors;
  std::size_t welcomes = 0;
};

/// One RasterEngine serving several in-memory connections, routed like main.cxx.
struct Server {
  std::shared_ptr<ipc::ISharedMemoryAllocator> shm =
      ipc::create_in_memory_shm_allocator();
  raster::RasterEngine engine{shm};
  std::map<raster::ClientId, Client> clients;
  std::size_t broadcasts = 0;

  Client &connect(raster::ClientId id) {
    auto pair = ipc::create_in_memory_transport_pair();
    Client c;
    c.id = id;
    c.server_end = std::move(pair.server);
    c.conn = std::make_unique<display::Connection>(std::move(pair.client), shm);
    auto &ref = clients.emplace(id, std::move(c)).first->second;
    ref.conn->callbacks().on_error = [&ref](const display::ErrorInfo &e) {
      ref.errors.push_back(e);
    };
    ref.conn->callbacks().on_welcome = [&ref](const display::WelcomeInfo &) {
      ++ref.welcomes;
    };
    return ref;
  }

  void route(raster::RoutedPacket &&rp) {
    raster::ClientId to = rp.destination_client;
    if (to == 0 && rp.destination_surface != 0) {
      to = raster::client_of_surface(rp.destination_surface);
    }
    if (to == 0) {
      ++broadcasts;
      for (auto &[cid, c] : clients) {
        ipc::Packet copy;
        copy.payload = rp.packet.payload;
        CHECK(c.server_end->send(std::move(copy)) == ipc::TransportStatus::Ok);
      }
      return;
    }
    auto it = clients.find(to);
    CHECK(it != clients.end());
    CHECK(it->second.server_end->send(std::move(rp.packet)) ==
          ipc::TransportStatus::Ok);
  }

  /// Server handles everything queued, then every client dispatches.
  void pump() {
    for (auto &[cid, c] : clients) {
      ipc::Packet pkt;
      std::vector<raster::RoutedPacket> out;
      while (c.server_end->recv(pkt, 0) == ipc::TransportStatus::Ok) {
        (void)engine.handle_client_packet_routed(std::move(pkt), out, 0, cid);
      }
      for (auto &rp : out) {
        route(std::move(rp));
      }
    }
    for (auto &[cid, c] : clients) {
      c.conn->dispatch_pending();
    }
  }

  void hello(Client &c) {
    flatbuffers::FlatBufferBuilder b(64);
    const auto name = b.CreateString("client-" + std::to_string(c.id));
    const auto h = protocol::CreateHello(b, protocol::kProtocolVersion, name, 0);
    CHECK(c.conn->send_client_envelope(b, protocol::ClientMessage::Hello,
                                       h.Union()) == ipc::TransportStatus::Ok);
    pump();
  }

  raster::SurfaceId create(Client &c, std::string title) {
    auto s = c.conn->create_document_surface(200, 100, title);
    CHECK(s.has_value());
    const auto id = s->id();
    c.surfaces.push_back(std::move(*s));
    pump();
    return id;
  }
};

void test_distinct_ranges_and_direct_welcome() {
  std::cout << "1) Each connection gets its own surface id range...\n";
  Server srv;
  auto &a = srv.connect(1);
  auto &b = srv.connect(2);
  srv.hello(a);
  srv.hello(b);
  // Welcome went only to its own connection (no broadcast).
  CHECK(a.welcomes == 1 && b.welcomes == 1);
  CHECK(srv.broadcasts == 0);

  const auto sa = srv.create(a, "A");
  const auto sb = srv.create(b, "B");
  CHECK(sa != sb);
  CHECK(sa == raster::surface_id_base(1) + 1);
  CHECK(sb == raster::surface_id_base(2) + 1);
  CHECK(raster::client_of_surface(sa) == 1);
  CHECK(raster::client_of_surface(sb) == 2);
  CHECK(srv.engine.find_window(sa) != nullptr);
  CHECK(srv.engine.find_window(sb) != nullptr);
  CHECK(a.errors.empty() && b.errors.empty());
  std::cout << "   [PASS] ids " << std::hex << sa << " / " << sb << std::dec
            << ", Welcome delivered directly\n";
}

void test_foreign_surface_rejected() {
  std::cout << "2) A client cannot touch another client's surface...\n";
  Server srv;
  auto &a = srv.connect(1);
  auto &b = srv.connect(2);
  srv.hello(a);
  srv.hello(b);
  const auto sa = srv.create(a, "Victim");

  // Client B forges a SetSurfaceTitle for A's surface.
  {
    flatbuffers::FlatBufferBuilder fb(64);
    const auto t = fb.CreateString("pwned");
    const auto req = protocol::CreateSetSurfaceTitle(fb, sa, t);
    CHECK(b.conn->send_client_envelope(
              fb, protocol::ClientMessage::SetSurfaceTitle, req.Union()) ==
          ipc::TransportStatus::Ok);
  }
  // …and a DestroySurface.
  {
    flatbuffers::FlatBufferBuilder fb(64);
    const auto req = protocol::CreateDestroySurface(fb, sa);
    CHECK(b.conn->send_client_envelope(
              fb, protocol::ClientMessage::DestroySurface, req.Union()) ==
          ipc::TransportStatus::Ok);
  }
  srv.pump();
  CHECK(b.errors.size() == 2);
  CHECK(b.errors[0].code == protocol::ProtocolErrorCode::InvalidSurface);
  CHECK(a.errors.empty()); // errors are not broadcast to the victim
  const auto *win = srv.engine.find_window(sa);
  CHECK(win != nullptr);
  CHECK(win->title == "Victim");

  // Creating a surface outside its own range is rejected too.
  {
    flatbuffers::FlatBufferBuilder fb(64);
    const protocol::Size size(10, 10);
    const auto req = protocol::CreateCreateSurface(
        fb, raster::surface_id_base(1) + 77, protocol::SurfaceMode::Document,
        protocol::SurfaceRole::Toplevel, &size);
    CHECK(b.conn->send_client_envelope(
              fb, protocol::ClientMessage::CreateSurface, req.Union()) ==
          ipc::TransportStatus::Ok);
  }
  srv.pump();
  CHECK(b.errors.size() == 3);
  CHECK(srv.engine.find_window(raster::surface_id_base(1) + 77) == nullptr);

  // The owner can still use its surface.
  CHECK(a.surfaces[0].set_title("Renamed") == ipc::TransportStatus::Ok);
  srv.pump();
  CHECK(a.errors.empty());
  CHECK(srv.engine.find_window(sa)->title == "Renamed");
  std::cout << "   [PASS] foreign title/destroy/create rejected, owner unaffected\n";
}

void test_in_process_client_zero_unrestricted() {
  std::cout << "3) Client 0 (in-process) keeps legacy ids from 1...\n";
  Server srv;
  auto &z = srv.connect(0);
  srv.hello(z);
  const auto sid = srv.create(z, "Legacy");
  CHECK(sid == 1);
  CHECK(z.errors.empty());
  std::cout << "   [PASS] legacy range\n";
}

} // namespace

void test_shell_items_owned_and_activation_direct() {
  std::cout << "4) Shell items are stamped with their connection; clicks go back to it only...\n";
  Server srv;
  auto &a = srv.connect(1);
  auto &b = srv.connect(2);
  srv.hello(a);
  srv.hello(b);
  std::vector<std::string> a_got, b_got;
  a.conn->callbacks().on_shell_item_activated = [&](const std::string &id) {
    a_got.push_back(id);
  };
  b.conn->callbacks().on_shell_item_activated = [&](const std::string &id) {
    b_got.push_back(id);
  };

  display::ShellItemDesc item;
  item.item_id = "status";
  item.icon = "build";
  item.label = "Build";
  item.value = std::string(300, 'x'); // clipped by the engine
  item.active = true;
  CHECK(a.conn->publish_shell_item(item) == ipc::TransportStatus::Ok);
  item.quick_settings = true;
  item.value = "B";
  CHECK(b.conn->publish_shell_item(item) == ipc::TransportStatus::Ok); // same id
  CHECK(b.conn->remove_shell_item("status") == ipc::TransportStatus::Ok);
  srv.pump();
  const auto ups = srv.engine.take_shell_item_updates();
  CHECK(ups.size() == 3);
  CHECK(ups[0].client == 1 && ups[0].item_id == "status" && !ups[0].quick_settings);
  CHECK(ups[0].active && ups[0].icon == "build" && ups[0].value.size() <= 96);
  CHECK(ups[1].client == 2 && ups[1].quick_settings && ups[1].value == "B");
  CHECK(ups[2].client == 2 && ups[2].remove); // B removes only its own copy
  CHECK(srv.engine.take_shell_item_updates().empty());

  // Empty id is refused with an error to the sender only.
  item.item_id.clear();
  CHECK(a.conn->publish_shell_item(item) == ipc::TransportStatus::Ok);
  srv.pump();
  CHECK(srv.engine.take_shell_item_updates().empty());
  CHECK(a.errors.size() == 1 && b.errors.empty());

  // Activation: delivered to A only, never broadcast.
  const auto before = srv.broadcasts;
  srv.engine.notify_shell_item_activated(1, "status");
  std::vector<raster::RoutedPacket> out;
  srv.engine.drain_pending_outgoing(out);
  CHECK(out.size() == 1 && out[0].destination_client == 1);
  for (auto &rp : out) srv.route(std::move(rp));
  srv.pump();
  CHECK(srv.broadcasts == before);
  CHECK(a_got == std::vector<std::string>{"status"});
  CHECK(b_got.empty());
  // In-process publisher (client 0): nothing to notify.
  srv.engine.notify_shell_item_activated(0, "x");
  out.clear();
  srv.engine.drain_pending_outgoing(out);
  CHECK(out.empty());
  std::cout << "   [PASS] items keyed per connection, activation direct\n";
}

void test_settings_changed_direct() {
  std::cout << "5) SettingsChanged reaches only the app it is for...\n";
  Server srv;
  auto &a = srv.connect(1);
  auto &b = srv.connect(2);
  srv.hello(a);
  srv.hello(b);
  std::vector<std::string> a_got, b_got;
  a.conn->callbacks().on_settings_changed = [&](const std::string &id) { a_got.push_back(id); };
  b.conn->callbacks().on_settings_changed = [&](const std::string &id) { b_got.push_back(id); };
  const auto before = srv.broadcasts;
  srv.engine.notify_settings_changed(2, "giraffa-widget-clock");
  srv.engine.notify_settings_changed(0, "x"); // no connection: dropped
  std::vector<raster::RoutedPacket> out;
  srv.engine.drain_pending_outgoing(out);
  CHECK(out.size() == 1 && out[0].destination_client == 2);
  for (auto &rp : out) srv.route(std::move(rp));
  srv.pump();
  CHECK(srv.broadcasts == before);
  CHECK(a_got.empty());
  CHECK(b_got == std::vector<std::string>{"giraffa-widget-clock"});
  std::cout << "   [PASS] direct delivery, no broadcast\n";
}

void test_file_pick_messages() {
  std::cout << "6) Powerbox file pick: stamped requests, answer to the asker only...\n";
  Server srv;
  auto &app = srv.connect(1);
  auto &picker = srv.connect(2);
  srv.hello(app);
  srv.hello(picker);
  std::vector<std::pair<std::uint64_t, std::string>> app_got, picker_got;
  app.conn->callbacks().on_file_picked = [&](std::uint64_t id, const std::string &uri) {
    app_got.emplace_back(id, uri);
  };
  picker.conn->callbacks().on_file_picked = [&](std::uint64_t id, const std::string &uri) {
    picker_got.emplace_back(id, uri);
  };
  CHECK(app.conn->request_file_pick(7, std::string(300, 't'),
                                    {"image/*", "", std::string(100, 'x')}) ==
        ipc::TransportStatus::Ok);
  CHECK(picker.conn->complete_file_pick("tok123", "file:///home/me/a.png") ==
        ipc::TransportStatus::Ok);
  // A Cyrillic title is cut on a character boundary (2-byte chars, odd limit).
  std::string ru = "Ф";
  for (int i = 0; i < 60; ++i) ru += "я";
  CHECK(app.conn->request_file_pick(8, "x" + ru, {}) == ipc::TransportStatus::Ok);
  srv.pump();
  auto msgs = srv.engine.take_file_pick_messages();
  CHECK(msgs.size() == 3);
  const auto ru_it = std::find_if(msgs.begin(), msgs.end(),
                                  [](const auto &m) { return m.request_id == 8; });
  CHECK(ru_it != msgs.end());
  if (ru_it != msgs.end()) {
    CHECK(ru_it->title.size() == 95 && ru_it->title.substr(1) == ru.substr(0, 94)); // whole chars
    msgs.erase(ru_it);
  }
  CHECK(msgs.size() == 2);
  CHECK(!msgs[0].complete && msgs[0].client == 1 && msgs[0].request_id == 7);
  CHECK(msgs[0].title.size() == 96);                                  // clipped
  CHECK(msgs[0].accept == std::vector<std::string>{"image/*"});       // junk dropped
  CHECK(msgs[1].complete && msgs[1].client == 2 && msgs[1].token == "tok123" &&
        msgs[1].uri == "file:///home/me/a.png");

  const auto before = srv.broadcasts;
  srv.engine.notify_file_picked(1, 7, "file:///home/me/a.png");
  std::vector<raster::RoutedPacket> out;
  srv.engine.drain_pending_outgoing(out);
  CHECK(out.size() == 1 && out[0].destination_client == 1);
  for (auto &rp : out) srv.route(std::move(rp));
  srv.pump();
  CHECK(srv.broadcasts == before);
  CHECK(app_got.size() == 1 && app_got[0].first == 7 && app_got[0].second == "file:///home/me/a.png");
  CHECK(picker_got.empty());
  std::cout << "   [PASS]\n";
}

void test_global_resource_and_expectation_isolation() {
  std::cout << "7) Untrusted clients cannot overwrite shared resources or clear others' expectations...\n";
  Server srv;
  auto &a = srv.connect(1);
  auto &b = srv.connect(2);
  srv.hello(a);
  srv.hello(b);
  const auto sa = srv.create(a, "Owner");

  // Client B tries to register a global shared resource (surface_id = 0).
  {
    flatbuffers::FlatBufferBuilder fb(128);
    const auto uri = fb.CreateString("app://system/icon");
    const std::vector<std::uint8_t> bytes{1, 2, 3, 4};
    const auto dv = fb.CreateVector(bytes);
    const auto req = protocol::CreateRegisterResource(
        fb, 0, uri, protocol::ResourceKind::Image, dv, -1, 0, 0);
    CHECK(b.conn->send_client_envelope(
              fb, protocol::ClientMessage::RegisterResource, req.Union()) ==
          ipc::TransportStatus::Ok);
  }
  // Client A sets an InputExpectation; Client B tries to cancel it with surface_id=0.
  {
    flatbuffers::FlatBufferBuilder fb(128);
    const auto types = fb.CreateVectorOfStrings({"giraffa/fs.file"});
    const auto prompt = fb.CreateString("Pick");
    const auto req = protocol::CreateSetInputExpectation(fb, sa, 42, types, prompt);
    CHECK(a.conn->send_client_envelope(
              fb, protocol::ClientMessage::SetInputExpectation, req.Union()) ==
          ipc::TransportStatus::Ok);
  }
  srv.pump();
  CHECK(b.errors.size() == 1);
  CHECK(srv.engine.scene().active_expectation().active());

  {
    flatbuffers::FlatBufferBuilder fb(64);
    const auto req = protocol::CreateSetInputExpectation(fb, 0, 0, 0, 0);
    CHECK(b.conn->send_client_envelope(
              fb, protocol::ClientMessage::SetInputExpectation, req.Union()) ==
          ipc::TransportStatus::Ok);
  }
  srv.pump();
  CHECK(b.errors.size() == 2);
  CHECK(srv.engine.scene().active_expectation().active());
  std::cout << "   [PASS] shared resources & expectations isolated per client\n";
}

int main() {
  test_distinct_ranges_and_direct_welcome();
  test_foreign_surface_rejected();
  test_in_process_client_zero_unrestricted();
  test_shell_items_owned_and_activation_direct();
  test_settings_changed_direct();
  test_file_pick_messages();
  test_global_resource_and_expectation_isolation();
  std::cout << "All client isolation tests passed.\n";
  return 0;
}
