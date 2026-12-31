#include <giraffa/display.hxx>
#include <giraffa/ipc/shared_memory.hxx>
#include <giraffa/ipc/transport.hxx>
#include <giraffa/protocol/codec.hxx>

#if defined(GIRAFFA_HAS_POSIX_IPC)
#include <giraffa/ipc/posix_transport.hxx>
#include <sys/socket.h>
#include <sys/un.h>
#endif

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <unistd.h>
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

void send_server_envelope(ipc::ITransportChannel &ch, std::uint64_t seq,
                          flatbuffers::FlatBufferBuilder &builder,
                          protocol::ServerMessage type,
                          flatbuffers::Offset<void> payload) {
  const auto env = protocol::CreateServerEnvelope(builder, seq, type, payload);
  builder.Finish(env);
  ipc::Packet pkt;
  pkt.payload = protocol::extract_bytes(builder);
  CHECK(ch.send(std::move(pkt)) == ipc::TransportStatus::Ok);
}

void run_hybrid_roundtrip(
    std::unique_ptr<ipc::ITransportChannel> client_ch,
    std::unique_ptr<ipc::ITransportChannel> server_ch,
    std::shared_ptr<ipc::ISharedMemoryAllocator> client_shm,
    std::shared_ptr<ipc::ISharedMemoryAllocator> server_shm,
    const char *label) {
  std::cout << "Running hybrid roundtrip test (" << label << ")...\n";

  // Mock compositor thread verifying both Mode 1 (Pixel) and Mode 2 (Document)
  std::thread server_thread([server_ch = std::move(server_ch),
                             server_shm = std::move(server_shm)]() mutable {
    std::uint64_t srv_seq = 1;
    std::uint64_t active_surface_id = 0;
    std::uint64_t active_buffer_id = 0;
    protocol::SurfaceMode active_mode = protocol::SurfaceMode::Document;

    while (true) {
      ipc::Packet pkt;
      const auto st = server_ch->recv(pkt, 5000);
      if (st == ipc::TransportStatus::Closed) {
        break;
      }
      CHECK(st == ipc::TransportStatus::Ok);

      const auto *env = protocol::decode_client_envelope(pkt.payload);
      CHECK(env != nullptr);

      switch (env->payload_type()) {
      case protocol::ClientMessage::Hello: {
        const auto *hello = env->payload_as_Hello();
        CHECK(hello != nullptr);
        CHECK(hello->protocol_version() == protocol::kProtocolVersion);
        CHECK(hello->client_name() != nullptr);
        CHECK(hello->client_name()->str() == "test-app");

        flatbuffers::FlatBufferBuilder b(128);
        const auto name = b.CreateString("giraffa-mock-compositor");
        const auto welcome = protocol::CreateWelcome(
            b, protocol::kProtocolVersion, name,
            hello->requested_capabilities());
        send_server_envelope(*server_ch, srv_seq++, b,
                             protocol::ServerMessage::Welcome, welcome.Union());
        break;
      }

      case protocol::ClientMessage::CreateSurface: {
        const auto *cs = env->payload_as_CreateSurface();
        CHECK(cs != nullptr);
        active_surface_id = cs->surface_id();
        active_mode = cs->mode();
        CHECK(cs->size() != nullptr);
        CHECK(cs->size()->width() == 64);
        CHECK(cs->size()->height() == 32);

        // Send ConfigureSurface back to client
        flatbuffers::FlatBufferBuilder b(128);
        const protocol::Size sz(64, 32);
        const auto cfg = protocol::CreateConfigureSurface(
            b, active_surface_id, /*serial=*/42, &sz, 2.0f,
            static_cast<std::uint32_t>(protocol::SurfaceStateFlag::Activated));
        send_server_envelope(*server_ch, srv_seq++, b,
                             protocol::ServerMessage::ConfigureSurface,
                             cfg.Union());
        break;
      }

      case protocol::ClientMessage::AttachBuffer: {
        const auto *ab = env->payload_as_AttachBuffer();
        CHECK(ab != nullptr);
        CHECK(ab->surface_id() == active_surface_id);
        CHECK(active_mode == protocol::SurfaceMode::Pixel);
        const auto *buf = ab->buffer();
        CHECK(buf != nullptr);
        CHECK(buf->kind() == protocol::BufferKind::Shm);
        CHECK(buf->handle_index() == 0);
        CHECK(pkt.handles.size() == 1);
        CHECK(ab->damage() != nullptr && ab->damage()->size() == 1);
        CHECK(ab->damage()->Get(0)->width() == 16);

        const std::size_t expected_size =
            static_cast<std::size_t>(buf->stride()) * buf->height();
        auto mapped = server_shm->map(std::move(pkt.handles[0]), expected_size,
                                      /*writable=*/false);
        CHECK(mapped.valid());
        // Verify pixel pattern written by client
        CHECK(mapped.data()[0] == 0xDE);
        CHECK(mapped.data()[1] == 0xAD);
        CHECK(mapped.data()[2] == 0xBE);
        CHECK(mapped.data()[3] == 0xEF);
        CHECK(mapped.data()[expected_size - 1] == 0x5A);

        active_buffer_id = buf->buffer_id();
        break;
      }

      case protocol::ClientMessage::SetSurfaceMode: {
        const auto *sm = env->payload_as_SetSurfaceMode();
        CHECK(sm != nullptr);
        CHECK(sm->surface_id() == active_surface_id);
        active_mode = sm->mode();
        break;
      }

      case protocol::ClientMessage::LoadDocument: {
        const auto *doc = env->payload_as_LoadDocument();
        CHECK(doc != nullptr);
        CHECK(active_mode == protocol::SurfaceMode::Document);
        CHECK(doc->html() != nullptr);
        CHECK(doc->html()->str().find("id=\"btn-ok\"") != std::string::npos);
        CHECK(doc->css() != nullptr);
        CHECK(doc->css()->str().find(".active") != std::string::npos);
        break;
      }

      case protocol::ClientMessage::RegisterResource: {
        const auto *res = env->payload_as_RegisterResource();
        CHECK(res != nullptr);
        CHECK(res->uri() != nullptr &&
              res->uri()->str() == "giraffa://icons/logo.svg");
        CHECK(res->kind() == protocol::ResourceKind::Svg);
        CHECK(res->inline_data() != nullptr && res->inline_data()->size() > 5);
        break;
      }

      case protocol::ClientMessage::ApplyDomPatch: {
        const auto *patch = env->payload_as_ApplyDomPatch();
        CHECK(patch != nullptr);
        CHECK(patch->ops() != nullptr && patch->ops()->size() == 3);
        const auto *op0 = patch->ops()->Get(0);
        CHECK(op0->op_type() == protocol::DomPatchOp::PatchSetText);
        CHECK(op0->op_as_PatchSetText()->target_id()->str() == "status");
        CHECK(op0->op_as_PatchSetText()->text()->str() == "Ready");

        const auto *op1 = patch->ops()->Get(1);
        CHECK(op1->op_type() == protocol::DomPatchOp::PatchToggleClass);
        CHECK(op1->op_as_PatchToggleClass()->class_name()->str() == "active");
        CHECK(op1->op_as_PatchToggleClass()->enabled() == true);

        const auto *op2 = patch->ops()->Get(2);
        CHECK(op2->op_type() == protocol::DomPatchOp::PatchAppendCss);
        break;
      }

      case protocol::ClientMessage::CommitSurface: {
        const auto *cm = env->payload_as_CommitSurface();
        CHECK(cm != nullptr);
        if (active_mode == protocol::SurfaceMode::Pixel &&
            active_buffer_id != 0) {
          flatbuffers::FlatBufferBuilder b(64);
          const auto rel = protocol::CreateBufferRelease(b, active_surface_id,
                                                         active_buffer_id);
          send_server_envelope(*server_ch, srv_seq++, b,
                               protocol::ServerMessage::BufferRelease,
                               rel.Union());
          active_buffer_id = 0;
        }
        if (cm->frame_token() != 0) {
          flatbuffers::FlatBufferBuilder b(64);
          const auto fd = protocol::CreateFrameDone(b, active_surface_id,
                                                    cm->frame_token(), 123456);
          send_server_envelope(*server_ch, srv_seq++, b,
                               protocol::ServerMessage::FrameDone, fd.Union());
        }
        if (active_mode == protocol::SurfaceMode::Document &&
            cm->frame_token() == 2) {
          // Simulate a semantic HTML UI click event from litehtml hit-testing
          flatbuffers::FlatBufferBuilder b(128);
          const auto tid = b.CreateString("btn-ok");
          const auto val = b.CreateString("clicked");
          const protocol::PointF pos(24.5f, 12.0f);
          const auto ev = protocol::CreateUiEvent(
              b, active_surface_id, 999999, protocol::UiEventKind::Click, tid,
              val, &pos, 0);
          send_server_envelope(*server_ch, srv_seq++, b,
                               protocol::ServerMessage::UiEvent, ev.Union());
        }
        break;
      }

      case protocol::ClientMessage::DestroySurface: {
        // Done with test session
        server_ch->close();
        return;
      }

      default:
        break;
      }
    }
  });

  // ---- Client side using toolkit/libdisplay ----
  display::Connection conn(std::move(client_ch), std::move(client_shm));

  bool got_configure = false;
  bool got_buffer_release = false;
  bool got_frame_1 = false;
  bool got_frame_2 = false;
  bool got_ui_click = false;

  display::EventCallbacks cbs;
  cbs.on_configure = [&](const display::ConfigureInfo &cfg) {
    CHECK(cfg.serial == 42);
    CHECK(cfg.width == 64 && cfg.height == 32);
    CHECK(cfg.scale_factor == 2.0f);
    got_configure = true;
  };
  cbs.on_buffer_release = [&](const display::BufferReleaseInfo &rel) {
    CHECK(rel.buffer_id != 0);
    got_buffer_release = true;
  };
  cbs.on_frame_done = [&](const display::FrameDoneInfo &fd) {
    if (fd.frame_token == 1) {
      got_frame_1 = true;
    } else if (fd.frame_token == 2) {
      got_frame_2 = true;
    }
  };
  cbs.on_ui_event = [&](const display::UiEventInfo &ui) {
    CHECK(ui.kind == protocol::UiEventKind::Click);
    CHECK(ui.target_id == "btn-ok");
    CHECK(ui.value == "clicked");
    CHECK(ui.local_x == 24.5f);
    got_ui_click = true;
  };
  conn.set_callbacks(std::move(cbs));

  auto welcome = conn.handshake("test-app");
  CHECK(welcome.has_value());
  CHECK(welcome->server_name == "giraffa-mock-compositor");

  // 1) Start in Mode 1 (Pixel)
  auto surface_opt = conn.create_pixel_surface(64, 32, "Hybrid Window");
  CHECK(surface_opt.has_value());
  auto &surface = *surface_opt;

  CHECK(conn.poll_once(2000) == ipc::TransportStatus::Ok);
  CHECK(got_configure);
  CHECK(surface.ack_configure(42) == ipc::TransportStatus::Ok);

  auto buf_opt = surface.allocate_pixel_buffer(64, 32);
  CHECK(buf_opt.has_value());
  auto &buf = *buf_opt;
  buf.pixels()[0] = 0xDE;
  buf.pixels()[1] = 0xAD;
  buf.pixels()[2] = 0xBE;
  buf.pixels()[3] = 0xEF;
  buf.pixels()[buf.size_bytes() - 1] = 0x5A;

  const protocol::Rect damage_rects[] = {protocol::Rect(0, 0, 16, 16)};
  CHECK(surface.attach_buffer(buf, damage_rects) == ipc::TransportStatus::Ok);
  CHECK(surface.commit(/*frame_token=*/1) == ipc::TransportStatus::Ok);

  while (!got_buffer_release || !got_frame_1) {
    CHECK(conn.poll_once(2000) == ipc::TransportStatus::Ok);
  }

  // 2) Dynamically switch to Mode 2 (HTML+CSS Document) on the same surface
  CHECK(surface.set_mode(protocol::SurfaceMode::Document) ==
        ipc::TransportStatus::Ok);

  const std::string svg = "<svg width='16' height='16'></svg>";
  CHECK(surface.register_resource_inline(
            "giraffa://icons/logo.svg", protocol::ResourceKind::Svg,
            {reinterpret_cast<const std::uint8_t *>(svg.data()), svg.size()}) ==
        ipc::TransportStatus::Ok);

  CHECK(surface.load_document(
            "<div id=\"status\">Booting</div><button id=\"btn-ok\">OK</button>",
            ".active { color: #00ff88; }", "giraffa://app/") ==
        ipc::TransportStatus::Ok);

  auto patch = surface.begin_patch();
  patch.set_text("status", "Ready")
      .toggle_class("btn-ok", "active", true)
      .append_css("#btn-ok { padding: 8px; }");
  CHECK(patch.send() == ipc::TransportStatus::Ok);
  CHECK(surface.commit(/*frame_token=*/2) == ipc::TransportStatus::Ok);

  while (!got_frame_2 || !got_ui_click) {
    CHECK(conn.poll_once(2000) == ipc::TransportStatus::Ok);
  }

  surface.destroy();
  conn.close();
  server_thread.join();

  std::cout << "  [PASS] " << label << "\n";
}

#if defined(GIRAFFA_HAS_POSIX_IPC)
// A packet may arrive in pieces, and a big one does not fit into the socket at
// once: a busy peer must not cost the client its connection.
void test_client_waits_for_the_rest_of_a_packet() {
  const std::string path =
      "/tmp/giraffa_ipc_slow_" + std::to_string(::getpid()) + ".sock";
  ::unlink(path.c_str());
  struct sockaddr_un addr {};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  const int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  CHECK(listener >= 0);
  CHECK(::bind(listener, reinterpret_cast<struct sockaddr *>(&addr),
               sizeof(addr)) == 0);
  CHECK(::listen(listener, 1) == 0);

  auto client = ipc::posix::connect_unix_socket(path);
  CHECK(client != nullptr);
  const int peer = ::accept(listener, nullptr, nullptr);
  CHECK(peer >= 0);

  const std::size_t big = 2 * 1024 * 1024;
  std::thread slow_peer([peer, big]() {
    const auto pause = std::chrono::milliseconds(60);
    const std::uint32_t header[2] = {4, 0}; // payload size, handles
    const auto *bytes = reinterpret_cast<const char *>(header);
    CHECK(::send(peer, bytes, 3, MSG_NOSIGNAL) == 3);
    std::this_thread::sleep_for(pause);
    CHECK(::send(peer, bytes + 3, 5, MSG_NOSIGNAL) == 5);
    std::this_thread::sleep_for(pause);
    CHECK(::send(peer, "ab", 2, MSG_NOSIGNAL) == 2);
    std::this_thread::sleep_for(pause);
    CHECK(::send(peer, "cd", 2, MSG_NOSIGNAL) == 2);

    std::this_thread::sleep_for(pause);
    std::vector<char> sink(64 * 1024);
    std::size_t got = 0;
    while (got < sizeof(header) + big) {
      const ssize_t n = ::recv(peer, sink.data(), sink.size(), 0);
      CHECK(n > 0);
      got += static_cast<std::size_t>(n);
    }
  });

  ipc::Packet in;
  CHECK(client->recv(in, 2000) == ipc::TransportStatus::Ok);
  CHECK(in.payload.size() == 4 && in.payload[0] == 'a' && in.payload[3] == 'd');

  ipc::Packet out;
  out.payload.assign(big, 0x5A);
  CHECK(client->send(std::move(out)) == ipc::TransportStatus::Ok);
  CHECK(client->is_open());

  slow_peer.join();
  ::close(peer);
  ::close(listener);
  ::unlink(path.c_str());
  std::cout << "  [PASS] slow peer\n";
}
#endif

#if defined(GIRAFFA_HAS_POSIX_IPC)
// The shell sends under its lock: an app that does not read must not hold it.
void test_shell_never_waits() {
  using namespace giraffa;
  using clock = std::chrono::steady_clock;
  const std::string path =
      "/tmp/giraffa_ipc_busy_" + std::to_string(::getpid()) + ".sock";
  auto server = ipc::posix::create_unix_server(path);
  CHECK(server != nullptr);
  auto app = ipc::posix::connect_unix_socket(path);
  auto shell = server->accept(2000);
  CHECK(app && shell);
  shell->queue_sends(3 * 1024 * 1024);
  auto shm = ipc::posix::create_posix_shm_allocator();

  const auto start = clock::now();
  constexpr int kPackets = 2000;
  for (int i = 0; i < kPackets; ++i) {
    ipc::Packet p;
    p.payload.assign(1000, static_cast<std::uint8_t>(i % 251));
    if (i % 100 == 7) { // handles stay with their packet
      auto region = shm->allocate(64, "busy");
      region.data()[0] = static_cast<std::uint8_t>(i % 251);
      p.handles.push_back(region.duplicate_handle());
    }
    CHECK(shell->send(std::move(p)) == ipc::TransportStatus::Ok);
  }
  CHECK(clock::now() - start < std::chrono::milliseconds(1500));
  CHECK(shell->queued_bytes() > 0);

  std::thread reader([&] { // the app wakes up: nothing is lost or out of order
    for (int i = 0; i < kPackets; ++i) {
      ipc::Packet p;
      CHECK(app->recv(p, 2000) == ipc::TransportStatus::Ok);
      CHECK(p.payload.size() == 1000 && p.payload[999] == i % 251);
      CHECK(p.handles.size() == (i % 100 == 7 ? 1U : 0U));
      if (!p.handles.empty()) {
        auto region = shm->map(std::move(p.handles[0]), 64, false);
        CHECK(region.valid() && region.data()[0] == i % 251);
      }
    }
  });
  while (shell->queued_bytes() > 0) {
    CHECK(shell->flush() == ipc::TransportStatus::Ok);
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  reader.join();

  // One that never wakes up is given up, still without waiting.
  auto st = ipc::TransportStatus::Ok;
  for (int i = 0; i < 100 && st == ipc::TransportStatus::Ok; ++i) {
    ipc::Packet p;
    p.payload.assign(256 * 1024, 1);
    st = shell->send(std::move(p));
  }
  CHECK(st == ipc::TransportStatus::Closed && !shell->is_open());
  server->close();
  std::cout << "  [PASS] a busy app does not hold the shell\n";
}

void test_socket_is_not_taken_over() {
  using namespace giraffa;
  const std::string path =
      "/tmp/giraffa_ipc_own_" + std::to_string(::getpid()) + ".sock";
  auto first = ipc::posix::create_unix_server(path);
  CHECK(first != nullptr);
  CHECK(ipc::posix::create_unix_server(path) == nullptr); // it answers
  CHECK(ipc::posix::connect_unix_socket(path) != nullptr);

  // Someone removed the file and another session took the name: closing the
  // first leaves the second alone.
  ::unlink(path.c_str());
  auto second = ipc::posix::create_unix_server(path);
  CHECK(second != nullptr);
  first->close();
  CHECK(ipc::posix::connect_unix_socket(path) != nullptr);
  second->close();
  CHECK(::access(path.c_str(), F_OK) != 0);

  // Left behind by a crash: cleared away. Not a socket: left alone.
  struct sockaddr_un addr {};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  const int stale = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  CHECK(::bind(stale, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);
  ::close(stale);
  auto third = ipc::posix::create_unix_server(path);
  CHECK(third != nullptr);
  third->close();
  std::FILE *f = std::fopen(path.c_str(), "w");
  CHECK(f != nullptr);
  std::fclose(f);
  CHECK(ipc::posix::create_unix_server(path) == nullptr);
  CHECK(::access(path.c_str(), F_OK) == 0);
  ::unlink(path.c_str());
  std::cout << "  [PASS] a second session does not take the socket\n";
}
#endif

} // namespace

int main() {
  // Test 1: Pure OS-agnostic in-memory transport & SHM
  {
    auto pair = giraffa::ipc::create_in_memory_transport_pair();
    auto shm = giraffa::ipc::create_in_memory_shm_allocator();
    run_hybrid_roundtrip(std::move(pair.client), std::move(pair.server), shm,
                         shm, "InMemory HAL");
  }

  // Test 2: POSIX AF_UNIX + SCM_RIGHTS + memfd_create backend
#if defined(GIRAFFA_HAS_POSIX_IPC)
  {
    const std::string sock_path =
        "/tmp/giraffa_ipc_test_" + std::to_string(::getpid()) + ".sock";
    auto server = giraffa::ipc::posix::create_unix_server(sock_path);
    CHECK(server != nullptr);

    std::unique_ptr<giraffa::ipc::ITransportChannel> accepted;
    std::thread accept_thr([&]() { accepted = server->accept(3000); });

    auto client = giraffa::ipc::posix::connect_unix_socket(sock_path);
    CHECK(client != nullptr);
    accept_thr.join();
    CHECK(accepted != nullptr);

    auto client_shm = giraffa::ipc::posix::create_posix_shm_allocator();
    auto server_shm = giraffa::ipc::posix::create_posix_shm_allocator();
    run_hybrid_roundtrip(std::move(client), std::move(accepted),
                         std::move(client_shm), std::move(server_shm),
                         "POSIX AF_UNIX + memfd HAL");
    server->close();
  }
  test_client_waits_for_the_rest_of_a_packet();
  test_shell_never_waits();
  test_socket_is_not_taken_over();
#endif

  std::cout << "All protocol & IPC tests passed.\n";
  return 0;
}
