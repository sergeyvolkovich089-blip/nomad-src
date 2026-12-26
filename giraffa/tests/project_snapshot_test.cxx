// Stage 3: Native State Snapshot API (`.giraffa-project`) end-to-end tests.
#include <giraffa/display.hxx>
#include <giraffa/ipc/shared_memory.hxx>
#include <giraffa/ipc/transport.hxx>
#include <giraffa/protocol/codec.hxx>
#include <giraffa/raster.hxx>
#include <giraffa/wm/project_snapshot.hxx>
#include <giraffa/wm/window_manager.hxx>

#include <algorithm>
#include <cstdlib>
#include <iostream>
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

/// One in-memory client connected to a RasterEngine, pumped by hand.
struct Harness {
  ipc::TransportPair pair = ipc::create_in_memory_transport_pair();
  std::shared_ptr<ipc::ISharedMemoryAllocator> shm =
      ipc::create_in_memory_shm_allocator();
  raster::RasterEngine engine{shm};
  wm::WindowManager wm{engine.scene()};
  std::unique_ptr<ipc::ITransportChannel> server = std::move(pair.server);
  display::Connection client{std::move(pair.client), shm};
  std::size_t errors = 0;
  /// Surfaces must stay alive: ~Surface() sends DestroySurface.
  std::vector<display::Surface> surfaces;

  /// Server: handle all client packets, deliver responses + queued packets.
  void pump_server() {
    std::vector<raster::RoutedPacket> out;
    ipc::Packet req;
    while (server->recv(req, 0) == ipc::TransportStatus::Ok) {
      std::optional<raster::SurfaceId> created;
      if (const auto *env = protocol::decode_client_envelope(req.payload);
          env && env->payload_type() == protocol::ClientMessage::CreateSurface) {
        created = env->payload_as_CreateSurface()->surface_id();
      }
      (void)engine.handle_client_packet_routed(std::move(req), out);
      if (created) {
        wm.manage_window(*created, 0);
      }
    }
    engine.drain_pending_outgoing(out);
    for (auto &rp : out) {
      if (const auto *env = protocol::decode_server_envelope(rp.packet.payload);
          env && env->payload_type() == protocol::ServerMessage::ErrorEvent) {
        ++errors;
      }
      CHECK(server->send(std::move(rp.packet)) == ipc::TransportStatus::Ok);
    }
  }

  /// Full round trip: client -> server -> client -> server (auto replies).
  void round_trip() {
    pump_server();
    client.dispatch_pending();
    pump_server();
  }

  raster::SurfaceId create(std::string app_id, bool persistent,
                           std::string title) {
    display::SurfaceCreateDesc d;
    d.width = 320;
    d.height = 200;
    d.title = std::move(title);
    d.app_id = std::move(app_id);
    d.state_persistence = persistent;
    auto s = client.create_surface(d);
    CHECK(s.has_value());
    const auto id = s->id();
    surfaces.push_back(std::move(*s));
    pump_server();
    return id;
  }
};

const std::vector<std::uint8_t> kNotesState = {'d', 'r', 'a', 'f', 't', 0,
                                               '"', '\n', '=', '#', ']', 0xFF};

void test_snapshot_round_trip_and_restore() {
  std::cout << "1) Request -> Submit -> .giraffa-project -> Restore round trip...\n";
  Harness h;

  // Handshake advertises StatePersistence.
  std::optional<display::WelcomeInfo> welcome;
  h.client.callbacks().on_welcome = [&](const display::WelcomeInfo &w) {
    welcome = w;
  };
  {
    flatbuffers::FlatBufferBuilder b(128);
    const auto name = b.CreateString("notes");
    const auto hello = protocol::CreateHello(
        b, protocol::kProtocolVersion, name,
        static_cast<std::uint32_t>(protocol::CapabilityFlag::StatePersistence));
    CHECK(h.client.send_client_envelope(b, protocol::ClientMessage::Hello,
                                        hello.Union()) ==
          ipc::TransportStatus::Ok);
    h.pump_server();
    h.client.dispatch_pending();
  }
  CHECK(welcome.has_value());
  CHECK((welcome->capabilities &
         static_cast<std::uint32_t>(
             protocol::CapabilityFlag::StatePersistence)) != 0);

  const auto notes = h.create("giraffa.notes", true, "Notes");
  const auto legacy = h.create("giraffa.legacy", true, "Legacy");
  const auto plain = h.create("giraffa.plain", false, "Plain");

  // Ephemeral external Wayland window on the same board.
  raster::WindowCreateParams wp;
  wp.id = 500;
  wp.origin = raster::ClientOrigin::Wayland;
  wp.title = "foot";
  wp.app_id = "foot";
  CHECK(h.engine.scene().create_window(
            wp, std::make_shared<raster::PixelSurfaceContent>(
                    h.engine.scene().allocate_pixel_image_id())) != nullptr);
  h.wm.manage_window(500, 0);

  CHECK(h.engine.supports_state_persistence(notes));
  CHECK(h.engine.supports_state_persistence(legacy));
  CHECK(!h.engine.supports_state_persistence(plain));
  CHECK(!h.engine.supports_state_persistence(500));

  std::vector<raster::SurfaceId> requests_seen;
  h.client.callbacks().on_state_snapshot_requested =
      [&](const display::StateSnapshotRequestInfo &rq)
      -> std::optional<display::StateSnapshotReply> {
    requests_seen.push_back(rq.surface_id);
    CHECK(rq.reason == protocol::SnapshotReason::ProjectSave);
    if (rq.surface_id != notes) {
      return std::nullopt; // -> libdisplay auto-replies Unsupported
    }
    display::StateSnapshotReply r;
    r.schema_version = "giraffa.notes.v1";
    r.state_bytes = kNotesState;
    r.restore_command = "giraffa_notes --restore";
    return r;
  };

  const auto windows = wm::collect_board_windows(h.engine, h.wm, 0);
  CHECK(windows.size() == 4);
  std::vector<raster::SurfaceId> ids;
  for (const auto &w : windows) {
    ids.push_back(w.id);
  }

  vfs::ProjectSnapshot base;
  base.project_name = "GiraffaOS";
  base.accent_color = "#7798BD";
  const auto asked = h.engine.request_state_snapshots(7, ids);
  CHECK(asked.size() == 2); // only persistent native surfaces
  CHECK(std::find(asked.begin(), asked.end(), notes) != asked.end());
  CHECK(std::find(asked.begin(), asked.end(), legacy) != asked.end());

  wm::ProjectSnapshotCollector col;
  col.begin(7, base, windows, asked, 1.5f);
  CHECK(col.active() && !col.complete());

  h.round_trip();
  CHECK(requests_seen.size() == 2);
  for (const auto &sub : h.engine.take_submitted_snapshots()) {
    CHECK(col.offer(sub));
  }
  CHECK(col.complete());
  CHECK(col.tick(0.016f));

  const auto snap = col.finish();
  CHECK(!col.active());
  CHECK(snap.native_windows.size() == 3); // Wayland window skipped
  const auto find_app = [&](const vfs::ProjectSnapshot &s, std::string_view id)
      -> const vfs::NativeWindowSnapshot * {
    for (const auto &w : s.native_windows) {
      if (w.app_id == id) {
        return &w;
      }
    }
    return nullptr;
  };
  CHECK(find_app(snap, "foot") == nullptr);
  const auto *n = find_app(snap, "giraffa.notes");
  CHECK(n && n->state_schema == "giraffa.notes.v1");
  CHECK(n->restore_command == "giraffa_notes --restore");
  CHECK(std::vector<std::uint8_t>(n->state_payload.begin(),
                                  n->state_payload.end()) == kNotesState);
  CHECK(n->width == 320 && n->height == 200);
  const auto *l = find_app(snap, "giraffa.legacy");
  CHECK(l && l->state_schema.empty() && l->state_payload.empty());
  CHECK(find_app(snap, "giraffa.plain") != nullptr); // layout-only

  // Binary-safe text serialization.
  const auto parsed = vfs::ProjectSnapshot::parse(snap.serialize());
  CHECK(parsed.has_value());
  CHECK(parsed->project_name == "GiraffaOS");
  const auto *pn = find_app(*parsed, "giraffa.notes");
  CHECK(pn && pn->state_payload == n->state_payload);
  CHECK(pn->restore_command == n->restore_command);

  // Late/duplicate reply for a finished snapshot is rejected by the engine.
  const auto errors_before = h.errors;
  CHECK(h.client.submit_state_snapshot(7, notes, display::StateSnapshotReply{}) ==
        ipc::TransportStatus::Ok);
  h.pump_server();
  CHECK(h.errors == errors_before + 1);

  // Reopen: every native window is queued (layout-only ones too); the next
  // surface with the same app_id gets the saved geometry, persistent ones
  // also get their state.
  auto reopened = *parsed;
  for (auto &w : reopened.native_windows) {
    if (w.app_id == "giraffa.notes") {
      w.x = 111; w.y = 222; w.width = 333; w.height = 244;
    } else if (w.app_id == "giraffa.plain") {
      w.x = 40; w.y = 50; w.width = 260; w.height = 180;
    }
  }
  // A stale entry from an earlier open is dropped by the next open.
  h.engine.queue_window_restore(raster::PendingWindowRestore{"stale.app", "", {}, {}});
  CHECK(wm::queue_project_restore(h.engine, reopened) == 3);
  CHECK(h.engine.pending_restore_count() == 3);
  std::optional<display::StateRestoreInfo> restored;
  h.client.callbacks().on_state_restore = [&](display::StateRestoreInfo &&r) {
    restored = std::move(r);
  };
  (void)h.create("giraffa.other", true, "Other"); // does not match
  h.client.dispatch_pending();
  CHECK(!restored.has_value());
  CHECK(h.engine.pending_restore_count() == 3);
  const auto notes2 = h.create("giraffa.notes", true, "Notes (restored)");
  h.client.dispatch_pending();
  CHECK(restored.has_value());
  CHECK(restored->surface_id == notes2);
  CHECK(restored->schema_version == "giraffa.notes.v1");
  CHECK(restored->state_bytes == kNotesState);
  const auto &g = h.engine.find_window(notes2)->geometry;
  CHECK(g.x == 111.0f && g.y == 222.0f && g.width == 333.0f &&
        g.height == 244.0f);
  CHECK(h.engine.pending_restore_count() == 2);

  // Layout-only, non-persistent app: placed, but no RestoreStateSnapshot.
  restored.reset();
  const auto plain2 = h.create("giraffa.plain", false, "Plain (restored)");
  h.client.dispatch_pending();
  CHECK(!restored.has_value());
  const auto &pg = h.engine.find_window(plain2)->geometry;
  CHECK(pg.x == 40.0f && pg.y == 50.0f && pg.width == 260.0f);
  CHECK(h.engine.pending_restore_count() == 1); // giraffa.legacy still waiting

  // Responsive Windows: morph notification.
  std::optional<display::PresentationModeChangedInfo> pm;
  h.client.callbacks().on_presentation_mode_changed =
      [&](const display::PresentationModeChangedInfo &i) { pm = i; };
  CHECK(h.engine.notify_presentation_mode(
      notes, protocol::SurfacePresentationMode::Widget));
  CHECK(!h.engine.notify_presentation_mode(
      500, protocol::SurfacePresentationMode::Widget)); // Wayland: no-op
  h.pump_server();
  h.client.dispatch_pending();
  CHECK(pm && pm->surface_id == notes &&
        pm->mode == protocol::SurfacePresentationMode::Widget);

  // Session app status push (Apps window): lists arrive intact and in order.
  std::optional<display::AppStatusInfo> as;
  h.client.callbacks().on_app_status_changed =
      [&](const display::AppStatusInfo &i) { as = i; };
  CHECK(h.engine.notify_app_status(notes, {"giraffa-build", "giraffa.notes"},
                                   {"giraffa-widget-clock"},
                                   {"giraffa.notes", "giraffa-build"}));
  CHECK(!h.engine.notify_app_status(500, {}, {}, {})); // Wayland: no-op
  h.pump_server();
  h.client.dispatch_pending();
  CHECK(as && as->surface_id == notes);
  CHECK(as->running.size() == 2 && as->running[1] == "giraffa.notes");
  CHECK(as->on_desktop.size() == 1 && as->on_desktop[0] == "giraffa-widget-clock");
  CHECK(as->recent.size() == 2 && as->recent[0] == "giraffa.notes");

  std::cout << "   [PASS] request/submit, ephemeral skip, binary payload, restore, mode change, app status\n";
}

void test_no_callback_auto_unsupported() {
  std::cout << "2) Client without snapshot callback auto-replies Unsupported...\n";
  Harness h;
  const auto sid = h.create("giraffa.filer", true, "Filer");
  const auto asked = h.engine.request_state_snapshots(1, {sid});
  CHECK(asked.size() == 1);
  h.round_trip();
  const auto subs = h.engine.take_submitted_snapshots();
  CHECK(subs.size() == 1);
  CHECK(subs[0].surface_id == sid);
  CHECK(subs[0].status == protocol::SnapshotStatus::Unsupported);
  std::cout << "   [PASS] Unsupported reply, no timeout wait\n";
}

void test_collector_timeout_and_destroy() {
  std::cout << "3) Collector timeout produces partial (layout-only) snapshot...\n";
  Harness h;
  const auto a = h.create("giraffa.slow", true, "Slow");
  const auto windows = wm::collect_board_windows(h.engine, h.wm, 0);
  const auto asked = h.engine.request_state_snapshots(3, {a});

  wm::ProjectSnapshotCollector col;
  vfs::ProjectSnapshot base;
  base.project_name = "Inbox";
  col.begin(3, base, windows, asked, 1.0f);
  CHECK(!col.tick(0.5f));
  CHECK(col.missing_count() == 1);
  // A reply for a different snapshot id is ignored.
  raster::SubmittedStateSnapshot other;
  other.snapshot_id = 99;
  other.surface_id = a;
  CHECK(!col.offer(other));
  CHECK(col.tick(0.6f));
  CHECK(col.timed_out() && !col.complete());
  h.engine.cancel_state_snapshot(3);
  const auto snap = col.finish();
  CHECK(snap.native_windows.size() == 1);
  CHECK(snap.native_windows[0].app_id == "giraffa.slow");
  CHECK(snap.native_windows[0].state_schema.empty());

  // Canceled request: a late reply is now unsolicited.
  const auto errors_before = h.errors;
  CHECK(h.client.submit_state_snapshot(3, a, display::StateSnapshotReply{}) ==
        ipc::TransportStatus::Ok);
  h.pump_server();
  CHECK(h.errors == errors_before + 1);
  CHECK(h.engine.take_submitted_snapshots().empty());
  std::cout << "   [PASS] timeout, foreign id ignored, cancel\n";
}

void test_legacy_plain_payload_still_parses() {
  std::cout << "4) Legacy plain-text state_payload stays readable...\n";
  const std::string legacy = "[project]\n"
                             "format_version = 1\n"
                             "name = \"Old\"\n"
                             "native_window_count = 1\n"
                             "[window.0]\n"
                             "app_id = \"giraffa.notes\"\n"
                             "state_schema = \"giraffa.notes.v1\"\n"
                             "state_payload = \"hello\"\n";
  const auto snap = vfs::ProjectSnapshot::parse(legacy);
  CHECK(snap.has_value());
  CHECK(snap->native_windows.size() == 1);
  CHECK(snap->native_windows[0].state_payload == "hello");
  std::cout << "   [PASS] legacy format\n";
}

void test_restore_maximized_and_widget_modes() {
  std::cout << "5) Reopening project restores Maximized and Widget modes...\n";
  Harness h;
  vfs::ProjectSnapshot snap;
  snap.project_name = "GiraffaOS";

  vfs::NativeWindowSnapshot w_max;
  w_max.is_native = true;
  w_max.app_id = "giraffa-filer";
  w_max.mode = vfs::SavedWindowMode::Maximized;
  w_max.x = 10; w_max.y = 40; w_max.width = 800; w_max.height = 600;
  CHECK(snap.add_window(w_max));

  vfs::NativeWindowSnapshot w_wid;
  w_wid.is_native = true;
  w_wid.app_id = "giraffa-demo-editor";
  w_wid.mode = vfs::SavedWindowMode::Widget;
  w_wid.x = 20; w_wid.y = 50; w_wid.width = 400; w_wid.height = 300;
  CHECK(snap.add_window(w_wid));

  CHECK(wm::queue_project_restore(h.engine, snap) == 2);

  const auto sid_max = h.create("giraffa-filer", true, "Filer");
  const auto sid_wid = h.create("giraffa-demo-editor", true, "Notes");

  const auto actions = h.engine.take_pending_chrome_actions();
  CHECK(actions.size() == 2);
  CHECK(actions[0].surface_id == sid_max &&
        actions[0].action == raster::WindowChromeAction::ToggleMaximize);
  CHECK(actions[1].surface_id == sid_wid &&
        actions[1].action == raster::WindowChromeAction::MorphToWidget);
  CHECK(h.engine.take_pending_chrome_actions().empty());
  std::cout << "   [PASS] Maximized -> ToggleMaximize, Widget -> MorphToWidget\n";
}

void test_large_state_shm_and_open_object() {
  std::cout << "6) Large (>32 KiB) state snapshot round-trips via OsHandle + OpenObject...\n";
  Harness h;
  const auto sid = h.create("giraffa.big", true, "BigApp");

  // 100 KiB deterministic binary payload (exceeds 32 KiB inline threshold)
  std::vector<std::uint8_t> big(100 * 1024);
  for (std::size_t i = 0; i < big.size(); ++i) {
    big[i] = static_cast<std::uint8_t>((i * 131 + 17) & 0xFF);
  }

  h.client.callbacks().on_state_snapshot_requested =
      [&](const display::StateSnapshotRequestInfo &)
      -> std::optional<display::StateSnapshotReply> {
    display::StateSnapshotReply r;
    r.status = protocol::SnapshotStatus::Ok;
    r.schema_version = "giraffa.big.v1";
    r.state_bytes = big;
    return r;
  };

  const auto asked = h.engine.request_state_snapshots(77, {sid});
  CHECK(asked.size() == 1);
  h.round_trip();
  const auto subs = h.engine.take_submitted_snapshots();
  CHECK(subs.size() == 1);
  CHECK(subs[0].status == protocol::SnapshotStatus::Ok);
  CHECK(subs[0].state_bytes == big);

  // Restore the same 100 KiB state over OsHandle into a new surface
  raster::PendingWindowRestore pwr;
  pwr.app_id = "giraffa.big";
  pwr.schema_version = "giraffa.big.v1";
  pwr.state_bytes = big;
  h.engine.queue_window_restore(std::move(pwr));

  std::optional<display::StateRestoreInfo> restored;
  h.client.callbacks().on_state_restore = [&](display::StateRestoreInfo &&info) {
    restored = std::move(info);
  };
  (void)h.create("giraffa.big", true, "BigApp (restored)");
  h.client.dispatch_pending();
  CHECK(restored.has_value());
  CHECK(restored->schema_version == "giraffa.big.v1");
  CHECK(restored->state_handle.valid());
  CHECK(restored->state_bytes == big);

  // OpenObject protocol round-trip
  CHECK(h.client.open_object("file:///tmp/demo.giraffa-project",
                             "giraffa/project.snapshot", "") ==
        ipc::TransportStatus::Ok);
  h.pump_server();
  const auto opens = h.engine.take_object_open_requests();
  CHECK(opens.size() == 1);
  CHECK(opens[0].target_uri == "file:///tmp/demo.giraffa-project");
  CHECK(opens[0].mime_type == "giraffa/project.snapshot");
  std::cout << "   [PASS] 100 KiB OsHandle snapshot+restore, OpenObject IPC\n";
}

} // namespace

int main() {
  test_snapshot_round_trip_and_restore();
  test_no_callback_auto_unsupported();
  test_collector_timeout_and_destroy();
  test_legacy_plain_payload_still_parses();
  test_restore_maximized_and_widget_modes();
  test_large_state_shm_and_open_object();
  std::cout << "All project snapshot tests passed.\n";
  return 0;
}
