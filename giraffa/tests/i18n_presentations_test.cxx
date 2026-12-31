#include <giraffa/display.hxx>
#include <giraffa/i18n/translator.hxx>
#include <giraffa/ipc/shared_memory.hxx>
#include <giraffa/ipc/transport.hxx>
#include <giraffa/objects/presentations.hxx>
#include <giraffa/protocol/codec.hxx>
#include <giraffa/raster.hxx>

#include <cstdlib>
#include <cstring>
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

// Builds a minimal valid little-endian GNU gettext `.mo` binary blob in memory.
std::vector<std::uint8_t>
build_mo_binary(const std::vector<std::pair<std::string, std::string>> &pairs) {
  auto append_u32 = [](std::vector<std::uint8_t> &buf, std::uint32_t v) {
    buf.push_back(static_cast<std::uint8_t>(v & 0xFF));
    buf.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
    buf.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFF));
    buf.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFF));
  };

  const std::uint32_t count = static_cast<std::uint32_t>(pairs.size());
  const std::uint32_t orig_table_off = 28;
  const std::uint32_t trans_table_off = orig_table_off + count * 8;
  std::uint32_t str_cursor = trans_table_off + count * 8;

  std::vector<std::uint8_t> out;
  append_u32(out, 0x950412deU); // magic LE
  append_u32(out, 0);           // revision
  append_u32(out, count);
  append_u32(out, orig_table_off);
  append_u32(out, trans_table_off);
  append_u32(out, 0); // hash table size
  append_u32(out, 0); // hash table offset

  std::vector<std::uint8_t> str_data;
  std::vector<std::pair<std::uint32_t, std::uint32_t>> orig_descs;
  std::vector<std::pair<std::uint32_t, std::uint32_t>> trans_descs;

  for (const auto &[k, v] : pairs) {
    orig_descs.emplace_back(static_cast<std::uint32_t>(k.size()), str_cursor);
    str_data.insert(str_data.end(), k.begin(), k.end());
    str_data.push_back(0);
    str_cursor += static_cast<std::uint32_t>(k.size() + 1);
  }
  for (const auto &[k, v] : pairs) {
    trans_descs.emplace_back(static_cast<std::uint32_t>(v.size()), str_cursor);
    str_data.insert(str_data.end(), v.begin(), v.end());
    str_data.push_back(0);
    str_cursor += static_cast<std::uint32_t>(v.size() + 1);
  }

  for (const auto &[len, off] : orig_descs) {
    append_u32(out, len);
    append_u32(out, off);
  }
  for (const auto &[len, off] : trans_descs) {
    append_u32(out, len);
    append_u32(out, off);
  }
  out.insert(out.end(), str_data.begin(), str_data.end());
  return out;
}

void test_i18n_and_live_locale_switch() {
  std::cout << "1) Testing shared/i18n (Boost.Locale + .mo/KV + live [data-i18n] + RTL)...\n";

  // Verify binary .mo parser directly
  const auto mo_bytes = build_mo_binary({
      {"actions.save", "Зберегти"},
      {"menu.title", "Привіт"},
  });
  i18n::TranslationCatalog mo_cat;
  CHECK(mo_cat.load_from_memory(mo_bytes));
  CHECK(mo_cat.find("actions.save") != nullptr);
  CHECK(*mo_cat.find("actions.save") == "Зберегти");

  // Verify live [data-i18n], Unicode Boost.Locale uppercase, and RTL dir switch in DocumentSurface
  raster::FontEngine fonts;
  CHECK(fonts.register_font_file("Roboto", 400, false, GIRAFFA_TEST_FONT_PATH));
  fonts.set_default_family("Roboto");

  raster::DocumentSurface doc(fonts);
  doc.set_viewport(400, 200);

  CHECK(doc.register_resource("uk", protocol::ResourceKind::TranslationCatalog,
                              mo_bytes));
  const std::string ar_kv =
      "# Arabic catalog\n"
      "actions.save = حفظ\n"
      "menu.title = مرحبا\n";
  CHECK(doc.register_resource(
      "ar", protocol::ResourceKind::TranslationCatalog,
      {reinterpret_cast<const std::uint8_t *>(ar_kv.data()), ar_kv.size()}));

  CHECK(doc.load_document(
      "<div id='title' data-i18n='menu.title'>Hello</div>"
      "<button id='btn' data-i18n='actions.save' data-i18n-title='actions.save'>Save</button>",
      "#title { text-transform: uppercase; }"));
  doc.layout();
  // English default fallback + CSS uppercase
  CHECK(doc.query_inner_text("#title") == "HELLO");
  CHECK(doc.query_inner_text("#btn") == "Save");

  // Switch live to Ukrainian -> DOM text updates & Boost.Locale uppercases Cyrillic!
  doc.set_locale(i18n::LocaleId::from_tag("uk-UA"));
  doc.layout();
  CHECK(doc.query_inner_text("#btn") == "Зберегти");
  CHECK(doc.query_attr("#btn", "title") == "Зберегти");
  CHECK(doc.query_inner_text("#title") == "ПРИВІТ");

  // Switch live to Arabic -> RTL direction applied automatically!
  doc.set_locale(i18n::LocaleId::from_tag("ar-SA"));
  doc.layout();
  CHECK(doc.query_inner_text("#btn") == "حفظ");
  CHECK(doc.locale().direction == protocol::TextDirection::Rtl);

  // Switch back to English -> lossless fallback to original text!
  doc.set_locale(i18n::LocaleId::from_tag("en-US"));
  doc.layout();
  CHECK(doc.query_inner_text("#btn") == "Save");
  CHECK(doc.query_inner_text("#title") == "HELLO");

  std::cout << "   [PASS] i18n .mo/KV + live [data-i18n] + Cyrillic uppercase + RTL\n";
}

void test_titlebar_save_widget_drag_to_desktop_thread() {
  std::cout << "2) Testing Titlebar Live Widget (💾) -> Drop onto Desktop RasterWorker thread...\n";

  auto shm = ipc::create_in_memory_shm_allocator();
  raster::RasterEngine engine(shm);
  CHECK(engine.fonts().register_font_file("Roboto", 400, false,
                                          GIRAFFA_TEST_FONT_PATH));
  engine.fonts().set_default_family("Roboto");

  // ---- Desktop running on its own dedicated RasterWorker thread ----
  raster::RasterWorker desktop_worker;
  desktop_worker.start();
  desktop_worker.post_register_font_file("Roboto", 400, false,
                                         GIRAFFA_TEST_FONT_PATH);
  desktop_worker.post_set_viewport(1280, 720, 1.0f);
  desktop_worker.post_load_document(
      R"(
        <div id="desktop">
          <div id="folder-docs"
               class="folder"
               data-obj-type="giraffa/fs.dir"
               data-obj-ref="file:///home/sergey/Documents"
               data-obj-label="Documents"
               data-accepts="giraffa/export.save-source, giraffa/fs.file">
            Documents
          </div>
        </div>
      )",
      "body{margin:0}#desktop{width:1280px;height:720px;padding:20px}"
      ".folder{width:140px;height:90px;background:#1e293b;color:#fff;padding:12px}");
  desktop_worker.wait_idle();

  constexpr raster::SurfaceId kDesktopSurfaceId = 100;
  CHECK(engine.register_worker_surface(kDesktopSurfaceId,
                                       raster::RectF{0, 0, 1280, 720},
                                       &desktop_worker,
                                       protocol::SurfaceRole::Desktop));

  // Verify Desktop snapshot published by worker thread
  auto desk_snap = desktop_worker.latest_snapshot();
  CHECK(desk_snap != nullptr && desk_snap->display_list != nullptr &&
        desk_snap->presentations != nullptr);
  CHECK(desk_snap->presentations->entries.size() == 1);
  const auto folder_box = desk_snap->presentations->entries[0].bounds;
  CHECK(folder_box.width >= 100.0f && folder_box.height >= 60.0f);

  // ---- Two independent IPC clients: Editor (source) and Desktop FS service (target) ----
  auto editor_pair = ipc::create_in_memory_transport_pair();
  auto desktop_pair = ipc::create_in_memory_transport_pair();

  display::Connection editor_conn(std::move(editor_pair.client), shm);
  display::Connection desktop_conn(std::move(desktop_pair.client), shm);

  // Routing helper mapping destination SurfaceId -> client transport
  raster::SurfaceId editor_surf_id = 0;
  auto route_packets = [&](std::vector<raster::RoutedPacket> &pkts) {
    for (auto &rp : pkts) {
      if (rp.destination_surface == kDesktopSurfaceId) {
        CHECK(desktop_pair.server->send(std::move(rp.packet)) ==
              ipc::TransportStatus::Ok);
      } else {
        CHECK(editor_pair.server->send(std::move(rp.packet)) ==
              ipc::TransportStatus::Ok);
      }
    }
  };

  auto pump_channel = [&](ipc::ITransportChannel &srv) {
    ipc::Packet req;
    while (srv.recv(req, 0) == ipc::TransportStatus::Ok) {
      std::vector<raster::RoutedPacket> out;
      CHECK(engine.handle_client_packet_routed(std::move(req), out, 5000));
      route_packets(out);
    }
  };

  // Create Editor window at (300, 100, 500x360) with Themed HTML+CSS chrome + 💾 Live Widget!
  display::SurfaceCreateDesc ed_desc;
  ed_desc.mode = protocol::SurfaceMode::Document;
  ed_desc.role = protocol::SurfaceRole::Toplevel;
  ed_desc.decoration = protocol::DecorationMode::Themed;
  ed_desc.width = 500;
  ed_desc.height = 360;
  ed_desc.title = "notes.md - Giraffa Editor";
  auto editor_surf = editor_conn.create_surface(ed_desc);
  CHECK(editor_surf.has_value());
  editor_surf_id = editor_surf->id();

  CHECK(editor_surf->set_geometry(protocol::Rect(300, 100, 500, 360)) ==
        ipc::TransportStatus::Ok);

  // Register Ukrainian translation catalog on the editor surface so the WM titlebar widget translates too!
  const std::string uk_kv = "actions.save = Зберегти\n";
  CHECK(editor_surf->register_translation_catalog(
            "uk",
            {reinterpret_cast<const std::uint8_t *>(uk_kv.data()),
             uk_kv.size()}) == ipc::TransportStatus::Ok);

  objects::LiveWidget save_widget;
  save_widget.widget_id = "save-doc";
  save_widget.slot = 0; // Left slot in WM titlebar
  save_widget.label = "Save";
  save_widget.i18n_key = "actions.save";
  save_widget.presentation = objects::LivePresentation{
      .object_type = "giraffa/export.save-source",
      .object_uri = "app://editor/notes.md",
      .label = "notes.md",
      .preview_uri = {},
      .offered_types = {"text/markdown", "application/pdf"},
      .metadata = {},
      .stale = false,
  };
  const objects::LiveWidget widgets[] = {save_widget};
  CHECK(editor_surf->set_titlebar_widgets(widgets) == ipc::TransportStatus::Ok);
  CHECK(editor_surf->request_attention() == ipc::TransportStatus::Ok);
  CHECK(editor_surf->load_document("<p>Draft document body</p>") ==
        ipc::TransportStatus::Ok);
  CHECK(editor_surf->commit(1) == ipc::TransportStatus::Ok);

  pump_channel(*editor_pair.server);

  // Switch system locale to Ukrainian and verify the WM titlebar Live Widget translated!
  bool editor_got_locale_event = false;
  editor_conn.callbacks().on_locale_changed = [&](const i18n::LocaleId &loc) {
    CHECK(loc.language == "uk");
    editor_got_locale_event = true;
  };
  ipc::Packet lc_pkt =
      engine.set_system_locale(i18n::LocaleId::from_tag("uk-UA"));
  CHECK(editor_pair.server->send(std::move(lc_pkt)) == ipc::TransportStatus::Ok);
  CHECK(editor_conn.dispatch_pending() >= 1);
  CHECK(editor_got_locale_event);

  const auto *ed_state = engine.find_window(editor_surf_id);
  CHECK(ed_state != nullptr && ed_state->chrome != nullptr);
  CHECK(ed_state->chrome->widget_text("save-doc") ==
        "Зберегти");

  // ---- Wire up the 3-step Powerbox Save Transfer callbacks ----
  const std::string saved_payload = "# Saved directly via Giraffa 💾 Live Widget!";
  ipc::SharedMemoryRegion desktop_file_shm;
  bool desktop_got_drop = false;
  bool editor_got_transfer_req = false;
  bool desktop_got_transfer_done = false;

  desktop_conn.callbacks().on_presentation_dropped =
      [&](display::PresentationDroppedInfo &&drop) {
        CHECK(drop.target_surface_id == kDesktopSurfaceId);
        CHECK(drop.target_element_id == "folder-docs");
        CHECK(drop.source_surface_id == editor_surf_id);
        CHECK(drop.object.object_type == "giraffa/export.save-source");
        desktop_got_drop = true;

        // Desktop grants a writable capability handle (SHM) for saving notes.md
        desktop_file_shm = shm->allocate(256, "saved-notes.md");
        CHECK(desktop_file_shm.valid());
        CHECK(desktop_conn.accept_transfer(
                  drop.transfer_id, /*accepted=*/true, "text/markdown",
                  "file:///home/sergey/Documents/notes.md",
                  desktop_file_shm.duplicate_handle()) ==
              ipc::TransportStatus::Ok);
      };

  desktop_conn.callbacks().on_transfer_finished =
      [&](const display::TransferFinishedInfo &fin) {
        CHECK(fin.status == protocol::TransferStatus::Ok);
        desktop_got_transfer_done = true;
      };

  editor_conn.callbacks().on_transfer_requested =
      [&](display::TransferRequestedInfo &&req) {
        CHECK(req.source_surface_id == editor_surf_id);
        CHECK(req.negotiated_type == "text/markdown");
        CHECK(req.target_uri == "file:///home/sergey/Documents/notes.md");
        CHECK(req.target_handle.valid());
        editor_got_transfer_req = true;

        // Editor maps the granted capability handle, writes document bytes, completes transfer
        auto mapped = shm->map(std::move(req.target_handle), 256, /*writable=*/true);
        CHECK(mapped.valid());
        std::memcpy(mapped.data(), saved_payload.data(), saved_payload.size());
        CHECK(editor_conn.complete_transfer(
                  req.transfer_id, protocol::TransferStatus::Ok, "saved") ==
              ipc::TransportStatus::Ok);
      };

  // ---- Execute the gesture: Drag 💾 from Editor titlebar -> Drop onto Desktop folder ----
  CHECK(engine.begin_drag_from_titlebar_widget(editor_surf_id, "save-doc"));
  CHECK(engine.is_dragging());

  const float drop_x = folder_box.x + folder_box.width * 0.5f;
  const float drop_y = folder_box.y + folder_box.height * 0.5f;
  engine.update_drag(drop_x, drop_y);
  CHECK(engine.current_highlight().has_value());
  CHECK(engine.current_highlight()->is_drop_target);
  CHECK(engine.current_highlight()->element_id == "folder-docs");

  // Paint full scene while hovering drop target (Desktop thread + Themed Editor + green drop glow!)
  raster::DisplayList frame_dl;
  engine.paint_all(frame_dl);
  CHECK(frame_dl.command_count() > 10);

  // Drop!
  std::vector<raster::RoutedPacket> drop_events;
  CHECK(engine.drop_drag(drop_x, drop_y, drop_events));
  route_packets(drop_events);

  // Step 1 -> Desktop receives PresentationDropped & sends AcceptTransfer(OsHandle)
  CHECK(desktop_conn.dispatch_pending() == 1);
  CHECK(desktop_got_drop);
  pump_channel(*desktop_pair.server);

  // Step 2 -> Editor receives TransferRequested(OsHandle), writes file & sends CompleteTransfer
  CHECK(editor_conn.dispatch_pending() == 1);
  CHECK(editor_got_transfer_req);
  pump_channel(*editor_pair.server);

  // Step 3 -> Desktop receives TransferFinished(Ok) & reads exact saved content!
  CHECK(desktop_conn.dispatch_pending() == 1);
  CHECK(desktop_got_transfer_done);

  const std::string actual_saved(
      reinterpret_cast<const char *>(desktop_file_shm.data()),
      saved_payload.size());
  CHECK(actual_saved == saved_payload);

  desktop_worker.stop();
  std::cout << "   [PASS] Dragged 💾 from themed titlebar -> dropped on Desktop worker thread -> saved \""
            << actual_saved << "\"\n";
}

void test_genera_input_expectation_and_reactive_stale() {
  std::cout << "3) Testing Genera SetInputExpectation + Translator (fs.file -> fs.dir) + .obj-stale...\n";

  auto pair = ipc::create_in_memory_transport_pair();
  auto shm = ipc::create_in_memory_shm_allocator();
  raster::RasterEngine engine(shm);
  CHECK(engine.fonts().register_font_file("Roboto", 400, false,
                                          GIRAFFA_TEST_FONT_PATH));
  engine.fonts().set_default_family("Roboto");

  auto pump = [&]() {
    ipc::Packet req;
    while (pair.server->recv(req, 0) == ipc::TransportStatus::Ok) {
      std::vector<ipc::Packet> resp;
      CHECK(engine.handle_client_packet(std::move(req), resp, 9000));
      for (auto &p : resp) {
        CHECK(pair.server->send(std::move(p)) == ipc::TransportStatus::Ok);
      }
    }
  };

  display::Connection conn(std::move(pair.client), shm);
  bool got_picked = false;
  conn.callbacks().on_presentation_picked =
      [&](display::PresentationPickedInfo &&info) {
        CHECK(info.expectation_id == 77);
        CHECK(info.object.object_type == "giraffa/fs.dir");
        CHECK(info.object.object_uri == "file:///etc");
        CHECK(info.translated_from_type == "giraffa/fs.file");
        got_picked = true;
      };

  // Window A (custom borderless) shows a live giraffa/fs.file object
  display::SurfaceCreateDesc desc_a;
  desc_a.mode = protocol::SurfaceMode::Document;
  desc_a.decoration = protocol::DecorationMode::Custom;
  desc_a.width = 300;
  desc_a.height = 120;
  auto win_a = conn.create_surface(desc_a);
  CHECK(win_a.has_value());
  CHECK(win_a->set_geometry(protocol::Rect(0, 0, 300, 120)) ==
        ipc::TransportStatus::Ok);
  CHECK(win_a->load_document(
            "<div id='conf' data-obj-type='giraffa/fs.file' "
            "data-obj-ref='file:///etc/giraffa.conf'>giraffa.conf</div>",
            "body{margin:0}#conf{width:200px;height:40px}") ==
        ipc::TransportStatus::Ok);
  CHECK(win_a->commit() == ipc::TransportStatus::Ok);

  // Window B expects a giraffa/fs.dir
  auto win_b = conn.create_document_surface(300, 120, "Terminal");
  CHECK(win_b.has_value());
  CHECK(win_b->set_geometry(protocol::Rect(400, 0, 300, 120)) ==
        ipc::TransportStatus::Ok);
  const std::vector<std::string> accepted = {"giraffa/fs.dir"};
  CHECK(win_b->set_input_expectation(77, accepted, "Pick directory") ==
        ipc::TransportStatus::Ok);
  CHECK(win_b->commit() == ipc::TransportStatus::Ok);
  pump();

  // Hover over #conf in Window A -> compositor highlights translated [giraffa/fs.dir]
  const auto *sa = engine.find_window(win_a->id());
  CHECK(sa != nullptr && sa->content != nullptr &&
        sa->content->kind() == raster::ContentKind::Document);
  const auto *doc_a =
      static_cast<const raster::DocumentSurfaceContent *>(sa->content.get());
  const auto conf_rect = doc_a->document().query_element_rect("#conf");
  const auto cr_a = sa->content_rect_screen();
  const float hx = cr_a.x + conf_rect.x + conf_rect.width * 0.5f;
  const float hy = cr_a.y + conf_rect.y + conf_rect.height * 0.5f;

  std::vector<ipc::Packet> move_evs;
  engine.dispatch_pointer_move(hx, hy, 0, move_evs, 9001);
  CHECK(engine.current_highlight().has_value());
  CHECK(!engine.current_highlight()->is_drop_target);
  CHECK(engine.current_highlight()->element_id == "conf");

  // Click -> PresentationPicked delivered to Window B with translated fs.dir!
  std::vector<ipc::Packet> click_evs;
  engine.dispatch_pointer_button(0, false, hx, hy, 0, click_evs, 9002);
  for (auto &p : click_evs) {
    CHECK(pair.server->send(std::move(p)) == ipc::TransportStatus::Ok);
  }
  CHECK(conn.dispatch_pending() >= 1);
  CHECK(got_picked);

  // Reactive live update: file deleted -> all presentations with that URI become .obj-stale!
  CHECK(conn.update_presentation_state("file:///etc/giraffa.conf",
                                       /*stale=*/true,
                                       "giraffa.conf (deleted)") ==
        ipc::TransportStatus::Ok);
  pump();
  CHECK(doc_a->document().query_inner_text("#conf") == "giraffa.conf (deleted)");
  CHECK(doc_a->document().query_attr("#conf", "class").find("obj-stale") !=
        std::string::npos);

  std::cout << "   [PASS] Genera pick + translator (fs.file -> fs.dir) + reactive .obj-stale\n";
}

void test_wayland_window_with_full_html_css_themes() {
  std::cout << "4) Testing Wayland PixelSurfaceContent wrapped in full HTML+CSS themes (top -> sidebar -> custom)...\n";

  raster::CompositorScene scene;
  CHECK(scene.fonts().register_font_file("Roboto", 400, false,
                                         GIRAFFA_TEST_FONT_PATH));
  scene.fonts().set_default_family("Roboto");

  // Create a raw Wayland-origin Mode 1 Pixel window directly on CompositorScene (zero FlatBuffers!)
  auto wl_pixels =
      std::make_shared<raster::PixelSurfaceContent>(scene.allocate_pixel_image_id());
  std::vector<std::uint8_t> bgra(64 * 64 * 4, 0xCC);
  CHECK(wl_pixels->commit_pixels(64, 64, 64 * 4,
                                 protocol::PixelFormat::BGRA8888, bgra));

  raster::WindowCreateParams wp;
  wp.id = 500;
  wp.origin = raster::ClientOrigin::Wayland;
  wp.role = protocol::SurfaceRole::Toplevel;
  wp.decoration = protocol::DecorationMode::Themed;
  wp.title = "Firefox (Wayland)";
  wp.app_id = "org.mozilla.firefox";
  wp.geometry = raster::RectF{50, 40, 400, 300};

  auto *wl_win = scene.create_window(wp, wl_pixels);
  CHECK(wl_win != nullptr);
  CHECK(wl_win->chrome != nullptr);
  CHECK(wl_win->chrome->state_classes()
            .find("wayland-client") != std::string::npos);

  // Add a WM-provided default Live Widget (draggable window proxy/screenshot) to the Wayland window!
  objects::LiveWidget proxy_widget;
  proxy_widget.widget_id = "wl-grab";
  proxy_widget.slot = 0;
  proxy_widget.label = "Snap";
  proxy_widget.presentation = objects::LivePresentation{
      .object_type = "image/png",
      .object_uri = "window://500/snapshot",
      .label = "Firefox Snapshot",
      .preview_uri = {},
      .offered_types = {"image/png"},
      .metadata = {},
      .stale = false,
  };
  CHECK(scene.set_window_titlebar_widgets(500, {proxy_widget}));

  // 1) Default top-titlebar theme: client-viewport sits below the 36px titlebar inside 1px outer border
  const auto vp_top = wl_win->content_rect_local();
  CHECK(vp_top.y >= 36.0f);
  CHECK(vp_top.width > 380.0f && vp_top.width <= 400.0f);
  CHECK(vp_top.height > 250.0f && vp_top.height < 270.0f);

  // Even for a Wayland window, dragging its WM-injected Live Widget works out of the box!
  CHECK(scene.begin_drag_from_titlebar_widget(500, "wl-grab"));
  CHECK(scene.is_dragging());
  scene.cancel_drag();

  // 2) Hot-swap to vertical sidebar HTML+CSS theme: client-viewport shifts right (x >= 120, y <= 4)!
  scene.set_window_theme(raster::WindowTheme::sidebar_theme());
  const auto vp_side = wl_win->content_rect_local();
  CHECK(vp_side.x >= 120.0f);
  CHECK(vp_side.y <= 4.0f);
  CHECK(vp_side.width > 260.0f && vp_side.width < 285.0f);
  CHECK(vp_side.height > 290.0f);

  // Paint full themed Wayland window (HTML+CSS sidebar chrome + Wayland BGRA texture inside client-viewport)
  raster::DisplayList dl;
  scene.paint_all(dl);
  CHECK(dl.command_count() > 5);

  // 3) Switch to DecorationMode::Custom (xdg-decoration client-side): chrome removed, full 400x300 viewport!
  CHECK(scene.set_window_decoration(500, protocol::DecorationMode::Custom));
  CHECK(wl_win->chrome == nullptr);
  const auto vp_custom = wl_win->content_rect_local();
  CHECK(vp_custom.x == 0.0f && vp_custom.y == 0.0f);
  CHECK(vp_custom.width == 400.0f && vp_custom.height == 300.0f);

  std::cout << "   [PASS] Wayland window themed by HTML+CSS (top vp.y=" << vp_top.y
            << " -> sidebar vp.x=" << vp_side.x << " -> custom 400x300)\n";
}

} // namespace

int main() {
  test_i18n_and_live_locale_switch();
  test_titlebar_save_widget_drag_to_desktop_thread();
  test_genera_input_expectation_and_reactive_stale();
  test_wayland_window_with_full_html_css_themes();
  std::cout << "All i18n, Live Widget, Wayland Theme & Genera Presentation tests passed.\n";
  return 0;
}
