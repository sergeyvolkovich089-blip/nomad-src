#include <giraffa/config/theme_engine.hxx>
#include <giraffa/display.hxx>
#include <giraffa/ipc/shared_memory.hxx>
#include <giraffa/ipc/transport.hxx>
#include <giraffa/protocol/codec.hxx>
#include <giraffa/raster.hxx>

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <initializer_list>
#include <iostream>
#include <string>
#include <tuple>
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

template <typename CmdT>
std::size_t count_commands(const raster::DisplayList &dl) {
  std::size_t n = 0;
  for (const auto &cmd : dl.commands()) {
    if (std::holds_alternative<CmdT>(cmd)) {
      ++n;
    }
  }
  return n;
}

void test_font_engine_harfbuzz() {
  std::cout << "1) Testing HarfBuzz FontEngine with Roboto-Regular.ttf...\n";
  raster::FontEngine fonts;
  const bool loaded = fonts.register_font_file(
      "Roboto", 400, false, GIRAFFA_TEST_FONT_PATH);
  CHECK(loaded);

  raster::FontMetrics fm{};
  raster::FontSpec spec;
  spec.family = "Roboto, sans-serif";
  spec.size_px = 20.0f;
  const raster::FontId fid = fonts.resolve_font(spec, &fm);
  CHECK(fid != 0);
  CHECK(fm.ascent > 10.0f);
  CHECK(fm.descent > 1.0f);
  CHECK(fm.x_height > 5.0f);
  CHECK(fm.ch_width > 5.0f);

  const float w_hello = fonts.measure_text(fid, "Hello");
  const float w_long = fonts.measure_text(fid, "Hello GiraffaOS!");
  CHECK(w_hello > 20.0f);
  CHECK(w_long > w_hello * 2.0f);

  const auto glyphs = fonts.shape_text(fid, "Giraffa");
  CHECK(glyphs.size() == 7);
  CHECK(glyphs[0].x_advance > 0.0f);
  CHECK(!fonts.font_bytes(fid).empty());
  fonts.release_font(fid);
  std::cout << "   [PASS] HarfBuzz metrics & shaping (width('Hello')="
            << w_hello << "px)\n";
}

void test_document_surface_html_css_svg() {
  std::cout << "2) Testing DocumentSurface (litehtml + LunaSVG + DisplayList)...\n";
  raster::FontEngine fonts;
  CHECK(fonts.register_font_file("Roboto", 400, false, GIRAFFA_TEST_FONT_PATH));
  fonts.set_default_family("Roboto");

  raster::DocumentSurface doc(fonts);
  doc.set_viewport(640, 480, 2.0f);

  const std::string ext_svg =
      "<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32'>"
      "<circle cx='16' cy='16' r='14' fill='#38bdf8'/></svg>";
  CHECK(doc.register_resource(
      "giraffa://icons/dot.svg", protocol::ResourceKind::Svg,
      {reinterpret_cast<const std::uint8_t *>(ext_svg.data()),
       ext_svg.size()}));

  const std::string html = R"(
    <!DOCTYPE html>
    <html>
      <head><title>Giraffa Panel</title></head>
      <body>
        <div id="card" class="panel">
          <h1 id="heading">Giraffa Desktop</h1>
          <img id="ext-icon" src="giraffa://icons/dot.svg" width="32" height="32" />
          <svg id="inline-icon" width="24" height="24" viewBox="0 0 24 24">
            <rect x="2" y="2" width="20" height="20" rx="4" fill="currentColor" />
          </svg>
          <button id="btn-apply" value="go">Apply</button>
          <div id="removable">Temp</div>
        </div>
      </body>
    </html>
  )";

  const std::string css = R"(
    body { margin: 0; font-family: Roboto, sans-serif; color: #f8fafc; }
    #card {
      display: flex;
      flex-direction: column;
      gap: 8px;
      width: 300px;
      padding: 16px;
      background: linear-gradient(90deg, #1e293b, #0f172a);
      border: 2px solid #38bdf8;
      border-radius: 12px;
      box-shadow: 0 4px 12px rgba(0, 0, 0, 0.4);
    }
    #btn-apply {
      display: block;
      width: 120px;
      height: 36px;
      background: #2563eb;
      color: #ffffff;
      border-radius: 6px;
    }
  )";

  CHECK(doc.load_document(html, css, "giraffa://app/"));
  CHECK(doc.title() == "Giraffa Panel");

  const float content_h = doc.layout();
  CHECK(content_h > 80.0f);
  CHECK(doc.query_inner_text("#heading") == "Giraffa Desktop");

  const auto btn_rect = doc.query_element_rect("#btn-apply");
  CHECK(btn_rect.width >= 100.0f);
  CHECK(btn_rect.height >= 30.0f);

  const auto &dl = doc.ensure_display_list();
  CHECK(!dl.empty());
  CHECK(count_commands<raster::CmdFillLinearGradient>(dl) >= 1);
  CHECK(count_commands<raster::CmdDrawBorders>(dl) >= 1);
  CHECK(count_commands<raster::CmdDrawBoxShadow>(dl) >= 1);
  CHECK(count_commands<raster::CmdDrawText>(dl) >= 2);
  // Both external <img> SVG and inline <svg> should emit DrawImage commands!
  CHECK(count_commands<raster::CmdDrawImage>(dl) >= 2);

  // Verify hit-testing & semantic Click event on #btn-apply
  const float cx = btn_rect.x + btn_rect.width * 0.5f;
  const float cy = btn_rect.y + btn_rect.height * 0.5f;
  doc.on_pointer_move(cx, cy);
  doc.on_pointer_button(0, true, cx, cy);
  doc.on_pointer_button(0, false, cx, cy);

  const auto ui_events = doc.drain_ui_events();
  bool got_click = false;
  for (const auto &ev : ui_events) {
    if (ev.kind == protocol::UiEventKind::Click && ev.target_id == "btn-apply") {
      got_click = true;
    }
  }
  CHECK(got_click);

  std::cout << "   [PASS] DocumentSurface commands=" << dl.command_count()
            << ", button rect=(" << btn_rect.x << "," << btn_rect.y << " "
            << btn_rect.width << "x" << btn_rect.height << ")\n";
}

/// A window that shows its progress is a new document several times a second:
/// a button in it can be clicked all the same.
void test_click_across_documents() {
  std::cout << "2b) Testing a click while the document is replaced...\n";
  raster::FontEngine fonts;
  CHECK(fonts.register_font_file("Roboto", 400, false, GIRAFFA_TEST_FONT_PATH));
  fonts.set_default_family("Roboto");
  raster::DocumentSurface doc(fonts);
  doc.set_viewport(300, 200);
  const std::string css = "button { display: block; width: 100px; height: 30px; }";
  const auto show = [&](int percent, const char *id, const char *view) {
    CHECK(doc.load_document("<p>" + std::to_string(percent) + "%</p><button id='" + id + "'>Stop</button>", css,
                            "giraffa://app/", view));
    (void)doc.ensure_display_list();
  };
  const auto clicked = [&] {
    std::string out;
    for (const auto &ev : doc.drain_ui_events()) {
      if (ev.kind == protocol::UiEventKind::Click) out += ev.target_id;
    }
    return out;
  };
  show(1, "stop", "work");
  const auto r = doc.query_element_rect("#stop");
  const float x = r.x + 20.0f, y = r.y + 10.0f;
  doc.on_pointer_move(x, y);
  (void)doc.drain_ui_events();
  show(2, "stop", "work");
  CHECK(doc.drain_ui_events().empty()); // the pointer did not move
  doc.on_pointer_button(0, true, x, y);
  show(3, "stop", "work");
  show(4, "stop", "work");
  doc.on_pointer_button(0, false, x, y);
  CHECK(clicked() == "stop");
  show(5, "stop", "work");
  doc.on_pointer_button(0, false, x, y);
  CHECK(clicked().empty());

  // Another button came to this place, or another page: it was not pressed.
  doc.on_pointer_button(0, true, x, y);
  show(6, "close", "work");
  doc.on_pointer_button(0, false, x, y);
  CHECK(clicked().empty());
  show(7, "stop", "work");
  doc.on_pointer_button(0, true, x, y);
  show(8, "stop", "done");
  doc.on_pointer_button(0, false, x, y);
  CHECK(clicked().empty());
  // The pointer went away with the button down.
  doc.on_pointer_button(0, true, x, y);
  doc.on_pointer_leave();
  show(9, "stop", "done");
  doc.on_pointer_move(x, y);
  doc.on_pointer_button(0, false, x, y);
  CHECK(clicked().empty());
  std::cout << "   [PASS] click across documents\n";
}

/// A class no element had when the document came: its rules are found, and are
/// gone with it. The rest of the cascade stays as it was.
void test_classes_that_come_later() {
  std::cout << "2c) Testing classes set on a shown document...\n";
  raster::FontEngine fonts;
  CHECK(fonts.register_font_file("Roboto", 400, false, GIRAFFA_TEST_FONT_PATH));
  fonts.set_default_family("Roboto");
  raster::DocumentSurface doc(fonts);
  doc.set_viewport(400, 300);
  CHECK(doc.load_document("<div id='a' class='box' style='height: 20px'><div id='in' class='part'>x</div></div>"
                          "<div id='b' class='box'>y</div><div id='gone'>z</div>",
                          ".on { width: 77px; } .box { width: 100px; } .box.wide { width: 200px; }"
                          ".wide .part { width: 50px; } .wide::before { content: 'mark'; display: block; height: 9px; }"
                          ".away { display: none; } .part { width: 30px; }"));
  const auto set = [&](std::initializer_list<std::tuple<const char *, const char *, bool>> classes, const char *css = nullptr) {
    flatbuffers::FlatBufferBuilder b;
    std::vector<flatbuffers::Offset<protocol::DomPatch>> ops;
    if (css != nullptr) {
      ops.push_back(protocol::CreateDomPatch(b, protocol::DomPatchOp::PatchAppendCss,
                                             protocol::CreatePatchAppendCss(b, b.CreateString(css)).Union()));
    }
    for (const auto &[id, name, on] : classes) {
      const auto i = b.CreateString(id), n = b.CreateString(name);
      ops.push_back(protocol::CreateDomPatch(b, protocol::DomPatchOp::PatchToggleClass,
                                             protocol::CreatePatchToggleClass(b, i, n, on).Union()));
    }
    b.Finish(protocol::CreateApplyDomPatch(b, 1, b.CreateVector(ops)));
    CHECK(doc.apply_dom_patch(*flatbuffers::GetRoot<protocol::ApplyDomPatch>(b.GetBufferPointer())));
    (void)doc.layout();
  };
  const auto rect = [&](const char *id) { return doc.query_element_rect(id); };
  (void)doc.layout();
  const float top = rect("#in").y, last = rect("#gone").y;
  CHECK(rect("#a").width == 100 && rect("#in").width == 30);
  set({{"a", "wide", true}});
  CHECK(rect("#a").width == 200 && rect("#a").height == 20 && rect("#in").width == 50 && rect("#in").y == top + 9);
  CHECK(rect("#b").width == 100);
  // `.box` comes after `.on` in the sheet, and so it wins.
  set({{"b", "on", true}, {"b", "box", false}});
  CHECK(rect("#b").width == 77);
  set({{"b", "box", true}});
  CHECK(rect("#b").width == 100);
  // What is taken away leaves nothing, also what the rules had made.
  set({{"a", "wide", false}});
  CHECK(rect("#a").width == 100 && rect("#in").width == 30 && rect("#in").y == top);
  set({{"b", "away", true}});
  CHECK(rect("#gone").y < last);
  set({{"b", "away", false}});
  CHECK(rect("#gone").y == last);
  // A sheet that was added holds for what is styled later.
  set({}, ".late { width: 44px; }");
  set({{"a", "late", true}});
  CHECK(rect("#a").width == 44);
  std::cout << "   [PASS] classes that come later\n";
}

/// A window learns its room at once when it is not what it asked for.
void test_first_configure() {
  std::cout << "2d) Testing what a new window is told of its size...\n";
  auto pair = ipc::create_in_memory_transport_pair();
  auto shm = ipc::create_in_memory_shm_allocator();
  raster::RasterEngine engine(shm);
  display::Connection client(std::move(pair.client), shm);
  std::vector<display::ConfigureInfo> told;
  display::EventCallbacks on;
  on.on_configure = [&](const display::ConfigureInfo &info) { told.push_back(info); };
  client.set_callbacks(std::move(on));
  const auto pump = [&] {
    ipc::Packet req;
    while (pair.server->recv(req, 0) == ipc::TransportStatus::Ok) {
      std::vector<ipc::Packet> answers;
      (void)engine.handle_client_packet(std::move(req), answers, 1000);
    }
    std::vector<raster::RoutedPacket> out;
    engine.sync_native_configures(out);
    for (auto &packet : out) CHECK(pair.server->send(std::move(packet.packet)) == ipc::TransportStatus::Ok);
    (void)client.dispatch_pending();
  };
  display::SurfaceCreateDesc desc;
  desc.mode = protocol::SurfaceMode::Document;
  desc.role = protocol::SurfaceRole::Toplevel;
  desc.decoration = protocol::DecorationMode::Themed;
  desc.width = 520;
  desc.height = 640;
  const auto titled = client.create_surface(desc);
  CHECK(titled.has_value());
  pump();
  CHECK(told.size() == 1 && told[0].surface_id == titled->id());
  CHECK(told[0].width <= 520 && told[0].height < 640 && told[0].height > 560);
  pump();
  CHECK(told.size() == 1);
  desc.decoration = protocol::DecorationMode::Custom;
  const auto bare = client.create_surface(desc);
  CHECK(bare.has_value());
  pump();
  CHECK(told.size() == 1);
  std::cout << "   [PASS] the first size\n";
}

void test_hybrid_client_to_raster_engine() {
  std::cout << "3) Testing end-to-end libdisplay <-> RasterEngine (Mode 1 + Mode 2)...\n";

  auto pair = ipc::create_in_memory_transport_pair();
  auto shm = ipc::create_in_memory_shm_allocator();

  raster::RasterEngine engine(shm);
  CHECK(engine.fonts().register_font_file("Roboto", 400, false,
                                          GIRAFFA_TEST_FONT_PATH));
  engine.fonts().set_default_family("Roboto");

  auto pump_server = [&]() {
    ipc::Packet req;
    while (pair.server->recv(req, 0) == ipc::TransportStatus::Ok) {
      std::vector<ipc::Packet> responses;
      CHECK(engine.handle_client_packet(std::move(req), responses, 1000));
      for (auto &resp : responses) {
        CHECK(pair.server->send(std::move(resp)) == ipc::TransportStatus::Ok);
      }
    }
  };

  display::Connection client(std::move(pair.client), shm);
  bool got_buffer_release = false;
  bool got_frame_pixel = false;
  bool got_frame_doc = false;
  bool got_ui_click = false;

  display::EventCallbacks cbs;
  cbs.on_buffer_release = [&](const display::BufferReleaseInfo &rel) {
    CHECK(rel.buffer_id != 0);
    got_buffer_release = true;
  };
  cbs.on_frame_done = [&](const display::FrameDoneInfo &fd) {
    if (fd.frame_token == 10) {
      got_frame_pixel = true;
    } else if (fd.frame_token == 20) {
      got_frame_doc = true;
    }
  };
  cbs.on_ui_event = [&](const display::UiEventInfo &ev) {
    if (ev.kind == protocol::UiEventKind::Click && ev.target_id == "action") {
      got_ui_click = true;
    }
  };
  client.set_callbacks(std::move(cbs));

  // Handshake (client sends Hello, we pump server, client reads Welcome)
  // Using a tiny helper thread or non-blocking manual pump:
  // Since handshake() sends then blocks for recv, send via helper thread:
  std::optional<display::WelcomeInfo> welcome;
  {
    flatbuffers::FlatBufferBuilder b(128);
    const auto name = b.CreateString("hybrid-client");
    const auto hello = protocol::CreateHello(
        b, protocol::kProtocolVersion, name,
        static_cast<std::uint32_t>(protocol::CapabilityFlag::PixelShm) |
            static_cast<std::uint32_t>(
                protocol::CapabilityFlag::DocumentHtmlCss));
    CHECK(client.send_client_envelope(b, protocol::ClientMessage::Hello,
                                      hello.Union()) ==
          ipc::TransportStatus::Ok);
    pump_server();
    bool got_welcome = false;
    client.callbacks().on_welcome = [&](const display::WelcomeInfo &w) {
      welcome = w;
      got_welcome = true;
    };
    CHECK(client.dispatch_pending() == 1);
    CHECK(got_welcome && welcome->server_name == "GiraffaRasterEngine");
  }

  // ---- Surface 1: Mode 1 (Pixel SHM BGRA8888) at (0, 0, 32x32) ----
  auto pixel_surf = client.create_pixel_surface(32, 32, "Wayland-like Pixel");
  CHECK(pixel_surf.has_value());
  CHECK(pixel_surf->set_geometry(protocol::Rect(0, 0, 32, 32)) ==
        ipc::TransportStatus::Ok);
  auto pbuf =
      pixel_surf->allocate_pixel_buffer(32, 32, protocol::PixelFormat::BGRA8888);
  CHECK(pbuf.has_value());
  // Write BGRA (B=0x11, G=0x22, R=0x33, A=0xFF) at pixel (0,0)
  pbuf->pixels()[0] = 0x11;
  pbuf->pixels()[1] = 0x22;
  pbuf->pixels()[2] = 0x33;
  pbuf->pixels()[3] = 0xFF;
  CHECK(pixel_surf->attach_buffer(*pbuf) == ipc::TransportStatus::Ok);
  CHECK(pixel_surf->commit(/*frame_token=*/10) == ipc::TransportStatus::Ok);

  // ---- Surface 2: Mode 2 (HTML+CSS Document) at (100, 50, 300x200) ----
  auto doc_surf = client.create_document_surface(300, 200, "Native HTML UI");
  CHECK(doc_surf.has_value());
  CHECK(doc_surf->set_geometry(protocol::Rect(100, 50, 300, 200)) ==
        ipc::TransportStatus::Ok);
  CHECK(doc_surf->load_document(
            "<div id='box'><span id='label'>Old</span>"
            "<button id='action'>Click</button></div>",
            "body{margin:0}#action{display:block;width:100px;height:40px;"
            "background:#10b981;color:#fff}") == ipc::TransportStatus::Ok);

  auto patch = doc_surf->begin_patch();
  patch.set_text("label", "Updated via Patch")
      .toggle_class("action", "primary", true)
      .set_inline_style("box", "padding", "10px");
  CHECK(patch.send() == ipc::TransportStatus::Ok);
  CHECK(doc_surf->commit(/*frame_token=*/20) == ipc::TransportStatus::Ok);

  // Server processes all queued messages and replies
  pump_server();
  CHECK(client.dispatch_pending() >= 3);
  CHECK(got_buffer_release);
  CHECK(got_frame_pixel);
  CHECK(got_frame_doc);

  // Verify Mode 1 BGRA -> RGBA8888 lazy conversion in PixelSurfaceContent
  const auto *s1 = engine.find_window(pixel_surf->id());
  CHECK(s1 != nullptr && s1->content != nullptr &&
        s1->content->kind() == raster::ContentKind::Pixel);
  const auto *px1 =
      static_cast<const raster::PixelSurfaceContent *>(s1->content.get());
  CHECK(px1->native_frame().format == protocol::PixelFormat::BGRA8888);
  const auto &rgba1 = px1->rgba_bitmap();
  CHECK(rgba1.valid());
  CHECK(rgba1.rgba[0] == 0x33); // R
  CHECK(rgba1.rgba[1] == 0x22); // G
  CHECK(rgba1.rgba[2] == 0x11); // B
  CHECK(rgba1.rgba[3] == 0xFF); // A

  // Verify Mode 2 DOM patch applied on CommitSurface
  const auto *s2 = engine.find_window(doc_surf->id());
  CHECK(s2 != nullptr && s2->content != nullptr &&
        s2->content->kind() == raster::ContentKind::Document);
  const auto *doc2 =
      static_cast<const raster::DocumentSurfaceContent *>(s2->content.get());
  CHECK(doc2->document().query_inner_text("#label") == "Updated via Patch");

  // Composite BOTH Mode 1 and Mode 2 into a single unified DisplayList!
  raster::DisplayList composite;
  engine.paint_all(composite);
  CHECK(count_commands<raster::CmdDrawImage>(composite) >= 1); // Mode 1 surface
  CHECK(count_commands<raster::CmdDrawText>(composite) >= 2);  // Mode 2 surface

  // Route compositor pointer click into Surface 2's #action button using theme's client-viewport
  const auto btn_local = doc2->document().query_element_rect("#action");
  const auto content_screen = s2->content_rect_screen();
  const float click_x = content_screen.x + btn_local.x + btn_local.width * 0.5f;
  const float click_y =
      content_screen.y + btn_local.y + btn_local.height * 0.5f;

  std::vector<ipc::Packet> ui_packets;
  engine.dispatch_pointer_move(click_x, click_y, 0, ui_packets, 2000);
  engine.dispatch_pointer_button(0, true, click_x, click_y, 0, ui_packets, 2001);
  engine.dispatch_pointer_button(0, false, click_x, click_y, 0, ui_packets, 2002);
  for (auto &ev_pkt : ui_packets) {
    CHECK(pair.server->send(std::move(ev_pkt)) == ipc::TransportStatus::Ok);
  }
  CHECK(client.dispatch_pending() >= 1);
  CHECK(got_ui_click);

  std::cout << "   [PASS] Hybrid composite commands=" << composite.command_count()
            << ", semantic UiEvent(Click, 'action') received by client\n";
}


void test_native_shell_surface() {
  std::cout << "4) Testing native (non-HTML) ShellSurfaceContent...\n";
  raster::FontEngine fonts;
  CHECK(fonts.register_font_file("Roboto", 400, false,
                                 GIRAFFA_TEST_FONT_PATH));
  fonts.set_default_family("Roboto");

  auto model = std::make_shared<raster::ShellModel>();
  model->style = raster::ShellStyle::from_tokens(config::ThemeTokens{});
  model->theme_name = "material-dark";
  model->boards = {{"system", "System", true, true, {}},
                   {"work", "Work", false, false, {}}};
  raster::RailCard shelf;
  shelf.kind = raster::RailCardKind::Shelf;
  shelf.id = "shelf-drop";
  shelf.title = "Flow Shelf";
  shelf.hint = "Drop here";
  shelf.obj_type = "giraffa/fs.dir";
  shelf.obj_ref = "giraffa://session/shelf";
  shelf.accepts = {"text/*"};
  model->rail = {shelf};

  raster::ShellSurfaceContent shell(fonts);
  shell.set_viewport(1280, 720, 1.0f);
  shell.set_model(model);
  raster::DisplayList dl;
  shell.paint(dl, raster::RectF{0, 0, 1280, 720});
  CHECK(dl.command_count() > 20);

  auto click_scan = [&](float x0, float x1, const char *want, float y = 17) {
    for (float x = x0; x < x1; x += 4) {
      shell.on_pointer_move(x, y, 0);
      shell.on_pointer_button(0, true, x, y, 0);
      for (auto &ev : shell.on_pointer_button(0, false, x, y, 0)) {
        if (ev.target_id == want) return true;
      }
    }
    return false;
  };
  // Previously clicks on the worker-backed desktop were silently dropped.
  CHECK(click_scan(1000, 1270, "btn-toggle-rail"));
  CHECK(click_scan(1030, 1270, "board-work", 58));

  // The column: nothing above the desktop, workspaces by name, the active one
  // with its windows right under it, on either side of the screen.
  for (const bool left : {true, false}) {
    for (const bool collapsed : {true, false}) {
      auto q = std::make_shared<raster::ShellModel>();
      q->style = model->style;
      q->column = true;
      q->panel_left = left;
      q->rail_collapsed = collapsed;
      q->rail_width = collapsed ? q->top_height : 252.0f;
      q->boards.resize(4);
      const char *names[] = {"Диплом", "Mail", "New space", "Spare"};
      for (std::size_t i = 0; i < 4; ++i) {
        q->boards[i].id = "s" + std::to_string(i);
        q->boards[i].name = names[i];
      }
      q->boards[0].active = true;
      q->boards[2].fresh = true;
      q->boards[3].fresh = q->boards[3].hidden = true;
      q->launchers = {{"pinned", "Pinned"}};
      for (std::uint64_t id = 1; id <= 60; ++id) {
        q->dock.push_back({id, "Window", "app", id == 2, false, id <= 2});
        q->dock.back().board = id <= 2 ? 0 : 1;
      }
      auto rect_of = [&](raster::ShellSurfaceContent &sh, std::string_view id) {
        for (const auto &h : sh.hits()) {
          if (h.id == id) return h.rect;
        }
        return raster::RectF{};
      };
      raster::ShellSurfaceContent sh(fonts);
      sh.set_viewport(1280, 720, 1.0f);
      sh.set_model(q);
      raster::DisplayList d;
      sh.paint(d, raster::RectF{0, 0, 1280, 720});
      for (const auto &h : sh.hits()) {
        CHECK(q->over_panel(h.rect.x, h.rect.y, 1280.0f));
        CHECK(h.rect.x >= 0 && h.rect.x + h.rect.width <= 1280.0f);
        CHECK(!left || h.rect.x + h.rect.width <= q->rail_width);
        CHECK(h.rect.y >= 0 && h.rect.y + h.rect.height <= 720.0f);
      }
      const auto s0 = rect_of(sh, "board-s0"), w1 = rect_of(sh, "dock-win-1"),
                 w2 = rect_of(sh, "dock-win-2"), s1 = rect_of(sh, "board-s1");
      CHECK(s0.y < w1.y && w1.y < w2.y && w2.y + w2.height <= s1.y);
      CHECK(rect_of(sh, "board-s2").width > 0 && rect_of(sh, "board-s3").width == 0);
      CHECK(rect_of(sh, "dock-win-3").width == 0);     // not on this workspace
      CHECK(rect_of(sh, "launch-pinned").width == 0);  // lives in the launcher
      CHECK(rect_of(sh, "btn-apps-menu").width > 0 && rect_of(sh, "qs-focus").width > 0);

      // Where a row can be dropped: on a row, between rows, on another name.
      const auto snap = sh.presentation_snapshot();
      const auto zone = [&](float y) {
        const auto *t = snap->hit_test_drop_target(w1.x + 20, y);
        return t != nullptr ? t->element_id : std::string{};
      };
      CHECK(zone(w1.y + 1) == "rail-gap-1" && zone(w2.y + 1) == "rail-gap-2");
      CHECK(zone(w1.y + w1.height / 2) == "rail-tab-1");
      CHECK(zone(w2.y + w2.height / 2) == "rail-tab-2");
      CHECK(zone(w2.y + w2.height) == "rail-gap-end");
      CHECK(zone(s1.y + 18) == "board-drop-1" && !zone(s0.y + 12).starts_with("board"));

      // A window dragged onto another workspace's name goes there; its own
      // workspace and the rest of the panel leave it to edge snapping.
      const auto over = [&](raster::RectF r) {
        return sh.window_drag_over(r.x + 5, r.y + r.height / 2, true);
      };
      CHECK(over(s1) == std::optional<std::size_t>(1));
      CHECK(!over(s0) && !over(w1));
      CHECK(!sh.window_drag_over(640, s1.y + 5, true));

      // More windows than room: the rest is one step away, nothing overlaps.
      q = std::make_shared<raster::ShellModel>(*q);
      for (auto &w : q->dock) w.on_active_board = true;
      sh.set_model(q);
      sh.paint(d, raster::RectF{0, 0, 1280, 720});
      const auto more = rect_of(sh, "btn-overview");
      CHECK(more.width > 0 && rect_of(sh, "dock-win-60").width == 0);
      CHECK(more.y + more.height <= rect_of(sh, "board-s1").y);
      CHECK(rect_of(sh, "board-s2").y + 36.0f <= rect_of(sh, "btn-toggle-rail").y);
    }
  }

  // The quiet shell: workspaces and programs live in the panel, the collapsed
  // panel is as thick as the top bar, and nothing else creeps back.
  for (const bool collapsed : {true, false}) {
    auto q = std::make_shared<raster::ShellModel>(*model);
    q->rail.clear();
    q->rail_collapsed = collapsed;
    q->rail_width = collapsed ? q->top_height : 252.0f;
    q->has_theme_picker = q->has_wallpaper_picker = true;
    q->launchers = {{"pinned", "Pinned"}, {"away", "Away"}};
    q->dock = {{7, "Here", "here", true, false, true},
               {8, "Away", "away", false, false, false}};
    for (int i = 0; i < 40; ++i) {
      q->notifications.push_back({static_cast<std::uint64_t>(i + 1), "N", "b", "10:00", ""});
    }
    raster::ShellSurfaceContent sh(fonts);
    sh.set_viewport(1280, 720, 1.0f);
    sh.set_model(q);
    raster::DisplayList d;
    sh.paint(d, raster::RectF{0, 0, 1280, 720});
    const float rail_x = 1280.0f - q->rail_width;
    bool boards = false, here = false, away = false, pinned = false;
    for (const auto &h : sh.hits()) {
      CHECK(h.rect.x >= 0 && h.rect.x + h.rect.width <= 1280.0f);
      CHECK(h.rect.y >= 0 && h.rect.y + h.rect.height <= 720.0f);
      if (h.rect.y < q->top_height) {
        CHECK(h.id == "btn-toggle-rail" || h.id == "btn-apps-menu");
      } else {
        CHECK(h.rect.x >= rail_x); // the empty desktop has no controls
      }
      boards = boards || h.id == "board-work";
      here = here || h.id == "dock-win-7";
      away = away || h.id == "dock-win-8"; // the pin leads to its window
      pinned = pinned || h.id == "launch-pinned";
    }
    CHECK(boards && here && away && pinned);
    // No two controls overlap, whatever the number of notifications.
    const auto hs = sh.hits();
    for (std::size_t i = 0; i < hs.size(); ++i) {
      for (std::size_t j = i + 1; j < hs.size(); ++j) {
        const auto &a = hs[i].rect, &b = hs[j].rect;
        const bool apart = a.x + a.width <= b.x + 0.01f || b.x + b.width <= a.x + 0.01f ||
                           a.y + a.height <= b.y + 0.01f || b.y + b.height <= a.y + 0.01f;
        if (!apart) std::cerr << "overlap: " << hs[i].id << " / " << hs[j].id << "\n";
        CHECK(apart);
      }
    }
  }

  // A tooltip is painted with the overlay, so no window can cover it.
  {
    raster::ShellSurfaceContent sh(fonts);
    sh.set_viewport(1280, 720, 1.0f);
    sh.set_model(model);
    raster::DisplayList base, idle, over;
    sh.paint(base, raster::RectF{0, 0, 1280, 720});
    sh.paint_topmost_overlay(idle);
    CHECK(idle.command_count() == 0);
    sh.on_pointer_move(1260, 20, 0);
    sh.paint(base, raster::RectF{0, 0, 1280, 720});
    sh.paint_topmost_overlay(over);
    CHECK(count_commands<raster::CmdDrawText>(over) == 1);
  }

  // The collapsed panel slides names out while the pointer rests on it; icons
  // keep their place, and only the names take the pointer from windows.
  {
    auto q = std::make_shared<raster::ShellModel>(*model);
    q->rail.clear();
    q->rail_collapsed = true;
    q->rail_width = q->top_height;
    q->dock = {{7, "Notes", "notes", true, false, true}};
    raster::ShellSurfaceContent sh(fonts);
    sh.set_viewport(1280, 720, 1.0f);
    sh.set_model(q);
    raster::DisplayList d;
    auto frame = [&] {
      d.clear();
      sh.paint(d, raster::RectF{0, 0, 1280, 720});
      sh.paint_topmost_overlay(d);
    };
    frame();
    raster::RectF row{};
    for (const auto &h : sh.hits()) {
      if (h.id == "dock-win-7") row = h.rect;
    }
    { // Opening: halfway the row is halfway, and is there only once.
      auto open = std::make_shared<raster::ShellModel>(*q);
      open->rail_collapsed = false;
      open->rail_width = 240.0f;
      sh.set_model(open);
      sh.set_panel_width(140.0f);
      frame();
      int seen = 0;
      for (const auto &h : sh.hits()) {
        if (h.id != "dock-win-7") continue;
        ++seen;
        CHECK(std::abs(h.rect.x - 1140.0f) < 0.5f);
      }
      CHECK(seen == 1);
      sh.set_model(q);
      sh.set_panel_width(q->rail_width);
      frame();
    }
    const float cx = row.x + 10, cy = row.y + 10;
    CHECK(!sh.overlay_captures(1150, cy));
    sh.on_pointer_move(cx, cy, 0);
    frame();
    CHECK(!sh.overlay_captures(1150, cy)); // the delay has not passed
    sh.set_peek_delay(std::chrono::milliseconds{0});
    frame();
    CHECK(sh.overlay_captures(1150, cy));
    CHECK(!sh.overlay_captures(cx, cy) && !sh.overlay_captures(1000, cy));
    int same_line = 0;
    for (const auto &h : sh.hits()) {
      if (h.id == "dock-win-7") {
        CHECK(h.rect.y == row.y && h.rect.height == row.height);
        ++same_line;
      }
    }
    CHECK(same_line == 2); // icon and name
    auto click = [&](std::uint32_t b, float x, float y) {
      std::vector<std::string> ids;
      for (bool down : {true, false}) {
        for (auto &ev : sh.on_pointer_button(b, down, x, y, 0)) ids.push_back(ev.target_id);
      }
      return ids;
    };
    CHECK(click(0, 1150, cy) == std::vector<std::string>{"dock-win-7"});
    CHECK(click(2, cx, cy) == std::vector<std::string>{"close-win-7"}); // middle

    // Right click: a menu, which takes every click until it is gone.
    CHECK(click(1, cx, cy).empty());
    frame();
    CHECK(sh.overlay_captures(10, 500));
    raster::RectF pin{};
    for (const auto &h : sh.hits()) {
      if (h.id == "pin-app-notes") pin = h.rect;
    }
    CHECK(pin.width > 0);
    CHECK(click(0, pin.x + 5, pin.y + 5) == std::vector<std::string>{"pin-app-notes"});
    frame();
    CHECK(!sh.overlay_captures(10, 500));

    sh.on_pointer_leave();
    frame();
    CHECK(!sh.overlay_captures(1150, cy));

    // A window dragged over the numbers finds its workspace; locked ones refuse.
    CHECK(!sh.window_drag_over(1260, 58, true));     // "system" is locked
    CHECK(sh.window_drag_over(1260, 94, true) == 1u); // "work"
    CHECK(!sh.window_drag_over(600, 94, false));
  }

  // More programs than fit: the list ends in "+N" instead of running over.
  {
    auto q = std::make_shared<raster::ShellModel>(*model);
    q->rail.clear();
    q->rail_collapsed = true;
    q->rail_width = q->top_height;
    for (std::uint64_t i = 0; i < 40; ++i) {
      q->dock.push_back({100 + i, "W", "w", false, false, true});
    }
    raster::ShellSurfaceContent sh(fonts);
    sh.set_viewport(1280, 720, 1.0f);
    sh.set_model(q);
    raster::DisplayList d;
    sh.paint(d, raster::RectF{0, 0, 1280, 720});
    float focus_y = 0, last = 0;
    bool more = false;
    for (const auto &h : sh.hits()) {
      if (h.id == "qs-focus") focus_y = h.rect.y;
      if (h.id.starts_with("dock-win-")) last = std::max(last, h.rect.y + h.rect.height);
      more = more || h.id == "btn-overview";
    }
    CHECK(more && last > 0 && last <= focus_y);
  }


  // App-published items: a tray chip and a Quick Settings tile get hit regions.
  {
    auto m2 = std::make_shared<raster::ShellModel>(*model);
    m2->tray_items = {{"ext-item:1", "build", "Build", "12/12 OK", true}};
    m2->quick_items = {{"ext-item:2", "nonexistent", "Profile", "Debug", false},
                       {"ext-item:3", "sun", "Lamp", "", true}};
    raster::ShellSurfaceContent sh2(fonts);
    sh2.set_viewport(1280, 900, 1.0f);
    sh2.set_model(m2);
    raster::DisplayList dl2;
    sh2.paint(dl2, raster::RectF{0, 0, 1280, 900});
    bool tray = false, qs1 = false, qs2 = false;
    raster::RectF tray_r{}, clock_r{};
    for (const auto &h : sh2.hits()) {
      if (h.id == "ext-item:1") { tray = true; tray_r = h.rect; CHECK(h.aria_label == "Build: 12/12 OK"); }
      if (h.id == "ext-item:2") qs1 = true;
      if (h.id == "ext-item:3") qs2 = true;
      if (h.id == "btn-toggle-rail") clock_r = h.rect;
    }
    CHECK(tray && qs1 && qs2);
    CHECK(tray_r.y < 40.0f && tray_r.x + tray_r.width <= clock_r.x); // left of built-ins
  }

  // Same click through the full RasterEngine pointer path (what main.cxx sees).
  {
    auto shm = ipc::create_in_memory_shm_allocator();
    raster::RasterEngine engine(shm);
    auto content = std::make_shared<raster::ShellSurfaceContent>(engine.fonts());
    content->set_model(model);
    CHECK(engine.register_native_surface(9000, raster::RectF{0, 0, 1280, 720},
                                         content));
    raster::DisplayList d2;
    engine.scene().paint_all(d2);
    auto clicked = [&](float x, float y) {
      std::vector<ipc::Packet> pk;
      engine.dispatch_pointer_move(x, y, 0, pk, 1);
      engine.dispatch_pointer_button(0, true, x, y, 0, pk, 2);
      engine.dispatch_pointer_button(0, false, x, y, 0, pk, 3);
      std::vector<std::string> ids;
      for (auto &p : pk) {
        if (const auto *env = protocol::decode_server_envelope(p.payload)) {
          if (env->payload_type() == protocol::ServerMessage::UiEvent) {
            if (const auto *ui = env->payload_as_UiEvent(); ui && ui->target_id())
              ids.push_back(ui->target_id()->str());
          }
        }
      }
      return ids;
    };
    bool got = false;
    for (float x = 1000; x < 1275; x += 2) {
      auto ids = clicked(x, 17);
      for (auto &i : ids) {
        if (i == "btn-toggle-rail") { got = true; std::cout << "   toggle at x=" << x << " n=" << ids.size() << "\n"; }
      }
      if (got) break;
    }
    CHECK(got);
  }

  auto snap = shell.presentation_snapshot();
  CHECK(snap != nullptr && snap->entries.size() >= 4);
  const objects::PresentationHitEntry *shelf_e = nullptr;
  const objects::PresentationHitEntry *wp_e = nullptr;
  const objects::PresentationHitEntry *dock_e = nullptr;
  const objects::PresentationHitEntry *rail_e = nullptr;
  for (const auto &entry : snap->entries) {
    if (entry.element_id == "shelf-drop") shelf_e = &entry;
    if (entry.element_id == "stage-wallpaper") wp_e = &entry;
    if (entry.element_id == "dock-drop") dock_e = &entry;
    if (entry.element_id == "rail-drop") rail_e = &entry;
  }
  CHECK(shelf_e != nullptr);
  CHECK(wp_e != nullptr);
  CHECK(dock_e != nullptr);
  CHECK(rail_e != nullptr);
  const auto *shelf_hit =
      snap->hit_test_drop_target(shelf_e->bounds.x + 5, shelf_e->bounds.y + 5);
  CHECK(shelf_hit != nullptr && shelf_hit->element_id == "shelf-drop");
  const auto *dock_hit =
      snap->hit_test_drop_target(dock_e->bounds.x + 10, dock_e->bounds.y + 10);
  CHECK(dock_hit != nullptr && dock_hit->element_id == "dock-drop");

  // Maximized-window header merged at the very start (left) of the top branch by default.
  auto m2 = std::make_shared<raster::ShellModel>(*model);
  m2->merged.active = true;
  m2->merged.align_left = true;
  m2->merged.buttons_left = true;
  m2->merged.title = "Filer";
  shell.set_model(m2);
  dl.clear();
  shell.paint(dl, raster::RectF{0, 0, 1280, 720});
  CHECK(click_scan(0, 200, "btn-merged-close"));

  // Optional center alignment remains supported via align_left = false.
  auto m3 = std::make_shared<raster::ShellModel>(*m2);
  m3->merged.align_left = false;
  shell.set_model(m3);
  dl.clear();
  shell.paint(dl, raster::RectF{0, 0, 1280, 720});
  CHECK(click_scan(250, 1000, "btn-merged-close"));

  // Buttons on the right stay put whatever the title and the tray are.
  auto close_rect = [&](const char *title, bool tray) {
    auto r = std::make_shared<raster::ShellModel>(*m2);
    r->merged.buttons_left = false;
    r->merged.title = title;
    if (tray) r->tray_items = {{"ext-item:1", "build", "Build", "12/12 OK", true}};
    shell.set_model(r);
    raster::DisplayList d;
    shell.paint(d, raster::RectF{0, 0, 1280, 720});
    raster::RectF close{}, item{};
    for (const auto &h : shell.hits()) {
      if (h.id == "btn-merged-close") close = h.rect;
      if (h.id == "ext-item:1") item = h.rect;
    }
    CHECK(!close.empty() && (!tray || item.x + item.width <= close.x));
    return close;
  };
  const auto at = close_rect("A", false);
  CHECK(at.x > 900.0f && at.y == 0.0f);
  CHECK(close_rect("A much longer document title.txt", false).x == at.x);
  CHECK(close_rect("A", true).x == at.x);
  std::cout << "   [PASS] native shell: clicks, drop targets, merged header\n";
}

} // namespace

raster::Color blend(raster::Color back, raster::Color top) {
  auto m = [&](std::uint8_t b, std::uint8_t t) {
    return static_cast<std::uint8_t>(b + (t - b) * (top.a / 255.0f));
  };
  return {m(back.r, top.r), m(back.g, top.g), m(back.b, top.b), 255};
}

void test_glass_themes() {
  std::cout << "Glass themes: readable on any wallpaper, opaque themes untouched...\n";
  const std::string themes = std::string(GIRAFFA_PROJECT_ROOT) + "/themes";
  auto flat = [](raster::Color c) {
    raster::ImageBitmap b;
    b.width = 64;
    b.height = 36;
    for (int i = 0; i < 64 * 36; ++i) b.rgba.insert(b.rgba.end(), {c.r, c.g, c.b, 255});
    return b;
  };
  raster::ImageBitmap mixed = flat({250, 250, 250, 255});
  for (std::size_t i = 0; i < mixed.rgba.size() / 2; ++i) {
    if (i % 4 != 3) mixed.rgba[i] = 8; // upper half nearly black
  }
  const raster::ImageBitmap walls[] = {flat({20, 26, 38, 255}), flat({245, 240, 230, 255}),
                                       flat({200, 30, 40, 255}), mixed};

  for (const auto &info : config::ThemeLibrary({{themes, config::ThemeOrigin::System}}).list()) {
    const std::string &name = info.id;
    config::ThemePack pack;
    CHECK(config::ThemePack::load(themes, name, pack));
    const auto st = raster::ShellStyle::from_tokens(pack.tokens);
    CHECK(st.glass == name.starts_with("lens-"));
    raster::Glass glass;
    auto readable = [&] {
      const auto &b = glass.backdrop();
      for (std::size_t i = 0; i + 3 < b.rgba.size(); i += 4) {
        const raster::Color px{b.rgba[i], b.rgba[i + 1], b.rgba[i + 2], 255};
        for (const auto t : {raster::GlassTint::Shell, raster::GlassTint::Sheet,
                             raster::GlassTint::Pop}) {
          const auto bg = blend(px, glass.tint(t));
          if (raster::contrast_ratio(st.fg, bg) < 4.5f ||
              raster::contrast_ratio(st.muted_fg, bg) < 4.5f) {
            return false;
          }
        }
      }
      return true;
    };
    glass.prepare(st, 1280, 720, nullptr, 0, {});
    CHECK(glass.active() == st.glass);
    if (st.glass) {
      CHECK(readable());
      const auto made = glass.backdrop().generation;
      glass.prepare(st, 1280, 720, nullptr, 0, {});
      CHECK(glass.backdrop().generation == made); // not made anew every frame
      raster::DisplayList corner;
      glass.inverted_corner(corner, raster::RectF{1222, 40, 18, 18},
                            raster::Corner::TopRight, raster::GlassTint::Shell);
      CHECK(corner.command_count() == 1);
      const auto *cut = std::get_if<raster::CmdFillInvertedCorner>(&corner.commands()[0]);
      CHECK(cut != nullptr && cut->image_id != 0 && cut->image_rect.width == 1280.0f);
      raster::ImageId id = 7;
      for (const auto &w : walls) {
        glass.prepare(st, 1280, 720, &w, ++id, raster::RectF{0, 0, 1280, 720});
        CHECK(readable());
      }
    }

    // The whole desk: shell, a window, its document.
    raster::CompositorScene scene;
    CHECK(scene.fonts().register_font_file("Roboto", 400, false, GIRAFFA_TEST_FONT_PATH));
    scene.fonts().set_default_family("Roboto");
    scene.set_window_theme(raster::WindowTheme::from_theme_pack(pack));
    auto shell = std::make_shared<raster::ShellSurfaceContent>(scene.fonts(),
                                                              &scene.shared_resources());
    auto model = std::make_shared<raster::ShellModel>();
    model->style = st;
    model->rail_collapsed = true;
    model->rail_width = model->top_height;
    shell->set_viewport(1280, 720, 1.0f);
    shell->set_model(model);
    auto doc = std::make_shared<raster::DocumentSurfaceContent>(scene.fonts(),
                                                               &scene.shared_resources());
    raster::WindowCreateParams wp;
    wp.id = 1;
    wp.title = "Doc";
    wp.app_id = "x";
    wp.geometry = raster::RectF{100, 120, 400, 300};
    CHECK(scene.create_window(wp, doc) != nullptr);
    doc->document().load_document("<div class=\"g-app\">Text</div>");
    raster::DisplayList dl;
    shell->paint(dl, raster::RectF{0, 0, 1280, 720});
    const std::size_t shell_end = dl.command_count();
    scene.paint_window(1, dl);
    int cuts = 0;
    for (std::size_t i = 0; i < dl.commands().size(); ++i) {
      const auto *img = std::get_if<raster::CmdDrawImage>(&dl.commands()[i]);
      if (img == nullptr || img->image_rect.empty()) continue;
      ++cuts;
      if (i < shell_end) continue;
      // In place: the cut lines up with the wallpaper of the whole screen.
      CHECK(img->image_rect.x == -100.0f && img->image_rect.y == -120.0f);
      CHECK(img->image_rect.width == 1280.0f && img->image_rect.height == 720.0f);
    }
    CHECK(st.glass ? cuts >= 4 : cuts == 0);
  }
  std::cout << "   [PASS]\n";
}

void test_live_theme_switch() {
  std::cout << "   A theme switch recolours a document that is already open...\n";
  raster::FontEngine fonts;
  CHECK(fonts.register_font_file("Roboto", 400, false, GIRAFFA_TEST_FONT_PATH));
  fonts.set_default_family("Roboto");

  const auto tokens = [](const char *bg, const char *fg, const char *accent) {
    return std::string(":root {\n  --giraffa-bg: ") + bg + ";\n  --giraffa-fg: " + fg +
           ";\n  --giraffa-accent: " + accent +
           ";\n}\n.kit { background: var(--giraffa-accent); }\n";
  };
  const auto same = [](raster::Color a, raster::Color b) {
    return a.r == b.r && a.g == b.g && a.b == b.b && a.a == b.a;
  };
  const auto fills = [&](raster::DocumentSurface &doc, raster::Color want) {
    int n = 0;
    raster::DisplayList dl;
    doc.ensure_display_list().replay(dl);
    for (const auto &cmd : dl.commands()) {
      if (const auto *f = std::get_if<raster::CmdFillRect>(&cmd)) n += same(f->color, want);
    }
    return n;
  };

  const raster::Color light{0xEE, 0xF1, 0xF5, 255}, dark{0x10, 0x20, 0x30, 255};
  const raster::Color blue{0x11, 0x22, 0xEE, 255}, mint{0x7F, 0xE0, 0xD2, 255};
  const raster::Color own{0xAB, 0x12, 0x34, 255}, slot{0x10, 0x20, 0x30, 255};

  raster::DocumentSurface doc(fonts);
  doc.set_viewport(300, 200, 1.0f);
  doc.set_theme_css(tokens("#EEF1F5", "#000000", "#1122EE"));
  CHECK(doc.load_document(
      "<div id='page'><div class='kit' id='a'>kit</div><div id='b'>app</div>"
      "<div data-slot='s'></div></div>",
      ":root { --mine: var(--giraffa-bg); --giraffa-fg: #AB1234; }"
      "#page { background: var(--mine); height: 150px; }"
      "#b { background: var(--giraffa-fg); }"));
  CHECK(fills(doc, light) == 1 && fills(doc, blue) == 1 && fills(doc, own) == 1);

  // Back and forth, so nothing of an earlier theme is left behind.
  for (int i = 0; i < 3; ++i) {
    doc.set_theme_css(tokens("#102030", "#FFFFFF", "#7FE0D2"));
    CHECK(fills(doc, dark) == 1 && fills(doc, mint) == 1);
    CHECK(fills(doc, light) == 0 && fills(doc, blue) == 0);
    CHECK(fills(doc, own) == 1); // the app's own :root stays stronger
    doc.set_theme_css(tokens("#EEF1F5", "#000000", "#1122EE"));
    CHECK(fills(doc, light) == 1 && fills(doc, blue) == 1 && fills(doc, dark) == 0);
  }

  // What is added after the switch, and a whole reload, use the new theme.
  doc.set_theme_css(tokens("#102030", "#FFFFFF", "#7FE0D2"));
  CHECK(doc.set_slot_html("s", "<p style='background: var(--giraffa-bg)'>new</p>"));
  CHECK(fills(doc, slot) == 2);
  CHECK(doc.load_document("<p style='background: var(--giraffa-bg)'>again</p>"));
  CHECK(fills(doc, dark) == 1);

  // A document loaded before it got any theme.
  raster::DocumentSurface late(fonts);
  late.set_viewport(300, 200, 1.0f);
  CHECK(late.load_document("<p style='background: var(--giraffa-bg, #EEF1F5)'>x</p>"));
  CHECK(fills(late, light) == 1);
  late.set_theme_css(tokens("#102030", "#FFFFFF", "#7FE0D2"));
  CHECK(fills(late, dark) == 1 && fills(late, light) == 0);
}

/// Memory whose handles stand for 1000 bytes at most, as Nomad's do for 4 MiB.
class PartedShm final : public ipc::ISharedMemoryAllocator {
public:
  static constexpr std::size_t kPart = 1000;

  ipc::SharedMemoryRegion allocate(std::size_t size, std::string_view name) override {
    return size <= kPart ? m_Memory->allocate(size, name) : ipc::SharedMemoryRegion{};
  }
  ipc::SharedMemoryRegion map(ipc::OsHandle handle, std::size_t size, bool writable) override {
    return size <= kPart ? m_Memory->map(std::move(handle), size, writable) : ipc::SharedMemoryRegion{};
  }
  ipc::SharedMemoryRegion map_parts(std::vector<ipc::OsHandle> handles, std::size_t size, bool writable) override {
    auto whole = std::make_shared<std::vector<std::uint8_t>>();
    for (auto &handle : handles) {
      const auto part = m_Memory->map(std::move(handle), std::min(kPart, size - whole->size()), writable);
      if (!part.valid()) return {};
      whole->insert(whole->end(), part.data(), part.data() + part.size());
    }
    if (whole->size() != size) return {};
    ++maps;
    return ipc::SharedMemoryRegion(whole->data(), size, std::vector<ipc::OsHandle>{}, [whole](std::uint8_t *, std::size_t) {});
  }
  int maps = 0;

private:
  std::shared_ptr<ipc::ISharedMemoryAllocator> m_Memory = ipc::create_in_memory_shm_allocator();
};

void test_buffer_in_parts() {
  std::cout << "6d) A window whose pixels lie in several handles...\n";
  constexpr std::uint32_t kW = 30, kH = 20; // 2400 bytes: 1000 + 1000 + 400
  auto shm = std::make_shared<PartedShm>();
  auto pair = ipc::create_in_memory_transport_pair();
  raster::RasterEngine engine(shm);
  display::Connection conn(std::move(pair.client), shm);
  int released = 0, errors = 0;
  conn.callbacks().on_buffer_release = [&](const display::BufferReleaseInfo &) { ++released; };
  conn.callbacks().on_error = [&](const display::ErrorInfo &) { ++errors; };
  auto surf = conn.create_pixel_surface(kW, kH, "Px");
  CHECK(surf.has_value());
  const auto pump = [&] {
    ipc::Packet p;
    std::vector<raster::RoutedPacket> out;
    while (pair.server->recv(p, 0) == ipc::TransportStatus::Ok) {
      (void)engine.handle_client_packet_routed(std::move(p), out);
    }
    for (auto &rp : out) (void)pair.server->send(std::move(rp.packet));
    conn.dispatch_pending();
  };
  const auto value = [](std::size_t i) { return static_cast<std::uint8_t>(i % 4 == 3 ? 255 : i * 7 / 4); };
  const auto parts = [&](std::size_t count) {
    std::vector<ipc::OsHandle> handles;
    std::size_t at = 0;
    for (std::size_t n = 0; n < count; ++n) {
      auto part = shm->allocate(PartedShm::kPart, "part");
      for (std::size_t i = 0; i < part.size(); ++i) part.data()[i] = value(at++);
      handles.push_back(part.duplicate_handle());
    }
    return handles;
  };
  CHECK(surf->attach_shm_buffer(5, kW, kH, kW * 4, protocol::PixelFormat::RGBA8888, parts(3)) == ipc::TransportStatus::Ok);
  CHECK(surf->commit(1) == ipc::TransportStatus::Ok);
  pump();
  CHECK(shm->maps == 1 && released == 1 && errors == 0);
  const auto shown = [&] {
    const auto *window = engine.find_window(surf->id());
    CHECK(window != nullptr);
    return static_cast<const raster::PixelSurfaceContent *>(window->content.get())->rgba_bitmap();
  };
  const auto bitmap = shown();
  CHECK(bitmap.width == kW && bitmap.height == kH && bitmap.rgba.size() == kW * kH * 4);
  bool same = true;
  for (std::size_t i = 0; i < bitmap.rgba.size(); ++i) same = same && bitmap.rgba[i] == value(i);
  CHECK(same);

  // Too few of them, none, and more than a packet holds.
  CHECK(surf->attach_shm_buffer(6, kW, kH, kW * 4, protocol::PixelFormat::RGBA8888, parts(2)) == ipc::TransportStatus::Ok);
  pump();
  CHECK(errors == 1);
  CHECK(surf->attach_shm_buffer(7, kW, kH, kW * 4, protocol::PixelFormat::RGBA8888, parts(0)) != ipc::TransportStatus::Ok);
  CHECK(surf->attach_shm_buffer(8, kW, kH, kW * 4, protocol::PixelFormat::RGBA8888, parts(17)) != ipc::TransportStatus::Ok);
  // A client that names handles it has not sent.
  for (const std::uint32_t count : {0U, 4U, 0xFFFFFFFFU}) {
    flatbuffers::FlatBufferBuilder b(128);
    const auto desc = protocol::CreatePixelBufferDesc(b, 9, protocol::BufferKind::Shm, kW, kH, kW * 4, 0,
                                                      protocol::PixelFormat::RGBA8888, 0, 0, 0, count);
    const auto req = protocol::CreateAttachBuffer(b, surf->id(), desc);
    CHECK(conn.send_client_envelope(b, protocol::ClientMessage::AttachBuffer, req.Union(), parts(3)) == ipc::TransportStatus::Ok);
  }
  pump();
  CHECK(errors == 4 && shm->maps == 1);
  std::cout << "   [PASS]\n";
}

void test_raster_regressions() {
  std::cout << "6) Regressions: per-document ImageId isolation, single BufferRelease, pick-on-click...\n";
  raster::FontEngine fonts;
  CHECK(fonts.register_font_file("Roboto", 400, false, GIRAFFA_TEST_FONT_PATH));
  fonts.set_default_family("Roboto");

  // 6a) Two DocumentSurfaces with local inline SVGs get distinct ImageIds in one DisplayList
  raster::DocumentSurface doc1(fonts), doc2(fonts);
  doc1.set_viewport(200, 100, 1.0f);
  doc2.set_viewport(200, 100, 1.0f);
  const char *svg_a = "<svg width='20' height='20'><rect width='20' height='20' fill='red'/></svg>";
  const char *svg_b = "<svg width='20' height='20'><circle cx='10' cy='10' r='8' fill='blue'/></svg>";
  CHECK(doc1.load_document(svg_a));
  CHECK(doc2.load_document(svg_b));
  raster::DisplayList combined;
  doc1.ensure_display_list().replay(combined);
  doc2.ensure_display_list().replay(combined);
  std::vector<raster::ImageId> drawn_ids;
  for (const auto &cmd : combined.commands()) {
    if (const auto *di = std::get_if<raster::CmdDrawImage>(&cmd)) {
      drawn_ids.push_back(di->image_id);
    }
  }
  CHECK(drawn_ids.size() == 2 && drawn_ids[0] != drawn_ids[1]); // distinct ImageIds!

  // 6b) Mode 1 CommitSurface emits exactly ONE BufferRelease per committed buffer
  auto shm = ipc::create_in_memory_shm_allocator();
  auto pair = ipc::create_in_memory_transport_pair();
  raster::RasterEngine engine(shm);
  display::Connection conn(std::move(pair.client), shm);
  int release_count = 0;
  conn.callbacks().on_buffer_release = [&](const display::BufferReleaseInfo &) {
    ++release_count;
  };
  auto surf = conn.create_pixel_surface(16, 16, "Px");
  CHECK(surf.has_value());
  auto b1 = surf->allocate_pixel_buffer(16, 16);
  auto b2 = surf->allocate_pixel_buffer(16, 16);
  CHECK(b1 && b2);
  auto pump = [&] {
    ipc::Packet p;
    std::vector<raster::RoutedPacket> out;
    while (pair.server->recv(p, 0) == ipc::TransportStatus::Ok) {
      (void)engine.handle_client_packet_routed(std::move(p), out);
    }
    for (auto &rp : out) (void)pair.server->send(std::move(rp.packet));
    conn.dispatch_pending();
  };
  CHECK(surf->attach_buffer(*b1) == ipc::TransportStatus::Ok);
  CHECK(surf->commit(1) == ipc::TransportStatus::Ok);
  pump();
  CHECK(release_count == 1);
  CHECK(surf->attach_buffer(*b2) == ipc::TransportStatus::Ok);
  CHECK(surf->commit(2) == ipc::TransportStatus::Ok);
  pump();
  CHECK(release_count == 2); // never 3 (duplicate release of b1)!

  // 6c) Genera pick-on-click works on normal LMB press + release
  raster::CompositorScene scene;
  CHECK(scene.fonts().register_font_file("Roboto", 400, false, GIRAFFA_TEST_FONT_PATH));
  scene.fonts().set_default_family("Roboto");
  auto content = std::make_shared<raster::DocumentSurfaceContent>(scene.fonts());
  raster::WindowCreateParams wp;
  wp.id = 10;
  wp.decoration = protocol::DecorationMode::Custom;
  wp.geometry = raster::RectF{0, 0, 200, 100};
  CHECK(scene.create_window(wp, content) != nullptr);
  content->document().load_document(
      "<div id='obj' data-obj-type='giraffa/fs.file' data-obj-ref='file:///a.txt' "
      "style='width:120px;height:40px;'>File</div>");
  (void)content->presentation_snapshot();
  raster::InputExpectation exp;
  exp.surface_id = 99;
  exp.expectation_id = 7;
  exp.accepted_types = {"giraffa/fs.file"};
  scene.set_input_expectation(exp);
  (void)scene.process_input(
      input::PointerButtonEvent{0, input::ButtonAction::Pressed, 20, 20, 0, 1});
  const auto evs = scene.process_input(
      input::PointerButtonEvent{0, input::ButtonAction::Released, 20, 20, 0, 2});
  bool picked = false;
  for (const auto &e : evs) {
    if (const auto *pk = std::get_if<raster::ScenePresentationPicked>(&e);
        pk && pk->expectation_id == 7 && pk->object.object_uri == "file:///a.txt") {
      picked = true;
    }
  }
  CHECK(picked);

  // 6d) Phase 1 compositor commands: push_layer/pop_layer, Glass Pop backdrop
  // blur, and Night Light / brightness post-processing.
  {
    raster::DisplayList dl;
    dl.push_layer(raster::RectF{10, 10, 100, 80}, 0.5f,
                  raster::Radii{8, 8, 8, 8});
    dl.fill_rect(raster::RectF{10, 10, 100, 80}, {}, raster::Color{255, 0, 0, 255});
    dl.pop_layer();
    CHECK(count_commands<raster::CmdPushLayer>(dl) == 1);
    CHECK(count_commands<raster::CmdPopLayer>(dl) == 1);

    raster::ShellStyle gst;
    gst.glass = true;
    gst.glass_shell = raster::Color{20, 24, 32, 180};
    gst.glass_sheet = raster::Color{24, 28, 38, 190};
    gst.glass_pop = raster::Color{22, 26, 36, 175};
    gst.fg = raster::Color{245, 248, 252, 255};
    gst.muted_fg = raster::Color{176, 186, 200, 255};
    raster::Glass glass;
    glass.prepare(gst, 1280, 720, nullptr, 0, {});
    raster::DisplayList pop_dl;
    glass.pane(pop_dl, raster::RectF{100, 100, 240, 160},
               raster::Radii{10, 10, 10, 10}, raster::GlassTint::Pop);
    CHECK(count_commands<raster::CmdBackdropBlur>(pop_dl) == 1);

    raster::ShellSurfaceContent sh(fonts);
    auto m = std::make_shared<raster::ShellModel>();
    m->quick.night_light = true;
    m->quick.brightness_percent = 70;
    sh.set_viewport(1280, 720, 1.0f);
    sh.set_model(m);
    raster::DisplayList pp_dl;
    sh.paint_topmost_overlay(pp_dl);
    CHECK(count_commands<raster::CmdSetPostProcess>(pp_dl) == 1);
    CHECK(pp_dl.post_process().warmth > 0.5f);
    CHECK(pp_dl.post_process().brightness < 0.75f);
  }
  std::cout << "   [PASS]\n";
}

/// Texts of a picture, in order.
std::vector<std::string> texts_of(const raster::DisplayList &dl) {
  std::vector<std::string> out;
  for (const auto &c : dl.commands()) {
    if (const auto *t = std::get_if<raster::CmdDrawText>(&c)) out.push_back(t->params.text);
  }
  return out;
}

void test_scroll_hover_titles_and_menus() {
  std::cout << "7) Scroll position, hover, title-bar widgets, menus, names of tray items...\n";
  raster::CompositorScene scene;
  auto &fonts = scene.fonts();
  CHECK(fonts.register_font_file("Roboto", 400, false, GIRAFFA_TEST_FONT_PATH));
  fonts.set_default_family("Roboto");

  // A list loaded again keeps its place, another one starts at the top.
  raster::DocumentSurface doc(fonts);
  doc.set_viewport(200, 100, 1.0f);
  const std::string tall = "<div style='height:1000px'>x</div>";
  CHECK(doc.load_document(tall, {}, {}, "dir a"));
  (void)doc.layout();
  doc.set_scroll_offset(0, 300);
  CHECK(doc.load_document(tall + "<p>one more</p>", {}, {}, "dir a"));
  (void)doc.layout();
  CHECK(doc.scroll_y() == 300.0f);
  CHECK(doc.load_document("<div style='height:250px'>x</div>", {}, {}, "dir a"));
  const float height = doc.layout();
  CHECK(doc.scroll_y() > 0.0f && doc.scroll_y() == height - 100.0f); // it got shorter
  CHECK(doc.load_document(tall, {}, {}, "dir b"));
  (void)doc.layout();
  CHECK(doc.scroll_y() == 0.0f);

  // Title-bar widgets.
  auto content = std::make_shared<raster::DocumentSurfaceContent>(fonts);
  raster::WindowCreateParams wp;
  wp.id = 5;
  wp.app_id = "notes";
  wp.decoration = protocol::DecorationMode::Themed;
  wp.geometry = raster::RectF{0, 0, 600, 300};
  auto *win = scene.create_window(wp, content);
  CHECK(win != nullptr && win->chrome != nullptr);
  objects::LiveWidget save, off;
  save.widget_id = "save";
  save.label = "Save";
  save.i18n_key = "actions.save";
  off.widget_id = "off";
  off.label = "Off";
  off.enabled = false;
  CHECK(scene.set_window_titlebar_widgets(5, {save, off}));
  const std::string uk = "actions.save = Зберегти\n";
  CHECK(win->chrome->register_catalog(
      "uk", {reinterpret_cast<const std::uint8_t *>(uk.data()), uk.size()}));
  scene.set_system_locale(i18n::LocaleId::from_tag("uk"));
  CHECK(win->chrome->widget_text("save") == "Зберегти");
  scene.set_window_theme(raster::WindowTheme::sidebar_theme());
  scene.set_window_theme(raster::WindowTheme{});
  CHECK(win->chrome->widget_text("save") == "Зберегти"); // a theme is not a language

  auto click = [&](std::string_view id) {
    const auto r = win->chrome->element_rect(id);
    CHECK(!r.empty());
    int activated = 0;
    for (const auto action : {input::ButtonAction::Pressed, input::ButtonAction::Released}) {
      for (const auto &e : scene.process_input(input::PointerButtonEvent{
               0, action, r.x + r.width * 0.5f, r.y + r.height * 0.5f, 0, 1})) {
        activated += std::holds_alternative<raster::SceneTitlebarWidgetActivated>(e) ? 1 : 0;
      }
    }
    return activated;
  };
  CHECK(click("wm-widget-save") == 1);
  CHECK(click("wm-widget-off") == 0);

  // From the content into the title bar: nothing in the content stays lit.
  content->document().load_document(
      "<div id='b' style='width:300px;height:100px;background:#111'>x</div>",
      "#b:hover{background:#ff0000 !important}");
  const auto cr = win->content_rect_screen();
  auto lit = [&] {
    for (const auto &c : content->document().ensure_display_list().commands()) {
      if (const auto *f = std::get_if<raster::CmdFillRect>(&c); f && f->color.r == 255) return true;
    }
    return false;
  };
  (void)content->document().ensure_display_list();
  (void)scene.process_input(input::PointerMoveEvent{cr.x + 30, cr.y + 30, 0, 2});
  CHECK(lit());
  (void)scene.process_input(input::PointerMoveEvent{cr.x + 30, cr.y - 5, 0, 3});
  CHECK(!lit());

  // The object menu cuts names by their width, not by bytes.
  auto menu_title = [&](const std::string &label) {
    scene.actions().register_actions(
        0, {objects::ObjectAction{"t.open", "Open", {}, {}, {"giraffa/fs.file"}, false, 0}}, true);
    content->document().load_document("<div data-obj-type='giraffa/fs.file' data-obj-ref='file:///a' "
                                      "data-obj-label='" + label +
                                      "' style='width:200px;height:60px'>f</div>");
    (void)content->presentation_snapshot();
    (void)scene.process_input(input::PointerButtonEvent{
        1, input::ButtonAction::Pressed, cr.x + 20, cr.y + 20, 0, 4});
    CHECK(scene.context_menu().open);
    raster::DisplayList dl;
    scene.paint_context_menu(dl);
    scene.close_context_menu();
    return texts_of(dl).at(0);
  };
  CHECK(menu_title("Фотографии из отпуска") == "Фотографии из отпуска");
  const std::string longer = "Фотографии из отпуска на море, лето и осень, первая часть";
  const auto cut = menu_title(longer);
  CHECK(cut.ends_with("…") && cut.size() > 40);
  CHECK(longer.starts_with(cut.substr(0, cut.size() - std::string("…").size())));

  // Windows give their fonts back.
  const auto fonts_before = fonts.instance_count();
  for (int i = 0; i < 20; ++i) {
    raster::WindowChrome chrome(fonts, nullptr);
    raster::WindowFrameState st;
    st.title = "A window";
    (void)chrome.relayout(raster::WindowTheme{}, st, {}, 400, 300);
    raster::DisplayList dl;
    chrome.paint(dl);
  }
  CHECK(fonts.instance_count() == fonts_before);

  // The narrow column names its tray items too.
  raster::ShellSurfaceContent sh(fonts);
  auto m = std::make_shared<raster::ShellModel>();
  m->column = true;
  m->rail_collapsed = true;
  m->rail_width = 44.0f;
  m->tray_items = {{"ext-item:1", "build", "Build", "12/12 OK", true}};
  sh.set_viewport(1280, 720, 1.0f);
  sh.set_peek_delay(std::chrono::milliseconds{0});
  sh.set_model(m);
  auto frame = [&] {
    raster::DisplayList dl;
    sh.paint(dl, raster::RectF{0, 0, 1280, 720});
    raster::DisplayList top;
    sh.paint_topmost_overlay(top);
    return texts_of(top);
  };
  (void)frame();
  raster::RectF icon{};
  for (const auto &h : sh.hits()) {
    if (h.id == "ext-item:1") icon = h.rect;
  }
  CHECK(!icon.empty());
  sh.on_pointer_move(icon.x + 5, icon.y + 5, 0);
  (void)frame();
  const auto names = frame();
  CHECK(std::ranges::find(names, "Build: 12/12 OK") != names.end());
  std::cout << "   [PASS]\n";
}

int main() {
  test_font_engine_harfbuzz();
  test_document_surface_html_css_svg();
  test_click_across_documents();
  test_classes_that_come_later();
  test_first_configure();
  test_hybrid_client_to_raster_engine();
  test_native_shell_surface();
  test_glass_themes();
  test_live_theme_switch();
  test_raster_regressions();
    test_buffer_in_parts();
  test_scroll_hover_titles_and_menus();
  std::cout << "All rasterizer tests passed.\n";
  return 0;
}
