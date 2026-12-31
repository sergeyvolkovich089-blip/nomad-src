#include <giraffa/protocol/codec.hxx>
#include <giraffa/wm/animation.hxx>
#include <giraffa/wm/layout.hxx>
#include <giraffa/wm/window_manager.hxx>
#include <giraffa/wm/wm_thread.hxx>

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <iostream>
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

void test_spring_physics_and_layouts() {
  std::cout << "1) Testing SpringFloat physics, Snap, Master-Stack & Overview layouts...\n";

  wm::SpringFloat s(0.0f);
  s.set_target(100.0f);
  for (int i = 0; i < 60; ++i) {
    (void)s.step(1.0f / 60.0f);
  }
  CHECK(s.settled());
  CHECK(std::abs(s.value - 100.0f) < 0.05f);

  const raster::RectF work{0, 0, 1280, 720};
  CHECK(wm::detect_snap_zone(5.0f, 360.0f, work) == wm::SnapZone::LeftHalf);
  CHECK(wm::detect_snap_zone(1275.0f, 360.0f, work) == wm::SnapZone::RightHalf);
  CHECK(wm::detect_snap_zone(640.0f, 5.0f, work) == wm::SnapZone::Maximize);
  CHECK(wm::detect_snap_zone(5.0f, 10.0f, work) == wm::SnapZone::TopLeft);

  const auto left_snap = wm::compute_snap_rect(wm::SnapZone::LeftHalf, work);
  CHECK(left_snap.width > 600.0f && left_snap.width < 640.0f);
  CHECK(left_snap.height > 690.0f);

  const auto tiled = wm::compute_master_stack_layout(3, work);
  CHECK(tiled.size() == 3);
  CHECK(tiled[0].width > tiled[1].width); // Master wider than stack
  CHECK(tiled[1].x > tiled[0].x + tiled[0].width);
  CHECK(tiled[2].y > tiled[1].y + tiled[1].height);

  const auto grid = wm::compute_overview_layout(4, work);
  CHECK(grid.size() == 4);
  CHECK(grid[1].x > grid[0].x);
  CHECK(grid[2].y > grid[0].y);

  // With window sizes: aspect kept, centred in the cell, never upscaled.
  const std::vector<raster::RectF> sizes{{0, 0, 420, 320}, {0, 0, 1600, 900},
                                         {0, 0, 300, 600}};
  const auto fit = wm::compute_overview_layout(sizes, work);
  CHECK(fit.size() == 3);
  for (std::size_t i = 0; i < fit.size(); ++i) {
    CHECK(std::abs(fit[i].width / fit[i].height -
                   sizes[i].width / sizes[i].height) < 0.01f);
    CHECK(fit[i].width <= sizes[i].width + 0.01f);
  }
  const auto roomy = wm::compute_overview_layout(sizes, raster::RectF{0, 0, 2560, 1440});
  CHECK(std::abs(roomy[0].width - 420.0f) < 0.01f); // fits: stays 1:1, not blown up
  CHECK(roomy[1].width < 1600.0f);                   // too big: shrinks

  std::cout << "   [PASS] Spring convergence & Snap/Tiling/Overview geometry\n";
}

void test_wm_animations_snap_workspaces_and_effects() {
  std::cout << "2) Testing WindowManager (open/close springs, Snap, Tiling, Overview, Drag Ghost & Portals)...\n";

  raster::CompositorScene scene;
  CHECK(scene.fonts().register_font_file("Roboto", 400, false,
                                         GIRAFFA_TEST_FONT_PATH));
  scene.fonts().set_default_family("Roboto");

  wm::WindowManager manager(scene, raster::RectF{0, 0, 1280, 720}, 4);

  // Desktop background surface
  auto desk = std::make_shared<raster::DocumentSurfaceContent>(
      scene.fonts(), &scene.shared_resources());
  desk->document().load_document(
      "<div id='folder' data-obj-type='giraffa/fs.dir' "
      "data-obj-ref='file:///home/sergey/Desktop' "
      "data-accepts='image/png'>Desktop</div>",
      "body{margin:0}#folder{width:160px;height:100px;margin:40px}");
  raster::WindowCreateParams dp;
  dp.id = 1;
  dp.role = protocol::SurfaceRole::Desktop;
  dp.decoration = protocol::DecorationMode::Custom;
  dp.geometry = raster::RectF{0, 0, 1280, 720};
  CHECK(scene.create_window(dp, desk) != nullptr);

  // Wayland Window 10 (Themed -> auto-receives default "wm-wl-snapshot" Live Widget!)
  auto wl_px = std::make_shared<raster::PixelSurfaceContent>(
      scene.allocate_pixel_image_id());
  std::vector<std::uint8_t> bgra(64 * 64 * 4, 0xAA);
  CHECK(wl_px->commit_pixels(64, 64, 64 * 4, protocol::PixelFormat::BGRA8888,
                             bgra));
  raster::WindowCreateParams wp;
  wp.id = 10;
  wp.origin = raster::ClientOrigin::Wayland;
  wp.role = protocol::SurfaceRole::Toplevel;
  wp.decoration = protocol::DecorationMode::Themed;
  wp.title = "Wayland Player";
  wp.geometry = raster::RectF{200, 120, 480, 320};
  auto *wl_win = scene.create_window(wp, wl_px);
  CHECK(wl_win != nullptr);
  manager.manage_window(10);

  // Verify default Wayland Live Widget was attached & open spring started!
  CHECK(wl_win->titlebar_widgets.size() == 1);
  CHECK(wl_win->titlebar_widgets[0].widget_id == "wm-wl-snapshot");
  CHECK(manager.visual_state(10)->opacity.value < 0.1f);
  CHECK(manager.visual_state(10)->scale.value < 0.96f);

  // Tick 1 second -> open animation settles to opacity=1, scale=1
  for (int i = 0; i < 60; ++i) {
    (void)manager.tick(1.0f / 60.0f);
  }
  CHECK(std::abs(manager.visual_state(10)->opacity.value - 1.0f) < 0.02f);
  CHECK(std::abs(manager.visual_state(10)->scale.value - 1.0f) < 0.01f);

  // Add second Mode 2 window
  auto app_doc = std::make_shared<raster::DocumentSurfaceContent>(
      scene.fonts(), &scene.shared_resources());
  app_doc->document().load_document("<h2>Notes</h2>");
  raster::WindowCreateParams ap;
  ap.id = 11;
  ap.role = protocol::SurfaceRole::Toplevel;
  ap.decoration = protocol::DecorationMode::Themed;
  ap.title = "Notes";
  ap.geometry = raster::RectF{500, 180, 420, 300};
  CHECK(scene.create_window(ap, app_doc) != nullptr);
  manager.manage_window(11);

  // (A) Magnetic Edge Snap: drag window 10 by empty titlebar to left screen edge!
  const auto snap_rc = wl_win->chrome->element_rect("wm-widget-wm-wl-snapshot");
  CHECK(snap_rc.width > 0.0f);
  const float tb_x = wl_win->geometry.x + snap_rc.x + snap_rc.width + 20.0f;
  const float tb_y = wl_win->geometry.y + 18.0f;
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, tb_x, tb_y, 0, 1});
  (void)manager.process_input(
      input::PointerMoveEvent{6.0f, 360.0f, 0, 2});
  CHECK(manager.active_snap_preview() == wm::SnapZone::LeftHalf);
  CHECK(manager.visual_state(10)->lifted);

  // Render while snap preview + lifted shadow are active
  raster::DisplayList snap_dl;
  manager.render_frame(snap_dl);
  CHECK(snap_dl.command_count() > 15);

  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, 6.0f, 360.0f, 0, 3});
  CHECK(manager.active_snap_preview() == wm::SnapZone::None);
  CHECK(wl_win->geometry.width > 600.0f && wl_win->geometry.width < 640.0f);
  CHECK(wl_win->geometry.height > 690.0f);

  // (B) Toggle Tiling Master-Stack (Super+T) & Overview (Super+O)
  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::T, 0, 't', input::KeyAction::Pressed, input::ModSuper, 4});
  CHECK(manager.workspaces().active()->layout_mode ==
        wm::LayoutMode::TilingMasterStack);
  for (int i = 0; i < 60; ++i) {
    (void)manager.tick(1.0f / 60.0f);
  }
  CHECK(scene.find_window(11)->geometry.x >
        scene.find_window(10)->geometry.x + 600.0f);

  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::O, 0, 'o', input::KeyAction::Pressed, input::ModSuper, 5});
  CHECK(manager.in_overview());
  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::O, 0, 'o', input::KeyAction::Pressed, input::ModSuper, 6});
  CHECK(!manager.in_overview());

  // (C) Drag Wayland default "Snap" Live Widget -> Drag Ghost tilt + Edge-Portal Workspace Switch + Drop Pulse!
  CHECK(scene.begin_drag_from_titlebar_widget(10, "wm-wl-snapshot"));
  (void)manager.process_input(input::PointerMoveEvent{300.0f, 200.0f, 0, 7});
  (void)manager.process_input(input::PointerMoveEvent{350.0f, 200.0f, 0, 8});
  (void)manager.tick(1.0f / 60.0f);
  CHECK(manager.drag_ghost().active);
  CHECK(manager.drag_ghost().tilt_rad.target > 0.05f); // Tilts right with +vx!

  // Dwell at right edge for 0.4s -> Edge Portal automatically slides to Workspace 2!
  CHECK(manager.workspaces().active_id() == 0);
  (void)manager.process_input(input::PointerMoveEvent{1275.0f, 300.0f, 0, 9});
  for (int i = 0; i < 25; ++i) {
    (void)manager.tick(1.0f / 60.0f);
  }
  CHECK(manager.workspaces().active_id() == 1);

  // Drop onto Desktop folder (stationary across workspaces!) -> triggers Drop Confirmation Pulse!
  const auto drop_evs = manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, 90.0f, 80.0f, 0, 10});
  CHECK(manager.active_drop_pulse_count() == 1);

  raster::DisplayList pulse_dl;
  manager.render_frame(pulse_dl);
  CHECK(pulse_dl.command_count() > 5);

  // Switch back to workspace 0 via Super+1 and smoothly close window 11
  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::Digit1, 0, '1', input::KeyAction::Pressed, input::ModSuper,
      11});
  CHECK(manager.workspaces().active_id() == 0);

  manager.request_close_window(11);
  CHECK(scene.find_window(11) != nullptr); // Still fading out!
  for (int i = 0; i < 80; ++i) {
    (void)manager.tick(1.0f / 60.0f);
  }
  CHECK(scene.find_window(11) == nullptr); // Destroyed cleanly once animation settled!

  std::cout << "   [PASS] Open/close springs, Edge Snap, Tiling, Overview, Drag Ghost, Edge Portal & Drop Pulse\n";
}

void test_window_manager_system_thread() {
  std::cout << "3) Testing WindowManagerThread running on dedicated system thread...\n";

  wm::WindowManagerThread wm_thread(raster::RectF{0, 0, 1280, 720});
  wm_thread.start();

  wm_thread.post_command([](raster::RasterEngine &engine, wm::WindowManager &wm) {
    CHECK(engine.fonts().register_font_file("Roboto", 400, false,
                                            GIRAFFA_TEST_FONT_PATH));
    engine.fonts().set_default_family("Roboto");

    auto doc = std::make_shared<raster::DocumentSurfaceContent>(
        engine.fonts(), &engine.shared_resources());
    doc->document().load_document("<h1>Hello from WM Thread</h1>");

    raster::WindowCreateParams p;
    p.id = 42;
    p.role = protocol::SurfaceRole::Toplevel;
    p.decoration = protocol::DecorationMode::Themed;
    p.title = "Threaded Window";
    p.geometry = raster::RectF{100, 100, 500, 320};
    CHECK(engine.scene().create_window(p, doc) != nullptr);
    wm.manage_window(42);
  });

  // Drive animations + pointer move asynchronously on the WM thread
  wm_thread.post_input(input::PointerMoveEvent{200.0f, 118.0f, 0, 100});
  for (int i = 0; i < 30; ++i) {
    wm_thread.post_tick(1.0f / 60.0f);
  }
  wm_thread.wait_idle();

  auto snap = wm_thread.latest_frame();
  CHECK(snap != nullptr);
  CHECK(snap->frame_id >= 1);
  CHECK(snap->display_list != nullptr && snap->display_list->command_count() > 10);

  wm_thread.stop();
  std::cout << "   [PASS] WindowManagerThread published frame #" << snap->frame_id
            << " (" << snap->display_list->command_count() << " draw commands)\n";
}

/// A project saved with a maximized window opens it maximized next to a column
/// too, where no top bar takes the window over.
void test_reopened_window_fills_the_desktop() {
  const raster::RectF work{252, 0, 1188, 900};
  wm::WindowManagerThread wm_thread(work);
  wm_thread.start();
  wm_thread.post_command([](raster::RasterEngine &engine, wm::WindowManager &) {
    raster::PendingWindowRestore saved;
    saved.app_id = "giraffa.notes";
    saved.geometry = raster::RectF{300, 100, 500, 300};
    saved.maximized = true;
    engine.queue_window_restore(std::move(saved));
  });
  flatbuffers::FlatBufferBuilder fb(256);
  const protocol::Size size(500, 300);
  const auto title = fb.CreateString("Notes");
  const auto app = fb.CreateString("giraffa.notes");
  const auto req = protocol::CreateCreateSurface(
      fb, 7, protocol::SurfaceMode::Document, protocol::SurfaceRole::Toplevel, &size,
      0, title, protocol::DecorationMode::Themed, app);
  fb.Finish(protocol::CreateClientEnvelope(fb, 1, protocol::ClientMessage::CreateSurface,
                                           req.Union()));
  ipc::Packet packet;
  packet.payload = protocol::extract_bytes(fb);
  wm_thread.wait_idle();
  wm_thread.post_client_packet(std::move(packet));
  wm_thread.wait_idle();
  wm_thread.post_command([work](raster::RasterEngine &engine, wm::WindowManager &wm) {
    const auto *w = engine.scene().find_window(7);
    CHECK(w != nullptr && w->maximized);
    CHECK(w->geometry.x == work.x && w->geometry.y == 0.0f);
    CHECK(w->geometry.width == work.width && w->geometry.height == work.height);
    CHECK(wm.toggle_maximized(7) && w->geometry.width == 500.0f);
  });
  wm_thread.wait_idle();
  wm_thread.stop();
}

void test_familiar_window_muscle_memory() {
  std::cout << "4) Testing familiar UX (minimize, double-click titlebar, Super+Arrows, Alt+Tab HUD, Alt+F4)...\n";

  raster::CompositorScene scene;
  CHECK(scene.fonts().register_font_file("Roboto", 400, false,
                                         GIRAFFA_TEST_FONT_PATH));
  scene.fonts().set_default_family("Roboto");

  wm::WindowManager manager(scene, raster::RectF{0, 40, 1280, 680}, 4);

  auto doc1 = std::make_shared<raster::DocumentSurfaceContent>(
      scene.fonts(), &scene.shared_resources());
  doc1->document().load_document("<p>One</p>");
  raster::WindowCreateParams p1;
  p1.id = 101;
  p1.role = protocol::SurfaceRole::Toplevel;
  p1.decoration = protocol::DecorationMode::Themed;
  p1.title = "Editor";
  p1.app_id = "giraffa-demo-editor";
  p1.geometry = raster::RectF{120, 100, 500, 340};
  auto *w1 = scene.create_window(p1, doc1);
  CHECK(w1 != nullptr);
  manager.manage_window(101);

  auto doc2 = std::make_shared<raster::DocumentSurfaceContent>(
      scene.fonts(), &scene.shared_resources());
  doc2->document().load_document("<p>Two</p>");
  raster::WindowCreateParams p2;
  p2.id = 102;
  p2.role = protocol::SurfaceRole::Toplevel;
  p2.decoration = protocol::DecorationMode::Themed;
  p2.title = "Filer";
  p2.app_id = "giraffa-filer";
  p2.geometry = raster::RectF{300, 160, 460, 320};
  auto *w2 = scene.create_window(p2, doc2);
  CHECK(w2 != nullptr);
  manager.manage_window(102);
  scene.set_window_focused(102);

  // Minimize button exists in WindowChrome and minimizes window 102
  const auto min_rc = w2->chrome->element_rect("wm-btn-minimize");
  CHECK(!min_rc.empty());
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, w2->geometry.x + min_rc.x + 6.0f,
      w2->geometry.y + min_rc.y + 6.0f, 0, 10'000'000ULL});
  CHECK(w2->minimized && !w2->visible);
  CHECK(scene.focused_window() == 101); // Focus fell back to window 101

  // Double-click titlebar of window 101 -> maximizes, second double-click restores saved rect
  const float tb_x = w1->geometry.x + 200.0f;
  const float tb_y = w1->geometry.y + 15.0f;
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, tb_x, tb_y, 0, 100'000'000ULL});
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, tb_x, tb_y, 0, 120'000'000ULL});
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, tb_x, tb_y, 0, 250'000'000ULL});
  CHECK(w1->maximized);
  CHECK(w1->geometry.width == 1280.0f);

  // Super+Down restores maximized window 101 back to its saved floating rect
  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::Down, 0, 0, input::KeyAction::Pressed, input::ModSuper, 300'000'000ULL});
  CHECK(!w1->maximized);
  CHECK(std::abs(w1->geometry.x - 120.0f) < 1.0f);
  CHECK(std::abs(w1->geometry.width - 500.0f) < 1.0f);

  // Super+Left snaps window 101 to left half
  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::Left, 0, 0, input::KeyAction::Pressed, input::ModSuper, 350'000'000ULL});
  CHECK(w1->geometry.width > 600.0f && w1->geometry.width < 640.0f);

  // Alt+Tab shows the switcher and highlights minimized window 102, which
  // comes back only when Alt is let go.
  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::Tab, 0, '\t', input::KeyAction::Pressed, input::ModAlt, 400'000'000ULL});
  CHECK(manager.switcher_active());
  CHECK(manager.switcher_selection() == 102);
  CHECK(w2->minimized && scene.focused_window() == 101);

  raster::DisplayList hud_dl;
  manager.render_frame(hud_dl);
  CHECK(hud_dl.command_count() > 20);

  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::LeftAlt, 0, 0, input::KeyAction::Released, 0, 450'000'000ULL});
  CHECK(!manager.switcher_active());
  CHECK(scene.focused_window() == 102);
  CHECK(!w2->minimized && w2->visible);

  // Alt+F4 closes focused window 102 smoothly
  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::F4, 0, 0, input::KeyAction::Pressed, input::ModAlt, 500'000'000ULL});
  CHECK(manager.visual_state(102)->closing);

  // Dragging window 101 above top panel clamps y >= workarea.y, and PointerLeaveEvent clears grab
  scene.set_window_focused(101);
  scene.set_window_geometry(101, raster::RectF{200, 120, 480, 320});
  manager.sync_window_visual(101, true, true);
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, 360.0f, 134.0f, 0, 600'000'000ULL});
  CHECK(scene.moving_window() == 101);
  (void)manager.process_input(input::PointerMoveEvent{360.0f, 10.0f, 0, 610'000'000ULL});
  CHECK(w1->geometry.y >= 40.0f);
  (void)manager.process_input(input::PointerLeaveEvent{620'000'000ULL});
  CHECK(!scene.moving_window().has_value());

  // Moving window 101 and calling set_workarea preserves its new floating position
  const float dragged_x = 260.0f;
  const float dragged_y = 140.0f;
  scene.set_window_geometry(101, raster::RectF{dragged_x, dragged_y, 480, 320});
  manager.sync_window_visual(101, true, false);
  manager.set_workarea(raster::RectF{0, 40, 1044, 680});
  CHECK(std::abs(w1->geometry.x - dragged_x) < 1.0f);
  CHECK(std::abs(w1->geometry.y - dragged_y) < 1.0f);

  // Super+Up / Super+Down emit ToggleMaximize for SessionManager and restore Themed decoration
  const auto up_evs = manager.process_input(input::KeyInputEvent{
      input::KeyCode::Up, 0, 0, input::KeyAction::Pressed, input::ModSuper, 700'000'000ULL});
  CHECK(w1->maximized);
  CHECK(std::abs(manager.visual_state(101)->rect.target().width - 1044.0f) < 1.0f);
  bool saw_up_toggle = false;
  for (const auto &se : up_evs) {
    if (const auto *a = std::get_if<raster::SceneWindowAction>(&se);
        a && a->surface_id == 101 &&
        a->action == raster::WindowChromeAction::ToggleMaximize) {
      saw_up_toggle = true;
    }
  }
  CHECK(saw_up_toggle);
  scene.set_window_decoration(101, protocol::DecorationMode::Custom);
  const auto down_evs = manager.process_input(input::KeyInputEvent{
      input::KeyCode::Down, 0, 0, input::KeyAction::Pressed, input::ModSuper, 720'000'000ULL});
  CHECK(!w1->maximized);
  CHECK(w1->decoration == protocol::DecorationMode::Themed);
  CHECK(std::abs(manager.visual_state(101)->rect.target().width - 480.0f) < 1.0f);
  bool saw_down_toggle = false;
  for (const auto &se : down_evs) {
    if (const auto *a = std::get_if<raster::SceneWindowAction>(&se);
        a && a->surface_id == 101 &&
        a->action == raster::WindowChromeAction::ToggleMaximize) {
      saw_down_toggle = true;
    }
  }
  CHECK(saw_down_toggle);

  // Maximizing glides: on the way the frame is between both sizes, never past
  // them by more than a hair, and it arrives.
  for (int i = 0; i < 120; ++i) (void)manager.tick(1.0f / 60.0f);
  const float small_w = manager.visual_state(101)->rect.current().width;
  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::Up, 0, 0, input::KeyAction::Pressed, input::ModSuper, 740'000'000ULL});
  CHECK(manager.visual_state(101)->rect.current().width == small_w);
  bool between = false;
  for (int i = 0; i < 60; ++i) {
    (void)manager.tick(1.0f / 60.0f);
    const float w = manager.visual_state(101)->rect.current().width;
    between = between || (w > small_w + 50.0f && w < 1044.0f - 50.0f);
    CHECK(w < 1044.0f * 1.02f);
  }
  CHECK(between);
  CHECK(manager.visual_state(101)->rect.current().width == 1044.0f);

  // The side panel closes: its edge and the maximized window move as one.
  float panel = -1.0f;
  manager.set_panel_width_listener([&](float w) { panel = w; });
  raster::WindowCreateParams dp;
  dp.id = 900;
  dp.role = protocol::SurfaceRole::Desktop;
  dp.decoration = protocol::DecorationMode::Custom;
  dp.geometry = raster::RectF{0, 0, 1280, 720};
  CHECK(scene.create_window(dp, nullptr) != nullptr);
  auto draw = [&] {
    raster::DisplayList dl;
    manager.render_frame(dl);
  };
  draw();
  CHECK(panel == 236.0f);
  manager.set_workarea(raster::RectF{0, 40, 1240, 680});
  draw();
  CHECK(panel == 236.0f);
  bool panel_between = false;
  for (int i = 0; i < 60; ++i) {
    (void)manager.tick(1.0f / 60.0f);
    draw();
    panel_between = panel_between || (panel > 60.0f && panel < 216.0f);
    CHECK(std::abs(1280.0f - panel - manager.visual_state(101)->rect.current().width) < 0.6f);
  }
  CHECK(panel_between && panel == 40.0f);
  // A resized screen is followed at once.
  scene.set_window_geometry(900, raster::RectF{0, 0, 1600, 900});
  manager.set_workarea(raster::RectF{0, 40, 1560, 860});
  draw();
  CHECK(panel == 40.0f);
  CHECK(manager.visual_state(101)->rect.current().width == 1560.0f);

  std::cout << "   [PASS] Minimize, double-click maximize, Super+Arrows, Alt+Tab HUD & Alt+F4\n";
}

void test_overview_live_previews_and_drag_to_workspace() {
  std::cout << "5) Testing Overview live previews & drag window to another workspace...\n";
  raster::CompositorScene scene;
  CHECK(scene.fonts().register_font_file("Roboto", 400, false,
                                         GIRAFFA_TEST_FONT_PATH));
  scene.fonts().set_default_family("Roboto");
  wm::WindowManager manager(scene, raster::RectF{0, 40, 1280, 680}, 4);

  auto make_doc = [&](raster::SurfaceId id, const char *title, raster::RectF g) {
    auto doc = std::make_shared<raster::DocumentSurfaceContent>(
        scene.fonts(), &scene.shared_resources());
    doc->document().load_document(std::string("<h2>") + title + "</h2>");
    raster::WindowCreateParams p;
    p.id = id;
    p.role = protocol::SurfaceRole::Toplevel;
    p.decoration = protocol::DecorationMode::Themed;
    p.title = title;
    p.geometry = g;
    CHECK(scene.create_window(p, doc) != nullptr);
    manager.manage_window(id);
  };
  make_doc(21, "Notes", raster::RectF{100, 120, 400, 300});
  make_doc(22, "Build", raster::RectF{600, 160, 420, 320});
  for (int i = 0; i < 60; ++i) (void)manager.tick(1.0f / 60.0f);

  CHECK(manager.overview_cards().empty()); // only in overview
  manager.toggle_overview();
  for (int i = 0; i < 60; ++i) (void)manager.tick(1.0f / 60.0f);

  for (const raster::SurfaceId id : {raster::SurfaceId{21}, raster::SurfaceId{22}}) {
    const auto vr0 = manager.visual_state(id)->rect.current();
    const auto &g0 = scene.find_window(id)->geometry;
    CHECK(std::abs(vr0.width / vr0.height - g0.width / g0.height) < 0.02f);
    CHECK(vr0.width <= g0.width + 0.5f);
  }
  auto cards = manager.overview_cards();
  CHECK(cards.size() == 4);
  CHECK(cards[0].window_count == 2 && cards[0].windows.size() == 2);
  CHECK(cards[1].windows.empty());
  // Previews keep real proportions and stay inside the stage.
  for (const auto &it : cards[0].windows) {
    const auto &st = cards[0].stage;
    CHECK(it.rect.x >= st.x - 0.5f && it.rect.y >= st.y - 0.5f);
    CHECK(it.rect.x + it.rect.width <= st.x + st.width + 0.5f);
    const auto *w = scene.find_window(it.id);
    CHECK(std::abs(it.rect.width / it.rect.height -
                   w->geometry.width / w->geometry.height) < 0.01f);
  }

  // The strip paints real window content (scaled transforms), not placeholders.
  raster::DisplayList dl;
  manager.render_frame(dl);
  std::size_t scaled = 0;
  for (const auto &cmd : dl.commands()) {
    if (const auto *t = std::get_if<raster::CmdConcatTransform>(&cmd)) {
      if (t->matrix.xx > 0.01f && t->matrix.xx < 0.2f) ++scaled;
    }
  }
  CHECK(scaled >= 2);

  auto center = [](raster::RectF r) {
    return std::pair{r.x + r.width * 0.5f, r.y + r.height * 0.5f};
  };
  auto has_move_hook = [&](raster::SurfaceId id, wm::WorkspaceId ws) {
    for (const auto &h : manager.drain_shell_hooks()) {
      if (h.kind == wm::ShellHookKind::WindowMovedWorkspace && h.surface_id == id &&
          h.workspace_id == ws) {
        return true;
      }
    }
    return false;
  };

  // (A) Drag window 21 from the expose grid onto card 2.
  const auto [wx, wy] = center(manager.visual_state(21)->rect.current());
  const auto [c2x, c2y] = center(cards[2].card);
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, wx, wy, 0, 1});
  CHECK(!manager.overview_drag_window()); // not past the threshold yet
  (void)manager.process_input(input::PointerMoveEvent{wx + 40.0f, wy - 40.0f, 0, 2});
  CHECK(manager.overview_drag_window() == raster::SurfaceId{21});
  (void)manager.process_input(input::PointerMoveEvent{c2x, c2y, 0, 3});
  CHECK(manager.overview_drop_target() == cards[2].workspace);
  raster::DisplayList drag_dl;
  manager.render_frame(drag_dl); // ghost + highlighted card
  CHECK(drag_dl.command_count() > dl.command_count());
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, c2x, c2y, 0, 4});
  CHECK(manager.workspaces().workspace_of(21) == cards[2].workspace);
  CHECK(has_move_hook(21, cards[2].workspace));
  CHECK(manager.in_overview());
  CHECK(!manager.overview_drag_window());

  // (B) Drag it back from its preview in card 2 onto card 0.
  cards = manager.overview_cards();
  CHECK(cards[2].windows.size() == 1 && cards[2].windows[0].id == 21);
  const auto [px, py] = center(cards[2].windows[0].rect);
  const auto [c0x, c0y] = center(cards[0].card);
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, px, py, 0, 5});
  (void)manager.process_input(input::PointerMoveEvent{c0x, c0y, 0, 6});
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, c0x, c0y, 0, 7});
  CHECK(manager.workspaces().workspace_of(21) == cards[0].workspace);
  CHECK(has_move_hook(21, cards[0].workspace));

  // (C) Dropping on its own workspace or outside the strip changes nothing.
  for (int i = 0; i < 60; ++i) (void)manager.tick(1.0f / 60.0f);
  const auto [bx, by] = center(manager.visual_state(22)->rect.current());
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, bx, by, 0, 8});
  (void)manager.process_input(input::PointerMoveEvent{bx + 60.0f, by + 30.0f, 0, 9});
  CHECK(!manager.overview_drop_target());
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, bx + 60.0f, by + 30.0f, 0, 10});
  CHECK(manager.workspaces().workspace_of(22) == cards[0].workspace);
  CHECK(manager.in_overview());

  // (D) A click without dragging still focuses the window and leaves overview.
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, bx, by, 0, 11});
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, bx + 2.0f, by, 0, 12});
  CHECK(!manager.in_overview());
  // (E) A window dragged to another workspace must arrive at its real size,
  //     not keep the small expose-grid rect it had while in overview.
  const auto g22 = scene.find_window(22)->geometry;
  manager.toggle_overview();
  for (int i = 0; i < 30; ++i) (void)manager.tick(1.0f / 60.0f);
  cards = manager.overview_cards();
  const auto [dx, dy] = center(manager.visual_state(22)->rect.current());
  const auto [t3x, t3y] = center(cards[3].card);
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, dx, dy, 0, 13});
  (void)manager.process_input(input::PointerMoveEvent{t3x, t3y, 0, 14});
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, t3x, t3y, 0, 15});
  CHECK(manager.workspaces().workspace_of(22) == cards[3].workspace);
  manager.toggle_overview();
  CHECK(manager.switch_workspace(cards[3].workspace));
  for (int i = 0; i < 120; ++i) (void)manager.tick(1.0f / 60.0f);
  const auto *w22 = scene.find_window(22);
  const auto vr = manager.visual_state(22)->rect.current();
  CHECK(std::abs(w22->geometry.width - g22.width) < 1.0f);
  CHECK(std::abs(vr.width - w22->geometry.width) < 2.0f);
  CHECK(std::abs(vr.height - w22->geometry.height) < 2.0f);
  CHECK(std::abs(manager.visual_state(22)->opacity.value - 1.0f) < 0.05f);

  // (F) Super+O pressed while a window is being moved by its titlebar.
  const auto before_f = scene.find_window(22)->geometry;
  const float hx = before_f.x + 200.0f, hy = before_f.y + 15.0f;
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, hx, hy, 0, 20});
  (void)manager.process_input(input::PointerMoveEvent{hx + 30.0f, hy + 20.0f, 0, 21});
  CHECK(scene.moving_window() == raster::SurfaceId{22});
  const auto moved_f = scene.find_window(22)->geometry;
  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::O, 0, 'o', input::KeyAction::Pressed, input::ModSuper, 22});
  CHECK(manager.in_overview());
  (void)manager.process_input(input::PointerMoveEvent{hx + 300.0f, hy + 200.0f, 0, 23});
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, hx + 300.0f, hy + 200.0f, 0, 24});
  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::O, 0, 'o', input::KeyAction::Pressed, input::ModSuper, 25});
  (void)manager.process_input(input::PointerMoveEvent{5.0f, 400.0f, 0, 26});
  for (int i = 0; i < 120; ++i) (void)manager.tick(1.0f / 60.0f);
  const auto after_f = scene.find_window(22)->geometry;
  const auto vf = manager.visual_state(22)->rect.current();
  // The move stopped at Super+O: overview pointer motion did not drag it on.
  CHECK(std::abs(after_f.x - moved_f.x) < 1.0f && std::abs(after_f.y - moved_f.y) < 1.0f);
  CHECK(!scene.moving_window());
  CHECK(std::abs(after_f.width - before_f.width) < 1.0f &&
        std::abs(after_f.height - before_f.height) < 1.0f);
  CHECK(std::abs(vf.width - after_f.width) < 2.0f);

  // (G) In overview a press that misses every card and preview must not grab
  //     the hidden window under it (real geometry) - dragging it to the screen
  //     edge would snap it, onto the rail would morph it into a widget.
  CHECK(manager.switch_workspace(cards[0].workspace)); // where window 21 lives
  for (int i = 0; i < 120; ++i) (void)manager.tick(1.0f / 60.0f);
  // Its real titlebar sits left of the centred strip, where nothing is drawn.
  scene.set_window_geometry(21, raster::RectF{-300, 60, 520, 150});
  CHECK(scene.find_window(21)->visible);
  // Find a titlebar point that really starts a move outside overview.
  float gx = 0.0f;
  const float gy = 75.0f;
  for (float x = 4.0f; x < 200.0f && gx == 0.0f; x += 8.0f) {
    (void)manager.process_input(input::PointerButtonEvent{
        0, input::ButtonAction::Pressed, x, gy, 0, 28});
    (void)manager.process_input(input::PointerMoveEvent{x + 40.0f, gy + 40.0f, 0, 28});
    const bool grabbed = scene.moving_window() == raster::SurfaceId{21};
    (void)manager.process_input(input::PointerButtonEvent{
        0, input::ButtonAction::Released, x + 40.0f, gy + 40.0f, 0, 28});
    scene.set_window_geometry(21, raster::RectF{-300, 60, 520, 150});
    if (grabbed) gx = x;
  }
  CHECK(gx > 0.0f);
  for (int i = 0; i < 60; ++i) (void)manager.tick(1.0f / 60.0f);
  scene.set_window_geometry(21, raster::RectF{-300, 60, 520, 150});
  manager.toggle_overview();
  for (int i = 0; i < 60; ++i) (void)manager.tick(1.0f / 60.0f);
  const auto hidden = scene.find_window(21)->geometry;
  CHECK(gx < manager.overview_cards().front().card.x);
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, gx, gy, 0, 30});
  (void)manager.process_input(input::PointerMoveEvent{gx + 40.0f, gy + 300.0f, 0, 31});
  CHECK(!scene.moving_window());
  (void)manager.process_input(input::PointerMoveEvent{1275.0f, 300.0f, 0, 32});
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, 1275.0f, 300.0f, 0, 33});
  for (int i = 0; i < 60; ++i) (void)manager.tick(1.0f / 60.0f);
  const auto after_g = scene.find_window(21)->geometry;
  CHECK(std::abs(after_g.x - hidden.x) < 1.0f &&
        std::abs(after_g.width - hidden.width) < 1.0f &&
        std::abs(after_g.height - hidden.height) < 1.0f);
  CHECK(!scene.find_window(21)->morphed_widget);
  manager.toggle_overview();

  std::cout << "   [PASS] Live previews, drag from grid and from card, click-through\n";

  // Closing the maximized active tab hands "maximized" to the next tab and
  // tells the session, so the merged header (window buttons) stays.
  make_doc(31, "Notes A", raster::RectF{100, 120, 400, 300});
  make_doc(32, "Notes B", raster::RectF{150, 140, 400, 300});
  CHECK(manager.group_window_into(32, 31, true));
  scene.set_window_maximized(32, true);
  (void)manager.drain_shell_hooks();
  manager.request_close_window(32);
  CHECK(scene.find_window(31) != nullptr && scene.find_window(31)->maximized);
  bool handoff = false;
  for (const auto &h : manager.drain_shell_hooks()) {
    handoff = handoff || (h.kind == wm::ShellHookKind::MaximizedHandoff &&
                          h.surface_id == 31);
  }
  CHECK(handoff);

  // Grouping a window into a tab group on another workspace moves it there;
  // the session must hear about it (window counts in the top bar).
  make_doc(33, "Notes C", raster::RectF{120, 130, 400, 300});
  const auto ws31 = *manager.workspaces().workspace_of(31);
  const auto other = static_cast<wm::WorkspaceId>((ws31 + 1) % 4);
  CHECK(manager.move_window_to_workspace(33, other));
  (void)manager.drain_shell_hooks();
  CHECK(manager.group_window_into(33, 31, true));
  CHECK(manager.workspaces().workspace_of(33) == ws31);
  bool moved = false;
  for (const auto &h : manager.drain_shell_hooks()) {
    moved = moved || (h.kind == wm::ShellHookKind::WindowMovedWorkspace &&
                      h.surface_id == 33 && h.workspace_id == ws31);
  }
  CHECK(moved);

  // Moving a tab group moves every tab, and the session hears about each.
  CHECK(manager.is_window_grouped(31) && manager.is_window_grouped(33));
  const auto dest = static_cast<wm::WorkspaceId>((ws31 + 2) % 4);
  CHECK(manager.move_window_to_workspace(33, dest)); // 33 is the active tab
  CHECK(manager.workspaces().workspace_of(33) == dest);
  CHECK(manager.workspaces().workspace_of(31) == dest); // hidden tab came along
  std::size_t group_hooks = 0;
  for (const auto &h : manager.drain_shell_hooks()) {
    if (h.kind == wm::ShellHookKind::WindowMovedWorkspace && h.workspace_id == dest &&
        (h.surface_id == 31 || h.surface_id == 33)) {
      ++group_hooks;
    }
  }
  CHECK(group_hooks == 2);
  // Overview drag of the group's preview moves the whole group back.
  manager.switch_workspace(dest);
  manager.toggle_overview();
  for (int i = 0; i < 60; ++i) (void)manager.tick(1.0f / 60.0f);
  const auto og = manager.overview_cards();
  const auto [ox, oy] = center(manager.visual_state(33)->rect.current());
  const auto [tx, ty] = center(og[ws31].card);
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, ox, oy, 0, 40});
  (void)manager.process_input(input::PointerMoveEvent{tx, ty, 0, 41});
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, tx, ty, 0, 42});
  CHECK(manager.workspaces().workspace_of(33) == ws31);
  CHECK(manager.workspaces().workspace_of(31) == ws31);
  manager.toggle_overview();
}

void test_task_groups_shift_drag_alt_tab_and_alt_grave() {
  std::cout << "6) Testing task groups: Shift+drag grouping, Alt+Tab per group, Alt+` tabs...\n";
  raster::CompositorScene scene;
  CHECK(scene.fonts().register_font_file("Roboto", 400, false,
                                         GIRAFFA_TEST_FONT_PATH));
  scene.fonts().set_default_family("Roboto");
  wm::WindowManager manager(scene, raster::RectF{0, 40, 1280, 680}, 4);
  auto make_doc = [&](raster::SurfaceId id, const char *title, raster::RectF g) {
    auto doc = std::make_shared<raster::DocumentSurfaceContent>(
        scene.fonts(), &scene.shared_resources());
    doc->document().load_document(std::string("<h2>") + title + "</h2>");
    raster::WindowCreateParams p;
    p.id = id;
    p.role = protocol::SurfaceRole::Toplevel;
    p.decoration = protocol::DecorationMode::Themed;
    p.title = title;
    p.geometry = g;
    CHECK(scene.create_window(p, doc) != nullptr);
    manager.manage_window(id);
  };
  // Default policy: no automatic grouping.
  make_doc(51, "Notes", raster::RectF{60, 100, 480, 320});
  make_doc(52, "Build", raster::RectF{700, 120, 480, 320});
  make_doc(53, "Filer", raster::RectF{300, 420, 480, 260});
  for (int i = 0; i < 60; ++i) (void)manager.tick(1.0f / 60.0f);
  CHECK(!manager.is_window_grouped(51) && !manager.is_window_grouped(52));

  // Find a titlebar point of 52 that starts a move (middle of the bar: the
  // ends hold window buttons).
  const auto g52 = scene.find_window(52)->geometry;
  float px = 0.0f;
  const float py = g52.y + 18.0f;
  std::uint64_t ts = 1'000'000'000ULL;
  auto next_ts = [&ts] { return ts += 1'000'000'000ULL; }; // no double-clicks
  for (float x = g52.x + g52.width * 0.45f; x < g52.x + g52.width * 0.8f && px == 0.0f;
       x += 8.0f) {
    (void)manager.process_input(input::PointerButtonEvent{
        0, input::ButtonAction::Pressed, x, py, 0, next_ts()});
    (void)manager.process_input(input::PointerMoveEvent{x - 30.0f, py + 30.0f, 0, next_ts()});
    const bool grabbed = scene.moving_window() == raster::SurfaceId{52};
    (void)manager.process_input(input::PointerButtonEvent{
        0, input::ButtonAction::Released, x - 30.0f, py + 30.0f, 0, next_ts()});
    scene.set_window_geometry(52, g52);
    if (grabbed) px = x;
  }
  CHECK(px > 0.0f);
  for (int i = 0; i < 30; ++i) (void)manager.tick(1.0f / 60.0f);
  (void)manager.drain_shell_hooks();

  // Plain drag onto 51: just a move, no group.
  const auto g51 = scene.find_window(51)->geometry;
  const float tx = g51.x + g51.width * 0.5f, ty = g51.y + g51.height * 0.5f;
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, px, py, 0, next_ts()});
  (void)manager.process_input(input::PointerMoveEvent{tx, ty, 0, next_ts()});
  CHECK(manager.group_drop_target() == 0);
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, tx, ty, 0, next_ts()});
  CHECK(!manager.is_window_grouped(52));
  scene.set_window_geometry(52, g52);
  for (int i = 0; i < 30; ++i) (void)manager.tick(1.0f / 60.0f);

  // Shift + drag onto 51: target highlighted, no snap preview, then grouped.
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, px, py, input::ModShift, next_ts()});
  (void)manager.process_input(input::PointerMoveEvent{6.0f, ty, input::ModShift, next_ts()});
  CHECK(manager.active_snap_preview() == wm::SnapZone::None); // edge ignored with Shift
  (void)manager.process_input(input::PointerMoveEvent{tx, ty, input::ModShift, next_ts()});
  CHECK(manager.group_drop_target() == 51);
  raster::DisplayList dl;
  manager.render_frame(dl); // draws the "Add as tab" highlight
  (void)manager.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, tx, ty, input::ModShift, next_ts()});
  CHECK(manager.is_window_grouped(51) && manager.is_window_grouped(52));
  CHECK(manager.group_drop_target() == 0);
  const auto &g52n = scene.find_window(52)->geometry;
  CHECK(std::abs(g52n.x - g51.x) < 1.0f && std::abs(g52n.width - g51.width) < 1.0f);
  bool tab_hook = false;
  for (const auto &h : manager.drain_shell_hooks()) {
    tab_hook = tab_hook || (h.kind == wm::ShellHookKind::TabActivated && h.surface_id == 52);
  }
  CHECK(tab_hook);

  // Alt+Tab: one entry per group -> group {51,52} and window 53 = 2 entries.
  auto events = manager.process_input(input::KeyInputEvent{
      input::KeyCode::Tab, 0, 0, input::KeyAction::Pressed, input::ModAlt, 11});
  CHECK(manager.switcher_active());
  CHECK(manager.switcher_selection() == raster::SurfaceId{53});
  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::Tab, 0, 0, input::KeyAction::Pressed, input::ModAlt, 12});
  CHECK(manager.switcher_selection() ==
        raster::SurfaceId{52}); // the group's visible tab, not a hidden one
  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::LeftAlt, 0, 0, input::KeyAction::Released, 0, 13});
  CHECK(!manager.switcher_active());

  // Alt+` cycles tabs inside the group, Alt+Shift+` goes back.
  events = manager.process_input(input::KeyInputEvent{
      input::KeyCode::Grave, 0, 0, input::KeyAction::Pressed, input::ModAlt, 14});
  CHECK(scene.focused_window() == raster::SurfaceId{51});
  CHECK(!scene.find_window(51)->grouped_hidden && scene.find_window(52)->grouped_hidden);
  CHECK(!events.empty()); // client gets its new size
  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::Grave, 0, 0, input::KeyAction::Pressed,
      input::ModAlt | input::ModShift, 15});
  CHECK(scene.focused_window() == raster::SurfaceId{52});
  // On a lone window Alt+` does nothing.
  manager.restore_window(53);
  (void)manager.process_input(input::KeyInputEvent{
      input::KeyCode::Grave, 0, 0, input::KeyAction::Pressed, input::ModAlt, 16});
  CHECK(scene.focused_window() == raster::SurfaceId{53});
  std::cout << "   [PASS] Shift+drag groups, Alt+Tab per group, Alt+` tabs\n";
}

void test_recent_windows_first_and_apps_asked_before_closing() {
  std::cout << "7) Testing recently used order and closing by consent...\n";
  raster::CompositorScene scene;
  CHECK(scene.fonts().register_font_file("Roboto", 400, false,
                                         GIRAFFA_TEST_FONT_PATH));
  scene.fonts().set_default_family("Roboto");
  wm::WindowManager manager(scene, raster::RectF{0, 40, 1280, 680}, 4);
  auto open = [&](raster::SurfaceId id, const char *title, float x) {
    raster::WindowCreateParams p;
    p.id = id;
    p.title = title;
    p.geometry = raster::RectF{x, 120, 500, 360};
    CHECK(scene.create_window(p, nullptr) != nullptr);
    manager.manage_window(id);
    manager.restore_window(id);
  };
  auto run = [&](float seconds) {
    for (float t = 0.0f; t < seconds; t += 1.0f / 60.0f) (void)manager.tick(1.0f / 60.0f);
  };
  auto key = [&](input::KeyCode k, input::KeyAction a, std::uint32_t mods) {
    (void)manager.process_input(input::KeyInputEvent{k, 0, 0, a, mods, 1});
  };
  auto tab = [&](std::uint32_t mods = 0) {
    key(input::KeyCode::Tab, input::KeyAction::Pressed, input::ModAlt | mods);
    key(input::KeyCode::Tab, input::KeyAction::Released, input::ModAlt | mods);
  };
  auto let_go = [&] { key(input::KeyCode::LeftAlt, input::KeyAction::Released, 0); };
  auto click = [&](raster::RectF r) {
    const float x = r.x + r.width * 0.5f, y = r.y + r.height * 0.5f;
    (void)manager.process_input(input::PointerMoveEvent{x, y, 0, 2});
    (void)manager.process_input(input::PointerButtonEvent{
        0, input::ButtonAction::Pressed, x, y, 0, 3});
    (void)manager.process_input(input::PointerButtonEvent{
        0, input::ButtonAction::Released, x, y, 0, 4});
  };

  open(1, "One", 40);
  run(0.1f);
  open(2, "Two", 200);
  run(0.1f);
  open(3, "Three", 360);
  run(0.1f);
  manager.restore_window(1);
  run(0.1f);

  // A quick Alt+Tab goes back and forth between the last two windows.
  tab();
  CHECK(manager.switcher_selection() == 3 && scene.focused_window() == 1);
  let_go();
  CHECK(scene.focused_window() == 3);
  tab();
  let_go();
  CHECK(scene.focused_window() == 1);

  // Passing by leaves a minimized window alone; Escape changes nothing.
  manager.minimize_window(3);
  CHECK(scene.focused_window() == 1);
  tab();
  tab();
  CHECK(manager.switcher_selection() == 2);
  CHECK(scene.find_window(3)->minimized);
  key(input::KeyCode::Escape, input::KeyAction::Pressed, input::ModAlt);
  let_go();
  CHECK(!manager.switcher_active() && scene.focused_window() == 1);
  tab(input::ModShift); // backwards: the one used longest ago
  CHECK(manager.switcher_selection() == 2);
  let_go();
  CHECK(scene.focused_window() == 2);

  // A card can be clicked.
  tab();
  click(manager.switcher_card(2));
  CHECK(!manager.switcher_active() && scene.focused_window() == 3);
  CHECK(!scene.find_window(3)->minimized);

  // More windows than fit: the highlighted card is always in view.
  for (raster::SurfaceId id = 10; id < 22; ++id) open(id, "Many", 60);
  tab();
  for (int i = 0; i < 14; ++i) {
    std::size_t in_view = 0;
    for (std::size_t c = 0; c < 15; ++c) in_view += manager.switcher_card(c).empty() ? 0 : 1;
    CHECK(in_view > 3 && in_view < 15);
    raster::DisplayList dl;
    manager.render_frame(dl);
    tab();
  }
  key(input::KeyCode::Escape, input::KeyAction::Pressed, input::ModAlt);
  for (raster::SurfaceId id = 10; id < 22; ++id) manager.close_window_now(id);
  run(1.0f);
  CHECK(scene.focused_window() == 3); // back to what was used before them

  // An app that closes itself is asked once and keeps its window meanwhile.
  manager.restore_window(1);
  run(0.1f);
  scene.find_window(1)->closes_itself = true;
  (void)manager.drain_shell_hooks();
  key(input::KeyCode::F4, input::KeyAction::Pressed, input::ModAlt);
  manager.request_close_window(1);
  CHECK(manager.take_close_questions() == std::vector<raster::SurfaceId>{1});
  CHECK(manager.take_close_questions().empty());
  manager.app_answered(1); // alive, but shows "Save changes?"
  run(4.0f);
  CHECK(scene.find_window(1) != nullptr && !manager.visual_state(1)->closing);
  CHECK(!manager.no_answer_card(1).has_value());

  // No answer for a while: the user may wait on or close it anyway.
  manager.request_close_window(1);
  CHECK(manager.take_close_questions().size() == 1);
  run(2.5f);
  CHECK(!manager.no_answer_card(1).has_value());
  run(1.0f);
  CHECK(manager.no_answer_card(1).has_value());
  raster::DisplayList dl;
  manager.render_frame(dl);
  click(manager.no_answer_card(1)->wait);
  CHECK(!manager.no_answer_card(1).has_value() && scene.find_window(1) != nullptr);
  manager.request_close_window(1);
  run(3.5f);
  (void)manager.take_close_questions();
  click(manager.no_answer_card(1)->close);
  CHECK(manager.take_abandoned_windows() == std::vector<raster::SurfaceId>{1});
  CHECK(manager.visual_state(1)->closing);
  CHECK(scene.focused_window() == 3); // the focus does not get lost
  (void)manager.drain_shell_hooks();
  run(1.0f);
  CHECK(scene.find_window(1) == nullptr);
  bool told = false;
  for (const auto &h : manager.drain_shell_hooks()) {
    told = told || (h.kind == wm::ShellHookKind::WindowClosed && h.surface_id == 1);
  }
  CHECK(told);
  std::cout << "   [PASS] Alt+Tab by recent use, asked / waiting / closed anyway\n";
}

} // namespace

void test_focus_tiling_and_tabs_keep_their_place() {
  std::cout << "8) Testing focus, tiling, tabs and overview after windows come and go...\n";
  raster::CompositorScene scene;
  wm::WindowManager m(scene, raster::RectF{252, 0, 1028, 720}, 3);
  auto open = [&](raster::SurfaceId id, raster::RectF g) {
    raster::WindowCreateParams p;
    p.id = id;
    p.role = protocol::SurfaceRole::Toplevel;
    p.decoration = protocol::DecorationMode::Themed;
    p.geometry = g;
    auto content = std::make_shared<raster::PixelSurfaceContent>(id); // gets raw keys
    CHECK(scene.create_window(p, content) != nullptr);
    m.manage_window(id);
  };
  auto rect = [&](raster::SurfaceId id) { return scene.find_window(id)->geometry; };
  auto settle = [&] { for (int i = 0; i < 90; ++i) (void)m.tick(1.0f / 60.0f); };
  open(1, {300, 60, 400, 300});
  open(2, {500, 160, 420, 320});
  CHECK(scene.focused_window() == 2); // what has just been opened gets the keys

  // A window sent away does not keep the keyboard.
  CHECK(m.move_window_to_workspace(2, 1));
  CHECK(scene.focused_window() == 1);
  CHECK(m.move_window_to_workspace(1, 1));
  CHECK(scene.focused_window() == 0);
  CHECK(m.switch_workspace(1) && scene.focused_window() == 1);

  // Tiling, minimizing and coming back never lose the size a window had.
  m.toggle_tiling();
  CHECK(rect(1).height > 600.0f);
  m.minimize_window(2);
  CHECK(rect(1).width > 950.0f); // the one left takes the whole space
  m.restore_window(2);
  CHECK(rect(1).width < 950.0f && rect(2).width < 950.0f);
  CHECK(m.toggle_maximized(1) && m.toggle_maximized(1));
  CHECK(rect(1).width < 950.0f && !scene.find_window(1)->maximized);
  m.toggle_tiling();
  CHECK(rect(1).width == 400.0f && rect(1).height == 300.0f);
  CHECK(rect(2).width == 420.0f && rect(2).height == 320.0f);
  // The same with a maximized one.
  CHECK(m.toggle_maximized(1));
  m.toggle_tiling();
  m.toggle_tiling();
  CHECK(!scene.find_window(1)->maximized && rect(1).width == 400.0f);

  // The tab that takes over a maximized group returns to the group's size.
  open(3, {340, 90, 300, 200});
  CHECK(m.group_window_into(3, 1, /*activate=*/true));
  CHECK(m.toggle_maximized(3));
  CHECK(m.detach_tab(3));
  CHECK(scene.find_window(1)->maximized && !scene.find_window(3)->maximized);
  CHECK(m.toggle_maximized(1) && rect(1).width == 400.0f);

  // A minimized window is not under the pointer in the overview.
  m.minimize_window(3);
  m.minimize_window(2);
  m.toggle_overview();
  settle();
  const auto gone = m.visual_state(3)->rect.current();
  for (const auto action : {input::ButtonAction::Pressed, input::ButtonAction::Released}) {
    (void)m.process_input(input::PointerButtonEvent{
        .action = action, .x = gone.x + 10, .y = gone.y + gone.height - 10});
  }
  CHECK(scene.find_window(3)->minimized);

  // A dragged thing goes on to the next space at the edge of the windows' area,
  // not while it is over the column, and does not wrap round at the end.
  wm::WorkspaceManager spaces(3);
  const raster::RectF area{252, 0, 1028, 720};
  CHECK(spaces.update_drag_edge_portal(20.0f, area, 1.0f) == 0);
  CHECK(spaces.update_drag_edge_portal(255.0f, area, 1.0f) == -1);
  CHECK(spaces.update_drag_edge_portal(1275.0f, area, 0.2f) == 0);
  CHECK(spaces.update_drag_edge_portal(1275.0f, area, 0.2f) == 1);

  // Holding a shortcut acts once and tells the app nothing; holding Tab in the
  // switcher walks on.
  auto key = [&](input::KeyCode kc, input::KeyAction act, std::uint32_t mods) {
    return m.process_input(input::KeyInputEvent{.key = kc, .action = act, .modifiers = mods});
  };
  m.restore_window(1);
  m.restore_window(2);
  const bool tiled_before = rect(1).height > 600.0f;
  CHECK(!key(input::KeyCode::J, input::KeyAction::Repeat, 0).empty()); // the app's own key
  (void)key(input::KeyCode::T, input::KeyAction::Pressed, input::ModSuper);
  CHECK((rect(1).height > 600.0f) != tiled_before);
  CHECK(key(input::KeyCode::T, input::KeyAction::Repeat, input::ModSuper).empty());
  CHECK((rect(1).height > 600.0f) != tiled_before);
  (void)key(input::KeyCode::Tab, input::KeyAction::Pressed, input::ModAlt);
  const auto first = m.switcher_selection();
  (void)key(input::KeyCode::Tab, input::KeyAction::Repeat, input::ModAlt);
  CHECK(m.switcher_selection() != first);
  (void)key(input::KeyCode::LeftAlt, input::KeyAction::Released, 0);

  // Buttons in an app's own header do what the title bar's do.
  const auto id = scene.focused_window();
  m.toggle_tiling();
  (void)m.drain_shell_hooks();
  m.ask_maximized(id, true);
  CHECK(scene.find_window(id)->maximized);
  m.ask_maximized(id, true);
  CHECK(scene.find_window(id)->maximized);
  m.ask_maximized(id, false);
  CHECK(!scene.find_window(id)->maximized && m.is_floating(id));
  m.ask_minimized(id);
  const auto hooks = m.drain_shell_hooks();
  CHECK(std::any_of(hooks.begin(), hooks.end(), [&](const auto &h) {
    return h.kind == wm::ShellHookKind::Minimize && h.surface_id == id;
  }));

  // A snapped window keeps to its half when the column gets wider, also in a
  // space that is not shown, and a click on its title does not make it forget
  // the size it had before.
  {
    raster::CompositorScene s2;
    wm::WindowManager w2(s2, raster::RectF{44, 0, 1236, 720}, 3);
    auto put = [&](raster::SurfaceId wid) {
      raster::WindowCreateParams p;
      p.id = wid;
      p.role = protocol::SurfaceRole::Toplevel;
      p.decoration = protocol::DecorationMode::Themed;
      p.geometry = {300, 100, 400, 300};
      CHECK(s2.create_window(p, nullptr) != nullptr);
      w2.manage_window(wid);
      (void)w2.process_input(input::KeyInputEvent{.key = input::KeyCode::Left,
                                                  .action = input::KeyAction::Pressed,
                                                  .modifiers = input::ModSuper});
      const auto &g = s2.find_window(wid)->geometry;
      CHECK(g.x < 60.0f && g.height > 600.0f);
    };
    put(1);
    CHECK(w2.move_window_to_workspace(1, 1));
    put(2);
    const auto narrow = s2.find_window(2)->geometry;
    for (const auto action : {input::ButtonAction::Pressed, input::ButtonAction::Released}) {
      (void)w2.process_input(input::PointerButtonEvent{
          .action = action, .x = narrow.x + narrow.width * 0.5f, .y = narrow.y + 12});
    }
    w2.set_workarea({252, 0, 1028, 720});
    for (const raster::SurfaceId wid : {1U, 2U}) {
      const auto &g = s2.find_window(wid)->geometry;
      CHECK(g.x > 251.0f && g.width < narrow.width && g.height > 600.0f);
    }
    (void)w2.process_input(input::KeyInputEvent{.key = input::KeyCode::Down,
                                                .action = input::KeyAction::Pressed,
                                                .modifiers = input::ModSuper});
    CHECK(s2.find_window(2)->geometry.width == 400.0f);

    // Beside the column a maximized window goes along to another space too.
    CHECK(w2.toggle_maximized(2));
    (void)w2.process_input(
        input::KeyInputEvent{.key = input::KeyCode::Digit2,
                             .action = input::KeyAction::Pressed,
                             .modifiers = input::ModSuper | input::ModShift});
    CHECK(w2.workspaces().workspace_of(2) == wm::WorkspaceId{1});
  }
  std::cout << "   [PASS] focus follows the screen, sizes survive tiling and tabs\n";
}

int main() {
  test_spring_physics_and_layouts();
  test_wm_animations_snap_workspaces_and_effects();
  test_window_manager_system_thread();
  test_reopened_window_fills_the_desktop();
  test_familiar_window_muscle_memory();
  test_overview_live_previews_and_drag_to_workspace();
  test_task_groups_shift_drag_alt_tab_and_alt_grave();
  test_recent_windows_first_and_apps_asked_before_closing();
  test_focus_tiling_and_tabs_keep_their_place();
  std::cout << "All WindowManager tests passed.\n";
  return 0;
}
