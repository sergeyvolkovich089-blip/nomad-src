#include <giraffa/input/events.hxx>
#include <giraffa/input/evdev_keymap.hxx>
#include <giraffa/input/input_source.hxx>
#include <giraffa/raster.hxx>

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

class MockInputSource final : public input::IInputSource {
public:
  std::vector<input::InputEvent> pending;
  void poll_events(std::vector<input::InputEvent> &out_events) override {
    for (auto &ev : pending) {
      out_events.push_back(std::move(ev));
    }
    pending.clear();
  }
};

void test_input_queue_and_keymap() {
  std::cout << "1) Testing OS-agnostic InputQueue (coalescing + clamping) and BasicKeymap...\n";

  input::InputQueue queue(800.0f, 600.0f);
  MockInputSource src;

  // 4 consecutive high-frequency relative deltas should coalesce into 1 PointerMove
  src.pending.push_back(input::PointerDeltaEvent{100.0f, 50.0f, 0, 1});
  src.pending.push_back(input::PointerDeltaEvent{20.0f, 10.0f, 0, 2});
  src.pending.push_back(input::PointerDeltaEvent{-5.0f, 5.0f, 0, 3});
  src.pending.push_back(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, 115.0f, 65.0f, 0, 4});
  // 2 consecutive scrolls should accumulate deltas
  src.pending.push_back(
      input::PointerScrollEvent{0.0f, -15.0f, 115.0f, 65.0f, 0, 5});
  src.pending.push_back(
      input::PointerScrollEvent{2.0f, -25.0f, 115.0f, 65.0f, 0, 6});
  // Clamping test beyond screen bounds
  src.pending.push_back(input::PointerDeltaEvent{5000.0f, 5000.0f, 0, 7});

  queue.ingest(src);
  const auto events = queue.drain();
  CHECK(events.size() == 4);

  const auto *m0 = std::get_if<input::PointerMoveEvent>(&events[0]);
  CHECK(m0 != nullptr && std::abs(m0->x - 115.0f) < 0.01f &&
        std::abs(m0->y - 65.0f) < 0.01f);
  CHECK(std::holds_alternative<input::PointerButtonEvent>(events[1]));
  const auto *s2 = std::get_if<input::PointerScrollEvent>(&events[2]);
  CHECK(s2 != nullptr && std::abs(s2->delta_x - 2.0f) < 0.01f &&
        std::abs(s2->delta_y - (-40.0f)) < 0.01f);
  const auto *m3 = std::get_if<input::PointerMoveEvent>(&events[3]);
  CHECK(m3 != nullptr && std::abs(m3->x - 799.0f) < 0.01f &&
        std::abs(m3->y - 599.0f) < 0.01f);

  std::cout << "   [PASS] InputQueue coalescing/clamping\n";
}

void test_click_vs_drag_move_resize_and_wayland_grab() {
  std::cout << "2) Testing Click-vs-Drag (6px), Window Move/Resize, Cursor & Wayland Capture...\n";

  raster::CompositorScene scene;
  CHECK(scene.fonts().register_font_file("Roboto", 400, false,
                                         GIRAFFA_TEST_FONT_PATH));
  scene.fonts().set_default_family("Roboto");

  // Background Desktop drop target (Mode 2)
  auto desk_content = std::make_shared<raster::DocumentSurfaceContent>(
      scene.fonts(), &scene.shared_resources());
  desk_content->document().load_document(
      "<div id='drop-folder' data-obj-type='giraffa/fs.dir' "
      "data-obj-ref='file:///home/sergey/Desktop' "
      "data-accepts='giraffa/export.save-source'>Desktop</div>",
      "body{margin:0}#drop-folder{width:200px;height:120px;margin:20px}");
  raster::WindowCreateParams dp;
  dp.id = 1;
  dp.role = protocol::SurfaceRole::Desktop;
  dp.decoration = protocol::DecorationMode::Custom;
  dp.geometry = raster::RectF{0, 0, 1280, 720};
  CHECK(scene.create_window(dp, desk_content) != nullptr);

  // Window 2: Themed Editor with 💾 Live Widget in titlebar at (300, 100, 400x300)
  auto ed_content = std::make_shared<raster::DocumentSurfaceContent>(
      scene.fonts(), &scene.shared_resources());
  ed_content->document().load_document("<p>Editor</p>");
  raster::WindowCreateParams ep;
  ep.id = 2;
  ep.role = protocol::SurfaceRole::Toplevel;
  ep.decoration = protocol::DecorationMode::Themed;
  ep.title = "Editor";
  ep.geometry = raster::RectF{300, 100, 400, 300};
  auto *ed_win = scene.create_window(ep, ed_content);
  CHECK(ed_win != nullptr);

  objects::LiveWidget save_w;
  save_w.widget_id = "save";
  save_w.slot = 0;
  save_w.label = "Save";
  save_w.presentation = objects::LivePresentation{
      .object_type = "giraffa/export.save-source",
      .object_uri = "app://editor/1",
      .label = "Doc",
      .preview_uri = {},
      .offered_types = {"text/plain"},
      .metadata = {},
      .stale = false,
  };
  CHECK(scene.set_window_titlebar_widgets(2, {save_w}));

  auto chrome_snap = ed_win->chrome->presentation_snapshot();
  const auto *save_entry = chrome_snap->find_by_widget_id("save");
  CHECK(save_entry != nullptr);
  const float sx = ed_win->geometry.x + save_entry->bounds.x +
                   save_entry->bounds.width * 0.5f;
  const float sy = ed_win->geometry.y + save_entry->bounds.y +
                   save_entry->bounds.height * 0.5f;

  // (A) Click < 6px on 💾 -> TitlebarWidgetActivated (NOT drag!)
  (void)scene.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, sx, sy, 0, 10});
  (void)scene.process_input(input::PointerMoveEvent{sx + 2.0f, sy + 1.0f, 0, 11});
  CHECK(!scene.is_dragging());
  const auto click_evs = scene.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, sx + 2.0f, sy + 1.0f, 0, 12});
  bool activated = false;
  for (const auto &e : click_evs) {
    if (const auto *tw = std::get_if<raster::SceneTitlebarWidgetActivated>(&e)) {
      CHECK(tw->surface_id == 2 && tw->widget_id == "save");
      activated = true;
    }
  }
  CHECK(activated);

  // (B) Drag >= 6px from 💾 onto Desktop folder -> auto-promotes to LiveDragGrab & drops!
  (void)scene.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, sx, sy, 0, 20});
  (void)scene.process_input(input::PointerMoveEvent{sx - 30.0f, sy, 0, 21});
  CHECK(scene.is_dragging());
  CHECK(scene.effective_cursor() == input::CursorShape::Grabbing);

  // Move over Desktop #drop-folder (at 20..220, 20..140) and release
  (void)scene.process_input(input::PointerMoveEvent{80.0f, 60.0f, 0, 22});
  CHECK(scene.current_highlight().has_value() &&
        scene.current_highlight()->is_drop_target);
  const auto drop_evs = scene.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, 80.0f, 60.0f, 0, 23});
  bool got_drop = false;
  for (const auto &e : drop_evs) {
    if (const auto *dr = std::get_if<raster::ScenePresentationDrop>(&e)) {
      CHECK(dr->target_surface_id == 1 && dr->target_element_id == "drop-folder");
      CHECK(dr->source_surface_id == 2);
      got_drop = true;
    }
  }
  CHECK(got_drop);
  CHECK(!scene.is_dragging());

  // (C) Interactive Window Move via empty titlebar area (right of left-side controls + tab + Save)
  const float tb_x = ed_win->geometry.x + ed_win->geometry.width - 30.0f;
  const float tb_y = ed_win->geometry.y + 18.0f;
  (void)scene.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, tb_x, tb_y, 0, 30});
  CHECK(scene.effective_cursor() == input::CursorShape::Move);
  (void)scene.process_input(
      input::PointerMoveEvent{tb_x + 40.0f, tb_y + 25.0f, 0, 31});
  CHECK(std::abs(ed_win->geometry.x - 340.0f) < 0.01f);
  CHECK(std::abs(ed_win->geometry.y - 125.0f) < 0.01f);
  (void)scene.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, tb_x + 40.0f, tb_y + 25.0f, 0, 32});

  // (D) Interactive Window Resize from bottom-right corner + CursorShape::ResizeSE
  const float rx = ed_win->geometry.x + ed_win->geometry.width - 2.0f;
  const float ry = ed_win->geometry.y + ed_win->geometry.height - 2.0f;
  (void)scene.process_input(input::PointerMoveEvent{rx, ry, 0, 40});
  CHECK(scene.effective_cursor() == input::CursorShape::ResizeSE);

  (void)scene.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, rx, ry, 0, 41});
  const auto resize_evs = scene.process_input(
      input::PointerMoveEvent{rx + 80.0f, ry + 50.0f, 0, 42});
  CHECK(std::abs(ed_win->geometry.width - 480.0f) < 0.01f);
  CHECK(std::abs(ed_win->geometry.height - 350.0f) < 0.01f);
  bool got_configure = false;
  for (const auto &e : resize_evs) {
    if (const auto *cfg = std::get_if<raster::SceneWindowConfigured>(&e)) {
      CHECK(cfg->surface_id == 2 && cfg->content_width > 470 &&
            cfg->content_height > 300);
      got_configure = true;
    }
  }
  CHECK(got_configure);
  (void)scene.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, rx + 80.0f, ry + 50.0f, 0, 43});

  // (E) Mode 1 Wayland window: viewport-local raw coords + ClientButtonGrab + Raise/Focus + Key + Escape
  auto wl_px = std::make_shared<raster::PixelSurfaceContent>(
      scene.allocate_pixel_image_id());
  raster::WindowCreateParams wp;
  wp.id = 3;
  wp.origin = raster::ClientOrigin::Wayland;
  wp.role = protocol::SurfaceRole::Toplevel;
  wp.decoration = protocol::DecorationMode::Themed;
  wp.title = "Wayland App";
  wp.geometry = raster::RectF{50, 200, 300, 240};
  auto *wl_win = scene.create_window(wp, wl_px);
  CHECK(wl_win != nullptr);

  const auto wl_vp = wl_win->content_rect_screen();
  const float wx = wl_vp.x + 25.0f;
  const float wy = wl_vp.y + 40.0f;

  // Click inside Wayland viewport -> focuses & raises window 3 + sends viewport-local (25, 40)!
  const auto press_evs = scene.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Pressed, wx, wy, 0, 50});
  CHECK(scene.focused_window() == 3);
  CHECK(scene.z_order().back() == 3);
  bool got_wl_btn = false;
  for (const auto &e : press_evs) {
    if (const auto *raw = std::get_if<raster::SceneRawInputEvent>(&e)) {
      if (const auto *pb = std::get_if<input::PointerButtonEvent>(&raw->event)) {
        CHECK(raw->surface_id == 3);
        CHECK(std::abs(pb->x - 25.0f) < 0.01f);
        CHECK(std::abs(pb->y - 40.0f) < 0.01f);
        got_wl_btn = true;
      }
    }
  }
  CHECK(got_wl_btn);

  // Move pointer FAR outside window 3 while button still held -> ClientButtonGrab still routes to window 3!
  const auto drag_out =
      scene.process_input(input::PointerMoveEvent{900.0f, 600.0f, 0, 51});
  CHECK(drag_out.size() == 1);
  const auto *raw_out = std::get_if<raster::SceneRawInputEvent>(&drag_out[0]);
  CHECK(raw_out != nullptr && raw_out->surface_id == 3);

  // Release button -> ends ClientButtonGrab
  (void)scene.process_input(input::PointerButtonEvent{
      0, input::ButtonAction::Released, 900.0f, 600.0f, 0, 52});

  // Keyboard event goes to focused Wayland window 3
  const auto key_evs = scene.process_input(input::KeyInputEvent{
      input::KeyCode::H, 35, 'h', input::KeyAction::Pressed, 0, 53});
  CHECK(key_evs.size() == 1);
  const auto *raw_key = std::get_if<raster::SceneRawInputEvent>(&key_evs[0]);
  CHECK(raw_key != nullptr && raw_key->surface_id == 3);

  // Escape cancels an active drag immediately
  CHECK(scene.begin_drag_from_titlebar_widget(2, "save"));
  CHECK(scene.is_dragging());
  (void)scene.process_input(input::KeyInputEvent{
      input::KeyCode::Escape, 1, 0xFF1B, input::KeyAction::Pressed, 0, 54});
  CHECK(!scene.is_dragging());
  CHECK(scene.effective_cursor() == input::CursorShape::Default);

  std::cout << "   [PASS] Click-vs-Drag, Move/Resize, ResizeSE cursor, Wayland capture & Escape\n";
}

void test_held_and_repeated_keys() {
  std::cout << "2b) Held keys: repeated while down, let go when the keyboard goes...\n";
  using namespace std::chrono_literals;
  using input::KeyAction;
  using input::KeyCode;
  input::TableKeymap keymap;
  input::KeyRepeat repeat;
  const auto t0 = input::KeyRepeat::Clock::now();
  std::vector<input::InputEvent> out;
  auto key = [&](KeyCode kc, KeyAction act) {
    const auto tr = keymap.process_key(kc, 0, act);
    return input::KeyInputEvent{.key = kc, .action = act, .modifiers = tr.modifiers};
  };

  repeat.note(key(KeyCode::A, KeyAction::Pressed), t0);
  repeat.tick(t0 + 500ms, keymap, out);
  CHECK(out.empty());
  repeat.tick(t0 + 600ms, keymap, out);
  CHECK(out.size() == 2); // the key and the text it types
  CHECK(std::get<input::KeyInputEvent>(out[0]).action == KeyAction::Repeat);
  CHECK(std::get<input::TextInputEvent>(out[1]).utf8 == "a");
  repeat.tick(t0 + 620ms, keymap, out);
  CHECK(out.size() == 2);
  repeat.tick(t0 + 640ms, keymap, out);
  CHECK(out.size() == 4);
  repeat.tick(t0 + 5s, keymap, out); // the shell stood still: no burst
  repeat.tick(t0 + 5s, keymap, out);
  CHECK(out.size() <= 8);
  // Shift goes down meanwhile: the letter goes on, now a capital one.
  repeat.note(key(KeyCode::LeftShift, KeyAction::Pressed), t0 + 6s);
  out.clear();
  repeat.tick(t0 + 6s, keymap, out);
  CHECK(out.size() == 2 && std::get<input::TextInputEvent>(out[1]).utf8 == "A");
  // Another key takes over; letting go of the first changes nothing.
  repeat.note(key(KeyCode::Down, KeyAction::Pressed), t0 + 7s);
  repeat.note(key(KeyCode::A, KeyAction::Released), t0 + 7s);
  out.clear();
  repeat.tick(t0 + 8s, keymap, out);
  CHECK(out.size() == 1 && std::get<input::KeyInputEvent>(out[0]).key == KeyCode::Down);
  repeat.note(key(KeyCode::Down, KeyAction::Released), t0 + 8s);
  out.clear();
  repeat.tick(t0 + 9s, keymap, out);
  CHECK(out.empty());

  input::HeldKeys held;
  held.note(key(KeyCode::LeftControl, KeyAction::Pressed));
  held.note(key(KeyCode::Up, KeyAction::Pressed));
  held.note(key(KeyCode::B, KeyAction::Pressed));
  held.note(key(KeyCode::B, KeyAction::Released));
  const auto ups = held.release_all(&keymap);
  CHECK(ups.size() == 2 && (keymap.modifiers() & ~input::ModNumLock) == 0);
  for (const auto &e : ups) {
    const auto &k = std::get<input::KeyInputEvent>(e);
    CHECK(k.action == KeyAction::Released && (k.modifiers & ~input::ModNumLock) == 0);
  }
  CHECK(held.release_all(&keymap).empty());
  std::cout << "   [PASS] repeat with delay, releases for every held key\n";
}

void test_keymap_service() {
  std::cout << "3) System keymap service (one layout state for every app)...\n";
  using input::KeyAction;
  using input::KeyCode;
  // HID <-> evdev table round trip.
  CHECK(input::keycode_to_evdev(KeyCode::A) == 30);
  CHECK(input::keycode_to_evdev(KeyCode::Escape) == 1);
  CHECK(input::evdev_key_to_keycode(input::keycode_to_evdev(KeyCode::Down)) == KeyCode::Down);

  // Built-in table service (any OS): state lives in the service.
  input::TableKeymap basic;
  CHECK((basic.process_key(KeyCode::LeftShift, 0, KeyAction::Pressed).modifiers & ~input::ModNumLock) ==
        input::ModShift);
  CHECK(basic.process_key(KeyCode::A, 0, KeyAction::Pressed).utf8 == "A");
  basic.release_all_keys();
  CHECK((basic.modifiers() & ~input::ModNumLock) == 0);
  CHECK(basic.process_key(KeyCode::A, 0, KeyAction::Pressed).utf8 == "a");

  // Several layouts: the switch, shortcuts by the Latin letter, live changes.
  input::TableKeymap two({"us,ua", "super_space"});
  CHECK(input::all_layouts().size() > 40 && two.layouts().size() == 2 && two.layouts()[1].label == "UA");
  (void)two.process_key(KeyCode::LeftSuper, 0, KeyAction::Pressed);
  const auto space = two.process_key(KeyCode::Space, 0, KeyAction::Pressed);
  CHECK(space.consumed && space.layout_group == 1 && space.utf8.empty());
  (void)two.process_key(KeyCode::Space, 0, KeyAction::Released);
  (void)two.process_key(KeyCode::LeftSuper, 0, KeyAction::Released);
  CHECK(two.process_key(KeyCode::Q, 0, KeyAction::Pressed).utf8 == "\xD0\xB9"); // й
  (void)two.process_key(KeyCode::LeftControl, 0, KeyAction::Pressed);
  const auto copy = two.process_key(KeyCode::C, 0, KeyAction::Pressed);
  CHECK(copy.utf8.empty() && copy.keysym == 'c' && copy.raw_modifiers.depressed == 1U << 2);
  two.release_all_keys();
  two.configure({"de,ua", "none"}); // Ukrainian stays in front
  CHECK(two.layout_group() == 1);
  two.choose_layout(0);
  CHECK(two.process_key(KeyCode::Y, 0, KeyAction::Pressed).utf8 == "z");
  CHECK(two.process_key(KeyCode::Up, 0, KeyAction::Pressed).keysym == 0xFF52);

  CHECK(input::TableKeymap({"ua,us", "none"}).layout_group() == 0);

  // Every layout types what X's own library says, alone and with Shift.
  std::size_t compared = 0;
  for (const auto &l : input::all_layouts()) {
    const auto colon = l.id.find(':');
    const auto reference = input::create_xkb_keymap_service(
        {l.id.substr(0, colon), colon == std::string::npos ? "" : l.id.substr(colon + 1), ""});
    if (!reference) break;
    input::TableKeymap ours({l.id, "none"});
    for (int shift = 0; shift < 2; ++shift) {
      if (shift != 0) {
        (void)ours.process_key(KeyCode::LeftShift, 42, KeyAction::Pressed);
        (void)reference->process_key(KeyCode::LeftShift, 42, KeyAction::Pressed);
      }
      for (auto k = static_cast<std::uint16_t>(KeyCode::A); k <= static_cast<std::uint16_t>(KeyCode::Slash); ++k) {
        const auto key = static_cast<KeyCode>(k);
        if ((key >= KeyCode::Enter && key <= KeyCode::Tab) || k == 0x32) continue;
        const auto want = reference->process_key(key, 0, KeyAction::Pressed).utf8;
        const auto have = ours.process_key(key, 0, KeyAction::Pressed);
        ours.choose_layout(0);
        ours.configure({"us", "none"}); // no dead key left over
        ours.configure({l.id, "none"});
        if (want != have.utf8) std::cerr << l.id << " key " << k << " shift " << shift << ": '" << want << "', ours '" << have.utf8 << "'\n";
        CHECK(want == have.utf8);
        ++compared;
      }
    }
  }
  std::cout << "   " << compared << " keys compared with xkbcommon\n";

  const auto xkb = input::create_xkb_keymap_service({"us,ua", "", "grp:alt_shift_toggle"});
  if (!xkb) {
    std::cout << "   [SKIP] xkbcommon not available\n";
    return;
  }
  CHECK(xkb->layout_names().size() == 2);
  CHECK(xkb->keymap_text().find("xkb_keymap") != std::string::npos);
  auto tap = [&](KeyCode kc, std::uint32_t ev) {
    auto t = xkb->process_key(kc, ev, KeyAction::Pressed);
    (void)xkb->process_key(kc, ev, KeyAction::Released);
    return t;
  };
  CHECK(tap(KeyCode::Q, 16).utf8 == "q");
  CHECK(tap(KeyCode::Q, 0).utf8 == "q"); // no scancode: HID -> evdev
  // Ctrl+C is a shortcut, not text.
  (void)xkb->process_key(KeyCode::LeftControl, 29, KeyAction::Pressed);
  const auto ctrl_c = xkb->process_key(KeyCode::C, 46, KeyAction::Pressed);
  CHECK(ctrl_c.utf8.empty() && (ctrl_c.modifiers & input::ModControl) != 0);
  (void)xkb->process_key(KeyCode::C, 46, KeyAction::Released);
  (void)xkb->process_key(KeyCode::LeftControl, 29, KeyAction::Released);
  // Alt+Shift: second layout for everyone.
  (void)xkb->process_key(KeyCode::LeftAlt, 56, KeyAction::Pressed);
  (void)xkb->process_key(KeyCode::LeftShift, 42, KeyAction::Pressed);
  (void)xkb->process_key(KeyCode::LeftShift, 42, KeyAction::Released);
  const auto alt_up = xkb->process_key(KeyCode::LeftAlt, 56, KeyAction::Released);
  CHECK(alt_up.layout_group == 1 && xkb->layout_group() == 1);
  CHECK(tap(KeyCode::Q, 16).utf8 == "\xD0\xB9"); // й
  // Caps Lock + a held Shift that never got released (window lost focus).
  (void)tap(KeyCode::CapsLock, 58);
  (void)xkb->process_key(KeyCode::LeftShift, 42, KeyAction::Pressed);
  CHECK((xkb->modifiers() & input::ModShift) != 0);
  xkb->release_all_keys();
  CHECK((xkb->modifiers() & input::ModShift) == 0);       // held keys forgotten
  CHECK((xkb->modifiers() & input::ModCapsLock) != 0);    // locks kept
  CHECK(xkb->layout_group() == 1);                         // layout kept
  CHECK(tap(KeyCode::Q, 16).utf8 == "\xD0\x99");           // Й (Caps)
  std::cout << "   [PASS] table + xkb service, shared group, Cyrillic, release_all\n";
}

} // namespace

int main() {
  test_input_queue_and_keymap();
  test_click_vs_drag_move_resize_and_wayland_grab();
  test_held_and_repeated_keys();
  test_keymap_service();
  std::cout << "All OS-agnostic input pipeline tests passed.\n";
  return 0;
}
