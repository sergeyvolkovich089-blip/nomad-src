#include <giraffa/backend/evdev_keymap.hxx>
#include <giraffa/backend/libinput_source.hxx>
#include <giraffa/input/input_source.hxx>

#include <cassert>
#include <iostream>
#include <vector>

using namespace giraffa;

int main() {
  // 1) Verify Linux evdev -> OS-agnostic giraffa::input::KeyCode mapping
  assert(backend::evdev_key_to_keycode(1) == input::KeyCode::Escape);
  assert(backend::evdev_key_to_keycode(2) == input::KeyCode::Digit1);
  assert(backend::evdev_key_to_keycode(20) == input::KeyCode::T);
  assert(backend::evdev_key_to_keycode(24) == input::KeyCode::O);
  assert(backend::evdev_key_to_keycode(28) == input::KeyCode::Enter);
  assert(backend::evdev_key_to_keycode(30) == input::KeyCode::A);
  assert(backend::evdev_key_to_keycode(57) == input::KeyCode::Space);
  assert(backend::evdev_key_to_keycode(103) == input::KeyCode::Up);
  assert(backend::evdev_key_to_keycode(105) == input::KeyCode::Left);
  assert(backend::evdev_key_to_keycode(106) == input::KeyCode::Right);
  assert(backend::evdev_key_to_keycode(108) == input::KeyCode::Down);
  assert(backend::evdev_key_to_keycode(125) == input::KeyCode::LeftSuper);
  assert(backend::evdev_key_to_keycode(9999) == input::KeyCode::Unknown);

  // 2) Verify evdev mouse buttons -> platform-neutral MouseButton
  assert(backend::evdev_button_to_mouse_button(0x110) ==
         static_cast<std::uint32_t>(input::MouseButton::Left));
  assert(backend::evdev_button_to_mouse_button(0x111) ==
         static_cast<std::uint32_t>(input::MouseButton::Right));
  assert(backend::evdev_button_to_mouse_button(0x112) ==
         static_cast<std::uint32_t>(input::MouseButton::Middle));
  assert(backend::evdev_button_to_mouse_button(0x113) ==
         static_cast<std::uint32_t>(input::MouseButton::Back));
  assert(backend::evdev_button_to_mouse_button(0x114) ==
         static_cast<std::uint32_t>(input::MouseButton::Forward));

  // 3) Verify LibinputSource safe lifecycle when not opened / no hardware seat
  backend::LibinputSource src(nullptr, 1280.0f, 720.0f);
  assert(!src.is_open());
  assert(src.fd() == -1);
  src.set_output_size(1920.0f, 1080.0f);

  std::vector<input::InputEvent> events;
  src.poll_events(events);
  assert(events.empty());

  input::InputQueue queue(1920.0f, 1080.0f);
  queue.ingest(src);
  assert(queue.drain().empty());

  // Idempotent close
  src.close();
  src.close();

  std::cout << "[OK] backend_input_test passed (native_libinput="
            << backend::LibinputSource::is_compiled_with_libinput() << ")\n";
  return 0;
}
