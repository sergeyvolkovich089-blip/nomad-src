#pragma once

#include <giraffa/input/events.hxx>

#include <array>

#include <cstdint>

namespace giraffa::input {

/// OS-independent table (pure data): Linux evdev codes <-> HID KeyCode. Lives
/// in shared/input so every keymap implementation and backend can use it.
///
/// Translates Linux evdev keycodes (KEY_* from <linux/input-event-codes.h>,
/// used by both libinput and Wayland wl_keyboard) into OS-agnostic giraffa::KeyCode.
[[nodiscard]] constexpr KeyCode
evdev_key_to_keycode(std::uint32_t evdev_code) noexcept {
  switch (evdev_code) {
  case 1:   return KeyCode::Escape;
  case 2:   return KeyCode::Digit1;
  case 3:   return KeyCode::Digit2;
  case 4:   return KeyCode::Digit3;
  case 5:   return KeyCode::Digit4;
  case 6:   return KeyCode::Digit5;
  case 7:   return KeyCode::Digit6;
  case 8:   return KeyCode::Digit7;
  case 9:   return KeyCode::Digit8;
  case 10:  return KeyCode::Digit9;
  case 11:  return KeyCode::Digit0;
  case 12:  return KeyCode::Minus;
  case 13:  return KeyCode::Equal;
  case 14:  return KeyCode::Backspace;
  case 15:  return KeyCode::Tab;
  case 16:  return KeyCode::Q;
  case 17:  return KeyCode::W;
  case 18:  return KeyCode::E;
  case 19:  return KeyCode::R;
  case 20:  return KeyCode::T;
  case 21:  return KeyCode::Y;
  case 22:  return KeyCode::U;
  case 23:  return KeyCode::I;
  case 24:  return KeyCode::O;
  case 25:  return KeyCode::P;
  case 26:  return KeyCode::LeftBracket;
  case 27:  return KeyCode::RightBracket;
  case 28:  return KeyCode::Enter;
  case 29:  return KeyCode::LeftControl;
  case 30:  return KeyCode::A;
  case 31:  return KeyCode::S;
  case 32:  return KeyCode::D;
  case 33:  return KeyCode::F;
  case 34:  return KeyCode::G;
  case 35:  return KeyCode::H;
  case 36:  return KeyCode::J;
  case 37:  return KeyCode::K;
  case 38:  return KeyCode::L;
  case 39:  return KeyCode::Semicolon;
  case 40:  return KeyCode::Apostrophe;
  case 41:  return KeyCode::Grave;
  case 42:  return KeyCode::LeftShift;
  case 43:  return KeyCode::Backslash;
  case 44:  return KeyCode::Z;
  case 45:  return KeyCode::X;
  case 46:  return KeyCode::C;
  case 47:  return KeyCode::V;
  case 48:  return KeyCode::B;
  case 49:  return KeyCode::N;
  case 50:  return KeyCode::M;
  case 51:  return KeyCode::Comma;
  case 52:  return KeyCode::Period;
  case 53:  return KeyCode::Slash;
  case 54:  return KeyCode::RightShift;
  case 56:  return KeyCode::LeftAlt;
  case 57:  return KeyCode::Space;
  case 58:  return KeyCode::CapsLock;
  case 59:  return KeyCode::F1;
  case 60:  return KeyCode::F2;
  case 61:  return KeyCode::F3;
  case 62:  return KeyCode::F4;
  case 63:  return KeyCode::F5;
  case 64:  return KeyCode::F6;
  case 65:  return KeyCode::F7;
  case 66:  return KeyCode::F8;
  case 67:  return KeyCode::F9;
  case 68:  return KeyCode::F10;
  case 87:  return KeyCode::F11;
  case 88:  return KeyCode::F12;
  case 97:  return KeyCode::RightControl;
  case 100: return KeyCode::RightAlt;
  case 102: return KeyCode::Home;
  case 103: return KeyCode::Up;
  case 104: return KeyCode::PageUp;
  case 105: return KeyCode::Left;
  case 106: return KeyCode::Right;
  case 107: return KeyCode::End;
  case 108: return KeyCode::Down;
  case 109: return KeyCode::PageDown;
  case 110: return KeyCode::Insert;
  case 111: return KeyCode::Delete;
  case 125: return KeyCode::LeftSuper;
  case 126: return KeyCode::RightSuper;
  default:  return KeyCode::Unknown;
  }
}

/// Translates Linux evdev mouse button codes (BTN_LEFT=0x110, BTN_RIGHT=0x111, etc.)
/// into Giraffa platform-neutral MouseButton indices.
[[nodiscard]] constexpr std::uint32_t
evdev_button_to_mouse_button(std::uint32_t evdev_btn) noexcept {
  switch (evdev_btn) {
  case 0x110: return static_cast<std::uint32_t>(MouseButton::Left);
  case 0x111: return static_cast<std::uint32_t>(MouseButton::Right);
  case 0x112: return static_cast<std::uint32_t>(MouseButton::Middle);
  case 0x113: return static_cast<std::uint32_t>(MouseButton::Back);
  case 0x114: return static_cast<std::uint32_t>(MouseButton::Forward);
  default:    return evdev_btn;
  }
}

/// KeyCode -> Linux evdev code (reverse of evdev_key_to_keycode), for
/// keymaps that index by evdev (xkb: evdev + 8). 0 if the key has no code.
[[nodiscard]] inline std::uint32_t keycode_to_evdev(KeyCode kc) noexcept {
  static const auto table = [] {
    std::array<std::uint16_t, 256> t{};
    for (std::uint32_t code = 1; code < 256; ++code) {
      const auto k = static_cast<std::uint16_t>(evdev_key_to_keycode(code));
      if (k != 0 && k < t.size() && t[k] == 0) t[k] = static_cast<std::uint16_t>(code);
    }
    return t;
  }();
  const auto k = static_cast<std::uint16_t>(kc);
  return k < table.size() ? table[k] : 0;
}

} // namespace giraffa::input
