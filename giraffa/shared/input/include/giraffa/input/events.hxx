#pragma once

#include <cstdint>
#include <string>
#include <variant>

namespace giraffa::input {

/// Platform-neutral physical key codes modeled on USB HID Usage Page 0x07.
/// Backends (Linux evdev, Wayland, PS/2, USB HID on custom OS) map hardware
/// scancodes to KeyCode so the compositor and keymaps remain OS-agnostic.
enum class KeyCode : std::uint16_t {
  Unknown = 0,
  A = 0x04,
  B = 0x05,
  C = 0x06,
  D = 0x07,
  E = 0x08,
  F = 0x09,
  G = 0x0A,
  H = 0x0B,
  I = 0x0C,
  J = 0x0D,
  K = 0x0E,
  L = 0x0F,
  M = 0x10,
  N = 0x11,
  O = 0x12,
  P = 0x13,
  Q = 0x14,
  R = 0x15,
  S = 0x16,
  T = 0x17,
  U = 0x18,
  V = 0x19,
  W = 0x1A,
  X = 0x1B,
  Y = 0x1C,
  Z = 0x1D,
  Digit1 = 0x1E,
  Digit2 = 0x1F,
  Digit3 = 0x20,
  Digit4 = 0x21,
  Digit5 = 0x22,
  Digit6 = 0x23,
  Digit7 = 0x24,
  Digit8 = 0x25,
  Digit9 = 0x26,
  Digit0 = 0x27,
  Enter = 0x28,
  Escape = 0x29,
  Backspace = 0x2A,
  Tab = 0x2B,
  Space = 0x2C,
  Minus = 0x2D,
  Equal = 0x2E,
  LeftBracket = 0x2F,
  RightBracket = 0x30,
  Backslash = 0x31,
  Semicolon = 0x33,
  Apostrophe = 0x34,
  Grave = 0x35,
  Comma = 0x36,
  Period = 0x37,
  Slash = 0x38,
  CapsLock = 0x39,
  F1 = 0x3A,
  F2 = 0x3B,
  F3 = 0x3C,
  F4 = 0x3D,
  F5 = 0x3E,
  F6 = 0x3F,
  F7 = 0x40,
  F8 = 0x41,
  F9 = 0x42,
  F10 = 0x43,
  F11 = 0x44,
  F12 = 0x45,
  Insert = 0x49,
  Home = 0x4A,
  PageUp = 0x4B,
  Delete = 0x4C,
  End = 0x4D,
  PageDown = 0x4E,
  Right = 0x4F,
  Left = 0x50,
  Down = 0x51,
  Up = 0x52,
  LeftControl = 0xE0,
  LeftShift = 0xE1,
  LeftAlt = 0xE2,
  LeftSuper = 0xE3,
  RightControl = 0xE4,
  RightShift = 0xE5,
  RightAlt = 0xE6,
  RightSuper = 0xE7,
};

enum class KeyAction : std::uint8_t {
  Released = 0,
  Pressed = 1,
  Repeat = 2,
};

enum class MouseButton : std::uint32_t {
  Left = 0,
  Right = 1,
  Middle = 2,
  Back = 3,
  Forward = 4,
};

enum class ButtonAction : std::uint8_t {
  Released = 0,
  Pressed = 1,
};

/// Bitmask matching protocol::ModifierFlag.
enum ModifierBit : std::uint32_t {
  ModNone = 0,
  ModShift = 1U << 0U,
  ModControl = 1U << 1U,
  ModAlt = 1U << 2U,
  ModSuper = 1U << 3U,
  ModCapsLock = 1U << 4U,
  ModNumLock = 1U << 5U,
};

enum class CursorShape : std::uint8_t {
  Default = 0,
  Pointer,
  Text,
  Grab,
  Grabbing,
  Move,
  ResizeN,
  ResizeS,
  ResizeE,
  ResizeW,
  ResizeNE,
  ResizeNW,
  ResizeSE,
  ResizeSW,
  NotAllowed,
  Crosshair,
};

/// Resize edge bitmask for interactive window resize.
enum ResizeEdgeBit : std::uint8_t {
  EdgeNone = 0,
  EdgeTop = 1U << 0U,
  EdgeBottom = 1U << 1U,
  EdgeLeft = 1U << 2U,
  EdgeRight = 1U << 3U,
};

/// Absolute pointer position in compositor logical screen coordinates.
struct PointerMoveEvent {
  float x = 0.0f;
  float y = 0.0f;
  std::uint32_t modifiers = 0;
  std::uint64_t timestamp_ns = 0;
};

/// Relative pointer delta (e.g. raw PS/2, USB HID, or libinput relative
/// motion).
struct PointerDeltaEvent {
  float dx = 0.0f;
  float dy = 0.0f;
  std::uint32_t modifiers = 0;
  std::uint64_t timestamp_ns = 0;
};

struct PointerButtonEvent {
  std::uint32_t button = static_cast<std::uint32_t>(MouseButton::Left);
  ButtonAction action = ButtonAction::Pressed;
  float x = 0.0f;
  float y = 0.0f;
  std::uint32_t modifiers = 0;
  std::uint64_t timestamp_ns = 0;
};

struct PointerScrollEvent {
  float delta_x = 0.0f;
  float delta_y = 0.0f;
  float x = 0.0f;
  float y = 0.0f;
  std::uint32_t modifiers = 0;
  std::uint64_t timestamp_ns = 0;
};

struct PointerLeaveEvent {
  std::uint64_t timestamp_ns = 0;
};

/// Held modifiers in the numbering of the keymap itself. Apps that translate
/// keys on their own (Wayland) need all of them: `modifiers` has no AltGr.
struct KeymapModifiers {
  std::uint32_t depressed = 0;
  std::uint32_t latched = 0;
  std::uint32_t locked = 0;
  bool operator==(const KeymapModifiers &) const = default;
};

struct KeyInputEvent {
  KeyCode key = KeyCode::Unknown;
  std::uint32_t scancode = 0;
  std::uint32_t keysym = 0;
  KeyAction action = KeyAction::Pressed;
  std::uint32_t modifiers = 0;
  std::uint64_t timestamp_ns = 0;
  /// Active keyboard layout (group) after this key, from IKeymapService.
  std::uint32_t layout_group = 0;
  /// After this key; all zero when the source does not know them.
  KeymapModifiers raw_modifiers;
};

struct TextInputEvent {
  std::string utf8;
  std::uint64_t timestamp_ns = 0;
};

enum class GesturePhase : std::uint8_t {
  Begin = 0,
  Update = 1,
  End = 2,
  Cancelled = 3,
};

struct TouchpadSwipeEvent {
  GesturePhase phase = GesturePhase::Update;
  std::uint32_t fingers = 3;
  float dx = 0.0f;
  float dy = 0.0f;
  std::uint32_t modifiers = 0;
  std::uint64_t timestamp_ns = 0;
};

using InputEvent =
    std::variant<PointerMoveEvent, PointerDeltaEvent, PointerButtonEvent,
                 PointerScrollEvent, PointerLeaveEvent, KeyInputEvent,
                 TextInputEvent, TouchpadSwipeEvent>;

} // namespace giraffa::input
