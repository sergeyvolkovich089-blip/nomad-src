#pragma once

#include <giraffa/input/events.hxx>

#include <chrono>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace giraffa::input {

/// Abstract OS-agnostic hardware/host input driver interface.
/// Concrete implementations wrap host Wayland seats, Linux libinput, or custom
/// kernel IRQ ring buffers without leaking any OS headers into the compositor.
class IInputSource {
public:
  virtual ~IInputSource() = default;

  /// Drains all currently pending raw input events into `out_events`.
  virtual void poll_events(std::vector<InputEvent> &out_events) = 0;
};

/// Result of one physical key going through the keymap service.
struct KeyTranslation {
  std::uint32_t keysym = 0;
  /// Text the key types (press only; empty for modifiers / shortcuts).
  std::string utf8;
  /// ModifierBit mask after this key.
  std::uint32_t modifiers = 0;
  /// Active layout (0 = first) after this key.
  std::uint32_t layout_group = 0;
  KeymapModifiers raw_modifiers;
};

/// The system's single keyboard layout state (one per seat). Every key from
/// every input source goes through it, so layouts, held modifiers and the
/// active layout group are the same for native Giraffa apps (which get
/// TextInputEvent from the shell) and Wayland apps (which get the same XKB
/// keymap plus modifiers / group from here).
///
/// Implementations: BasicKeymap (built-in US table, any OS) and xkbcommon on
/// Linux (create_xkb_keymap_service). The second OS can port xkbcommon (plain
/// C; only needs XKB data, which can be compiled in) or use table layouts.
/// Thread-safe.
class IKeymapService {
public:
  virtual ~IKeymapService() = default;

  /// Feeds one physical key. `native_code` is the platform scancode (Linux:
  /// evdev) or 0, in which case `key` (HID) is used. Updates the shared state.
  virtual KeyTranslation process_key(KeyCode key, std::uint32_t native_code,
                                     KeyAction action) = 0;

  /// Forgets held keys (e.g. the window lost the host keyboard): modifiers are
  /// released; locks (Caps Lock) and the layout group stay.
  virtual void release_all_keys() = 0;

  [[nodiscard]] virtual std::uint32_t modifiers() const = 0;
  [[nodiscard]] virtual std::uint32_t layout_group() const = 0;
  /// Held modifiers in the numbering of keymap_text().
  [[nodiscard]] virtual KeymapModifiers raw_modifiers() const { return {}; }
  /// Human-readable layout names in group order (for a layout indicator).
  [[nodiscard]] virtual std::vector<std::string> layout_names() const = 0;
  /// XKB v1 keymap text for clients that translate keys themselves (Wayland
  /// apps); empty if this keymap cannot be described as XKB.
  [[nodiscard]] virtual std::string keymap_text() const { return {}; }
};

/// Back-compat name.
using IKeymap = IKeymapService;

/// Pure C++ built-in US-QWERTY keymap (zero OS dependencies).
class BasicKeymap final : public IKeymapService {
public:
  /// Stateless translation with an explicit modifier mask (tests, tools).
  KeyTranslation translate(KeyCode key, KeyAction action,
                           std::uint32_t &in_out_modifiers);

  KeyTranslation process_key(KeyCode key, std::uint32_t native_code,
                             KeyAction action) override;
  void release_all_keys() override;
  [[nodiscard]] std::uint32_t modifiers() const override;
  [[nodiscard]] std::uint32_t layout_group() const override { return 0; }
  [[nodiscard]] std::vector<std::string> layout_names() const override {
    return {"English (US)"};
  }

private:
  mutable std::mutex m_Mutex;
  std::uint32_t m_Modifiers = 0;
  std::uint8_t m_HeldModKeys = 0;
};

/// XKB layout names (RMLVO). Empty fields take libxkbcommon defaults.
struct XkbNames {
  std::string layout;  // "us,ua"
  std::string variant;
  std::string options; // "grp:alt_shift_toggle"
};

/// xkbcommon-backed keymap service; nullptr where xkbcommon is not available
/// or the names do not compile.
[[nodiscard]] std::shared_ptr<IKeymapService> create_xkb_keymap_service(const XkbNames &names);

/// Shift, Ctrl, Alt, Super and the locks: they change what other keys mean.
[[nodiscard]] bool is_modifier_key(KeyCode key) noexcept;

/// Keys held down on one keyboard. When the keyboard goes away (the window of a
/// nested session loses it, the device is unplugged) nobody will report their
/// releases, so the source sends them itself.
class HeldKeys {
public:
  void note(const KeyInputEvent &ev);
  /// The releases still owed, last pressed first, with no modifiers but locks.
  [[nodiscard]] std::vector<InputEvent> release_all(IKeymapService *keymap);

private:
  std::vector<KeyInputEvent> m_Held;
};

/// Repeats a key while it is held: KeyAction::Repeat plus the text it types.
/// Input devices and Wayland hosts only report the press and the release.
class KeyRepeat {
public:
  using Clock = std::chrono::steady_clock;
  static constexpr std::chrono::milliseconds kDelay{600};
  static constexpr std::chrono::milliseconds kInterval{40}; // 25 a second

  /// Takes every event on its way to the shell.
  void note(const InputEvent &ev, Clock::time_point now);
  /// Appends what is due by `now`, one repeat at most (no bursts after a stall).
  void tick(Clock::time_point now, IKeymapService &keymap, std::vector<InputEvent> &out);

private:
  std::optional<KeyInputEvent> m_Key;
  Clock::time_point m_Due{};
};

/// Thread-safe input queue with high-frequency pointer-move and scroll coalescing
/// plus software pointer coordinate clamping for relative mouse drivers.
class InputQueue {
public:
  InputQueue(float screen_width = 1920.0f, float screen_height = 1080.0f) noexcept
      : m_ScreenWidth(screen_width), m_ScreenHeight(screen_height) {}

  void set_screen_bounds(float width, float height) noexcept;

  /// Pushes an event (safe to call from an input/IRQ thread).
  /// Relative PointerDeltaEvents are accumulated into clamped absolute PointerMoveEvents.
  /// Consecutive PointerMoveEvents and PointerScrollEvents are coalesced automatically.
  void push(InputEvent event);

  /// Pulls all events from `source` into this queue with coalescing.
  void ingest(IInputSource &source);

  /// Drains coalesced events in order for the compositor frame loop.
  std::vector<InputEvent> drain();

  [[nodiscard]] float pointer_x() const noexcept;
  [[nodiscard]] float pointer_y() const noexcept;
  [[nodiscard]] std::uint32_t modifiers() const noexcept;

private:
  mutable std::mutex m_Mutex;
  std::deque<InputEvent> m_Queue;
  float m_ScreenWidth = 1920.0f;
  float m_ScreenHeight = 1080.0f;
  float m_PointerX = 0.0f;
  float m_PointerY = 0.0f;
  std::uint32_t m_Modifiers = 0;
};

} // namespace giraffa::input
