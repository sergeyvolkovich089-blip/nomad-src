#include <giraffa/input/input_source.hxx>

#include <algorithm>

namespace giraffa::input {

// ============================================================================
// BasicKeymap (pure C++ US-QWERTY fallback, zero OS dependencies)
// ============================================================================

KeyTranslation BasicKeymap::translate(KeyCode key, KeyAction action,
                                      std::uint32_t &mods) {
  const bool pressed = (action != KeyAction::Released);

  auto set_mod = [&](std::uint32_t bit) {
    if (pressed) {
      mods |= bit;
    } else {
      mods &= ~bit;
    }
  };

  switch (key) {
  case KeyCode::LeftShift:
  case KeyCode::RightShift:
    set_mod(ModShift);
    return {};
  case KeyCode::LeftControl:
  case KeyCode::RightControl:
    set_mod(ModControl);
    return {};
  case KeyCode::LeftAlt:
  case KeyCode::RightAlt:
    set_mod(ModAlt);
    return {};
  case KeyCode::LeftSuper:
  case KeyCode::RightSuper:
    set_mod(ModSuper);
    return {};
  case KeyCode::CapsLock:
    if (action == KeyAction::Pressed) {
      mods ^= ModCapsLock;
    }
    return {};
  default:
    break;
  }

  KeyTranslation out;
  const bool shift = (mods & ModShift) != 0;
  const bool caps = (mods & ModCapsLock) != 0;
  const bool upper = shift ^ caps;

  const auto code = static_cast<std::uint16_t>(key);
  if (code >= static_cast<std::uint16_t>(KeyCode::A) &&
      code <= static_cast<std::uint16_t>(KeyCode::Z)) {
    const char ch =
        static_cast<char>((upper ? 'A' : 'a') +
                          (code - static_cast<std::uint16_t>(KeyCode::A)));
    out.keysym = static_cast<std::uint32_t>(ch);
    if (pressed && (mods & (ModControl | ModAlt | ModSuper)) == 0) {
      out.utf8.push_back(ch);
    }
    return out;
  }

  static constexpr const char kDigitsLower[] = "1234567890";
  static constexpr const char kDigitsUpper[] = "!@#$%^&*()";
  if (code >= static_cast<std::uint16_t>(KeyCode::Digit1) &&
      code <= static_cast<std::uint16_t>(KeyCode::Digit0)) {
    const std::size_t idx =
        static_cast<std::size_t>(code - static_cast<std::uint16_t>(KeyCode::Digit1));
    const char ch = shift ? kDigitsUpper[idx] : kDigitsLower[idx];
    out.keysym = static_cast<std::uint32_t>(ch);
    if (pressed && (mods & (ModControl | ModAlt | ModSuper)) == 0) {
      out.utf8.push_back(ch);
    }
    return out;
  }

  auto emit_char = [&](char lo, char hi) -> KeyTranslation {
    const char ch = shift ? hi : lo;
    out.keysym = static_cast<std::uint32_t>(ch);
    if (pressed && (mods & (ModControl | ModAlt | ModSuper)) == 0) {
      out.utf8.push_back(ch);
    }
    return out;
  };

  switch (key) {
  case KeyCode::Space:
    return emit_char(' ', ' ');
  case KeyCode::Minus:
    return emit_char('-', '_');
  case KeyCode::Equal:
    return emit_char('=', '+');
  case KeyCode::LeftBracket:
    return emit_char('[', '{');
  case KeyCode::RightBracket:
    return emit_char(']', '}');
  case KeyCode::Backslash:
    return emit_char('\\', '|');
  case KeyCode::Semicolon:
    return emit_char(';', ':');
  case KeyCode::Apostrophe:
    return emit_char('\'', '"');
  case KeyCode::Grave:
    return emit_char('`', '~');
  case KeyCode::Comma:
    return emit_char(',', '<');
  case KeyCode::Period:
    return emit_char('.', '>');
  case KeyCode::Slash:
    return emit_char('/', '?');
  case KeyCode::Enter:
    out.keysym = 0xFF0DU;
    return out;
  case KeyCode::Escape:
    out.keysym = 0xFF1BU;
    return out;
  case KeyCode::Backspace:
    out.keysym = 0xFF08U;
    return out;
  case KeyCode::Tab:
    out.keysym = 0xFF09U;
    return out;
  case KeyCode::Insert:
    out.keysym = 0xFF63U;
    return out;
  case KeyCode::Delete:
    out.keysym = 0xFFFFU;
    return out;
  case KeyCode::Home:
    out.keysym = 0xFF50U;
    return out;
  case KeyCode::Left:
    out.keysym = 0xFF51U;
    return out;
  case KeyCode::Up:
    out.keysym = 0xFF52U;
    return out;
  case KeyCode::Right:
    out.keysym = 0xFF53U;
    return out;
  case KeyCode::Down:
    out.keysym = 0xFF54U;
    return out;
  case KeyCode::PageUp:
    out.keysym = 0xFF55U;
    return out;
  case KeyCode::PageDown:
    out.keysym = 0xFF56U;
    return out;
  case KeyCode::End:
    out.keysym = 0xFF57U;
    return out;
  case KeyCode::F1:
  case KeyCode::F2:
  case KeyCode::F3:
  case KeyCode::F4:
  case KeyCode::F5:
  case KeyCode::F6:
  case KeyCode::F7:
  case KeyCode::F8:
  case KeyCode::F9:
  case KeyCode::F10:
  case KeyCode::F11:
  case KeyCode::F12:
    out.keysym =
        0xFFBEU + static_cast<std::uint32_t>(code - static_cast<std::uint16_t>(KeyCode::F1));
    return out;
  default:
    out.keysym = static_cast<std::uint32_t>(key);
    return out;
  }
}

// ============================================================================
// InputQueue (coalescing + relative pointer clamping)
// ============================================================================

KeyTranslation BasicKeymap::process_key(KeyCode key, std::uint32_t /*native_code*/,
                                        KeyAction action) {
  std::lock_guard lock(m_Mutex);
  const bool pressed = (action != KeyAction::Released);
  auto update_lr = [&](std::uint8_t key_bit, std::uint8_t pair_mask,
                       std::uint32_t mod_bit) {
    if (pressed) {
      m_HeldModKeys |= key_bit;
    } else {
      m_HeldModKeys &= static_cast<std::uint8_t>(~key_bit);
    }
    if ((m_HeldModKeys & pair_mask) != 0) {
      m_Modifiers |= mod_bit;
    } else {
      m_Modifiers &= ~mod_bit;
    }
  };
  switch (key) {
  case KeyCode::LeftShift:
    update_lr(1U << 0, (1U << 0) | (1U << 1), ModShift);
    return KeyTranslation{0, {}, m_Modifiers, 0};
  case KeyCode::RightShift:
    update_lr(1U << 1, (1U << 0) | (1U << 1), ModShift);
    return KeyTranslation{0, {}, m_Modifiers, 0};
  case KeyCode::LeftControl:
    update_lr(1U << 2, (1U << 2) | (1U << 3), ModControl);
    return KeyTranslation{0, {}, m_Modifiers, 0};
  case KeyCode::RightControl:
    update_lr(1U << 3, (1U << 2) | (1U << 3), ModControl);
    return KeyTranslation{0, {}, m_Modifiers, 0};
  case KeyCode::LeftAlt:
    update_lr(1U << 4, (1U << 4) | (1U << 5), ModAlt);
    return KeyTranslation{0, {}, m_Modifiers, 0};
  case KeyCode::RightAlt:
    update_lr(1U << 5, (1U << 4) | (1U << 5), ModAlt);
    return KeyTranslation{0, {}, m_Modifiers, 0};
  case KeyCode::LeftSuper:
    update_lr(1U << 6, (1U << 6) | (1U << 7), ModSuper);
    return KeyTranslation{0, {}, m_Modifiers, 0};
  case KeyCode::RightSuper:
    update_lr(1U << 7, (1U << 6) | (1U << 7), ModSuper);
    return KeyTranslation{0, {}, m_Modifiers, 0};
  default:
    break;
  }
  KeyTranslation out = translate(key, action, m_Modifiers);
  out.modifiers = m_Modifiers;
  return out;
}

void BasicKeymap::release_all_keys() {
  std::lock_guard lock(m_Mutex);
  m_HeldModKeys = 0;
  m_Modifiers &= (ModCapsLock | ModNumLock);
}

std::uint32_t BasicKeymap::modifiers() const {
  std::lock_guard lock(m_Mutex);
  return m_Modifiers;
}

#if !defined(GIRAFFA_HAS_XKBCOMMON)
std::shared_ptr<IKeymapService> create_xkb_keymap_service(const XkbNames &) {
  return nullptr;
}
#endif

bool is_modifier_key(KeyCode key) noexcept {
  switch (key) {
  case KeyCode::LeftShift: case KeyCode::RightShift:
  case KeyCode::LeftControl: case KeyCode::RightControl:
  case KeyCode::LeftAlt: case KeyCode::RightAlt:
  case KeyCode::LeftSuper: case KeyCode::RightSuper:
  case KeyCode::CapsLock:
    return true;
  default:
    return false;
  }
}

namespace {
bool same_key(const KeyInputEvent &a, const KeyInputEvent &b) noexcept {
  return a.key == b.key && a.scancode == b.scancode;
}
} // namespace

void HeldKeys::note(const KeyInputEvent &ev) {
  if (ev.action == KeyAction::Repeat) {
    return;
  }
  std::erase_if(m_Held, [&](const auto &h) { return same_key(h, ev); });
  if (ev.action == KeyAction::Pressed) {
    m_Held.push_back(ev);
  }
}

std::vector<InputEvent> HeldKeys::release_all(IKeymapService *keymap) {
  if (keymap != nullptr) {
    keymap->release_all_keys();
  }
  std::vector<InputEvent> out;
  for (auto it = m_Held.rbegin(); it != m_Held.rend(); ++it) {
    KeyInputEvent up = *it;
    up.action = KeyAction::Released;
    up.modifiers = keymap != nullptr ? keymap->modifiers()
                                     : up.modifiers & (ModCapsLock | ModNumLock);
    up.raw_modifiers = keymap != nullptr ? keymap->raw_modifiers() : KeymapModifiers{};
    out.emplace_back(up);
  }
  m_Held.clear();
  return out;
}

void KeyRepeat::note(const InputEvent &ev, Clock::time_point now) {
  const auto *key = std::get_if<KeyInputEvent>(&ev);
  if (key == nullptr || key->action == KeyAction::Repeat) {
    return;
  }
  if (key->action == KeyAction::Released) {
    if (m_Key && same_key(*m_Key, *key)) {
      m_Key.reset();
    }
  } else if (!is_modifier_key(key->key)) { // the last key pressed repeats
    m_Key = *key;
    m_Due = now + kDelay;
  }
}

void KeyRepeat::tick(Clock::time_point now, IKeymapService &keymap,
                     std::vector<InputEvent> &out) {
  if (!m_Key || now < m_Due) {
    return;
  }
  m_Due = std::max(m_Due + kInterval, now);
  const auto tr = keymap.process_key(m_Key->key, m_Key->scancode, KeyAction::Repeat);
  KeyInputEvent ev = *m_Key;
  ev.action = KeyAction::Repeat;
  ev.keysym = tr.keysym;
  ev.modifiers = tr.modifiers;
  ev.layout_group = tr.layout_group;
  ev.raw_modifiers = tr.raw_modifiers;
  ev.timestamp_ns = 0;
  out.emplace_back(ev);
  if (!tr.utf8.empty()) {
    out.emplace_back(TextInputEvent{tr.utf8, 0});
  }
}

void InputQueue::set_screen_bounds(float width, float height) noexcept {
  std::lock_guard lock(m_Mutex);
  m_ScreenWidth = std::max(1.0f, width);
  m_ScreenHeight = std::max(1.0f, height);
  m_PointerX = std::clamp(m_PointerX, 0.0f, m_ScreenWidth - 1.0f);
  m_PointerY = std::clamp(m_PointerY, 0.0f, m_ScreenHeight - 1.0f);
}

void InputQueue::push(InputEvent event) {
  std::lock_guard lock(m_Mutex);

  if (auto *delta = std::get_if<PointerDeltaEvent>(&event)) {
    m_PointerX = std::clamp(m_PointerX + delta->dx, 0.0f, m_ScreenWidth - 1.0f);
    m_PointerY = std::clamp(m_PointerY + delta->dy, 0.0f, m_ScreenHeight - 1.0f);
    m_Modifiers = delta->modifiers;
    event = PointerMoveEvent{m_PointerX, m_PointerY, delta->modifiers,
                             delta->timestamp_ns};
  }

  if (auto *move = std::get_if<PointerMoveEvent>(&event)) {
    move->x = std::clamp(move->x, 0.0f, m_ScreenWidth - 1.0f);
    move->y = std::clamp(move->y, 0.0f, m_ScreenHeight - 1.0f);
    m_PointerX = move->x;
    m_PointerY = move->y;
    m_Modifiers = move->modifiers;

    // Coalesce consecutive PointerMoveEvents (prevents 1000Hz mouse backlog)
    if (!m_Queue.empty() &&
        std::holds_alternative<PointerMoveEvent>(m_Queue.back())) {
      m_Queue.back() = *move;
      return;
    }
    m_Queue.push_back(*move);
    return;
  }

  if (auto *scroll = std::get_if<PointerScrollEvent>(&event)) {
    m_Modifiers = scroll->modifiers;
    if (!m_Queue.empty() &&
        std::holds_alternative<PointerScrollEvent>(m_Queue.back())) {
      auto &prev = std::get<PointerScrollEvent>(m_Queue.back());
      prev.delta_x += scroll->delta_x;
      prev.delta_y += scroll->delta_y;
      prev.x = scroll->x;
      prev.y = scroll->y;
      prev.modifiers = scroll->modifiers;
      prev.timestamp_ns = scroll->timestamp_ns;
      return;
    }
    m_Queue.push_back(*scroll);
    return;
  }

  if (auto *btn = std::get_if<PointerButtonEvent>(&event)) {
    m_PointerX = std::clamp(btn->x, 0.0f, m_ScreenWidth - 1.0f);
    m_PointerY = std::clamp(btn->y, 0.0f, m_ScreenHeight - 1.0f);
    btn->x = m_PointerX;
    btn->y = m_PointerY;
    m_Modifiers = btn->modifiers;
    m_Queue.push_back(*btn);
    return;
  }

  if (auto *key = std::get_if<KeyInputEvent>(&event)) {
    m_Modifiers = key->modifiers;
    m_Queue.push_back(*key);
    return;
  }

  m_Queue.push_back(std::move(event));
}

void InputQueue::ingest(IInputSource &source) {
  std::vector<InputEvent> batch;
  source.poll_events(batch);
  for (auto &ev : batch) {
    push(std::move(ev));
  }
}

std::vector<InputEvent> InputQueue::drain() {
  std::lock_guard lock(m_Mutex);
  std::vector<InputEvent> out;
  out.reserve(m_Queue.size());
  while (!m_Queue.empty()) {
    out.push_back(std::move(m_Queue.front()));
    m_Queue.pop_front();
  }
  return out;
}

float InputQueue::pointer_x() const noexcept {
  std::lock_guard lock(m_Mutex);
  return m_PointerX;
}

float InputQueue::pointer_y() const noexcept {
  std::lock_guard lock(m_Mutex);
  return m_PointerY;
}

std::uint32_t InputQueue::modifiers() const noexcept {
  std::lock_guard lock(m_Mutex);
  return m_Modifiers;
}

} // namespace giraffa::input
