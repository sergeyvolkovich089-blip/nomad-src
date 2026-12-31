// The desktop's keyboard over nomad/keymap.h.
#include <giraffa/input/input_source.hxx>

#include <nomad/keymap.h>

namespace giraffa::input {

namespace {

static_assert(ModShift == NK_MOD_SHIFT && ModControl == NK_MOD_CONTROL && ModAlt == NK_MOD_ALT &&
              ModSuper == NK_MOD_SUPER && ModCapsLock == NK_MOD_CAPS && ModNumLock == NK_MOD_NUM);

void put_utf8(std::string &out, std::uint32_t c) {
  if (c < 0x80) {
    out.push_back(static_cast<char>(c));
  } else if (c < 0x800) {
    out.push_back(static_cast<char>(0xC0 | c >> 6));
    out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
  } else {
    out.push_back(static_cast<char>(0xE0 | c >> 12));
    out.push_back(static_cast<char>(0x80 | (c >> 6 & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
  }
}

/// The X keysym of a key without a character.
std::uint32_t function_keysym(KeyCode key) {
  switch (key) {
  case KeyCode::Enter: return 0xFF0D;
  case KeyCode::Escape: return 0xFF1B;
  case KeyCode::Backspace: return 0xFF08;
  case KeyCode::Tab: return 0xFF09;
  case KeyCode::Insert: return 0xFF63;
  case KeyCode::Delete: return 0xFFFF;
  case KeyCode::Home: return 0xFF50;
  case KeyCode::Left: return 0xFF51;
  case KeyCode::Up: return 0xFF52;
  case KeyCode::Right: return 0xFF53;
  case KeyCode::Down: return 0xFF54;
  case KeyCode::PageUp: return 0xFF55;
  case KeyCode::PageDown: return 0xFF56;
  case KeyCode::End: return 0xFF57;
  default: break;
  }
  if (key >= KeyCode::F1 && key <= KeyCode::F12) {
    return 0xFFBE + static_cast<std::uint32_t>(key) - static_cast<std::uint32_t>(KeyCode::F1);
  }
  return static_cast<std::uint32_t>(key);
}

LayoutInfo described(const nk_layout *l) {
  return {nk_layout_id(l), nk_layout_name(l), nk_layout_label(l)};
}

} // namespace

std::vector<LayoutInfo> all_layouts() {
  std::vector<LayoutInfo> out;
  for (std::size_t i = 0; i < nk_layout_count(); ++i) out.push_back(described(nk_layout_at(i)));
  return out;
}

struct TableKeymap::State {
  nk_keyboard keys{};
  std::string xkb_text;

  [[nodiscard]] std::uint32_t modifiers() const { return nk_modifiers(&keys) & ~std::uint32_t{NK_MOD_ALTGR}; }

  /// X's real modifiers, as every xkeyboard-config keymap numbers them.
  [[nodiscard]] KeymapModifiers raw() const {
    const std::uint32_t m = nk_modifiers(&keys);
    const auto bit = [m](std::uint32_t mod, unsigned to) { return (m & mod) != 0 ? 1U << to : 0U; };
    return {.depressed = bit(NK_MOD_SHIFT, 0) | bit(NK_MOD_CONTROL, 2) | bit(NK_MOD_ALT, 3) | bit(NK_MOD_SUPER, 6) |
                         bit(NK_MOD_ALTGR, 7),
            .latched = 0,
            .locked = bit(NK_MOD_CAPS, 1) | bit(NK_MOD_NUM, 4)};
  }
};

TableKeymap::TableKeymap(const KeyboardSetup &setup) : m_State(std::make_unique<State>()) {
  nk_keyboard_init(&m_State->keys);
  configure(setup);
  nk_choose(&m_State->keys, 0); // not the layout it was made with
}

TableKeymap::~TableKeymap() = default;

void TableKeymap::configure(const KeyboardSetup &setup) {
  std::lock_guard lock(m_Mutex);
  nk_keyboard_setup(&m_State->keys, setup.layouts.c_str(), nk_switch_named(setup.switch_by.c_str()));
  XkbNames names;
  for (unsigned i = 0; i < m_State->keys.count; ++i) {
    const nk_layout *l = m_State->keys.layouts[i];
    names.layout += (i != 0 ? "," : "") + std::string(nk_layout_xkb(l));
    names.variant += (i != 0 ? "," : "") + std::string(nk_layout_xkb_variant(l));
  }
  const auto xkb = create_xkb_keymap_service(names);
  m_State->xkb_text = xkb ? xkb->keymap_text() : std::string();
}

KeyTranslation TableKeymap::process_key(KeyCode key, std::uint32_t /*native_code*/, KeyAction action) {
  std::lock_guard lock(m_Mutex);
  auto &k = m_State->keys;
  const nk_typed t = nk_feed(&k, static_cast<std::uint32_t>(key),
                             action == KeyAction::Released ? 0 : action == KeyAction::Repeat ? 2 : 1);
  KeyTranslation out;
  for (unsigned i = 0; i < t.length; ++i) put_utf8(out.utf8, t.text[i]);
  const std::uint32_t c = t.length != 0 ? t.text[t.length - 1] : t.symbol;
  if (!is_modifier_key(key)) {
    out.keysym = c == 0 ? function_keysym(key) : c < 0x100 ? c : 0x01000000U | c;
  }
  out.modifiers = m_State->modifiers();
  out.layout_group = k.active;
  out.raw_modifiers = m_State->raw();
  out.consumed = t.consumed;
  return out;
}

void TableKeymap::release_all_keys() {
  std::lock_guard lock(m_Mutex);
  nk_keyboard_release(&m_State->keys);
}

std::uint32_t TableKeymap::modifiers() const {
  std::lock_guard lock(m_Mutex);
  return m_State->modifiers();
}

std::uint32_t TableKeymap::layout_group() const {
  std::lock_guard lock(m_Mutex);
  return m_State->keys.active;
}

KeymapModifiers TableKeymap::raw_modifiers() const {
  std::lock_guard lock(m_Mutex);
  return m_State->raw();
}

std::vector<LayoutInfo> TableKeymap::layouts() const {
  std::lock_guard lock(m_Mutex);
  std::vector<LayoutInfo> out;
  for (unsigned i = 0; i < m_State->keys.count; ++i) out.push_back(described(m_State->keys.layouts[i]));
  return out;
}

std::vector<std::string> TableKeymap::layout_names() const {
  std::vector<std::string> out;
  for (auto &l : layouts()) out.push_back(std::move(l.name));
  return out;
}

std::string TableKeymap::keymap_text() const {
  std::lock_guard lock(m_Mutex);
  return m_State->xkb_text;
}

void TableKeymap::choose_layout(std::uint32_t index) {
  std::lock_guard lock(m_Mutex);
  nk_choose(&m_State->keys, index);
}

} // namespace giraffa::input
