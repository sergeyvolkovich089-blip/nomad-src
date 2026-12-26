// IKeymapService on libxkbcommon (Linux). One xkb_state for the whole seat:
// layouts, held modifiers, locks and the active group are shared by every app.
#include <giraffa/input/evdev_keymap.hxx>
#include <giraffa/input/input_source.hxx>

#include <xkbcommon/xkbcommon.h>

#include <algorithm>
#include <cstdlib>
#include <mutex>

namespace giraffa::input {
namespace {

class XkbKeymapService final : public IKeymapService {
public:
  ~XkbKeymapService() override {
    if (m_State != nullptr) xkb_state_unref(m_State);
    if (m_Keymap != nullptr) xkb_keymap_unref(m_Keymap);
    if (m_Ctx != nullptr) xkb_context_unref(m_Ctx);
  }

  bool init(const XkbNames &n) {
    m_Ctx = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
    if (m_Ctx == nullptr) return false;
    xkb_rule_names names{};
    names.layout = n.layout.empty() ? nullptr : n.layout.c_str();
    names.variant = n.variant.empty() ? nullptr : n.variant.c_str();
    names.options = n.options.empty() ? nullptr : n.options.c_str();
    m_Keymap = xkb_keymap_new_from_names(m_Ctx, &names, XKB_KEYMAP_COMPILE_NO_FLAGS);
    if (m_Keymap == nullptr) return false;
    m_State = xkb_state_new(m_Keymap);
    if (char *text = xkb_keymap_get_as_string(m_Keymap, XKB_KEYMAP_FORMAT_TEXT_V1)) {
      m_Text = text;
      std::free(text);
    }
    return m_State != nullptr;
  }

  KeyTranslation process_key(KeyCode key, std::uint32_t native_code,
                             KeyAction action) override {
    std::lock_guard lock(m_Mutex);
    KeyTranslation out;
    const std::uint32_t evdev = native_code != 0 ? native_code : keycode_to_evdev(key);
    if (evdev != 0) {
      const xkb_keycode_t code = evdev + 8;
      // Translate with the state before the key changes it (xkb convention).
      const std::uint32_t mods_before = modifiers_locked();
      out.keysym = xkb_state_key_get_one_sym(m_State, code);
      if (action != KeyAction::Released &&
          (mods_before & (ModControl | ModAlt | ModSuper)) == 0) {
        char buf[64]{};
        const int n = xkb_state_key_get_utf8(m_State, code, buf, sizeof(buf));
        // No control characters (Ctrl+C etc. are shortcuts, not text).
        if (n > 0 && static_cast<unsigned char>(buf[0]) >= 0x20U && buf[0] != 0x7F) {
          const std::size_t len =
              std::min(static_cast<std::size_t>(n), sizeof(buf) - 1);
          out.utf8.assign(buf, len);
        }
      }
      if (action != KeyAction::Repeat) {
        (void)xkb_state_update_key(m_State, code,
                                   action == KeyAction::Pressed ? XKB_KEY_DOWN : XKB_KEY_UP);
      }
    }
    out.modifiers = modifiers_locked();
    out.layout_group = xkb_state_serialize_layout(m_State, XKB_STATE_LAYOUT_EFFECTIVE);
    out.raw_modifiers = raw_locked();
    return out;
  }

  void release_all_keys() override {
    std::lock_guard lock(m_Mutex);
    const auto locked = xkb_state_serialize_mods(m_State, XKB_STATE_MODS_LOCKED);
    const auto group = xkb_state_serialize_layout(m_State, XKB_STATE_LAYOUT_EFFECTIVE);
    xkb_state_unref(m_State);
    m_State = xkb_state_new(m_Keymap);
    (void)xkb_state_update_mask(m_State, 0, 0, locked, 0, 0, group);
  }

  std::uint32_t modifiers() const override {
    std::lock_guard lock(m_Mutex);
    return modifiers_locked();
  }

  std::uint32_t layout_group() const override {
    std::lock_guard lock(m_Mutex);
    return xkb_state_serialize_layout(m_State, XKB_STATE_LAYOUT_EFFECTIVE);
  }

  KeymapModifiers raw_modifiers() const override {
    std::lock_guard lock(m_Mutex);
    return raw_locked();
  }

  std::vector<std::string> layout_names() const override {
    std::vector<std::string> out;
    const auto n = xkb_keymap_num_layouts(m_Keymap);
    for (xkb_layout_index_t i = 0; i < n; ++i) {
      const char *name = xkb_keymap_layout_get_name(m_Keymap, i);
      out.emplace_back(name ? name : "");
    }
    return out;
  }

  std::string keymap_text() const override { return m_Text; }

private:
  KeymapModifiers raw_locked() const {
    return {xkb_state_serialize_mods(m_State, XKB_STATE_MODS_DEPRESSED),
            xkb_state_serialize_mods(m_State, XKB_STATE_MODS_LATCHED),
            xkb_state_serialize_mods(m_State, XKB_STATE_MODS_LOCKED)};
  }

  std::uint32_t modifiers_locked() const {
    auto on = [this](const char *mod) {
      return xkb_state_mod_name_is_active(m_State, mod, XKB_STATE_MODS_EFFECTIVE) > 0;
    };
    std::uint32_t m = 0;
    if (on(XKB_MOD_NAME_SHIFT)) m |= ModShift;
    if (on(XKB_MOD_NAME_CTRL)) m |= ModControl;
    if (on(XKB_MOD_NAME_ALT)) m |= ModAlt;
    if (on(XKB_MOD_NAME_LOGO)) m |= ModSuper;
    if (on(XKB_MOD_NAME_CAPS)) m |= ModCapsLock;
    if (on(XKB_MOD_NAME_NUM)) m |= ModNumLock;
    return m;
  }

  mutable std::mutex m_Mutex;
  xkb_context *m_Ctx = nullptr;
  xkb_keymap *m_Keymap = nullptr;
  xkb_state *m_State = nullptr;
  std::string m_Text;
};

} // namespace

std::shared_ptr<IKeymapService> create_xkb_keymap_service(const XkbNames &names) {
  auto s = std::make_shared<XkbKeymapService>();
  if (!s->init(names)) return nullptr;
  return s;
}

} // namespace giraffa::input
