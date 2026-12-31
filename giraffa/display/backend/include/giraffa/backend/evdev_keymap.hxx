#pragma once

// Moved to shared/input (OS-independent table); kept for existing includes.
#include <giraffa/input/evdev_keymap.hxx>

namespace giraffa::backend {
using input::evdev_button_to_mouse_button;
using input::evdev_key_to_keycode;
using input::keycode_to_evdev;
} // namespace giraffa::backend
