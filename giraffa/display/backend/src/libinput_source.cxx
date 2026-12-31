#include <giraffa/backend/evdev_keymap.hxx>
#include <giraffa/backend/libinput_source.hxx>

#if defined(GIRAFFA_HAS_LIBINPUT)
#include <cerrno>
#include <fcntl.h>
#include <libinput.h>
#include <libudev.h>
#include <poll.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <utility>

namespace giraffa::backend {

struct LibinputSource::Impl {
  std::shared_ptr<input::IKeymap> keymap;
  float output_width = 1920.0f;
  float output_height = 1080.0f;
  float pointer_x = 0.0f;
  float pointer_y = 0.0f;
  std::uint32_t modifiers = 0;

#if defined(GIRAFFA_HAS_LIBINPUT)
  struct udev *udev_ctx = nullptr;
  struct libinput *li = nullptr;
#endif
};

#if defined(GIRAFFA_HAS_LIBINPUT)
namespace {

int open_restricted(const char *path, int flags, void * /*user_data*/) {
  const int fd = ::open(path, flags | O_CLOEXEC);
  return fd < 0 ? -errno : fd;
}

void close_restricted(int fd, void * /*user_data*/) {
  if (fd >= 0) {
    ::close(fd);
  }
}

const struct libinput_interface kLibinputInterface = {
    &open_restricted,
    &close_restricted,
};

} // namespace
#endif

LibinputSource::LibinputSource(std::shared_ptr<input::IKeymap> keymap,
                               float output_width, float output_height)
    : m_Impl(std::make_unique<Impl>()) {
  m_Impl->keymap = keymap ? std::move(keymap)
                          : std::make_shared<input::TableKeymap>();
  m_Impl->output_width = std::max(1.0f, output_width);
  m_Impl->output_height = std::max(1.0f, output_height);
}

LibinputSource::~LibinputSource() { close(); }

bool LibinputSource::is_compiled_with_libinput() noexcept {
#if defined(GIRAFFA_HAS_LIBINPUT)
  return true;
#else
  return false;
#endif
}

bool LibinputSource::open_udev_seat(std::string_view seat_name) {
  close();
#if defined(GIRAFFA_HAS_LIBINPUT)
  m_Impl->udev_ctx = udev_new();
  if (m_Impl->udev_ctx == nullptr) {
    return false;
  }
  m_Impl->li = libinput_udev_create_context(&kLibinputInterface, nullptr,
                                            m_Impl->udev_ctx);
  if (m_Impl->li == nullptr) {
    close();
    return false;
  }
  std::string seat(seat_name.empty() ? "seat0" : seat_name);
  if (libinput_udev_assign_seat(m_Impl->li, seat.c_str()) != 0) {
    close();
    return false;
  }
  return true;
#else
  (void)seat_name;
  return false;
#endif
}

bool LibinputSource::open_device_paths(
    const std::vector<std::string> &device_paths) {
  close();
#if defined(GIRAFFA_HAS_LIBINPUT)
  m_Impl->li = libinput_path_create_context(&kLibinputInterface, nullptr);
  if (m_Impl->li == nullptr) {
    return false;
  }
  bool any_added = false;
  for (const auto &path : device_paths) {
    if (libinput_path_add_device(m_Impl->li, path.c_str()) != nullptr) {
      any_added = true;
    }
  }
  if (!any_added) {
    close();
    return false;
  }
  return true;
#else
  (void)device_paths;
  return false;
#endif
}

void LibinputSource::close() noexcept {
#if defined(GIRAFFA_HAS_LIBINPUT)
  if (m_Impl->li != nullptr) {
    libinput_unref(m_Impl->li);
    m_Impl->li = nullptr;
  }
  if (m_Impl->udev_ctx != nullptr) {
    udev_unref(m_Impl->udev_ctx);
    m_Impl->udev_ctx = nullptr;
  }
#endif
  if (m_Impl->keymap) {
    m_Impl->keymap->release_all_keys();
    m_Impl->modifiers = m_Impl->keymap->modifiers();
  } else {
    m_Impl->modifiers = 0;
  }
}

bool LibinputSource::is_open() const noexcept {
#if defined(GIRAFFA_HAS_LIBINPUT)
  return m_Impl->li != nullptr;
#else
  return false;
#endif
}

int LibinputSource::fd() const noexcept {
#if defined(GIRAFFA_HAS_LIBINPUT)
  return m_Impl->li != nullptr ? libinput_get_fd(m_Impl->li) : -1;
#else
  return -1;
#endif
}

void LibinputSource::set_output_size(float width, float height) noexcept {
  m_Impl->output_width = std::max(1.0f, width);
  m_Impl->output_height = std::max(1.0f, height);
}

void LibinputSource::poll_events(std::vector<input::InputEvent> &out_events) {
#if defined(GIRAFFA_HAS_LIBINPUT)
  if (m_Impl->li == nullptr) {
    return;
  }

  struct pollfd pfd {};
  pfd.fd = libinput_get_fd(m_Impl->li);
  pfd.events = POLLIN;
  if (::poll(&pfd, 1, 0) > 0) {
    (void)libinput_dispatch(m_Impl->li);
  }

  while (struct libinput_event *ev = libinput_get_event(m_Impl->li)) {
    const auto type = libinput_event_get_type(ev);

    switch (type) {
    case LIBINPUT_EVENT_POINTER_MOTION: {
      auto *pev = libinput_event_get_pointer_event(ev);
      const float dx = static_cast<float>(libinput_event_pointer_get_dx(pev));
      const float dy = static_cast<float>(libinput_event_pointer_get_dy(pev));
      const std::uint64_t ts_ns =
          libinput_event_pointer_get_time_usec(pev) * 1000ULL;
      m_Impl->pointer_x = std::clamp(m_Impl->pointer_x + dx, 0.0f,
                                     m_Impl->output_width - 1.0f);
      m_Impl->pointer_y = std::clamp(m_Impl->pointer_y + dy, 0.0f,
                                     m_Impl->output_height - 1.0f);
      out_events.emplace_back(
          input::PointerDeltaEvent{dx, dy, m_Impl->modifiers, ts_ns});
      break;
    }

    case LIBINPUT_EVENT_POINTER_MOTION_ABSOLUTE: {
      auto *pev = libinput_event_get_pointer_event(ev);
      const float x = static_cast<float>(
          libinput_event_pointer_get_absolute_x_transformed(
              pev, static_cast<std::uint32_t>(m_Impl->output_width)));
      const float y = static_cast<float>(
          libinput_event_pointer_get_absolute_y_transformed(
              pev, static_cast<std::uint32_t>(m_Impl->output_height)));
      const std::uint64_t ts_ns =
          libinput_event_pointer_get_time_usec(pev) * 1000ULL;
      m_Impl->pointer_x = x;
      m_Impl->pointer_y = y;
      out_events.emplace_back(
          input::PointerMoveEvent{x, y, m_Impl->modifiers, ts_ns});
      break;
    }

    case LIBINPUT_EVENT_POINTER_BUTTON: {
      auto *pev = libinput_event_get_pointer_event(ev);
      const std::uint32_t btn =
          evdev_button_to_mouse_button(libinput_event_pointer_get_button(pev));
      const auto action =
          (libinput_event_pointer_get_button_state(pev) ==
           LIBINPUT_BUTTON_STATE_PRESSED)
              ? input::ButtonAction::Pressed
              : input::ButtonAction::Released;
      const std::uint64_t ts_ns =
          libinput_event_pointer_get_time_usec(pev) * 1000ULL;
      out_events.emplace_back(input::PointerButtonEvent{
          btn, action, m_Impl->pointer_x, m_Impl->pointer_y, m_Impl->modifiers,
          ts_ns});
      break;
    }

    case LIBINPUT_EVENT_POINTER_SCROLL_WHEEL:
    case LIBINPUT_EVENT_POINTER_SCROLL_FINGER:
    case LIBINPUT_EVENT_POINTER_SCROLL_CONTINUOUS: {
      auto *pev = libinput_event_get_pointer_event(ev);
      float dx = 0.0f;
      float dy = 0.0f;
      if (libinput_event_pointer_has_axis(
              pev, LIBINPUT_POINTER_AXIS_SCROLL_HORIZONTAL)) {
        dx = static_cast<float>(libinput_event_pointer_get_scroll_value(
            pev, LIBINPUT_POINTER_AXIS_SCROLL_HORIZONTAL));
      }
      if (libinput_event_pointer_has_axis(
              pev, LIBINPUT_POINTER_AXIS_SCROLL_VERTICAL)) {
        dy = static_cast<float>(libinput_event_pointer_get_scroll_value(
            pev, LIBINPUT_POINTER_AXIS_SCROLL_VERTICAL));
      }
      const std::uint64_t ts_ns =
          libinput_event_pointer_get_time_usec(pev) * 1000ULL;
      out_events.emplace_back(input::PointerScrollEvent{
          dx, dy, m_Impl->pointer_x, m_Impl->pointer_y, m_Impl->modifiers,
          ts_ns});
      break;
    }

    case LIBINPUT_EVENT_KEYBOARD_KEY: {
      auto *kev = libinput_event_get_keyboard_event(ev);
      const std::uint32_t scancode = libinput_event_keyboard_get_key(kev);
      const input::KeyCode kc = evdev_key_to_keycode(scancode);
      const auto action =
          (libinput_event_keyboard_get_key_state(kev) ==
           LIBINPUT_KEY_STATE_PRESSED)
              ? input::KeyAction::Pressed
              : input::KeyAction::Released;
      const std::uint64_t ts_ns =
          libinput_event_keyboard_get_time_usec(kev) * 1000ULL;

      // The system keymap service: layouts, modifiers and group are shared
      // with every app (native and Wayland).
      const auto translated = m_Impl->keymap->process_key(kc, scancode, action);
      m_Impl->modifiers = translated.modifiers;
      if (translated.consumed) {
        break;
      }
      out_events.emplace_back(input::KeyInputEvent{kc, scancode, translated.keysym, action,
                                                   m_Impl->modifiers, ts_ns,
                                                   translated.layout_group,
                                                   translated.raw_modifiers});
      if (action == input::KeyAction::Pressed && !translated.utf8.empty()) {
        out_events.emplace_back(input::TextInputEvent{translated.utf8, ts_ns});
      }
      break;
    }

    case LIBINPUT_EVENT_GESTURE_SWIPE_BEGIN:
    case LIBINPUT_EVENT_GESTURE_SWIPE_UPDATE:
    case LIBINPUT_EVENT_GESTURE_SWIPE_END: {
      auto *gev = libinput_event_get_gesture_event(ev);
      const auto fingers = static_cast<std::uint32_t>(
          std::max(1, libinput_event_gesture_get_finger_count(gev)));
      const std::uint64_t ts_ns =
          libinput_event_gesture_get_time_usec(gev) * 1000ULL;
      input::GesturePhase phase = input::GesturePhase::Update;
      float dx = 0.0f;
      float dy = 0.0f;
      if (type == LIBINPUT_EVENT_GESTURE_SWIPE_BEGIN) {
        phase = input::GesturePhase::Begin;
      } else if (type == LIBINPUT_EVENT_GESTURE_SWIPE_UPDATE) {
        phase = input::GesturePhase::Update;
        dx = static_cast<float>(libinput_event_gesture_get_dx(gev));
        dy = static_cast<float>(libinput_event_gesture_get_dy(gev));
      } else {
        phase = libinput_event_gesture_get_cancelled(gev)
                    ? input::GesturePhase::Cancelled
                    : input::GesturePhase::End;
      }
      out_events.emplace_back(input::TouchpadSwipeEvent{
          phase, fingers, dx, dy, m_Impl->modifiers, ts_ns});
      break;
    }

    default:
      break;
    }

    libinput_event_destroy(ev);
  }
#else
  (void)out_events;
#endif
}

} // namespace giraffa::backend
