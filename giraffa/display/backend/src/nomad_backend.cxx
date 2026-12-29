#include <giraffa/backend/nomad_backend.hxx>

#include <giraffa/backend/software_renderer.hxx>
#include <giraffa/input/evdev_keymap.hxx>

#include <nomad.h>
#include <nomad/nm.h>
#include <nomad/proto/display.h>
#include <nomad/proto/input.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <iterator>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace giraffa::backend {
namespace {

using raster::RectI;
using Clock = std::chrono::steady_clock;

// Addresses the runtime leaves to the program.
constexpr std::uint64_t kDisplayRing = 0x5A0000000000;
constexpr std::uint64_t kScreen = 0x5A1000000000;
constexpr std::uint64_t kSeatSession = 0x5A3000000000;
constexpr std::uint64_t kSeatEvents = 0x5A4000000000;
constexpr std::uint64_t kDescriptor = 0x5A5000000000;
constexpr std::uint64_t kPage = 4096;

constexpr std::uint64_t kWakeScreen = 1;
/// While the login screen has the screen: how often the desktop's loop turns.
constexpr unsigned kBehindMs = 250;

// The output has no refresh signal of its own without FEATURE_VBLANK.
constexpr std::chrono::microseconds kFrame{16667};

// HID usages, page << 16 | id.
constexpr std::uint32_t kPageKeyboard = 0x07;
constexpr std::uint32_t kPageButton = 0x09;
constexpr std::uint32_t kUsageX = 0x00010030;
constexpr std::uint32_t kUsageY = 0x00010031;
constexpr std::uint32_t kUsageWheel = 0x00010038;
constexpr std::uint32_t kUsagePan = 0x000C0238;
// What a wheel's click means in pixels: the step hosts of the desktop use.
constexpr float kWheelStep = 15.0f;

struct Reply {
  std::uint64_t status = UINT64_MAX; ///< UINT64_MAX: no answer
  std::uint64_t r0 = 0;
  std::uint64_t r1 = 0;
  std::uint64_t cap = NM_VOID_CAP;
};

/// One call; `cap` travels as a moved reference.
Reply call(nm_session &session, std::uint64_t op, std::uint64_t a = 0, std::uint64_t b = 0,
           std::uint64_t cap = NM_VOID_CAP) {
  static std::uint64_t tag = 0;
  const std::uint64_t data[4] = {op, ++tag, a, b};
  const std::uint64_t caps[4] = {cap, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
  const int modes[4] = {NM_CAP_MOVE_REF, NM_CAP_MOVE_REF, NM_CAP_MOVE_REF, NM_CAP_MOVE_REF};
  std::uint64_t words[4] = {};
  Reply reply;
  if (nm_session_call(&session, data, caps, modes, words, &reply.cap) == 0) {
    reply.status = words[1];
    reply.r0 = words[2];
    reply.r1 = words[3];
  }
  return reply;
}

template <class... Args> void say(const char *format, Args... args) {
  char line[160];
  std::snprintf(line, sizeof line, format, args...);
  nm_log(line);
}

bool screen_moved(std::uint64_t status) {
  return status == NM_DISPLAY_E_STALE || status == NM_DISPLAY_E_DEVICE_LOST;
}

} // namespace

struct NomadBackend::Impl {
  /// Where a pointing device's axes begin and end; empty range: it reports steps.
  struct Axes {
    std::pair<std::int32_t, std::int32_t> x{0, 0};
    std::pair<std::int32_t, std::int32_t> y{0, 0};
  };

  nm_waiter waiter{};
  nm_session display{};
  std::uint64_t screen_lane = NM_VOID_CAP;
  std::uint32_t display_generation = 0;
  bool display_open = false;

  std::uint32_t width = 0;
  std::uint32_t height = 0;
  std::uint32_t format = 0;
  std::uint64_t features = 0;
  std::uint32_t revision = 0;
  std::uint32_t buffer = 0; // 0: none
  std::uint32_t pitch = 0;
  bool screen_stale = true; // start over from GET_INFO
  bool in_front = false;    // the screen is this desktop's, not the login screen's
  bool seat_changed = false; // what was held on the old seat is to be let go
  bool shown = false;       // a frame has reached the screen

  nm_seat seat{};
  bool seat_open = false;
  std::unordered_map<std::uint32_t, Axes> devices;

  SoftwareRenderer renderer;
  std::shared_ptr<input::IKeymapService> keymap = std::make_shared<input::TableKeymap>();
  input::HeldKeys held_keys;
  std::uint32_t held_buttons = 0;
  float pointer_x = 0.0f;
  float pointer_y = 0.0f;
  std::uint32_t modifiers = 0;
  Clock::time_point next_frame{};

  // --- Screen ------------------------------------------------------------------

  bool subscribe() {
    std::uint64_t sender = NM_VOID_CAP;
    const std::int64_t lane = nm_wake_lane(&waiter, kWakeScreen, &sender);
    if (lane < 0) {
      return false;
    }
    if (screen_lane != NM_VOID_CAP) {
      (void)nomad_cap_destroy_owned(screen_lane);
    }
    screen_lane = static_cast<std::uint64_t>(lane);
    return call(display, NM_DISPLAY_OP_SUBSCRIBE, 0, 0, sender).status == NM_DISPLAY_OK;
  }

  /// Reads what the screen is now. The buffer stays when it fits, else a new
  /// one takes its place. Null, or the step that failed.
  const char *open_screen() {
    const Reply info = call(display, NM_DISPLAY_OP_GET_INFO);
    if (info.status != NM_DISPLAY_OK) {
      return "GET_INFO";
    }
    if (display.generation != display_generation) {
      // Another server instance: it knows neither the lane nor the buffer.
      display_generation = display.generation;
      buffer = 0;
      if (!subscribe()) {
        return "SUBSCRIBE";
      }
    }
    const auto w = static_cast<std::uint32_t>(info.r0 & 0xFFFF);
    const auto h = static_cast<std::uint32_t>(info.r0 >> 16U & 0xFFFF);
    const auto f = static_cast<std::uint32_t>(info.r0 >> 32U & 0xFF);
    features = info.r0 >> 40U;
    in_front = (features & NM_DISPLAY_FEATURE_SCREEN) != 0;
    revision = static_cast<std::uint32_t>(info.r1);
    if (buffer != 0 && w == width && h == height && f == format) {
      renderer.invalidate_output();
      return nullptr;
    }
    if (w == 0 || h == 0 || (f != NM_DISPLAY_FORMAT_XRGB8888 && f != NM_DISPLAY_FORMAT_XBGR8888)) {
      return "an unknown pixel format";
    }
    if (buffer != 0 && call(display, NM_DISPLAY_OP_BUF_DESTROY, buffer).status != NM_DISPLAY_OK) {
      return "BUF_DESTROY";
    }
    buffer = 0;
    Reply piece = call(display, NM_DISPLAY_OP_BUF_CREATE, w | std::uint64_t{h} << 32U, f);
    if (piece.status != NM_DISPLAY_OK || piece.cap == NM_VOID_CAP) {
      return "BUF_CREATE";
    }
    const auto made = static_cast<std::uint32_t>(piece.r0);
    pitch = static_cast<std::uint32_t>(piece.r1);
    const auto pieces = static_cast<std::uint32_t>(piece.r1 >> 32U & 0xFFFF);
    const std::uint64_t piece_bytes = kPage << (piece.r1 >> 48U & 0xFF);
    const char *failed = nullptr;
    for (std::uint32_t i = 0; i < pieces && failed == nullptr; ++i) {
      if (i != 0) {
        piece = call(display, NM_DISPLAY_OP_BUF_PIECES, made, i);
      }
      if (piece.status != NM_DISPLAY_OK || piece.cap == NM_VOID_CAP) {
        failed = "BUF_PIECES";
      } else if (nm_map(piece.cap, 0, kScreen + i * piece_bytes, NOMAD_MAP_CACHE_DEFAULT) < 0) {
        failed = "mapping the buffer";
      }
    }
    if (failed != nullptr) {
      (void)call(display, NM_DISPLAY_OP_BUF_DESTROY, made);
      return failed;
    }
    buffer = made;
    width = w;
    height = h;
    format = f;
    renderer.resize(static_cast<int>(w), static_cast<int>(h));
    pointer_x = std::min(pointer_x, static_cast<float>(w - 1));
    pointer_y = std::min(pointer_y, static_cast<float>(h - 1));
    say("giraffa: screen %ux%u", w, h);
    return nullptr;
  }

  /// Takes the server's word that something about the screen changed.
  void hear_screen() {
    if (screen_lane == NM_VOID_CAP || nm_drain(screen_lane) == 0) {
      return;
    }
    const Reply events = call(display, NM_DISPLAY_OP_EVENTS);
    if (events.status != NM_DISPLAY_OK || (events.r0 & NM_DISPLAY_EVENT_HOTPLUG) != 0) {
      screen_stale = true;
    }
    if (events.status != NM_DISPLAY_OK || (events.r0 & NM_DISPLAY_EVENT_SCREEN) != 0) {
      change_hands();
    }
  }

  /// The login screen takes the screen and seat0 (Ctrl+Alt+Delete) and gives
  /// them back, the seat first: once the screen is here, the seat can be
  /// opened. It is always opened anew: both may have been away and back
  /// before this desktop has heard of it.
  void change_hands() {
    screen_stale = open_screen() != nullptr;
    nm_seat_close(&seat);
    seat_open = false;
    seat_changed = true;
    if (in_front && !open_seat()) {
      say("giraffa: no keyboard and mouse (seat0)");
    }
    next_frame = Clock::now();
  }

  std::uint64_t present(const RectI &r) {
    const std::uint64_t damage = static_cast<std::uint64_t>(r.x0) | static_cast<std::uint64_t>(r.y0) << 16U |
                                 static_cast<std::uint64_t>(r.width()) << 32U |
                                 static_cast<std::uint64_t>(r.height()) << 48U;
    return call(display, NM_DISPLAY_OP_PRESENT, buffer | std::uint64_t{revision} << 32U, damage).status;
  }

  bool show(const raster::DisplayList &list) {
    if (screen_stale) {
      if (const char *failed = open_screen()) {
        say("giraffa: screen: %s", failed);
        return false;
      }
      screen_stale = false;
    }
    if (!in_front) {
      // Nobody sees a frame now. The programs go on, at a slow pace.
      (void)nm_waiter_wait(&waiter, nm_deadline_ms(kBehindMs));
      return true;
    }
    std::vector<RectI> changed = renderer.render(&list);
    const auto order = format == NM_DISPLAY_FORMAT_XBGR8888 ? SoftwareRenderer::PixelOrder::Rgbx
                                                            : SoftwareRenderer::PixelOrder::Bgrx;
    auto *screen = reinterpret_cast<std::uint32_t *>(kScreen);
    RectI all;
    for (const RectI &r : changed) {
      renderer.copy_out(r, screen, static_cast<int>(pitch), order);
      all = all.unite(r);
    }
    const bool vblank = (features & NM_DISPLAY_FEATURE_VBLANK) != 0;
    if (vblank && changed.size() > 1) {
      changed.assign(1, all); // every present waits for a refresh of its own
    }
    for (const RectI &r : changed) {
      const std::uint64_t status = present(r);
      if (status != NM_DISPLAY_OK) {
        // The picture did not arrive: all of it goes out again.
        renderer.invalidate_output();
        screen_stale = true;
        if (!screen_moved(status) && status != NM_DISPLAY_E_NOT_HOLDER) {
          say("giraffa: PRESENT refused (%llu)", static_cast<unsigned long long>(status));
        }
        return false;
      }
    }
    if (!shown) {
      shown = true;
      say("giraffa: desktop is up");
    }
    if (!vblank || changed.empty()) {
      const auto now = Clock::now();
      std::this_thread::sleep_until(next_frame);
      next_frame = std::max(next_frame, now) + kFrame;
    }
    return true;
  }

  // --- Input -------------------------------------------------------------------

  bool open_seat() {
    const nm_entry *door = nm_tranche_find(NM_ROLE_SERVICE, NM_INPUT_ROLE_OWNER, 0);
    seat_open = door != nullptr && nm_seat_subscribe(&seat, door->handle, kSeatSession, kSeatEvents) == 0;
    return seat_open;
  }

  /// The axes of a device, asked for when its first event comes.
  const Axes &axes_of(std::uint32_t device) {
    const auto [it, fresh] = devices.try_emplace(device);
    if (!fresh) {
      return it->second;
    }
    const Reply answer = call(seat.owner, NM_INPUT_OP_DESCRIBE, device);
    if (answer.status != NM_INPUT_OK || answer.cap == NM_VOID_CAP) {
      return it->second;
    }
    if (nm_map_ro(answer.cap, kDescriptor) >= 0) {
      const auto about = std::make_unique<nm_input_device_descriptor>();
      if (nm_input_device_descriptor_decode(about.get(), reinterpret_cast<const std::uint8_t *>(kDescriptor), kPage)) {
        for (std::uint32_t i = 0; i < about->count; ++i) {
          const nm_input_element &e = about->elements[i];
          if (e.kind != NM_INPUT_KIND_ABS || e.max <= e.min) continue;
          if (e.usage == kUsageX) it->second.x = {e.min, e.max};
          if (e.usage == kUsageY) it->second.y = {e.min, e.max};
        }
      }
      nm_unmap(kDescriptor, kPage);
    }
    (void)nomad_cap_destroy(answer.cap);
    return it->second;
  }

  static float along(std::pair<std::int32_t, std::int32_t> axis, std::int32_t value, float at, std::uint32_t size) {
    const auto last = static_cast<float>(size - 1);
    if (axis.second > axis.first) {
      const float span = static_cast<float>(axis.second) - static_cast<float>(axis.first);
      at = (static_cast<float>(value) - static_cast<float>(axis.first)) / span * last;
    } else {
      at += static_cast<float>(value);
    }
    return std::clamp(at, 0.0f, last);
  }

  void on_key(const nm_input_event &e, std::vector<input::InputEvent> &out) {
    auto key = static_cast<input::KeyCode>(e.usage & 0xFFFF);
    const std::uint32_t native = input::keycode_to_evdev(key);
    if (native == 0) {
      key = input::KeyCode::Unknown;
    }
    const auto action = e.value != 0 ? input::KeyAction::Pressed : input::KeyAction::Released;
    const input::KeyTranslation t = keymap->process_key(key, native, action);
    modifiers = t.modifiers;
    if (t.consumed) {
      return;
    }
    const input::KeyInputEvent event{key,       native,        t.keysym,      action,
                                     modifiers, e.time_ns, t.layout_group, t.raw_modifiers};
    held_keys.note(event);
    out.emplace_back(event);
    if (action == input::KeyAction::Pressed && !t.utf8.empty()) {
      out.emplace_back(input::TextInputEvent{t.utf8, e.time_ns});
    }
  }

  void on_button(std::uint32_t number, bool pressed, std::uint64_t time, std::vector<input::InputEvent> &out) {
    if (number == 0 || number > 32) {
      return;
    }
    const std::uint32_t bit = 1U << (number - 1);
    held_buttons = pressed ? held_buttons | bit : held_buttons & ~bit;
    out.emplace_back(input::PointerButtonEvent{
        number - 1, pressed ? input::ButtonAction::Pressed : input::ButtonAction::Released, pointer_x, pointer_y,
        modifiers, time});
  }

  static bool is_modifier(std::uint32_t usage) { return (usage & 0xFFFF) >= 0xE0 && (usage & 0xFFFF) <= 0xE7; }

  /// Events were lost: what is held now is not known, so nothing is.
  void let_go(std::uint64_t time, std::vector<input::InputEvent> &out) {
    auto ups = held_keys.release_all(keymap.get());
    std::move(ups.begin(), ups.end(), std::back_inserter(out));
    modifiers = keymap->modifiers();
    for (std::uint32_t n = 1; n <= 32; ++n) {
      if ((held_buttons >> (n - 1) & 1U) != 0) on_button(n, false, time, out);
    }
  }

  void take(const nm_input_event &e, std::vector<input::InputEvent> &out) {
    if ((e.flags & NM_INPUT_FLAG_SYNC_LOST) != 0) {
      let_go(e.time_ns, out);
    }
    const std::uint32_t page = e.usage >> 16U;
    if ((e.flags & NM_INPUT_FLAG_ENTER) != 0 && (page == kPageButton || (page == kPageKeyboard && !is_modifier(e.usage)))) {
      return; // down before the seat came here: pressed for another picture
    }
    if (page == kPageKeyboard) {
      on_key(e, out);
    } else if (page == kPageButton) {
      on_button(e.usage & 0xFFFF, e.value != 0, e.time_ns, out);
    } else if (e.usage == kUsageX || e.usage == kUsageY) {
      const Axes &axes = axes_of(e.device);
      if (e.usage == kUsageX) {
        pointer_x = along(axes.x, e.value, pointer_x, width);
      } else {
        pointer_y = along(axes.y, e.value, pointer_y, height);
      }
      out.emplace_back(input::PointerMoveEvent{pointer_x, pointer_y, modifiers, e.time_ns});
    } else if (e.usage == kUsageWheel || e.usage == kUsagePan) {
      // A wheel turned away from the user counts up, and the page goes down.
      const float step = static_cast<float>(e.value) * kWheelStep;
      const bool wheel = e.usage == kUsageWheel;
      out.emplace_back(input::PointerScrollEvent{wheel ? 0.0f : step, wheel ? -step : 0.0f, pointer_x, pointer_y,
                                                 modifiers, e.time_ns});
    }
  }
};

NomadBackend::NomadBackend() : m_Impl(std::make_unique<Impl>()) {}

NomadBackend::~NomadBackend() { shutdown(); }

bool NomadBackend::initialize(std::uint32_t /*width*/, std::uint32_t /*height*/, std::string_view /*title*/) {
  Impl &m = *m_Impl;
  const nm_entry *door = nm_tranche_find(NM_ROLE_SERVICE, NM_DISPLAY_MASTER_BRAND, 0);
  if (nm_waiter_init(&m.waiter) != 0 || door == nullptr ||
      nm_session_open(&m.display, door->handle, kDisplayRing) != 0) {
    say("giraffa: no door to srv-display");
    return false;
  }
  m.display_open = true;
  m.display_generation = m.display.generation;
  if (!m.subscribe()) {
    say("giraffa: screen: SUBSCRIBE");
    return false;
  }
  if (const char *failed = m.open_screen()) {
    say("giraffa: screen: %s", failed);
    return false;
  }
  m.screen_stale = false;
  m.pointer_x = static_cast<float>(m.width) * 0.5f;
  m.pointer_y = static_cast<float>(m.height) * 0.5f;
  m.renderer.move_cursor(m.pointer_x, m.pointer_y);
  if (!m.open_seat()) {
    say("giraffa: no keyboard and mouse (seat0)");
  }
  m.next_frame = Clock::now();
  return true;
}

void NomadBackend::shutdown() {
  Impl &m = *m_Impl;
  nm_seat_close(&m.seat);
  m.seat_open = false;
  if (m.display_open) {
    nm_session_close(&m.display); // the server frees the buffers with it
    m.display_open = false;
  }
}

void NomadBackend::poll_events(input::InputQueue &out_queue) {
  Impl &m = *m_Impl;
  m.hear_screen();
  std::vector<input::InputEvent> events;
  if (std::exchange(m.seat_changed, false)) {
    m.let_go(static_cast<std::uint64_t>(nomad_time_now()), events);
  }
  nm_input_event batch[64];
  while (const std::size_t n = m.seat_open ? nm_seat_poll(&m.seat, batch, std::size(batch)) : 0) {
    for (std::size_t i = 0; i < n; ++i) {
      m.take(batch[i], events);
    }
  }
  m.renderer.move_cursor(m.pointer_x, m.pointer_y);
  for (auto &event : events) {
    out_queue.push(std::move(event));
  }
}

bool NomadBackend::register_font(raster::FontId font_id, std::string_view /*name*/,
                                 std::span<const std::uint8_t> font_bytes) {
  return m_Impl->renderer.register_font(font_id, font_bytes);
}

void NomadBackend::set_cursor(input::CursorShape shape) { m_Impl->renderer.set_cursor(shape); }

void NomadBackend::set_keymap_service(std::shared_ptr<input::IKeymapService> keymap) {
  if (keymap) {
    m_Impl->keymap = std::move(keymap);
  }
}

bool NomadBackend::present_display_list(const raster::DisplayList &display_list) {
  return m_Impl->show(display_list);
}

std::uint32_t NomadBackend::width() const noexcept { return m_Impl->width; }
std::uint32_t NomadBackend::height() const noexcept { return m_Impl->height; }

} // namespace giraffa::backend
