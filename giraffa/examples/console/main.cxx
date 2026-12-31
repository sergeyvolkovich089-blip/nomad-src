// A window with the system's shell: see CMakeLists.txt. One thread: it sleeps
// on the channel to the desktop, and the console's programs wake it there too.

#include <giraffa/display/connection.hxx>
#include <giraffa/display/surface.hxx>
#include <giraffa/ipc/session_transport.hxx>

#include <nomad.h>
#include <nomad/console.h>
#include <nomad/launch.h>
#include <nomad/proto/term.h>
#include <nomad/ring.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace giraffa;

/// 100 columns and 30 rows of a program that takes the whole window.
constexpr int kWidth = 100 * GFX_CELL_W;
constexpr int kHeight = 30 * GFX_CELL_H;

constexpr std::uint64_t kFileSessionVa = 0x5A6000000000;
constexpr std::uint64_t kManagerSessionVa = 0x5A6100000000;
/// The channel to the desktop has the lowest bit of the sleeper.
constexpr std::uint64_t kConsoleWake = 2;

constexpr const char *kShell = "/system/binaries/nsh";

// USB HID usages, page 7.
constexpr std::uint32_t kUsagePage = 7U << 16;
constexpr std::uint16_t kEnter = 0x28, kEscape = 0x29, kBackspace = 0x2A, kKeypadEnter = 0x58;

constexpr std::uint32_t kShift = 1, kControl = 2, kAlt = 4, kSuper = 8, kCapsLock = 16;

/// Whether the key makes text by itself: the desktop sends it apart, after the key.
bool makes_text(std::uint16_t key) {
  return (key >= 0x04 && key <= 0x27) || (key >= 0x2C && key <= 0x38) ||
         (key >= 0x54 && key <= 0x63 && key != kKeypadEnter) || key == 0x64;
}

class ConsoleWindow {
public:
  ~ConsoleWindow() {
    con_close(m_Console); // the shell hears it, ends its programs and goes
    if (m_ManagerUp) {
      nm_pm_close(&m_Manager);
    }
    if (m_FilesUp) {
      nm_fs_disconnect(&m_Files);
    }
  }

  int run() {
    const char *address = std::getenv("GIRAFFA_DISPLAY");
    auto channel = ipc::connect_session(address != nullptr ? address : "");
    if (!channel) {
      return fail("no desktop");
    }
    m_Waiter = ipc::session_waiter(*channel);
    m_Connection.emplace(std::move(channel), ipc::create_session_shm_allocator());
    if (m_Waiter == nullptr || !m_Connection->handshake("giraffa-console")) {
      return fail("the desktop does not answer");
    }
    display::EventCallbacks on;
    on.on_input_event = [this](const protocol::InputEvent &event) { input(event); };
    on.on_surface_closed = [this](display::SurfaceId) { m_Open = false; };
    on.on_buffer_release = [this](const display::BufferReleaseInfo &) { m_InFlight = false; };
    m_Connection->set_callbacks(std::move(on));

    display::SurfaceCreateDesc desc;
    desc.mode = protocol::SurfaceMode::Pixel;
    desc.width = kWidth;
    desc.height = kHeight;
    desc.title = "Terminal";
    desc.app_id = "giraffa-console";
    m_Surface = m_Connection->create_surface(desc);
    if (!m_Surface) {
      return fail("no window");
    }
    m_Buffer = m_Surface->allocate_pixel_buffer(kWidth, kHeight, protocol::PixelFormat::RGBX8888);
    if (!m_Buffer || !open_console()) {
      return fail("no memory");
    }
    start_shell();

    while (m_Open && m_Connection->is_open()) {
      con_service(m_Console);
      if (m_Shell > 0 && shell_ended()) {
        m_Shell = 0;
        break;
      }
      show();
      const std::uint32_t ms = con_next_ms(m_Console);
      (void)m_Connection->poll_once(static_cast<std::int32_t>(std::min<std::uint32_t>(ms, 60'000)));
      (void)m_Connection->dispatch_pending();
    }
    return 0;
  }

private:
  static int fail(const char *why) {
    std::cerr << "[console] " << why << "\n";
    return 1;
  }

  bool open_console() {
    m_Pixels.assign(static_cast<std::size_t>(kWidth) * kHeight, 0);
    m_Canvas = {.base = m_Pixels.data(), .pitch = kWidth, .width = kWidth, .height = kHeight,
                .format = GFX_FMT_XBGR8888};
    m_ManagerUp = nm_pm_open(&m_Manager, kManagerSessionVa) == 0;
    m_FilesUp = nm_fs_connect(&m_Files, kFileSessionVa) == 0;
    con_config config{};
    config.surface = &m_Canvas;
    config.top = GFX_CELL_H / 2;
    config.shell_name = "nsh";
    config.waiter = m_Waiter;
    config.wake = kConsoleWake;
    config.pm = &m_Manager;
    config.host.ctx = this;
    config.host.present = [](void *self, int lo, int hi) {
      static_cast<ConsoleWindow *>(self)->changed(lo, hi);
    };
    config.host.front = [](void *self, const char *name, bool terminal) {
      auto &window = *static_cast<ConsoleWindow *>(self);
      window.m_Held.reset();
      (void)window.m_Surface->set_title(terminal ? std::string(name) + " — Terminal" : "Terminal");
    };
    m_Console = con_open(&config);
    if (m_Console != nullptr) {
      con_redraw(m_Console);
    }
    return m_Console != nullptr;
  }

  void start_shell() {
    const std::int64_t sender = con_shell_sender(m_Console);
    std::int64_t pid = -7; // PM_E_RESOURCES
    if (m_ManagerUp && m_FilesUp && sender >= 0) {
      const auto variable = [](const char *name, const char *otherwise) {
        const char *value = std::getenv(name);
        return std::string(name) + "=" + (value != nullptr && *value != '\0' ? value : otherwise);
      };
      const std::string home = variable("HOME", "/tmp"), user = variable("USER", "giraffa");
      std::error_code ec;
      const std::string dir = "PWD=" + (std::filesystem::is_directory(home.substr(5), ec) ? home.substr(5) : "/");
      const char *const argv[] = {"nsh", "-l", nullptr};
      const char *const envp[] = {user.c_str(), home.c_str(), dir.c_str(), nullptr};
      nm_launch_request what{};
      what.image = kShell;
      what.argv = argv;
      what.envp = envp;
      what.op = NM_PM_OP_LAUNCH_PAD;
      what.sender = static_cast<std::uint64_t>(sender);
      what.withheld = ~nm_services_held(); // net, auth, media: this window has none
      pid = nm_launch(&m_Manager, &m_Files, NM_VOID_CAP, &what);
    }
    m_Shell = pid;
    if (pid <= 0) {
      const std::string line = std::string("the shell (") + kShell + ") did not start: error " + std::to_string(-pid);
      std::cerr << "[console] " << line << "\n";
      con_print(m_Console, PAD_ERROR, line.c_str());
    }
  }

  /// The first look leaves a wake-up of this thread's with srv-exec.
  bool shell_ended() {
    std::uint64_t caps[4] = {NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP}, out[2]{};
    std::uint64_t flags = NM_PM_WAIT_NOHANG;
    if (!m_Parked) {
      const std::int64_t wake = nomad_cap_mint(m_Waiter->sync, NOMAD_CAP_OWNED,
                                               NOMAD_RIGHT_SIGNAL | NOMAD_RIGHT_TRANSFER, 0);
      if (wake >= 0) {
        caps[0] = static_cast<std::uint64_t>(wake);
        flags = NM_PM_WAIT_PARK;
        m_Parked = true;
      }
    }
    return nm_pm_call_caps(&m_Manager, NM_PM_OP_WAIT, static_cast<std::uint64_t>(m_Shell), flags, caps, out,
                           nullptr) != 0 ||
           out[0] != 0;
  }

  // ---- The picture ----

  void changed(int lo, int hi) {
    m_Low = std::min(m_Low, std::max(lo, 0));
    m_High = std::max(m_High, std::min(hi, kHeight));
  }

  /// One picture is on its way at a time: what changes meanwhile goes with the next.
  void show() {
    if (m_Low >= m_High || m_InFlight) {
      return;
    }
    const auto rows = static_cast<std::size_t>(m_High - m_Low);
    std::memcpy(m_Buffer->pixels() + static_cast<std::size_t>(m_Low) * m_Buffer->stride,
                m_Canvas.base + static_cast<std::size_t>(m_Low) * kWidth, rows * m_Buffer->stride);
    const protocol::Rect damage[] = {protocol::Rect(0, m_Low, kWidth, static_cast<std::uint32_t>(rows))};
    m_InFlight = m_Surface->attach_buffer(*m_Buffer, damage) == ipc::TransportStatus::Ok &&
                 m_Surface->commit() == ipc::TransportStatus::Ok;
    if (m_InFlight) {
      m_Low = kHeight;
      m_High = 0;
    }
  }

  // ---- The keyboard ----

  void input(const protocol::InputEvent &event) {
    if (const auto *key = event.payload_as_KeyEvent()) {
      flush_held();
      this->key(*key, event.timestamp_ns());
    } else if (const auto *text = event.payload_as_TextInput()) {
      const char *p = text->utf8()->c_str();
      const char *const end = p + text->utf8()->size();
      while (p < end) {
        character(gfx_utf8_next(&p, end), event.timestamp_ns());
      }
    }
  }

  void key(const protocol::KeyEvent &key, std::uint64_t time) {
    const std::uint32_t mods = key.modifiers();
    const bool down = key.state() != protocol::KeyState::Released;
    const bool chord = (mods & (kControl | kAlt)) != 0;
    if (con_in_terminal(m_Console)) {
      nm_term_term_event e{};
      e.time_ns = time;
      e.kind = NM_TERM_EVENT_KEY;
      e.usage = kUsagePage | key.key();
      e.mods = ((mods & kShift) != 0 ? NM_TERM_MOD_SHIFT : 0) | ((mods & kControl) != 0 ? NM_TERM_MOD_CTRL : 0) |
               ((mods & kAlt) != 0 ? NM_TERM_MOD_ALT : 0) | ((mods & kSuper) != 0 ? NM_TERM_MOD_META : 0) |
               ((mods & kCapsLock) != 0 ? NM_TERM_MOD_CAPS : 0);
      e.value = !down ? 0 : key.state() == protocol::KeyState::Repeat ? 2 : 1;
      if (down && !chord && makes_text(key.key())) {
        m_Held = e; // its character comes next
        return;
      }
      e.codepoint = down ? letter_of(key) : 0;
      con_terminal_key(m_Console, &e);
      return;
    }
    if (!down) {
      return;
    }
    switch (key.key()) {
    case kEnter:
    case kKeypadEnter:
      con_key(m_Console, CON_K_ENTER, 0);
      return;
    case kEscape:
      con_key(m_Console, CON_K_ESCAPE, 0);
      return;
    case kBackspace:
      con_key(m_Console, CON_K_BACKSPACE, 0);
      return;
    default:
      break;
    }
    if ((mods & kControl) != 0) {
      switch (letter_of(key)) {
      case 'c':
        con_key(m_Console, CON_K_CANCEL, 0);
        break;
      case 'z':
        con_key(m_Console, CON_K_SUSPEND, 0);
        break;
      case 'u':
        con_key(m_Console, CON_K_KILL_LINE, 0);
        break;
      case 'l':
        con_key(m_Console, CON_K_CLEAR, 0);
        break;
      default:
        break;
      }
    }
  }

  /// What a shortcut is known by: the desktop names the key's Latin letter,
  /// whatever layout is active.
  static std::uint32_t letter_of(const protocol::KeyEvent &key) {
    const std::uint32_t c = key.keysym();
    if (c < 0x20 || c > 0x7E) return con_us_character(key.key(), (key.modifiers() & kShift) != 0);
    return (key.modifiers() & kShift) != 0 && c >= 'a' && c <= 'z' ? c - 0x20 : c;
  }

  /// A character of the user's own layout.
  void character(std::uint32_t code, std::uint64_t time) {
    if (!con_in_terminal(m_Console)) {
      con_key(m_Console, CON_K_CHAR, code);
      return;
    }
    nm_term_term_event e{};
    e.time_ns = time;
    e.kind = NM_TERM_EVENT_KEY;
    e.usage = kUsagePage;
    e.value = 1;
    if (m_Held) {
      e = *std::exchange(m_Held, std::nullopt);
    }
    e.codepoint = code;
    con_terminal_key(m_Console, &e);
  }

  /// A key whose character did not come (a dead key) is still a key.
  void flush_held() {
    if (m_Held) {
      const nm_term_term_event e = *std::exchange(m_Held, std::nullopt);
      con_terminal_key(m_Console, &e);
    }
  }

  std::optional<display::Connection> m_Connection;
  std::optional<display::Surface> m_Surface;
  std::optional<display::PixelBuffer> m_Buffer;
  bool m_Open = true;
  bool m_InFlight = false;
  int m_Low = kHeight, m_High = 0; // changed rows

  std::vector<std::uint32_t> m_Pixels;
  gfx_surface m_Canvas{};
  con *m_Console = nullptr;
  std::optional<nm_term_term_event> m_Held;

  nm_waiter *m_Waiter = nullptr;
  nm_fs m_Files{};
  nm_pm m_Manager{};
  bool m_FilesUp = false, m_ManagerUp = false;
  std::int64_t m_Shell = 0;
  bool m_Parked = false;
};

} // namespace

int main() { return ConsoleWindow{}.run(); }
