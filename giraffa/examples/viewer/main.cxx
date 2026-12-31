// The picture viewer: a file the system's datatypes know as a picture, and
// those beside it in its folder.

#include "photo.hxx"

#include <foundation/files.hxx>
#include <foundation/run_loop.hxx>
#include <giraffa/display/connection.hxx>
#include <giraffa/display/surface.hxx>
#include <giraffa/input/events.hxx>
#include <giraffa/ui/text_field.hxx>
#if defined(GIRAFFA_HAS_SESSION_IPC)
#include <giraffa/ipc/session_transport.hxx>
#endif

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(GIRAFFA_HAS_SESSION_IPC)

namespace {

using namespace giraffa;
using namespace std::chrono_literals;

constexpr double kStep = 1.25;          ///< of the zoom: a key, a button, a click of the wheel
constexpr double kWheelStep = 15;       ///< what a click of the wheel counts
constexpr double kArrowStep = 80;       ///< pixels
constexpr auto kDoubleClick = 400ms;
constexpr double kStill = 5;            ///< pixels: a hand that shakes does not drag
constexpr std::uint64_t kPickFile = 1;

constexpr std::string_view kCss = R"(
.viewer { flex-grow: 1; display: flex; flex-direction: column;
  align-items: center; justify-content: center; gap: 12px; padding: 24px; text-align: center; }
.viewer-title { font-size: var(--giraffa-text-title, 15px); font-weight: 700; }
.viewer-text { color: var(--giraffa-muted); max-width: 460px; }
)";

class Viewer {
public:
  Viewer(display::Connection &connection, display::Surface surface, std::uint32_t width, std::uint32_t height)
      : m_Connection(connection), m_Surface(std::move(surface)) {
    m_View.resize(width, height);
    display::EventCallbacks on;
    on.on_configure = [this](const display::ConfigureInfo &info) { configure(info); };
    on.on_surface_closed = [this](display::SurfaceId id) {
      if (id == m_Surface.id()) m_Loop.stop();
    };
    on.on_buffer_release = [this](const display::BufferReleaseInfo &info) {
      std::erase_if(m_Frames, [&](Frame &frame) {
        if (frame.buffer.id != info.buffer_id) return false;
        frame.shown = false;
        return !fits(frame);
      });
    };
    on.on_input_event = [this](const protocol::InputEvent &event) { input(event); };
    on.on_ui_event = [this](const display::UiEventInfo &event) {
      if (event.kind == protocol::UiEventKind::Click && event.target_id == "choose") choose();
    };
    on.on_titlebar_widget_activated = [this](const display::TitlebarWidgetActivatedInfo &info) { press(info.widget_id); };
    on.on_file_picked = [this](std::uint64_t, const std::string &uri) {
      if (uri.starts_with("file://")) open(uri.substr(7));
    };
    m_Connection.set_callbacks(std::move(on));
  }

  ~Viewer() {
    ++m_Wanted; // what waits in the queue is not needed
    m_Surface.destroy();
  }

  int run(const std::string &path) {
    m_Loop.set_wait([this](int ms) {
      const auto status = m_Connection.poll_once(std::min(ms, 50));
      if (status == ipc::TransportStatus::Closed || status == ipc::TransportStatus::Error || !m_Connection.is_open()) return false;
      (void)m_Connection.dispatch_pending();
      // All that came at once is one drawing.
      show();
      return true;
    });
    if (path.empty()) page("No picture", "Choose one, and the others of its folder come with it.");
    else open(path);
    m_Loop.run();
    return 0;
  }

private:
  struct Frame {
    display::PixelBuffer buffer;
    bool shown = false; ///< the compositor has it
  };

  // ---- What is shown ----

  void open(const std::string &path) {
    const auto wanted = ++m_Folder;
    m_Album = {};
    load(path);
    m_Files.run(
        m_Loop, [path] { return Album(viewer::Album::around(path)); },
        [this, wanted](Album album) {
          if (wanted != m_Folder) return;
          m_Album = std::move(album);
          // Another one may have been asked for in the meantime.
          label();
        });
  }

  void go(std::ptrdiff_t by) {
    if (m_Album.size() < 2) return;
    m_Album.move(by);
    load(m_Album.path());
  }

  /// The picture before it stays until this one is ready.
  void load(const std::string &path) {
    using Opened = foundation::Result<std::shared_ptr<const viewer::Photo>>;
    const auto wanted = ++m_Wanted;
    m_Path = path;
    m_Files.run(
        m_Loop,
        [this, path, wanted]() -> Opened {
          // Whoever pages fast does not wait for those passed by.
          if (m_Wanted != wanted) return foundation::Error{foundation::Error::Kind::Cancelled, "", path};
          return viewer::open_photo(path);
        },
        [this, wanted](Opened opened) {
          if (wanted != m_Wanted) return;
          if (!opened) {
            // Two large ones at once may be too much, where one is not.
            const bool alone = std::exchange(m_Photo, nullptr) == nullptr;
            if (!alone && opened.error().kind == foundation::Error::Kind::NoMemory) return load(m_Path);
            page(foundation::files::name_of(m_Path) + " cannot be shown", reason(opened.error()));
            return;
          }
          m_Photo = std::move(*opened);
          m_View.show(m_Photo->width(), m_Photo->height());
          m_Dirty = true;
          show();
        });
    label();
  }

  static std::string reason(const foundation::Error &error) {
    using Kind = foundation::Error::Kind;
    switch (error.kind) {
    case Kind::NotFound: return "The file is not there any more.";
    case Kind::Denied: return "This program may not read the file.";
    case Kind::Unsupported: return "It is not a picture of a kind the system knows.";
    case Kind::TooLarge: return "It is larger than a picture may be.";
    case Kind::NoMemory: return "There is not enough memory for it.";
    case Kind::BadData: return "The file is damaged, or it is not a picture.";
    default: return error.message;
    }
  }

  /// Words in place of a picture.
  void page(const std::string &title, const std::string &text) {
    mode(protocol::SurfaceMode::Document);
    const std::string html = "<div class=\"g-app\"><div class=\"viewer\"><div class=\"viewer-title\">" + ui::escape_html(title) +
                             "</div><div class=\"viewer-text\">" + ui::escape_html(text) +
                             "</div><div id=\"choose\" class=\"g-btn g-btn-primary\">Choose a picture</div></div></div>";
    (void)m_Surface.load_document(html, kCss);
    (void)m_Surface.commit(m_Token++);
    m_Dirty = false;
    label();
  }

  void mode(protocol::SurfaceMode mode) {
    if (m_Surface.mode() != mode) (void)m_Surface.set_mode(mode);
  }

  [[nodiscard]] bool fits(const Frame &frame) const {
    return frame.buffer.width == m_View.width() && frame.buffer.height == m_View.height();
  }

  void show() {
    if (!m_Dirty || !m_Photo) return;
    Frame *free = nullptr;
    std::size_t shown = 0;
    for (auto &frame : m_Frames) {
      if (frame.shown) ++shown;
      else if (fits(frame)) free = &frame;
    }
    if (free == nullptr) {
      if (shown >= 2) return; // when one comes back
      std::erase_if(m_Frames, [](const Frame &frame) { return !frame.shown; });
      auto buffer = m_Surface.allocate_pixel_buffer(m_View.width(), m_View.height(), protocol::PixelFormat::RGBA8888);
      if (!buffer || !buffer->valid()) {
        std::cerr << "[giraffa_viewer] No memory for the window.\n";
        m_Dirty = false;
        return;
      }
      free = &m_Frames.emplace_back(Frame{std::move(*buffer)});
    }
    m_View.draw(*m_Photo, free->buffer.pixels(), free->buffer.stride);
    mode(protocol::SurfaceMode::Pixel);
    if (m_Surface.attach_buffer(free->buffer) != ipc::TransportStatus::Ok) return;
    free->shown = m_Surface.commit(m_Token++) == ipc::TransportStatus::Ok;
    m_Dirty = false;
    label();
  }

  // ---- The title bar ----

  void label() {
    std::string title = m_Path.empty() ? "Pictures" : foundation::files::name_of(m_Path);
    if (m_Album.size() > 1) title += " \u2014 " + std::to_string(m_Album.at() + 1) + " of " + std::to_string(m_Album.size());
    if (m_Photo) title += " \u2014 " + std::to_string(std::max(1L, std::lround(m_View.zoom() * 100))) + "%";
    if (title != m_Title) (void)m_Surface.set_title(m_Title = std::move(title));

    const bool many = m_Album.size() > 1, picture = m_Photo != nullptr;
    const int look = (many ? 1 : 0) | (picture ? 2 : 0) | (picture && m_View.fitted() ? 4 : 0) | (picture && m_View.zoom() == 1 ? 8 : 0);
    if (look == m_Look) return;
    m_Look = look;
    std::vector<objects::LiveWidget> widgets;
    const auto add = [&](const char *id, std::uint8_t slot, const char *label, const char *hint, bool enabled, bool on = false) {
      objects::LiveWidget w;
      w.widget_id = id;
      w.slot = slot;
      w.label = label;
      w.tooltip = hint;
      w.enabled = enabled;
      w.toggled = on;
      widgets.push_back(std::move(w));
    };
    // All on the right: beside the title they would move with its length.
    add("previous", 2, "<", "Previous (Page Up)", many);
    add("next", 2, ">", "Next (Page Down)", many);
    add("smaller", 2, "-", "Smaller (-)", picture);
    add("larger", 2, "+", "Larger (+)", picture);
    add("fit", 2, "Fit", "All of it (0)", picture, picture && m_View.fitted());
    add("actual", 2, "1:1", "As it is (1)", picture, picture && !m_View.fitted() && m_View.zoom() == 1);
    add("rotate", 2, "Rotate", "By a quarter (R)", picture);
    (void)m_Surface.set_titlebar_widgets(widgets);
  }

  /// A button of the title bar, or the key that does the same.
  void press(std::string_view what) {
    if (what == "previous") return go(-1);
    if (what == "next") return go(1);
    if (!m_Photo) return;
    const double x = m_View.width() / 2.0, y = m_View.height() / 2.0;
    if (what == "smaller") m_View.zoom_by(1 / kStep, x, y);
    else if (what == "larger") m_View.zoom_by(kStep, x, y);
    else if (what == "fit") m_View.fit();
    else if (what == "actual") m_View.zoom_to(1, x, y);
    else if (what == "rotate") m_View.rotate(1);
    else if (what == "rotate-back") m_View.rotate(-1);
    m_Dirty = true;
  }

  void choose() { (void)m_Connection.request_file_pick(kPickFile, "Open a picture", {"image/*"}); }

  // ---- The window, the keyboard and the mouse ----

  void configure(const display::ConfigureInfo &info) {
    if (info.surface_id != m_Surface.id()) return;
    (void)m_Surface.ack_configure(info.serial);
    if (info.width == 0 || info.height == 0) return;
    m_Scale = info.scale_factor > 0 ? info.scale_factor : 1;
    const auto pixels = [this](std::uint32_t v) { return static_cast<std::uint32_t>(std::max(1L, std::lround(v * m_Scale))); };
    if (pixels(info.width) != m_View.width() || pixels(info.height) != m_View.height()) {
      m_View.resize(pixels(info.width), pixels(info.height));
      m_Dirty = m_Photo != nullptr;
    }
    if (!m_Photo) (void)m_Surface.commit(m_Token++);
  }

  void input(const protocol::InputEvent &event) {
    if (const auto *key = event.payload_as_KeyEvent()) {
      if (key->state() != protocol::KeyState::Released) this->key(static_cast<input::KeyCode>(key->key()), key->modifiers());
    } else if (const auto *button = event.payload_as_PointerButton()) {
      if (button->pos() != nullptr) click(button->button(), button->state() == protocol::ButtonState::Pressed, *button->pos());
    } else if (const auto *move = event.payload_as_PointerMove()) {
      if (m_Dragging && m_Photo && move->pos() != nullptr) drag(*move->pos());
    } else if (const auto *scroll = event.payload_as_PointerScroll()) {
      if (!m_Photo || scroll->pos() == nullptr || scroll->delta_y() == 0) return;
      const double clicks = std::clamp(-scroll->delta_y() / kWheelStep, -8.0, 8.0);
      m_View.zoom_by(std::pow(kStep, clicks), scroll->pos()->x() * m_Scale, scroll->pos()->y() * m_Scale);
      m_Dirty = true;
    } else if (event.payload_type() == protocol::RawInputPayload::FocusEvent) {
      m_Dragging = false;
    }
  }

  void click(std::uint32_t button, bool down, const protocol::PointF &at) {
    using input::MouseButton;
    if (down && button == static_cast<std::uint32_t>(MouseButton::Back)) return go(-1);
    if (down && button == static_cast<std::uint32_t>(MouseButton::Forward)) return go(1);
    if (button != static_cast<std::uint32_t>(MouseButton::Left)) return;
    m_Dragging = down;
    if (!down || !m_Photo) return;
    const double x = at.x() * m_Scale, y = at.y() * m_Scale;
    const auto now = std::chrono::steady_clock::now();
    const bool twice = now - m_Clicked < kDoubleClick && std::hypot(x - m_X, y - m_Y) <= kStill * m_Scale;
    m_Clicked = twice ? std::chrono::steady_clock::time_point{} : now;
    m_X = x;
    m_Y = y;
    if (!twice) return;
    if (m_View.fitted() && m_View.zoom() != 1) m_View.zoom_to(1, x, y);
    else m_View.fit();
    m_Dragging = false;
    m_Dirty = true;
  }

  void drag(const protocol::PointF &at) {
    const double x = at.x() * m_Scale, y = at.y() * m_Scale;
    if (m_View.pan(x - m_X, y - m_Y)) m_Dirty = true;
    m_X = x;
    m_Y = y;
  }

  void key(input::KeyCode key, std::uint32_t modifiers) {
    using input::KeyCode;
    if ((modifiers & input::ModControl) != 0 && key == KeyCode::O) return choose();
    // An arrow moves a picture that is larger than the window, else goes on to the next.
    const auto arrow = [this](double dx, double dy, std::ptrdiff_t by) {
      if (m_Photo && m_View.pan(dx * kArrowStep * m_Scale, dy * kArrowStep * m_Scale)) m_Dirty = true;
      else if (by != 0 && (!m_Photo || m_View.fitted() || !m_View.wider())) go(by);
    };
    switch (key) {
    case KeyCode::Left: return arrow(1, 0, -1);
    case KeyCode::Right: return arrow(-1, 0, 1);
    case KeyCode::Up: return arrow(0, 1, 0);
    case KeyCode::Down: return arrow(0, -1, 0);
    case KeyCode::PageUp:
    case KeyCode::Backspace: return go(-1);
    case KeyCode::PageDown:
    case KeyCode::Space: return go(1);
    case KeyCode::Home:
    case KeyCode::End:
      if (m_Album.size() < 2) return;
      m_Album.to_end(key == KeyCode::End);
      return load(m_Album.path());
    case KeyCode::Equal: return press("larger");
    case KeyCode::Minus: return press("smaller");
    case KeyCode::Digit0: return press("fit");
    case KeyCode::Digit1: return press("actual");
    case KeyCode::R: return press((modifiers & input::ModShift) != 0 ? "rotate-back" : "rotate");
    default: return;
    }
  }

  using Album = viewer::Album;

  display::Connection &m_Connection;
  display::Surface m_Surface;
  std::uint64_t m_Token = 1;
  std::vector<Frame> m_Frames;

  std::string m_Path, m_Title;
  Album m_Album;
  std::shared_ptr<const viewer::Photo> m_Photo; ///< null: a page with words
  viewer::View m_View;
  bool m_Dirty = false;
  int m_Look = -1;

  double m_Scale = 1, m_X = 0, m_Y = 0; ///< where the pointer was pressed or dragged to
  bool m_Dragging = false;
  std::chrono::steady_clock::time_point m_Clicked;

  std::uint64_t m_Folder = 0;
  std::atomic<std::uint64_t> m_Wanted = 0;
  foundation::RunLoop m_Loop;
  foundation::TaskQueue m_Files; ///< the last: its work is over before the rest goes
};

} // namespace

#endif

int main(int argc, char **argv) {
#if !defined(GIRAFFA_HAS_SESSION_IPC)
  (void)argc, (void)argv;
  std::cerr << "[giraffa_viewer] Built without IPC support.\n";
  return 1;
#else
  const char *display = std::getenv("GIRAFFA_DISPLAY");
  std::string socket_path = display != nullptr && *display != '\0' ? display : "/tmp/giraffa-display.sock";
  std::string path;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg = argv[i];
    if (arg == "--socket" && i + 1 < argc) socket_path = argv[++i];
    else path = arg.starts_with("file://") ? arg.substr(7) : arg;
  }

  auto channel = ipc::connect_session(socket_path);
  if (!channel) {
    std::cerr << "[giraffa_viewer] Failed to connect to " << socket_path << "\n";
    return 1;
  }
  display::Connection connection(std::move(channel), ipc::create_session_shm_allocator());
  if (!connection.handshake("giraffa-viewer")) {
    std::cerr << "[giraffa_viewer] Handshake failed.\n";
    return 1;
  }
  display::SurfaceCreateDesc desc;
  desc.mode = protocol::SurfaceMode::Document;
  desc.role = protocol::SurfaceRole::Toplevel;
  desc.decoration = protocol::DecorationMode::Themed;
  desc.width = 900;
  desc.height = 620;
  desc.title = "Pictures";
  desc.app_id = "giraffa-viewer";
  desc.want_raw_input = true;
  auto surface = connection.create_surface(desc);
  if (!surface) {
    std::cerr << "[giraffa_viewer] create_surface failed.\n";
    return 1;
  }
  int code = 0;
  {
    Viewer viewer(connection, std::move(*surface), desc.width, desc.height);
    code = viewer.run(path);
  }
  connection.close();
  return code;
#endif
}
