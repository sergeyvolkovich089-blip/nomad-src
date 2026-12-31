// The music player: a sound file the system's datatypes know, with those
// beside it in its folder, or a whole folder.

#include "cover.hxx"
#include "player_view.hxx"
#include "playlist.hxx"

#include <foundation/files.hxx>
#include <foundation/player.hxx>
#include <foundation/preferences.hxx>
#include <foundation/run_loop.hxx>
#include <giraffa/display/connection.hxx>
#include <giraffa/display/surface.hxx>
#include <giraffa/input/events.hxx>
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
#include <tuple>
#include <utility>
#include <vector>

#if defined(GIRAFFA_HAS_SESSION_IPC)

namespace {

using namespace giraffa;
using namespace std::chrono_literals;
using player::PlayerView;
using player::Repeat;
using player::Track;
using foundation::SoundPlayer;

constexpr double kSkip = 5;       ///< seconds: an arrow
constexpr double kLouder = 0.05;  ///< an arrow up
constexpr double kWheel = 2.5;    ///< pixels for what a wheel tells, as pages do
constexpr double kBegun = 3;      ///< seconds after which "previous" begins the sound again
constexpr std::size_t kLooked = 8; ///< files at a time, for their titles
constexpr auto kTold = 8s;         ///< a trouble is shown
constexpr std::uint64_t kPickFile = 1, kPickFolder = 2;

class Player {
public:
  Player(display::Connection &connection, display::Surface surface, std::uint32_t width, std::uint32_t height)
      : m_Connection(connection), m_Surface(std::move(surface)) {
    (void)m_View.resize(width, height);
    m_Look.volume = std::clamp(m_Kept.get<double>("volume", 0.7), 0.0, 1.0);
    m_Look.shuffle = m_Kept.get<bool>("shuffle", false);
    const auto repeat = m_Kept.get("repeat", "none");
    m_Look.repeat = repeat == "all" ? Repeat::All : repeat == "one" ? Repeat::One : Repeat::None;
    m_Sound.set_volume(m_Look.volume);
    m_Sound.on_change(m_Loop, [this] { sounded(); });

    display::EventCallbacks on;
    on.on_configure = [this](const display::ConfigureInfo &info) {
      if (info.surface_id != m_Surface.id()) return;
      (void)m_Surface.ack_configure(info.serial);
      if (info.width != 0 && info.height != 0 && m_View.resize(info.width, info.height)) m_Whole = true;
      (void)m_Surface.commit(m_Token++);
    };
    on.on_surface_closed = [this](display::SurfaceId id) {
      if (id == m_Surface.id()) m_Loop.stop();
    };
    on.on_input_event = [this](const protocol::InputEvent &event) { input(event); };
    on.on_ui_event = [this](const display::UiEventInfo &event) {
      if (event.kind == protocol::UiEventKind::Click) press(event.target_id);
    };
    on.on_titlebar_widget_activated = [this](const display::TitlebarWidgetActivatedInfo &info) { press(info.widget_id); };
    // Chosen here, or opened by the desktop while this window is there.
    on.on_file_picked = [this](std::uint64_t, const std::string &uri) {
      if (uri.starts_with("file://")) open(uri.substr(7));
    };
    m_Connection.set_callbacks(std::move(on));
  }

  ~Player() {
    ++m_Wanted;
    ++m_List;
    m_Surface.destroy();
  }

  int run(const std::string &path) {
    m_Loop.set_wait([this](int ms) {
      const auto status = m_Connection.poll_once(std::min(ms, 50));
      if (status == ipc::TransportStatus::Closed || status == ipc::TransportStatus::Error || !m_Connection.is_open()) return false;
      (void)m_Connection.dispatch_pending();
      show();
      return true;
    });
    std::vector<objects::LiveWidget> widgets;
    for (const auto &[id, label, hint] : {std::tuple("file", "File", "Open a file (Ctrl+O)"), std::tuple("folder", "Folder", "Open a folder (Ctrl+D)")}) {
      objects::LiveWidget w;
      w.widget_id = id;
      w.slot = 2;
      w.label = label;
      w.tooltip = hint;
      widgets.push_back(std::move(w));
    }
    (void)m_Surface.set_titlebar_widgets(widgets);
    const auto passing = m_Loop.every(200ms, [this] {
      if (const auto now = m_Sound.status(); now.state == SoundPlayer::State::Playing && m_Held != PlayerView::Bar::Seek) {
        m_Look.position = now.position;
      }
      // Trouble with a track before this one has been read by now.
      if (m_Look.bad && m_Look.playing && std::chrono::steady_clock::now() - m_Told > kTold) quiet();
    });
    if (!path.empty()) open(path);
    show();
    m_Loop.run();
    return 0;
  }

private:
  // ---- The list ----

  void open(const std::string &path) {
    const auto wanted = ++m_Asked;
    m_Files.run(
        m_Loop, [path] { return player::Playlist::from(path); },
        [this, wanted, path](player::Playlist list) {
          if (wanted != m_Asked) return;
          if (list.empty()) {
            trouble("There is no music in " + foundation::files::name_of(path));
            m_Whole = m_Whole || m_Playlist.empty();
            return;
          }
          ++m_List;
          m_Playlist = std::move(list);
          m_Playlist.shuffle(m_Look.shuffle);
          m_Whole = true;
          m_View.reveal(m_Playlist.at(), true);
          start(true);
          read_titles(0);
        });
  }

  struct Told {
    std::size_t i = 0;
    std::string title, artist, album;
    double seconds = 0;
    bool bad = false;
  };

  static Told look_into(std::size_t i, const std::string &path) {
    Told t{.i = i};
    const auto o = foundation::DataTypes::shared().open(path);
    const auto sound = o ? foundation::object_cast<foundation::SoundObject>(*o) : nullptr;
    if (!sound) {
      t.bad = true;
      return t;
    }
    t.title = sound->title();
    t.artist = sound->artist();
    t.album = sound->album();
    t.seconds = sound->seconds();
    return t;
  }

  void tell(const Told &t) {
    Track &track = m_Playlist.track(t.i);
    if (!t.title.empty()) track.title = t.title;
    track.artist = t.artist;
    track.album = t.album;
    // What a player has heard to its end it knows better.
    if (t.seconds > 0 && !track.known) track.seconds = t.seconds;
    track.known = true;
    track.bad = track.bad || t.bad;
  }

  /// Some files at a time, so that a sound that is asked for need not wait.
  void read_titles(std::size_t from) {
    const auto wanted = m_List.load();
    std::vector<std::pair<std::size_t, std::string>> some;
    for (; from < m_Playlist.tracks().size() && some.size() < kLooked; ++from) {
      if (!m_Playlist.tracks()[from].known) some.emplace_back(from, m_Playlist.tracks()[from].path);
    }
    if (some.empty()) return;
    m_Titles.run(
        m_Loop,
        [this, wanted, some] {
          std::vector<Told> out;
          for (const auto &[i, path] : some) {
            if (m_List != wanted) break;
            out.push_back(look_into(i, path));
          }
          return out;
        },
        [this, wanted, from](const std::vector<Told> &told) {
          if (wanted != m_List) return;
          for (const auto &t : told) tell(t);
          read_titles(from);
        });
  }

  // ---- The sound ----

  struct Opened {
    Told told;
    foundation::Ref<foundation::SoundObject> sound;
    std::string error;
  };

  /// The track the list is at.
  void start(bool play) {
    const auto wanted = ++m_Wanted;
    m_Sound.close();
    const std::size_t i = m_Playlist.at();
    if (play) m_View.reveal(i, false);
    m_Look.playing = play;
    m_Look.position = 0;
    m_Look.seconds = m_Playlist.now().seconds;
    m_Look.exact = true;
    quiet();
    label();
    m_Files.run(
        m_Loop,
        [this, wanted, i, path = m_Playlist.now().path]() -> Opened {
          Opened out;
          if (m_Wanted != wanted) return out;
          const auto o = foundation::DataTypes::shared().open(path);
          out.sound = o ? foundation::object_cast<foundation::SoundObject>(*o) : nullptr;
          if (!out.sound) {
            out.error = o ? "it is no sound this system knows" : reason(o.error());
            return out;
          }
          out.told = {i, out.sound->title(), out.sound->artist(), out.sound->album(), out.sound->seconds(), false};
          return out;
        },
        [this, wanted](const Opened &opened) {
          if (wanted != m_Wanted) return;
          if (!opened.sound) return failed(opened.error);
          tell(opened.told);
          m_Sound.open(opened.sound->source(), m_Look.playing, m_Look.position);
          label();
          look_for_cover(opened.sound);
        });
  }

  /// A large picture takes its time, and the sound does not wait for it.
  void look_for_cover(const foundation::Ref<foundation::SoundObject> &sound) {
    const auto wanted = m_Wanted.load();
    m_Titles.run(
        m_Loop,
        [this, wanted, sound, path = m_Playlist.now().path] {
          return m_Wanted == wanted ? player::cover_of(*sound, path, 2 * PlayerView::kCover) : foundation::Data{};
        },
        [this, wanted](const foundation::Data &cover) {
          if (wanted == m_Wanted) set_cover(cover);
        });
  }

  static std::string reason(const foundation::Error &error) {
    using Kind = foundation::Error::Kind;
    switch (error.kind) {
    case Kind::NotFound: return "the file is not there any more";
    case Kind::Denied: return "this program may not read the file";
    case Kind::BadData: return "the file is damaged";
    case Kind::Unsupported: return "it is no sound this system knows";
    default: return error.message;
    }
  }

  /// This track is none; on to the next.
  void failed(const std::string &why) {
    const std::string name = m_Playlist.now().title;
    m_Playlist.track(m_Playlist.at()).bad = true;
    const bool more = m_Look.playing && m_Playlist.next(m_Look.repeat, true);
    if (more) start(true);
    else stop();
    trouble(name + " cannot be played: " + why);
  }

  void trouble(std::string what) {
    if (!what.empty() && what[0] >= 'a' && what[0] <= 'z') what[0] = static_cast<char>(what[0] - 'a' + 'A');
    m_Look.note = std::move(what);
    m_Look.bad = true;
    m_Told = std::chrono::steady_clock::now();
  }
  void quiet() {
    m_Look.note.clear();
    m_Look.bad = false;
  }

  void stop() {
    ++m_Wanted;
    m_Look.playing = false;
    m_Look.position = 0;
  }

  /// The player has said that something is another way now.
  void sounded() {
    const SoundPlayer::Status now = m_Sound.status();
    using State = SoundPlayer::State;
    if (m_Playlist.empty()) return;
    if (now.seconds > 0) {
      m_Look.seconds = now.seconds;
      m_Look.exact = now.exact;
      if (now.exact) m_Playlist.track(m_Playlist.at()).seconds = now.seconds;
    }
    if (now.state == State::Failed) {
      if (!now.output) return failed(reason(now.error));
      m_Look.playing = false;
      trouble(now.error.message);
    } else if (now.state == State::Ended) {
      if (m_Playlist.next(m_Look.repeat, true)) return start(true);
      // The list is over: at its beginning again, and quiet.
      m_Playlist.pick(0);
      start(false);
    }
  }

  void set_cover(const foundation::Data &picture) {
    if (picture == m_Cover) return; // the album goes on
    m_Cover = picture;
    const std::string before = std::exchange(m_Look.cover, {});
    if (!picture.empty()) {
      m_Look.cover = "player://cover/" + std::to_string(++m_Covers);
      (void)m_Surface.register_resource_inline(m_Look.cover, protocol::ResourceKind::Image, picture);
    }
    if (!before.empty()) m_Gone.push_back(before);
  }

  // ---- The window ----

  void show() {
    if (m_Whole) {
      (void)m_Surface.load_document(m_View.html(m_Playlist, m_Look), PlayerView::css());
    } else {
      const auto changes = m_View.changes(m_Playlist, m_Look);
      if (changes.empty()) return;
      auto patch = m_Surface.begin_patch();
      for (const auto &c : changes) {
        using Kind = player::Change::Kind;
        switch (c.kind) {
        case Kind::Text: patch.set_text(c.id, c.value); break;
        case Kind::Html: patch.set_inner_html(c.id, c.value); break;
        case Kind::Style: patch.set_inline_style(c.id, c.name, c.value); break;
        case Kind::Class: patch.toggle_class(c.id, c.name, c.on); break;
        }
      }
      (void)patch.send();
    }
    m_Whole = false;
    (void)m_Surface.commit(m_Token++);
    for (const auto &uri : std::exchange(m_Gone, {})) (void)m_Surface.unregister_resource(uri);
  }

  void label() {
    const Track &t = m_Playlist.now();
    std::string title = t.artist.empty() ? t.title : t.title + " \u2014 " + t.artist;
    if (title != m_Title) (void)m_Surface.set_title(m_Title = std::move(title));
  }

  /// A button, or the key that does the same.
  void press(std::string_view what) {
    if (what == "file") return (void)m_Connection.request_file_pick(kPickFile, "Open a sound", {"audio/*"});
    if (what == "folder") return (void)m_Connection.request_file_pick(kPickFolder, "Open a folder with music", {}, true);
    if (what == "mute") {
      m_Look.muted = !m_Look.muted;
      return m_Sound.set_volume(m_Look.muted ? 0 : m_Look.volume);
    }
    if (what == "shuffle") {
      m_Look.shuffle = !m_Look.shuffle;
      m_Playlist.shuffle(m_Look.shuffle);
      return (void)m_Kept.set("shuffle", m_Look.shuffle);
    }
    if (what == "repeat") {
      m_Look.repeat = m_Look.repeat == Repeat::None ? Repeat::All : m_Look.repeat == Repeat::All ? Repeat::One : Repeat::None;
      return (void)m_Kept.set("repeat", m_Look.repeat == Repeat::All ? "all" : m_Look.repeat == Repeat::One ? "one" : "none");
    }
    if (m_Playlist.empty()) return;
    if (what == "play") {
      m_Look.playing = !m_Look.playing;
      if (!m_Look.playing) return m_Sound.pause();
      quiet();
      // The end of the list, or a track that is not opened yet.
      if (m_Playlist.now().bad) start(true);
      else m_Sound.play();
    } else if (what == "next") {
      if (m_Playlist.next(m_Look.repeat, false)) start(true);
    } else if (what == "previous") {
      if (m_Look.position > kBegun || !m_Playlist.previous(m_Look.repeat)) return seek(0);
      start(true);
    } else if (const auto row = PlayerView::row_of(what); row >= 0 && static_cast<std::size_t>(row) < m_Playlist.tracks().size()) {
      m_Playlist.track(static_cast<std::size_t>(row)).bad = false; // it may be there again
      m_Playlist.pick(static_cast<std::size_t>(row));
      start(true);
    }
  }

  void seek(double to) {
    if (m_Playlist.empty()) return;
    m_Look.position = std::clamp(to, 0.0, m_Look.seconds > 0 ? m_Look.seconds : to);
    m_Sound.seek(m_Look.position);
  }

  void set_volume(double volume) {
    m_Look.volume = std::clamp(volume, 0.0, 1.0);
    m_Look.muted = false;
    m_Sound.set_volume(m_Look.volume);
  }

  void input(const protocol::InputEvent &event) {
    using Bar = PlayerView::Bar;
    if (const auto *key = event.payload_as_KeyEvent()) {
      const auto code = static_cast<input::KeyCode>(key->key());
      if (key->state() != protocol::KeyState::Released) {
        this->key(code, key->modifiers(), key->state() == protocol::KeyState::Repeat);
      } else if (code == input::KeyCode::Up || code == input::KeyCode::Down) {
        (void)m_Kept.set("volume", m_Look.volume);
      }
    } else if (const auto *button = event.payload_as_PointerButton()) {
      if (button->button() != static_cast<std::uint32_t>(input::MouseButton::Left) || button->pos() == nullptr) return;
      if (button->state() == protocol::ButtonState::Pressed) {
        m_Held = m_Playlist.empty() ? Bar::None : m_View.bar_at(button->pos()->x(), button->pos()->y());
        if (m_Held == Bar::Seek && m_Look.seconds <= 0) m_Held = Bar::None;
        drag(*button->pos());
      } else {
        drag(*button->pos());
        let_go();
      }
    } else if (const auto *move = event.payload_as_PointerMove()) {
      if (move->pos() != nullptr) drag(*move->pos());
    } else if (const auto *scroll = event.payload_as_PointerScroll()) {
      m_View.scroll_by(scroll->delta_y() * kWheel);
    } else if (event.payload_type() == protocol::RawInputPayload::FocusEvent) {
      let_go();
    }
  }

  void drag(const protocol::PointF &at) {
    using Bar = PlayerView::Bar;
    if (m_Held == Bar::None) return;
    const double to = m_View.along(m_Held, at.x(), at.y());
    // The sound follows when the hand lets go, the volume at once.
    if (m_Held == Bar::Seek) m_Look.position = to * m_Look.seconds;
    else if (m_Held == Bar::Volume) set_volume(to);
    else m_View.scroll_to(to);
  }

  void let_go() {
    using Bar = PlayerView::Bar;
    const Bar held = std::exchange(m_Held, Bar::None);
    if (held == Bar::Seek) seek(m_Look.position);
    else if (held == Bar::Volume) (void)m_Kept.set("volume", m_Look.volume);
  }

  void key(input::KeyCode key, std::uint32_t modifiers, bool again) {
    using input::KeyCode;
    if ((modifiers & input::ModControl) != 0) {
      if (!again && key == KeyCode::O) press("file");
      if (!again && key == KeyCode::D) press("folder");
      return;
    }
    if (key == KeyCode::Left) return seek(m_Look.position - kSkip);
    if (key == KeyCode::Right) return seek(m_Look.position + kSkip);
    if (key == KeyCode::Up || key == KeyCode::Down) {
      return set_volume(m_Look.volume + (key == KeyCode::Up ? kLouder : -kLouder));
    }
    if (again) return;
    switch (key) {
    case KeyCode::Space: return press("play");
    case KeyCode::PageDown:
    case KeyCode::N: return press("next");
    case KeyCode::PageUp:
    case KeyCode::P: return press("previous");
    case KeyCode::Home: return seek(0);
    case KeyCode::M: return press("mute");
    case KeyCode::R: return press("repeat");
    case KeyCode::S: return press("shuffle");
    default: return;
    }
  }

  display::Connection &m_Connection;
  display::Surface m_Surface;
  std::uint64_t m_Token = 1;
  foundation::Preferences m_Kept{"giraffa-player"};

  PlayerView m_View;
  player::Look m_Look;
  player::Playlist m_Playlist;
  bool m_Whole = true;              ///< the page has to be made anew
  PlayerView::Bar m_Held = PlayerView::Bar::None;
  std::string m_Title;
  foundation::Data m_Cover;
  std::vector<std::string> m_Gone; ///< covers no page shows any more
  std::uint64_t m_Covers = 0;

  std::chrono::steady_clock::time_point m_Told;
  std::uint64_t m_Asked = 0;                           ///< for a list
  std::atomic<std::uint64_t> m_List = 0, m_Wanted = 0; ///< the list that is there, the track
  foundation::RunLoop m_Loop;
  SoundPlayer m_Sound;
  foundation::TaskQueue m_Titles; ///< and covers
  foundation::TaskQueue m_Files; ///< the last two: their work is over before the rest goes
};

} // namespace

#endif

int main(int argc, char **argv) {
#if !defined(GIRAFFA_HAS_SESSION_IPC)
  (void)argc, (void)argv;
  std::cerr << "[giraffa_player] Built without IPC support.\n";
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
    std::cerr << "[giraffa_player] Failed to connect to " << socket_path << "\n";
    return 1;
  }
  display::Connection connection(std::move(channel), ipc::create_session_shm_allocator());
  if (!connection.handshake("giraffa-player")) {
    std::cerr << "[giraffa_player] Handshake failed.\n";
    return 1;
  }
  display::SurfaceCreateDesc desc;
  desc.mode = protocol::SurfaceMode::Document;
  desc.role = protocol::SurfaceRole::Toplevel;
  desc.decoration = protocol::DecorationMode::Themed;
  desc.width = 520;
  desc.height = 640;
  desc.title = "Music";
  desc.app_id = "giraffa-player";
  desc.want_raw_input = true;
  auto surface = connection.create_surface(desc);
  if (!surface) {
    std::cerr << "[giraffa_player] create_surface failed.\n";
    return 1;
  }
  int code = 0;
  {
    Player player(connection, std::move(*surface), desc.width, desc.height);
    code = player.run(path);
  }
  connection.close();
  return code;
#endif
}
