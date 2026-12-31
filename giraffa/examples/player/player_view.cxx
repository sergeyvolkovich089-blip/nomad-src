#include "player_view.hxx"

#include <giraffa/ui/text_field.hxx>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <sstream>

namespace giraffa::player {

using ui::escape_html;

namespace {

constexpr int kPad = 16;
constexpr int kTime = 50;       ///< the numbers beside the bar
constexpr int kSeekTop = 128;   ///< the middle of the bar
constexpr int kButtonsTop = 146;
constexpr int kVolumeWidth = 84;
constexpr int kReach = 10;      ///< how far beside a bar a hand still has it
constexpr int kEdge = 14;       ///< the list's bar, at the right
constexpr int kListPad = 6;     ///< above the first track and under the last

constexpr std::string_view kCss = R"(
.pl-head { position: absolute; left: 0; top: 0; width: 100%; height: 204px; background: var(--giraffa-surface); border-bottom: 1px solid var(--giraffa-border); }
.pl-head div { position: absolute; }
.pl-head svg { display: block; }
.pl-cover { left: 16px; top: 16px; width: 96px; height: 96px; border-radius: 8px; overflow: hidden; background: linear-gradient(135deg, var(--giraffa-win-primary), var(--giraffa-accent)); color: var(--giraffa-on-win-primary); }
.pl-cover svg { margin: 24px; }
.pl-title, .pl-artist, .pl-album { left: 128px; overflow: hidden; white-space: nowrap; }
.pl-title { top: 24px; height: 26px; font-size: 18px; font-weight: 700; color: var(--giraffa-fg); }
.pl-artist { top: 54px; height: 20px; font-size: 13px; color: var(--giraffa-fg); }
.pl-album { top: 76px; height: 34px; font-size: var(--giraffa-text-body, 12px); color: var(--giraffa-muted); }
.pl-album.bad { color: var(--giraffa-danger-text); white-space: normal; }
.pl-time { top: 120px; width: 44px; height: 16px; font-size: var(--giraffa-text-small, 11px); color: var(--giraffa-muted); }
.pl-time.all { text-align: right; }
.pl-bar { height: 4px; border-radius: 2px; background: var(--giraffa-surface-active); }
.pl-fill { left: 0; top: 0; height: 4px; border-radius: 2px; background: var(--giraffa-win-primary); }
.pl-knob { width: 12px; height: 12px; border-radius: 6px; background: var(--giraffa-win-primary); }
.pl-btn { top: 154px; width: 32px; height: 32px; border-radius: 16px; color: var(--giraffa-fg); }
.pl-btn:hover { background: var(--giraffa-surface-hover); }
.pl-btn:active { background: var(--giraffa-surface-active); }
.pl-btn svg { margin: 7px; }
.pl-btn.soft { color: var(--giraffa-muted); }
.pl-btn.soft.on { color: var(--giraffa-win-accent-text); background: var(--giraffa-win-tint); }
.pl-play { top: 148px; width: 44px; height: 44px; border-radius: 22px; background: var(--giraffa-win-primary); color: var(--giraffa-on-win-primary); }
.pl-play:hover { opacity: 0.9; }
.pl-play svg { margin: 11px; }

.pl-page { position: absolute; left: 0; top: 0; width: 100%; overflow: hidden; background: var(--giraffa-page); color: var(--giraffa-fg); }
.pl-list { position: absolute; left: 0; top: 205px; overflow: hidden; }
.pl-row { position: absolute; left: 8px; height: 44px; border-radius: var(--giraffa-radius-control, 5px); }
.pl-row div { position: absolute; overflow: hidden; white-space: nowrap; }
.pl-row:hover { background: var(--giraffa-surface-hover); }
.pl-row.now, .pl-row.now:hover { background: var(--giraffa-win-tint); }
.pl-no { left: 4px; top: 14px; width: 34px; height: 16px; text-align: right; font-size: var(--giraffa-text-small, 11px); color: var(--giraffa-muted); }
.pl-name { left: 48px; top: 5px; height: 18px; font-size: 13px; color: var(--giraffa-fg); }
.pl-name.alone { top: 13px; }
.pl-row.now .pl-name { font-weight: 700; }
.pl-row.bad .pl-name { color: var(--giraffa-muted); text-decoration: line-through; }
.pl-by { left: 48px; top: 24px; height: 16px; font-size: var(--giraffa-text-small, 11px); color: var(--giraffa-muted); }
.pl-len { top: 14px; width: 52px; height: 16px; text-align: right; font-size: var(--giraffa-text-small, 11px); color: var(--giraffa-muted); }
.pl-thumb { position: absolute; width: 6px; border-radius: 3px; background: var(--giraffa-surface-active); }
.pl-thumb:hover { background: var(--giraffa-muted); }

.pl-none { flex-grow: 1; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 12px; padding: 24px; text-align: center; }
.pl-none-title { font-size: var(--giraffa-text-title, 15px); font-weight: 700; }
.pl-none-text { color: var(--giraffa-muted); max-width: 380px; }
)";

std::string drawing(int size, std::string_view inside) {
  const std::string n = std::to_string(size);
  return "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"" + n + "\" height=\"" + n + "\" viewBox=\"0 0 24 24\">" + std::string(inside) + "</svg>";
}

constexpr std::string_view kPlay = R"(<path d="M7 4l13 8-13 8z" fill="currentColor"/>)";
constexpr std::string_view kPause = R"(<path d="M6 4h4v16H6zM14 4h4v16h-4z" fill="currentColor"/>)";
constexpr std::string_view kNext = R"(<path d="M5 5l11 7-11 7z" fill="currentColor"/><path d="M17 5h2.500v14H17z" fill="currentColor"/>)";
constexpr std::string_view kPrevious = R"(<path d="M19 5L8 12l11 7z" fill="currentColor"/><path d="M4.500 5H7v14H4.500z" fill="currentColor"/>)";
constexpr std::string_view kShuffle =
    R"(<path d="M2 18h3.500c1.600 0 3-.8 3.900-2.100l5.200-7.800C15.500 6.800 16.900 6 18.500 6H22M2 6h3.500c1.600 0 3 .8 3.900 2.100M14.600 15.900c.9 1.300 2.300 2.100 3.900 2.100H22M18.500 2.500L22 6l-3.500 3.500M18.500 14.500L22 18l-3.500 3.500" fill="none" stroke="currentColor" stroke-width="2"/>)";
constexpr std::string_view kRepeat =
    R"(<path d="M17 2l4 4-4 4M3 11V9.500C3 7.600 4.600 6 6.500 6H21M7 22l-4-4 4-4M21 13v1.500c0 1.900-1.600 3.500-3.500 3.500H3" fill="none" stroke="currentColor" stroke-width="2"/>)";
constexpr std::string_view kOnce = R"(<path d="M10.500 10.500l2-1v5.500" fill="none" stroke="currentColor" stroke-width="2"/>)";
constexpr std::string_view kLoud =
    R"(<path d="M3 9h4l5-4.500v15L7 15H3z" fill="currentColor"/><path d="M15.500 8.500c1.900 1.900 1.900 5.100 0 7M18.500 5.500c3.600 3.600 3.600 9.400 0 13" fill="none" stroke="currentColor" stroke-width="2"/>)";
constexpr std::string_view kMute =
    R"(<path d="M3 9h4l5-4.500v15L7 15H3z" fill="currentColor"/><path d="M16 9l6 6M22 9l-6 6" fill="none" stroke="currentColor" stroke-width="2"/>)";
constexpr std::string_view kNote =
    R"(<path d="M9 18V5l12-2v13" fill="none" stroke="currentColor" stroke-width="1.800"/><circle cx="6" cy="18" r="3" fill="none" stroke="currentColor" stroke-width="1.800"/><circle cx="18" cy="16" r="3" fill="none" stroke="currentColor" stroke-width="1.800"/>)";

std::string at_left(int left) { return " style=\"left: " + std::to_string(left) + "px\""; }

} // namespace

std::string time_text(double seconds) {
  const auto s = static_cast<unsigned long long>(std::clamp(seconds, 0.0, 3.6e6));
  char out[40];
  if (s >= 3600) (void)std::snprintf(out, sizeof out, "%llu:%02llu:%02llu", s / 3600, s / 60 % 60, s % 60);
  else (void)std::snprintf(out, sizeof out, "%llu:%02llu", s / 60, s % 60);
  return out;
}

std::string_view PlayerView::css() { return kCss; }

bool PlayerView::resize(std::uint32_t width, std::uint32_t height) {
  const int w = std::max(static_cast<int>(width), 360), h = std::max(static_cast<int>(height), kHeader + 1 + kRow);
  if (w == m_Width && h == m_Height) return false;
  m_Width = w;
  m_Height = h;
  return true;
}

double PlayerView::most() const {
  return std::max(0.0, static_cast<double>(m_Tracks) * kRow + 2 * kListPad - list_height());
}

int PlayerView::thumb() const {
  if (most() <= 0) return 0;
  return std::max(28, static_cast<int>(list_height() * (list_height() / (list_height() + most()))));
}

void PlayerView::scroll_to(double part) { m_Top = part * most(); }

void PlayerView::reveal(std::size_t track, bool middle) {
  const double at = kListPad + static_cast<double>(track) * kRow;
  if (middle) m_Top = at + kRow / 2.0 - list_height() / 2.0;
  else m_Top = std::clamp(m_Top, at + kRow - list_height(), at);
}

PlayerView::Strip PlayerView::strip(Bar bar) const {
  // Along the list the thumb's own height is no way.
  if (bar == Bar::List) return {kHeader + 1 + thumb() / 2, std::max(1, list_height() - thumb()), m_Width - kEdge / 2};
  if (bar == Bar::Volume) {
    // Shorter in a narrow window, where the buttons in the middle need the room.
    const int width = std::min(kVolumeWidth, m_Width / 2 - 120);
    return {m_Width - kPad - width, width, kButtonsTop + 24};
  }
  return {kPad + kTime, m_Width - 2 * (kPad + kTime), kSeekTop};
}

PlayerView::Bar PlayerView::bar_at(double x, double y) const {
  if (y > kHeader) return x >= m_Width - kEdge && thumb() > 0 ? Bar::List : Bar::None;
  for (const Bar bar : {Bar::Seek, Bar::Volume}) {
    const Strip s = strip(bar);
    if (std::abs(y - s.top) <= kReach && x >= s.left - kReach / 2 && x <= s.left + s.width + kReach / 2) return bar;
  }
  return Bar::None;
}

double PlayerView::along(Bar bar, double x, double y) const {
  const Strip s = strip(bar);
  return std::clamp(((bar == Bar::List ? y : x) - s.left) / s.width, 0.0, 1.0);
}

std::ptrdiff_t PlayerView::row_of(std::string_view id) {
  if (id.size() < 3 || id[1] != '-' || (id[0] != 't' && id[0] != 'n')) return -1;
  std::ptrdiff_t i = -1;
  const auto end = id.data() + id.size();
  const auto [stop, error] = std::from_chars(id.data() + 2, end, i);
  return error == std::errc{} && stop == end && i >= 0 ? i : -1;
}

PlayerView::Shown PlayerView::shown(const Playlist &list, const Look &look) {
  Shown s;
  m_Tracks = list.tracks().size();
  m_Top = std::clamp(m_Top, 0.0, most());
  const int top = static_cast<int>(m_Top), width = m_Width - 8 - (thumb() > 0 ? kEdge : 8);
  for (std::size_t i = static_cast<std::size_t>(std::max(0, top - kListPad) / kRow); i < m_Tracks; ++i) {
    const int y = kListPad + static_cast<int>(i) * kRow - top;
    if (y >= list_height()) break;
    const Track &t = list.tracks()[i];
    const std::string n = std::to_string(i), wide = "\" style=\"width: " + std::to_string(width - 48 - 64) + "px\">";
    s.rows += "<div id=\"t-" + n + "\" class=\"pl-row" + (i == list.at() ? " now" : "") + (t.bad ? " bad" : "") + "\" style=\"top: " +
              std::to_string(y) + "px; width: " + std::to_string(width) + "px\"><div class=\"pl-no\">" + std::to_string(i + 1) +
              "</div><div id=\"n-" + n + "\" class=\"pl-name" + (t.artist.empty() ? " alone" : "") + wide + escape_html(t.title) + "</div>";
    if (!t.artist.empty()) s.rows += "<div class=\"pl-by" + wide + escape_html(t.artist) + "</div>";
    if (t.seconds > 0) s.rows += "<div class=\"pl-len\" style=\"left: " + std::to_string(width - 60) + "px\">" + time_text(t.seconds) + "</div>";
    s.rows += "</div>";
  }
  s.thumb = kHeader + 1 + static_cast<int>((list_height() - thumb()) * (most() > 0 ? m_Top / most() : 0));
  if (!list.empty()) {
    s.title = list.now().title;
    s.artist = list.now().artist;
    s.album = look.note.empty() ? list.now().album : look.note;
  }
  s.bad = look.bad && !look.note.empty();
  s.cover = look.cover.empty() ? drawing(48, kNote)
                               : "<img src=\"" + escape_html(look.cover) + "\" width=\"96\" height=\"96\" />";
  s.play = drawing(22, look.playing ? kPause : kPlay);
  s.at = time_text(look.position);
  if (look.seconds > 0) s.all = (look.exact ? "" : "~") + time_text(look.seconds);
  s.repeat = drawing(18, std::string(kRepeat) + (look.repeat == Repeat::One ? std::string(kOnce) : ""));
  s.repeats = look.repeat != Repeat::None;
  s.shuffle = look.shuffle;
  s.sound = drawing(18, look.muted || look.volume <= 0 ? kMute : kLoud);
  const auto part = [&](Bar bar, double of) { return static_cast<int>(std::lround(strip(bar).width * std::clamp(of, 0.0, 1.0))); };
  s.seek = part(Bar::Seek, look.seconds > 0 ? look.position / look.seconds : 0);
  s.volume = part(Bar::Volume, look.muted ? 0 : look.volume);
  return s;
}

std::string PlayerView::html(const Playlist &list, const Look &look) {
  if (list.empty()) {
    return "<div class=\"g-app\"><div class=\"pl-none\"><div class=\"pl-none-title\">" +
           escape_html(look.note.empty() ? std::string("No music") : look.note) +
           "</div><div class=\"pl-none-text\">Choose a file, and the others of its folder come with it, or a whole folder.</div>"
           "<div class=\"g-row\"><div id=\"file\" class=\"g-btn g-btn-primary\">Choose a file</div>"
           "<div id=\"folder\" class=\"g-btn\">Choose a folder</div></div></div></div>";
  }
  m_Shown = shown(list, look);
  const Shown &s = m_Shown;
  std::ostringstream h;
  const auto bar = [&](Bar which, const char *id, int fill) {
    const Strip at = strip(which);
    h << "<div class=\"pl-bar\" style=\"left: " << at.left << "px; top: " << at.top - 2 << "px; width: " << at.width << "px\">"
      << "<div id=\"" << id << "-fill\" class=\"pl-fill\" style=\"width: " << fill << "px\"></div>"
      << "<div id=\"" << id << "-knob\" class=\"pl-knob\" style=\"left: " << fill - 6 << "px; top: -4px\"></div></div>";
  };
  const auto button = [&](const char *id, const std::string &look_of, int left, const std::string &inside) {
    h << "<div id=\"" << id << "\" class=\"" << look_of << "\"" << at_left(left) << ">" << inside << "</div>";
  };
  const std::string room = " style=\"width: " + std::to_string(m_Width - 128 - kPad) + "px\"";
  const int middle = m_Width / 2;
  h << "<div class=\"pl-page\" style=\"height: " << m_Height << "px\"><div id=\"list\" class=\"pl-list\" style=\"width: " << m_Width
    << "px; height: " << list_height() << "px\">" << s.rows << "</div>";
  if (thumb() > 0) {
    h << "<div id=\"thumb\" class=\"pl-thumb\" style=\"left: " << m_Width - 10 << "px; top: " << s.thumb << "px; height: " << thumb() << "px\"></div>";
  }
  h << "<div class=\"pl-head\"><div id=\"cover\" class=\"pl-cover\">" << s.cover << "</div>"
    << "<div id=\"title\" class=\"pl-title\"" << room << ">" << escape_html(s.title) << "</div>"
    << "<div id=\"artist\" class=\"pl-artist\"" << room << ">" << escape_html(s.artist) << "</div>"
    << "<div id=\"album\" class=\"pl-album" << (s.bad ? " bad" : "") << "\"" << room << ">" << escape_html(s.album) << "</div>"
    << "<div id=\"at\" class=\"pl-time\"" << at_left(kPad) << ">" << s.at << "</div>"
    << "<div id=\"all\" class=\"pl-time all\"" << at_left(m_Width - kPad - 44) << ">" << s.all << "</div>";
  bar(Bar::Seek, "seek", s.seek);
  button("shuffle", s.shuffle ? "pl-btn soft on" : "pl-btn soft", kPad - 6, drawing(18, kShuffle));
  button("repeat", s.repeats ? "pl-btn soft on" : "pl-btn soft", kPad + 30, s.repeat);
  button("previous", "pl-btn", middle - 22 - 8 - 32, drawing(18, kPrevious));
  button("play", "pl-play", middle - 22, s.play);
  button("next", "pl-btn", middle + 22 + 8, drawing(18, kNext));
  button("mute", "pl-btn soft", strip(Bar::Volume).left - 38, s.sound);
  bar(Bar::Volume, "volume", s.volume);
  h << "</div></div>";
  return h.str();
}

std::vector<Change> PlayerView::changes(const Playlist &list, const Look &look) {
  std::vector<Change> out;
  if (list.empty()) return out;
  using Kind = Change::Kind;
  Shown s = shown(list, look);
  const auto differs = [&](Kind kind, const char *id, std::string Shown::*what) {
    if (s.*what != m_Shown.*what) out.push_back({kind, id, {}, s.*what, false});
  };
  const auto turned = [&](const char *id, const char *name, bool Shown::*what) {
    if (s.*what != m_Shown.*what) out.push_back({Kind::Class, id, name, {}, s.*what});
  };
  const auto moved = [&](const char *id, int Shown::*what) {
    if (s.*what == m_Shown.*what) return;
    out.push_back({Kind::Style, std::string(id) + "-fill", "width", std::to_string(s.*what) + "px", false});
    out.push_back({Kind::Style, std::string(id) + "-knob", "left", std::to_string(s.*what - 6) + "px", false});
  };
  differs(Kind::Html, "list", &Shown::rows);
  if (s.thumb != m_Shown.thumb) out.push_back({Kind::Style, "thumb", "top", std::to_string(s.thumb) + "px", false});
  differs(Kind::Html, "cover", &Shown::cover);
  differs(Kind::Text, "title", &Shown::title);
  differs(Kind::Text, "artist", &Shown::artist);
  differs(Kind::Text, "album", &Shown::album);
  turned("album", "bad", &Shown::bad);
  differs(Kind::Text, "at", &Shown::at);
  differs(Kind::Text, "all", &Shown::all);
  moved("seek", &Shown::seek);
  differs(Kind::Html, "play", &Shown::play);
  turned("shuffle", "on", &Shown::shuffle);
  turned("repeat", "on", &Shown::repeats);
  differs(Kind::Html, "repeat", &Shown::repeat);
  differs(Kind::Html, "mute", &Shown::sound);
  moved("volume", &Shown::volume);
  m_Shown = std::move(s);
  return out;
}

} // namespace giraffa::player
