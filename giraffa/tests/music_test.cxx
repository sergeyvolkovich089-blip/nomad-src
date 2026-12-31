// The music player without its window: what it plays and in which order, the
// album's cover, and the page as the desktop lays it out. With a folder as its
// argument it leaves pictures of the page there.
#include "cover.hxx"
#include "player_view.hxx"
#include "playlist.hxx"

#include <foundation/files.hxx>
#include <giraffa/config/theme_engine.hxx>
#include <giraffa/raster/document_surface.hxx>
#include <giraffa/raster/font_engine.hxx>
#include <giraffa/raster/software_canvas.hxx>
#include <giraffa/raster/window_theme.hxx>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <vector>

namespace {

using namespace giraffa;
using namespace giraffa::player;
namespace files = foundation::files;

int g_Failed = 0;
void check(bool good, const char *what, int line) {
  if (!good) {
    ++g_Failed;
    std::cerr << "music_test.cxx:" << line << ": " << what << "\n";
  }
}
#define CHECK(x) check((x), #x, __LINE__)

std::string const kSounds = SOUND_FILES;

struct Folder {
  std::string path = (std::filesystem::temp_directory_path() / "giraffa-music-test").string();
  Folder() {
    std::filesystem::remove_all(path);
    std::filesystem::create_directories(path + "/Б/deep");
    std::filesystem::create_directories(path + "/empty");
    std::filesystem::create_directories(path + "/.hidden");
    for (const char *to : {"/one.mp3", "/two.MP3", "/Б/three.mp3", "/Б/deep/four.mp3", "/.hidden/five.mp3", "/.six.mp3"}) {
      std::filesystem::copy_file(kSounds + "cbr.mp3", path + to);
    }
    std::ofstream(path + "/read me.txt") << "no sound";
  }
  ~Folder() { std::filesystem::remove_all(path); }
};

std::vector<std::string> names(const Playlist &list) {
  std::vector<std::string> out;
  for (const auto &t : list.tracks()) out.push_back(t.title);
  return out;
}

void what_is_played() {
  using Names = std::vector<std::string>;
  CHECK(is_sound("a.mp3") && is_sound("A.FLAC") && is_sound("b.ogg") && is_sound("c.wav"));
  CHECK(!is_sound("mp3") && !is_sound("a.png") && !is_sound("a.txt"));
  const Folder folder;
  const auto all = Playlist::from(folder.path);
  CHECK((names(all) == Names{"one", "two", "three", "four"}));
  CHECK(all.at() == 0);
  const auto beside = Playlist::from(folder.path + "/two.MP3");
  CHECK((names(beside) == Names{"one", "two"}));
  CHECK(beside.at() == 1 && beside.now().path == folder.path + "/two.MP3");
  // A file that says nothing by its name, or is not shown, is alone.
  CHECK((names(Playlist::from(folder.path + "/.six.mp3")) == Names{".six"}));
  CHECK((names(Playlist::from(folder.path + "/read me.txt")) == Names{"read me"}));
  CHECK(Playlist::from(folder.path + "/empty").empty());
}

void in_which_order() {
  const Folder folder;
  auto list = Playlist::from(folder.path);
  CHECK(list.next(Repeat::None, true) && list.at() == 1);
  CHECK(list.next(Repeat::One, true) && list.at() == 1);  // again
  CHECK(list.next(Repeat::One, false) && list.at() == 2); // a hand asked
  CHECK(list.next(Repeat::None, true) && list.at() == 3);
  CHECK(!list.next(Repeat::None, true) && list.at() == 3);
  CHECK(list.next(Repeat::All, true) && list.at() == 0);
  CHECK(!list.previous(Repeat::None) && list.at() == 0);
  CHECK(list.previous(Repeat::All) && list.at() == 3);

  // What is bad is passed by; when all is, nothing moves.
  list.track(0).bad = true;
  CHECK(list.next(Repeat::All, true) && list.at() == 1);
  CHECK(!list.previous(Repeat::None) && list.at() == 1);
  for (std::size_t i = 0; i < 4; ++i) list.track(i).bad = true;
  CHECK(!list.next(Repeat::All, true) && !list.next(Repeat::One, true) && list.at() == 1);
  for (std::size_t i = 0; i < 4; ++i) list.track(i).bad = false;

  // A random order has every track once, from the present one on.
  for (int i = 0; i < 20; ++i) {
    list.pick(2);
    list.shuffle(true);
    std::set<std::size_t> heard = {list.at()};
    CHECK(list.at() == 2);
    while (list.next(Repeat::None, true)) CHECK(heard.insert(list.at()).second);
    CHECK(heard.size() == 4);
    list.pick(1);
    CHECK(list.shuffled() && !list.previous(Repeat::None));
  }
  list.shuffle(false);
  CHECK(list.at() == 1 && list.next(Repeat::None, true) && list.at() == 2);
}

void covers() {
  // The middle of a wide picture, its rows from below, three bytes a pixel.
  std::vector<std::uint8_t> wide;
  for (int y = 0; y < 2; ++y) {
    for (int x = 0; x < 6; ++x) {
      const std::uint8_t in = x >= 2 && x < 4 ? 200 : 9;
      wide.insert(wide.end(), {in, static_cast<std::uint8_t>(y * 100), 7, 255});
    }
  }
  const auto two = square(wide.data(), 6, 2, 100); // never larger than it is
  CHECK(two.size() == 54 + 2 * 8);
  CHECK(two[54] == 7 && two[55] == 100 && two[56] == 200 && two[57] == 7);
  CHECK(two[62] == 7 && two[63] == 0 && two[64] == 200);
  const auto one = square(wide.data(), 6, 2, 1);
  CHECK(one.size() == 58 && one[54] == 7 && one[55] == 50 && one[56] == 200);
  CHECK(square(nullptr, 0, 5, 10).empty());

  const Folder folder;
  const auto look = [](const std::string &path) {
    const auto o = foundation::DataTypes::shared().open(path);
    const auto sound = o ? foundation::object_cast<foundation::SoundObject>(*o) : nullptr;
    return sound ? cover_of(*sound, path, 32) : foundation::Data{};
  };
  // One in the file; one beside it, in any letters.
  CHECK(look(kSounds + "vbr.mp3").size() > 54);
  const std::string path = folder.path + "/one.mp3";
  const auto before = look(path);
  std::ofstream(folder.path + "/Cover.PNG", std::ios::binary) << "damaged";
  CHECK(look(path) == before);
  const auto bmp = square(wide.data(), 6, 2, 2);
  std::ofstream(folder.path + "/Folder.Jpg", std::ios::binary).write(reinterpret_cast<const char *>(bmp.data()), static_cast<std::streamsize>(bmp.size()));
  if (before.empty()) CHECK(look(path) == bmp);
}

void times() {
  CHECK(time_text(0) == "0:00" && time_text(-3) == "0:00" && time_text(59.99) == "0:59");
  CHECK(time_text(61) == "1:01" && time_text(3600) == "1:00:00" && time_text(3725) == "1:02:05");
  CHECK(PlayerView::row_of("t-0") == 0 && PlayerView::row_of("n-15") == 15 && PlayerView::row_of("thumb") == -1);
  CHECK(PlayerView::row_of("t-") == -1 && PlayerView::row_of("t-1x") == -1 && PlayerView::row_of("at") == -1);
  CHECK(PlayerView::row_of("t--1") == -1 && PlayerView::row_of("play") == -1);
}

/// The page as the desktop shows it.
struct Page {
  raster::FontEngine fonts;
  raster::DocumentSurface page{fonts};
  std::uint32_t w, h;
  static inline config::ThemePack theme;

  Page(std::uint32_t w, std::uint32_t h) : w(w), h(h) {
    CHECK(fonts.register_font_file("Roboto", 400, false, GIRAFFA_FONT));
    page.set_theme_css(raster::WindowTheme::from_theme_pack(theme).app_tokens_css_for("giraffa-player"));
    page.set_viewport(w, h);
  }
  void load(const std::string &html) {
    CHECK(page.load_document(html, PlayerView::css()));
    (void)page.layout();
  }
  void change(const std::vector<Change> &changes) {
    flatbuffers::FlatBufferBuilder b;
    std::vector<flatbuffers::Offset<protocol::DomPatch>> ops;
    using Op = protocol::DomPatchOp;
    for (const auto &c : changes) {
      const auto id = b.CreateString(c.id), name = b.CreateString(c.name), value = b.CreateString(c.value);
      switch (c.kind) {
      case Change::Kind::Text: ops.push_back(protocol::CreateDomPatch(b, Op::PatchSetText, protocol::CreatePatchSetText(b, id, value).Union())); break;
      case Change::Kind::Html: ops.push_back(protocol::CreateDomPatch(b, Op::PatchSetInnerHtml, protocol::CreatePatchSetInnerHtml(b, id, value).Union())); break;
      case Change::Kind::Style: ops.push_back(protocol::CreateDomPatch(b, Op::PatchSetInlineStyle, protocol::CreatePatchSetInlineStyle(b, id, name, value).Union())); break;
      case Change::Kind::Class: ops.push_back(protocol::CreateDomPatch(b, Op::PatchToggleClass, protocol::CreatePatchToggleClass(b, id, name, c.on).Union())); break;
      }
    }
    b.Finish(protocol::CreateApplyDomPatch(b, 1, b.CreateVector(ops)));
    CHECK(page.apply_dom_patch(*flatbuffers::GetRoot<protocol::ApplyDomPatch>(b.GetBufferPointer())));
    (void)page.layout();
  }
  std::string hit(float x, float y) {
    (void)page.on_pointer_move(x, y);
    (void)page.on_pointer_button(0, true, x, y);
    (void)page.on_pointer_button(0, false, x, y);
    std::string out;
    for (const auto &e : page.drain_ui_events()) {
      if (e.kind == protocol::UiEventKind::Click) out = e.target_id;
    }
    return out;
  }
  std::vector<std::uint32_t> drawn() {
    std::vector<std::uint32_t> pixels(std::size_t{w} * h, 0xFF808080U);
    raster::SoftwareCanvas canvas;
    const auto font = files::read(GIRAFFA_FONT);
    CHECK(font && canvas.register_font(1, *font));
    canvas.begin_frame({pixels.data(), static_cast<int>(w), static_cast<int>(h), static_cast<int>(w)}, {0, 0, static_cast<int>(w), static_cast<int>(h)});
    page.paint(canvas);
    canvas.end_frame();
    return pixels;
  }
  void keep(const std::string &path) {
    std::ofstream out(path, std::ios::binary);
    out << "P6\n" << w << " " << h << "\n255\n";
    for (const auto p : drawn()) out << static_cast<char>(p >> 16) << static_cast<char>(p >> 8) << static_cast<char>(p);
  }
};

Playlist some_tracks(const Folder &folder) {
  auto list = Playlist::from(folder.path);
  list.track(0) = {.path = "/a", .title = "Пісня <перша> & остання", .artist = "Хтось", .album = "Альбом", .seconds = 217, .known = true};
  list.track(1) = {.path = "/b", .title = "A name that is a good deal longer than any window of a music player should have to be", .artist = "Somebody with others", .seconds = 3725};
  return list;
}

void the_page(const std::string &keep) {
  const Folder folder;
  auto list = some_tracks(folder);
  Look look;
  look.volume = 0.5;
  look.seconds = 200;
  look.position = 50;
  look.playing = true;

  for (const std::uint32_t w : {520U, 380U, 900U}) {
    PlayerView view;
    (void)view.resize(w, 420);
    CHECK(!view.resize(w, 420));
    Page p(w, 420);
    p.load(view.html(list, look));
    CHECK(p.page.query_inner_text("#title") == "Пісня <перша> & остання");
    CHECK(p.page.query_inner_text("#at") == "0:50" && p.page.query_inner_text("#all") == "3:20");

    // The bars are where the view takes them to be, and nothing covers another.
    using Bar = PlayerView::Bar;
    for (const auto &[bar, id, part] : {std::tuple(Bar::Seek, "#seek-fill", 0.25), std::tuple(Bar::Volume, "#volume-fill", 0.5)}) {
      const auto fill = p.page.query_element_rect(id);
      const double end = fill.x + fill.width, y = fill.y + fill.height / 2;
      CHECK(fill.height == 4 && std::abs(view.along(bar, end, 0) - part) < 0.01);
      CHECK(view.bar_at(end, y) == bar && view.bar_at(end, y + 9) == bar && view.bar_at(end, y + 14) != bar);
      CHECK(view.along(bar, -100, 0) == 0 && view.along(bar, 5000, 0) == 1);
      const auto knob = p.page.query_element_rect(std::string(id).substr(0, std::string(id).find('-')) + "-knob");
      CHECK(std::abs(knob.x + knob.width / 2 - end) < 1.1 && std::abs(knob.y + knob.height / 2 - y) < 1.1);
    }
    std::vector<std::pair<std::string, raster::RectF>> parts;
    for (const char *id : {"shuffle", "repeat", "previous", "play", "next", "mute"}) {
      const auto r = p.page.query_element_rect(std::string("#") + id);
      const float x = r.x + r.width / 2, y = r.y + r.height / 2;
      CHECK(r.width >= 32 && r.x >= 0 && r.x + r.width <= static_cast<float>(w));
      CHECK(p.hit(x, y) == id && view.bar_at(x, y) == Bar::None);
      for (const auto &[other, o] : parts) CHECK(o.x + o.width <= r.x);
      parts.emplace_back(id, r);
    }
    // Rows below the header.
    const auto row = p.page.query_element_rect("#t-0");
    CHECK(row.y >= PlayerView::kHeader);
    CHECK(PlayerView::row_of(p.hit(row.x + 60, row.y + row.height / 2)) == 0);
    CHECK(row.width == static_cast<float>(w) - 16 && p.page.content_height() <= 420);
  }

  // Alterations make the same page as a new one.
  PlayerView view;
  (void)view.resize(520, 420);
  Page p(520, 420);
  p.load(view.html(list, look));
  CHECK(view.changes(list, look).empty());
  look.position = 50.4; // less than a second, less than a pixel
  CHECK(view.changes(list, look).size() <= 2);
  if (!keep.empty()) p.keep(keep + "/playing.ppm");
  look.position = 150;
  look.playing = false;
  look.muted = true;
  look.shuffle = true;
  look.repeat = Repeat::One;
  look.note = "It cannot be played: the file is damaged";
  look.bad = true;
  list.track(0).bad = true;
  list.track(2) = {.path = "/c", .title = "Третя", .artist = "Гурт", .seconds = 61, .known = true};
  (void)list.next(Repeat::None, false);
  p.change(view.changes(list, look));
  CHECK(view.changes(list, look).empty());
  CHECK(p.page.query_inner_text("#n-2") == "Третя" && p.page.query_inner_text("#t-2").find("1:01") != std::string::npos);
  const auto has = [&](const char *id, std::string_view name) { return (" " + p.page.query_attr(id, "class") + " ").find(" " + std::string(name) + " ") != std::string::npos; };
  CHECK(has("#t-1", "now") && !has("#t-0", "now") && has("#t-0", "bad") && has("#shuffle", "on") && has("#album", "bad"));
  Page fresh(520, 420);
  PlayerView again;
  (void)again.resize(520, 420);
  fresh.load(again.html(list, look));
  CHECK(p.drawn() == fresh.drawn());
  if (!keep.empty()) p.keep(keep + "/trouble.ppm");

  // The header covers what goes under it.
  (void)again.resize(520, 300);
  Page low(520, 300);
  low.load(again.html(list, look));
  const auto before = low.drawn();
  again.scroll_by(20);
  low.change(again.changes(list, look));
  const auto after = low.drawn();
  CHECK(std::equal(before.begin(), before.begin() + 520 * PlayerView::kHeader, after.begin()) && before != after);
  CHECK(low.hit(260, 170) == "play");

  Page none(520, 420);
  none.load(again.html(Playlist{}, {}));
  for (const std::string id : {"file", "folder"}) {
    const auto r = none.page.query_element_rect("#" + id);
    CHECK(none.hit(r.x + r.width / 2, r.y + r.height / 2) == id);
  }
  if (!keep.empty()) none.keep(keep + "/none.ppm");
}

/// A thousand and a half: the page has only what is seen.
void a_long_list(const std::string &keep) {
  const Folder folder;
  for (int i = 0; i < 1500; ++i) std::ofstream(folder.path + "/x" + std::to_string(i) + ".ogg");
  auto list = Playlist::from(folder.path);
  CHECK(list.tracks().size() == 1504);
  Look look;
  look.seconds = 1000;
  PlayerView view;
  using Bar = PlayerView::Bar;
  Page p(520, 640);
  p.load(view.html(list, look));
  CHECK(view.changes(list, look).empty());
  const auto there = [&](std::size_t i) { return p.page.query_element_rect("#t-" + std::to_string(i)).height > 0; };
  const auto on = [&](std::size_t i) { return p.page.query_element_rect("#t-" + std::to_string(i)).y; };
  const auto update = [&] {
    const auto from = std::chrono::steady_clock::now();
    const auto changes = view.changes(list, look);
    if (!changes.empty()) p.change(changes);
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - from).count();
  };
  CHECK(there(0) && there(9) && !there(10) && p.page.content_height() <= 640);
  CHECK(on(1) - on(0) == PlayerView::kRow);

  // A step of the wheel, more than there is, back; the bar goes along.
  const auto thumb = [&] { return p.page.query_element_rect("#thumb"); };
  const float first = thumb().y;
  CHECK(first == PlayerView::kHeader + 1 && thumb().height >= 28);
  const float before = on(3);
  view.scroll_by(50);
  std::cout << "a step: " << update() << " ms\n";
  CHECK(on(3) == before - 50 && !there(0) && there(1));
  view.scroll_by(1e9);
  update();
  CHECK(there(1503) && on(1503) + PlayerView::kRow < 640 && thumb().y + thumb().height == 640);
  if (!keep.empty()) p.keep(keep + "/long.ppm");
  view.scroll_by(-1e9);
  update();
  CHECK(there(0) && thumb().y == first);

  // The bar under a hand.
  CHECK(view.bar_at(515, 400) == Bar::List && view.bar_at(480, 400) == Bar::None && view.bar_at(515, 100) == Bar::None);
  view.scroll_to(view.along(Bar::List, 0, 640));
  update();
  CHECK(there(1503));
  view.scroll_to(view.along(Bar::List, 0, (PlayerView::kHeader + 640) / 2.0));
  update();
  CHECK(there(752));

  // A track is brought where it is seen, and no further.
  view.reveal(700, true);
  update();
  CHECK(std::abs(on(700) + 22 - (PlayerView::kHeader + 640) / 2.0) < 2);
  const float stays = on(700);
  view.reveal(702, false);
  CHECK(update() >= 0 && on(700) == stays);
  view.reveal(709, false);
  update();
  CHECK(on(709) + PlayerView::kRow <= 640 && on(709) > 550);
  view.reveal(20, false);
  update();
  CHECK(on(20) >= PlayerView::kHeader && on(20) < PlayerView::kHeader + 10);
  CHECK(PlayerView::row_of(p.hit(200, on(21) + 20)) == 21);

  // Titles that have been read cost nothing when nobody sees them.
  list.track(1000).artist = "Somebody";
  CHECK(view.changes(list, look).empty());
  list.track(21).artist = "Somebody";
  CHECK(view.changes(list, look).size() == 1);
  look.position = 100;
  update();
  CHECK(p.page.query_inner_text("#at") == "1:40");
}

} // namespace

int main(int argc, char **argv) {
  CHECK(config::ThemePack::load(GIRAFFA_THEMES, "obsidian-noir", Page::theme));
  what_is_played();
  in_which_order();
  covers();
  times();
  the_page(argc > 1 ? argv[1] : "");
  a_long_list(argc > 1 ? argv[1] : "");
  if (g_Failed == 0) std::cout << "[PASS] the music player\n";
  return g_Failed == 0 ? 0 : 1;
}
