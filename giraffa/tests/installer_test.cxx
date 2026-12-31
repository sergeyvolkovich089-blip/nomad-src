// The installer's pages and its thread, with Nomad's engine over disks in
// memory (examples/installer/system_demo.hxx).

#include "installer_view.hxx"
#include "system_demo.hxx"

#include <giraffa/raster/document_surface.hxx>

#include <algorithm>
#include <chrono>
#include <iostream>
#include <memory>
#include <optional>
#include <string>

using namespace giraffa;
using namespace giraffa::installer;
using namespace std::chrono_literals;

namespace {

int g_failures = 0;

#define CHECK(expr)                                                                                                                        \
  do {                                                                                                                                     \
    if (!(expr)) {                                                                                                                         \
      std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << ": " #expr "\n";                                                            \
      ++g_failures;                                                                                                                        \
    }                                                                                                                                      \
  } while (0)

using Kind = Command::Kind;
using Phase = State::Phase;

struct Window {
  explicit Window(DemoSystem &demo, bool look = true) : system(demo) {
    installer = std::make_unique<Installer>(loop, demo.system(), [this] { ++changes; });
    if (!look) return;
    installer->look();
    CHECK(settle());
  }
  const State &state() const { return installer->state(); }
  template <class F> bool until(F done) {
    const auto end = std::chrono::steady_clock::now() + 5s;
    while (!done() && std::chrono::steady_clock::now() < end) (void)loop.turn(2ms);
    return done();
  }
  bool settle() {
    return until([&] { return state().phase != Phase::Looking && state().phase != Phase::Work; });
  }
  std::string page() const { return view.html(state()); }
  bool shows(std::string_view text) const { return page().find(text) != std::string::npos; }
  bool offers(std::string_view id) const { return shows("id=\"" + std::string(id) + "\""); }
  Kind click(std::string_view target) {
    const auto command = view.click(state(), target);
    if (command.kind == Kind::Look) installer->look();
    if (command.kind == Kind::Install) installer->install(command.id, command.by_default);
    if (command.kind == Kind::Stop) installer->stop();
    return command.kind;
  }
  /// What a click on the n-th place names.
  std::string id(std::size_t n) const { return "place-" + std::to_string(state().disks.ids.at(n)); }
  /// The first place of this kind, chosen, up to the page that names what is lost.
  void choose(nm_place_kind kind) {
    const auto &places = state().disks.places;
    const auto at = std::ranges::find(places, kind, &nm_install_place::kind);
    CHECK(at != places.end());
    if (at == places.end()) return;
    CHECK(click(id(static_cast<std::size_t>(at - places.begin()))) == Kind::Redraw && click("next") == Kind::Redraw);
  }

  DemoSystem &system;
  foundation::RunLoop loop;
  std::unique_ptr<Installer> installer;
  InstallerView view;
  int changes = 0;
};

std::size_t rows_of(DemoSystem &demo) {
  const std::lock_guard lock(demo.mutex);
  return demo.rows.size();
}

void the_places() {
  DemoSystem demo;
  demo.add_machine();
  Window w(demo);
  CHECK(w.state().phase == Phase::Choice && w.state().disks.places.size() == 5);
  CHECK(w.shows("Aurora NVMe 1000") && w.shows("Unused space") && w.shows("Instead of Linux (ext) \u00b7 projects") && w.shows("Instead of Windows (NTFS)<"));
  CHECK(w.shows(">removable, 32 GB<") && w.shows(">240 GB<"));
  CHECK(w.shows("It cannot be written to.") && w.shows("this system runs from it: Nomad Stick"));
  // Nothing is chosen for the user, and nothing leads on until they do.
  CHECK(!w.shows("in-ring on") && !w.offers("next") && w.click("next") == Kind::None && w.click("install") == Kind::None);
  CHECK(w.click("place-9") == Kind::None && w.click("place-0") == Kind::None && w.click("place-") == Kind::None && w.click("place-1x") == Kind::None);

  w.choose(NM_PLACE_PART);
  CHECK(w.shows("This will be lost") && w.shows("Lost for good") && w.shows("Stays as it is") && w.shows("Loaders (EFI)"));
  // Without the tick the button does nothing, whatever is pressed.
  CHECK(!w.offers("install") && w.click("install") == Kind::None && w.click("next") == Kind::None);
  CHECK(w.view.press(w.state(), ui::Key::Enter).kind == Kind::None);
  CHECK(w.click("agree") == Kind::Redraw && w.offers("install"));
  // It is given for one place, not for the next.
  CHECK(w.click("back") == Kind::Redraw && w.click("next") == Kind::Redraw && !w.offers("install"));
  CHECK(w.click("agree") == Kind::Redraw && w.view.press(w.state(), ui::Key::Escape).kind == Kind::Redraw);
  w.choose(NM_PLACE_WHOLE);
  CHECK(!w.offers("install") && w.shows("Windows recovery") && !w.shows("Stays as it is"));
  CHECK(w.click("back") == Kind::Redraw);
  // By the keyboard only as far as that page.
  for (int i = 0; i < 9; ++i) (void)w.view.press(w.state(), ui::Key::Up);
  CHECK(w.view.press(w.state(), ui::Key::Enter).kind == Kind::Redraw && w.shows("Install beside what is there") && w.offers("install"));
  CHECK(w.click("again") == Kind::None);
  CHECK(demo.installs == 0 && rows_of(demo) == 10);
}

void installs() {
  DemoSystem demo;
  demo.add_machine();
  {
    Window w(demo);
    w.choose(NM_PLACE_FREE);
    CHECK(w.click("boot-last") == Kind::Redraw && w.click("install") == Kind::Install && w.state().phase == Phase::Work);
    CHECK(w.shows("Installing Nomad") && w.click("place-1") == Kind::None && w.click("again") == Kind::None);
    CHECK(w.settle() && w.state().phase == Phase::Done && w.shows("Nomad is installed") && w.shows("often with F12"));
    CHECK(w.click("close") == Kind::Close);
    CHECK(demo.files.at("/disk0.9/releases/7/lib/libc.so").size() == 1300000 && demo.files.at("/disk0.8/EFI/BOOT/BOOTX64.EFI").size() == 200000);
    const auto &request = demo.files.at("/disk0.8/nomad/boot-entry.req");
    CHECK(std::string(request.begin(), request.end()) == "nomad-boot-entry 1 last\n");
    CHECK(demo.whole == 0);
  }
  CHECK(demo.installs == 1 && demo.finishes == 1 && demo.handles == 0);
  // Over the one that is there now, and a whole disk after it.
  Window w(demo);
  w.choose(NM_PLACE_NOMAD);
  CHECK(w.shows("Lost for good") && w.click("agree") == Kind::Redraw && w.click("install") == Kind::Install && w.settle() && w.state().phase == Phase::Done);
  Window whole(demo);
  const auto &places = whole.state().disks.places;
  const auto last = places.size() - 1;
  CHECK(places[last].kind == NM_PLACE_WHOLE && whole.click(whole.id(last)) == Kind::Redraw && whole.click("next") == Kind::Redraw);
  CHECK(whole.shows("No partitions are seen") && whole.click("agree") == Kind::Redraw && whole.click("install") == Kind::Install);
  CHECK(whole.settle() && whole.state().phase == Phase::Done && demo.whole == NM_FS_INSTALL_WHOLE && whole.shows("the computer starts Nomad"));
}

void changed_disks() {
  DemoSystem demo;
  demo.add_machine();
  Window w(demo);
  w.choose(NM_PLACE_PART);
  CHECK(w.click("agree") == Kind::Redraw);
  {
    // Somebody made a partition in the unused space.
    const std::lock_guard lock(demo.mutex);
    demo.rows[5].kind = NM_FS_DISK_PART;
    demo.rows[5].guid[0] = 1;
  }
  CHECK(w.click("install") == Kind::Install && w.settle());
  CHECK(w.state().phase == Phase::Choice && w.shows("no longer what it was") && w.shows("Nothing was written") && !w.offers("next") && demo.installs == 0);
  // Another disk was pulled out before it: the place is found all the same.
  DemoSystem two;
  two.add_disk("Stick", 8000000000, 0);
  two.add_disk("Disk", 90000000000, 0);
  Window v(two);
  CHECK(v.click(v.id(1)) == Kind::Redraw && v.click("next") == Kind::Redraw && v.click("agree") == Kind::Redraw);
  {
    const std::lock_guard lock(two.mutex);
    two.rows.erase(two.rows.begin());
  }
  CHECK(v.click("install") == Kind::Install && v.settle() && v.state().phase == Phase::Done && two.rows[0].name[0] == 'D');
  // The very disk was.
  Window u(two);
  CHECK(u.click(u.id(0)) == Kind::Redraw && u.click("next") == Kind::Redraw && u.click("agree") == Kind::Redraw);
  {
    const std::lock_guard lock(two.mutex);
    two.rows.clear();
  }
  CHECK(u.click("install") == Kind::Install && u.settle() && u.state().phase == Phase::Choice && u.shows("There is no place for it"));
}

/// Disks come and go while the window is open.
void coming_and_going() {
  DemoSystem demo;
  demo.add_disk("Nomad Stick", 16000000000, NM_FS_DISK_IN_USE);
  Window w(demo);
  CHECK(w.shows("There is no place for it yet"));
  const auto with = [&](auto change) {
    {
      const std::lock_guard lock(demo.mutex);
      change();
    }
    const auto before = w.changes;
    w.installer->refresh();
    w.installer->refresh(); // one is on its way
    (void)w.until([&] { return w.changes != before; });
    return w.changes == before + 1;
  };
  CHECK(with([&] { demo.add_machine(); }) && w.shows("Aurora NVMe 1000"));
  w.choose(NM_PLACE_PART);
  CHECK(w.click("agree") == Kind::Redraw && w.offers("install"));
  // Another disk, before this one in the list: the page stays, and so does what was agreed to.
  const auto page = w.page();
  CHECK(with([&] {
    demo.add_disk("Early", 50000000000, 0);
    std::ranges::rotate(demo.rows, demo.rows.end() - 1);
  }));
  CHECK(w.page() == page && w.state().disks.places.size() == 6 && w.state().disks.places[0].disk == 0);
  // It was mounted meanwhile: still the same disk.
  CHECK(with([&] { demo.rows[4].flags |= NM_FS_DISK_MOUNTED; }) && w.offers("install"));
  // Its partition is another one now.
  CHECK(with([&] { demo.rows[4].guid[3] ^= 1; }));
  CHECK(!w.offers("install") && w.shows("Where should Nomad go?") && w.shows("no longer what it was") && w.click("install") == Kind::None);
  CHECK(w.click(w.id(0)) == Kind::Redraw && !w.shows("no longer what it was"));
  // The same disks: nothing is drawn.
  const auto before = w.changes;
  w.installer->refresh();
  const auto end = std::chrono::steady_clock::now() + 60ms;
  while (std::chrono::steady_clock::now() < end) (void)w.loop.turn(2ms);
  CHECK(w.changes == before && demo.installs == 0);
}

void failures() {
  for (const std::string_view where : {"disk", "libc.so", "BOOTX64"}) {
    DemoSystem demo;
    demo.add_machine();
    demo.fail_at = where;
    Window w(demo);
    w.choose(NM_PLACE_FREE);
    CHECK(w.click("install") == Kind::Install && w.settle() && w.state().phase == Phase::Failed && w.state().touched);
    CHECK(w.shows("the disk failed") && w.shows("no longer what it was") && !w.shows("Nothing was written") && demo.installs == demo.finishes);
    // The unfinished one is a place like any other.
    demo.fail_at.clear();
    CHECK(w.click("again") == Kind::Look && w.settle());
    if (where == "disk") continue;
    w.choose(NM_PLACE_NOMAD);
    CHECK(w.shows("Nomad, loader") && w.shows("Loaders (EFI)"));
    CHECK(w.click("agree") == Kind::Redraw && w.click("install") == Kind::Install && w.settle() && w.state().phase == Phase::Done);
  }
  DemoSystem demo;
  demo.absent = true;
  Window w(demo);
  CHECK(w.state().phase == Phase::Absent && w.shows("cannot install") && w.click("again") == Kind::None && w.click("close") == Kind::Close);
  DemoSystem damaged;
  damaged.add_machine();
  damaged.files.erase("/system/install/list");
  Window d(damaged);
  CHECK(d.state().phase == Phase::Failed && d.shows("Nothing was written"));
}

void stopping() {
  DemoSystem demo(4ms);
  demo.add_machine();
  {
    Window w(demo);
    w.choose(NM_PLACE_FREE);
    CHECK(w.click("install") == Kind::Install && w.until([&] { return w.state().stage == NM_INSTALL_FILES && w.state().done > 0; }));
    CHECK(w.shows("% of") && w.click("stop") == Kind::Stop && w.shows("Stopping") && w.click("stop") == Kind::None);
    CHECK(w.settle() && w.state().phase == Phase::Failed && w.state().stopped && w.shows("was stopped") && w.shows("no longer what it was"));
    CHECK(!demo.files.contains("/disk0.8/EFI/BOOT/BOOTX64.EFI") && demo.installs == 1 && demo.finishes == 1);
    // And the window is closed in the middle of the next.
    CHECK(w.click("again") == Kind::Look && w.settle());
    w.choose(NM_PLACE_NOMAD);
    CHECK(w.click("agree") == Kind::Redraw && w.click("install") == Kind::Install);
    CHECK(w.until([&] { return w.state().stage == NM_INSTALL_FILES && w.state().done > 0; }));
    w.installer.reset();
    CHECK(demo.installs == 2 && demo.finishes == 2 && demo.handles == 0);
    const auto before = w.changes;
    for (int i = 0; i < 5; ++i) (void)w.loop.turn(1ms); // what it said last reaches nobody
    CHECK(w.changes == before);
  }
}

/// What a press at a point of the page hits.
struct Drawn {
  Drawn(const Window &w, int height) : page(fonts) {
    page.set_viewport(780, height);
    CHECK(page.load_document(w.page(), InstallerView::css()));
    (void)page.layout();
  }
  std::string at(float x, float y) {
    (void)page.on_pointer_move(x, y);
    (void)page.on_pointer_button(0, true, x, y);
    (void)page.on_pointer_button(0, false, x, y);
    for (const auto &e : page.drain_ui_events()) {
      if (!e.target_id.empty()) return e.target_id;
    }
    return {};
  }
  std::optional<std::pair<float, float>> find(std::string_view id, int height) {
    // In the bar at the bottom.
    for (float y = static_cast<float>(height) - 28; y < static_cast<float>(height); y += 8) {
      for (float x = 50; x < 740; x += 20) {
        if (at(x, y) == id) return std::pair{x, y};
      }
    }
    return std::nullopt;
  }
  raster::FontEngine fonts;
  raster::DocumentSurface page;
};

void under_the_pointer() {
  DemoSystem demo;
  for (int i = 0; i < 12; ++i) demo.add_disk("Disk " + std::to_string(i), 100000000000, 0);
  Window w(demo);
  CHECK(w.click(w.id(0)) == Kind::Redraw);
  // However many disks there are, the way on is in sight.
  for (const int height : {420, 660}) {
    Drawn first(w, height);
    const auto next = first.find("next", height);
    CHECK(next.has_value());
    CHECK(first.page.on_scroll(0, 300, 300, 200) && first.page.scroll_y() > 0);
    if (!next) continue;
    CHECK(first.at(next->first, next->second) == "next");
    // A double click there does not reach the button that erases, even with the tick.
    CHECK(w.click("next") == Kind::Redraw && w.click("agree") == Kind::Redraw);
    Drawn second(w, height);
    CHECK(second.at(next->first, next->second) != "install" && second.at(next->first, next->second) != "agree");
    CHECK(second.find("back", height).has_value());
    CHECK(w.click("back") == Kind::Redraw);
  }
}

} // namespace

int main() {
  the_places();
  installs();
  changed_disks();
  coming_and_going();
  failures();
  stopping();
  under_the_pointer();
  if (g_failures == 0) std::cout << "[PASS] the installer\n";
  return g_failures == 0 ? 0 : 1;
}
