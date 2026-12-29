// The store: what it reads of a repository, what it does to packages, and its
// pages, over a package manager in memory and a repository in a folder.

#include "packages_demo.hxx"
#include "store.hxx"
#include "store_view.hxx"

#include <foundation/digest.hxx>
#include <foundation/files.hxx>
#include <giraffa/raster/document_surface.hxx>

#include <algorithm>
#include <filesystem>
#include <iostream>
#include <string>

namespace {

using namespace giraffa;
using namespace giraffa::store;
using namespace std::chrono_literals;
namespace files = foundation::files;
using Kind = Command::Kind;

int g_failures = 0;
void require(bool cond, const char *expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}
#define CHECK(expr) require((expr), #expr, __LINE__)

Entry entry(std::string name, std::string version, std::vector<std::string> needs = {}, std::string kind = "app") {
  Entry e;
  e.name = e.title = std::move(name);
  e.version = std::move(version);
  e.kind = std::move(kind);
  e.needs = std::move(needs);
  return e;
}

std::string names(const Catalog::Entries &entries) {
  std::string out;
  for (const auto *e : entries) out += (out.empty() ? "" : " ") + e->name + "-" + e->version;
  return out;
}

void versions_and_addresses() {
  const char *order[] = {"0.9", "1.0-rc1", "1.0-rc2", "1.0", "1.0.1", "1.2", "1.9", "1.10", "1.010.1", "2"};
  for (std::size_t i = 0; i < std::size(order); ++i) {
    for (std::size_t j = 0; j < std::size(order); ++j) {
      const int got = compare_versions(order[i], order[j]);
      CHECK((i < j && got < 0) || (i == j && got == 0) || (i > j && got > 0));
    }
  }
  CHECK(compare_versions("1.01", "1.1") == 0);
  CHECK(address("http://h/r/", "a b/c.npk") == "http://h/r/a%20b/c.npk");
  CHECK(address("/disk/r", "a b/c.npk") == "/disk/r/a b/c.npk");
  CHECK(repository_address("  10.0.2.2:8000/r/ ") == "http://10.0.2.2:8000/r");
  CHECK(repository_address("http://h/r/index") == "http://h/r" && repository_address("/disk/r/") == "/disk/r");
  CHECK(repository_address(" ").empty() && repository_address("two words").empty());
  // As `npkg` shows it: the first half of the key's SHA-256.
  CHECK(fingerprint(std::string(64, '0')) == "6668 7aad f862 bd77 6c8f c18b 8e9f 8e20" && fingerprint("abc").empty());
}

void indexes() {
  const std::string key(64, 'a'), sum(64, '1');
  const std::string head = "nomad-index 1\nname=N\nkey=" + key + "\nserial=3\ntime=5\n";
  const auto good = parse_index(head + "\n[paint]\nversion=1.2\nkind=app\nfile=p/paint.npk\nsize=7\nsha256=" + sum +
                                "\nicon=icons/a b.svg " + sum + "\ndescription=one\\n\\ntwo\nneeds=a b\ngrants=65\nlater=word\nfeatured=1\n\nsignature=00\n");
  CHECK(good.ok());
  if (good) {
    const auto &e = good->entries.at(0);
    CHECK(good->serial == 3 && good->name == "N" && e.repository == key && e.title == "paint" && e.size == 7);
    CHECK(e.icon == "icons/a b.svg" && e.description == "one\n\ntwo" && e.needs.size() == 2 && e.grants == 65 && e.featured);
  }
  const std::string body = "version=1\nsha256=" + sum + "\n";
  CHECK(parse_index(head).ok());
  CHECK(!parse_index("") && !parse_index("<html>") && !parse_index("nomad-index 1\nname=N\n"));
  CHECK(!parse_index(head + "[a]\nfile=../x\n" + body) && !parse_index(head + "[a]\nfile=/x\n" + body));
  CHECK(!parse_index(head + "[a/b]\nfile=x\n" + body) && !parse_index(head + "[a]\nfile=x\nversion=1\n"));
  CHECK(!parse_index(head + "[a]\nfile=x\nsize=many\n" + body) && !parse_index(head + "nonsense\n"));

  const auto list = parse_repositories("k\t3\t5\t7\t100\thttp://h\t\tabout\nbroken\n");
  CHECK(list.size() == 1 && list[0].name == "http://h" && list[0].packages == 100 && list[0].about == "about");
  CHECK(parse_installed("a\t1\tapp\tid\n\n").at("a").version == "1");
}

void catalog() {
  Index one, two;
  one.entries = {entry("app", "1", {"lib", "base"}), entry("lib", "2", {"base"}, "library"), entry("base", "1"),
                 entry("loop", "1", {"pool"}), entry("lost", "1", {"nowhere"})};
  two.entries = {entry("app", "1.1", {"lib"}), entry("base", "0.9"), entry("pool", "1", {"loop"})};
  one.entries[2].title = "Їжак";
  one.entries[2].category = "Life";
  one.entries[2].summary = "an app about hedgehogs";
  const Catalog all({one, two});
  const auto have = [](std::vector<std::pair<std::string, Installed>> list) { return InstalledList(list.begin(), list.end()); };
  CHECK(names(all.plan({"app"}, {}).value()) == "base-1 lib-2 app-1.1");
  CHECK(names(all.plan({"app"}, have({{"lib", {"2", "library", ""}}})).value()) == "app-1.1");
  CHECK(names(all.plan({"app"}, have({{"lib", {"3", "library", ""}}, {"base", {"0.1", "app", ""}}})).value()) == "lib-2 app-1.1");
  CHECK(all.plan({"loop", "pool", "loop"}, {}).value().size() == 2);
  CHECK(!all.plan({"lost"}, {}) && !all.plan({"none"}, {}));
  CHECK(names(all.updates(have({{"app", {"1.0", "app", ""}}, {"lib", {"1", "library", ""}}, {"else", {"1", "app", ""}}}))) == "app-1.1");
  CHECK(names(all.search("APP")) == "app-1.1 base-1" && names(all.search("їжак")) == "base-1" && all.search(" ").empty());
  CHECK(all.categories() == std::vector<std::string>{"Life"} && names(all.in("Life")) == "base-1");
  CHECK(all.shown().size() == 5); // no library
}

struct Window {
  explicit Window(IPackages::May may, const std::string &root) : work(root + "/work") {
    auto made = std::make_unique<DemoPackages>(may, 20ms);
    packages = made.get();
    packages->set_root(root + "/apps");
    store = std::make_unique<Store>(loop, std::move(made), work,
                                    Store::Listener{[] {}, [this](const std::string &, const foundation::Data &, bool) { ++pictures; },
                                                    [this] { ++programs; }});
  }
  /// Turns the loop until `done`, as the window would.
  template <class F> bool until(F done) {
    const auto end = std::chrono::steady_clock::now() + 5s;
    while (!done() && std::chrono::steady_clock::now() < end) (void)loop.turn(5ms);
    return done();
  }
  std::string page() {
    Catalog::Entries wanted;
    auto out = view.html(store->state(), wanted);
    for (const auto *e : wanted) store->want_picture(*e);
    return out;
  }
  bool shows(std::string_view text) { return page().find(text) != std::string::npos; }
  Command click(std::string_view target) { return view.click(store->state(), target); }

  std::string work;
  foundation::RunLoop loop;
  DemoPackages *packages = nullptr;
  std::unique_ptr<Store> store;
  StoreView view;
  int pictures = 0, programs = 0;
};

void a_store(const std::string &root) {
  const std::string repository = root + "/repository";
  const auto key = make_demo_repository(repository);
  Window w(IPackages::May::Change, root);
  const auto &state = w.store->state();
  w.store->start();
  CHECK(w.until([&] { return state.known; }) && w.shows("No repositories yet"));

  // A repository: looked at, then added.
  CHECK(w.click("nav-sources").kind == Kind::Redraw && w.click("address").kind == Kind::Redraw);
  for (const std::string letters : {root, std::string("/nothing")}) CHECK(w.view.type(letters).kind == Kind::Redraw);
  auto ask = w.view.press(state, ui::Key::Enter);
  CHECK(ask.kind == Kind::Ask && ask.what == root + "/nothing");
  w.store->ask_repository(ask.what);
  CHECK(w.until([&] { return state.note_bad; }) && !state.offer && !state.looking);
  w.store->ask_repository(repository + "/");
  CHECK(w.until([&] { return state.offer.has_value(); }) && w.shows(fingerprint(key)) && state.repositories.empty());
  CHECK(w.click("src-add").kind == Kind::Accept);
  w.store->accept_offer();
  CHECK(w.until([&] { return state.repositories.size() == 1; }) && !state.offer && state.repositories[0].url == repository);

  // The front page and its pictures.
  (void)w.click("nav-discover");
  CHECK(w.shows("FEATURED") && w.shows("pkg-easel") && !w.shows("pkg-libeasel") && w.shows("st-letter"));
  CHECK(w.until([&] { return state.pictures.size() >= 5; }) && w.pictures >= 5 && w.shows("src=\"store://"));
  CHECK(files::list(w.work + "/pictures")->size() >= 5);

  // A program with a library, and a window it has once it is installed.
  CHECK(files::make_folder(root + "/apps/easel") &&
        files::write(root + "/apps/easel/desktop.giraffa-app", "[app]\nexec = [\"/apps/easel/bin/easel\"]\nid = \"org.easel\"\n"));
  CHECK(w.click("pkg-easel").kind == Kind::Redraw && w.shows("Brings with it") && w.shows("Show windows") && !w.shows("Disks"));
  const auto get = w.click("get-easel");
  CHECK(get.kind == Kind::Install && get.names == std::vector<std::string>{"easel"});
  w.store->install(get.names);
  CHECK(state.tasks.contains("easel") && w.shows("Waiting") && w.shows("stop-easel"));
  CHECK(w.until([&] { return state.windows.contains("easel"); }) && state.tasks.empty() && state.installed.contains("libeasel"));
  CHECK(w.programs == 1 && w.shows("open-org.easel") && w.click("open-org.easel").what == "org.easel");

  // Updates: of what is older than the list says.
  w.packages->put("notebook", "1.9", "app");
  w.packages->put("ledger", "3.0", "app");
  w.store->look();
  CHECK(w.until([&] { return state.updates().size() == 2; }) && w.shows("st-count"));
  CHECK(w.click("nav-updates").kind == Kind::Redraw && w.shows("1.9 to 1.10"));
  const auto update = w.click("update-all");
  CHECK(update.names.size() == 2);
  w.store->install(update.names);
  CHECK(w.until([&] { return state.tasks.empty() && state.updates().empty(); }) && state.installed.at("notebook").version == "1.10");
  CHECK(w.until([&] { return w.shows("Everything is up to date"); }));

  // One that is stopped, and one that is not what the list says.
  w.store->install({"tuner"});
  w.store->cancel("tuner");
  CHECK(w.until([&] { return state.tasks.empty(); }) && state.note.empty() && !state.installed.contains("tuner"));
  CHECK(files::write(repository + "/tuner.npk", "tuner\t0.9\tapp\tevil\n").ok());
  w.store->install({"tuner"});
  CHECK(w.until([&] { return state.tasks.empty(); }) && state.note_bad && !state.installed.contains("tuner"));

  // Removing asks twice.
  (void)w.click("nav-installed");
  CHECK(w.click("del-notebook").kind == Kind::Redraw && w.shows("Remove it?"));
  CHECK(w.click("elsewhere").kind == Kind::Redraw && !w.shows("Remove it?"));
  (void)w.click("del-notebook");
  const auto gone = w.click("del-notebook");
  CHECK(gone.kind == Kind::Remove && gone.what == "notebook");
  w.store->remove(gone.what);
  CHECK(w.until([&] { return !state.installed.contains("notebook"); }));

  // A new list; then another repository in its place.
  (void)make_demo_repository(repository, 2);
  w.store->refresh(true);
  CHECK(w.until([&] { return !state.refreshing && state.repositories[0].serial == 2; }) && !state.note_bad);
  auto other = files::read_text(repository + "/index").value();
  other.replace(other.find(key), 64, std::string(64, 'b'));
  CHECK(files::write(repository + "/index", other).ok());
  w.store->refresh(true);
  CHECK(w.until([&] { return state.note_bad; }) && state.repositories[0].key == key);

  // Search, by letters typed anywhere.
  (void)w.click("nav-discover");
  CHECK(w.view.type("gar").kind == Kind::Redraw && w.shows("pkg-garden") && !w.shows("pkg-tuner"));
  CHECK(w.click("pkg-garden").kind == Kind::Redraw && w.shows("\u2039 Search") && w.click("back").kind == Kind::Redraw);
  CHECK(w.shows("pkg-garden") && w.view.type("zzz").kind == Kind::Redraw && w.shows("Nothing found"));
  (void)w.click("find");
  CHECK(w.view.press(state, ui::Key::Escape).kind == Kind::Redraw && w.shows("FEATURED"));

  // Without the repository its packages stay.
  (void)w.click("nav-sources");
  (void)w.click("src-del-0");
  const auto forget = w.click("src-del-0");
  CHECK(forget.kind == Kind::Forget && forget.what == key);
  w.store->forget(forget.what);
  CHECK(w.until([&] { return state.repositories.empty(); }) && state.installed.contains("easel"));
  (void)w.click("nav-installed");
  CHECK(w.shows("del-easel"));
  CHECK(files::list(w.work)->size() == 1); // the pictures; nothing else is left behind
}

void without_rights(const std::string &root) {
  const auto repository = root + "/repository";
  const auto key = make_demo_repository(repository, 3);
  Window w(IPackages::May::Look, root);
  CHECK(w.packages->set_repository(repository + "/index", repository, key).ok());
  w.packages->put("chalk", "1.0", "theme");
  w.store->start();
  CHECK(w.until([&] { return w.store->state().known; }) && w.shows("st-pill off"));
  w.store->install({"garden"});
  CHECK(w.store->state().tasks.empty());
  (void)w.click("nav-installed");
  CHECK(w.shows("themes") && !w.shows("del-chalk"));
  (void)w.click("nav-sources");
  CHECK(w.shows("kept by an administrator") && !w.shows("src-look"));

  Window none(IPackages::May::Nothing, root);
  none.store->start();
  CHECK(none.shows("There is no package manager here"));
}

/// The side column stays where it is while the page goes by.
void scrolling(const std::string &root) {
  const auto repository = root + "/repository";
  Window w(IPackages::May::Change, root);
  CHECK(w.packages->set_repository(repository + "/index", repository, make_demo_repository(repository, 4)).ok());
  w.store->start();
  CHECK(w.until([&] { return w.store->state().known; }));
  raster::FontEngine fonts;
  raster::DocumentSurface page(fonts);
  page.set_viewport(960, 620);
  CHECK(page.load_document(w.page(), StoreView::css()));
  (void)page.layout();
  const auto at = [&](std::string_view id, float x, float y) {
    (void)page.on_pointer_move(x, y);
    (void)page.on_pointer_button(0, true, x, y);
    (void)page.on_pointer_button(0, false, x, y);
    const auto events = page.drain_ui_events();
    return std::ranges::any_of(events, [&](const auto &e) { return e.target_id == id; });
  };
  float y = 0;
  while (y < 620 && !at("nav-updates", 60, y)) y += 12;
  CHECK(y < 620);
  CHECK(page.on_scroll(0, 60, 500, 300) && page.scroll_y() > 0);
  CHECK(at("nav-updates", 60, y));
}

} // namespace

int main() {
  const auto root = (std::filesystem::temp_directory_path() / "giraffa-store-test").string();
  std::filesystem::remove_all(root);
  versions_and_addresses();
  indexes();
  catalog();
  a_store(root + "/one");
  without_rights(root + "/two");
  scrolling(root + "/three");
  std::filesystem::remove_all(root);
  if (g_failures == 0) std::cout << "[PASS] the store\n";
  return g_failures == 0 ? 0 : 1;
}
