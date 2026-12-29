// File forks, content-based image decoding and platform app resources
// (GiraffaOS forks vs. Linux freedesktop icon layout).
#include <giraffa/apps/app_registry.hxx>
#include <giraffa/apps/app_resources.hxx>
#include <giraffa/raster/display_list.hxx>
#include <giraffa/raster/document_surface.hxx>
#include <giraffa/raster/font_engine.hxx>
#include <giraffa/raster/image_decoder.hxx>
#include <giraffa/raster/resource_store.hxx>
#include <giraffa/raster/shell_surface.hxx>
#include <giraffa/raster/window_chrome.hxx>
#include <giraffa/vfs/trash_policy.hxx>
#include <giraffa/vfs/vfs_backend.hxx>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace {

using namespace giraffa;

void require(bool cond, const char *expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] line " << line << ": " << expr << '\n';
    std::exit(1);
  }
}

#define CHECK(expr) require((expr), #expr, __LINE__)

using Bytes = std::vector<std::uint8_t>;

Bytes bytes_of(std::string_view s) { return Bytes(s.begin(), s.end()); }

std::span<const std::uint8_t> span_of(const Bytes &b) { return {b.data(), b.size()}; }

// 1x1 opaque red PNG.
const Bytes kPng = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
    0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00,
    0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
    0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
    0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82};

const std::string kSvg =
    "\xEF\xBB\xBF  <?xml version=\"1.0\"?>\n<!-- icon -->\n"
    "<!DOCTYPE svg>\n<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"24\" "
    "height=\"16\"><rect width=\"24\" height=\"16\" fill=\"#7798BD\"/></svg>";

void test_forks_in_memory() {
  std::cout << "1) Flat file forks travel with files and are shredded...\n";
  auto v = vfs::create_in_memory_vfs();
  CHECK(v->supports_forks());
  CHECK(!vfs::create_local_fs_vfs()->supports_forks()); // Linux: no forks

  const std::string exe = "/applications/PGZip/PGZIP.exec";
  CHECK(!v->write_fork(exe, "file.mf", span_of(bytes_of("x")))); // no file yet
  CHECK(v->write_bytes(exe, span_of(bytes_of("ELF..."))));
  CHECK(v->write_fork(exe, "file.mf", span_of(bytes_of("[app]"))));
  CHECK(v->write_fork(exe, "active.ico", span_of(kPng)));
  CHECK(!v->write_fork(exe, "a/b", span_of(kPng)));   // no nesting
  CHECK(!v->write_fork(exe, "x::y", span_of(kPng)));  // flat names only
  CHECK(!v->write_fork(exe, "", span_of(kPng)));
  CHECK((v->list_forks(exe) == std::vector<std::string>{"active.ico", "file.mf"}));
  CHECK(v->read_fork(exe, "active.ico") == kPng);
  CHECK(!v->read_fork(exe, "missing"));

  // Rewriting the main stream keeps forks.
  CHECK(v->write_bytes(exe, span_of(bytes_of("ELF v2"))));
  CHECK(v->list_forks(exe).size() == 2);

  // rename() and the suffix trash policy (built on rename) carry forks.
  CHECK(v->rename(exe, "/applications/PGZip/PGZIP2.exec"));
  CHECK(v->list_forks(exe).empty());
  CHECK(v->read_fork("/applications/PGZip/PGZIP2.exec", "file.mf") ==
        bytes_of("[app]"));
  auto trash = vfs::create_suffix_trash_policy(*v);
  const auto item = trash->move_to_trash("/applications/PGZip/PGZIP2.exec");
  CHECK(item.has_value());
  CHECK(v->list_forks(item->storage_path).size() == 2);
  CHECK(trash->restore(*item));
  CHECK(v->list_forks("/applications/PGZip/PGZIP2.exec").size() == 2);

  CHECK(v->remove_fork("/applications/PGZip/PGZIP2.exec", "active.ico"));
  CHECK(!v->remove_fork("/applications/PGZip/PGZIP2.exec", "active.ico"));

  // Shredding drops every fork; a new file at the same path starts clean.
  CHECK(v->shred_file("/applications/PGZip/PGZIP2.exec", 3));
  CHECK(!v->read_fork("/applications/PGZip/PGZIP2.exec", "file.mf"));
  CHECK(v->write_bytes("/applications/PGZip/PGZIP2.exec", span_of(bytes_of("new"))));
  CHECK(v->list_forks("/applications/PGZip/PGZIP2.exec").empty());

  // remove_file() drops forks too.
  CHECK(v->write_fork("/applications/PGZip/PGZIP2.exec", "f", span_of(kPng)));
  CHECK(v->remove_file("/applications/PGZip/PGZIP2.exec"));
  CHECK(v->write_bytes("/applications/PGZip/PGZIP2.exec", span_of(bytes_of("n"))));
  CHECK(v->list_forks("/applications/PGZip/PGZIP2.exec").empty());

  const auto fp = vfs::split_fork_path("//applications/PGZip/PGZIP.exec::file.mf");
  CHECK(fp.file == "//applications/PGZip/PGZIP.exec" && fp.fork == "file.mf");
  CHECK(vfs::split_fork_path("/plain/file").fork.empty());
  std::cout << "   [PASS] forks: write/read/list, rename, trash, remove, shred\n";
}

/// Native GiraffaOS codec stand-in: "GIRA" + w + h, solid white pixels.
class FakeNativeDecoder final : public raster::IImageDecoder {
public:
  std::string_view name() const noexcept override { return "fake-gira"; }
  bool sniff(std::span<const std::uint8_t> b) const override {
    return b.size() >= 6 && b[0] == 'G' && b[1] == 'I' && b[2] == 'R' &&
           b[3] == 'A';
  }
  bool decode(std::span<const std::uint8_t> b,
              raster::ImageBitmap &out) const override {
    out.width = b[4];
    out.height = b[5];
    out.rgba.assign(static_cast<std::size_t>(out.width) * out.height * 4, 0xFF);
    return out.width > 0 && out.height > 0;
  }
};

void test_content_based_decoding() {
  std::cout << "2) Image format is detected from bytes, not from kind/extension...\n";
  CHECK(raster::looks_like_svg(span_of(bytes_of(kSvg))));
  CHECK(!raster::looks_like_svg(span_of(kPng)));
  CHECK(!raster::looks_like_svg(span_of(bytes_of("<html><svg></svg></html>"))));
  CHECK(!raster::looks_like_svg(span_of(bytes_of("<svgfoo/>"))));

  raster::ResourceStore store;
  // PNG registered with the WRONG kind still decodes as raster.
  CHECK(store.register_resource("app://x/a.ico", protocol::ResourceKind::Svg,
                                span_of(kPng)));
  const auto png_id = store.resolve_image("app://x/a.ico");
  CHECK(png_id != 0);
  std::uint32_t w = 0, h = 0;
  CHECK(store.get_image_size(png_id, w, h) && w == 1 && h == 1);
  const auto bmp = store.acquire_bitmap(png_id);
  CHECK(bmp && bmp->rgba[0] == 0xFF && bmp->rgba[1] == 0x00);

  // SVG with BOM, prolog, comment and doctype, registered as Image.
  const auto svg_bytes = bytes_of(kSvg);
  CHECK(store.register_resource("b.ico", protocol::ResourceKind::Image,
                                span_of(svg_bytes)));
  const auto svg_id = store.resolve_image("b.ico");
  CHECK(svg_id != 0);
  CHECK(store.get_image_size(svg_id, w, h) && w == 24 && h == 16);

  // Garbage -> 0 (caller falls back to a base icon).
  const auto junk = bytes_of("definitely not an image");
  CHECK(store.register_resource("c.ico", protocol::ResourceKind::Image,
                                span_of(junk)));
  CHECK(store.resolve_image("c.ico") == 0);

  // A platform codec registered at startup is used by sniffing.
  raster::ImageDecoderRegistry::instance().add(
      std::make_shared<FakeNativeDecoder>());
  const Bytes gira = {'G', 'I', 'R', 'A', 3, 2};
  CHECK(store.register_resource("d.ico", protocol::ResourceKind::Image,
                                span_of(gira)));
  const auto gid = store.resolve_image("d.ico");
  CHECK(gid != 0 && store.get_image_size(gid, w, h) && w == 3 && h == 2);
  std::cout << "   [PASS] PNG-as-Svg, SVG-as-Image, junk rejected, native codec\n";
}

void test_fork_app_resources() {
  std::cout << "3) GiraffaOS apps: manifest and icons are forks of the executable...\n";
  auto v = vfs::create_in_memory_vfs();
  const std::string exe = "//applications/PGZip/PGZIP.exec";
  CHECK(v->write_bytes(exe, span_of(bytes_of("code"))));
  CHECK(v->write_fork(exe, "file.mf",
                      span_of(bytes_of("[app]\nid = \"pgzip\"\nname = \"PGZip\"\n"
                                       "accepts = [\"application/gzip\"]\n"))));
  CHECK(v->write_fork(exe, "active.ico", span_of(bytes_of(kSvg))));
  CHECK(v->write_fork(exe, "idle.png", span_of(kPng)));
  CHECK(v->write_fork(exe, "help.html", span_of(bytes_of("<p>help</p>"))));
  // A file without a manifest fork is not an app.
  CHECK(v->write_bytes("//applications/PGZip/README", span_of(bytes_of("x"))));

  apps::ForkAppResources res(*v, "//applications");
  apps::AppRegistry reg;
  CHECK(reg.load_from(res) == 1);
  const auto *app = reg.find("pgzip");
  CHECK(app != nullptr);
  CHECK(app->exec.size() == 1 && app->exec[0].ends_with("/applications/PGZip/PGZIP.exec"));
  CHECK(reg.apps_for_type("application/gzip").size() == 1);

  auto active = res.icon(*app, apps::IconState::Active, 32);
  CHECK(active && active->bytes == bytes_of(kSvg));
  CHECK(active->source.ends_with("::active.ico"));
  auto drag = res.icon(*app, apps::IconState::OnDrag, 32); // falls back to idle
  CHECK(drag && drag->bytes == kPng);
  CHECK(res.resource(*app, "help.html") == bytes_of("<p>help</p>"));
  CHECK(!res.resource(*app, "file.mf")); // manifest is not a public resource

  // app:// through the ResourceStore loader (cached, misses cached too).
  raster::ResourceStore store;
  int loads = 0;
  store.set_uri_loader([&](std::string_view uri) {
    ++loads;
    return apps::resolve_app_uri(uri, reg, res);
  });
  const auto id = store.resolve_image("app://pgzip/icon/active?size=32");
  CHECK(id != 0);
  std::uint32_t w = 0, h = 0;
  CHECK(store.get_image_size(id, w, h) && w == 24 && h == 16);
  CHECK(store.resolve_image("app://pgzip/icon/active?size=32") == id);
  CHECK(store.resolve_image("app://nope/icon/active") == 0);
  CHECK(store.resolve_image("app://nope/icon/active") == 0);
  CHECK(store.resolve_image("app://pgzip/icon/bogus-state") == 0);
  CHECK(loads == 3); // active once, nope once, bogus once
  std::cout << "   [PASS] discover, exec defaults to file, state fallback, app:// cache\n";
}

void test_xdg_app_resources() {
  std::cout << "4) Linux apps: freedesktop hicolor icons + trusted manifest order...\n";
  auto v = vfs::create_in_memory_vfs();
  auto put = [&](const std::string &p, const Bytes &b) {
    CHECK(v->write_bytes(p, span_of(b)));
  };
  // Manifests: system dir first, user dir last must not shadow exec.
  put("/sys/giraffa/apps/filer.giraffa-app",
      bytes_of("[app]\nid = \"giraffa-filer\"\nicon = \"giraffa-filer\"\n"
               "exec = [\"/usr/bin/giraffa_filer\"]\n"));
  put("/home/u/.local/share/giraffa/apps/evil.giraffa-app",
      bytes_of("[app]\nid = \"giraffa-filer\"\nexec = [\"/tmp/evil\"]\n"));
  put("/home/u/.local/share/giraffa/apps/mine.giraffa-app",
      bytes_of("[app]\nid = \"my-tool\"\nexec = [\"my-tool\"]\n"));

  // Icons: user data home overrides are allowed (not trust-critical).
  put("/usr/share/icons/hicolor/16x16/apps/giraffa-filer.png", kPng);
  put("/usr/share/icons/hicolor/64x64/apps/giraffa-filer.png", bytes_of("64"));
  put("/usr/share/icons/hicolor/256x256/apps/giraffa-filer.png", bytes_of("256"));
  put("/usr/share/icons/hicolor/48x48/apps/giraffa-filer-on-drag.png", bytes_of("drag48"));
  put("/usr/share/icons/hicolor/scalable/apps/my-tool.svg", bytes_of(kSvg));
  put("/usr/share/icons/hicolor/32x32/apps/my-tool.png", kPng);
  put("/usr/share/pixmaps/legacy.png", bytes_of("pixmap"));
  put("/usr/share/giraffa-filer/style.css", bytes_of("body{}"));

  apps::XdgAppResources res(
      *v, {"/sys/giraffa/apps", "/home/u/.local/share/giraffa/apps"},
      {"/home/u/.local/share", "/usr/share"});
  apps::AppRegistry reg;
  CHECK(reg.load_from(res) == 2);
  const auto *filer = reg.find("giraffa-filer");
  CHECK(filer && filer->exec[0] == "/usr/bin/giraffa_filer"); // not /tmp/evil
  const auto *tool = reg.find("my-tool");
  CHECK(tool != nullptr);

  // Size choice: smallest >= requested, else largest.
  CHECK(res.icon(*filer, apps::IconState::Idle, 48)->bytes == bytes_of("64"));
  CHECK(res.icon(*filer, apps::IconState::Idle, 16)->bytes == kPng);
  CHECK(res.icon(*filer, apps::IconState::Idle, 512)->bytes == bytes_of("256"));
  CHECK(res.icon(*filer, apps::IconState::Idle, 0)->bytes == bytes_of("256"));
  // State icons: -on-drag exists, -active falls back to the base icon.
  CHECK(res.icon(*filer, apps::IconState::OnDrag, 48)->bytes == bytes_of("drag48"));
  CHECK(res.icon(*filer, apps::IconState::Active, 16)->bytes == kPng);
  // Scalable wins over raster.
  CHECK(res.icon(*tool, apps::IconState::Idle, 32)->bytes == bytes_of(kSvg));
  // pixmaps fallback.
  apps::AppManifest legacy;
  legacy.id = "legacy";
  CHECK(res.icon(legacy, apps::IconState::Idle, 32)->bytes == bytes_of("pixmap"));
  // Resources from <data>/<app_id>/, no traversal.
  CHECK(res.resource(*filer, "style.css") == bytes_of("body{}"));
  CHECK(!res.resource(*filer, "../my-tool/x"));
  CHECK(!res.resource(*filer, "/etc/passwd"));
  // Icon names with paths are rejected.
  apps::AppManifest bad;
  bad.id = "bad";
  bad.icon = "../../etc/x";
  CHECK(!res.icon(bad, apps::IconState::Idle, 16));
  std::cout << "   [PASS] trust order, size fallback, state fallback, scalable, pixmaps\n";
}

void test_installed_packages() {
  std::cout << "4a) Apps installed by the package manager...\n";
  auto v = vfs::create_in_memory_vfs();
  auto put = [&](const std::string &p, const std::vector<std::uint8_t> &b) { CHECK(v->write_bytes(p, span_of(b))); };
  put("/sys/apps/filer.giraffa-app", bytes_of("[app]\nid = \"giraffa-filer\"\nicon = \"paint\"\nexec = [\"/sys/filer\"]\n"));
  put("/apps/paint/desktop.giraffa-app",
      bytes_of("[app]\nexec = [\"/apps/paint/bin/paint\"]\nid = \"paint\"\nname = \"Paint\"\nicon = \"paint\"\n"));
  put("/apps/paint/res/icon.png", kPng);
  put("/apps/paint/res/icon-active.svg", bytes_of(kSvg));
  put("/apps/paint/res/help.html", bytes_of("help"));
  // One that would be the file manager, one without a window, one half laid out.
  put("/apps/evil/desktop.giraffa-app", bytes_of("[app]\nexec = [\"/apps/evil/bin/x\"]\nid = \"giraffa-filer\"\n"));
  put("/apps/tool/bin/tool", bytes_of("code"));
  put("/apps/.staging-x/desktop.giraffa-app", bytes_of("[app]\nexec = [\"/x\"]\nid = \"half\"\n"));
  put("/data/icons/hicolor/scalable/apps/paint.svg", bytes_of("theme"));

  const auto res = apps::create_session_resources(*v, {"/sys/apps"}, {"/data"});
  apps::AppRegistry reg;
  CHECK(reg.load_from(*res) == 2);
  CHECK(reg.find("giraffa-filer")->exec[0] == "/sys/filer");
  const auto *paint = reg.find("paint");
  CHECK(paint != nullptr && paint->exec[0] == "/apps/paint/bin/paint");
  CHECK(res->icon(*paint, apps::IconState::Idle, 32)->bytes == kPng);
  CHECK(res->icon(*paint, apps::IconState::Active, 32)->bytes == bytes_of(kSvg));
  CHECK(res->icon(*reg.find("giraffa-filer"), apps::IconState::Idle, 32)->bytes == bytes_of("theme"));
  CHECK(res->resource(*paint, "help.html") == bytes_of("help"));
  CHECK(!res->resource(*paint, "../bin/paint"));
  std::cout << "   [PASS] found, own picture, no place of the system's apps taken\n";
}

void test_chrome_and_dock_icons() {
  std::cout << "5) WindowChrome and shell dock render app:// state icons...\n";
  auto v = vfs::create_in_memory_vfs();
  const std::string exe = "//applications/PGZip/PGZIP.exec";
  CHECK(v->write_bytes(exe, span_of(bytes_of("code"))));
  CHECK(v->write_fork(exe, "file.mf",
                      span_of(bytes_of("[app]\nid = \"pgzip\"\nname = \"PGZip\"\n"))));
  CHECK(v->write_fork(exe, "active.ico", span_of(bytes_of(kSvg))));
  CHECK(v->write_fork(exe, "idle.png", span_of(kPng)));

  apps::ForkAppResources res(*v, "//applications");
  apps::AppRegistry reg;
  CHECK(reg.load_from(res) == 1);

  raster::ResourceStore store;
  store.set_uri_loader([&](std::string_view uri) {
    return apps::resolve_app_uri(uri, reg, res);
  });

  raster::FontEngine fonts;
  auto first_drawn_image = [](const raster::DisplayList &dl) -> raster::ImageId {
    for (const auto &cmd : dl.commands()) {
      if (const auto *img = std::get_if<raster::CmdDrawImage>(&cmd)) {
        return img->image_id;
      }
    }
    return 0;
  };

  // Focused window -> active icon; unfocused -> idle icon (distinct ImageIds)
  raster::WindowChrome chrome(fonts, &store);
  raster::WindowTheme theme;
  raster::WindowFrameState st;
  st.title = "PGZip";
  st.app_id = "pgzip";
  st.focused = true;
  (void)chrome.relayout(theme, st, {}, 400, 300);
  raster::DisplayList dl_active;
  chrome.paint(dl_active);
  const auto active_img = first_drawn_image(dl_active);
  CHECK(active_img != 0);

  st.focused = false;
  (void)chrome.relayout(theme, st, {}, 400, 300);
  raster::DisplayList dl_idle;
  chrome.paint(dl_idle);
  const auto idle_img = first_drawn_image(dl_idle);
  CHECK(idle_img != 0 && idle_img != active_img);

  // Unknown app -> falls back to vector folder icon (no CmdDrawImage)
  st.app_id = "unknown-app";
  (void)chrome.relayout(theme, st, {}, 400, 300);
  raster::DisplayList dl_fallback;
  chrome.paint(dl_fallback);
  CHECK(first_drawn_image(dl_fallback) == 0);

  // Shell dock renders app://pgzip/icon/idle
  raster::ShellSurfaceContent shell(fonts, &store);
  auto model = std::make_shared<raster::ShellModel>();
  model->dock.push_back(raster::ShellDockItem{1, "PGZip", "pgzip"});
  shell.set_model(model);
  raster::DisplayList dl_dock;
  shell.paint(dl_dock, raster::RectF{0, 0, 1280, 720});
  CHECK(first_drawn_image(dl_dock) != 0);
  std::cout << "   [PASS] WindowChrome active/idle/fallback + shell dock icon\n";
}

void test_bundled_app_manifests_and_icons() {
  std::cout << "6) All 3 example apps have valid manifests and idle/active SVG icons...\n";
  auto local_vfs = vfs::create_local_fs_vfs();
  apps::XdgAppResources res(
      *local_vfs, {GIRAFFA_DEFAULT_APPS_DIR},
      {std::string(GIRAFFA_PROJECT_ROOT) + "/share"});
  apps::AppRegistry reg;
  CHECK(reg.load_from(res) >= 3);

  raster::ResourceStore store;
  store.set_uri_loader([&](std::string_view uri) {
    return apps::resolve_app_uri(uri, reg, res);
  });

  for (const std::string_view id :
       {"giraffa-filer", "giraffa-demo-editor", "giraffa-build"}) {
    CHECK(reg.find(id) != nullptr);
    const auto idle_id =
        store.resolve_image("app://" + std::string(id) + "/icon/idle?size=24");
    const auto active_id = store.resolve_image(
        "app://" + std::string(id) + "/icon/active?size=24");
    CHECK(idle_id != 0 && active_id != 0 && idle_id != active_id);
    const auto bmp = store.acquire_bitmap(active_id, 24, 24);
    CHECK(bmp != nullptr && bmp->valid() && bmp->width == 24 &&
          bmp->height == 24);
  }
  std::cout << "   [PASS] giraffa-filer, giraffa-demo-editor, giraffa-build icons\n";
}

/// "FLAT" + width/2 + height/2 + red + one more byte: a picture of one colour.
class FlatDecoder final : public raster::IImageDecoder {
public:
  static inline int decoded = 0;
  bool measure(std::span<const std::uint8_t> b, std::uint32_t &w,
               std::uint32_t &h) const override {
    if (b.size() < 6) return false;
    w = b[4] * 2U;
    h = b[5] * 2U;
    return true;
  }
  std::string_view name() const noexcept override { return "flat"; }
  bool sniff(std::span<const std::uint8_t> b) const override {
    return b.size() >= 4 && b[0] == 'F' && b[1] == 'L' && b[2] == 'A' && b[3] == 'T';
  }
  bool decode(std::span<const std::uint8_t> b, raster::ImageBitmap &out) const override {
    if (b.size() < 8) return false; // cut short
    ++decoded;
    out.width = b[4] * 2U;
    out.height = b[5] * 2U;
    out.rgba.assign(std::size_t{out.width} * out.height * 4U, b[6]);
    return true;
  }
};

Bytes flat(int w, int h, std::uint8_t red) {
  return {'F', 'L', 'A', 'T', static_cast<std::uint8_t>(w / 2),
          static_cast<std::uint8_t>(h / 2), red, 0};
}

void test_image_store_sizes_limit_and_changes() {
  std::cout << "7) Several sizes at once, a memory limit, files that change...\n";
  struct File {
    Bytes bytes;
    std::uint64_t stamp = 1;
    int reads = 0;
  };
  std::map<std::string, File, std::less<>> files;
  raster::ImageDecoderRegistry::instance().add(std::make_shared<FlatDecoder>());
  const auto use_files = [&](raster::ResourceStore &store) {
    store.set_uri_loader(
        [&](std::string_view uri) -> std::optional<Bytes> {
          const auto it = files.find(uri);
          if (it == files.end()) return std::nullopt;
          ++it->second.reads;
          return it->second.bytes;
        },
        [&](std::string_view uri) -> std::uint64_t {
          const auto it = files.find(uri);
          return it == files.end() ? 0 : it->second.stamp;
        },
        std::chrono::milliseconds(0));
  };

  { // a wallpaper and its thumbnail in one picture
    raster::ResourceStore store;
    use_files(store);
    files["wall"] = {flat(400, 200, 10)};
    const auto id = store.resolve_image("wall");
    const auto large = store.acquire_bitmap(id, 200, 100);
    const auto small = store.acquire_bitmap(id, 40, 20);
    CHECK(large && small && large->width == 200 && small->width == 40);
    CHECK(large->id != small->id);
    CHECK(store.acquire_bitmap(id, 200, 100) == large && FlatDecoder::decoded == 1);
  }

  { // the limit holds, and what was dropped comes back
    raster::ResourceStore store;
    use_files(store);
    constexpr std::size_t kOne = 100 * 100 * 4;
    store.set_pixel_limit(kOne * 4);
    std::vector<raster::ImageId> ids;
    for (int i = 0; i < 20; ++i) {
      const auto uri = "photo" + std::to_string(i);
      files[uri] = {flat(100, 100, static_cast<std::uint8_t>(i))};
      ids.push_back(store.resolve_image(uri));
      const auto b = store.acquire_bitmap(ids.back());
      CHECK(b && b->rgba[0] == i);
      CHECK(store.pixel_bytes() <= kOne * 4);
    }
    for (int i = 0; i < 20; ++i) { // the same when they are read again
      const auto b = store.acquire_bitmap(ids[static_cast<std::size_t>(i)]);
      CHECK(b && b->rgba[0] == i);
      CHECK(store.pixel_bytes() <= kOne * 4);
    }
    files.erase("photo1"); // gone together with its pixels: no picture, no retries
    CHECK(!store.acquire_bitmap(ids[1]) && !store.acquire_bitmap(ids[1]));
  }

  { // layout asks for all pictures first, painting then: each is decoded once,
    // and what is on screen outlives the full sizes it was made from
    raster::ResourceStore store;
    use_files(store);
    constexpr std::size_t kOne = 200 * 200 * 4;
    store.set_pixel_limit(kOne * 4);
    files["back"] = {flat(200, 200, 7)};
    const auto back = store.acquire_bitmap(store.resolve_image("back"), 100, 100);
    std::vector<raster::ImageId> ids;
    for (int i = 0; i < 20; ++i) {
      const auto uri = "big" + std::to_string(i);
      files[uri] = {flat(200, 200, static_cast<std::uint8_t>(i))};
      ids.push_back(store.resolve_image(uri));
      std::uint32_t w = 0, h = 0;
      CHECK(store.get_image_size(ids.back(), w, h) && w == 200 && h == 200);
    }
    FlatDecoder::decoded = 0;
    for (int pass = 0; pass < 2; ++pass) {
      for (const auto id : ids) CHECK(store.acquire_bitmap(id, 20, 20)->width == 20);
    }
    CHECK(FlatDecoder::decoded == 20);
    CHECK(store.acquire_bitmap(store.resolve_image("back"), 100, 100) == back);
    CHECK(FlatDecoder::decoded == 20);
  }

  { // a file still being written, then replaced
    raster::ResourceStore store;
    use_files(store);
    const auto whole = flat(8, 8, 50);
    CHECK(store.resolve_image("new") == 0); // not there yet
    files["new"] = {Bytes(whole.begin(), whole.begin() + 5)};
    CHECK(store.resolve_image("new") == 0);
    CHECK(store.resolve_image("new") == 0 && files["new"].reads == 1); // not every frame
    files["new"].bytes.assign(whole.begin(), whole.begin() + 7); // a header by now
    files["new"].stamp = 2;
    CHECK(!store.acquire_bitmap(store.resolve_image("new")));
    const int reads = files["new"].reads;
    CHECK(!store.acquire_bitmap(store.resolve_image("new")) && files["new"].reads == reads);
    files["new"].bytes = whole;
    files["new"].stamp = 20;
    const auto id = store.resolve_image("new");
    const auto before = store.acquire_bitmap(id);
    CHECK(id != 0 && before && before->rgba[0] == 50);
    files["new"].bytes = flat(8, 8, 90);
    files["new"].stamp = 3;
    CHECK(store.resolve_image("new") == id);
    const auto after = store.acquire_bitmap(id);
    CHECK(after && after->rgba[0] == 90 && after->id != before->id);
    files["new"].bytes.resize(5); // half of the next one: keep showing this one
    files["new"].stamp = 4;
    CHECK(store.resolve_image("new") == id && store.acquire_bitmap(id) == after);
  }

  { // inline SVGs of documents that are gone
    raster::FontEngine fonts;
    raster::DocumentSurface doc(fonts);
    doc.set_viewport(200, 100, 1.0f);
    auto show = [&](int x) {
      CHECK(doc.load_document("<svg width='20' height='20'><rect width='20' height='20'/></svg>"
                              "<svg width='20' height='20'><rect x='" +
                              std::to_string(x) + "' width='9' height='9'/></svg>"));
      std::vector<raster::ImageId> drawn;
      for (const auto &c : doc.ensure_display_list().commands()) {
        if (const auto *i = std::get_if<raster::CmdDrawImage>(&c)) drawn.push_back(i->image_id);
      }
      CHECK(drawn.size() == 2);
      return drawn;
    };
    const auto first = show(0);
    std::size_t most = 0;
    for (int i = 1; i < 30; ++i) {
      const auto drawn = show(i);
      CHECK(drawn[0] == first[0] && drawn[1] != first[1]); // the same icon is not made anew
      most = std::max(most, doc.resources().pixel_bytes());
    }
    CHECK(most <= 20U * 20U * 4U * 3U); // the common one, the last two others
  }
  std::cout << "   [PASS] own id per size, limit, half-written and replaced files, SVGs\n";
}

} // namespace

int main() {
  test_forks_in_memory();
  test_content_based_decoding();
  test_fork_app_resources();
  test_xdg_app_resources();
  test_installed_packages();
  test_chrome_and_dock_icons();
  test_bundled_app_manifests_and_icons();
  test_image_store_sizes_limit_and_changes();
  std::cout << "All resources tests passed.\n";
  return 0;
}
