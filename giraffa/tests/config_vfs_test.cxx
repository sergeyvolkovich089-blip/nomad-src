#include <giraffa/config/session_config.hxx>
#include <giraffa/config/theme_engine.hxx>
#include <giraffa/input/events.hxx>
#include <giraffa/raster/document_surface.hxx>
#include <giraffa/raster/scene.hxx>
#include <giraffa/raster/surface_content.hxx>
#include <giraffa/raster/window_theme.hxx>
#include <giraffa/vfs/launch_memory.hxx>
#include <giraffa/vfs/thumbnail_backend.hxx>
#include <giraffa/vfs/trash_policy.hxx>
#include <giraffa/vfs/vfs_backend.hxx>
#include <giraffa/wm/window_manager.hxx>
#include <giraffa/wm/workspace.hxx>

#include <cassert>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <span>
#include <string>
#include <vector>

#if defined(__linux__)
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#endif

using namespace giraffa;

namespace {

void check_thumb(bool ok, const char *expr, int line) {
  if (!ok) {
    std::cerr << "[FAIL] line " << line << ": " << expr << '\n';
    std::exit(1);
  }
}
#define CHECK_THUMB(expr) check_thumb((expr), #expr, __LINE__)

std::vector<std::uint8_t> to_bytes(std::string_view s) {
  return std::vector<std::uint8_t>(s.begin(), s.end());
}

} // namespace

// The right version comes back, under its own name.
void test_trash_keeps_track() {
  auto fs = vfs::create_in_memory_vfs();
  assert(fs->mkdir_p("/d"));
  const auto put = [&](const std::string &name, std::string_view text) {
    assert(fs->write_bytes("/d/" + name, to_bytes(text)));
  };
  const auto text = [&](const std::string &name) {
    const auto b = fs->read_bytes("/d/" + name);
    return b ? std::string(b->begin(), b->end()) : std::string("(none)");
  };
  for (const char *policy : {"suffix", "vault"}) {
    auto trash = vfs::make_trash_policy(policy, *fs, "/vault");
    std::vector<std::string> order;
    const auto bin = [&](const std::string &name) {
      const auto item = trash->move_to_trash("/d/" + name);
      assert(item && item->original_path == "/d/" + name);
      order.push_back(item->storage_path);
    };
    const auto restore_last = [&] {
      auto items = trash->list_trashed("/d");
      vfs::sort_by_trashing(items, order);
      assert(!items.empty() && trash->restore(items.back()));
      return items.back().display_name;
    };
    put("b.txt", "b");
    put("a.txt", "a");
    bin("b.txt");
    bin("a.txt");
    assert(restore_last() == "a.txt" && restore_last() == "b.txt");

    put("f.txt", "v1");
    bin("f.txt");
    put("f.txt", "v2");
    bin("f.txt");
    assert(restore_last() == "f.txt" && text("f.txt") == "v2");
    assert(fs->remove_file("/d/f.txt"));
    assert(restore_last() == "f.txt" && text("f.txt") == "v1");
    assert(trash->list_trashed("/d").empty());

    // Names that look like the policies' own marks.
    for (const char *odd : {"x.~7", "player.meta", ".~3", "x.~"}) {
      put(odd, odd);
      bin(odd);
      assert(trash->list_trashed("/d").size() == 1);
      assert(restore_last() == odd && text(odd) == odd);
      assert(fs->remove_file("/d/" + std::string(odd)));
    }
    assert(fs->list_dir("/vault").empty());
  }
  std::cout << "   [PASS] Restore: last one first, right version, right name\n";
}

void test_local_files_survive() {
#if defined(__linux__)
  namespace stdfs = std::filesystem;
  const std::string tag = "giraffa_vfs_test_" + std::to_string(::getpid());
  const auto dir = stdfs::temp_directory_path() / tag;
  stdfs::remove_all(dir);
  stdfs::create_directories(dir);
  auto fs = vfs::create_local_fs_vfs();
  const auto file = (dir / "conf").string();
  const auto text = [&](const std::string &path) {
    const auto b = fs->read_bytes(path);
    return b ? std::string(b->begin(), b->end()) : std::string("(none)");
  };
  assert(fs->write_bytes(file, to_bytes("old")));
  stdfs::permissions(file, stdfs::perms::owner_read | stdfs::perms::owner_write);
  const bool tags = ::setxattr(file.c_str(), "user.giraffa.test", "1", 1, 0) == 0;

  // A write that fails halfway (here: a size limit, in life: a full disk) says
  // so and leaves the old contents. Small enough to sit in the stream's buffer.
  struct rlimit was {};
  assert(::getrlimit(RLIMIT_FSIZE, &was) == 0);
  auto old_handler = std::signal(SIGXFSZ, SIG_IGN);
  const struct rlimit tight{100, was.rlim_max};
  assert(::setrlimit(RLIMIT_FSIZE, &tight) == 0);
  const bool wrote = fs->write_bytes(file, to_bytes(std::string(500, 'x')));
  assert(::setrlimit(RLIMIT_FSIZE, &was) == 0);
  std::signal(SIGXFSZ, old_handler);
  assert(!wrote && text(file) == "old");
  assert(fs->list_dir(dir.string()).size() == 1); // no temporary file left

  // A replaced file keeps its permissions and tags; links stay links.
  const auto link = (dir / "link").string(), twin = (dir / "twin").string();
  stdfs::create_symlink("conf", link);
  assert(fs->write_bytes(link, to_bytes("new")));
  assert(stdfs::is_symlink(link) && text(file) == "new");
  assert((stdfs::status(file).permissions() & stdfs::perms::others_read) == stdfs::perms::none);
  assert(!tags || fs->get_xattr(file, "user.giraffa.test") == "1");
  stdfs::create_hard_link(file, twin);
  assert(fs->write_bytes(file, to_bytes("both")) && text(twin) == "both");
  stdfs::remove(twin);

  // Trashing a link must not hide what it points to.
  auto marks = vfs::make_trash_policy("xattr", *fs);
  const auto gone = marks->move_to_trash(link);
  assert(gone && !marks->is_trashed(file) && !stdfs::exists(link));
  assert(marks->list_trashed(dir.string()).size() == 1);
  assert(marks->restore(*gone) && stdfs::is_symlink(link));

  // The vault on another disk: the file stays beside, and can be restored.
  const auto far = stdfs::path("/dev/shm") / tag;
  std::error_code ec;
  stdfs::create_directories(far, ec);
  struct stat here {}, there {};
  if (!ec && ::stat(dir.c_str(), &here) == 0 && ::stat(far.c_str(), &there) == 0 &&
      here.st_dev != there.st_dev) {
    auto vault = vfs::make_trash_policy("vault", *fs, far.string());
    const auto item = vault->move_to_trash(file);
    assert(item && !stdfs::exists(file) && vault->is_trashed(item->storage_path));
    assert(vault->list_trashed(dir.string()).size() == 1 && stdfs::is_empty(far));
    assert(vault->restore(*item) && text(file) == "both");
  } else {
    std::cout << "   [SKIP] no second filesystem for the vault test\n";
  }
  stdfs::remove_all(far, ec);
  stdfs::remove_all(dir);
  std::cout << "   [PASS] Local files: failed writes, links, tags, another disk\n";
#endif
}

int main() {
  // 1) Load real external config/session.conf and themes/ packs (zero hardcodes!)
  std::cout << "1) Testing SessionConfig & ThemePack loading from disk...\n";
  config::SessionConfig cfg;
  const std::string cfg_path =
      std::string(GIRAFFA_PROJECT_ROOT) + "/config/session.conf";
  assert(config::SessionConfig::load_file(cfg_path, cfg));
  assert(cfg.theme == "material-dark");
  assert(cfg.panel_top_height == 40);
  assert(cfg.window_header_height == 0); // as the theme says
  assert(cfg.panel_right_collapsed_width() == cfg.panel_top_height);
  assert(cfg.panel_inner_corner_radius == 24);
  assert(cfg.panel_widgets.empty());
  assert(cfg.boards.size() >= 3);
  assert(!cfg.boards[0].locked); // Workspaces are user-editable by default

  // Round-trip serialize -> parse
  const std::string serialized = cfg.to_document().serialize();
  config::ConfigDocument reparsed_doc;
  assert(reparsed_doc.parse(serialized));
  const auto cfg2 = config::SessionConfig::from_document(reparsed_doc);
  assert(cfg2.theme == cfg.theme);
  assert(cfg2.window_header_height == 0);
  assert(cfg2.boards.size() == cfg.boards.size());

  const std::string themes_dir =
      std::string(GIRAFFA_PROJECT_ROOT) + "/" + cfg.themes_dir;
  const auto themes = config::ThemeLibrary({{themes_dir, config::ThemeOrigin::System}}).list();
  assert(themes.size() >= 4);

  config::ThemePack pack;
  assert(config::ThemePack::load(themes_dir, "material-dark", pack));
  assert(pack.valid());
  assert(!pack.kit_css.empty());
  const auto wt =
      raster::WindowTheme::from_theme_pack(pack, cfg.window_header_height);
  assert(wt.titlebar_height == 32);
  assert(wt.tokens.colors_for_app("giraffa-filer").primary_bg == "#EAD39C");
  assert(wt.tokens.btn_maximize_bg == "#7DC399");
  assert(!wt.tokens.role_palette.empty());
  assert(!wt.tokens.colors_for_app("com.example.thirdparty").primary_bg.empty());

  // Light theme must produce distinct surface vs elevated steps and include UI kit
  config::ThemePack light_pack;
  assert(config::ThemePack::load(themes_dir, "material-light", light_pack));
  assert(light_pack.valid());
  const auto lwt =
      raster::WindowTheme::from_theme_pack(light_pack, cfg.window_header_height);
  const std::string light_css = lwt.app_tokens_css_for("giraffa-filer");
  assert(light_css.find("--giraffa-on-win-primary:") != std::string::npos);
  assert(light_css.find("--giraffa-win-accent-text:") != std::string::npos);
  assert(light_css.find("--giraffa-surface-hover:") != std::string::npos);
  assert(light_css.find(".g-btn") != std::string::npos);
  assert(light_css.find("--giraffa-surface: #FFFFFF;") == std::string::npos);
  std::cout << "   [PASS] SessionConfig + ThemePacks + UI kit + WindowTheme\n";

  // 2) Test locked-board protection and user workspace add/remove in WorkspaceManager
  std::cout << "2) Testing locked board protection & workspace add/remove...\n";
  wm::WorkspaceManager wsm;
  std::vector<config::BoardConfig> locked_test_boards = cfg.boards;
  locked_test_boards.insert(
      locked_test_boards.begin(),
      config::BoardConfig{"sys", "System", true, "#7DC399", {}});
  wsm.configure_boards(locked_test_boards);
  assert(wsm.is_locked(0));
  assert(!wsm.remove_board(0)); // Locked board MUST refuse deletion!
  const std::size_t before_cnt = wsm.count();
  const auto extra_id = wsm.add_board("temp", "Temp Lab");
  assert(wsm.count() == before_cnt + 1);
  assert(!wsm.is_locked(extra_id));
  assert(wsm.remove_board(extra_id));
  assert(wsm.count() == before_cnt);
  std::cout << "   [PASS] Locked OS boards cannot be deleted; user boards can\n";

  // 3) Test OS-agnostic VFS + Suffix, Xattr, Vault Trash policies + Shredder
  std::cout << "3) Testing IVfsBackend, ITrashPolicy (suffix/xattr/vault) & Shredder...\n";
  auto mem_vfs = vfs::create_in_memory_vfs();
  assert(mem_vfs->mkdir_p("/projects"));

  // 3a. SuffixTrashPolicy
  assert(mem_vfs->write_bytes("/projects/a.md", to_bytes("# Hello")));
  auto suffix_trash = vfs::make_trash_policy("suffix", *mem_vfs);
  auto t1 = suffix_trash->move_to_trash("/projects/a.md");
  assert(t1.has_value());
  assert(t1->storage_path == "/projects/a.md.trashed");
  assert(!mem_vfs->exists("/projects/a.md"));
  assert(suffix_trash->is_trashed("/projects/a.md.trashed"));
  assert(suffix_trash->list_trashed("/projects").size() == 1);
  assert(suffix_trash->restore(*t1));
  assert(mem_vfs->exists("/projects/a.md"));

  // 3b. XattrTrashPolicy
  assert(mem_vfs->write_bytes("/projects/b.md", to_bytes("# Xattr")));
  auto xattr_trash = vfs::make_trash_policy("xattr", *mem_vfs);
  auto t2 = xattr_trash->move_to_trash("/projects/b.md");
  assert(t2.has_value());
  assert(t2->policy_name == "xattr");
  assert(xattr_trash->is_trashed("/projects/b.md"));
  assert(xattr_trash->list_trashed("/projects").size() == 1);
  assert(xattr_trash->restore(*t2));
  assert(!xattr_trash->is_trashed("/projects/b.md"));

  // 3c. VaultTrashPolicy
  assert(mem_vfs->write_bytes("/projects/c.md", to_bytes("# Vault")));
  auto vault_trash = vfs::make_trash_policy("vault", *mem_vfs, "/vault");
  auto t3 = vault_trash->move_to_trash("/projects/c.md");
  assert(t3.has_value());
  assert(!mem_vfs->exists("/projects/c.md"));
  assert(vault_trash->list_trashed("/projects").size() == 1);
  assert(vault_trash->restore(*t3));
  assert(mem_vfs->exists("/projects/c.md"));

  // 3d. Shredder
  assert(mem_vfs->write_bytes("/projects/secret.key", to_bytes("TOPSECRET")));
  assert(mem_vfs->shred_file("/projects/secret.key", 3));
  assert(!mem_vfs->exists("/projects/secret.key"));
  std::cout << "   [PASS] Suffix, Xattr, Vault trash policies & 3-pass Shredder\n";

  test_trash_keeps_track();
  test_local_files_survive();

  // 4) Test LaunchMemoryStore & Native-only `.giraffa-project` ProjectSnapshot
  std::cout << "4) Testing LaunchMemoryStore & .giraffa-project (native-only)...\n";
  vfs::LaunchMemoryStore lms;
  lms.record_launch("giraffa-filer", "/projects");
  lms.record_launch("giraffa-filer", "/projects/giraffa");
  lms.record_launch("giraffa-notes", "/projects/a.md");
  assert(lms.save(*mem_vfs, "/state/launch_memory.conf"));

  vfs::LaunchMemoryStore lms2;
  assert(lms2.load(*mem_vfs, "/state/launch_memory.conf"));
  auto top = lms2.sorted_by_frequency();
  assert(top.size() == 2);
  assert(top[0].app_id == "giraffa-filer" && top[0].launch_count == 2);
  // Recency survives the round trip and keeps counting after load.
  auto recent = lms2.recent_app_ids(5);
  assert(recent.size() == 2 && recent[0] == "giraffa-notes" &&
         recent[1] == "giraffa-filer");
  lms2.record_launch("giraffa-filer");
  recent = lms2.recent_app_ids(1);
  assert(recent.size() == 1 && recent[0] == "giraffa-filer");

  vfs::ProjectSnapshot snap;
  snap.project_name = "GiraffaOS";
  snap.theme_name = "material-dark";
  snap.board_object_uris = {"file:///projects/a.md"};

  vfs::NativeWindowSnapshot native_win;
  native_win.app_id = "giraffa-filer";
  native_win.title = "Filer";
  native_win.is_native = true;
  native_win.mode = vfs::SavedWindowMode::Widget;
  native_win.tabs = {"Projects:", "Display:"};
  native_win.state_schema = "giraffa.filer.v1";
  native_win.state_payload = "/projects";
  assert(snap.add_window(native_win));

  vfs::NativeWindowSnapshot wayland_win;
  wayland_win.app_id = "firefox";
  wayland_win.title = "Browser";
  wayland_win.is_native = false; // Wayland client -> MUST be skipped!
  assert(!snap.add_window(wayland_win));
  assert(snap.native_windows.size() == 1);

  assert(snap.save_to_vfs(*mem_vfs, "/projects/giraffa.giraffa-project"));
  auto loaded =
      vfs::ProjectSnapshot::load_from_vfs(*mem_vfs, "/projects/giraffa.giraffa-project");
  assert(loaded.has_value());
  assert(loaded->project_name == "GiraffaOS");
  assert(loaded->native_windows.size() == 1);
  assert(loaded->native_windows[0].mode == vfs::SavedWindowMode::Widget);
  assert(loaded->native_windows[0].state_payload == "/projects");
  std::cout << "   [PASS] LaunchMemoryStore & native-only .giraffa-project roundtrip\n";

  // 5) Test Block 1 interactive UX: 30px chrome buttons, app-handle MMB/RMB, morph & scroll
  std::cout << "5) Testing 30px chrome buttons, app-handle gestures, morph & DocumentSurface scroll...\n";
  raster::CompositorScene scene;
  scene.set_window_theme(wt);

  auto content = std::make_shared<raster::DocumentSurfaceContent>(
      scene.fonts(), &scene.shared_resources());
  auto &doc = content->document();
  doc.set_viewport(360, 120, 1.0f);
  std::string tall_html = "<!DOCTYPE html><html><body>";
  for (int i = 0; i < 20; ++i) {
    tall_html += "<div id=\"row-" + std::to_string(i) +
                 "\" style=\"height:30px;\" data-obj-type=\"giraffa/fs.file\" "
                 "data-obj-ref=\"file:///row" +
                 std::to_string(i) + "\">Row " + std::to_string(i) + "</div>";
  }
  tall_html += "</body></html>";
  doc.load_document(tall_html, "body { margin: 0; }");
  (void)doc.layout();
  assert(doc.content_height() > 200.0f);
  const auto snap_before = doc.ensure_presentation_snapshot();
  assert(!snap_before->entries.empty());
  const float row0_y_before = snap_before->entries[0].bounds.y;

  // Scroll down and verify scroll offset + shifted presentation bounds + DisplayList scrollbar
  assert(doc.on_scroll(0.0f, 20.0f, 50.0f, 50.0f));
  assert(doc.scroll_y() > 0.0f);
  const auto snap_after = doc.ensure_presentation_snapshot();
  assert(snap_after->entries[0].bounds.y < row0_y_before);
  const auto &scroll_dl = doc.ensure_display_list();
  assert(!scroll_dl.empty());
  raster::WindowCreateParams wp;
  wp.id = 42;
  wp.title = "Filer";
  wp.app_id = "giraffa-filer";
  wp.decoration = protocol::DecorationMode::Themed;
  wp.geometry = raster::RectF{100.0f, 60.0f, 400.0f, 240.0f};
  auto *win = scene.create_window(wp, content);
  assert(win != nullptr && win->chrome != nullptr);

  wm::WindowManager wm(scene, raster::RectF{0.0f, 34.0f, 960.0f, 686.0f});
  wm.manage_window(42);
  (void)wm.tick(0.016f);

  // 5a. RMB on #wm-app-handle -> CloseTab
  const auto handle_rc = win->chrome->element_rect("wm-app-handle");
  assert(!handle_rc.empty());
  const auto rmb_evs = wm.process_input(input::PointerButtonEvent{
      static_cast<std::uint32_t>(input::MouseButton::Right),
      input::ButtonAction::Pressed,
      win->geometry.x + handle_rc.x + handle_rc.width * 0.5f,
      win->geometry.y + handle_rc.y + handle_rc.height * 0.5f, 0, 1});
  bool got_close_tab = false;
  for (const auto &e : rmb_evs) {
    if (const auto *a = std::get_if<raster::SceneWindowAction>(&e);
        a && a->action == raster::WindowChromeAction::CloseTab) {
      got_close_tab = true;
    }
  }
  assert(got_close_tab);

  // 5b. LMB on #wm-btn-maximize -> ToggleMaximize + maximized=true
  const auto max_rc = win->chrome->element_rect("wm-btn-maximize");
  assert(!max_rc.empty());
  const auto max_evs = wm.process_input(input::PointerButtonEvent{
      static_cast<std::uint32_t>(input::MouseButton::Left),
      input::ButtonAction::Pressed,
      win->geometry.x + max_rc.x + max_rc.width * 0.5f,
      win->geometry.y + max_rc.y + max_rc.height * 0.5f, 0, 2});
  bool got_max = false;
  for (const auto &e : max_evs) {
    if (const auto *a = std::get_if<raster::SceneWindowAction>(&e);
        a && a->action == raster::WindowChromeAction::ToggleMaximize) {
      got_max = true;
    }
  }
  assert(got_max && win->maximized);

  // Unmaximize back to floating so we can drag-morph it to right ┐-panel
  const auto max_rc2 = win->chrome->element_rect("wm-btn-maximize");
  (void)wm.process_input(input::PointerButtonEvent{
      static_cast<std::uint32_t>(input::MouseButton::Left),
      input::ButtonAction::Pressed,
      win->geometry.x + max_rc2.x + max_rc2.width * 0.5f,
      win->geometry.y + max_rc2.y + max_rc2.height * 0.5f, 0, 3});
  assert(!win->maximized);

  // 5c. Drag window past workarea.right (> 960) onto ┐-panel -> MorphToWidget!
  const auto h2 = win->chrome->element_rect("wm-app-handle");
  const float sx = win->geometry.x + h2.x + h2.width * 0.5f;
  const float sy = win->geometry.y + h2.y + h2.height * 0.5f;
  (void)wm.process_input(input::PointerButtonEvent{
      static_cast<std::uint32_t>(input::MouseButton::Left),
      input::ButtonAction::Pressed, sx, sy, 0, 4});
  (void)wm.process_input(input::PointerMoveEvent{1020.0f, sy, 0, 5});
  const auto morph_evs = wm.process_input(input::PointerButtonEvent{
      static_cast<std::uint32_t>(input::MouseButton::Left),
      input::ButtonAction::Released, 1020.0f, sy, 0, 6});
  bool got_morph = false;
  for (const auto &e : morph_evs) {
    if (const auto *a = std::get_if<raster::SceneWindowAction>(&e);
        a && a->action == raster::WindowChromeAction::MorphToWidget) {
      got_morph = true;
    }
  }
  assert(got_morph);

  // Over the panel the window is neither drawn nor clickable: the click there
  // is the panel's. Back on the desktop it takes clicks again.
  assert(wm.process_input(input::PointerButtonEvent{
                             static_cast<std::uint32_t>(input::MouseButton::Middle),
                             input::ButtonAction::Pressed, 1020.0f, sy, 0, 7})
             .empty());
  scene.set_window_geometry(win->id, raster::RectF{200, 100, win->geometry.width,
                                                   win->geometry.height});

  // 5d. MMB on #wm-app-handle -> Close
  const auto h3 = win->chrome->element_rect("wm-app-handle");
  const auto mmb_evs = wm.process_input(input::PointerButtonEvent{
      static_cast<std::uint32_t>(input::MouseButton::Middle),
      input::ButtonAction::Pressed,
      win->geometry.x + h3.x + h3.width * 0.5f,
      win->geometry.y + h3.y + h3.height * 0.5f, 0, 7});
  bool got_close = false;
  for (const auto &e : mmb_evs) {
    if (const auto *a = std::get_if<raster::SceneWindowAction>(&e);
        a && a->action == raster::WindowChromeAction::Close) {
      got_close = true;
    }
  }
  assert(got_close);
  std::cout << "   [PASS] Scroll+scrollbar, RMB tab-close, Maximize, Drag-morph & MMB close\n";

  // 6. Isolated IThumbnailBackend (stub) + per-window color override flow
  std::cout << "6) Testing isolated IThumbnailBackend & window color-flow tokens...\n";
  {
    auto mem = vfs::create_in_memory_vfs();
    assert(mem->mkdir_p("/home/docs"));
    assert(mem->mkdir_p("/home/docs/sub"));
    assert(mem->write_bytes("/home/docs/cover.png", to_bytes("png")));
    assert(mem->write_bytes("/home/docs/main.cxx", to_bytes("int main(){}")));
    assert(mem->write_bytes("/home/docs/notes.md", to_bytes("# Notes")));
    assert(mem->write_bytes("/home/docs/demo.giraffa-project", to_bytes("{}")));
    assert(mem->write_bytes("/home/docs/.hidden", to_bytes("secret")));
    assert(mem->write_bytes("/home/docs/old.txt.trashed", to_bytes("trash")));

    auto thumb = vfs::create_stub_thumbnail_backend();
    assert(thumb->backend_name() == "stub");

    vfs::DirEntry img_ent{"cover.png", "/home/docs/cover.png",
                          vfs::EntryKind::File, 3, "image/png"};
    const auto img_res = thumb->request_thumbnail(*mem, img_ent);
    assert(img_res.kind == vfs::ThumbnailKind::ImageUri);
    assert(img_res.uri == "file:///home/docs/cover.png");

    vfs::DirEntry proj_ent{"demo.giraffa-project",
                           "/home/docs/demo.giraffa-project",
                           vfs::EntryKind::File, 2, "giraffa/project.snapshot"};
    const auto proj_res = thumb->request_thumbnail(*mem, proj_ent);
    assert(proj_res.kind == vfs::ThumbnailKind::Badge);
    assert(proj_res.badge == "PROJ");

    // Folder preview skips hidden & .trashed items and caps at max_items=4
    const auto fp = thumb->preview_folder(*mem, "/home/docs", 4, 36);
    assert(fp.total_items == 5); // 4 files + 1 subdir
    assert(fp.items.size() == 4);
    assert(fp.items[0].kind == vfs::EntryKind::File);

    // Pictures come first, in a stable per-folder pseudo-random order.
    CHECK_THUMB(mem->mkdir_p("/home/pics"));
    for (const char *n : {"a.txt", "b.png", "c.jpg", "d.webp", "e.png", "f.md"}) {
      const std::string path = std::string("/home/pics/") + n;
      const std::string body = "x";
      CHECK_THUMB(mem->write_bytes(path, std::span<const std::uint8_t>(
          reinterpret_cast<const std::uint8_t *>(body.data()), body.size())));
    }
    CHECK_THUMB(mem->mkdir_p("/home/pics/sub"));
    const auto pics1 = thumb->preview_folder(*mem, "/home/pics", 6, 36);
    const auto pics2 = thumb->preview_folder(*mem, "/home/pics", 6, 36);
    CHECK_THUMB(pics1.total_items == 7 && pics1.items.size() == 6);
    for (std::size_t i = 0; i < 4; ++i) { // the 4 pictures lead
      CHECK_THUMB(pics1.items[i].thumbnail.kind == vfs::ThumbnailKind::ImageUri);
      CHECK_THUMB(pics1.items[i].name == pics2.items[i].name); // stable
    }
    CHECK_THUMB(pics1.items[4].name == "a.txt" && pics1.items[5].name == "f.md");
    // Different folders shuffle differently (same names, other path).
    CHECK_THUMB(mem->mkdir_p("/home/pics2"));
    for (const char *n : {"b.png", "c.jpg", "d.webp", "e.png"}) {
      const std::string body = "x";
      CHECK_THUMB(mem->write_bytes(std::string("/home/pics2/") + n,
          std::span<const std::uint8_t>(
              reinterpret_cast<const std::uint8_t *>(body.data()), body.size())));
    }
    const auto other = thumb->preview_folder(*mem, "/home/pics2", 4, 36);
    bool differs = false;
    for (std::size_t i = 0; i < 4; ++i) {
      differs = differs || other.items[i].name != pics1.items[i].name;
    }
    CHECK_THUMB(differs);

    // Per-window color override generates distinct --giraffa-win-secondary / --giraffa-win-tint
    config::AppHeaderColors custom_col;
    custom_col.primary_bg = "#F2B8B5";
    custom_col.primary_fg = "#3B1211";
    custom_col.slash_bg = "#D69B98";
    custom_col.secondary_bg = "#B84A62";
    custom_col.secondary_fg = "#FFF8F8";

    const std::string css_default =
        scene.window_theme().app_tokens_css_for("giraffa-filer", nullptr);
    const std::string css_override =
        scene.window_theme().app_tokens_css_for("giraffa-filer", &custom_col);
    assert(css_default.find("--giraffa-surface-elevated:") != std::string::npos);
    assert(css_default.find("--giraffa-border-strong:") != std::string::npos);
    assert(css_override.find("--giraffa-win-secondary: #B84A62;") !=
           std::string::npos);
    assert(css_override != css_default);
    assert(scene.set_window_color_override(42, custom_col));
  }

  // 8) Regression checks: symlink shred refusal, dir read safety, theme traversal,
  // ConfigDocument escaped string lists, huge native_window_count cap.
  {
    auto local_vfs = vfs::create_local_fs_vfs();
    const auto tmp_dir =
        std::filesystem::temp_directory_path() / "giraffa_vfs_regression_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    std::filesystem::create_directories(tmp_dir, ec);
    // read_bytes on a directory must return nullopt (no std::bad_alloc)
    assert(!local_vfs->read_bytes(tmp_dir.string()).has_value());
    // shred_file on a symlink must fail and leave target file untouched
    const auto target = tmp_dir / "precious.txt";
    const auto link = tmp_dir / "link.txt";
    const std::string payload = "keep-me";
    assert(local_vfs->write_bytes(
        target.string(),
        std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t *>(payload.data()),
            payload.size())));
    std::filesystem::create_symlink(target, link, ec);
    if (!ec) {
      assert(!local_vfs->shred_file(link.string(), 2));
      const auto still_there = local_vfs->read_bytes(target.string());
      assert(still_there.has_value());
      assert(std::string(still_there->begin(), still_there->end()) == payload);
    }
    std::filesystem::remove_all(tmp_dir, ec);

    // ThemePack::load rejects path traversal
    config::ThemePack bad_pack;
    assert(!config::ThemePack::load(
        std::string(GIRAFFA_PROJECT_ROOT) + "/themes", "../config", bad_pack));
    assert(!config::ThemePack::load(
        std::string(GIRAFFA_PROJECT_ROOT) + "/themes", "/tmp", bad_pack));

    // ConfigDocument escaped quotes/commas round-trip
    config::ConfigDocument list_doc;
    const std::vector<std::string> orig{"a\"b,c", "dir\\", "plain"};
    list_doc.set_string_list("s", "k", orig);
    config::ConfigDocument reparsed;
    assert(reparsed.parse(list_doc.serialize()));
    assert(reparsed.get_string_list("s", "k") == orig);
    // Names of workspaces: an unnamed one keeps its place in the list.
    const std::vector<std::string> names{"Диплом", "", "", "a, \"b\"", ""};
    list_doc.set_string_list("spaces", "names", names);
    assert(reparsed.parse(list_doc.serialize()));
    assert(reparsed.get_string_list("spaces", "names") == names);

    // Untrusted huge native_window_count does not hang
    const auto huge = vfs::ProjectSnapshot::parse(
        "[project]\nname = \"evil\"\nnative_window_count = 9223372036854775807\n");
    assert(huge.has_value() && huge->native_windows.empty());
  }
  std::cout << "   [PASS] Isolated IThumbnailBackend & window color-flow tokens\n";

  std::cout << "All config, theme pack, locked board, VFS, trash & snapshot tests passed.\n";
  return 0;
}
