#include <giraffa/config/session_config.hxx>
#include <giraffa/config/theme_engine.hxx>
#include <giraffa/objects/action_registry.hxx>
#include <giraffa/objects/datatype_registry.hxx>
#include <giraffa/objects/flow_transformer.hxx>
#include <giraffa/objects/library_loader.hxx>
#include <giraffa/protocol/codec.hxx>
#include <giraffa/raster/image_decoder.hxx>
#include <giraffa/raster/raster_engine.hxx>
#include <giraffa/vfs/vfs_backend.hxx>
#include <giraffa/wm/grouping_policy.hxx>
#include <giraffa/wm/session_manager.hxx>
#include <giraffa/wm/wallpaper_backend.hxx>
#include <giraffa/wm/window_manager.hxx>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <filesystem>
#include <cstdlib>
#include <iostream>
#include <string>
#include <variant>

using namespace giraffa;

namespace {

void check_w(bool ok, const char *expr, int line) {
  if (!ok) {
    std::cerr << "[FAIL] line " << line << ": " << expr << '\n';
    std::exit(1);
  }
}
#define CHECK_W(expr) check_w((expr), #expr, __LINE__)

wm::SessionManager make_test_session(const std::string &layout = "corner",
                                     const std::string &side = "left") {
  const std::string root = GIRAFFA_PROJECT_ROOT;
  config::SessionConfig cfg;
  const bool cfg_ok =
      config::SessionConfig::load_file(root + "/config/session.conf", cfg);
  assert(cfg_ok);
  assert(cfg.column_panel() && cfg.panel_on_left()); // what the desktop starts with
  cfg.panel_layout = layout;
  cfg.panel_side = side;

  const std::string themes_dir = root + "/" + cfg.themes_dir;
  config::ThemeLibrary themes({{themes_dir, config::ThemeOrigin::System}});
  assert(!themes.list().empty());

  config::ThemePack pack;
  const bool pack_ok = config::ThemePack::load(themes_dir, cfg.theme, pack);
  assert(pack_ok);

  return wm::SessionManager(std::move(cfg), std::move(pack), std::move(themes), false);
}

void test_initial_state_and_boards() {
  auto sm = make_test_session();

  // First workspace is active by default, top bar is 40px, rail has no built-in clutter
  assert(sm.active_board_index() == 0);
  assert(!sm.config().boards[sm.active_board_index()].locked);
  assert(sm.config().panel_top_height == 40);
  assert(sm.config().window_header_height == 0); // as the theme says
  assert(sm.window_theme().titlebar_height == 32);

  const auto wa = sm.compute_workarea();
  assert(wa.y == 40.0f);
  assert(wa.width ==
         static_cast<float>(sm.viewport_width() - sm.config().panel_top_height));
  assert(sm.rail_collapsed()); // quiet by default; as thick as the top bar
  assert(sm.build_shell_model()->rail_width == 40.0f);

  auto initial_model = sm.build_shell_model();
  assert(initial_model->rail.empty());
  assert(initial_model->top_height == 40.0f);

  // Switch to second workspace
  auto acts = sm.handle_shell_click("board-ws2");
  assert(acts.size() == 1);
  assert(std::holds_alternative<wm::SessionActionSwitchBoard>(acts[0]));
  assert(sm.active_board_index() == 1);

  // The collapsed panel has no room for the edit field: no renaming there.
  (void)sm.handle_shell_click("board-ws2");
  assert(!sm.is_renaming_workspace());
  (void)sm.handle_shell_click("btn-toggle-rail");

  // Clicking the already-active workspace starts inline renaming
  auto rename_start = sm.handle_shell_click("board-ws2");
  assert(rename_start.empty());
  assert(sm.is_renaming_workspace());
  auto edit_model = sm.build_shell_model();
  assert(edit_model->boards[1].editing);

  // Type a new name (Backspace + UTF-8 text + Enter commits)
  std::vector<wm::SessionAction> rename_acts;
  for (int i = 0; i < 12; ++i) {
    assert(sm.handle_rename_input(
        input::KeyInputEvent{input::KeyCode::Backspace, 0, 0,
                             input::KeyAction::Pressed, 0, 0},
        rename_acts));
  }
  assert(sm.handle_rename_input(input::TextInputEvent{"Dev", 0}, rename_acts));
  assert(sm.handle_rename_input(
      input::KeyInputEvent{input::KeyCode::Enter, 0, 0,
                           input::KeyAction::Pressed, 0, 0},
      rename_acts));
  assert(!sm.is_renaming_workspace());
  assert(rename_acts.size() == 1);
  assert(std::holds_alternative<wm::SessionActionConfigureBoards>(rename_acts[0]));
  assert(sm.config().boards[1].name == "Dev");

  // Switch back to ws1 and request project save
  acts = sm.handle_shell_click("board-ws1");
  assert(acts.size() == 1);
  auto save_user = sm.handle_shell_click("btn-save-project");
  assert(save_user.size() == 1);
  auto *sv = std::get_if<wm::SessionActionSaveProject>(&save_user[0]);
  assert(sv != nullptr);
  assert(sv->board_id == "ws1");

  // Save completion populates shelf (deduplicated) and clicking opens it
  sm.on_project_save_finished(true, "ws1.giraffa-project");
  sm.on_project_save_finished(true, "ws1.giraffa-project");
  assert(sm.shelf_items().size() == 1);

  auto open_acts = sm.handle_shell_click("shelf-item-0");
  assert(open_acts.size() == 1);
  auto *op = std::get_if<wm::SessionActionOpenProjectFile>(&open_acts[0]);
  assert(op != nullptr);
  assert(op->filename == "ws1.giraffa-project");
}

void test_maximize_per_app_colors_and_destroy_cleanup() {
  auto sm = make_test_session();
  (void)sm.handle_shell_click("btn-toggle-rail");
  assert(!sm.rail_collapsed() && !sm.rail_collapsed_choice());

  // Register a demo editor window with its own app_id
  sm.on_window_created(42, "Notes", "giraffa-demo-editor");

  // Maximize via typed shell hook
  auto acts = sm.handle_shell_hook(
      wm::ShellHookEvent{wm::ShellHookKind::ToggleMaximize, 42});
  assert(sm.maximized_surface() == 42);
  assert(sm.rail_collapsed()); // auto_collapse_widgets_on_max
  assert(!sm.rail_collapsed_choice()); // ...is not the user's choice
  (void)sm.handle_shell_click("btn-toggle-rail"); // opened over the window
  (void)sm.handle_shell_click("btn-toggle-rail");
  assert(!sm.rail_collapsed_choice());
  assert(acts.size() == 2);

  // MergedHeader must use giraffa-demo-editor's sage palette, not default honey
  const auto model = sm.build_shell_model();
  assert(model->merged.active);
  assert(model->merged.title == "Notes");
  const auto expected_primary = raster::parse_hex_color(
      sm.theme().tokens.colors_for_app("giraffa-demo-editor").primary_bg);
  const auto default_primary =
      raster::parse_hex_color(sm.theme().tokens.default_app_colors.primary_bg);
  assert(expected_primary.r != default_primary.r ||
         expected_primary.g != default_primary.g);
  assert(model->merged.primary_bg.r == expected_primary.r &&
         model->merged.primary_bg.g == expected_primary.g &&
         model->merged.primary_bg.b == expected_primary.b);

  // Destroying a maximized window must clear maximized state and restore rail
  auto cleanup = sm.on_window_destroyed(42);
  assert(sm.maximized_surface() == 0);
  assert(!sm.rail_collapsed());
  assert(cleanup.size() == 1);
  assert(std::holds_alternative<wm::SessionActionSetWorkarea>(cleanup[0]));
}

void test_morph_widget_rail_modes_and_theme_cycle() {
  auto sm = make_test_session();
  sm.on_window_created(7, "Filer", "giraffa-filer");

  // Morph into live widget -> docks surface into right ┐-panel card slot
  auto morph_acts = sm.handle_shell_hook(
      wm::ShellHookEvent{wm::ShellHookKind::MorphToWidget, 7});
  assert(!sm.rail_collapsed());
  assert(morph_acts.size() == 3);
  auto *dock = std::get_if<wm::SessionActionDockWidget>(&morph_acts[1]);
  assert(dock && dock->surface_id == 7 && dock->visible);
  const auto slot0 = sm.compute_morphed_widget_slot(0);
  assert(dock->slot_rect.x == slot0.x && dock->slot_rect.y == slot0.y &&
         dock->slot_rect.width == slot0.width &&
         dock->slot_rect.height == slot0.height);

  // ShellModel reserves live_body_height on the Morphed card
  const auto model = sm.build_shell_model();
  assert(!model->rail.empty() &&
         model->rail[0].kind == raster::RailCardKind::Morphed &&
         model->rail[0].live_body_height > 0.0f);

  // Collapse rail -> hides the live surface without resizing it & notifies Mini mode
  auto collapse_acts = sm.handle_shell_click("btn-toggle-rail");
  assert(sm.rail_collapsed());
  bool got_mini_dock = false;
  bool got_mini = false;
  for (const auto &a : collapse_acts) {
    if (const auto *dk = std::get_if<wm::SessionActionDockWidget>(&a)) {
      if (dk->surface_id == 7 && !dk->visible &&
          dk->slot_rect.width == slot0.width &&
          dk->slot_rect.height == slot0.height) {
        got_mini_dock = true;
      }
    }
    if (const auto *pm =
            std::get_if<wm::SessionActionNotifyPresentationMode>(&a)) {
      if (pm->surface_id == 7 &&
          pm->mode == protocol::SurfacePresentationMode::Mini) {
        got_mini = true;
      }
    }
  }
  assert(got_mini_dock);
  assert(got_mini);

  // Pop widget back out -> undocks back to framed window + Window mode
  auto pop_acts = sm.handle_shell_click("popout-7");
  assert(pop_acts.size() == 2);
  auto *undock = std::get_if<wm::SessionActionUndockWidget>(&pop_acts[0]);
  auto *pm = std::get_if<wm::SessionActionNotifyPresentationMode>(&pop_acts[1]);
  assert(undock && undock->surface_id == 7);
  assert(pm && pm->mode == protocol::SurfacePresentationMode::Window);

  // Cycle theme
  const std::string before_theme = sm.theme().tokens.name;
  auto theme_acts = sm.handle_shell_click("btn-cycle-theme");
  assert(theme_acts.size() == 1);
  assert(std::holds_alternative<wm::SessionActionSetWindowTheme>(theme_acts[0]));
  assert(sm.theme().tokens.name != before_theme);
}

void test_apply_wm_action_and_malformed_ids() {
  auto sm = make_test_session();
  // Malformed target ids must not throw or crash
  assert(sm.handle_shell_click("popout-notanumber").empty());
  assert(sm.handle_shell_click("shelf-item-999").empty());
  assert(sm.handle_shell_click("board-nonexistent").empty());

  // Apply WM actions against a real RasterEngine + WindowManager
  raster::RasterEngine engine;
  wm::WindowManager wm_inst(engine.scene(), sm.compute_workarea());
  wm_inst.workspaces().configure_boards(sm.config().boards);

  const auto resize_acts = sm.set_viewport(1600, 900);
  assert(resize_acts.size() == 2);
  for (const auto &a : resize_acts) {
    assert(wm::apply_wm_action(a, engine, wm_inst, 9000));
  }
  assert(wm_inst.workarea().width ==
         static_cast<float>(1600 - sm.config().panel_top_height));

  // Maximize + unmaximize via merged header must keep visual_state rect in sync with geometry
  raster::WindowCreateParams wp;
  wp.id = 55;
  wp.role = protocol::SurfaceRole::Toplevel;
  wp.decoration = protocol::DecorationMode::Themed;
  wp.title = "Notes";
  wp.app_id = "giraffa-demo-editor";
  wp.geometry = raster::RectF{140.0f, 90.0f, 520.0f, 400.0f};
  auto *w55 = engine.scene().create_window(wp, nullptr);
  assert(w55 != nullptr);
  wm_inst.manage_window(55);
  sm.on_window_created(55, "Notes", "giraffa-demo-editor");

  for (const auto &a : sm.handle_shell_hook(
           wm::ShellHookEvent{wm::ShellHookKind::ToggleMaximize, 55})) {
    assert(wm::apply_wm_action(a, engine, wm_inst, 9000));
  }
  assert(w55->maximized);
  assert(w55->decoration == protocol::DecorationMode::Custom);
  const auto max_vis = wm_inst.visual_state(55)->rect.target();
  assert(max_vis.width == w55->geometry.width);
  assert(max_vis.height == w55->geometry.height);

  for (const auto &a : sm.handle_shell_click("btn-merged-unmax")) {
    assert(wm::apply_wm_action(a, engine, wm_inst, 9000));
  }
  assert(!w55->maximized);
  assert(w55->decoration == protocol::DecorationMode::Themed);
  assert(w55->geometry.width == 520.0f);
  assert(wm_inst.visual_state(55)->rect.target().width == 520.0f);
  assert(wm_inst.visual_state(55)->rect.target().x == w55->geometry.x);
}

void test_system_board_actions_and_flow_transformers() {
  auto sm = make_test_session();

  // Receive a flow item and verify trash policy cycling & shelf clear
  sm.on_flow_item_received("note.html", "Converted");

  // Cycle trash policy: suffix -> xattr -> vault -> suffix
  const std::string p0 = sm.config().trash_policy;
  (void)sm.handle_shell_click("sys-cycle-trash");
  assert(sm.config().trash_policy != p0);
  (void)sm.handle_shell_click("sys-cycle-trash");
  (void)sm.handle_shell_click("sys-cycle-trash");
  assert(sm.config().trash_policy == p0);

  // Clear shelf
  assert(!sm.shelf_items().empty());
  (void)sm.handle_shell_click("sys-clear-shelf");
  assert(sm.shelf_items().empty());

  // FlowTransformerRegistry: Markdown -> HTML and PlainText -> Report
  const auto reg = objects::FlowTransformerRegistry::create_default();
  assert(reg.size() >= 2);

  objects::FlowPayload md;
  md.mime_type = "text/markdown";
  md.suggested_name = "hello.md";
  const std::string md_src = "# Hello\n\n- One\n- Two\n";
  md.bytes.assign(md_src.begin(), md_src.end());
  const auto md_res = reg.transform(md);
  assert(md_res.has_value());
  assert(md_res->output_mime == "text/html");
  assert(md_res->output_filename == "hello.html");
  const std::string md_html(md_res->output_bytes.begin(),
                            md_res->output_bytes.end());
  assert(md_html.find("<h1>Hello</h1>") != std::string::npos);
  assert(md_html.find("<li>One</li>") != std::string::npos);

  objects::FlowPayload log;
  log.mime_type = "text/plain";
  log.suggested_name = "build.log";
  const std::string log_src = "line1\nline2\n";
  log.bytes.assign(log_src.begin(), log_src.end());
  const auto log_res = reg.transform(log);
  assert(log_res.has_value());
  assert(log_res->output_filename == "build.report.html");
  const std::string log_html(log_res->output_bytes.begin(),
                             log_res->output_bytes.end());
  assert(log_html.find("<pre>line1\nline2\n</pre>") != std::string::npos);

  // Dock launchers, dock window focus, and "+" new project board
  sm.set_launchers({raster::ShellAppLauncher{"giraffa-filer", "Filer"}});
  const auto m2 = sm.build_shell_model();
  assert(m2->launchers.size() == 1 && m2->launchers[0].app_id == "giraffa-filer");

  const auto la = sm.handle_shell_click("launch-giraffa-filer");
  assert(la.size() == 1);
  auto *launch_act = std::get_if<wm::SessionActionLaunchApp>(&la[0]);
  assert(launch_act && launch_act->app_id == "giraffa-filer");

  const auto fa = sm.handle_shell_click("dock-win-42");
  assert(fa.size() == 1);
  auto *focus_act = std::get_if<wm::SessionActionFocusWindow>(&fa[0]);
  assert(focus_act && focus_act->surface_id == 42);

  const std::size_t boards_before = sm.config().boards.size();
  const auto ba = sm.handle_shell_click("btn-add-board");
  assert(sm.config().boards.size() == boards_before + 1);
  assert(ba.size() == 2);
  assert(std::holds_alternative<wm::SessionActionConfigureBoards>(ba[0]));
  assert(std::holds_alternative<wm::SessionActionSwitchBoard>(ba[1]));

  // Native widget catalog, picker, auto-docking on create, pin-to-board, and close
  sm.set_widget_catalog({raster::ShellWidgetCatalogItem{
      "giraffa-widget-sysmon", "System Monitor"}});
  assert(!sm.widget_picker_open());
  (void)sm.handle_shell_click("btn-toggle-widget-picker");
  assert(sm.widget_picker_open());

  const auto add_w = sm.handle_shell_click("add-widget-giraffa-widget-sysmon");
  assert(!sm.widget_picker_open());
  assert(add_w.size() == 1);
  auto *wlaunch = std::get_if<wm::SessionActionLaunchApp>(&add_w[0]);
  assert(wlaunch && wlaunch->app_id == "giraffa-widget-sysmon");

  // Native widget surface auto-docks into right rail and stays out of app dock
  const auto wc_acts = sm.on_window_created(
      99, "System Monitor", "giraffa-widget-sysmon", /*is_widget=*/true);
  assert(!wc_acts.empty());
  const auto mw = sm.build_shell_model();
  assert(!mw->rail.empty() && mw->rail[0].is_native_widget &&
         mw->rail[0].surface_id == 99);
  for (const auto &d : mw->dock) {
    assert(d.surface_id != 99);
  }

  // Pin widget onto active Project Board
  const auto pin_acts = sm.handle_shell_click("pin-board-99");
  assert(!pin_acts.empty());
  auto *pin = std::get_if<wm::SessionActionPinWidgetToBoard>(&pin_acts[0]);
  assert(pin && pin->surface_id == 99 && pin->board_rect.width > 100.0f);

  // Close widget
  const auto cls_acts = sm.handle_shell_click("close-widget-99");
  assert(cls_acts.size() == 1);
  auto *cls = std::get_if<wm::SessionActionCloseWindow>(&cls_acts[0]);
  assert(cls && cls->surface_id == 99);

  // Wallpapers: global, per-workspace override, and top-bar cycle button
  sm.set_available_wallpapers(
      {"share/wallpapers/giraffa-prism.svg",
       "share/wallpapers/giraffa-horizon.svg"});
  auto wp_m0 = sm.build_shell_model();
  assert(wp_m0->has_wallpaper_picker);
  assert(wp_m0->wallpaper_uri.empty());

  (void)sm.handle_shell_click("btn-cycle-wallpaper");
  auto wp_m1 = sm.build_shell_model();
  assert(wp_m1->wallpaper_uri == "file://share/wallpapers/giraffa-prism.svg");

  (void)sm.handle_shell_click("btn-cycle-wallpaper");
  auto wp_m2 = sm.build_shell_model();
  assert(wp_m2->wallpaper_uri == "file://share/wallpapers/giraffa-horizon.svg");

  // Third click wraps back to solid canvas
  (void)sm.handle_shell_click("btn-cycle-wallpaper");
  auto wp_m3 = sm.build_shell_model();
  assert(wp_m3->wallpaper_uri.empty());

  // "All Apps and Widgets" launches Filer in Start Menu (--apps) mode
  (void)sm.handle_shell_click("btn-apps-menu"); // the launcher
  assert(sm.build_shell_model()->search_open);
  (void)sm.handle_shell_click("btn-apps-menu");
  assert(!sm.build_shell_model()->search_open);
  const auto apps_acts = sm.handle_shell_click("btn-apps-window");
  assert(apps_acts.size() == 1);
  auto *apps_la = std::get_if<wm::SessionActionLaunchApp>(&apps_acts[0]);
  assert(apps_la != nullptr);
  assert(apps_la->app_id == "giraffa-filer");
  assert(!apps_la->extra_args.empty() && apps_la->extra_args[0] == "--apps");

  // Minimize hook + dock toggle (focus -> minimize -> restore) + saved floating rect restore
  sm.on_window_created(77, "Notes", "giraffa-demo-editor");
  // New windows take focus; open a second one so 77 starts unfocused.
  sm.on_window_created(78, "Build", "giraffa-build");
  const auto f1 = sm.handle_shell_click("dock-win-77");
  assert(f1.size() == 1 &&
         std::holds_alternative<wm::SessionActionFocusWindow>(f1[0]));
  // Clicking already-focused dock item minimizes it
  const auto f2 = sm.handle_shell_click("dock-win-77");
  assert(f2.size() == 1 &&
         std::holds_alternative<wm::SessionActionMinimizeWindow>(f2[0]));
  const auto dm = sm.build_shell_model();
  bool found_min = false;
  for (const auto &d : dm->dock) {
    if (d.surface_id == 77) {
      assert(d.minimized && !d.focused);
      found_min = true;
    }
  }
  assert(found_min);
  // Clicking minimized dock item restores & focuses it
  const auto f3 = sm.handle_shell_click("dock-win-77");
  assert(f3.size() == 1 &&
         std::holds_alternative<wm::SessionActionFocusWindow>(f3[0]));
}

void test_dock_pinning_reordering_and_widget_drag() {
  auto sm = make_test_session();

  // Pin apps and a file shortcut
  assert(sm.pin_launcher(raster::ShellAppLauncher{"giraffa-filer", "Filer"}));
  assert(sm.pin_launcher(raster::ShellAppLauncher{"giraffa-build", "Build"}));
  // Duplicate without insert index is ignored
  assert(!sm.pin_launcher(raster::ShellAppLauncher{"giraffa-filer", "Filer"}));
  assert(sm.launchers().size() == 2);

  // Insert file shortcut at index 1
  raster::ShellAppLauncher doc_pin;
  doc_pin.name = "README.md";
  doc_pin.uri = "file:///tmp/README.md";
  assert(sm.pin_launcher(doc_pin, 1));
  assert(sm.launchers().size() == 3);
  assert(sm.launchers()[1].uri == "file:///tmp/README.md");

  // Reorder: move index 2 ("Build") to index 0
  assert(sm.move_launcher(2, 0));
  assert(sm.launchers()[0].app_id == "giraffa-build");
  assert(sm.launchers()[1].app_id == "giraffa-filer");
  assert(sm.launchers()[2].uri == "file:///tmp/README.md");

  // Clicking pinned file shortcut emits SessionActionOpenUri
  const auto open_acts = sm.handle_shell_click("launch-pin-2");
  assert(open_acts.size() == 1);
  auto *ou = std::get_if<wm::SessionActionOpenUri>(&open_acts[0]);
  assert(ou != nullptr && ou->uri == "file:///tmp/README.md" && !ou->is_dir);

  // Unpin via right-click target id (app and file pin)
  (void)sm.handle_shell_click("unpin-pin-2");
  assert(sm.launchers().size() == 2);
  (void)sm.handle_shell_click("unpin-giraffa-build");
  assert(sm.launchers().size() == 1 && sm.launchers()[0].app_id == "giraffa-filer");
  assert(sm.unpin_launcher_by_ref("app://giraffa-filer"));
  assert(sm.launchers().empty());

  // Reorder docked widgets and pin at custom coordinates
  (void)sm.on_window_created(101, "Clock", "giraffa-widget-clock", true);
  (void)sm.on_window_created(102, "Sysmon", "giraffa-widget-sysmon", true);
  auto m0 = sm.build_shell_model();
  assert(m0->rail.size() == 2 && m0->rail[0].surface_id == 101 &&
         m0->rail[1].surface_id == 102);

  const auto reord = sm.reorder_morphed_widget(102, 0);
  assert(reord.size() == 2);
  auto m1 = sm.build_shell_model();
  assert(m1->rail[0].surface_id == 102 && m1->rail[1].surface_id == 101);

  const auto pinned = sm.pin_widget_at(102, 400.0f, 300.0f);
  assert(!pinned.empty());
  auto *pin_act = std::get_if<wm::SessionActionPinWidgetToBoard>(&pinned[0]);
  assert(pin_act != nullptr && pin_act->surface_id == 102);
  assert(pin_act->board_rect.x >= 12.0f && pin_act->board_rect.y >= 52.0f);
  assert(sm.build_shell_model()->rail.size() == 1);
}

void test_panel_programs_follow_the_workspace() {
  auto sm = make_test_session();
  sm.set_launchers({raster::ShellAppLauncher{"giraffa-filer", "Filer"},
                    raster::ShellAppLauncher{"giraffa-build", "Build"}});
  (void)sm.on_window_created(10, "Filer", "giraffa-filer");
  (void)sm.on_window_created(11, "Notes", "giraffa-demo-editor");

  // Pins keep their place; windows of unpinned apps follow.
  auto m = sm.build_shell_model();
  auto rows = raster::rail_rows(*m);
  CHECK_W(rows.size() == 3);
  CHECK_W(rows[0].pin == 0u && rows[0].window == 0u);
  CHECK_W(rows[1].pin == 1u && !rows[1].window);
  CHECK_W(!rows[2].pin && rows[2].window == 1u);

  // A drop lands at the pin position under the pointer.
  const auto g = sm.rail_layout();
  CHECK_W(sm.compute_pin_insert_index(g.row_rect(0).y) == 0);
  CHECK_W(sm.compute_pin_insert_index(g.row_rect(1).y) == 1);
  CHECK_W(sm.compute_pin_insert_index(g.row_rect(6).y) == 2);

  // On another workspace only the pins remain.
  (void)sm.handle_shell_click("board-ws2");
  m = sm.build_shell_model();
  rows = raster::rail_rows(*m);
  CHECK_W(rows.size() == 2 && !rows[0].window && !rows[1].window);

  // Clicking a window that lives elsewhere goes to its workspace, even when it
  // was the focused one there (it must not minimize).
  const auto acts = sm.handle_shell_click("dock-win-11");
  CHECK_W(acts.size() == 1 &&
          std::holds_alternative<wm::SessionActionFocusWindow>(acts[0]));
  CHECK_W(sm.active_board_index() == 0);

  // Widgets hang off the bottom edge and give way to the program list.
  (void)sm.on_window_created(20, "Clock", "giraffa-widget-clock", true);
  (void)sm.on_window_created(21, "Sysmon", "giraffa-widget-sysmon", true);
  const auto e = sm.rail_layout();
  CHECK_W(!e.collapsed && e.widgets == 2);
  CHECK_W(e.widget_rect(1).y + e.widget_rect(1).height <= e.system_top());
  CHECK_W(e.widget_rect(0).y + e.widget_rect(0).height <= e.widget_rect(1).y);
  auto low = e;
  low.bottom = 480.0f;
  CHECK_W(!low.widget_visible(0) && low.widget_visible(1));
  CHECK_W(low.row_capacity() >= raster::RailLayout::kMinRows);
}

void test_tab_groups_and_launcher_grid() {
  auto sm = make_test_session();
  for (const auto &[id, app] : std::vector<std::pair<raster::SurfaceId, std::string>>{
           {1, "a"}, {2, "b"}, {3, "c"}}) {
    (void)sm.on_window_created(id, app, app);
  }
  (void)sm.handle_shell_hook(
      wm::ShellHookEvent{wm::ShellHookKind::TabGroupChanged, 3, 0, {1, 3}});

  // Collapsed: one row per group (its active tab). Open: every tab, together.
  std::vector<raster::RailRow> rows;
  auto listed = [&] {
    const auto model = sm.build_shell_model();
    rows = raster::rail_rows(*model);
    std::vector<std::uint64_t> ids;
    for (const auto &row : rows) ids.push_back(model->dock[*row.window].surface_id);
    return ids;
  };
  using Ids = std::vector<std::uint64_t>;
  CHECK_W((listed() == Ids{3, 2}));
  (void)sm.handle_shell_click("btn-toggle-rail");
  CHECK_W((listed() == Ids{1, 3, 2}));
  CHECK_W(!rows[0].joined && rows[1].joined && !rows[2].joined);

  // A maximized group shows its tabs in the top bar; clicking one switches.
  (void)sm.handle_shell_hook(wm::ShellHookEvent{wm::ShellHookKind::ToggleMaximize, 3});
  auto m = sm.build_shell_model();
  CHECK_W(m->merged.tabs.size() == 2 && m->merged.tabs[1].active);
  const auto acts = sm.handle_shell_click("merged-tab-1");
  CHECK_W(acts.size() == 1 &&
          std::get_if<wm::SessionActionFocusWindow>(&acts[0])->surface_id == 1);
  m = sm.build_shell_model();
  CHECK_W(m->merged.tabs[0].active && !m->merged.tabs[1].active);

  // Closing a tab dissolves a group of two.
  (void)sm.on_window_destroyed(3);
  m = sm.build_shell_model();
  for (const auto &d : m->dock) CHECK_W(d.group == 0);

  // Launcher: programs only, recent first, arrows move by cell.
  std::vector<wm::SessionAppEntry> apps;
  for (int i = 0; i < 7; ++i) {
    const std::string id = "app" + std::to_string(i);
    apps.push_back({id, id, "Test", false, {}, {}});
  }
  apps.push_back({"wdg", "wdg", "Test", true, {}, {}});
  sm.set_installed_apps(apps);
  sm.set_recent_apps({"app4"});
  std::vector<wm::SessionAction> out;
  auto key = [&](input::KeyCode k, std::uint32_t mods = 0) {
    return sm.handle_global_input(
        input::KeyInputEvent{k, 0, 0, input::KeyAction::Pressed, mods, 0}, out);
  };
  auto release = [&](input::KeyCode k) {
    return sm.handle_global_input(
        input::KeyInputEvent{k, 0, 0, input::KeyAction::Released, 0, 0}, out);
  };
  // Nothing is open: every key belongs to the focused app.
  CHECK_W(!sm.handle_global_input(input::TextInputEvent{"a", 0}, out));
  for (const auto k : {input::KeyCode::Enter, input::KeyCode::Down,
                       input::KeyCode::Escape, input::KeyCode::K}) {
    CHECK_W(!key(k) && !release(k));
  }
  CHECK_W(!key(input::KeyCode::Digit1, input::ModSuper));

  // The app saw Enter go down before the launcher opened: it sees it come up.
  CHECK_W(!key(input::KeyCode::Enter));
  CHECK_W(key(input::KeyCode::K, input::ModControl));
  CHECK_W(release(input::KeyCode::K) && !release(input::KeyCode::Enter));
  m = sm.build_shell_model();
  CHECK_W(m->search_open && m->search_results.size() == 8);
  CHECK_W(m->search_results.back().id == "cmd:apps");
  CHECK_W(m->search_results[0].app_id == "app4");
  (void)key(input::KeyCode::Down);
  CHECK_W(sm.build_shell_model()->search_selected == raster::kLauncherColumns);
  (void)key(input::KeyCode::Down); // no row below: stays
  CHECK_W(sm.build_shell_model()->search_selected == raster::kLauncherColumns);
  (void)key(input::KeyCode::Enter);
  CHECK_W(out.size() == 1 && !sm.build_shell_model()->search_open);
  CHECK_W(release(input::KeyCode::Enter)); // pressed in the launcher

  (void)sm.handle_shell_click("btn-apps-menu");
  const auto all_apps = sm.handle_shell_click("search-hit-7");
  CHECK_W(all_apps.size() == 1 && !sm.build_shell_model()->search_open);
  const auto *launch = std::get_if<wm::SessionActionLaunchApp>(&all_apps[0]);
  CHECK_W(launch != nullptr && launch->app_id == "giraffa-filer" &&
          std::find(launch->extra_args.begin(), launch->extra_args.end(), "--apps") !=
              launch->extra_args.end());
}

void test_overlay_input_goes_past_windows() {
  raster::RasterEngine engine;
  wm::WindowManager wm_inst(engine.scene(), raster::RectF{0, 40, 1240, 680});
  CHECK_W(engine.fonts().register_font_file("Roboto", 400, false,
                                            std::string(GIRAFFA_PROJECT_ROOT) +
                                                "/fonts/Roboto-Regular.ttf"));
  auto shell = std::make_shared<raster::ShellSurfaceContent>(engine.fonts());
  auto m = std::make_shared<raster::ShellModel>();
  m->search_open = true;
  m->search_results = {{"app:x", "X", "", "APP", "x", false, false, false}};
  shell->set_model(m);
  CHECK_W(engine.register_native_surface(9000, raster::RectF{0, 0, 1280, 720}, shell,
                                         protocol::SurfaceRole::Desktop));
  raster::WindowCreateParams wp;
  wp.id = 5;
  wp.role = protocol::SurfaceRole::Toplevel;
  wp.geometry = raster::RectF{0, 40, 1240, 680}; // covers the launcher
  (void)engine.scene().create_window(wp, nullptr);
  wm_inst.manage_window(5);
  wm_inst.set_overlay_input(9000, [&](float, float) { return shell->has_modal_overlay(); });
  raster::DisplayList dl;
  shell->paint(dl, raster::RectF{0, 0, 1280, 720});
  shell->paint_topmost_overlay(dl);
  raster::RectF hit{};
  for (const auto &h : shell->hits()) {
    if (h.id == "search-hit-0") hit = h.rect;
  }
  CHECK_W(hit.width > 0);
  const float x = hit.x + 5, y = hit.y + 5;
  auto clicked = [&] {
    std::vector<std::string> ids;
    for (const auto action : {input::ButtonAction::Pressed, input::ButtonAction::Released}) {
      for (const auto &ev :
           wm_inst.process_input(input::PointerButtonEvent{0, action, x, y, 0, 0})) {
        if (const auto *ui = std::get_if<raster::SceneUiEvent>(&ev)) {
          CHECK_W(ui->surface_id == 9000);
          ids.push_back(ui->event.target_id);
        }
      }
    }
    return ids;
  };
  CHECK_W(clicked() == std::vector<std::string>{"search-hit-0"});
  auto closed = std::make_shared<raster::ShellModel>(*m);
  closed->search_open = false;
  shell->set_model(closed);
  CHECK_W(clicked().empty()); // closed: the window gets the click
}

void test_column_panel() {
  // One panel over the whole height: windows get everything beside it.
  for (const char *side : {"left", "right"}) {
    auto sm = make_test_session("column", side);
    const bool left = std::string_view(side) == "left";
    sm.set_viewport(1440, 900);
    const float w = static_cast<float>(sm.config().panel_right_collapsed_width());
    const auto shut = sm.compute_workarea();
    CHECK_W(shut.x == (left ? w : 0.0f) && shut.y == 0.0f);
    CHECK_W(shut.width == 1440.0f - w && shut.height == 900.0f);
    (void)sm.handle_shell_click("btn-toggle-rail");
    const auto open = sm.compute_workarea();
    CHECK_W(open.x == (left ? 252.0f : 0.0f) && open.width == 1440.0f - 252.0f);
    const auto m = sm.build_shell_model();
    CHECK_W(m->column && m->panel_left == left && !m->merged.active);
  }

  auto sm = make_test_session("column");
  sm.set_viewport(1440, 900);
  (void)sm.handle_shell_click("btn-toggle-rail");
  raster::RasterEngine engine;
  wm::WindowManager w(engine.scene(), sm.compute_workarea());
  w.workspaces().configure_boards(sm.config().boards);
  auto apply = [&](const std::vector<wm::SessionAction> &acts) {
    for (const auto &a : acts) (void)wm::apply_wm_action(a, engine, w, 9000);
    for (const auto &hk : w.drain_shell_hooks()) {
      for (const auto &a : sm.handle_shell_hook(hk)) {
        (void)wm::apply_wm_action(a, engine, w, 9000);
      }
    }
  };
  auto open = [&](raster::SurfaceId id, const std::string &title, const std::string &app) {
    raster::WindowCreateParams wp;
    wp.id = id;
    wp.title = title;
    wp.app_id = app;
    wp.geometry = raster::RectF{400, 100, 500, 300};
    (void)engine.scene().create_window(wp, nullptr);
    w.manage_window(id);
    apply(sm.on_window_created(id, title, app));
  };

  // Of three empty workspaces only the active one is worth showing.
  auto visible = [&] {
    std::vector<std::string> names;
    for (const auto model = sm.build_shell_model(); const auto &b : model->boards) {
      if (!b.hidden) names.push_back(b.name);
    }
    return names;
  };
  using Names = std::vector<std::string>;
  CHECK_W(sm.config().boards.size() == 3);
  CHECK_W(visible() == Names{"New space"});

  // A workspace is called after its first program until the user names it.
  open(31, "Mozilla", "org.mozilla.firefox");
  CHECK_W((visible() == Names{"Firefox", "New space"}));
  open(32, "Other", "other");
  CHECK_W((visible() == Names{"Firefox", "New space"}));
  apply(sm.handle_shell_click("board-ws1")); // active: rename in place
  std::vector<wm::SessionAction> acts;
  (void)sm.handle_rename_input(input::KeyInputEvent{.key = input::KeyCode::Enter}, acts);
  CHECK_W(sm.space_names().empty()); // left as it was: still automatic
  apply(sm.handle_shell_click("board-ws1"));
  for (int i = 0; i < 7; ++i) {
    (void)sm.handle_rename_input(input::KeyInputEvent{.key = input::KeyCode::Backspace}, acts);
  }
  (void)sm.handle_rename_input(input::TextInputEvent{"Диплом"}, acts);
  (void)sm.handle_rename_input(input::KeyInputEvent{.key = input::KeyCode::Enter}, acts);
  CHECK_W((visible() == Names{"Диплом", "New space"}));
  CHECK_W(sm.space_names() == Names{"Диплом"});

  // The names survive a restart, and there is always an empty one to go to.
  auto next = make_test_session("column");
  next.restore_space_names({"Диплом", "", "", "Почта"});
  CHECK_W(next.config().boards.size() == 5 && next.space_title(3) == "Почта");
  Names again;
  for (const auto model = next.build_shell_model(); const auto &b : model->boards) {
    if (!b.hidden) again.push_back(b.name);
  }
  CHECK_W((again == Names{"Диплом", "New space", "Почта"}));

  // Maximized windows keep their own title bars, several at a time, and follow
  // the panel's width on every workspace.
  auto maximize = [&](raster::SurfaceId id) {
    engine.scene().set_window_focused(id);
    (void)w.process_input(input::KeyInputEvent{.key = input::KeyCode::Up,
                                               .modifiers = input::ModSuper});
    apply({});
  };
  maximize(31);
  apply(sm.handle_shell_click("board-ws2"));
  open(33, "Notes", "notes");
  maximize(33);
  for (const raster::SurfaceId id : {31, 33}) {
    const auto *win = engine.scene().find_window(id);
    CHECK_W(win->maximized && win->decoration == protocol::DecorationMode::Themed);
  }
  CHECK_W(sm.maximized_surface() == 0 && !sm.build_shell_model()->merged.active);
  CHECK_W(w.toggle_maximized(33)); // back to where it was
  CHECK_W(!engine.scene().find_window(33)->maximized);
  CHECK_W(engine.scene().find_window(33)->geometry.width == 500.0f);
  CHECK_W(w.toggle_maximized(33) && !w.toggle_maximized(777));
  CHECK_W(!sm.build_shell_model()->rail_collapsed); // stays as the user left it
  apply(sm.handle_shell_click("btn-toggle-rail"));
  for (const raster::SurfaceId id : {31, 33}) {
    const auto g = engine.scene().find_window(id)->geometry;
    CHECK_W(g.x == 40.0f && g.y == 0.0f && g.width == 1400.0f && g.height == 900.0f);
  }

  // Going to another space takes the keyboard along: to the window used last
  // there, or to nobody when it is empty.
  CHECK_W(engine.scene().focused_window() == 33);
  apply(sm.handle_shell_click("board-ws1"));
  CHECK_W(engine.scene().focused_window() == 31);
  apply(sm.handle_shell_click("board-ws3"));
  CHECK_W(engine.scene().focused_window() == 0);
  // A click on a row of another space goes straight to it: the window used
  // before stays the one Alt+Tab returns to.
  apply(sm.handle_shell_click("board-ws2"));
  apply(sm.handle_shell_click("dock-win-32"));
  CHECK_W(engine.scene().focused_window() == 32);
  for (const auto action : {input::KeyAction::Pressed, input::KeyAction::Released}) {
    const auto key = action == input::KeyAction::Pressed ? input::KeyCode::Tab
                                                         : input::KeyCode::LeftAlt;
    if (key == input::KeyCode::Tab) {
      (void)w.process_input(input::KeyInputEvent{
          .key = key, .action = action, .modifiers = input::ModAlt});
      CHECK_W(w.switcher_selection() == 31); // the order within the space: 32, 31
    } else {
      (void)w.process_input(input::KeyInputEvent{.key = key, .action = action});
    }
  }

  // Held keys in the launcher: Backspace goes on, Ctrl+K and Enter do not.
  auto held = [&](input::KeyCode kc, std::uint32_t mods = 0) {
    CHECK_W(sm.handle_global_input(input::KeyInputEvent{.key = kc, .modifiers = mods}, acts));
    CHECK_W(sm.handle_global_input(
        input::KeyInputEvent{.key = kc, .action = input::KeyAction::Repeat, .modifiers = mods},
        acts));
    CHECK_W(sm.handle_global_input(
        input::KeyInputEvent{.key = kc, .action = input::KeyAction::Released}, acts));
  };
  held(input::KeyCode::K, input::ModControl);
  CHECK_W(sm.build_shell_model()->search_open);
  (void)sm.handle_global_input(input::TextInputEvent{"abc"}, acts);
  held(input::KeyCode::Backspace);
  CHECK_W(sm.build_shell_model()->search_query == "a");
  held(input::KeyCode::Escape);
  CHECK_W(!sm.build_shell_model()->search_open);
  // A key pressed in an app repeats in the app.
  CHECK_W(!sm.handle_global_input(
      input::KeyInputEvent{.key = input::KeyCode::Down, .action = input::KeyAction::Repeat},
      acts));

  // Editing a name ends with anything that is not typing, and is kept.
  apply(sm.handle_shell_click("board-ws1"));
  if (sm.active_board_index() != 0) apply(sm.handle_shell_click("board-ws1"));
  apply(sm.handle_shell_click("btn-toggle-rail"));
  auto edit = [&](const char *text) {
    CHECK_W(sm.begin_rename_workspace(0));
    CHECK_W(sm.handle_global_input(input::TextInputEvent{text}, acts));
  };
  edit("1");
  CHECK_W(!sm.handle_global_input(
      input::PointerButtonEvent{.action = input::ButtonAction::Pressed, .x = 700,
                                .y = 400}, acts));
  CHECK_W(!sm.is_renaming_workspace() && sm.space_title(0) == "Диплом1");
  edit("2");
  CHECK_W(!sm.handle_global_input(
      input::KeyInputEvent{.key = input::KeyCode::LeftSuper}, acts));
  CHECK_W(!sm.handle_global_input(
      input::KeyInputEvent{.key = input::KeyCode::Digit2, .modifiers = input::ModSuper},
      acts));
  CHECK_W(!sm.is_renaming_workspace() && sm.space_title(0) == "Диплом12");
  edit("3");
  apply(sm.handle_shell_hook({wm::ShellHookKind::WorkspaceSwitched, 1, 1}));
  CHECK_W(!sm.is_renaming_workspace() && sm.space_title(0) == "Диплом123");
}

void test_switching_panel_layout_live() {
  std::cout << "Testing the panel layout switched while a window is maximized...\n";
  auto sm = make_test_session("corner");
  sm.set_viewport(1440, 900);
  raster::RasterEngine engine;
  wm::WindowManager w(engine.scene(), sm.compute_workarea());
  auto apply = [&](const std::vector<wm::SessionAction> &acts) {
    for (const auto &a : acts) (void)wm::apply_wm_action(a, engine, w, 9000);
  };
  raster::WindowCreateParams wp;
  wp.id = 5;
  wp.geometry = raster::RectF{400, 100, 500, 300};
  (void)engine.scene().create_window(wp, nullptr);
  w.manage_window(5);
  apply(sm.on_window_created(5, "Notes", "notes"));
  const bool open_before = !sm.build_shell_model()->rail_collapsed;
  apply(sm.handle_shell_hook({wm::ShellHookKind::ToggleMaximize, 5}));
  CHECK_W(sm.maximized_surface() == 5 && sm.build_shell_model()->rail_collapsed);

  auto next = sm.config();
  next.panel_layout = "column";
  apply(sm.apply_settings(next));
  const auto *win = engine.scene().find_window(5);
  CHECK_W(sm.maximized_surface() == 0 && win->maximized);
  CHECK_W(win->decoration == protocol::DecorationMode::Themed);
  CHECK_W(!sm.build_shell_model()->rail_collapsed == open_before);
  CHECK_W(win->geometry.x == sm.compute_workarea().x &&
          win->geometry.width == sm.compute_workarea().width);

  // Back again: the session does not know what was maximized beside the column.
  next.panel_layout = "corner";
  apply(sm.apply_settings(next));
  CHECK_W(!win->maximized && win->geometry.width == 500.0f);
  apply(sm.handle_shell_hook({wm::ShellHookKind::ToggleMaximize, 5}));
  CHECK_W(win->maximized && sm.maximized_surface() == 5);
  std::cout << "  [PASS]\n";
}

void test_dragging_rows_in_the_column() {
  auto sm = make_test_session("column");
  sm.set_viewport(1440, 900);
  (void)sm.handle_shell_click("btn-toggle-rail");
  raster::RasterEngine engine;
  wm::WindowManager w(engine.scene(), sm.compute_workarea());
  w.workspaces().configure_boards(sm.config().boards);
  auto apply = [&](const std::vector<wm::SessionAction> &acts) {
    for (const auto &a : acts) CHECK_W(wm::apply_wm_action(a, engine, w, 9000));
    for (const auto &hk : w.drain_shell_hooks()) {
      for (const auto &a : sm.handle_shell_hook(hk)) {
        (void)wm::apply_wm_action(a, engine, w, 9000);
      }
    }
  };
  for (raster::SurfaceId id : {1, 2, 3, 4}) {
    raster::WindowCreateParams wp;
    wp.id = id;
    wp.title = wp.app_id = "w" + std::to_string(id);
    wp.geometry = raster::RectF{300.0f + 20.0f * static_cast<float>(id), 100, 500, 300};
    (void)engine.scene().create_window(wp, nullptr);
    w.manage_window(id);
    apply(sm.on_window_created(id, wp.title, wp.app_id));
  }
  // "1 2 +3" = rows of windows 1 and 2, window 3 being a tab of the one above.
  auto list = [&] {
    const auto m = sm.build_shell_model();
    std::string out;
    for (const auto &row : raster::rail_rows(*m)) {
      if (!out.empty()) out += ' ';
      if (row.joined) out += '+';
      out += std::to_string(m->dock[*row.window].surface_id);
    }
    return out;
  };
  auto drop = [&](raster::SurfaceId id, const char *target) {
    apply(sm.drop_window_row(target, id));
    return list();
  };
  const auto *scene_1 = engine.scene().find_window(1);
  CHECK_W(list() == "1 2 3 4");

  // Between rows: only the order changes.
  CHECK_W(drop(4, "rail-gap-1") == "4 1 2 3");
  CHECK_W(drop(4, "rail-gap-end") == "1 2 3 4");
  CHECK_W(drop(2, "rail-gap-2") == "1 2 3 4" && drop(2, "rail-gap-3") == "1 2 3 4");

  // Onto a row: a tab right behind it, on top and with the focus, listed where
  // that row was. The title bar shows the same order.
  CHECK_W(drop(1, "rail-tab-3") == "2 3 +1 4");
  CHECK_W(scene_1->visible && w.is_window_grouped(1));
  CHECK_W(scene_1->geometry.x == 360.0f);
  CHECK_W(engine.scene().focused_window() == 1u);
  CHECK_W(drop(4, "rail-tab-3") == "2 3 +4 +1");
  CHECK_W(w.group_members_of(1) == (std::vector<raster::SurfaceId>{3, 4, 1}));
  CHECK_W(drop(4, "rail-tab-1") == "2 3 +1 +4"); // within the group: just moves
  CHECK_W(engine.scene().focused_window() == 4u);
  CHECK_W(drop(4, "rail-tab-4") == "2 3 +1 +4");
  CHECK_W(drop(2, "rail-gap-end") == "3 +1 +4 2");

  // Out of the group and between rows: a window of its own, in that place.
  CHECK_W(drop(1, "rail-gap-2") == "3 +4 1 2");
  CHECK_W(!w.is_window_grouped(1) && scene_1->visible);
  CHECK_W(drop(3, "rail-gap-3") == "3 4 1 2"); // the first tab, left on its spot
  CHECK_W(!w.is_window_grouped(4));

  // A minimized window comes up when something becomes its tab.
  apply(sm.handle_shell_hook({wm::ShellHookKind::Minimize, 2}));
  CHECK_W(engine.scene().find_window(2)->minimized);
  CHECK_W(drop(1, "rail-tab-2") == "3 4 2 +1");
  for (const auto model = sm.build_shell_model(); const auto &d : model->dock) CHECK_W(!d.minimized);
  CHECK_W(scene_1->visible && !engine.scene().find_window(2)->minimized);

  // From a maximized group a tab leaves at its former size.
  CHECK_W(w.toggle_maximized(1));
  CHECK_W(drop(2, "rail-gap-end") == "3 4 1 2");
  CHECK_W(scene_1->maximized && !engine.scene().find_window(2)->maximized);
  CHECK_W(engine.scene().find_window(2)->geometry.width == 500.0f);

  // Onto a workspace: that window alone goes, its group stays.
  CHECK_W(drop(4, "rail-tab-3") == "3 +4 1 2");
  CHECK_W(drop(4, "board-drop-1") == "3 1 2");
  CHECK_W(w.workspaces().workspace_of(4) == 1u && w.workspaces().workspace_of(3) == 0u);
  CHECK_W(sm.build_shell_model()->boards[1].window_count == 1);

  // Icons only: one icon is the whole window, all its tabs move with it.
  CHECK_W(drop(3, "rail-tab-1") == "1 +3 2");
  apply(sm.handle_shell_click("btn-toggle-rail"));
  CHECK_W(list() == "3 2");
  CHECK_W(drop(3, "rail-gap-end") == "2 3" && w.is_window_grouped(3));
  CHECK_W(drop(3, "rail-gap-3") == "2 3" && drop(3, "rail-gap-2") == "3 2");
  CHECK_W(drop(3, "rail-tab-2") == "3");
  CHECK_W(w.group_members_of(2) == (std::vector<raster::SurfaceId>{2, 1, 3}));
  CHECK_W(engine.scene().focused_window() == 3u);
  CHECK_W(drop(3, "board-drop-1") == "");
  for (raster::SurfaceId id : {1, 2, 3}) CHECK_W(w.workspaces().workspace_of(id) == 1u);
  CHECK_W(w.group_members_of(2).size() == 3);
  apply(sm.handle_shell_click("board-ws2"));
  apply(sm.handle_shell_click("btn-toggle-rail"));
  CHECK_W(drop(2, "rail-gap-end") == "4 1 +3 2" && drop(4, "board-drop-0") == "1 +3 2");
  CHECK_W(drop(3, "rail-gap-1") == "3 1 2");

  // What no longer exists changes nothing.
  for (const char *t : {"rail-tab-77", "rail-tab-x", "board-drop-99", "board-drop-1", "x"}) {
    CHECK_W(drop(1, t) == "3 1 2");
  }
  CHECK_W(drop(77, "rail-gap-3") == "3 1 2");
}

/// The column with real pointer and keyboard events, the way main wires it.
void test_column_input() {
  auto sm = make_test_session("column");
  sm.set_viewport(1440, 900);
  (void)sm.handle_shell_click("btn-toggle-rail");
  raster::RasterEngine engine;
  CHECK_W(engine.fonts().register_font_file("Roboto", 400, false,
                                            std::string(GIRAFFA_PROJECT_ROOT) +
                                                "/fonts/Roboto-Regular.ttf"));
  wm::WindowManager w(engine.scene(), sm.compute_workarea());
  w.workspaces().configure_boards(sm.config().boards);
  auto shell = std::make_shared<raster::ShellSurfaceContent>(engine.fonts());
  CHECK_W(engine.register_native_surface(9000, raster::RectF{0, 0, 1440, 900}, shell,
                                         protocol::SurfaceRole::Desktop));
  w.set_overlay_input(9000, [shell](float x, float y) {
    return shell->overlay_captures(x, y);
  });
  auto sync = [&] {
    w.set_hidden_workspaces(sm.hidden_spaces());
    shell->set_viewport(1440, 900, 1.0f);
    shell->set_model(sm.build_shell_model());
    raster::DisplayList dl;
    shell->paint(dl, raster::RectF{0, 0, 1440, 900});
    shell->paint_topmost_overlay(dl);
  };
  auto apply = [&](const std::vector<wm::SessionAction> &acts) {
    for (const auto &a : acts) (void)wm::apply_wm_action(a, engine, w, 9000);
    for (int i = 0; i < 3; ++i) {
      for (const auto &hk : w.drain_shell_hooks()) {
        for (const auto &a : sm.handle_shell_hook(hk)) {
          (void)wm::apply_wm_action(a, engine, w, 9000);
        }
      }
    }
    sync();
  };
  // Presses at one point, lets go at another; what the shell was told.
  auto drag = [&](float x0, float y0, float x1, float y1,
                  input::MouseButton button = input::MouseButton::Left) {
    const auto b = static_cast<std::uint32_t>(button);
    std::string told;
    std::vector<input::InputEvent> events{
        input::PointerMoveEvent{x0, y0},
        input::PointerButtonEvent{b, input::ButtonAction::Pressed, x0, y0, 0, 0}};
    if (x0 != x1 || y0 != y1) {
      events.push_back(input::PointerMoveEvent{(x0 + x1) / 2, (y0 + y1) / 2});
      events.push_back(input::PointerMoveEvent{x1, y1});
    }
    events.push_back(
        input::PointerButtonEvent{b, input::ButtonAction::Released, x1, y1, 0, 0});
    for (const auto &e : events) {
      for (const auto &ev : w.process_input(e)) {
        if (const auto *ui = std::get_if<raster::SceneUiEvent>(&ev);
            ui != nullptr && ui->surface_id == 9000) {
          told = ui->event.target_id;
          apply(sm.handle_shell_click(told));
        } else if (const auto *d = std::get_if<raster::ScenePresentationDrop>(&ev)) {
          told = d->target_element_id;
          constexpr std::size_t kPrefix = std::string_view("widget-surface://").size();
          apply(sm.drop_window_row(told, std::stoull(d->object.object_uri.substr(kPrefix))));
        }
      }
    }
    apply({});
    return told;
  };
  auto at = [&](std::string_view id) {
    for (const auto &h : shell->hits()) {
      if (h.id == id) return h.rect;
    }
    std::cerr << "no " << id << " in the panel\n";
    std::exit(1);
  };
  auto key = [&](input::KeyCode k, std::uint32_t mods) {
    for (const auto action : {input::KeyAction::Pressed, input::KeyAction::Released}) {
      (void)w.process_input(
          input::KeyInputEvent{.key = k, .action = action, .modifiers = mods});
    }
    apply({});
    return sm.active_board_index();
  };
  auto open = [&](raster::SurfaceId id) {
    raster::WindowCreateParams wp;
    wp.id = id;
    wp.title = wp.app_id = "w" + std::to_string(id);
    wp.geometry = raster::RectF{600, 200, 500, 300};
    (void)engine.scene().create_window(wp, nullptr);
    w.manage_window(id);
    apply(sm.on_window_created(id, wp.title, wp.app_id));
  };
  for (raster::SurfaceId id : {1, 2, 3}) open(id);

  // A window pushed to the left lies under the column, which still gets every
  // click and drop on it.
  engine.scene().set_window_geometry(3, raster::RectF{-100, 60, 500, 600});
  engine.scene().raise_window(3);
  auto r1 = at("dock-win-1"), r2 = at("dock-win-2");
  CHECK_W(drag(r1.x + 40, r1.y + 17, r1.x + 40, r1.y + 17) == "dock-win-1");
  CHECK_W(engine.scene().focused_window() == 1u);
  engine.scene().raise_window(3);
  CHECK_W(drag(r1.x + 40, r1.y + 17, r2.x + 60, r2.y + 17) == "rail-tab-2");
  CHECK_W(w.group_members_of(2) == (std::vector<raster::SurfaceId>{2, 1}));
  CHECK_W(engine.scene().hit_test(300, 300)->id == 3u); // beside it: the window's

  // A tab's row let go over the desktop or any window: a window right there.
  const auto tab = at("dock-win-1");
  CHECK_W(drag(tab.x + 40, tab.y + 17, 800, 400).empty());
  CHECK_W(!w.is_window_grouped(1));
  const auto g = engine.scene().find_window(1)->geometry;
  CHECK_W(g.width == 500.0f && g.x < 800 && g.x + g.width > 800);
  CHECK_W(g.y < 400 && g.y > 370);
  const auto alone = at("dock-win-1"); // not a tab: nothing to pull out of
  (void)drag(alone.x + 40, alone.y + 17, 1200, 700);
  CHECK_W(engine.scene().find_window(1)->geometry.x == g.x);

  // The keyboard walks over what the column shows, not over hidden spares.
  using enum input::KeyCode;
  CHECK_W(sm.config().boards.size() == 3 && sm.hidden_spaces() == 0b100u);
  CHECK_W(key(Tab, input::ModSuper) == 1);
  CHECK_W(key(Tab, input::ModSuper) == 0);
  CHECK_W(key(Tab, input::ModSuper | input::ModShift) == 1);
  CHECK_W(key(Digit3, input::ModSuper) == 1); // there is no third one
  CHECK_W(key(Digit1, input::ModSuper) == 0);
  apply({wm::SessionActionMoveWindow{3, 2}});
  CHECK_W(sm.hidden_spaces() == 0b1000u); // the new spare; the second is offered
  apply({wm::SessionActionMoveWindow{2, 1}});
  apply({wm::SessionActionMoveWindow{1, 1}});
  CHECK_W(key(Digit3, input::ModSuper) == 2); // used, used, used
  apply({wm::SessionActionMoveWindow{3, 1}}); // now 1 and 3 are empty, 3 active
  CHECK_W(sm.hidden_spaces() != 0u);
  CHECK_W(key(Digit1, input::ModSuper) == 1); // the first one in the column

  // Pinned things come first in the launcher; the right button unpins them.
  std::vector<wm::SessionAppEntry> apps;
  for (const char *id : {"alpha", "beta", "gamma"}) {
    apps.push_back({id, id, "Test", false, {}, {}});
  }
  sm.set_installed_apps(apps);
  while (!sm.launchers().empty()) (void)sm.unpin_launcher(0);
  CHECK_W(sm.pin_launcher({"gamma", "gamma"}));
  raster::ShellAppLauncher folder;
  folder.app_id = "giraffa-filer";
  folder.name = "Thesis";
  folder.uri = "file:///tmp/thesis";
  folder.is_dir = true;
  CHECK_W(sm.pin_launcher(folder));
  auto tiles = [&] {
    std::string out;
    for (const auto &res : sm.compute_search_results()) out += res.title + ' ';
    return out;
  };
  CHECK_W(tiles() == "gamma Thesis alpha beta All Apps ");
  apply(sm.handle_shell_click("btn-apps-menu"));
  auto tile = at("search-hit-1");
  (void)drag(tile.x + 9, tile.y + 9, tile.x + 9, tile.y + 9, input::MouseButton::Right);
  sync();
  const auto unpin = at("unpin-pin-1");
  CHECK_W(drag(unpin.x + 5, unpin.y + 5, unpin.x + 5, unpin.y + 5) == "unpin-pin-1");
  CHECK_W(tiles() == "gamma alpha beta All Apps " && sm.launchers().size() == 1);
  CHECK_W(sm.pin_launcher(folder));
  const auto acts = sm.handle_shell_click("search-hit-1");
  CHECK_W(acts.size() == 1 && std::get<wm::SessionActionOpenUri>(acts[0]).is_dir);
}

void test_moving_windows_between_workspaces() {
  auto sm = make_test_session();
  raster::RasterEngine engine;
  wm::WindowManager w(engine.scene(), sm.compute_workarea());
  w.workspaces().configure_boards(sm.config().boards);
  auto apply = [&](const std::vector<wm::SessionAction> &acts) {
    for (const auto &a : acts) (void)wm::apply_wm_action(a, engine, w, 9000);
    for (const auto &hk : w.drain_shell_hooks()) {
      for (const auto &a : sm.handle_shell_hook(hk)) {
        (void)wm::apply_wm_action(a, engine, w, 9000);
      }
    }
  };
  for (raster::SurfaceId id : {11, 12}) {
    raster::WindowCreateParams wp;
    wp.id = id;
    wp.title = "W" + std::to_string(id);
    wp.app_id = wp.title;
    wp.geometry = raster::RectF{100, 100, 500, 300};
    (void)engine.scene().create_window(wp, nullptr);
    w.manage_window(id);
    apply(sm.on_window_created(id, wp.title, wp.app_id));
  }

  // Renaming or adding a workspace keeps every window where it is.
  apply({wm::SessionActionSwitchBoard{1}});
  w.workspaces().configure_boards(sm.config().boards);
  CHECK_W(w.workspaces().workspace_of(11) == 0u);
  CHECK_W(w.workspaces().active_id() == 1u);
  apply({wm::SessionActionSwitchBoard{0}});

  // Moving onto the last workspace creates the next empty one.
  const std::size_t boards = sm.config().boards.size();
  apply(sm.move_window_to_board(11, boards - 1));
  CHECK_W(w.workspaces().workspace_of(11) == static_cast<wm::WorkspaceId>(boards - 1));
  CHECK_W(w.workspaces().workspace_of(12) == 0u);
  CHECK_W(sm.config().boards.size() == boards + 1);
  CHECK_W(w.workspaces().count() == boards + 1);
  CHECK_W(sm.build_shell_model()->boards[boards - 1].window_count == 1);
  CHECK_W(sm.move_window_to_board(12, 0).empty()); // already there
  CHECK_W(sm.move_window_to_board(12, 99).empty());

  // Dragging a window by its titlebar onto a number moves it.
  std::optional<bool> last_dragging;
  w.set_workspace_drop([&](float x, float, bool dragging) -> std::optional<wm::WorkspaceId> {
    last_dragging = dragging;
    if (x < 1240.0f) return std::nullopt;
    return wm::WorkspaceId{1};
  });
  const auto *win = engine.scene().find_window(12);
  CHECK_W(win != nullptr && win->chrome);
  const auto tb = win->chrome->element_rect("wm-titlebar");
  const float gx = win->geometry.x + tb.x + tb.width - 20.0f, gy = win->geometry.y + tb.y + 10.0f;
  (void)w.process_input(input::PointerButtonEvent{0, input::ButtonAction::Pressed, gx, gy, 0, 1});
  (void)w.process_input(input::PointerMoveEvent{1260.0f, 100.0f, 0, 2});
  CHECK_W(last_dragging == true);
  (void)w.process_input(input::PointerButtonEvent{0, input::ButtonAction::Released, 1260.0f, 100.0f, 0, 3});
  CHECK_W(last_dragging == false);
  apply({});
  CHECK_W(w.workspaces().workspace_of(12) == 1u);

  // Pin and close from the panel's item menu.
  (void)sm.handle_shell_click("pin-app-W12");
  CHECK_W(sm.launchers().size() == 1 && sm.launchers()[0].app_id == "W12");
  const auto close = sm.handle_shell_click("close-win-12");
  CHECK_W(close.size() == 1 &&
          std::holds_alternative<wm::SessionActionCloseWindow>(close[0]));
}

void test_attention_dot() {
  auto sm = make_test_session();
  auto focus = [&](raster::SurfaceId id) {
    (void)sm.handle_shell_hook(wm::ShellHookEvent{wm::ShellHookKind::FocusChanged, id});
  };
  auto marked = [&](raster::SurfaceId id) {
    const auto model = sm.build_shell_model();
    for (const auto &d : model->dock) {
      if (d.surface_id == id) return d.attention;
    }
    return false;
  };
  (void)sm.on_window_created(1, "A", "a");
  (void)sm.on_window_created(2, "B", "b");

  CHECK_W(!sm.set_attention(2, true)); // in front already
  CHECK_W(!sm.set_attention(99, true));
  CHECK_W(sm.set_attention(1, true) && marked(1) && !marked(2));
  CHECK_W(!sm.set_attention(1, true)); // nothing new
  CHECK_W(sm.set_attention(1, false) && !marked(1));

  // Looking at the window is the answer; it does not come back afterwards.
  (void)sm.set_attention(1, true);
  focus(1);
  CHECK_W(!marked(1));
  focus(2);
  CHECK_W(!marked(1));

  // On another workspace: the number is marked, until one looks at the window.
  (void)sm.set_attention(1, true);
  (void)sm.handle_shell_hook(
      wm::ShellHookEvent{wm::ShellHookKind::WindowMovedWorkspace, 1, 1});
  auto m = sm.build_shell_model();
  CHECK_W(m->boards[1].attention && !m->boards[0].attention);
  (void)sm.handle_shell_hook(
      wm::ShellHookEvent{wm::ShellHookKind::WorkspaceSwitched, 1, 1});
  m = sm.build_shell_model();
  CHECK_W(!m->boards[1].attention && marked(1));
  focus(1);
  CHECK_W(!marked(1));
}

void test_merged_header_hosts_app_widgets() {
  auto sm = make_test_session();
  raster::RasterEngine engine;
  CHECK_W(engine.fonts().register_font_file("Roboto", 400, false,
                                            std::string(GIRAFFA_PROJECT_ROOT) +
                                                "/fonts/Roboto-Regular.ttf"));
  wm::WindowManager w(engine.scene(), sm.compute_workarea());
  auto shell = std::make_shared<raster::ShellSurfaceContent>(engine.fonts());
  CHECK_W(engine.register_native_surface(9000, raster::RectF{0, 0, 1280, 720}, shell,
                                         protocol::SurfaceRole::Desktop));
  raster::WindowCreateParams wp;
  wp.id = 5;
  wp.title = "Filer";
  wp.app_id = "giraffa-filer";
  wp.geometry = raster::RectF{100, 100, 500, 300};
  (void)engine.scene().create_window(wp, nullptr);
  w.manage_window(5);
  (void)sm.on_window_created(5, "Filer", "giraffa-filer");
  auto sync = [&] {
    for (const auto &hk : w.drain_shell_hooks()) {
      for (const auto &a : sm.handle_shell_hook(hk)) {
        (void)wm::apply_wm_action(a, engine, w, 9000);
      }
    }
  };
  objects::LiveWidget dir, log;
  dir.widget_id = "new-dir";
  dir.label = "+Dir";
  log.widget_id = "log";
  log.label = "Log";
  log.presentation = objects::LivePresentation{};
  log.presentation->object_type = "text/plain";
  log.presentation->object_uri = "giraffa://log";
  CHECK_W(engine.scene().set_window_titlebar_widgets(5, {dir, log}));
  w.report_titlebar_widgets(5);
  sync();
  for (const auto &a : sm.handle_shell_hook(
           wm::ShellHookEvent{wm::ShellHookKind::ToggleMaximize, 5})) {
    (void)wm::apply_wm_action(a, engine, w, 9000);
  }
  const auto m = sm.build_shell_model();
  CHECK_W(m->merged.active && m->merged.surface_id == 5 && m->merged.widgets.size() == 2);
  shell->set_model(m);
  raster::DisplayList dl;
  shell->paint(dl, raster::RectF{0, 0, 1280, 720});
  auto center = [&](const std::string &id) {
    for (const auto &h : shell->hits()) {
      if (h.id == id) {
        return std::pair{h.rect.x + h.rect.width / 2, h.rect.y + h.rect.height / 2};
      }
    }
    CHECK_W(false);
    return std::pair{0.0f, 0.0f};
  };
  std::vector<std::string> activated;
  auto feed = [&](const input::InputEvent &ev) {
    for (const auto &e : w.process_input(ev)) {
      if (const auto *a = std::get_if<raster::SceneTitlebarWidgetActivated>(&e)) {
        CHECK_W(a->surface_id == 5);
        activated.push_back(a->widget_id);
      }
    }
  };
  // A click reaches the app exactly like one in its own titlebar.
  const auto [x, y] = center("merged-widget-new-dir");
  feed(input::PointerButtonEvent{0, input::ButtonAction::Pressed, x, y, 0, 1});
  feed(input::PointerButtonEvent{0, input::ButtonAction::Released, x, y, 0, 2});
  CHECK_W(activated == std::vector<std::string>{"new-dir"});
  // A widget that carries an object can be dragged out.
  const auto [lx, ly] = center("merged-widget-log");
  feed(input::PointerButtonEvent{0, input::ButtonAction::Pressed, lx, ly, 0, 3});
  feed(input::PointerMoveEvent{lx + 30, ly + 200, 0, 4});
  CHECK_W(engine.scene().is_dragging());
  feed(input::PointerButtonEvent{0, input::ButtonAction::Released, lx + 30, ly + 200, 0, 5});
  CHECK_W(activated.size() == 1);

  (void)sm.on_window_destroyed(5);
  CHECK_W(sm.build_shell_model()->merged.widgets.empty());
}

void test_layout_menu_on_maximize_button() {
  raster::RasterEngine engine;
  wm::WindowManager w(engine.scene(), raster::RectF{0, 40, 1240, 680});
  raster::WindowCreateParams wp;
  wp.id = 5;
  wp.title = "Doc";
  wp.geometry = raster::RectF{200, 120, 500, 300};
  (void)engine.scene().create_window(wp, nullptr);
  w.manage_window(5);
  for (int i = 0; i < 60; ++i) (void)w.tick(1.0f / 60.0f);
  const auto b = engine.scene().find_window(5)->chrome->element_rect("wm-btn-maximize");
  const float x = 200 + b.x + b.width / 2, y = 120 + b.y + b.height / 2;
  (void)w.process_input(input::PointerMoveEvent{x, y, 0, 1});
  (void)w.tick(0.2f);
  CHECK_W(!w.snap_menu_rect()); // not yet: passing over must not open it
  (void)w.tick(0.3f);
  const auto menu = w.snap_menu_rect();
  CHECK_W(menu.has_value());
  raster::DisplayList dl;
  w.render_frame(dl);
  // Second cell: right half.
  const float mx = menu->x + 4 + 38 * 1.5f, my = menu->y + 10;
  (void)w.process_input(input::PointerMoveEvent{mx, my, 0, 2});
  (void)w.process_input(input::PointerButtonEvent{0, input::ButtonAction::Pressed, mx, my, 0, 3});
  (void)w.process_input(input::PointerButtonEvent{0, input::ButtonAction::Released, mx, my, 0, 4});
  CHECK_W(!w.snap_menu_rect());
  const auto g = engine.scene().find_window(5)->geometry;
  CHECK_W(g.x > 600.0f && g.width < 640.0f && g.height > 600.0f);
}

void test_pluggable_wallpaper_backend_and_config() {
  auto sm = make_test_session();
  assert(sm.config().window_buttons_position == "left");
  assert(sm.config().window_grouping_policy == "none");
  assert(sm.config().merged_header_align == "left");

  // Verify Aqua theme pack loads and exposes data-driven glossy + aqua button tokens.
  config::ThemePack aqua_pack;
  assert(config::ThemePack::load(
      std::string(GIRAFFA_PROJECT_ROOT) + "/themes", "aqua", aqua_pack));
  assert(aqua_pack.tokens.buttons_style == "aqua");
  assert(aqua_pack.tokens.glossy_chrome);

  auto vfs = vfs::create_in_memory_vfs();
  assert(vfs->mkdir_p("/wp"));

  // Minimal valid 1x1 RGBA PNG (stored WITHOUT a .png extension to prove sniffing).
  const std::vector<std::uint8_t> kPng1x1 = {
      0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
      0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
      0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00,
      0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0xF0,
      0x1F, 0x00, 0x05, 0x00, 0x01, 0xFF, 0x89, 0x99, 0x3D, 0x1D, 0x00, 0x00,
      0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82};
  assert(vfs->write_bytes("/wp/no_ext_png", kPng1x1));

  // Minimal valid SVG
  const std::string svg =
      "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"8\" height=\"8\"></svg>";
  assert(vfs->write_bytes(
      "/wp/bg.svg",
      std::span<const std::uint8_t>(
          reinterpret_cast<const std::uint8_t *>(svg.data()), svg.size())));

  // Fake PNG (plain text with .png extension) must be rejected.
  const std::string fake = "not actually a png";
  assert(vfs->write_bytes(
      "/wp/fake.png",
      std::span<const std::uint8_t>(
          reinterpret_cast<const std::uint8_t *>(fake.data()), fake.size())));

  auto wb = wm::create_vfs_wallpaper_backend(*vfs, {"/wp"});
  assert(wb->backend_name() == "vfs");

  const auto png_res = wb->resolve("file:///wp/no_ext_png");
  assert(png_res.has_value() && png_res->codec_name == "stb_image");
  assert(wb->resolve("/wp/fake.png") == std::nullopt);

  const auto listed = wb->list();
  assert(listed.size() == 2);

  // Register a custom decoder at runtime -> VfsWallpaperBackend picks it up automatically.
  struct DummyGfxDecoder final : raster::IImageDecoder {
    std::string_view name() const noexcept override { return "dummy-gfx"; }
    bool sniff(std::span<const std::uint8_t> b) const override {
      return b.size() >= 4 && b[0] == 'G' && b[1] == 'F' && b[2] == 'X' &&
             b[3] == '1';
    }
    bool decode(std::span<const std::uint8_t>, raster::ImageBitmap &out) const override {
      out.width = 1;
      out.height = 1;
      out.rgba = {255, 0, 0, 255};
      return true;
    }
  };
  raster::ImageDecoderRegistry::instance().add(std::make_shared<DummyGfxDecoder>());
  const std::vector<std::uint8_t> custom_bytes = {'G', 'F', 'X', '1', 0};
  assert(vfs->write_bytes("/wp/custom.gfx", custom_bytes));
  const auto custom_res = wb->resolve("/wp/custom.gfx");
  assert(custom_res.has_value() && custom_res->codec_name == "dummy-gfx");
}

void test_left_buttons_and_pluggable_tab_grouping() {
  raster::RasterEngine engine;
  auto theme = raster::WindowTheme::default_theme();
  theme.buttons_position = raster::WindowButtonsPosition::Left;
  engine.scene().set_window_theme(theme);

  wm::WindowManager wm_inst(engine.scene(), raster::RectF{0, 40, 1000, 680});
  wm_inst.set_grouping_policy(wm::make_window_grouping_policy("all"));
  assert(wm_inst.grouping_policy()->policy_name() == "all");

  auto make_win = [&](raster::SurfaceId id, const char *title, const char *app_id,
                      raster::RectF geom) {
    raster::WindowCreateParams wp;
    wp.id = id;
    wp.role = protocol::SurfaceRole::Toplevel;
    wp.decoration = protocol::DecorationMode::Themed;
    wp.title = title;
    wp.app_id = app_id;
    wp.geometry = geom;
    assert(engine.scene().create_window(wp, nullptr) != nullptr);
    wm_inst.manage_window(id);
    return engine.scene().find_window(id);
  };

  auto *w1 = make_win(1, "Filer", "giraffa-filer", {50, 60, 600, 420});
  // Verify window controls are at the very front (left) of the titlebar.
  const auto c_rc = w1->chrome->element_rect("wm-btn-close");
  const auto m_rc = w1->chrome->element_rect("wm-btn-minimize");
  const auto x_rc = w1->chrome->element_rect("wm-btn-maximize");
  const auto h_rc = w1->chrome->element_rect("wm-app-handle");
  assert(c_rc.x < m_rc.x && m_rc.x < x_rc.x && x_rc.x + x_rc.width <= h_rc.x);

  // Opening a second app groups it into w1 with per-app tabs and shared geometry.
  auto *w2 = make_win(2, "Notes", "giraffa-demo-editor", {200, 200, 400, 300});
  assert(wm_inst.is_window_grouped(1) && wm_inst.is_window_grouped(2));
  assert(w1->grouped_hidden && !w1->visible);
  assert(!w2->grouped_hidden && w2->visible);
  assert(w2->geometry.width == 600.0f && w2->geometry.height == 420.0f);
  assert(w2->tabs.size() == 2);
  assert(w2->tabs[0].app_id == "giraffa-filer" && !w2->tabs[0].active);
  assert(w2->tabs[1].app_id == "giraffa-demo-editor" && w2->tabs[1].active);

  // Clicking first tab (or restoring via dock) switches back to w1.
  wm_inst.restore_window(1);
  assert(w1->visible && !w1->grouped_hidden);
  assert(!w2->visible && w2->grouped_hidden);
  assert(w1->tabs.size() == 2 && w1->tabs[0].active && !w1->tabs[1].active);

  // Detaching w2 yields two separate standalone windows with cleared tab strips.
  assert(wm_inst.detach_tab(2));
  assert(!wm_inst.is_window_grouped(1) && !wm_inst.is_window_grouped(2));
  assert(w1->visible && w2->visible);
  assert(w1->tabs.empty() && w2->tabs.empty());

  // Switch policy to "same_app": a third Filer groups with w1 (not w2).
  wm_inst.set_grouping_policy(wm::make_window_grouping_policy("same_app"));
  auto *w3 = make_win(3, "Filer 2", "giraffa-filer", {100, 100, 500, 400});
  assert(wm_inst.is_window_grouped(1) && wm_inst.is_window_grouped(3));
  assert(!wm_inst.is_window_grouped(2));
  assert(w3->visible && w1->grouped_hidden);

  // Closing active tab w3 reveals w1 immediately and dissolves the group.
  wm_inst.request_close_window(3);
  assert(w1->visible && !w1->grouped_hidden);
  assert(w1->tabs.empty());
  assert(!wm_inst.is_window_grouped(1));
}

void test_action_registry_downscaler_and_datatypes() {
  // 1) IActionRegistry: direct vs translated vs destructive ordering + disconnect cleanup
  objects::TypeRegistry types;
  auto reg = objects::create_in_memory_action_registry();
  assert(reg->registry_name() == "in-memory");

  reg->register_actions(
      0,
      {
          objects::ObjectAction{"sys.shred", "Shred", {}, {}, {"giraffa/fs.file"},
                                true, 0},
          objects::ObjectAction{"sys.open-dir", "Open Dir", {}, {},
                                {"giraffa/fs.dir"}, false, 0},
      });
  reg->register_actions(
      5,
      {
          objects::ObjectAction{"ed.open", "Edit", {}, {}, {"giraffa/fs.file"},
                                false, 5},
      });

  objects::LivePresentation file_obj;
  file_obj.object_type = "giraffa/fs.file";
  file_obj.object_uri = "file:///tmp/notes/a.bin";
  file_obj.label = "a.bin";

  const auto hits = reg->query(file_obj, types);
  assert(hits.size() == 3);
  // Direct non-destructive first ("Edit"), then translated non-destructive ("Open Dir"),
  // then destructive ("Shred").
  assert(hits[0].action.action_id == "ed.open" &&
         hits[0].translated_from_type.empty());
  assert(hits[1].action.action_id == "sys.open-dir" &&
         hits[1].translated_from_type == "giraffa/fs.file" &&
         hits[1].target_object.object_uri == "file:///tmp/notes");
  assert(hits[2].action.action_id == "sys.shred" && hits[2].action.destructive);

  reg->unregister_client(5);
  assert(reg->query(file_obj, types).size() == 2);

  // 2) Dependency-free RGBA downscaler
  raster::ImageBitmap src;
  src.width = 16;
  src.height = 16;
  src.rgba.resize(16 * 16 * 4);
  for (std::size_t i = 0; i < 16 * 16; ++i) {
    src.rgba[i * 4 + 0] = 40;
    src.rgba[i * 4 + 1] = 120;
    src.rgba[i * 4 + 2] = 200;
    src.rgba[i * 4 + 3] = 255;
  }
  raster::ImageBitmap dst;
  assert(raster::downscale_rgba(src, 4, 4, dst));
  assert(dst.width == 4 && dst.height == 4 && dst.rgba.size() == 64);
  assert(dst.rgba[0] == 40 && dst.rgba[1] == 120 && dst.rgba[2] == 200 &&
         dst.rgba[3] == 255);

  // 3) AmigaOS-style DatatypeRegistry with a mock OS-agnostic IDynamicLibraryLoader
  //    (simulates a custom GiraffaOS OpenLibrary loader with zero dlopen).
  static const GiraffaDatatypeVTable kMockVt = {
      GIRAFFA_DATATYPE_ABI_VERSION,
      "giraffa.datatype.mock",
      "Mock DataType",
      "application/x-giraffa-mock",
      "giraffa/fs.file",
      ".mock",
      [](const uint8_t *b, size_t n) -> int {
        return (n >= 4 && b[0] == 'M' && b[1] == 'O' && b[2] == 'C' && b[3] == 'K')
                   ? 1
                   : 0;
      },
      nullptr,
      [](const uint8_t *, size_t n, char *buf, size_t cap) -> size_t {
        const std::string s = "Mock (" + std::to_string(n) + " bytes)";
        const size_t cp = std::min(s.size(), cap - 1);
        std::memcpy(buf, s.data(), cp);
        buf[cp] = '\0';
        return cp;
      },
  };
  static auto mock_query = +[]() -> const GiraffaDatatypeVTable * {
    return &kMockVt;
  };
  struct MockLib final : objects::IDynamicLibrary {
    void *symbol(std::string_view name) noexcept override {
      if (name == GIRAFFA_DATATYPE_QUERY_SYMBOL) {
        return reinterpret_cast<void *>(mock_query);
      }
      return nullptr;
    }
    std::string_view path() const noexcept override { return "mem://mock.datatype"; }
  };
  struct MockLoader final : objects::IDynamicLibraryLoader {
    std::string_view loader_name() const noexcept override { return "mock-os"; }
    std::unique_ptr<objects::IDynamicLibrary>
    open(std::string_view, std::string *) const override {
      return std::make_unique<MockLib>();
    }
  };
  objects::DatatypeRegistry mock_dt(std::make_shared<MockLoader>());
  assert(mock_dt.load_module("mem://mock.datatype"));
  const std::vector<std::uint8_t> mbytes = {'M', 'O', 'C', 'K', '!', '?'};
  const auto *found_dt = mock_dt.identify(mbytes);
  assert(found_dt != nullptr && found_dt->id == "giraffa.datatype.mock");
  assert(objects::DatatypeRegistry::summarize(*found_dt, mbytes) ==
         "Mock (6 bytes)");
  mock_dt.register_subtypes_into(types);
  assert(types.is_compatible("application/x-giraffa-mock", "giraffa/fs.file"));

  // 4) Real POSIX `.datatype` module (`ppm.datatype`) if built
  const std::string ppm_path =
      std::string(GIRAFFA_BUILD_DATATYPES_DIR) + "/ppm.datatype";
  if (std::filesystem::exists(ppm_path)) {
    std::shared_ptr<const objects::IDynamicLibraryLoader> pl =
        objects::create_posix_library_loader();
    assert(pl != nullptr);
    objects::DatatypeRegistry dt_reg(pl);
    std::string err;
    assert(dt_reg.load_module(ppm_path, &err));
    const std::string ppm_hdr = "P6\n1 1\n255\n";
    std::vector<std::uint8_t> ppm(ppm_hdr.begin(), ppm_hdr.end());
    ppm.push_back(10);
    ppm.push_back(200);
    ppm.push_back(30);
    const auto *pdt = dt_reg.identify(ppm);
    assert(pdt != nullptr && pdt->id == "giraffa.datatype.ppm");
    const auto dec = objects::DatatypeRegistry::decode_rgba(*pdt, ppm);
    assert(dec.has_value() && dec->width == 1 && dec->height == 1);
    assert(dec->rgba[0] == 10 && dec->rgba[1] == 200 && dec->rgba[2] == 30 &&
           dec->rgba[3] == 255);
    assert(objects::DatatypeRegistry::summarize(*pdt, ppm) ==
           "PPM (P6 binary) 1x1");
  }
}

} // namespace

void test_apps_window_args_recents_and_shell_uris() {
  auto sm = make_test_session();
  sm.set_installed_apps({
      wm::SessionAppEntry{"giraffa-demo-editor", "Live Notes", "Office", false},
      wm::SessionAppEntry{"giraffa-build", "Build", "Development", false},
      wm::SessionAppEntry{"giraffa-widget-clock", "Clock", "Widgets", true},
  });

  // Recent: most recent first, de-duplicated; the Apps window itself is skipped.
  sm.on_window_created(301, "Build", "giraffa-build");
  sm.on_window_created(302, "Notes", "giraffa-demo-editor");
  sm.on_window_created(303, "Build 2", "giraffa-build");
  sm.on_window_created(304, "Apps", "giraffa-filer");
  assert(sm.recent_apps().size() == 2);
  assert(sm.recent_apps()[0] == "giraffa-build");
  assert(sm.recent_apps()[1] == "giraffa-demo-editor");

  const auto args = sm.apps_window_args();
  auto has_arg = [&](std::string_view prefix, std::string_view needle) {
    for (const auto &a : args) {
      if (a.starts_with(prefix)) {
        return a.find(needle) != std::string::npos;
      }
    }
    return false;
  };
  assert(args.front() == "--apps");
  assert(has_arg("--running=", "giraffa-build"));
  assert(has_arg("--recent=", "giraffa-build,giraffa-demo-editor"));

  // shell://pin puts an installed app on the desktop; unknown ids are refused.
  assert(!sm.is_on_desktop("giraffa-demo-editor"));
  const auto pin = sm.handle_shell_uri("shell://pin/giraffa-demo-editor");
  assert(pin.has_value());
  assert(sm.is_on_desktop("giraffa-demo-editor"));
  const auto bad = sm.handle_shell_uri("shell://pin/not-installed");
  assert(bad.has_value() && bad->empty());
  assert(!sm.is_on_desktop("not-installed"));
  const auto unpin = sm.handle_shell_uri("shell://unpin/giraffa-demo-editor");
  assert(unpin.has_value());
  assert(!sm.is_on_desktop("giraffa-demo-editor"));

  // Live status: a subscriber gets the current status once, then only changes.
  sm.subscribe_app_status(900);
  auto ups = sm.take_app_status_updates();
  assert(ups.size() == 1);
  const auto *n0 = std::get_if<wm::SessionActionNotifyAppStatus>(&ups[0]);
  assert(n0 != nullptr && n0->surface_id == 900);
  assert(std::find(n0->status.running.begin(), n0->status.running.end(),
                   "giraffa-build") != n0->status.running.end());
  assert(sm.take_app_status_updates().empty()); // nothing changed
  (void)sm.handle_shell_uri("shell://pin/giraffa-build");
  ups = sm.take_app_status_updates();
  assert(ups.size() == 1);
  const auto *n1 = std::get_if<wm::SessionActionNotifyAppStatus>(&ups[0]);
  assert(n1 != nullptr &&
         std::find(n1->status.on_desktop.begin(), n1->status.on_desktop.end(),
                   "giraffa-build") != n1->status.on_desktop.end());
  (void)sm.on_window_destroyed(301);
  (void)sm.on_window_destroyed(303);
  ups = sm.take_app_status_updates(); // Build no longer running
  assert(ups.size() == 1);
  (void)sm.on_window_destroyed(900);  // subscriber gone: no more pushes
  (void)sm.handle_shell_uri("shell://unpin/giraffa-build");
  assert(sm.take_app_status_updates().empty());

  // Not a shell request: left to the normal open path.
  assert(!sm.handle_shell_uri("file:///tmp/x").has_value());
  assert(!sm.handle_shell_uri("shell://format/giraffa-build").has_value());
}

void test_widget_registry_slots_and_builtins() {
  // Registry basics. The only built-in widget is Filer sync: the time is in
  // the top panel and "Clock & Date" is the clock widget.
  auto reg = wm::WidgetRegistry::with_builtins();
  CHECK_W(reg.is_builtin(wm::kBuiltinFilerSyncWidget));
  CHECK_W(!reg.is_builtin("shell.clock"));
  CHECK_W(reg.find(wm::kBuiltinFilerSyncWidget)->supports(wm::WidgetSlot::Desktop));
  CHECK_W(!reg.find(wm::kBuiltinFilerSyncWidget)->supports(wm::WidgetSlot::Rail));
  CHECK_W(wm::parse_widget_slot("quick-settings") == wm::WidgetSlot::QuickSettings);
  CHECK_W(!wm::parse_widget_slot("ceiling"));
  CHECK_W(reg.for_slot(wm::WidgetSlot::Desktop).size() == 1);

  auto sm = make_test_session();
  sm.set_installed_apps({
      wm::SessionAppEntry{"giraffa-widget-clock", "Clock & Date", "Widgets", true,
                          {"rail", "desktop"}, "small"},
      wm::SessionAppEntry{"giraffa-widget-tray", "Tray thing", "Widgets", true,
                          {"tray", "bogus"}, "large"},
      wm::SessionAppEntry{"shell.filer-sync", "Fake", "Widgets", true, {"rail"}, ""},
      wm::SessionAppEntry{"shell.clock", "Old id", "Widgets", true, {"rail"}, ""},
      wm::SessionAppEntry{"giraffa-build", "Build", "Development", false, {}, ""},
  });
  const auto &w = sm.widgets();
  CHECK_W(w.find("giraffa-build") == nullptr);           // apps are not widgets
  CHECK_W(w.find("giraffa-widget-clock")->provider == wm::WidgetProvider::External);
  CHECK_W(w.find("giraffa-widget-clock")->size == wm::WidgetSize::Small);
  const auto *tray = w.find("giraffa-widget-tray");
  CHECK_W(tray && tray->slots.size() == 1 && tray->supports(wm::WidgetSlot::Tray));
  CHECK_W(w.is_builtin("shell.filer-sync"));             // manifest cannot shadow it
  CHECK_W(!w.find("shell.filer-sync")->supports(wm::WidgetSlot::Rail));
  CHECK_W(w.find("shell.clock") == nullptr);             // nor take a shell.* id

  // Built-ins start on the desktop and are painted from the model.
  CHECK_W(sm.is_widget_placed(wm::kBuiltinFilerSyncWidget, wm::WidgetSlot::Desktop));
  auto model = sm.build_shell_model();
  CHECK_W(model->desktop_widgets == std::vector<std::string>{"shell.filer-sync"});

  // Remove / place through the generic API.
  CHECK_W(sm.remove_widget(wm::kBuiltinFilerSyncWidget, wm::WidgetSlot::Desktop));
  CHECK_W(!sm.remove_widget(wm::kBuiltinFilerSyncWidget, wm::WidgetSlot::Desktop));
  CHECK_W(!sm.is_on_desktop(wm::kBuiltinFilerSyncWidget));
  CHECK_W(sm.place_widget(wm::kBuiltinFilerSyncWidget, wm::WidgetSlot::Desktop).empty());
  model = sm.build_shell_model();
  CHECK_W(model->desktop_widgets.back() == "shell.filer-sync");
  CHECK_W(sm.handle_shell_click("btn-desktop-toggle-clock").empty()); // gone

  // Unsupported slot or unknown id: refused, nothing launched.
  CHECK_W(sm.place_widget(wm::kBuiltinFilerSyncWidget, wm::WidgetSlot::Rail).empty());
  CHECK_W(sm.place_widget("nope", wm::WidgetSlot::Desktop).empty());

  // The external Clock app is its own widget now: placing it launches it.
  const auto acts = sm.place_widget("giraffa-widget-clock", wm::WidgetSlot::Rail);
  CHECK_W(acts.size() == 1 &&
          std::get_if<wm::SessionActionLaunchApp>(&acts[0]) != nullptr &&
          std::get_if<wm::SessionActionLaunchApp>(&acts[0])->app_id ==
              "giraffa-widget-clock");
  CHECK_W(sm.is_widget_placed(wm::kBuiltinFilerSyncWidget, wm::WidgetSlot::Desktop));

  // shell:// requests reach built-ins too (they have no manifest).
  CHECK_W(sm.handle_shell_uri("shell://unpin/shell.filer-sync").has_value());
  CHECK_W(!sm.is_on_desktop(wm::kBuiltinFilerSyncWidget));
  CHECK_W(sm.handle_shell_uri("shell://widget/shell.filer-sync").has_value());
  CHECK_W(sm.is_on_desktop(wm::kBuiltinFilerSyncWidget));

  // Ctrl+K lists built-in widgets.
  sm.open_search();
  std::vector<wm::SessionAction> typed;
  (void)sm.handle_global_input(input::TextInputEvent{"filer sync", 0}, typed);
  bool found = false;
  const auto search_model = sm.build_shell_model();
  for (const auto &r : search_model->search_results) {
    found = found || r.app_id == "shell.filer-sync";
  }
  sm.close_search();
  CHECK_W(found);
}

void test_maximized_tab_handoff_keeps_merged_header() {
  auto sm = make_test_session();
  const bool rail_before = sm.build_shell_model()->rail_collapsed;
  (void)sm.on_window_created(41, "Notes A", "giraffa-demo-editor");
  (void)sm.on_window_created(42, "Notes B", "giraffa-demo-editor");
  (void)sm.handle_shell_hook(wm::ShellHookEvent{wm::ShellHookKind::ToggleMaximize, 42});
  CHECK_W(sm.build_shell_model()->merged.active);

  // The maximized tab closes: the session drops the merged header...
  (void)sm.on_window_destroyed(42);
  CHECK_W(!sm.build_shell_model()->merged.active);
  // ...and the WM reports that tab 41 took its place, still maximized.
  const auto acts = sm.handle_shell_hook(
      wm::ShellHookEvent{wm::ShellHookKind::MaximizedHandoff, 41});
  CHECK_W(!acts.empty());
  auto m = sm.build_shell_model();
  CHECK_W(m->merged.active && m->merged.title == "Notes A");
  CHECK_W(m->rail_collapsed);

  // Restoring it brings the rail back to what it was before maximizing.
  (void)sm.handle_shell_hook(wm::ShellHookEvent{wm::ShellHookKind::ToggleMaximize, 41});
  m = sm.build_shell_model();
  CHECK_W(!m->merged.active);
  CHECK_W(m->rail_collapsed == rail_before);

  // A handoff for an unknown window is ignored.
  CHECK_W(sm.handle_shell_hook(
              wm::ShellHookEvent{wm::ShellHookKind::MaximizedHandoff, 999}).empty());
}

void test_app_shell_items() {
  std::cout << "Testing app tray / Quick Settings items...\n";
  auto sm = make_test_session();
  auto item = [](std::uint64_t client, std::string id, bool qs, std::string value) {
    raster::ShellItemUpdate u;
    u.client = client;
    u.item_id = std::move(id);
    u.quick_settings = qs;
    u.icon = "build";
    u.label = "Build";
    u.value = std::move(value);
    return u;
  };
  assert(sm.apply_shell_item(item(1, "status", false, "OK")));
  assert(sm.apply_shell_item(item(1, "profile", true, "Debug")));
  assert(sm.apply_shell_item(item(2, "status", false, "B's"))); // same id, other app
  assert(sm.shell_item_count() == 3);

  // Client 2 updating / removing "status" touches only its own item.
  assert(sm.apply_shell_item(item(2, "status", false, "B2")));
  auto rm = item(2, "status", false, "");
  rm.remove = true;
  assert(sm.apply_shell_item(rm));
  assert(!sm.apply_shell_item(rm)); // already gone
  assert(sm.shell_item_count() == 2);
  {
    const auto m = sm.build_shell_model();
    assert(m->tray_items.size() == 1 && m->tray_items[0].value == "OK");
    assert(m->quick_items.size() == 1 && m->quick_items[0].value == "Debug");
  }

  // Update in place keeps position and hit id.
  const auto hit_before = sm.build_shell_model()->tray_items[0].hit_id;
  assert(sm.apply_shell_item(item(1, "status", false, "FAILED")));
  {
    const auto m = sm.build_shell_model();
    assert(m->tray_items[0].hit_id == hit_before && m->tray_items[0].value == "FAILED");
  }

  // Click -> activation for the owning connection.
  const auto acts = sm.handle_shell_click(hit_before);
  assert(acts.size() == 1);
  const auto *act = std::get_if<wm::SessionActionActivateShellItem>(&acts[0]);
  assert(act != nullptr && act->client == 1 && act->item_id == "status");
  assert(sm.handle_shell_click("ext-item:9999").empty());

  // Per-app limit.
  for (int i = 0; i < 6; ++i) {
    (void)sm.apply_shell_item(item(3, "i" + std::to_string(i), false, ""));
  }
  std::size_t c3 = sm.shell_item_count() - 2;
  assert(c3 == wm::SessionManager::kMaxShellItemsPerClient);

  // Disconnect removes all of that client's items.
  sm.remove_client_shell_items(3);
  sm.remove_client_shell_items(1);
  assert(sm.shell_item_count() == 0);
  assert(sm.build_shell_model()->tray_items.empty());
  std::cout << "  [PASS] app shell items keyed per client\n";
}

void test_widget_slots_placement() {
  std::cout << "Testing widget placement into slots (Apps window / Ctrl+K)...\n";
  auto sm = make_test_session();
  sm.set_installed_apps({
      wm::SessionAppEntry{"giraffa-widget-clock", "Clock", "Widgets", true,
                          {"rail", "desktop"}, "small"},
      wm::SessionAppEntry{"giraffa-widget-sysmon", "Monitor", "Widgets", true,
                          {"rail", "desktop"}, "large"},
      wm::SessionAppEntry{"giraffa-widget-rail-only", "Rail only", "Widgets", true,
                          {"rail"}, ""},
  });
  auto launches = [](const std::vector<wm::SessionAction> &acts) {
    std::vector<std::string> ids;
    for (const auto &a : acts) {
      if (const auto *l = std::get_if<wm::SessionActionLaunchApp>(&a)) ids.push_back(l->app_id);
    }
    return ids;
  };
  auto pinned_rect = [](const std::vector<wm::SessionAction> &acts,
                        raster::SurfaceId sid) -> std::optional<raster::RectF> {
    for (const auto &a : acts) {
      if (const auto *p = std::get_if<wm::SessionActionPinWidgetToBoard>(&a);
          p && p->surface_id == sid) {
        return p->board_rect;
      }
    }
    return std::nullopt;
  };

  // shell://widget/<id>@desktop launches; the surface lands on the desktop.
  auto acts = sm.handle_shell_uri("shell://widget/giraffa-widget-clock@desktop");
  CHECK_W(acts.has_value() && launches(*acts) == std::vector<std::string>{"giraffa-widget-clock"});
  acts = sm.on_window_created(301, "Clock", "giraffa-widget-clock", true);
  const auto r1 = pinned_rect(*acts, 301);
  CHECK_W(r1.has_value());
  CHECK_W(r1->width == 176.0f && r1->height == 120.0f); // manifest size "small"
  const auto wa = sm.compute_workarea();
  CHECK_W(r1->x + r1->width <= wa.x + wa.width - 228.0f); // left of the built-in column
  CHECK_W(sm.is_widget_placed("giraffa-widget-clock", wm::WidgetSlot::Desktop));
  CHECK_W(!sm.is_widget_placed("giraffa-widget-clock", wm::WidgetSlot::Rail));
  const auto rail_model = sm.build_shell_model();
  for (const auto &rc : rail_model->rail) {
    CHECK_W(rc.kind != raster::RailCardKind::Morphed); // not docked in the panel
  }
  // Asking again does not launch a second copy.
  CHECK_W(launches(sm.place_widget("giraffa-widget-clock", wm::WidgetSlot::Desktop)).empty());

  // A large widget gets its own size and a spot that does not overlap.
  acts = sm.handle_shell_uri("shell://widget/giraffa-widget-sysmon@desktop");
  acts = sm.on_window_created(302, "Monitor", "giraffa-widget-sysmon", true);
  const auto r2 = pinned_rect(*acts, 302);
  CHECK_W(r2.has_value() && r2->width == 320.0f && r2->height == 220.0f);
  const bool overlap = r1->x < r2->x + r2->width && r2->x < r1->x + r1->width &&
                       r1->y < r2->y + r2->height && r2->y < r1->y + r1->height;
  CHECK_W(!overlap);

  // Default (no slot) still docks into the panel.
  acts = sm.handle_shell_uri("shell://widget/giraffa-widget-rail-only");
  CHECK_W(launches(*acts).size() == 1);
  acts = sm.on_window_created(303, "Rail only", "giraffa-widget-rail-only", true);
  CHECK_W(!pinned_rect(*acts, 303).has_value());
  CHECK_W(sm.is_widget_placed("giraffa-widget-rail-only", wm::WidgetSlot::Rail));
  // ...and a slot the manifest does not allow is refused.
  CHECK_W(sm.handle_shell_uri("shell://widget/giraffa-widget-rail-only@desktop")->empty());
  CHECK_W(!sm.is_widget_placed("giraffa-widget-rail-only", wm::WidgetSlot::Desktop));
  CHECK_W(sm.handle_shell_uri("shell://widget/giraffa-widget-clock@ceiling")->empty());
  CHECK_W(sm.handle_shell_uri("shell://pin/giraffa-widget-clock@desktop")->empty());

  // Closing the desktop widget frees its slot.
  (void)sm.on_window_destroyed(301);
  CHECK_W(!sm.is_widget_placed("giraffa-widget-clock", wm::WidgetSlot::Desktop));

  // Ctrl+K: one result per slot; picking "Desktop" places it there.
  sm.open_search();
  std::vector<wm::SessionAction> ignored;
  (void)sm.handle_global_input(input::TextInputEvent{"clock", 0}, ignored);
  const auto results = sm.compute_search_results();
  std::optional<std::size_t> desk, panel;
  for (std::size_t i = 0; i < results.size(); ++i) {
    if (results[i].id == "widget@desktop:giraffa-widget-clock") desk = i;
    if (results[i].id == "widget@rail:giraffa-widget-clock") panel = i;
  }
  CHECK_W(desk.has_value() && panel.has_value());
  CHECK_W(results[*desk].title.find("Desktop") != std::string::npos);
  acts = sm.handle_shell_click("search-hit-" + std::to_string(*desk));
  CHECK_W(launches(*acts) == std::vector<std::string>{"giraffa-widget-clock"});
  acts = sm.on_window_created(304, "Clock", "giraffa-widget-clock", true);
  CHECK_W(pinned_rect(*acts, 304).has_value());

  // A widget already running in the panel moves to the desktop on request.
  const auto refused = sm.place_widget("giraffa-widget-rail-only", wm::WidgetSlot::Desktop);
  CHECK_W(refused.empty()); // not allowed there: refused, nothing moves
  sm.set_installed_apps({
      wm::SessionAppEntry{"giraffa-widget-rail-only", "Rail only", "Widgets", true,
                          {"rail", "desktop"}, "medium"}});
  const auto move = sm.place_widget("giraffa-widget-rail-only", wm::WidgetSlot::Desktop);
  const auto moved = pinned_rect(move, 303);
  CHECK_W(moved.has_value() && moved->width == 224.0f);
  CHECK_W(launches(move).empty());
  CHECK_W(sm.is_widget_placed("giraffa-widget-rail-only", wm::WidgetSlot::Desktop));
  CHECK_W(!sm.is_widget_placed("giraffa-widget-rail-only", wm::WidgetSlot::Rail));
  std::cout << "  [PASS] slots: desktop/panel placement, sizes, Ctrl+K per slot\n";
}

void test_settings_reload_and_notify() {
  std::cout << "Testing Settings app hooks (reload, per-app notify)...\n";
  auto sm = make_test_session();
  const raster::SurfaceId clock_a = raster::surface_id_base(3) + 1;
  const raster::SurfaceId clock_b = raster::surface_id_base(3) + 2; // same connection
  const raster::SurfaceId other = raster::surface_id_base(4) + 1;
  const raster::SurfaceId wl = raster::surface_id_base(0xFFFF0000ULL) + 1;
  (void)sm.on_window_created(clock_a, "Clock", "giraffa-widget-clock", false);
  (void)sm.on_window_created(clock_b, "Clock 2", "giraffa-widget-clock", false);
  (void)sm.on_window_created(other, "Filer", "giraffa-filer", false);
  (void)sm.on_window_created(wl, "Fake", "giraffa-widget-clock", false);

  auto acts = sm.handle_shell_uri("shell://settings/changed/giraffa-widget-clock");
  CHECK_W(acts.has_value() && acts->size() == 1);
  const auto *n = std::get_if<wm::SessionActionNotifySettingsChanged>(&acts->front());
  CHECK_W(n != nullptr && n->page_id == "giraffa-widget-clock");
  CHECK_W(n && n->clients == std::vector<std::uint64_t>{3}); // once, not filer, not Wayland
  CHECK_W(sm.handle_shell_uri("shell://settings/changed/../x")->empty());
  CHECK_W(sm.handle_shell_uri("shell://settings/changed/nobody")->empty());

  // Live apply: buttons side and theme change, keyboard / paths do not.
  auto next = sm.config();
  next.window_buttons_position = "right";
  next.keyboard_layout = "us,ua";
  const auto themes = config::ThemeLibrary({{std::string(GIRAFFA_PROJECT_ROOT) + "/" + sm.config().themes_dir,
                                             config::ThemeOrigin::System}}).list();
  for (const auto &t : themes) {
    if (t.id != sm.config().theme) { next.theme = t.id; break; }
  }
  const std::string old_layout = sm.config().keyboard_layout;
  const auto applied = sm.apply_settings(next);
  CHECK_W(sm.config().window_buttons_position == "right");
  CHECK_W(sm.config().keyboard_layout == old_layout); // after restart only
  CHECK_W(themes.size() < 2 || sm.config().theme == next.theme);
  bool theme_action = false;
  for (const auto &a : applied) {
    if (const auto *t = std::get_if<wm::SessionActionSetWindowTheme>(&a)) {
      theme_action = t->theme.buttons_position == raster::WindowButtonsPosition::Right;
    }
  }
  CHECK_W(theme_action);

  // The top-bar button and Ctrl+K open the Settings app.
  const auto open = sm.handle_shell_click("btn-open-settings");
  CHECK_W(open.size() == 1);
  const auto *l = std::get_if<wm::SessionActionLaunchApp>(&open.front());
  CHECK_W(l != nullptr && l->app_id == "giraffa-settings");
  std::cout << "  [PASS] notify only the app's own connections; live fields applied\n";
}

void test_wallpaper_source_wins_over_workspace() {
  std::cout << "Testing wallpaper source vs per-workspace wallpapers...\n";
  auto sm = make_test_session();
  sm.set_wallpaper("file:///ws.png", /*current_workspace_only=*/true);
  sm.set_board_wallpaper("", "file:///global.png");
  CHECK_W(sm.active_wallpaper() == "file:///ws.png"); // manual: the workspace's own
  sm.set_wallpaper_mode("carousel");
  sm.set_source_wallpaper("file:///carousel/7.png");
  CHECK_W(sm.active_wallpaper() == "file:///carousel/7.png"); // a source wins everywhere
  CHECK_W(sm.config().wallpaper == "file:///global.png"); // what gets saved is untouched
  sm.set_wallpaper_mode("manual");
  CHECK_W(sm.active_wallpaper() == "file:///ws.png"); // and the hand-picked one is kept

  // The wallpaper of a workspace added later waits for it, also across a save.
  sm.set_board_wallpaper("ws4", "file:///four.png");
  CHECK_W(sm.saved_wallpapers().size() == 1);
  (void)sm.handle_shell_click("btn-add-board");
  CHECK_W(sm.config().boards.back().id == "ws4");
  CHECK_W(sm.active_wallpaper() == "file:///four.png" && sm.saved_wallpapers().empty());
  std::cout << "  [PASS]\n";
}

void test_powerbox_file_pick() {
  std::cout << "Testing Powerbox file pick bookkeeping...\n";
  auto sm = make_test_session();
  const std::string tok = "0123456789abcdef0123456789abcdef";
  auto acts = sm.begin_file_pick(5, 11, "Wallpaper", {"image/*", "a,b"}, false, tok);
  CHECK_W(acts.size() == 1);
  const auto *l = std::get_if<wm::SessionActionLaunchApp>(&acts[0]);
  CHECK_W(l && l->app_id == "giraffa-filer");
  // The token travels in the environment, never argv (readable by anyone).
  CHECK_W(l && l->extra_args == (std::vector<std::string>{"--pick", "--pick-title=Wallpaper",
                                                          "--accept=image/*"}));
  CHECK_W(l && l->extra_env.size() == 1 && l->extra_env[0].first == "GIRAFFA_PICK_TOKEN" &&
          l->extra_env[0].second == tok && l->pick_token == tok);
  CHECK_W(sm.begin_file_pick(5, 12, "", {}, true, "short").empty()); // weak token refused

  // Wrong token: nothing. Right token: answer to connection 5, request 11, once.
  CHECK_W(sm.complete_file_pick("ffffffffffffffffffffffffffffffff", "file:///x").empty());
  acts = sm.complete_file_pick(tok, "file:///home/me/a.png");
  const auto *fp = acts.empty() ? nullptr : std::get_if<wm::SessionActionFilePicked>(&acts[0]);
  CHECK_W(fp && fp->client == 5 && fp->request_id == 11 && fp->uri == "file:///home/me/a.png");
  CHECK_W(sm.complete_file_pick(tok, "file:///again").empty()); // one-time
  CHECK_W(sm.pending_file_picks() == 0);

  // Non-file answers count as cancel; a second request cancels the first;
  // folder picks pass --pick-folder; a disconnect forgets the pick.
  const std::string t2 = std::string(32, 'b'), t3 = std::string(32, 'c');
  (void)sm.begin_file_pick(5, 20, "", {}, true, t2);
  acts = sm.begin_file_pick(5, 21, "", {}, true, t3);
  const auto *cancel = std::get_if<wm::SessionActionFilePicked>(&acts[0]);
  CHECK_W(cancel && cancel->request_id == 20 && cancel->uri.empty());
  const auto *l2 = std::get_if<wm::SessionActionLaunchApp>(&acts.back());
  CHECK_W(l2 && std::find(l2->extra_args.begin(), l2->extra_args.end(), "--pick-folder") !=
                    l2->extra_args.end());
  acts = sm.complete_file_pick(t3, "https://evil.example/x");
  fp = std::get_if<wm::SessionActionFilePicked>(&acts[0]);
  CHECK_W(fp && fp->request_id == 21 && fp->uri.empty());
  (void)sm.begin_file_pick(9, 1, "", {}, false, t2);
  sm.forget_client_file_picks(9);
  CHECK_W(sm.pending_file_picks() == 0 && sm.complete_file_pick(t2, "file:///y").empty());
  std::cout << "  [PASS]\n";
}

void test_shell_bugfix_regressions() {
  std::cout << "25) Regressions: UTF-8 backspace, minimize+restore maximized, SurfaceClosed, locked board...\n";
  auto sm = make_test_session();

  // UTF-8 Cyrillic backspace in Ctrl+K search
  sm.open_search();
  std::vector<wm::SessionAction> out;
  CHECK_W(sm.handle_global_input(input::TextInputEvent{"\xD0\x9F\xD1\x80", 0}, out)); // "Пр"
  CHECK_W(sm.build_shell_model()->search_query == "\xD0\x9F\xD1\x80");
  CHECK_W(sm.handle_global_input(
      input::KeyInputEvent{input::KeyCode::Backspace, 0, 0,
                           input::KeyAction::Pressed, 0, 0},
      out));
  CHECK_W(sm.build_shell_model()->search_query == "\xD0\x9F"); // whole char removed
  sm.close_search();

  // Minimize a maximized window and restore it via dock -> restores maximized & merged header
  (void)sm.on_window_created(301, "Editor", "giraffa-demo-editor");
  (void)sm.handle_shell_hook(wm::ShellHookEvent{wm::ShellHookKind::ToggleMaximize, 301});
  CHECK_W(sm.maximized_surface() == 301);
  (void)sm.handle_shell_hook(wm::ShellHookEvent{wm::ShellHookKind::Minimize, 301});
  CHECK_W(sm.maximized_surface() == 0);
  const auto restore_acts = sm.handle_shell_click("dock-win-301");
  CHECK_W(sm.maximized_surface() == 301);
  CHECK_W(sm.build_shell_model()->merged.active);
  bool saw_max = false;
  for (const auto &a : restore_acts) {
    if (const auto *mx = std::get_if<wm::SessionActionSetWindowMaximized>(&a);
        mx && mx->surface_id == 301 && mx->maximized) {
      saw_max = true;
    }
  }
  CHECK_W(saw_max);

  // The same through Alt+Tab.
  (void)sm.handle_shell_hook(wm::ShellHookEvent{wm::ShellHookKind::Minimize, 301});
  (void)sm.handle_shell_hook(wm::ShellHookEvent{wm::ShellHookKind::FocusChanged, 301});
  CHECK_W(sm.maximized_surface() == 301);

  // The header stays until the window is really gone: its app may refuse.
  const auto close_acts = sm.handle_shell_click("btn-merged-close");
  CHECK_W(close_acts.size() == 1 &&
          std::holds_alternative<wm::SessionActionCloseWindow>(close_acts[0]));
  CHECK_W(sm.maximized_surface() == 301 && sm.build_shell_model()->merged.active);
  (void)sm.handle_shell_hook(wm::ShellHookEvent{wm::ShellHookKind::WindowClosed, 301});
  CHECK_W(sm.maximized_surface() == 0 && !sm.build_shell_model()->merged.active);

  // apply_wm_action(SessionActionCloseWindow) queues ServerMessage::SurfaceClosed
  raster::RasterEngine engine(ipc::create_in_memory_shm_allocator());
  wm::WindowManager wm_inst(engine.scene(), sm.compute_workarea());
  raster::WindowCreateParams wp;
  wp.id = 401;
  wp.origin = raster::ClientOrigin::Giraffa;
  wp.title = "CloseMe";
  wp.geometry = raster::RectF{40, 60, 300, 200};
  CHECK_W(engine.scene().create_window(wp, nullptr) != nullptr);
  wm_inst.manage_window(401);
  (void)wm::apply_wm_action(wm::SessionActionCloseWindow{401}, engine, wm_inst, 9000);
  std::vector<raster::RoutedPacket> pkts;
  engine.drain_pending_outgoing(pkts);
  bool got_closed = false;
  for (const auto &rp : pkts) {
    if (const auto *env = protocol::decode_server_envelope(rp.packet.payload);
        env && env->payload_type() == protocol::ServerMessage::SurfaceClosed &&
        env->payload_as_SurfaceClosed()->surface_id() == 401) {
      got_closed = true;
    }
  }
  CHECK_W(got_closed);

  // Moving a user window onto a locked OS board is refused
  wm_inst.workspaces().configure_boards(
      {config::BoardConfig{"sys", "System", true, "#7798BD", {}},
       config::BoardConfig{"w1", "Work", false, "#EAD39C", {}}});
  wm_inst.workspaces().add_window(401, 1);
  CHECK_W(!wm_inst.move_window_to_workspace(401, 0));
  std::cout << "  [PASS]\n";
}

int main() {
  test_powerbox_file_pick();
  test_wallpaper_source_wins_over_workspace();
  test_switching_panel_layout_live();
  test_settings_reload_and_notify();
  test_widget_slots_placement();
  test_app_shell_items();
  test_initial_state_and_boards();
  test_maximize_per_app_colors_and_destroy_cleanup();
  test_morph_widget_rail_modes_and_theme_cycle();
  test_apply_wm_action_and_malformed_ids();
  test_system_board_actions_and_flow_transformers();
  test_dock_pinning_reordering_and_widget_drag();
  test_panel_programs_follow_the_workspace();
  test_tab_groups_and_launcher_grid();
  test_overlay_input_goes_past_windows();
  test_column_panel();
  test_dragging_rows_in_the_column();
  test_column_input();
  test_moving_windows_between_workspaces();
  test_layout_menu_on_maximize_button();
  test_attention_dot();
  test_merged_header_hosts_app_widgets();
  test_pluggable_wallpaper_backend_and_config();
  test_left_buttons_and_pluggable_tab_grouping();
  test_action_registry_downscaler_and_datatypes();
  test_apps_window_args_recents_and_shell_uris();
  test_widget_registry_slots_and_builtins();
  test_maximized_tab_handoff_keeps_merged_header();
  test_shell_bugfix_regressions();
  std::cout << "[session_manager_test] All checks passed!\n";
  return 0;
}
