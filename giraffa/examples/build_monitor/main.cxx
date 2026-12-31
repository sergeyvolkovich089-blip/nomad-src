#include <giraffa/config/config_document.hxx>
#include <giraffa/display/connection.hxx>
#include <giraffa/display/surface.hxx>
#include <giraffa/objects/presentations.hxx>

#if defined(GIRAFFA_HAS_SESSION_IPC)
#include <giraffa/ipc/session_transport.hxx>
#endif

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace giraffa;

std::string escape_html(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (char c : s) {
    switch (c) {
    case '&': out += "&amp;"; break;
    case '<': out += "&lt;"; break;
    case '>': out += "&gt;"; break;
    case '"': out += "&quot;"; break;
    default:  out.push_back(c); break;
    }
  }
  return out;
}

constexpr std::string_view kBuildCss = R"(
.log-box {
  flex-grow: 1;
  font-size: var(--giraffa-text-small, 11px);
  line-height: 1.45;
  overflow: auto;
}
.log-line { color: var(--giraffa-fg); }
.widget-view {
  display: none;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  width: 100%;
  height: 100%;
}
.wv-ok { font-size: var(--giraffa-text-body, 12px); font-weight: 700; color: var(--giraffa-ok-text); }
.mini-dot {
  display: none;
  width: 8px;
  height: 8px;
  border-radius: 4px;
  background: var(--giraffa-ok-bg);
}
body.giraffa-mode-widget .main-view { display: none; }
body.giraffa-mode-widget .widget-view { display: flex; }
body.giraffa-mode-mini .g-app { align-items: center; justify-content: center; }
body.giraffa-mode-mini .main-view,
body.giraffa-mode-mini .widget-view { display: none; }
body.giraffa-mode-mini .mini-dot { display: block; }
)";

std::string build_html(const std::string &profile, int run_count,
                       int passed_tests, const std::string &status,
                       const std::vector<std::string> &logs) {
  const bool is_ok = (status.find("OK") != std::string::npos);
  const int pct = std::clamp((passed_tests * 100) / 12, 0, 100);
  std::ostringstream h;
  h << "<!DOCTYPE html><html><body>"
    << "<div id=\"build-root\" class=\"g-app\">"
    << "<div class=\"widget-view\">"
    << "<div class=\"g-row g-between\">"
    << "<span class=\"wv-ok\">" << passed_tests << "/12 tests OK</span>"
    << "<span class=\"g-caption g-mono\">1.4s</span>"
    << "</div>"
    << "<div class=\"g-progress\"><div class=\"g-progress-fill ok\" style=\"width:"
    << pct << "%\"></div></div>"
    << "<div class=\"g-caption g-mono\">"
    << (logs.empty() ? "window_manager ready" : escape_html(logs.back()))
    << "</div>"
    << "</div>"
    << "<div class=\"mini-dot\"></div>"
    << "<div class=\"main-view g-app\">"
    << "<div class=\"g-toolbar\">"
    << "<div class=\"g-stack-sm\">"
    << "<div class=\"g-title\">GiraffaDesktop · " << escape_html(profile)
    << "</div>"
    << "<div class=\"g-caption g-mono\">Runs: " << run_count
    << " · CTest: " << passed_tests << "/12</div>"
    << "</div>"
    << "<span id=\"status-pill\" class=\"g-badge"
    << (is_ok ? " g-badge-ok" : " g-badge-accent") << "\">"
    << escape_html(status) << "</span>"
    << "</div>"
    << "<div class=\"g-subbar\">"
    << "<div id=\"btn-build\" class=\"g-btn g-btn-sm g-btn-primary\">Run Build</div>"
    << "<div id=\"btn-test\" class=\"g-btn g-btn-sm\">Run CTest (12)</div>"
    << "<div id=\"btn-clear\" class=\"g-btn g-btn-sm g-btn-ghost\">Clear Log</div>"
    << "</div>"
    << "<div class=\"g-pad g-grow g-stack\">"
    << "<div class=\"g-well log-box g-mono\" "
    << "data-obj-type=\"giraffa/export.save-source\" "
    << "data-obj-ref=\"giraffa://build/logs/latest.log\" "
    << "data-obj-label=\"build.log\" "
    << "data-obj-offers=\"text/plain\">";
  if (logs.empty()) {
    h << "<div class=\"g-caption\">Ready. Click Run Build or drag Log from "
         "titlebar onto Flow Shelf.</div>";
  } else {
    for (const auto &line : logs) {
      h << "<div class=\"log-line\">" << escape_html(line) << "</div>";
    }
  }
  h << "</div></div></div></div></body></html>";
  return h.str();
}

std::vector<objects::LiveWidget>
build_titlebar_widgets(const std::string &profile, const std::string &status) {
  std::vector<objects::LiveWidget> widgets;

  objects::LiveWidget run_w;
  run_w.widget_id = "run-build";
  run_w.slot = 0; // Left
  run_w.label = "Run";
  widgets.push_back(std::move(run_w));

  objects::LiveWidget export_w;
  export_w.widget_id = "export-log";
  export_w.slot = 0; // Left
  export_w.label = "Log";
  export_w.tooltip = "Drag onto Flow Shelf or Filer to export build.log";
  objects::LivePresentation pres;
  pres.object_type = "giraffa/export.save-source";
  pres.object_uri = "giraffa://build/logs/latest.log";
  pres.label = "build.log";
  pres.offered_types = {"text/plain"};
  export_w.presentation = std::move(pres);
  widgets.push_back(std::move(export_w));

  objects::LiveWidget prof_w;
  prof_w.widget_id = "toggle-profile";
  prof_w.slot = 2; // Right
  prof_w.label = profile;
  prof_w.toggled = (profile == "Release");
  prof_w.badge_text = status;
  widgets.push_back(std::move(prof_w));

  return widgets;
}

} // namespace

int main(int argc, char **argv) {
  std::string socket_path = "/tmp/giraffa-display.sock";
  std::string config_path = "config/session.conf";
  bool run_once = false;

  if (const char *env_sock = std::getenv("GIRAFFA_DISPLAY");
      env_sock != nullptr && env_sock[0] != '\0') {
    socket_path = env_sock;
  }
  if (const char *env_cfg = std::getenv("GIRAFFA_CONFIG");
      env_cfg != nullptr && env_cfg[0] != '\0') {
    config_path = env_cfg;
  }

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--socket" && i + 1 < argc) {
      socket_path = argv[++i];
    } else if (arg == "--config" && i + 1 < argc) {
      config_path = argv[++i];
    } else if (arg == "--once") {
      run_once = true;
    }
  }

#if !defined(GIRAFFA_HAS_SESSION_IPC)
  std::cerr << "[giraffa_build] Built without IPC support.\n";
  return 1;
#else
  (void)config_path;
  auto channel = ipc::connect_session(socket_path);
  if (!channel) {
    std::cerr << "[giraffa_build] Failed to connect to compositor at "
              << socket_path << "\n";
    return 1;
  }

  auto shm = ipc::create_session_shm_allocator();
  display::Connection conn(std::move(channel), shm);
  auto welcome = conn.handshake("giraffa-build");
  if (!welcome) {
    std::cerr << "[giraffa_build] Handshake failed.\n";
    return 1;
  }

  display::SurfaceCreateDesc desc;
  desc.mode = protocol::SurfaceMode::Document;
  desc.role = protocol::SurfaceRole::Toplevel;
  desc.decoration = protocol::DecorationMode::Themed;
  desc.width = 480;
  desc.height = 340;
  desc.title = "Build Monitor";
  desc.app_id = "giraffa-build";
  desc.state_persistence = true;

  auto surf_opt = conn.create_surface(desc);
  if (!surf_opt) {
    std::cerr << "[giraffa_build] create_surface failed.\n";
    return 1;
  }
  display::Surface surface = std::move(*surf_opt);
  (void)surface.set_geometry(protocol::Rect(320, 110, 480, 340));

  std::string profile = "Debug";
  int run_count = 0;
  int passed_tests = 12;
  std::string status = "IDLE";
  std::vector<std::string> logs;
  std::uint64_t frame_token = 1;
  bool got_frame_done = false;
  bool running = true;

  const std::string css(kBuildCss);

  auto append_log = [&](std::string line) {
    logs.push_back(std::move(line));
    if (logs.size() > 10) {
      logs.erase(logs.begin());
    }
  };

  // Shell items: a tray chip with the build status (click = build) and a
  // Quick Settings tile that switches the Debug/Release profile.
  auto publish_shell_items = [&]() {
    display::ShellItemDesc tray;
    tray.item_id = "build-status";
    tray.icon = "build";
    tray.label = "Build";
    tray.value = status;
    tray.active = status.find("OK") != std::string::npos;
    (void)conn.publish_shell_item(tray);
    display::ShellItemDesc qs;
    qs.item_id = "build-profile";
    qs.quick_settings = true;
    qs.icon = "build";
    qs.label = "Build profile";
    qs.value = profile;
    qs.active = profile == "Release";
    (void)conn.publish_shell_item(qs);
  };

  auto repaint = [&]() {
    publish_shell_items();
    auto widgets = build_titlebar_widgets(profile, status);
    (void)surface.set_titlebar_widgets(widgets);
    (void)surface.load_document(
        build_html(profile, run_count, passed_tests, status, logs), css);
    (void)surface.commit(frame_token++);
  };

  auto trigger_build = [&]() {
    ++run_count;
    status = "12/12 OK";
    append_log("[" + profile + "] #" + std::to_string(run_count) +
               " built raster, wm_core, window_manager");
    append_log("[" + profile + "] ctest: 12/12 suites passed");
    repaint();
    (void)surface.request_attention(); // started from the tray: come and look
  };

  display::EventCallbacks cb;
  cb.on_frame_done = [&](const display::FrameDoneInfo &fd) {
    if (fd.surface_id == surface.id()) {
      got_frame_done = true;
    }
  };
  cb.on_configure = [&](const display::ConfigureInfo &ci) {
    if (ci.surface_id == surface.id()) {
      (void)surface.ack_configure(ci.serial);
      (void)surface.commit(frame_token++);
    }
  };
  cb.on_surface_closed = [&](display::SurfaceId sid) {
    if (sid == surface.id()) {
      running = false;
    }
  };
  cb.on_ui_event = [&](const display::UiEventInfo &ev) {
    if (ev.surface_id != surface.id() ||
        ev.kind != protocol::UiEventKind::Click) {
      return;
    }
    if (ev.target_id == "btn-build") {
      trigger_build();
    } else if (ev.target_id == "btn-test") {
      ++run_count;
      passed_tests = 12;
      status = "12/12 OK";
      append_log("[ctest] 12/12 tests passed (0 failed)");
      repaint();
    } else if (ev.target_id == "btn-clear") {
      logs.clear();
      status = "IDLE";
      repaint();
    }
  };
  cb.on_titlebar_widget_activated =
      [&](const display::TitlebarWidgetActivatedInfo &ev) {
        if (ev.surface_id != surface.id()) {
          return;
        }
        if (ev.widget_id == "run-build") {
          trigger_build();
        } else if (ev.widget_id == "toggle-profile") {
          profile = (profile == "Debug") ? "Release" : "Debug";
          append_log("[config] Switched profile -> " + profile);
          repaint();
        }
      };
  cb.on_shell_item_activated = [&](const std::string &item_id) {
    if (item_id == "build-status") {
      trigger_build();
    } else if (item_id == "build-profile") {
      profile = (profile == "Debug") ? "Release" : "Debug";
      append_log("[config] Switched profile -> " + profile);
      repaint();
    }
  };
  cb.on_transfer_requested = [&](display::TransferRequestedInfo &&req) {
    auto mapped = shm->map(std::move(req.target_handle), 65536, true);
    if (!mapped.valid()) {
      (void)conn.complete_transfer(req.transfer_id,
                                   protocol::TransferStatus::IoError,
                                   "Failed to map SHM handle");
      return;
    }
    std::ostringstream out;
    out << "# Giraffa Build Log (" << profile << ")\n"
        << "Status: " << status << " | Runs: " << run_count << "\n\n";
    for (const auto &line : logs) {
      out << line << "\n";
    }
    const std::string text = out.str();
    const std::size_t n = std::min(text.size(), mapped.size() - 1);
    std::memcpy(mapped.data(), text.data(), n);
    mapped.data()[n] = '\0';
    (void)conn.complete_transfer(req.transfer_id, protocol::TransferStatus::Ok,
                                 "Exported build.log");
  };
  cb.on_state_snapshot_requested =
      [&](const display::StateSnapshotRequestInfo &req)
      -> std::optional<display::StateSnapshotReply> {
    if (req.surface_id != surface.id()) {
      return std::nullopt;
    }
    config::ConfigDocument doc;
    doc.set_string("state", "profile", profile);
    doc.set_int("state", "run_count", run_count);
    doc.set_int("state", "passed_tests", passed_tests);
    doc.set_string("state", "status", status);
    const std::string text = doc.serialize();
    display::StateSnapshotReply reply;
    reply.status = protocol::SnapshotStatus::Ok;
    reply.schema_version = "giraffa.build.v1";
    reply.state_bytes.assign(text.begin(), text.end());
    return reply;
  };
  cb.on_state_restore = [&](display::StateRestoreInfo &&info) {
    if (info.surface_id != surface.id() ||
        info.schema_version != "giraffa.build.v1") {
      return;
    }
    const std::string text(info.state_bytes.begin(), info.state_bytes.end());
    config::ConfigDocument doc;
    if (!doc.parse(text)) {
      return;
    }
    profile = doc.get_string_or("state", "profile", profile);
    run_count = static_cast<int>(doc.get_int_or("state", "run_count", run_count));
    passed_tests =
        static_cast<int>(doc.get_int_or("state", "passed_tests", passed_tests));
    status = doc.get_string_or("state", "status", status);
    append_log("[session] Restored project state");
    repaint();
  };
  cb.on_presentation_mode_changed =
      [&](const display::PresentationModeChangedInfo &ev) {
        if (ev.surface_id != surface.id()) {
          return;
        }
        auto patch = surface.begin_patch();
        patch.toggle_class(
            "build-root", "giraffa-mode-widget",
            ev.mode == protocol::SurfacePresentationMode::Widget);
        patch.toggle_class("build-root", "giraffa-mode-mini",
                           ev.mode == protocol::SurfacePresentationMode::Mini);
        (void)patch.send();
        (void)surface.commit(frame_token++);
      };

  conn.set_callbacks(std::move(cb));
  repaint();

  const auto start_tp = std::chrono::steady_clock::now();
  while (running && conn.is_open()) {
    const auto st = conn.poll_once(16);
    if (st == ipc::TransportStatus::Closed ||
        st == ipc::TransportStatus::Error) {
      break;
    }
    (void)conn.dispatch_pending();
    if (run_once) {
      if (got_frame_done) {
        std::cout << "[giraffa_build] --once completed.\n";
        break;
      }
      if (std::chrono::steady_clock::now() - start_tp >
          std::chrono::seconds(5)) {
        std::cerr << "[giraffa_build] Timed out waiting for FrameDone.\n";
        return 2;
      }
    }
  }

  surface.destroy();
  conn.close();
  return 0;
#endif
}
