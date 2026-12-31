#include <giraffa/config/config_document.hxx>
#include <giraffa/config/settings_registry.hxx>
#include <giraffa/display/connection.hxx>
#include <giraffa/display/surface.hxx>

#if defined(GIRAFFA_HAS_SESSION_IPC)
#include <giraffa/ipc/session_transport.hxx>
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <sstream>
#include <string>

namespace {

using namespace giraffa;

enum class ClockTab { Clock, Timer };

struct ClockState {
  ClockTab tab = ClockTab::Clock;
  bool use_24h = true;
  bool show_seconds = true;
  int selected_day_offset = 0; // relative to today (-6..+6), 0 = today

  // Stopwatch / Countdown
  bool timer_running = false;
  bool countdown_mode = false;
  bool countdown_done = false;
  int elapsed_sec = 0;
  int target_sec = 0;
  int remaining_sec = 0;
};

constexpr std::string_view kCss = R"(
body { padding: 7px 9px; font-size: var(--giraffa-text-small, 11px); }
.root { display: flex; flex-direction: column; gap: 5px; width: 100%; height: 100%; }
.top { display: flex; flex-direction: row; align-items: center; justify-content: space-between; gap: 4px; }
.tabs {
  display: flex;
  flex-direction: row;
  gap: 2px;
  padding: 1px;
  border-radius: 4px;
  background: var(--giraffa-surface-low);
  border: 1px solid var(--giraffa-border);
}
.tab {
  padding: 2px 7px;
  border-radius: 3px;
  font-size: var(--giraffa-text-tiny, 9px);
  font-weight: 700;
  color: var(--giraffa-muted);
}
.tab:hover { color: var(--giraffa-fg); background: var(--giraffa-surface-hover); }
.tab.active {
  background: var(--giraffa-surface-elevated);
  color: var(--giraffa-fg);
  border-bottom: 2px solid var(--giraffa-win-primary);
}
.pill-btn {
  padding: 2px 6px;
  border-radius: 3px;
  background: var(--giraffa-surface-low);
  border: 1px solid var(--giraffa-border);
  color: var(--giraffa-muted);
  font-size: var(--giraffa-text-tiny, 9px);
  font-weight: 700;
}
.pill-btn:hover { color: var(--giraffa-fg); border-color: var(--giraffa-muted); background: var(--giraffa-surface-hover); }
.pill-btn.active { background: var(--giraffa-win-tint); border-color: var(--giraffa-win-primary); color: var(--giraffa-fg); }
.pill-btn.ok { background: var(--giraffa-ok-subtle); border-color: var(--giraffa-ok-bg); color: var(--giraffa-ok-text); }
.pill-btn.danger { background: var(--giraffa-danger-subtle); border-color: var(--giraffa-danger-bg); color: var(--giraffa-danger-text); }
.time-row { display: flex; flex-direction: row; align-items: baseline; gap: 5px; }
.hhmm {
  font-size: 24px;
  font-weight: 700;
  color: var(--giraffa-fg);
  line-height: 1.05;
  border-radius: 4px;
  padding: 0 2px;
}
.hhmm:hover { background: var(--giraffa-surface-hover); }
.hhmm.done { color: var(--giraffa-ok-text); }
.ampm { font-size: var(--giraffa-text-tiny, 10px); font-weight: 700; color: var(--giraffa-accent); }
.sec {
  padding: 2px 5px;
  border-radius: 3px;
  background: var(--giraffa-surface-low);
  border: 1px solid var(--giraffa-border);
  color: var(--giraffa-muted);
  font-size: var(--giraffa-text-tiny, 10px);
  font-weight: 700;
}
.sec:hover { color: var(--giraffa-fg); border-color: var(--giraffa-muted); }
.date {
  font-size: var(--giraffa-text-tiny, 10px);
  font-weight: 700;
  color: var(--giraffa-muted);
  padding: 1px 2px;
  border-radius: 3px;
}
.date:hover { color: var(--giraffa-fg); background: var(--giraffa-surface-hover); }
.date.offset { color: var(--giraffa-accent); }
.week { display: flex; flex-direction: row; gap: 2px; padding-top: 2px; }
.day {
  padding: 2px 4px;
  border-radius: 3px;
  background: var(--giraffa-surface-low);
  border: 1px solid var(--giraffa-border);
  color: var(--giraffa-muted);
  font-size: var(--giraffa-text-tiny, 9px);
  font-weight: 700;
}
.day:hover { color: var(--giraffa-fg); border-color: var(--giraffa-muted); }
.day.today {
  background: var(--giraffa-win-primary);
  border-color: var(--giraffa-win-primary);
  color: var(--giraffa-on-win-primary);
}
.day.picked {
  background: var(--giraffa-win-tint);
  border-color: var(--giraffa-accent);
  color: var(--giraffa-fg);
}
.timer-bar {
  width: 100%;
  height: 4px;
  border-radius: 999px;
  background: var(--giraffa-surface-low);
  border: 1px solid var(--giraffa-border);
  overflow: hidden;
}
.timer-fill { height: 100%; background: var(--giraffa-win-primary); }
.timer-fill.ok { background: var(--giraffa-ok-bg); }
.controls { display: flex; flex-direction: row; align-items: center; gap: 3px; flex-wrap: wrap; }
body.giraffa-mode-window { padding: 11px 13px; }
body.giraffa-mode-window .root { gap: 8px; }
body.giraffa-mode-window .hhmm { font-size: 28px; }
.mini-view { display: none; }
body.giraffa-mode-mini { padding: 2px; }
body.giraffa-mode-mini .root { display: none; }
body.giraffa-mode-mini .mini-view {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  width: 100%;
  height: 100%;
  line-height: 1.05;
}
.mini-hh { font-size: var(--giraffa-text-tiny, 10px); font-weight: 700; color: var(--giraffa-fg); }
.mini-mm { font-size: var(--giraffa-text-tiny, 10px); font-weight: 700; color: var(--giraffa-muted); }
.mini-mm.run { color: var(--giraffa-accent); }
)";

std::string format_duration(int total_sec) {
  total_sec = std::max(0, total_sec);
  const int h = total_sec / 3600;
  const int m = (total_sec % 3600) / 60;
  const int s = total_sec % 60;
  char buf[24];
  if (h > 0) {
    std::snprintf(buf, sizeof(buf), "%d:%02d:%02d", h, m, s);
  } else {
    std::snprintf(buf, sizeof(buf), "%02d:%02d", m, s);
  }
  return buf;
}

std::string build_html(const ClockState &st) {
  const auto now = std::chrono::system_clock::now();
  const std::time_t tt = std::chrono::system_clock::to_time_t(now);
  std::tm tm{};
  localtime_r(&tt, &tm);

  int display_hour = tm.tm_hour;
  const char *ampm = "";
  if (!st.use_24h) {
    ampm = (tm.tm_hour >= 12) ? "PM" : "AM";
    display_hour = tm.tm_hour % 12;
    if (display_hour == 0) {
      display_hour = 12;
    }
  }

  char hhmm[16], hh[8], mm[8], sec[8], date_buf[64];
  std::snprintf(hhmm, sizeof(hhmm), "%02d:%02d", display_hour, tm.tm_min);
  std::snprintf(hh, sizeof(hh), "%02d", display_hour);
  std::snprintf(mm, sizeof(mm), "%02d", tm.tm_min);
  std::snprintf(sec, sizeof(sec), ":%02d", tm.tm_sec);

  const std::time_t inspect_tt =
      tt + static_cast<std::time_t>(st.selected_day_offset) * 86400;
  std::tm inspect_tm{};
  localtime_r(&inspect_tt, &inspect_tm);
  std::strftime(date_buf, sizeof(date_buf), "%a, %d %b %Y", &inspect_tm);

  std::string date_label(date_buf);
  if (st.selected_day_offset > 0) {
    date_label += " (+" + std::to_string(st.selected_day_offset) + "d)";
  } else if (st.selected_day_offset < 0) {
    date_label += " (" + std::to_string(st.selected_day_offset) + "d)";
  }

  static constexpr const char *kDays[7] = {"Mo", "Tu", "We", "Th",
                                           "Fr", "Sa", "Su"};
  const int today_idx = (tm.tm_wday == 0) ? 6 : (tm.tm_wday - 1);
  const int picked_idx = (today_idx + st.selected_day_offset + 70) % 7;

  std::ostringstream h;
  h << "<!DOCTYPE html><html><body><div class=\"root\">"
    << "<div class=\"top\">"
    << "<div class=\"tabs\">"
    << "<span id=\"tab-clock\" class=\"tab"
    << (st.tab == ClockTab::Clock ? " active" : "") << "\">Clock</span>"
    << "<span id=\"tab-timer\" class=\"tab"
    << (st.tab == ClockTab::Timer ? " active" : "") << "\">Timer</span>"
    << "</div>";

  if (st.tab == ClockTab::Clock) {
    h << "<span id=\"btn-toggle-format\" class=\"pill-btn g-mono\">"
      << (st.use_24h ? "24H" : "12H") << "</span>";
  } else {
    const char *badge_cls = st.countdown_done ? " ok"
                                              : (st.timer_running ? " active" : "");
    const char *badge_txt = st.countdown_done
                                ? "DONE"
                                : (st.timer_running ? "RUN" : "IDLE");
    h << "<span class=\"pill-btn g-mono" << badge_cls << "\">" << badge_txt
      << "</span>";
  }
  h << "</div>";

  if (st.tab == ClockTab::Clock) {
    h << "<div class=\"time-row\">"
      << "<span id=\"btn-toggle-format-time\" class=\"hhmm g-mono\">" << hhmm
      << "</span>";
    if (!st.use_24h) {
      h << "<span class=\"ampm g-mono\">" << ampm << "</span>";
    }
    h << "<span id=\"btn-toggle-sec\" class=\"sec g-mono\">"
      << (st.show_seconds ? sec : ":--") << "</span></div>"
      << "<div id=\"btn-date-today\" class=\"date"
      << (st.selected_day_offset != 0 ? " offset" : "") << "\">" << date_label
      << "</div>"
      << "<div class=\"week\">";
    for (int i = 0; i < 7; ++i) {
      const char *cls = "day";
      if (i == today_idx && st.selected_day_offset == 0) {
        cls = "day today";
      } else if (i == today_idx) {
        cls = "day today";
      } else if (i == picked_idx && st.selected_day_offset != 0) {
        cls = "day picked";
      }
      h << "<span id=\"day-" << i << "\" class=\"" << cls << "\">" << kDays[i]
        << "</span>";
    }
    h << "</div>";
  } else {
    const int shown = st.countdown_mode ? st.remaining_sec : st.elapsed_sec;
    int pct = 0;
    if (st.countdown_mode && st.target_sec > 0) {
      pct = std::clamp((st.remaining_sec * 100) / st.target_sec, 0, 100);
    } else if (st.timer_running) {
      pct = std::clamp(((st.elapsed_sec % 60) * 100) / 60, 4, 100);
    }
    h << "<div class=\"time-row\">"
      << "<span id=\"btn-sw-toggle-time\" class=\"hhmm g-mono"
      << (st.countdown_done ? " done" : "") << "\">"
      << (st.countdown_done ? "00:00" : format_duration(shown)) << "</span>"
      << "<span class=\"g-caption g-mono\">"
      << (st.countdown_mode ? "CD" : "SW") << "</span></div>"
      << "<div class=\"timer-bar\"><div class=\"timer-fill"
      << (st.countdown_done ? " ok" : "") << "\" style=\"width: "
      << (st.countdown_done ? 100 : pct) << "%;\"></div></div>"
      << "<div class=\"controls\">"
      << "<span id=\"btn-sw-toggle\" class=\"pill-btn"
      << (st.timer_running ? " danger" : " ok") << "\">"
      << (st.timer_running ? "Pause" : "Start") << "</span>"
      << "<span id=\"btn-sw-reset\" class=\"pill-btn\">Reset</span>"
      << "<span id=\"btn-add-1m\" class=\"pill-btn g-mono\">+1m</span>"
      << "<span id=\"btn-add-5m\" class=\"pill-btn g-mono\">+5m</span>"
      << "<span id=\"btn-add-15m\" class=\"pill-btn g-mono\">+15m</span>"
      << "</div>";
  }

  h << "</div><div class=\"mini-view g-mono\">";
  if (st.timer_running || st.countdown_done) {
    const int shown = st.countdown_mode ? st.remaining_sec : st.elapsed_sec;
    if (st.countdown_done) {
      h << "<span class=\"mini-hh\">00</span><span class=\"mini-mm run\">OK</span>";
    } else {
      char m_top[8], m_bot[8];
      std::snprintf(m_top, sizeof(m_top), "%02d", (shown / 60) % 100);
      std::snprintf(m_bot, sizeof(m_bot), "%02d", shown % 60);
      h << "<span class=\"mini-hh\">" << m_top
        << "</span><span class=\"mini-mm run\">" << m_bot << "</span>";
    }
  } else {
    h << "<span class=\"mini-hh\">" << hh << "</span><span class=\"mini-mm\">"
      << mm << "</span>";
  }
  h << "</div></body></html>";
  return h.str();
}

} // namespace

int main(int argc, char **argv) {
  std::string socket_path = "/tmp/giraffa-display.sock";
  bool run_once = false;
  if (const char *env_sock = std::getenv("GIRAFFA_DISPLAY");
      env_sock != nullptr && env_sock[0] != '\0') {
    socket_path = env_sock;
  }
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--socket" && i + 1 < argc) {
      socket_path = argv[++i];
    } else if (arg == "--once") {
      run_once = true;
    }
  }

#if !defined(GIRAFFA_HAS_SESSION_IPC)
  return 1;
#else
  auto channel = ipc::connect_session(socket_path);
  if (!channel) {
    return 1;
  }
  auto shm = ipc::create_session_shm_allocator();
  display::Connection conn(std::move(channel), shm);
  if (!conn.handshake("giraffa-widget-clock")) {
    return 1;
  }

  display::SurfaceCreateDesc desc;
  desc.mode = protocol::SurfaceMode::Document;
  desc.role = protocol::SurfaceRole::Widget;
  desc.decoration = protocol::DecorationMode::Custom;
  desc.width = 214;
  desc.height = 124;
  desc.title = "Clock & Timer";
  desc.app_id = "giraffa-widget-clock";
  desc.state_persistence = true;

  auto surf_opt = conn.create_surface(desc);
  if (!surf_opt) {
    return 1;
  }
  display::Surface surface = std::move(*surf_opt);

  bool running = true;
  bool got_frame_done = false;
  std::uint64_t token = 1;
  ClockState state;
  // Settings page (giraffa-widget-clock.giraffa-settings), edited in the
  // Settings app: read now and again whenever it says they changed.
  auto load_settings = [&state](bool initial) {
    config::ConfigDocument doc;
    if (!doc.load_file(config::app_settings_path("giraffa-widget-clock"))) return;
    state.use_24h = doc.get_bool_or("display", "use_24h", state.use_24h);
    state.show_seconds = doc.get_bool_or("display", "show_seconds", state.show_seconds);
    if (initial) {
      state.tab = doc.get_string_or("display", "default_tab", "clock") == "stopwatch"
                      ? ClockTab::Timer
                      : ClockTab::Clock;
    }
  };
  load_settings(true);

  auto repaint = [&]() {
    (void)surface.load_document(build_html(state), kCss);
    (void)surface.commit(token++);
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
      (void)surface.commit(token++);
    }
  };
  cb.on_surface_closed = [&](display::SurfaceId sid) {
    if (sid == surface.id()) {
      running = false;
    }
  };
  cb.on_presentation_mode_changed =
      [&](const display::PresentationModeChangedInfo &ev) {
        if (ev.surface_id == surface.id()) {
          repaint();
        }
      };
  cb.on_ui_event = [&](const display::UiEventInfo &ev) {
    if (ev.kind != protocol::UiEventKind::Click) {
      return;
    }
    const auto &id = ev.target_id;
    if (id == "tab-clock") {
      state.tab = ClockTab::Clock;
    } else if (id == "tab-timer") {
      state.tab = ClockTab::Timer;
    } else if (id == "btn-toggle-format" || id == "btn-toggle-format-time") {
      state.use_24h = !state.use_24h;
    } else if (id == "btn-toggle-sec") {
      state.show_seconds = !state.show_seconds;
    } else if (id == "btn-date-today") {
      state.selected_day_offset = 0;
    } else if (id.starts_with("day-") && id.size() == 5 &&
               id[4] >= '0' && id[4] <= '6') {
      const int clicked = id[4] - '0';
      const auto now = std::chrono::system_clock::now();
      const std::time_t tt = std::chrono::system_clock::to_time_t(now);
      std::tm tm{};
      localtime_r(&tt, &tm);
      const int today_idx = (tm.tm_wday == 0) ? 6 : (tm.tm_wday - 1);
      int diff = clicked - today_idx;
      state.selected_day_offset = (diff == state.selected_day_offset) ? 0 : diff;
    } else if (id == "btn-sw-toggle" || id == "btn-sw-toggle-time") {
      if (state.countdown_done) {
        state.countdown_done = false;
        state.remaining_sec = state.target_sec;
        state.timer_running = (state.target_sec > 0);
      } else {
        state.timer_running = !state.timer_running;
      }
    } else if (id == "btn-sw-reset") {
      state.timer_running = false;
      state.countdown_mode = false;
      state.countdown_done = false;
      state.elapsed_sec = 0;
      state.target_sec = 0;
      state.remaining_sec = 0;
    } else if (id == "btn-add-1m" || id == "btn-add-5m" || id == "btn-add-15m") {
      const int add = (id == "btn-add-1m") ? 60 : (id == "btn-add-5m" ? 300 : 900);
      if (state.countdown_done) {
        state.target_sec = 0;
        state.remaining_sec = 0;
        state.countdown_done = false;
      }
      state.countdown_mode = true;
      state.target_sec += add;
      state.remaining_sec += add;
    } else {
      return;
    }
    repaint();
  };
  cb.on_settings_changed = [&](const std::string &page_id) {
    if (page_id == "giraffa-widget-clock") {
      load_settings(false);
      repaint();
    }
  };
  conn.set_callbacks(std::move(cb));

  repaint();
  auto last_tick = std::chrono::steady_clock::now();
  const auto start_tp = last_tick;

  while (running && conn.is_open()) {
    const auto st = conn.poll_once(100);
    if (st == ipc::TransportStatus::Closed ||
        st == ipc::TransportStatus::Error) {
      break;
    }
    (void)conn.dispatch_pending();

    const auto now = std::chrono::steady_clock::now();
    const auto elapsed_s =
        std::chrono::duration_cast<std::chrono::seconds>(now - last_tick);
    if (elapsed_s.count() >= 1) {
      const int delta = static_cast<int>(elapsed_s.count());
      last_tick += elapsed_s;
      if (state.timer_running) {
        if (state.countdown_mode) {
          if (state.remaining_sec > delta) {
            state.remaining_sec -= delta;
          } else {
            state.remaining_sec = 0;
            state.timer_running = false;
            state.countdown_done = true;
          }
        } else {
          state.elapsed_sec += delta;
        }
      }
      repaint();
    }
    if (run_once) {
      if (got_frame_done) {
        std::cout << "[giraffa_widget_clock] --once completed.\n";
        break;
      }
      if (now - start_tp > std::chrono::seconds(5)) {
        return 2;
      }
    }
  }

  surface.destroy();
  conn.close();
  return 0;
#endif
}
