#include <giraffa/display/connection.hxx>
#include <giraffa/display/surface.hxx>

#if defined(GIRAFFA_HAS_SESSION_IPC)
#include <giraffa/ipc/session_transport.hxx>
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

using namespace giraffa;

struct CpuSample {
  std::uint64_t idle = 0;
  std::uint64_t total = 0;
};

struct CpuSnapshot {
  CpuSample total;
  std::vector<CpuSample> cores;
};

CpuSnapshot read_cpu_snapshot() {
  CpuSnapshot snap;
  std::ifstream f("/proc/stat");
  std::string line;
  while (std::getline(f, line)) {
    if (!line.starts_with("cpu")) {
      break;
    }
    std::istringstream iss(line);
    std::string label;
    std::uint64_t user = 0, nice = 0, sys = 0, idle = 0, iowait = 0, irq = 0,
                  softirq = 0, steal = 0;
    if (!(iss >> label >> user >> nice >> sys >> idle >> iowait >> irq >>
          softirq >> steal)) {
      continue;
    }
    CpuSample s;
    s.idle = idle + iowait;
    s.total = user + nice + sys + idle + iowait + irq + softirq + steal;
    if (label == "cpu") {
      snap.total = s;
    } else if (label.size() > 3 && label[3] >= '0' && label[3] <= '9') {
      snap.cores.push_back(s);
    }
  }
  return snap;
}

int compute_pct(const CpuSample &prev, const CpuSample &cur) {
  const std::uint64_t dtot =
      (cur.total > prev.total) ? (cur.total - prev.total) : 0;
  const std::uint64_t didle =
      (cur.idle > prev.idle) ? (cur.idle - prev.idle) : 0;
  if (dtot == 0 || didle >= dtot) {
    return 0;
  }
  return static_cast<int>(std::clamp<std::uint64_t>(
      ((dtot - didle) * 100) / dtot, 0, 100));
}

struct MemStats {
  double used_gb = 0.0;
  double total_gb = 0.0;
  int pct = 0;
  double swap_used_gb = 0.0;
  double swap_total_gb = 0.0;
  int swap_pct = 0;
};

MemStats read_mem_stats() {
  std::ifstream f("/proc/meminfo");
  std::string line;
  std::uint64_t total_kb = 0, avail_kb = 0, swap_total_kb = 0, swap_free_kb = 0;
  while (std::getline(f, line)) {
    std::istringstream iss(line);
    std::string key;
    std::uint64_t val = 0;
    if (!(iss >> key >> val)) {
      continue;
    }
    if (key == "MemTotal:") total_kb = val;
    else if (key == "MemAvailable:") avail_kb = val;
    else if (key == "SwapTotal:") swap_total_kb = val;
    else if (key == "SwapFree:") swap_free_kb = val;
  }
  MemStats m;
  if (total_kb > 0) {
    const std::uint64_t used_kb =
        (total_kb > avail_kb) ? (total_kb - avail_kb) : 0;
    m.total_gb = static_cast<double>(total_kb) / (1024.0 * 1024.0);
    m.used_gb = static_cast<double>(used_kb) / (1024.0 * 1024.0);
    m.pct = static_cast<int>((used_kb * 100) / total_kb);
  }
  if (swap_total_kb > 0) {
    const std::uint64_t sused =
        (swap_total_kb > swap_free_kb) ? (swap_total_kb - swap_free_kb) : 0;
    m.swap_total_gb = static_cast<double>(swap_total_kb) / (1024.0 * 1024.0);
    m.swap_used_gb = static_cast<double>(sused) / (1024.0 * 1024.0);
    m.swap_pct = static_cast<int>((sused * 100) / swap_total_kb);
  }
  return m;
}

std::string read_uptime_str() {
  std::ifstream f("/proc/uptime");
  double secs = 0.0;
  if (!(f >> secs)) {
    return "0m";
  }
  const auto total_m = static_cast<std::uint64_t>(secs) / 60;
  const auto h = total_m / 60;
  const auto m = total_m % 60;
  if (h > 0) {
    return std::to_string(h) + "h " + std::to_string(m) + "m";
  }
  return std::to_string(m) + "m";
}

struct LoadInfo {
  std::string l1 = "0.00";
  std::string l5 = "0.00";
  std::string l15 = "0.00";
  std::string procs = "-";
};

LoadInfo read_load_info() {
  LoadInfo li;
  std::ifstream f("/proc/loadavg");
  f >> li.l1 >> li.l5 >> li.l15 >> li.procs;
  return li;
}

enum class SysTab { Overview, Cores, Info };

struct SysState {
  SysTab tab = SysTab::Overview;
  bool paused = false;
  int interval_sec = 1; // 1 -> 2 -> 5
  int cpu_pct = 0;
  std::vector<int> core_pcts;
  std::deque<int> history;
  MemStats mem;
  std::string uptime = "0m";
  LoadInfo load;
};

const char *load_tone_class(int pct) {
  if (pct >= 80) return "danger";
  if (pct >= 50) return "accent";
  return "ok";
}

constexpr std::string_view kCss = R"(
/* Right padding keeps the values clear of the overlay scrollbar. */
body { padding: 7px 14px 7px 9px; font-size: 11px; }
.root { display: flex; flex-direction: column; gap: 6px; width: 100%; height: 100%; }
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
  padding: 2px 6px;
  border-radius: 3px;
  font-size: 9px;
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
  font-size: 9px;
  font-weight: 700;
}
.pill-btn:hover { color: var(--giraffa-fg); border-color: var(--giraffa-muted); background: var(--giraffa-surface-hover); }
.pill-btn.active { background: var(--giraffa-win-tint); border-color: var(--giraffa-win-primary); color: var(--giraffa-fg); }
.click-row { display: flex; flex-direction: column; gap: 3px; border-radius: 3px; }
.click-row:hover { background: var(--giraffa-surface-hover); }
.val { font-weight: 700; font-size: 10px; color: var(--giraffa-accent); }
.val.ok { color: var(--giraffa-ok-text); }
.val.danger { color: var(--giraffa-danger-text); }
.spark {
  display: flex;
  flex-direction: row;
  align-items: flex-end;
  gap: 2px;
  height: 22px;
  padding: 2px 3px;
  border-radius: 3px;
  background: var(--giraffa-surface-low);
  border: 1px solid var(--giraffa-border);
}
.spark-bar { width: 9px; border-radius: 1px; background: var(--giraffa-ok-bg); }
.spark-bar.accent { background: var(--giraffa-accent); }
.spark-bar.danger { background: var(--giraffa-danger-bg); }
.cores-grid { display: flex; flex-direction: row; flex-wrap: wrap; gap: 4px; }
.core-cell {
  display: flex;
  flex-direction: row;
  align-items: center;
  gap: 4px;
  width: 92px;
  font-size: 9px;
}
.core-id { width: 16px; color: var(--giraffa-muted); font-weight: 700; }
.core-track {
  flex-grow: 1;
  height: 5px;
  border-radius: 2px;
  background: var(--giraffa-surface-low);
  border: 1px solid var(--giraffa-border);
  overflow: hidden;
}
.core-fill { height: 100%; background: var(--giraffa-ok-bg); }
.core-fill.accent { background: var(--giraffa-accent); }
.core-fill.danger { background: var(--giraffa-danger-bg); }
.core-pct { width: 22px; text-align: right; color: var(--giraffa-fg); font-weight: 700; }
.info-list { display: flex; flex-direction: column; gap: 4px; }
.info-row {
  display: flex;
  flex-direction: row;
  justify-content: space-between;
  font-size: 10px;
  padding: 1px 0;
  border-bottom: 1px solid var(--giraffa-border);
}
.foot { padding-top: 1px; }
body.giraffa-mode-window { padding: 11px 13px; }
body.giraffa-mode-window .spark { height: 34px; }
.mini-view { display: none; }
body.giraffa-mode-mini { padding: 3px 2px; }
body.giraffa-mode-mini .root { display: none; }
body.giraffa-mode-mini .mini-view {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 2px;
  width: 100%;
  height: 100%;
}
.mini-val { font-size: 9px; font-weight: 700; color: var(--giraffa-accent); }
.mini-val.ok { color: var(--giraffa-ok-text); }
.mini-val.danger { color: var(--giraffa-danger-text); }
.mini-track {
  width: 18px;
  height: 3px;
  border-radius: 2px;
  background: var(--giraffa-surface-low);
  overflow: hidden;
}
.mini-fill { height: 100%; background: var(--giraffa-ok-bg); }
.mini-fill.accent { background: var(--giraffa-accent); }
.mini-fill.danger { background: var(--giraffa-danger-bg); }
)";

std::string build_html(const SysState &st) {
  char mem_buf[40], swap_buf[40];
  std::snprintf(mem_buf, sizeof(mem_buf), "%.1f/%.1fG", st.mem.used_gb,
                st.mem.total_gb);
  std::snprintf(swap_buf, sizeof(swap_buf), "%.1f/%.1fG", st.mem.swap_used_gb,
                st.mem.swap_total_gb);

  const char *cpu_tone = load_tone_class(st.cpu_pct);

  std::ostringstream h;
  h << "<!DOCTYPE html><html><body><div class=\"root\">"
    << "<div class=\"top\">"
    << "<div class=\"tabs\">"
    << "<span id=\"tab-overview\" class=\"tab"
    << (st.tab == SysTab::Overview ? " active" : "") << "\">Sys</span>"
    << "<span id=\"tab-cores\" class=\"tab"
    << (st.tab == SysTab::Cores ? " active" : "") << "\">Cores</span>"
    << "<span id=\"tab-info\" class=\"tab"
    << (st.tab == SysTab::Info ? " active" : "") << "\">Info</span>"
    << "</div>"
    << "<span id=\"btn-pause\" class=\"pill-btn g-mono"
    << (st.paused ? " active" : "") << "\">" << (st.paused ? "Paused" : "Live")
    << "</span></div>";

  if (st.tab == SysTab::Overview) {
    h << "<div id=\"btn-go-cores\" class=\"click-row\">"
      << "<div class=\"g-row g-between\"><span class=\"g-label\">CPU</span>"
      << "<span class=\"val " << cpu_tone << " g-mono\">" << st.cpu_pct
      << "%</span></div>"
      << "<div class=\"spark\">";
    constexpr std::size_t kBars = 16;
    const std::size_t pad =
        (st.history.size() < kBars) ? (kBars - st.history.size()) : 0;
    for (std::size_t i = 0; i < pad; ++i) {
      h << "<div class=\"spark-bar\" style=\"height: 2px; opacity: 0.25;\"></div>";
    }
    for (int v : st.history) {
      const int bh = std::clamp((v * 16) / 100, 2, 16);
      h << "<div class=\"spark-bar " << load_tone_class(v)
        << "\" style=\"height: " << bh << "px;\"></div>";
    }
    h << "</div></div>"
      << "<div id=\"btn-go-info\" class=\"click-row\">"
      << "<div class=\"g-row g-between\"><span class=\"g-label\">RAM</span>"
      << "<span class=\"val ok g-mono\">" << mem_buf << " · " << st.mem.pct
      << "%</span></div>"
      << "<div class=\"g-progress\"><div class=\"g-progress-fill ok\" style=\"width: "
      << std::clamp(st.mem.pct, 2, 100) << "%;\"></div></div>"
      << "</div>"
      << "<div class=\"g-row g-between g-caption g-mono foot\">"
      << "<span>up " << st.uptime << "</span>"
      << "<span id=\"btn-rate\" class=\"pill-btn g-mono\">" << st.interval_sec
      << "s</span></div>";
  } else if (st.tab == SysTab::Cores) {
    h << "<div class=\"cores-grid\">";
    const std::size_t show = std::min<std::size_t>(st.core_pcts.size(), 8);
    for (std::size_t i = 0; i < show; ++i) {
      const int p = st.core_pcts[i];
      h << "<div class=\"core-cell g-mono\">"
        << "<span class=\"core-id\">C" << i << "</span>"
        << "<div class=\"core-track\"><div class=\"core-fill "
        << load_tone_class(p) << "\" style=\"width: " << std::clamp(p, 4, 100)
        << "%;\"></div></div>"
        << "<span class=\"core-pct\">" << p << "%</span></div>";
    }
    if (st.core_pcts.empty()) {
      h << "<span class=\"g-caption\">Sampling cores...</span>";
    }
    h << "</div>";
    if (st.core_pcts.size() > 8) {
      h << "<div class=\"g-caption g-mono\">+" << (st.core_pcts.size() - 8)
        << " more logical cores</div>";
    }
  } else {
    h << "<div class=\"info-list g-mono\">"
      << "<div class=\"info-row\"><span class=\"g-muted\">Load</span><span>"
      << st.load.l1 << " " << st.load.l5 << " " << st.load.l15 << "</span></div>"
      << "<div class=\"info-row\"><span class=\"g-muted\">RAM</span><span>"
      << mem_buf << " (" << st.mem.pct << "%)</span></div>"
      << "<div class=\"info-row\"><span class=\"g-muted\">Swap</span><span>"
      << (st.mem.swap_total_gb > 0.01 ? std::string(swap_buf) : "none")
      << "</span></div>"
      << "<div class=\"info-row\"><span class=\"g-muted\">Tasks</span><span>"
      << st.load.procs << " · up " << st.uptime << "</span></div>"
      << "</div>";
  }

  h << "</div><div class=\"mini-view\">"
    << "<span class=\"mini-val " << cpu_tone << " g-mono\">"
    << (st.paused ? "||" : (std::to_string(st.cpu_pct) + "%")) << "</span>"
    << "<div class=\"mini-track\"><div class=\"mini-fill " << cpu_tone
    << "\" style=\"width: " << std::clamp(st.cpu_pct, 8, 100)
    << "%;\"></div></div></div></body></html>";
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
  if (!conn.handshake("giraffa-widget-sysmon")) {
    return 1;
  }

  display::SurfaceCreateDesc desc;
  desc.mode = protocol::SurfaceMode::Document;
  desc.role = protocol::SurfaceRole::Widget;
  desc.decoration = protocol::DecorationMode::Custom;
  desc.width = 214;
  desc.height = 124;
  desc.title = "System Monitor";
  desc.app_id = "giraffa-widget-sysmon";
  desc.state_persistence = true;

  auto surf_opt = conn.create_surface(desc);
  if (!surf_opt) {
    return 1;
  }
  display::Surface surface = std::move(*surf_opt);

  bool running = true;
  bool got_frame_done = false;
  std::uint64_t token = 1;
  CpuSnapshot prev_cpu = read_cpu_snapshot();
  SysState state;

  auto sample_now = [&]() {
    const CpuSnapshot cur = read_cpu_snapshot();
    state.cpu_pct = compute_pct(prev_cpu.total, cur.total);
    state.core_pcts.resize(cur.cores.size(), 0);
    for (std::size_t i = 0; i < cur.cores.size(); ++i) {
      if (i < prev_cpu.cores.size()) {
        state.core_pcts[i] = compute_pct(prev_cpu.cores[i], cur.cores[i]);
      }
    }
    prev_cpu = cur;
    state.history.push_back(state.cpu_pct);
    while (state.history.size() > 16) {
      state.history.pop_front();
    }
    state.mem = read_mem_stats();
    state.uptime = read_uptime_str();
    state.load = read_load_info();
  };

  auto repaint = [&]() {
    (void)surface.load_document(build_html(state), kCss);
    (void)surface.commit(token++);
  };

  auto last_sample = std::chrono::steady_clock::now();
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
    if (id == "tab-overview") {
      state.tab = SysTab::Overview;
    } else if (id == "tab-cores" || id == "btn-go-cores") {
      state.tab = SysTab::Cores;
    } else if (id == "tab-info" || id == "btn-go-info") {
      state.tab = SysTab::Info;
    } else if (id == "btn-pause") {
      state.paused = !state.paused;
      if (!state.paused) {
        prev_cpu = read_cpu_snapshot();
        last_sample = std::chrono::steady_clock::now();
      }
    } else if (id == "btn-rate") {
      state.interval_sec =
          (state.interval_sec == 1) ? 2 : (state.interval_sec == 2 ? 5 : 1);
    } else {
      return;
    }
    repaint();
  };
  conn.set_callbacks(std::move(cb));

  sample_now();
  repaint();
  last_sample = std::chrono::steady_clock::now();
  const auto start_tp = last_sample;

  while (running && conn.is_open()) {
    const auto st = conn.poll_once(100);
    if (st == ipc::TransportStatus::Closed ||
        st == ipc::TransportStatus::Error) {
      break;
    }
    (void)conn.dispatch_pending();

    const auto now = std::chrono::steady_clock::now();
    if (!state.paused &&
        now - last_sample >= std::chrono::seconds(state.interval_sec)) {
      last_sample = now;
      sample_now();
      repaint();
    }
    if (run_once) {
      if (got_frame_done) {
        std::cout << "[giraffa_widget_sysmon] --once completed (CPU "
                  << state.cpu_pct << "%).\n";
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
