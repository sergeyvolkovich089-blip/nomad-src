#include <giraffa/display/connection.hxx>
#include <giraffa/display/surface.hxx>
#include <giraffa/i18n/translator.hxx>
#include <giraffa/ipc/shared_memory.hxx>
#include <giraffa/objects/presentations.hxx>

#if defined(GIRAFFA_HAS_SESSION_IPC)
#include <giraffa/ipc/session_transport.hxx>
#endif

#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace giraffa;

constexpr std::string_view kCatalogEn =
    "app.title=Giraffa Live Notes\n"
    "app.subtitle=Hybrid HTML+CSS & Pixel Surface Demo\n"
    "actions.save=Save\n"
    "actions.lang=EN/UK\n"
    "actions.mode=Mode 1/2\n"
    "btn.increment=Increment Counter\n"
    "label.counter=Clicks:\n"
    "label.hint=Drag the Save widget in the titlebar onto a Desktop folder!\n"
    "status.ready=Ready — Mode 2 (HTML+CSS)\n"
    "status.saved=Saved to Desktop folder via Powerbox!\n";

constexpr std::string_view kCatalogUk =
    "app.title=Giraffa Живі Нотатки\n"
    "app.subtitle=Гібридний демо-клієнт HTML+CSS + Пікселі\n"
    "actions.save=Зберегти\n"
    "actions.lang=UK/EN\n"
    "actions.mode=Режим 1/2\n"
    "btn.increment=Збільшити лічильник\n"
    "label.counter=Кліків:\n"
    "label.hint=Перетягніть віджет «Зберегти» із заголовка на папку на робочому столі!\n"
    "status.ready=Готово — Режим 2 (HTML+CSS)\n"
    "status.saved=Збережено в папку робочого столу через Powerbox!\n";

constexpr std::string_view kDocumentHtml = R"(
<!DOCTYPE html>
<html>
  <body>
    <div id="app-root" class="g-app">
      <div class="g-toolbar hero">
        <div class="g-stack-sm">
          <div class="g-title" data-i18n="app.title">Giraffa Live Notes</div>
          <div class="g-subtitle subtitle" data-i18n="app.subtitle">Hybrid HTML+CSS &amp; Pixel Surface Demo</div>
        </div>
        <span class="g-badge g-badge-accent">GIRAFFA</span>
      </div>

      <div class="g-pad g-stack-lg g-grow">
        <div class="g-card">
          <div class="g-row g-between">
            <span class="g-label" data-i18n="label.counter">Clicks:</span>
            <span id="counter-value" class="val g-mono">0</span>
          </div>
          <div id="btn-inc" class="g-btn g-btn-primary" data-i18n="btn.increment">Increment Counter</div>
        </div>

        <div class="g-card g-card-accent g-card-interactive live-box"
             id="live-note-chip"
             data-obj-type="giraffa/export.save-source"
             data-obj-ref="giraffa://demo-editor/notes/hello.md"
             data-obj-label="hello.md"
             data-obj-offers="text/markdown, text/plain">
          <div class="g-row g-between">
            <span class="g-section-title g-accent-text">LIVE OBJECT</span>
            <span class="g-caption g-mono">text/markdown</span>
          </div>
          <div class="g-label">hello.md</div>
          <div class="g-muted hint" data-i18n="label.hint">Drag the Save widget in the titlebar onto a Desktop folder!</div>
        </div>
      </div>

      <div id="status-bar" class="g-statusbar status" data-i18n="status.ready">Ready — Mode 2 (HTML+CSS)</div>
    </div>
  </body>
</html>
)";

constexpr std::string_view kDocumentCss = R"(
.val {
  padding: 2px 10px;
  border-radius: var(--giraffa-radius-control, 4px);
  background: var(--giraffa-surface-low);
  border: 1px solid var(--giraffa-border);
  color: var(--giraffa-win-accent-text);
  font-size: var(--giraffa-text-large, 15px);
  font-weight: 700;
}
.status {
  color: var(--giraffa-ok-text);
}
body.giraffa-mode-widget .subtitle,
body.giraffa-mode-widget .hint,
body.giraffa-mode-widget .live-box,
body.giraffa-mode-widget .status {
  display: none;
}
body.giraffa-mode-widget .g-pad {
  padding: 8px;
}
body.giraffa-mode-mini .hero,
body.giraffa-mode-mini .live-box,
body.giraffa-mode-mini .status {
  display: none;
}
)";

void fill_mode1_wave_rgba(display::PixelBuffer &buf, float phase) {
  auto *px = buf.pixels();
  if (!px) {
    return;
  }
  for (std::uint32_t y = 0; y < buf.height; ++y) {
    for (std::uint32_t x = 0; x < buf.width; ++x) {
      const float u = static_cast<float>(x) / static_cast<float>(buf.width);
      const float v = static_cast<float>(y) / static_cast<float>(buf.height);
      const float wave = std::sin(u * 10.0f + phase * 3.0f) *
                         std::cos(v * 8.0f - phase * 2.0f);
      const std::size_t off =
          static_cast<std::size_t>(y) * buf.stride + static_cast<std::size_t>(x) * 4U;
      px[off + 0] = static_cast<std::uint8_t>(40 + 180 * (0.5f + 0.5f * wave));
      px[off + 1] = static_cast<std::uint8_t>(90 + 140 * u);
      px[off + 2] = static_cast<std::uint8_t>(140 + 110 * v);
      px[off + 3] = 255;
    }
  }
}

std::vector<objects::LiveWidget> build_titlebar_widgets(bool is_uk,
                                                        bool is_pixel_mode) {
  std::vector<objects::LiveWidget> widgets;

  // 1) Draggable Save Live Widget (drag onto Desktop folder -> Powerbox save!)
  objects::LiveWidget save_w;
  save_w.widget_id = "save-doc";
  save_w.slot = 0; // Left
  save_w.label = "Save";
  save_w.i18n_key = "actions.save";
  save_w.tooltip = "Drag onto a Desktop folder to export Markdown";
  objects::LivePresentation save_pres;
  save_pres.object_type = "giraffa/export.save-source";
  save_pres.object_uri = "giraffa://demo-editor/notes/hello.md";
  save_pres.label = "hello.md";
  save_pres.offered_types = {"text/markdown", "text/plain"};
  save_w.presentation = std::move(save_pres);
  widgets.push_back(std::move(save_w));

  // 2) Live language toggle widget (EN <-> UK)
  objects::LiveWidget lang_w;
  lang_w.widget_id = "toggle-lang";
  lang_w.slot = 2; // Right
  lang_w.label = is_uk ? "UK" : "EN";
  lang_w.i18n_key = "actions.lang";
  lang_w.toggled = is_uk;
  widgets.push_back(std::move(lang_w));

  // 3) Dynamic Mode 2 (HTML+CSS) <-> Mode 1 (Pixel SHM) toggle widget
  objects::LiveWidget mode_w;
  mode_w.widget_id = "toggle-mode";
  mode_w.slot = 2; // Right
  mode_w.label = is_pixel_mode ? "Mode 1" : "Mode 2";
  mode_w.i18n_key = "actions.mode";
  mode_w.toggled = is_pixel_mode;
  widgets.push_back(std::move(mode_w));

  return widgets;
}

} // namespace

int main(int argc, char **argv) {
  std::string socket_path = "/tmp/giraffa-display.sock";
  if (const char *env_sock = std::getenv("GIRAFFA_DISPLAY");
      env_sock != nullptr && env_sock[0] != '\0') {
    socket_path = env_sock;
  }
  bool run_once = false;

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--socket" && i + 1 < argc) {
      socket_path = argv[++i];
    } else if (arg == "--once") {
      run_once = true;
    }
  }

#if !defined(GIRAFFA_HAS_SESSION_IPC)
  std::cerr << "[demo_editor] Built without IPC support.\n";
  return 1;
#else
  auto channel = ipc::connect_session(socket_path);
  if (!channel) {
    std::cerr << "[demo_editor] Failed to connect to compositor at "
              << socket_path << "\n";
    return 1;
  }

  auto shm = ipc::create_session_shm_allocator();
  display::Connection conn(std::move(channel), shm);

  auto welcome = conn.handshake("giraffa-demo-editor");
  if (!welcome) {
    std::cerr << "[demo_editor] Handshake failed.\n";
    return 1;
  }
  std::cout << "[demo_editor] Connected to \"" << welcome->server_name
            << "\" (protocol v" << welcome->protocol_version << ")\n";

  display::SurfaceCreateDesc desc;
  desc.mode = protocol::SurfaceMode::Document;
  desc.role = protocol::SurfaceRole::Toplevel;
  desc.decoration = protocol::DecorationMode::Themed;
  desc.width = 520;
  desc.height = 420;
  desc.title = "Giraffa Live Notes";
  desc.app_id = "giraffa-demo-editor";
  desc.state_persistence = true;

  auto surface_opt = conn.create_surface(desc);
  if (!surface_opt) {
    std::cerr << "[demo_editor] create_surface failed.\n";
    return 1;
  }
  display::Surface surface = std::move(*surface_opt);
  (void)surface.set_geometry(protocol::Rect(190, 72, 520, 420));

  // Register EN and UK catalogs for instant compositor-side i18n switching
  const auto en_bytes = std::span<const std::uint8_t>(
      reinterpret_cast<const std::uint8_t *>(kCatalogEn.data()),
      kCatalogEn.size());
  const auto uk_bytes = std::span<const std::uint8_t>(
      reinterpret_cast<const std::uint8_t *>(kCatalogUk.data()),
      kCatalogUk.size());
  (void)surface.register_translation_catalog("en", en_bytes);
  (void)surface.register_translation_catalog("uk", uk_bytes);
  (void)surface.set_locale(i18n::LocaleId::from_tag("en-US"));

  bool is_uk = false;
  bool is_pixel_mode = false;
  int counter = 0;
  bool got_frame_done = false;
  bool running = true;
  std::uint64_t frame_token = 1;

  auto widgets = build_titlebar_widgets(is_uk, is_pixel_mode);
  (void)surface.set_titlebar_widgets(widgets);
  (void)surface.load_document(kDocumentHtml, kDocumentCss);
  (void)surface.commit(frame_token++);

  // Allocate reusable SHM pixel buffer for dynamic Mode 1 demonstration
  auto mode1_buf = surface.allocate_pixel_buffer(
      240, 180, protocol::PixelFormat::RGBA8888);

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
    if (ev.surface_id != surface.id()) {
      return;
    }
    if (ev.kind == protocol::UiEventKind::Click && ev.target_id == "btn-inc") {
      ++counter;
      auto patch = surface.begin_patch();
      patch.set_text("counter-value", std::to_string(counter));
      (void)patch.send();
      (void)surface.commit(frame_token++);
      std::cout << "[demo_editor] Counter incremented -> " << counter << "\n";
    }
  };

  cb.on_titlebar_widget_activated =
      [&](const display::TitlebarWidgetActivatedInfo &ev) {
        if (ev.surface_id != surface.id()) {
          return;
        }
        if (ev.widget_id == "toggle-lang") {
          is_uk = !is_uk;
          (void)surface.set_locale(
              i18n::LocaleId::from_tag(is_uk ? "uk-UA" : "en-US"));
          auto w = build_titlebar_widgets(is_uk, is_pixel_mode);
          (void)surface.set_titlebar_widgets(w);
          (void)surface.commit(frame_token++);
          std::cout << "[demo_editor] Locale switched -> "
                    << (is_uk ? "uk-UA" : "en-US") << "\n";
        } else if (ev.widget_id == "toggle-mode") {
          is_pixel_mode = !is_pixel_mode;
          if (is_pixel_mode) {
            (void)surface.set_mode(protocol::SurfaceMode::Pixel);
            if (mode1_buf && mode1_buf->valid()) {
              fill_mode1_wave_rgba(*mode1_buf, 0.0f);
              (void)surface.attach_buffer(*mode1_buf);
            }
          } else {
            (void)surface.set_mode(protocol::SurfaceMode::Document);
            auto patch = surface.begin_patch();
            patch.set_text("counter-value", std::to_string(counter));
            (void)patch.send();
          }
          auto w = build_titlebar_widgets(is_uk, is_pixel_mode);
          (void)surface.set_titlebar_widgets(w);
          (void)surface.commit(frame_token++);
          std::cout << "[demo_editor] Mode switched -> "
                    << (is_pixel_mode ? "Mode 1 (Pixel SHM)"
                                      : "Mode 2 (HTML+CSS)")
                    << "\n";
        } else if (ev.widget_id == "save-doc") {
          std::cout << "[demo_editor] Save widget clicked (tip: drag it onto a "
                       "Desktop folder!)\n";
        }
      };

  cb.on_transfer_requested = [&](display::TransferRequestedInfo &&req) {
    std::cout << "[demo_editor] Powerbox transfer #" << req.transfer_id
              << " -> " << req.target_uri << " (" << req.negotiated_type
              << ")\n";
    auto mapped = shm->map(std::move(req.target_handle), 65536, true);
    if (!mapped.valid()) {
      (void)conn.complete_transfer(req.transfer_id,
                                   protocol::TransferStatus::IoError,
                                   "Failed to map granted SHM handle");
      return;
    }

    const std::string md =
        "# Giraffa Live Notes\n\nCounter value: " + std::to_string(counter) +
        "\nLocale: " + std::string(is_uk ? "uk-UA" : "en-US") + "\n";
    const std::size_t n = std::min(md.size(), mapped.size() - 1);
    std::memcpy(mapped.data(), md.data(), n);
    mapped.data()[n] = '\0';

    (void)conn.complete_transfer(req.transfer_id, protocol::TransferStatus::Ok,
                                 "Exported markdown note");
    if (!is_pixel_mode) {
      auto patch = surface.begin_patch();
      patch.set_attr("status-bar", "data-i18n", "status.saved");
      patch.set_text("status-bar", "Saved to " + req.target_uri);
      (void)patch.send();
      (void)surface.commit(frame_token++);
    }
  };

  cb.on_state_snapshot_requested =
      [&](const display::StateSnapshotRequestInfo &req)
      -> std::optional<display::StateSnapshotReply> {
    if (req.surface_id != surface.id()) {
      return std::nullopt;
    }
    const std::string payload =
        "counter=" + std::to_string(counter) + "\n" +
        "locale=" + std::string(is_uk ? "uk" : "en") + "\n" +
        "mode=" + std::string(is_pixel_mode ? "pixel" : "document") + "\n";
    display::StateSnapshotReply reply;
    reply.status = protocol::SnapshotStatus::Ok;
    reply.schema_version = "giraffa.notes.v1";
    reply.state_bytes.assign(payload.begin(), payload.end());
    return reply;
  };

  cb.on_state_restore = [&](display::StateRestoreInfo &&info) {
    if (info.surface_id != surface.id() ||
        info.schema_version != "giraffa.notes.v1") {
      return;
    }
    const std::string payload(info.state_bytes.begin(), info.state_bytes.end());
    std::size_t pos = 0;
    while (pos < payload.size()) {
      const std::size_t nl = payload.find('\n', pos);
      const std::string_view line =
          (nl == std::string::npos)
              ? std::string_view(payload).substr(pos)
              : std::string_view(payload).substr(pos, nl - pos);
      pos = (nl == std::string::npos) ? payload.size() : nl + 1;
      const std::size_t eq = line.find('=');
      if (eq == std::string_view::npos) {
        continue;
      }
      const std::string_view key = line.substr(0, eq);
      const std::string_view val = line.substr(eq + 1);
      if (key == "counter") {
        int parsed = 0;
        const auto [ptr, ec] =
            std::from_chars(val.data(), val.data() + val.size(), parsed);
        if (ec == std::errc{} && ptr == val.data() + val.size()) {
          counter = parsed;
        }
      } else if (key == "locale") {
        is_uk = (val == "uk");
      } else if (key == "mode") {
        is_pixel_mode = (val == "pixel");
      }
    }

    (void)surface.set_locale(
        i18n::LocaleId::from_tag(is_uk ? "uk-UA" : "en-US"));
    auto w = build_titlebar_widgets(is_uk, is_pixel_mode);
    (void)surface.set_titlebar_widgets(w);
    if (is_pixel_mode) {
      (void)surface.set_mode(protocol::SurfaceMode::Pixel);
      if (mode1_buf && mode1_buf->valid()) {
        fill_mode1_wave_rgba(*mode1_buf, 0.0f);
        (void)surface.attach_buffer(*mode1_buf);
      }
    } else {
      (void)surface.set_mode(protocol::SurfaceMode::Document);
      auto patch = surface.begin_patch();
      patch.set_text("counter-value", std::to_string(counter));
      patch.set_text("status-bar", "Restored project state");
      (void)patch.send();
    }
    (void)surface.commit(frame_token++);
  };

  cb.on_presentation_mode_changed =
      [&](const display::PresentationModeChangedInfo &ev) {
        if (ev.surface_id != surface.id() || is_pixel_mode) {
          return;
        }
        auto patch = surface.begin_patch();
        patch.toggle_class(
            "app-root", "giraffa-mode-widget",
            ev.mode == protocol::SurfacePresentationMode::Widget);
        patch.toggle_class("app-root", "giraffa-mode-mini",
                           ev.mode == protocol::SurfacePresentationMode::Mini);
        (void)patch.send();
        (void)surface.commit(frame_token++);
      };

  conn.set_callbacks(std::move(cb));

  float anim_phase = 0.0f;
  const auto start_tp = std::chrono::steady_clock::now();
  auto next_pixel_frame = start_tp;
  auto mode1_buf2 = surface.allocate_pixel_buffer(520, 320);
  bool use_second_buf = false;

  while (running && conn.is_open()) {
    const auto st = conn.poll_once(16);
    if (st == ipc::TransportStatus::Closed ||
        st == ipc::TransportStatus::Error) {
      break;
    }
    (void)conn.dispatch_pending();

    if (run_once) {
      if (got_frame_done) {
        std::cout << "[demo_editor] --once completed (FrameDone received).\n";
        break;
      }
      if (std::chrono::steady_clock::now() - start_tp >
          std::chrono::seconds(5)) {
        std::cerr << "[demo_editor] Timed out waiting for FrameDone.\n";
        return 2;
      }
    }

    const auto now = std::chrono::steady_clock::now();
    if (is_pixel_mode && now >= next_pixel_frame) {
      auto &active_buf =
          (use_second_buf && mode1_buf2 && mode1_buf2->valid()) ? mode1_buf2 : mode1_buf;
      if (active_buf && active_buf->valid()) {
        anim_phase += 0.06f;
        fill_mode1_wave_rgba(*active_buf, anim_phase);
        (void)surface.attach_buffer(*active_buf);
        (void)surface.commit(frame_token++);
        use_second_buf = !use_second_buf;
        next_pixel_frame = now + std::chrono::milliseconds(16);
      }
    }
  }

  surface.destroy();
  conn.close();
  return 0;
#endif
}
