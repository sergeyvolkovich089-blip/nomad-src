#include <giraffa/protocol/codec.hxx>
#include <giraffa/wm/wm_thread.hxx>

#include <chrono>
#include <utility>

namespace giraffa::wm {

WindowManagerThread::WindowManagerThread(
    raster::RectF workarea,
    std::shared_ptr<ipc::ISharedMemoryAllocator> shm_allocator)
    : m_InitialWorkarea(workarea), m_ShmAllocator(std::move(shm_allocator)),
      m_InputQueue(std::max(1280.0f, workarea.x + workarea.width),
                   std::max(720.0f, workarea.y + workarea.height)) {}

WindowManagerThread::~WindowManagerThread() { stop(); }

void WindowManagerThread::start() {
  std::lock_guard lock(m_Mutex);
  if (m_Running) {
    return;
  }
  m_StopRequested = false;
  m_Running = true;
  m_Thread = std::thread(&WindowManagerThread::thread_main, this);
}

void WindowManagerThread::stop() {
  {
    std::lock_guard lock(m_Mutex);
    if (!m_Running) {
      return;
    }
    m_StopRequested = true;
  }
  m_Cv.notify_all();
  if (m_Thread.joinable()) {
    m_Thread.join();
  }
  std::lock_guard lock(m_Mutex);
  m_Running = false;
  m_Commands.clear();
  m_IncomingPackets.clear();
}

void WindowManagerThread::post_input(input::InputEvent event) {
  m_InputQueue.push(std::move(event));
  {
    std::lock_guard lock(m_Mutex);
    m_HasPendingWork = true;
  }
  m_Cv.notify_one();
}

void WindowManagerThread::set_screen_bounds(float width, float height) {
  m_InputQueue.set_screen_bounds(width, height);
}

void WindowManagerThread::post_client_packet(ipc::Packet packet,
                                             raster::ClientId client) {
  {
    std::lock_guard lock(m_Mutex);
    m_IncomingPackets.push_back(IncomingPacket{client, std::move(packet)});
    m_HasPendingWork = true;
  }
  m_Cv.notify_one();
}

void WindowManagerThread::post_command(
    std::function<void(raster::RasterEngine &, WindowManager &)> fn) {
  {
    std::lock_guard lock(m_Mutex);
    m_Commands.push_back(std::move(fn));
    m_HasPendingWork = true;
  }
  m_Cv.notify_one();
}

void WindowManagerThread::post_tick(float dt_sec) {
  {
    std::lock_guard lock(m_Mutex);
    m_PendingTickDt += std::max(0.0f, dt_sec);
    m_HasPendingWork = true;
  }
  m_Cv.notify_one();
}

void WindowManagerThread::wait_idle() {
  std::unique_lock lock(m_Mutex);
  m_IdleCv.wait(lock, [this]() {
    return !m_Running ||
           (!m_Busy && !m_HasPendingWork && m_Commands.empty() &&
            m_IncomingPackets.empty() && m_PendingTickDt <= 0.0f);
  });
}

std::shared_ptr<const WmFrameSnapshot>
WindowManagerThread::latest_frame() const {
  std::lock_guard lock(m_OutMutex);
  return m_LatestFrame;
}

std::vector<raster::RoutedPacket> WindowManagerThread::drain_outgoing_packets() {
  std::lock_guard lock(m_OutMutex);
  std::vector<raster::RoutedPacket> out;
  out.swap(m_OutgoingPackets);
  return out;
}

void WindowManagerThread::set_iteration_hook(
    std::function<void(raster::RasterEngine &, WindowManager &)> hook) {
  m_IterationHook = std::move(hook);
}

void WindowManagerThread::set_scene_event_hook(SceneEventHook hook) {
  m_SceneEventHook = std::move(hook);
}

std::vector<ShellHookEvent> WindowManagerThread::drain_shell_events() {
  std::lock_guard lock(m_OutMutex);
  std::vector<ShellHookEvent> out;
  out.swap(m_ShellEvents);
  return out;
}

std::vector<raster::ObjectOpenRequest>
WindowManagerThread::drain_object_open_requests() {
  std::lock_guard lock(m_OutMutex);
  std::vector<raster::ObjectOpenRequest> out;
  out.swap(m_ObjectOpenRequests);
  return out;
}

std::vector<raster::FilePickMessage> WindowManagerThread::drain_file_pick_messages() {
  std::lock_guard lock(m_OutMutex);
  std::vector<raster::FilePickMessage> out;
  out.swap(m_FilePickMessages);
  return out;
}

std::vector<raster::ShellItemUpdate>
WindowManagerThread::drain_shell_item_updates() {
  std::lock_guard lock(m_OutMutex);
  std::vector<raster::ShellItemUpdate> out;
  out.swap(m_ShellItemUpdates);
  return out;
}

void WindowManagerThread::publish_frame(WindowManager &wm) {
  auto dl = std::make_shared<raster::DisplayList>();
  wm.render_frame(*dl);

  auto snap = std::make_shared<WmFrameSnapshot>();
  snap->frame_id = ++m_FrameSeq;
  snap->display_list = std::move(dl);
  snap->cursor = wm.scene().effective_cursor();
  snap->animating = wm.is_animating();

  std::lock_guard lock(m_OutMutex);
  m_LatestFrame = std::move(snap);
}

void WindowManagerThread::thread_main() {
  raster::RasterEngine engine(m_ShmAllocator);
  WindowManager wm(engine.scene(), m_InitialWorkarea);

  while (true) {
    std::deque<std::function<void(raster::RasterEngine &, WindowManager &)>>
        cmds;
    std::deque<IncomingPacket> pkts;
    float tick_dt = 0.0f;

    {
      std::unique_lock lock(m_Mutex);
      m_Cv.wait(lock, [this]() {
        return m_StopRequested || m_HasPendingWork || !m_Commands.empty() ||
               !m_IncomingPackets.empty() || m_PendingTickDt > 0.0f;
      });
      if (m_StopRequested && !m_HasPendingWork && m_Commands.empty() &&
          m_IncomingPackets.empty()) {
        break;
      }
      cmds.swap(m_Commands);
      pkts.swap(m_IncomingPackets);
      tick_dt = std::exchange(m_PendingTickDt, 0.0f);
      m_HasPendingWork = false;
      m_Busy = true;
    }

    std::vector<raster::RoutedPacket> out_packets;
    std::vector<ShellHookEvent> shell_events;
    std::vector<raster::ObjectOpenRequest> open_requests;
    std::vector<raster::ShellItemUpdate> item_updates;
    std::vector<raster::FilePickMessage> pick_messages;

    // 1) Process incoming Giraffa IPC packets
    std::vector<std::pair<raster::SurfaceId, raster::RectF>> pre_pkt_geoms;
    if (!pkts.empty()) {
      for (const auto wid : engine.scene().z_order()) {
        if (const auto *w = engine.scene().find_window(wid);
            w && w->role == protocol::SurfaceRole::Toplevel) {
          pre_pkt_geoms.emplace_back(wid, w->geometry);
        }
      }
    }
    for (auto &[client, pkt] : pkts) {
      // Capture surface creation & title updates so WM manages grouping and tab labels
      std::optional<raster::SurfaceId> maybe_created;
      std::optional<raster::SurfaceId> maybe_retitled;
      std::optional<raster::SurfaceId> maybe_widgets;
      std::optional<raster::SurfaceId> maybe_destroyed;
      if (const auto *env = protocol::decode_client_envelope(pkt.payload)) {
        if (env->payload_type() == protocol::ClientMessage::CreateSurface) {
          if (const auto *cs = env->payload_as_CreateSurface()) {
            maybe_created = cs->surface_id();
          }
        } else if (env->payload_type() ==
                   protocol::ClientMessage::DestroySurface) {
          if (const auto *ds = env->payload_as_DestroySurface()) {
            if (client == 0 ||
                raster::client_of_surface(ds->surface_id()) == client) {
              maybe_destroyed = ds->surface_id();
            }
          }
        } else if (env->payload_type() ==
                   protocol::ClientMessage::SetSurfaceTitle) {
          if (const auto *st = env->payload_as_SetSurfaceTitle()) {
            maybe_retitled = st->surface_id();
          }
        } else if (env->payload_type() ==
                   protocol::ClientMessage::SetTitlebarWidgets) {
          if (const auto *tw = env->payload_as_SetTitlebarWidgets()) {
            maybe_widgets = tw->surface_id();
          }
        }
      }

      if (maybe_destroyed.has_value()) {
        // Unmanage before RasterEngine destroys the scene window so tab-group
        // handoff still sees the departing window's rect and maximized state.
        wm.unmanage_window(*maybe_destroyed);
      }

      const bool ok = engine.handle_client_packet_routed(
          std::move(pkt), out_packets, 0, client);
      if (ok && maybe_created.has_value()) {
        wm.manage_window(*maybe_created);
        if (const auto *nw = engine.scene().find_window(*maybe_created)) {
          pre_pkt_geoms.emplace_back(*maybe_created, nw->geometry);
          if (wm.is_window_grouped(*maybe_created) && nw->maximized) {
            shell_events.push_back(
                ShellHookEvent{ShellHookKind::TabActivated, *maybe_created});
          }
        }
      }
      if (ok && maybe_retitled.has_value()) {
        wm.refresh_group_tabs(*maybe_retitled);
      }
      if (ok && maybe_widgets.has_value()) {
        wm.report_titlebar_widgets(*maybe_widgets);
      }
    }
    for (const auto &[wid, old_g] : pre_pkt_geoms) {
      const auto *w = engine.scene().find_window(wid);
      if (w == nullptr || w->maximized || w->morphed_widget) {
        continue;
      }
      if (engine.scene().moving_window() == wid ||
          engine.scene().resizing_window() == wid) {
        continue;
      }
      const auto &ng = w->geometry;
      if (ng.x != old_g.x || ng.y != old_g.y || ng.width != old_g.width ||
          ng.height != old_g.height) {
        // Keep a grouped window locked to its tab group's existing frame size/pos
        // when a newly launched client sends its default SetWindowGeometry.
        if (wm.is_window_grouped(wid)) {
          engine.scene().set_window_geometry(wid, old_g);
          wm.sync_window_visual(wid, /*snap=*/true,
                                /*update_saved_floating=*/false);
          continue;
        }
        const auto clamped = wm.clamp_to_workarea(ng, /*full_fit=*/true);
        if (clamped.x != ng.x || clamped.y != ng.y) {
          engine.scene().set_window_geometry(wid, clamped);
        }
        wm.sync_window_visual(wid, /*snap=*/true,
                              /*update_saved_floating=*/true);
      }
    }
    for (const auto &act : engine.take_pending_chrome_actions()) {
      if (act.action == raster::WindowChromeAction::ToggleMaximize) {
        // With a top bar the session does it, merging the title into the bar.
        if (wm.beside_column()) {
          (void)wm.toggle_maximized(act.surface_id);
        }
        shell_events.push_back(
            ShellHookEvent{ShellHookKind::ToggleMaximize, act.surface_id});
      } else if (act.action == raster::WindowChromeAction::MorphToWidget) {
        shell_events.push_back(
            ShellHookEvent{ShellHookKind::MorphToWidget, act.surface_id});
      } else if (act.action == raster::WindowChromeAction::Minimize) {
        shell_events.push_back(
            ShellHookEvent{ShellHookKind::Minimize, act.surface_id});
      }
    }
    for (auto &rq : engine.take_object_open_requests()) {
      open_requests.push_back(std::move(rq));
    }
    for (auto &pm : engine.take_file_pick_messages()) {
      pick_messages.push_back(std::move(pm));
    }
    for (auto &up : engine.take_shell_item_updates()) {
      item_updates.push_back(std::move(up));
    }

    // 2) Execute custom WM commands
    for (auto &fn : cmds) {
      if (fn) {
        fn(engine, wm);
      }
    }

    // 2b) Packets queued by commands (state snapshot requests, mode changes)
    engine.drain_pending_outgoing(out_packets);

    // 3) Drain coalesced OS-agnostic input events through WindowManager
    const auto inputs = m_InputQueue.drain();
    for (const auto &ev : inputs) {
      const auto scene_evs = wm.process_input(ev);
      if (m_SceneEventHook) {
        m_SceneEventHook(ev, scene_evs);
      }
      for (const auto &se : scene_evs) {
        if (const auto *act = std::get_if<raster::SceneWindowAction>(&se)) {
          if (act->action == raster::WindowChromeAction::ToggleMaximize) {
            shell_events.push_back(
                ShellHookEvent{ShellHookKind::ToggleMaximize, act->surface_id});
          } else if (act->action == raster::WindowChromeAction::MorphToWidget) {
            shell_events.push_back(
                ShellHookEvent{ShellHookKind::MorphToWidget, act->surface_id});
          } else if (act->action == raster::WindowChromeAction::Minimize) {
            shell_events.push_back(
                ShellHookEvent{ShellHookKind::Minimize, act->surface_id});
          } else if (act->action == raster::WindowChromeAction::SelectTab) {
            shell_events.push_back(
                ShellHookEvent{ShellHookKind::TabActivated, act->surface_id});
          }
        } else if (const auto *fc = std::get_if<raster::SceneFocusChanged>(&se)) {
          if (fc->focused) {
            shell_events.push_back(
                ShellHookEvent{ShellHookKind::FocusChanged, fc->surface_id});
          }
        }
      }
      for (const auto &hk : wm.drain_shell_hooks()) {
        shell_events.push_back(hk);
      }
      engine.emit_scene_events(scene_evs, out_packets);
    }

    // 4) Step spring animations & effects
    if (tick_dt > 0.0f) {
      (void)wm.tick(tick_dt);
    }

    // 4a) Drain any WM shell hooks from packets, commands, input, or tick,
    // and push ConfigureSurface for any native window resized by the WM.
    for (const auto &hk : wm.drain_shell_hooks()) {
      shell_events.push_back(hk);
    }
    engine.sync_native_configures(out_packets);
    engine.drain_pending_outgoing(out_packets);

    // 4b) Per-iteration observers (Wayland configure sync, ...)
    if (m_IterationHook) {
      m_IterationHook(engine, wm);
    }

    // 5) Publish immutable frame snapshot, outgoing packets & typed shell hooks
    publish_frame(wm);
    if (!out_packets.empty() || !shell_events.empty() ||
        !open_requests.empty() || !item_updates.empty() || !pick_messages.empty()) {
      std::lock_guard olock(m_OutMutex);
      for (auto &rp : out_packets) {
        m_OutgoingPackets.push_back(std::move(rp));
      }
      for (const auto &sh : shell_events) {
        m_ShellEvents.push_back(sh);
      }
      for (auto &rq : open_requests) {
        m_ObjectOpenRequests.push_back(std::move(rq));
      }
      for (auto &up : item_updates) {
        m_ShellItemUpdates.push_back(std::move(up));
      }
      for (auto &pm : pick_messages) {
        m_FilePickMessages.push_back(std::move(pm));
      }
    }

    {
      std::lock_guard lock(m_Mutex);
      m_Busy = false;
      if (!m_HasPendingWork && m_Commands.empty() &&
          m_IncomingPackets.empty() && m_PendingTickDt <= 0.0f) {
        m_IdleCv.notify_all();
      }
    }
  }
}

} // namespace giraffa::wm
