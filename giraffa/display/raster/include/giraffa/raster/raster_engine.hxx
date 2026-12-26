#pragma once

#include <giraffa/ipc/shared_memory.hxx>
#include <giraffa/ipc/transport.hxx>
#include <giraffa/protocol/messages_generated.h>
#include <giraffa/raster/raster_worker.hxx>
#include <giraffa/raster/scene.hxx>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace giraffa::raster {

/// Server event packet annotated with the destination surface (0 = broadcast/caller).
struct RoutedPacket {
  SurfaceId destination_surface = 0;
  ipc::Packet packet;
  /// Set for direct replies to a client request that carry no surface
  /// (Welcome, ErrorEvent, Pong): deliver to this connection only, never broadcast.
  std::uint64_t destination_client = 0;
};

/// Identifies one Giraffa IPC connection. 0 = trusted in-process client
/// (tests, internal tools) that may reference any surface.
using ClientId = std::uint64_t;

inline constexpr unsigned kClientSurfaceShift = 32;

/// First id of `client`'s surface range: client N owns ids [N << 32, (N + 1) << 32).
[[nodiscard]] constexpr SurfaceId surface_id_base(ClientId client) noexcept {
  return static_cast<SurfaceId>(client) << kClientSurfaceShift;
}

/// Connection that owns `id` (0 for compositor-internal and legacy ids < 2^32).
[[nodiscard]] constexpr ClientId client_of_surface(SurfaceId id) noexcept {
  return static_cast<ClientId>(id >> kClientSurfaceShift);
}

/// A native client's reply to RequestStateSnapshot (Native State Snapshot API).
struct SubmittedStateSnapshot {
  std::uint64_t snapshot_id = 0;
  SurfaceId surface_id = 0;
  protocol::SnapshotStatus status = protocol::SnapshotStatus::Ok;
  std::string schema_version;
  std::vector<std::uint8_t> state_bytes;
  std::string restore_command;
};

/// One window of a reopened `.giraffa-project` waiting for its app to start.
struct PendingWindowRestore {
  std::string app_id;
  std::string schema_version; // empty = layout-only
  std::vector<std::uint8_t> state_bytes;
  std::optional<RectF> geometry;
  bool maximized = false;
  bool morphed_widget = false;
};

/// Client request to open an object / file / `.giraffa-project` through the
/// session's trusted AppRegistry.
struct ObjectOpenRequest {
  ClientId client = 0;
  std::string target_uri;
  std::string mime_type;
  std::string preferred_app_id;
};

/// An app's tray / Quick Settings item (PublishShellItem), or its removal.
/// `client` is the publishing connection: items are keyed by (client, item_id),
/// so one app can never replace or remove another app's item.
/// A Powerbox file-pick message from a client (RequestFilePick or
/// CompleteFilePick), stamped with its connection.
struct FilePickMessage {
  ClientId client = 0;
  bool complete = false;
  // RequestFilePick
  std::uint64_t request_id = 0;
  std::string title;
  std::vector<std::string> accept;
  bool folder = false;
  // CompleteFilePick
  std::string token;
  std::string uri;
};

struct ShellItemUpdate {
  ClientId client = 0;
  std::string item_id;
  bool quick_settings = false; // false: tray
  std::string icon;
  std::string label;
  std::string value;
  bool active = false;
  bool remove = false;
};

/// Thin Giraffa FlatBuffers protocol adapter driving a protocol-agnostic CompositorScene.
/// Wayland frontends and async RasterWorkers can attach windows directly to `scene()`,
/// sharing the exact same HTML+CSS WindowTheme, i18n locale, Z-order, and Live Objects.
class RasterEngine {
public:
  explicit RasterEngine(
      std::shared_ptr<ipc::ISharedMemoryAllocator> shm_allocator = nullptr);
  ~RasterEngine() = default;

  RasterEngine(const RasterEngine &) = delete;
  RasterEngine &operator=(const RasterEngine &) = delete;

  /// Direct access to the protocol-agnostic CompositorScene (for Wayland frontends,
  /// custom WM policies, or direct window creation).
  [[nodiscard]] CompositorScene &scene() noexcept { return m_Scene; }
  [[nodiscard]] const CompositorScene &scene() const noexcept { return m_Scene; }

  // Convenience forwarders to CompositorScene
  [[nodiscard]] FontEngine &fonts() noexcept { return m_Scene.fonts(); }
  [[nodiscard]] const FontEngine &fonts() const noexcept {
    return m_Scene.fonts();
  }
  [[nodiscard]] ResourceStore &shared_resources() noexcept {
    return m_Scene.shared_resources();
  }
  [[nodiscard]] objects::TypeRegistry &types() noexcept {
    return m_Scene.types();
  }
  [[nodiscard]] const objects::TypeRegistry &types() const noexcept {
    return m_Scene.types();
  }
  void set_window_theme(WindowTheme theme) {
    m_Scene.set_window_theme(std::move(theme));
  }
  [[nodiscard]] const WindowTheme &window_theme() const noexcept {
    return m_Scene.window_theme();
  }

  /// Updates OS-wide locale across the entire CompositorScene and returns a
  /// LocaleChanged FlatBuffers packet to broadcast to Giraffa clients.
  [[nodiscard]] ipc::Packet set_system_locale(const i18n::LocaleId &locale);
  [[nodiscard]] const i18n::LocaleId &system_locale() const noexcept {
    return m_Scene.system_locale();
  }

  /// Convenience helper registering an async RasterWorker (e.g. Desktop thread) into `scene()`.
  bool register_worker_surface(SurfaceId id, RectF geometry,
                               RasterWorker *worker,
                               protocol::SurfaceRole role =
                                   protocol::SurfaceRole::Desktop);

  /// Registers a natively drawn (non-HTML) surface such as the session shell.
  bool register_native_surface(SurfaceId id, RectF geometry,
                               std::shared_ptr<ISurfaceContent> content,
                               protocol::SurfaceRole role =
                                   protocol::SurfaceRole::Desktop);

  // ---- Giraffa FlatBuffers IPC handling ----
  bool handle_client_packet(ipc::Packet &&packet,
                            std::vector<ipc::Packet> &out_responses,
                            std::uint64_t now_ns = 0);

  /// `client` identifies the sending connection. For client != 0 every
  /// referenced surface (and transfer) must belong to that client, otherwise
  /// the request is rejected with ProtocolErrorCode::InvalidSurface.
  bool handle_client_packet_routed(ipc::Packet &&packet,
                                   std::vector<RoutedPacket> &out_routed,
                                   std::uint64_t now_ns = 0,
                                   ClientId client = 0);

  // ---- Native State Snapshot API (`.giraffa-project`) ----

  /// True if `id` is a native Giraffa surface that opted into state persistence.
  [[nodiscard]] bool supports_state_persistence(SurfaceId id) const noexcept;

  /// Queues RequestStateSnapshot for every surface in `surfaces` that supports
  /// state persistence (ephemeral Wayland/internal surfaces are skipped).
  /// Returns the surfaces actually asked; replies arrive via take_submitted_snapshots().
  std::vector<SurfaceId>
  request_state_snapshots(std::uint64_t snapshot_id,
                          const std::vector<SurfaceId> &surfaces,
                          protocol::SnapshotReason reason =
                              protocol::SnapshotReason::ProjectSave);

  /// Stops waiting for late replies to `snapshot_id` (e.g. after a timeout).
  void cancel_state_snapshot(std::uint64_t snapshot_id);

  /// Returns (and clears) all SubmitStateSnapshot replies received so far.
  [[nodiscard]] std::vector<SubmittedStateSnapshot> take_submitted_snapshots();

  /// Remembers a saved window of a reopened `.giraffa-project`. The next
  /// Toplevel surface created with the same `app_id` consumes it: its geometry
  /// is applied before the WM starts managing it and, when the surface opted
  /// into state persistence and `schema_version` is set, the saved state is
  /// sent as RestoreStateSnapshot.
  void queue_window_restore(PendingWindowRestore restore);
  void clear_pending_restores() noexcept;
  [[nodiscard]] std::size_t pending_restore_count() const noexcept;

  /// Drains deferred chrome actions emitted by project restore (e.g. maximize
  /// or morph-to-widget once the restored surface is created).
  [[nodiscard]] std::vector<SceneWindowAction> take_pending_chrome_actions();

  /// Drains OpenObject requests submitted by clients for the session host.
  [[nodiscard]] std::vector<ObjectOpenRequest> take_object_open_requests();

  /// PublishShellItem requests received since the last call.
  [[nodiscard]] std::vector<ShellItemUpdate> take_shell_item_updates();

  /// Tells connection `client` its item `item_id` was clicked. The event goes
  /// to that connection only (never broadcast). Queued like notify_app_status.
  void notify_shell_item_activated(ClientId client, std::string_view item_id);

  /// Powerbox messages received since the last call.
  [[nodiscard]] std::vector<FilePickMessage> take_file_pick_messages();
  /// Answers connection `client`'s RequestFilePick (empty uri = cancelled).
  void notify_file_picked(ClientId client, std::uint64_t request_id, std::string_view uri);

  /// Tells connection `client` that its app's settings page `page_id` was
  /// saved by the Settings app (to that connection only).
  void notify_settings_changed(ClientId client, std::string_view page_id);

  /// Responsive Windows: notifies the client that its surface was morphed.
  bool notify_presentation_mode(SurfaceId id,
                                protocol::SurfacePresentationMode mode);

  /// Sends the session's app status to a native client surface that asked for
  /// it (`want_app_status`). Returns false if the surface is gone.
  bool notify_app_status(SurfaceId id, const std::vector<std::string> &running,
                         const std::vector<std::string> &on_desktop,
                         const std::vector<std::string> &recent);

  /// Removes all semantic object actions registered by `client` (on disconnect).
  void unregister_client_actions(ClientId client);

  /// Host-side teardown of a surface (e.g. when a client disconnects without
  /// sending DestroySurface). Frees bindings, transfers, snapshots and window.
  void destroy_surface_host(SurfaceId id);

  /// Queues a ServerMessage::SurfaceClosed notification to the owning client
  /// (used when the WM or shell closes a window via hotkey or panel button).
  void notify_surface_closed(SurfaceId id);

  /// Emits ConfigureSurface for any Giraffa native surface whose content size
  /// or focus/maximized state changed since the last ConfigureSurface sent.
  void sync_native_configures(std::vector<RoutedPacket> &out_routed);

  /// Moves packets produced outside of handle_client_packet_routed()/input
  /// dispatch (snapshot requests, mode changes) into `out`.
  void drain_pending_outgoing(std::vector<RoutedPacket> &out);

  // ---- Scene queries & pointer/drag forwarding ----
  [[nodiscard]] Window *find_window(SurfaceId id) noexcept {
    return m_Scene.find_window(id);
  }
  [[nodiscard]] const Window *find_window(SurfaceId id) const noexcept {
    return m_Scene.find_window(id);
  }
  [[nodiscard]] const std::vector<SurfaceId> &z_order() const noexcept {
    return m_Scene.z_order();
  }

  void dispatch_pointer_move(float x, float y, std::uint32_t modifiers,
                             std::vector<ipc::Packet> &out_events,
                             std::uint64_t now_ns = 0);

  void dispatch_pointer_button(std::uint32_t button, bool pressed, float x,
                               float y, std::uint32_t modifiers,
                               std::vector<ipc::Packet> &out_events,
                               std::uint64_t now_ns = 0);

  void dispatch_pointer_button_routed(std::uint32_t button, bool pressed,
                                      float x, float y,
                                      std::uint32_t modifiers,
                                      std::vector<RoutedPacket> &out_events,
                                      std::uint64_t now_ns = 0);

  /// Unified OS-agnostic input entrypoint: feeds `event` into CompositorScene
  /// and serializes all resulting events (UiEvent, InputEvent, ConfigureSurface,
  /// PresentationDropped, PresentationPicked, TitlebarWidgetActivated).
  void process_input(const input::InputEvent &event,
                     std::vector<RoutedPacket> &out_events,
                     std::uint64_t now_ns = 0);

  /// Serializes protocol-neutral SceneEvents produced by WindowManager::process_input()
  /// into RoutedPackets for connected Giraffa clients.
  void emit_scene_events(const std::vector<SceneEvent> &events,
                         std::vector<RoutedPacket> &out_events,
                         std::uint64_t now_ns = 0);

  [[nodiscard]] input::CursorShape effective_cursor() const noexcept {
    return m_Scene.effective_cursor();
  }

  bool begin_drag_from_titlebar_widget(SurfaceId source_surface_id,
                                       std::string_view widget_id) {
    return m_Scene.begin_drag_from_titlebar_widget(source_surface_id,
                                                   widget_id);
  }
  bool begin_drag_at(float x, float y) { return m_Scene.begin_drag_at(x, y); }
  void update_drag(float x, float y) { m_Scene.update_drag(x, y); }
  bool drop_drag(float x, float y, std::vector<RoutedPacket> &out_events);
  void cancel_drag() noexcept { m_Scene.cancel_drag(); }

  [[nodiscard]] bool is_dragging() const noexcept {
    return m_Scene.is_dragging();
  }
  [[nodiscard]] const std::optional<CompositorHighlight> &
  current_highlight() const noexcept {
    return m_Scene.current_highlight();
  }

  void paint_surface(SurfaceId id, ICanvas2D &canvas) {
    m_Scene.paint_window(id, canvas);
  }
  void paint_all(ICanvas2D &canvas) { m_Scene.paint_all(canvas); }

private:
  /// Giraffa-protocol-only double-buffered state (kept separate from CompositorScene::Window).
  struct GiraffaSurfaceBinding {
    protocol::SurfaceMode mode = protocol::SurfaceMode::Document;
    BufferId committed_buffer_id = 0;
    bool state_persistence = false;
    bool has_last_cfg = false;
    std::uint32_t last_cfg_w = 0;
    std::uint32_t last_cfg_h = 0;
    bool last_cfg_focused = false;
    bool last_cfg_maximized = false;

    std::shared_ptr<PixelSurfaceContent> pixel_content;
    std::shared_ptr<DocumentSurfaceContent> document_content;

    // Pending state committed atomically on CommitSurface
    std::optional<protocol::SurfaceMode> pending_mode;
    std::optional<protocol::DecorationMode> pending_decoration;
    std::optional<RectF> pending_geometry;

    bool has_pending_pixels = false;
    BufferId pending_buffer_id = 0;
    std::uint32_t pending_px_w = 0;
    std::uint32_t pending_px_h = 0;
    std::uint32_t pending_px_stride = 0;
    protocol::PixelFormat pending_px_fmt = protocol::PixelFormat::Unknown;
    std::vector<std::uint8_t> pending_px_bytes;

    bool has_pending_doc = false;
    std::string pending_html;
    std::string pending_css;
    std::string pending_base_uri;
    std::string pending_view_key;
    std::optional<std::pair<std::uint32_t, std::uint32_t>> pending_viewport;
    std::vector<std::vector<std::uint8_t>> pending_patches;
  };

  struct ActiveTransfer {
    TransferId id = 0;
    SurfaceId source_surface_id = 0;
    SurfaceId target_surface_id = 0;
    std::string object_uri;
    bool accepted = false;
  };

  bool handle_client_packet_impl(ipc::Packet &&packet,
                                 std::vector<RoutedPacket> &out_routed,
                                 std::uint64_t now_ns, std::uint64_t client);

  void serialize_scene_events(const std::vector<SceneEvent> &scene_events,
                              std::vector<RoutedPacket> &out_routed,
                              std::uint64_t now_ns);

  void push_server_envelope(std::vector<RoutedPacket> &out,
                            SurfaceId destination,
                            flatbuffers::FlatBufferBuilder &builder,
                            protocol::ServerMessage type,
                            flatbuffers::Offset<void> payload,
                            std::vector<ipc::OsHandle> handles = {});

  void push_error(std::vector<RoutedPacket> &out, std::uint64_t req_seq,
                  protocol::ProtocolErrorCode code, std::string_view msg);

  flatbuffers::Offset<protocol::LocaleInfo>
  build_locale_fb(flatbuffers::FlatBufferBuilder &b,
                  const i18n::LocaleId &loc) const;

  flatbuffers::Offset<protocol::PresentationRef>
  build_presentation_fb(flatbuffers::FlatBufferBuilder &b,
                        const objects::LivePresentation &pres,
                        std::int32_t cap_handle_index = -1) const;

  std::shared_ptr<ipc::ISharedMemoryAllocator> m_ShmAllocator;
  CompositorScene m_Scene;
  std::unordered_map<SurfaceId, GiraffaSurfaceBinding> m_Bindings;
  std::unordered_map<TransferId, ActiveTransfer> m_ActiveTransfers;

  /// (snapshot_id, surface_id) pairs we are still waiting for.
  std::vector<std::pair<std::uint64_t, SurfaceId>> m_OutstandingSnapshots;
  std::vector<SubmittedStateSnapshot> m_SubmittedSnapshots;
  std::vector<PendingWindowRestore> m_PendingRestores;
  std::vector<SceneWindowAction> m_PendingChromeActions;
  std::vector<ObjectOpenRequest> m_ObjectOpenRequests;
  std::vector<ShellItemUpdate> m_ShellItemUpdates;
  std::vector<FilePickMessage> m_FilePickMessages;
  std::vector<RoutedPacket> m_PendingOut;

  std::uint64_t m_NextServerSeq = 1;
  TransferId m_NextTransferId = 1;
  SurfaceId m_DesktopSurfaceId = 0;
};

} // namespace giraffa::raster
