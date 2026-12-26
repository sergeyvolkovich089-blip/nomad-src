#pragma once

#include <giraffa/display/surface.hxx>
#include <giraffa/display/types.hxx>
#include <giraffa/ipc/shared_memory.hxx>
#include <giraffa/ipc/transport.hxx>
#include <giraffa/objects/action_registry.hxx>

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>

namespace giraffa::display {

/// OS-agnostic display client connection.
/// Operates solely over ITransportChannel and ISharedMemoryAllocator HALs.
class Connection {
public:
  explicit Connection(
      std::unique_ptr<ipc::ITransportChannel> channel,
      std::shared_ptr<ipc::ISharedMemoryAllocator> shm_allocator = nullptr);

  ~Connection();

  Connection(const Connection &) = delete;
  Connection &operator=(const Connection &) = delete;

  [[nodiscard]] bool is_open() const noexcept;
  void close() noexcept;

  void set_callbacks(EventCallbacks callbacks);
  [[nodiscard]] EventCallbacks &callbacks() noexcept { return m_Callbacks; }

  /// Performs Hello -> Welcome handshake with the compositor.
  [[nodiscard]] std::optional<WelcomeInfo>
  handshake(std::string_view client_name,
            std::uint32_t requested_capabilities =
                static_cast<std::uint32_t>(protocol::CapabilityFlag::PixelShm) |
                static_cast<std::uint32_t>(protocol::CapabilityFlag::PixelInline) |
                static_cast<std::uint32_t>(
                    protocol::CapabilityFlag::DocumentHtmlCss) |
                static_cast<std::uint32_t>(
                    protocol::CapabilityFlag::DocumentDomPatch) |
                static_cast<std::uint32_t>(
                    protocol::CapabilityFlag::DynamicModeSwitch) |
                static_cast<std::uint32_t>(
                    protocol::CapabilityFlag::DeclarativeI18n) |
                static_cast<std::uint32_t>(
                    protocol::CapabilityFlag::LivePresentations) |
                static_cast<std::uint32_t>(
                    protocol::CapabilityFlag::TitlebarLiveWidgets) |
                static_cast<std::uint32_t>(
                    protocol::CapabilityFlag::StatePersistence),
            std::int32_t timeout_ms = 5000);

  [[nodiscard]] std::optional<Surface>
  create_surface(const SurfaceCreateDesc &desc);

  [[nodiscard]] std::optional<Surface>
  create_pixel_surface(std::uint32_t width, std::uint32_t height,
                       std::string_view title = {},
                       protocol::SurfaceRole role =
                           protocol::SurfaceRole::Toplevel);

  [[nodiscard]] std::optional<Surface>
  create_document_surface(std::uint32_t width, std::uint32_t height,
                          std::string_view title = {},
                          protocol::SurfaceRole role =
                              protocol::SurfaceRole::Toplevel);

  [[nodiscard]] ipc::TransportStatus ping(std::uint64_t timestamp_ns);

  // ---- Global Live Presentation & Transfer operations ----
  [[nodiscard]] ipc::TransportStatus
  register_object_actions(const std::vector<objects::ObjectAction> &actions);

  [[nodiscard]] ipc::TransportStatus
  update_presentation_state(std::string_view object_uri, bool stale,
                            std::string_view new_label = {});

  [[nodiscard]] ipc::TransportStatus
  accept_transfer(TransferId transfer_id, bool accepted,
                  std::string_view negotiated_type = {},
                  std::string_view target_uri = {},
                  ipc::OsHandle target_handle = {});

  [[nodiscard]] ipc::TransportStatus
  complete_transfer(TransferId transfer_id, protocol::TransferStatus status,
                    std::string_view message = {});

  /// Replies to RequestStateSnapshot (normally sent automatically by poll_once()
  /// from the `on_state_snapshot_requested` callback result).
  [[nodiscard]] ipc::TransportStatus
  submit_state_snapshot(std::uint64_t snapshot_id, SurfaceId surface_id,
                        const StateSnapshotReply &reply);

  /// Asks the trusted session to open `target_uri` (e.g. a `.giraffa-project`
  /// or a file) via the session's trusted AppRegistry.
  [[nodiscard]] ipc::TransportStatus
  open_object(std::string_view target_uri, std::string_view mime_type = {},
              std::string_view preferred_app_id = {});

  /// Publishes or updates (same item_id) a tray chip / Quick Settings tile.
  /// Items belong to this connection and vanish when it closes; the shell
  /// accepts a few per app.
  [[nodiscard]] ipc::TransportStatus publish_shell_item(const ShellItemDesc &item);

  /// Removes one of this connection's shell items.
  [[nodiscard]] ipc::TransportStatus remove_shell_item(std::string_view item_id);

  /// Powerbox: asks the user to choose a file (or a folder). The session
  /// shows its picker; the answer arrives in `on_file_picked(request_id, uri)`
  /// with a file:// URI, or an empty one if the user cancelled.
  /// `accept`: MIME patterns such as "image/*"; empty = any file.
  [[nodiscard]] ipc::TransportStatus request_file_pick(std::uint64_t request_id,
                                                       std::string_view title,
                                                       const std::vector<std::string> &accept,
                                                       bool folder = false);
  /// For the picker only (Filer started with --pick=<token>): report the choice.
  [[nodiscard]] ipc::TransportStatus complete_file_pick(std::string_view token,
                                                        std::string_view uri);

  /// Receives and dispatches one ServerEnvelope from the compositor.
  [[nodiscard]] ipc::TransportStatus poll_once(std::int32_t timeout_ms = 0);

  /// Dispatches all currently queued server events without blocking.
  /// Returns number of events dispatched.
  std::size_t dispatch_pending();

  [[nodiscard]] BufferId next_buffer_id() noexcept {
    return m_NextBufferId.fetch_add(1, std::memory_order_relaxed);
  }

  [[nodiscard]] std::shared_ptr<ipc::ISharedMemoryAllocator>
  shm_allocator() const noexcept {
    return m_ShmAllocator;
  }

  // Low-level helper used by Surface and DomPatchBuilder.
  [[nodiscard]] ipc::TransportStatus
  send_client_envelope(flatbuffers::FlatBufferBuilder &builder,
                       protocol::ClientMessage payload_type,
                       flatbuffers::Offset<void> payload_offset,
                       std::vector<ipc::OsHandle> handles = {});

private:
  /// Moves surface id allocation into the range granted by Welcome.
  void adopt_surface_id_base(SurfaceId base) noexcept;

  void dispatch_envelope(const protocol::ServerEnvelope &env,
                         std::vector<ipc::OsHandle> &handles);

  std::unique_ptr<ipc::ITransportChannel> m_Channel;
  std::shared_ptr<ipc::ISharedMemoryAllocator> m_ShmAllocator;
  EventCallbacks m_Callbacks;

  std::atomic<std::uint64_t> m_NextSeq{1};
  std::atomic<SurfaceId> m_NextSurfaceId{1};
  std::atomic<BufferId> m_NextBufferId{1};
};

} // namespace giraffa::display
