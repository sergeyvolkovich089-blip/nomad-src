#pragma once

#include <giraffa/i18n/translator.hxx>
#include <giraffa/ipc/handle.hxx>
#include <giraffa/objects/presentations.hxx>
#include <giraffa/protocol/messages_generated.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace giraffa::display {

using SurfaceId = std::uint64_t;
using BufferId = std::uint64_t;
using TransferId = std::uint64_t;

struct WelcomeInfo {
  std::uint32_t protocol_version = 0;
  std::string server_name;
  std::uint32_t capabilities = 0;
  i18n::LocaleId locale;
  /// This connection's surface id range start (0 = legacy, ids from 1).
  SurfaceId surface_id_base = 0;
};

struct ErrorInfo {
  std::uint64_t request_seq = 0;
  protocol::ProtocolErrorCode code = protocol::ProtocolErrorCode::Ok;
  std::string message;
};

struct ConfigureInfo {
  SurfaceId surface_id = 0;
  std::uint64_t serial = 0;
  std::uint32_t width = 0;
  std::uint32_t height = 0;
  float scale_factor = 1.0f;
  std::uint32_t states = 0;
};

struct FrameDoneInfo {
  SurfaceId surface_id = 0;
  std::uint64_t frame_token = 0;
  std::uint64_t timestamp_ns = 0;
};

struct BufferReleaseInfo {
  SurfaceId surface_id = 0;
  BufferId buffer_id = 0;
};

struct UiEventInfo {
  SurfaceId surface_id = 0;
  std::uint64_t timestamp_ns = 0;
  protocol::UiEventKind kind = protocol::UiEventKind::Click;
  std::string target_id;
  std::string value;
  float local_x = 0.0f;
  float local_y = 0.0f;
  std::uint32_t modifiers = 0;
};

struct PresentationPickedInfo {
  SurfaceId target_surface_id = 0;
  std::uint64_t expectation_id = 0;
  SurfaceId source_surface_id = 0;
  objects::LivePresentation object;
  std::string translated_from_type;
  ipc::OsHandle capability_handle;
};

struct PresentationDroppedInfo {
  TransferId transfer_id = 0;
  SurfaceId target_surface_id = 0;
  std::string target_element_id;
  SurfaceId source_surface_id = 0;
  objects::LivePresentation object;
  float local_x = 0.0f;
  float local_y = 0.0f;
  ipc::OsHandle capability_handle;
};

struct TransferRequestedInfo {
  TransferId transfer_id = 0;
  SurfaceId source_surface_id = 0;
  std::string object_uri;
  std::string negotiated_type;
  std::string target_uri;
  ipc::OsHandle target_handle;
};

struct TransferFinishedInfo {
  TransferId transfer_id = 0;
  protocol::TransferStatus status = protocol::TransferStatus::Ok;
  std::string message;
};

struct PresentationActionInvokedInfo {
  std::string action_id;
  objects::LivePresentation object;
  SurfaceId source_surface_id = 0;
  ipc::OsHandle capability_handle;
};

struct TitlebarWidgetActivatedInfo {
  SurfaceId surface_id = 0;
  std::string widget_id;
};

// ---- Native State Snapshot API (`.giraffa-project`) ----

struct StateSnapshotRequestInfo {
  std::uint64_t snapshot_id = 0;
  SurfaceId surface_id = 0;
  protocol::SnapshotReason reason = protocol::SnapshotReason::ProjectSave;
};

/// Returned by `on_state_snapshot_requested`. Returning std::nullopt (or having no
/// callback at all) makes libdisplay reply with SnapshotStatus::Unsupported.
struct StateSnapshotReply {
  protocol::SnapshotStatus status = protocol::SnapshotStatus::Ok;
  std::string schema_version;
  std::vector<std::uint8_t> state_bytes;
  std::string restore_command;
};

struct StateRestoreInfo {
  SurfaceId surface_id = 0;
  std::string schema_version;
  std::vector<std::uint8_t> state_bytes;
  ipc::OsHandle state_handle;
};

/// An item shown by the shell in its tray or Quick Settings on the app's
/// behalf (Connection::publish_shell_item). The shell draws it; the app gets
/// `on_shell_item_activated` when the user clicks it.
struct ShellItemDesc {
  std::string item_id;
  bool quick_settings = false; // false: tray chip
  /// Shell icon name (wifi, bluetooth, moon, sun, bell, sync, build, folder,
  /// file); anything else shows the label's first letter.
  std::string icon;
  std::string label;
  std::string value;
  bool active = false;
};

struct AppStatusInfo {
  SurfaceId surface_id = 0;
  std::vector<std::string> running;
  std::vector<std::string> on_desktop;
  std::vector<std::string> recent; // most recent first
};

struct PresentationModeChangedInfo {
  SurfaceId surface_id = 0;
  protocol::SurfacePresentationMode mode =
      protocol::SurfacePresentationMode::Window;
};

struct SurfaceCreateDesc {
  protocol::SurfaceMode mode = protocol::SurfaceMode::Document;
  protocol::SurfaceRole role = protocol::SurfaceRole::Toplevel;
  protocol::DecorationMode decoration = protocol::DecorationMode::Themed;
  std::uint32_t width = 800;
  std::uint32_t height = 600;
  SurfaceId parent_surface_id = 0;
  std::string title;
  /// Stable application id (e.g. "giraffa.filer"), used for theming and project restore.
  std::string app_id;
  /// Opt into the Native State Snapshot API for this surface.
  bool state_persistence = false;
  /// Deliver raw KeyEvent / TextInput / Pointer events to Mode 2 Document surfaces.
  bool want_raw_input = false;
  /// Receive `on_app_status_changed` (session running / on-desktop / recent apps).
  bool want_app_status = false;
};

struct EventCallbacks {
  std::function<void(const WelcomeInfo &)> on_welcome;
  std::function<void(const ErrorInfo &)> on_error;
  std::function<void(const ConfigureInfo &)> on_configure;
  std::function<void(const FrameDoneInfo &)> on_frame_done;
  std::function<void(const BufferReleaseInfo &)> on_buffer_release;
  std::function<void(SurfaceId)> on_surface_closed;
  std::function<void(const protocol::InputEvent &)> on_input_event;
  std::function<void(const UiEventInfo &)> on_ui_event;
  std::function<void(std::uint64_t timestamp_ns)> on_pong;

  // i18n & Live Presentations / Titlebar Live Widgets
  std::function<void(const i18n::LocaleId &)> on_locale_changed;
  std::function<void(PresentationPickedInfo &&)> on_presentation_picked;
  std::function<void(PresentationDroppedInfo &&)> on_presentation_dropped;
  std::function<void(TransferRequestedInfo &&)> on_transfer_requested;
  std::function<void(const TransferFinishedInfo &)> on_transfer_finished;
  std::function<void(PresentationActionInvokedInfo &&)>
      on_presentation_action_invoked;
  std::function<void(const TitlebarWidgetActivatedInfo &)>
      on_titlebar_widget_activated;

  // Native State Snapshot API & Responsive Windows
  std::function<std::optional<StateSnapshotReply>(
      const StateSnapshotRequestInfo &)>
      on_state_snapshot_requested;
  std::function<void(StateRestoreInfo &&)> on_state_restore;
  std::function<void(const PresentationModeChangedInfo &)>
      on_presentation_mode_changed;
  std::function<void(const AppStatusInfo &)> on_app_status_changed;
  /// One of this connection's shell items (publish_shell_item) was clicked.
  std::function<void(const std::string &item_id)> on_shell_item_activated;
  /// The Settings app saved this app's settings (`page_id` is the app id):
  /// re-read config::app_settings_path(page_id).
  std::function<void(const std::string &page_id)> on_settings_changed;
  /// Answer to Connection::request_file_pick: file:// URI, empty = cancelled.
  /// With the request 0 nobody was asked: the desktop opens a file in this
  /// program, whose manifest says `single_instance` and which has a window.
  std::function<void(std::uint64_t request_id, const std::string &uri)> on_file_picked;
};

[[nodiscard]] constexpr std::uint32_t
bytes_per_pixel(protocol::PixelFormat fmt) noexcept {
  switch (fmt) {
  case protocol::PixelFormat::RGBA8888:
  case protocol::PixelFormat::BGRA8888:
  case protocol::PixelFormat::RGBX8888:
  case protocol::PixelFormat::BGRX8888:
  case protocol::PixelFormat::ARGB8888:
  case protocol::PixelFormat::XRGB8888:
    return 4U;
  case protocol::PixelFormat::Unknown:
  default:
    return 0U;
  }
}

} // namespace giraffa::display
