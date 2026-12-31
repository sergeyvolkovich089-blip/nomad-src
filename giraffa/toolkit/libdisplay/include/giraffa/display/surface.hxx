#pragma once

#include <giraffa/display/types.hxx>
#include <giraffa/ipc/handle.hxx>
#include <giraffa/ipc/shared_memory.hxx>
#include <giraffa/ipc/transport.hxx>

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::display {

class Connection;

/// Client-side pixel buffer backed by OS-agnostic shared memory.
struct PixelBuffer {
  BufferId id = 0;
  std::uint32_t width = 0;
  std::uint32_t height = 0;
  std::uint32_t stride = 0;
  protocol::PixelFormat format = protocol::PixelFormat::RGBA8888;
  ipc::SharedMemoryRegion memory;

  [[nodiscard]] bool valid() const noexcept { return id != 0 && memory.valid(); }
  [[nodiscard]] std::uint8_t *pixels() noexcept { return memory.data(); }
  [[nodiscard]] const std::uint8_t *pixels() const noexcept {
    return memory.data();
  }
  [[nodiscard]] std::size_t size_bytes() const noexcept { return memory.size(); }
};

/// Fluent batch builder for atomic Mode 2 DOM/CSS mutations.
class DomPatchBuilder {
public:
  DomPatchBuilder(Connection &conn, SurfaceId surface_id);

  DomPatchBuilder &set_text(std::string_view target_id, std::string_view text);
  DomPatchBuilder &set_attr(std::string_view target_id, std::string_view name,
                            std::string_view value);
  DomPatchBuilder &remove_attr(std::string_view target_id,
                               std::string_view name);
  DomPatchBuilder &toggle_class(std::string_view target_id,
                                std::string_view class_name, bool enabled);
  DomPatchBuilder &set_inline_style(std::string_view target_id,
                                    std::string_view property,
                                    std::string_view value);
  DomPatchBuilder &set_inner_html(std::string_view target_id,
                                  std::string_view html);
  DomPatchBuilder &insert_html(std::string_view target_id,
                               protocol::InsertPosition pos,
                               std::string_view html);
  DomPatchBuilder &remove_node(std::string_view target_id);
  DomPatchBuilder &append_css(std::string_view css);

  [[nodiscard]] bool empty() const noexcept { return m_Ops.empty(); }

  /// Sends all queued patch operations as a single ApplyDomPatch message.
  [[nodiscard]] ipc::TransportStatus send();

private:
  Connection *m_Connection = nullptr;
  SurfaceId m_SurfaceId = 0;
  flatbuffers::FlatBufferBuilder m_Builder;
  std::vector<flatbuffers::Offset<protocol::DomPatch>> m_Ops;
};

/// RAII handle to a hybrid surface created on a Connection.
/// Supports both Mode 1 (Pixel buffers) and Mode 2 (HTML+CSS documents/patches),
/// as well as dynamic switching via set_mode().
class Surface {
public:
  Surface() noexcept = default;
  Surface(Connection &conn, SurfaceId id, protocol::SurfaceMode mode) noexcept;
  ~Surface();

  Surface(const Surface &) = delete;
  Surface &operator=(const Surface &) = delete;
  Surface(Surface &&other) noexcept;
  Surface &operator=(Surface &&other) noexcept;

  [[nodiscard]] bool valid() const noexcept {
    return m_Connection != nullptr && m_Id != 0;
  }
  explicit operator bool() const noexcept { return valid(); }

  [[nodiscard]] SurfaceId id() const noexcept { return m_Id; }
  [[nodiscard]] protocol::SurfaceMode mode() const noexcept { return m_Mode; }

  // ---- Common lifecycle ----
  [[nodiscard]] ipc::TransportStatus set_mode(protocol::SurfaceMode mode);
  [[nodiscard]] ipc::TransportStatus
  set_decoration_mode(protocol::DecorationMode mode);
  [[nodiscard]] ipc::TransportStatus set_title(std::string_view title);
  /// Asks the user to look at this window without taking the focus (a dot in
  /// the side panel). Ignored while the window is in front.
  [[nodiscard]] ipc::TransportStatus request_attention(bool active = true);
  [[nodiscard]] ipc::TransportStatus set_geometry(protocol::Rect rect);
  [[nodiscard]] ipc::TransportStatus set_locale(const i18n::LocaleId &locale);
  [[nodiscard]] ipc::TransportStatus ack_configure(std::uint64_t serial);
  [[nodiscard]] ipc::TransportStatus commit(std::uint64_t frame_token = 0);
  void destroy() noexcept;

  // ---- Titlebar Live Widgets & Genera Presentations ----
  [[nodiscard]] ipc::TransportStatus
  set_titlebar_widgets(std::span<const objects::LiveWidget> widgets);

  [[nodiscard]] ipc::TransportStatus
  set_input_expectation(std::uint64_t expectation_id,
                        std::span<const std::string> accepted_types,
                        std::string_view prompt = {});

  [[nodiscard]] ipc::TransportStatus
  register_translation_catalog(std::string_view language_tag,
                               std::span<const std::uint8_t> catalog_bytes);

  // ---- Mode 1: Pixel buffers ----
  [[nodiscard]] std::optional<PixelBuffer>
  allocate_pixel_buffer(std::uint32_t width, std::uint32_t height,
                        protocol::PixelFormat format =
                            protocol::PixelFormat::RGBA8888);

  [[nodiscard]] ipc::TransportStatus
  attach_buffer(const PixelBuffer &buffer,
                std::span<const protocol::Rect> damage = {});

  [[nodiscard]] ipc::TransportStatus attach_shm_buffer(
      BufferId buffer_id, std::uint32_t width, std::uint32_t height,
      std::uint32_t stride, protocol::PixelFormat format,
      ipc::OsHandle handle, std::uint64_t offset = 0,
      std::span<const protocol::Rect> damage = {});
  /// Memory in several parts, one after another.
  [[nodiscard]] ipc::TransportStatus attach_shm_buffer(
      BufferId buffer_id, std::uint32_t width, std::uint32_t height,
      std::uint32_t stride, protocol::PixelFormat format,
      std::vector<ipc::OsHandle> handles, std::uint64_t offset = 0,
      std::span<const protocol::Rect> damage = {});

  [[nodiscard]] ipc::TransportStatus attach_inline_buffer(
      BufferId buffer_id, std::uint32_t width, std::uint32_t height,
      std::uint32_t stride, protocol::PixelFormat format,
      std::span<const std::uint8_t> pixels,
      std::span<const protocol::Rect> damage = {});

  // ---- Mode 2: HTML+CSS Document & DOM patches ----
  /// `view_key` names what the document shows (a folder, a page): with the same
  /// key the scroll position stays, with another one it starts at the top.
  [[nodiscard]] ipc::TransportStatus
  load_document(std::string_view html, std::string_view css = {},
                std::string_view base_uri = {},
                std::optional<protocol::Size> viewport = std::nullopt,
                std::string_view view_key = {});

  [[nodiscard]] ipc::TransportStatus
  register_resource_inline(std::string_view uri, protocol::ResourceKind kind,
                           std::span<const std::uint8_t> data);

  [[nodiscard]] ipc::TransportStatus
  register_resource_shm(std::string_view uri, protocol::ResourceKind kind,
                        ipc::OsHandle handle, std::uint64_t size,
                        std::uint64_t offset = 0);

  [[nodiscard]] ipc::TransportStatus unregister_resource(std::string_view uri);

  [[nodiscard]] DomPatchBuilder begin_patch();

private:
  Connection *m_Connection = nullptr;
  SurfaceId m_Id = 0;
  protocol::SurfaceMode m_Mode = protocol::SurfaceMode::Document;
};

} // namespace giraffa::display
