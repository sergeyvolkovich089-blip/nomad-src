#pragma once

#include <giraffa/input/events.hxx>
#include <giraffa/input/input_source.hxx>
#include <giraffa/raster/canvas.hxx>
#include <giraffa/raster/display_list.hxx>

#include <cstdint>
#include <span>
#include <string_view>

namespace giraffa::backend {

/// OS-agnostic Display + Input HAL implemented by host/bare-metal backends
/// (e.g. WaylandVulkanBackend for nested dev, DRM/KMS + Libinput for bare metal,
/// or HeadlessBackend for automated tests).
class IPlatformBackend {
public:
  virtual ~IPlatformBackend() = default;

  virtual bool initialize(std::uint32_t width, std::uint32_t height,
                          std::string_view title) = 0;
  virtual void shutdown() = 0;

  /// Polls OS/window events and pushes normalized InputEvents into `out_queue`.
  virtual void poll_events(input::InputQueue &out_queue) = 0;

  /// Registers a TTF/OTF font blob with the backend's 2D renderer.
  virtual bool register_font(raster::FontId font_id, std::string_view name,
                             std::span<const std::uint8_t> font_bytes) = 0;

  /// Updates the visible hardware/host cursor shape.
  virtual void set_cursor(input::CursorShape shape) = 0;

  /// The system keymap service: keys from this backend are translated by it
  /// instead of any host keymap, so layouts behave the same nested or not.
  virtual void set_keymap_service(std::shared_ptr<input::IKeymapService> /*keymap*/) {}

  /// Renders a DisplayList frame and presents it to the output surface.
  virtual bool present_display_list(const raster::DisplayList &display_list) = 0;

  [[nodiscard]] virtual std::uint32_t width() const noexcept = 0;
  [[nodiscard]] virtual std::uint32_t height() const noexcept = 0;
  [[nodiscard]] virtual float scale_factor() const noexcept = 0;
  [[nodiscard]] virtual bool should_close() const noexcept = 0;
};

} // namespace giraffa::backend
