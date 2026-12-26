#pragma once

#include <giraffa/backend/platform_backend.hxx>

#include <cstdint>
#include <memory>
#include <string_view>

namespace giraffa::backend {

/// Nested Wayland + Vulkan (nanovg::vk) host backend implementing IPlatformBackend.
/// Connects as a client to an existing Wayland session (GNOME/KDE/Hyprland/Sway/Weston),
/// presents GiraffaDesktop DisplayLists via Vulkan + NanoVGCanvas, and feeds
/// normalized OS-agnostic InputEvents from wl_pointer / wl_keyboard (+ xkbcommon).
class WaylandVulkanBackend final : public IPlatformBackend {
public:
  WaylandVulkanBackend();
  ~WaylandVulkanBackend() override;

  WaylandVulkanBackend(const WaylandVulkanBackend &) = delete;
  WaylandVulkanBackend &operator=(const WaylandVulkanBackend &) = delete;

  bool initialize(std::uint32_t width, std::uint32_t height,
                  std::string_view title) override;
  void shutdown() override;

  void poll_events(input::InputQueue &out_queue) override;

  bool register_font(raster::FontId font_id, std::string_view name,
                     std::span<const std::uint8_t> font_bytes) override;

  void set_cursor(input::CursorShape shape) override;

  void set_keymap_service(std::shared_ptr<input::IKeymapService> keymap) override;

  bool present_display_list(const raster::DisplayList &display_list) override;

  [[nodiscard]] std::uint32_t width() const noexcept override;
  [[nodiscard]] std::uint32_t height() const noexcept override;
  [[nodiscard]] float scale_factor() const noexcept override;
  [[nodiscard]] bool should_close() const noexcept override;

private:
  struct Impl;
  std::unique_ptr<Impl> m_Impl;
};

} // namespace giraffa::backend
