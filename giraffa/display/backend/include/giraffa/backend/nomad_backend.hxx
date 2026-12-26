#pragma once

#include <giraffa/backend/platform_backend.hxx>

#include <memory>

namespace giraffa::backend {

/// The desktop on Nomad: the whole screen of srv-display (its master door)
/// and the keyboards and mice of srv-input's seat0. srv-init gives both doors
/// to the program in its `compositor` role. The picture is drawn on the CPU.
class NomadBackend final : public IPlatformBackend {
public:
  NomadBackend();
  ~NomadBackend() override;

  NomadBackend(const NomadBackend &) = delete;
  NomadBackend &operator=(const NomadBackend &) = delete;

  /// The size is the screen's own; the arguments are not used.
  bool initialize(std::uint32_t width, std::uint32_t height, std::string_view title) override;
  void shutdown() override;
  void poll_events(input::InputQueue &out_queue) override;
  bool register_font(raster::FontId font_id, std::string_view name,
                     std::span<const std::uint8_t> font_bytes) override;
  void set_cursor(input::CursorShape shape) override;
  void set_keymap_service(std::shared_ptr<input::IKeymapService> keymap) override;
  bool present_display_list(const raster::DisplayList &display_list) override;

  [[nodiscard]] std::uint32_t width() const noexcept override;
  [[nodiscard]] std::uint32_t height() const noexcept override;
  [[nodiscard]] float scale_factor() const noexcept override { return 1.0f; }
  [[nodiscard]] bool should_close() const noexcept override { return false; }

private:
  struct Impl;
  std::unique_ptr<Impl> m_Impl;
};

} // namespace giraffa::backend
