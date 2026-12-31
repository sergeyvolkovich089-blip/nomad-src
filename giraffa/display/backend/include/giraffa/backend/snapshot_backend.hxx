#pragma once

#include <giraffa/backend/platform_backend.hxx>
#include <giraffa/backend/software_renderer.hxx>

#include <string>

namespace giraffa::backend {

/// A screen that exists only in memory: the CPU renderer without a display.
/// shutdown() writes the last frame to a PPM file.
class SnapshotBackend final : public IPlatformBackend {
public:
  explicit SnapshotBackend(std::string file) : m_File(std::move(file)) {}

  bool initialize(std::uint32_t width, std::uint32_t height, std::string_view title) override;
  void shutdown() override;
  void poll_events(input::InputQueue &) override {}
  bool register_font(raster::FontId font_id, std::string_view name,
                     std::span<const std::uint8_t> font_bytes) override;
  void set_cursor(input::CursorShape shape) override { m_Renderer.set_cursor(shape); }
  bool present_display_list(const raster::DisplayList &display_list) override;

  [[nodiscard]] std::uint32_t width() const noexcept override { return m_Width; }
  [[nodiscard]] std::uint32_t height() const noexcept override { return m_Height; }
  [[nodiscard]] float scale_factor() const noexcept override { return 1.0f; }
  [[nodiscard]] bool should_close() const noexcept override { return false; }

private:
  std::string m_File;
  SoftwareRenderer m_Renderer;
  std::vector<std::uint32_t> m_Pixels;
  std::uint32_t m_Width = 0;
  std::uint32_t m_Height = 0;
};

} // namespace giraffa::backend
