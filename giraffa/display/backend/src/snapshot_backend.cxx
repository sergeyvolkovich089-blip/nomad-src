#include <giraffa/backend/snapshot_backend.hxx>

#include <chrono>
#include <fstream>
#include <thread>

namespace giraffa::backend {

bool SnapshotBackend::initialize(std::uint32_t width, std::uint32_t height, std::string_view /*title*/) {
  m_Width = width;
  m_Height = height;
  m_Pixels.assign(std::size_t{width} * height, 0);
  m_Renderer.resize(static_cast<int>(width), static_cast<int>(height));
  m_Renderer.move_cursor(static_cast<float>(width) * 0.5f, static_cast<float>(height) * 0.5f);
  return width > 0 && height > 0;
}

void SnapshotBackend::shutdown() {
  if (m_Pixels.empty()) {
    return;
  }
  std::ofstream out(m_File, std::ios::binary);
  out << "P6\n" << m_Width << ' ' << m_Height << "\n255\n";
  std::string row(std::size_t{m_Width} * 3, '\0');
  for (std::uint32_t y = 0; y < m_Height; ++y) {
    for (std::uint32_t x = 0; x < m_Width; ++x) {
      const std::uint32_t p = m_Pixels[std::size_t{y} * m_Width + x];
      row[x * 3U] = static_cast<char>(p >> 16U);
      row[x * 3U + 1] = static_cast<char>(p >> 8U);
      row[x * 3U + 2] = static_cast<char>(p);
    }
    out.write(row.data(), static_cast<std::streamsize>(row.size()));
  }
  m_Pixels.clear();
}

bool SnapshotBackend::register_font(raster::FontId font_id, std::string_view /*name*/,
                                    std::span<const std::uint8_t> font_bytes) {
  return m_Renderer.register_font(font_id, font_bytes);
}

bool SnapshotBackend::present_display_list(const raster::DisplayList &display_list) {
  for (const raster::RectI &r : m_Renderer.render(&display_list)) {
    m_Renderer.copy_out(r, m_Pixels.data(), static_cast<int>(m_Width), SoftwareRenderer::PixelOrder::Bgrx);
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(8));
  return true;
}

} // namespace giraffa::backend
