#pragma once

#include <giraffa/input/events.hxx>
#include <giraffa/raster/display_list.hxx>
#include <giraffa/raster/frame_damage.hxx>
#include <giraffa/raster/software_canvas.hxx>

#include <array>
#include <cstdint>
#include <map>
#include <span>
#include <vector>

namespace giraffa::backend {

/// Draws display lists on the CPU for backends without a GPU. The picture
/// stays in memory between frames, so a frame costs what it changes.
class SoftwareRenderer {
public:
  enum class PixelOrder : std::uint8_t {
    Bgrx, ///< bytes B, G, R, x (words 0xXXRRGGBB)
    Rgbx, ///< bytes R, G, B, x (words 0xXXBBGGRR)
  };

  bool register_font(raster::FontId font_id, std::span<const std::uint8_t> font_bytes);
  /// A screen of another size; the next frame is drawn whole.
  void resize(int width, int height);
  void set_cursor(input::CursorShape shape);
  void move_cursor(float x, float y);
  /// Everything must reach the screen again (it lost the picture).
  void invalidate_output() noexcept { m_OutputLost = true; }

  /// Brings the picture up to date and answers which rectangles of the screen
  /// now differ, the pointer's among them. Without a list only the pointer moves.
  [[nodiscard]] std::vector<raster::RectI> render(const raster::DisplayList *list);

  /// Writes a rectangle of the finished picture (colour correction, pointer)
  /// to a screen buffer, `pitch` pixels a row; `screen` is its first pixel.
  void copy_out(raster::RectI rect, std::uint32_t *screen, int pitch, PixelOrder order);

  [[nodiscard]] int width() const noexcept { return m_Width; }
  [[nodiscard]] int height() const noexcept { return m_Height; }

private:
  struct Pointer {
    int width = 0;
    int height = 0;
    int hot_x = 0;
    int hot_y = 0;
    std::vector<std::uint32_t> pixels; // colours multiplied by alpha
  };
  const Pointer &pointer_picture();
  [[nodiscard]] raster::RectI pointer_rect();
  void set_post_process(const raster::PostProcessParams &params);
  void correct(std::uint32_t *row, int x0, int y, int count) const;
  void correct_exactly(std::uint32_t *row, int x0, int y, int count) const;

  raster::SoftwareCanvas m_Canvas;
  raster::FrameDamage m_Damage;
  std::vector<std::uint32_t> m_Scene;
  std::vector<std::uint32_t> m_Row;
  int m_Width = 0;
  int m_Height = 0;

  std::map<input::CursorShape, Pointer> m_Pointers;
  input::CursorShape m_Shape = input::CursorShape::Default;
  float m_PointerX = 0.0f;
  float m_PointerY = 0.0f;
  raster::RectI m_PointerShown;
  input::CursorShape m_ShapeShown = input::CursorShape::Default;
  bool m_OutputLost = true;

  raster::PostProcessParams m_Post;
  std::array<float, 256> m_ToLinear{};
  std::array<std::uint8_t, 4096> m_FromLinear{};
  bool m_ByChannel = false; ///< the tables below hold the whole correction
  std::array<std::uint32_t, 256> m_Red{};
  std::array<std::uint32_t, 256> m_Green{};
  std::array<std::uint32_t, 256> m_Blue{};
};

} // namespace giraffa::backend
