#pragma once

#include <giraffa/raster/canvas.hxx>

#include <array>
#include <cstdint>
#include <optional>

namespace giraffa::raster {

struct ShellStyle;

enum class GlassTint : std::uint8_t {
  Shell, // top bar, side panel, window headers
  Sheet, // window contents and the active tab
  Pop,   // launcher, menus, tooltips
};

/// The glass of a theme with a `[glass]` section. One small blurred copy of
/// the wallpaper is made when the wallpaper or screen changes; a pane is a cut
/// of it, in place, already tinted: one layer, so that its smooth edges leave
/// no fringe. The cut is opaque, so glass shows only the
/// wallpaper and never the windows below or their text.
class Glass {
public:
  /// Called by the shell before it paints. `wallpaper` (may be null: the
  /// theme's own gradient) covers `wallpaper_rect` of a w x h screen; `key`
  /// identifies it. Turns glass off when the theme has none.
  void prepare(const ShellStyle &style, float w, float h,
               const ImageBitmap *wallpaper, ImageId key, RectF wallpaper_rect);
  void upload(ICanvas2D &canvas) const;

  [[nodiscard]] bool active() const noexcept { return m_On; }
  [[nodiscard]] RectF screen() const noexcept { return {0, 0, m_W, m_H}; }

  /// Paints a pane. `screen` is the whole screen in current coordinates.
  void pane(ICanvas2D &canvas, RectF r, Radii radii, GlassTint tint,
            std::optional<RectF> screen = std::nullopt) const;
  /// The same glass in the hollow of a rounded inner corner.
  void inverted_corner(ICanvas2D &canvas, RectF box, Corner corner, GlassTint tint) const;
  /// The theme's gradient over the whole screen, when there is no wallpaper.
  void paint_gradient(ICanvas2D &canvas) const;

  /// Tints in use: the theme's, made denser where text would not be readable.
  [[nodiscard]] Color tint(GlassTint t) const noexcept {
    return m_Tints[static_cast<std::size_t>(t)];
  }
  [[nodiscard]] const ImageBitmap &backdrop() const noexcept { return m_Blurred; }

private:
  struct Key {
    ImageId image = 0;
    std::uint64_t generation = 0;
    float w = 0, h = 0;
    RectF rect;
    std::array<Color, 10> colors{};
    bool operator==(const Key &o) const noexcept;
  };

  bool m_On = false;
  Key m_Key;
  float m_W = 0, m_H = 0;
  ImageBitmap m_Blurred;
  std::array<ImageBitmap, 3> m_Panes; // m_Blurred under each tint
  ImageBitmap m_Gradient;
  std::array<Color, 3> m_Tints{};
};

/// A glass pane while glass is on, otherwise a plain fill.
void fill_surface(ICanvas2D &canvas, const Glass &glass, RectF r, Radii radii,
                  GlassTint tint, Color solid,
                  std::optional<RectF> screen = std::nullopt);

/// WCAG contrast ratio of two opaque colours.
[[nodiscard]] float contrast_ratio(Color a, Color b) noexcept;

} // namespace giraffa::raster
