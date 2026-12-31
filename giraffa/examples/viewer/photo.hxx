#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <foundation/result.hxx>

/// A picture and how it lies in a window: no display, no protocol.
namespace giraffa::viewer {

/// The pixels of a picture multiplied by alpha, and halves of them down to a
/// point: a small view of a large photo is drawn from the nearest one.
class Photo {
public:
  struct Level {
    std::uint32_t width = 0, height = 0;
    std::vector<std::uint8_t> rgba;
  };

  /// `rgba`: rows of 8-bit RGBA, not multiplied by alpha, width * height * 4 bytes.
  Photo(std::uint32_t width, std::uint32_t height, std::vector<std::uint8_t> rgba);

  [[nodiscard]] std::uint32_t width() const noexcept { return m_Levels.front().width; }
  [[nodiscard]] std::uint32_t height() const noexcept { return m_Levels.front().height; }
  [[nodiscard]] bool opaque() const noexcept { return m_Opaque; }
  [[nodiscard]] const std::vector<Level> &levels() const noexcept { return m_Levels; }

private:
  std::vector<Level> m_Levels;
  bool m_Opaque = true;
};

/// Any file the system's datatypes know as a picture. Error::NoMemory: it may
/// open when there is more.
[[nodiscard]] foundation::Result<std::shared_ptr<const Photo>> open_photo(const std::string &path);

/// Where the picture is, how large and which side up. Sizes and places are in
/// the pixels of the window.
class View {
public:
  /// Another picture: upright and whole.
  void show(std::uint32_t width, std::uint32_t height);
  void resize(std::uint32_t width, std::uint32_t height);

  /// Whole in the window, never larger than it is.
  void fit();
  /// By `factor`; what is under (x, y) stays there. Stops at 1:1 on its way.
  void zoom_by(double factor, double x, double y);
  void zoom_to(double zoom, double x, double y);
  /// By quarters, clockwise.
  void rotate(int quarters);
  /// Whether it could move.
  bool pan(double dx, double dy);

  [[nodiscard]] double zoom() const noexcept { return m_Zoom; }
  [[nodiscard]] bool fitted() const noexcept { return m_Fitted; }
  /// Wider than the window.
  [[nodiscard]] bool wider() const noexcept { return shown_w() > m_WindowW; }
  [[nodiscard]] std::uint32_t width() const noexcept { return m_WindowW; }
  [[nodiscard]] std::uint32_t height() const noexcept { return m_WindowH; }

  /// Fills rows of `stride` bytes with RGBA; alpha is 255 everywhere.
  void draw(const Photo &photo, std::uint8_t *out, std::size_t stride) const;
  /// The window without a picture.
  static void clear(std::uint8_t *out, std::uint32_t width, std::uint32_t height, std::size_t stride);

private:
  [[nodiscard]] double shown_w() const noexcept { return (m_Turns & 1 ? m_PictureH : m_PictureW) * m_Zoom; }
  [[nodiscard]] double shown_h() const noexcept { return (m_Turns & 1 ? m_PictureW : m_PictureH) * m_Zoom; }
  [[nodiscard]] double fitting() const noexcept;
  void settle();

  std::uint32_t m_WindowW = 1, m_WindowH = 1;
  std::uint32_t m_PictureW = 1, m_PictureH = 1;
  int m_Turns = 0; ///< 0-3
  double m_Zoom = 1, m_X = 0, m_Y = 0; ///< the corner of the shown picture
  bool m_Fitted = true;
};

/// The pictures of a folder, one of them open.
class Album {
public:
  Album() = default;
  /// `path` and those beside it, in the order of the file manager.
  [[nodiscard]] static Album around(const std::string &path);

  [[nodiscard]] bool empty() const noexcept { return m_Paths.empty(); }
  [[nodiscard]] std::size_t size() const noexcept { return m_Paths.size(); }
  [[nodiscard]] std::size_t at() const noexcept { return m_At; }
  [[nodiscard]] const std::string &path() const noexcept { return m_Paths[m_At]; }
  /// After the last comes the first.
  void move(std::ptrdiff_t by) noexcept;
  void to_end(bool last) noexcept { m_At = last && !m_Paths.empty() ? m_Paths.size() - 1 : 0; }

private:
  std::vector<std::string> m_Paths;
  std::size_t m_At = 0;
};

} // namespace giraffa::viewer
