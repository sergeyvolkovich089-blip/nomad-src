#pragma once

#include "playlist.hxx"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

/// The player's page and where a hand is on it: no window, no protocol.
namespace giraffa::player {

/// What the page tells besides the list.
struct Look {
  std::string cover; ///< a resource's address; empty: a note is drawn
  std::string note;  ///< in place of the album
  bool bad = false;  ///< the note is about trouble
  bool playing = false;
  double position = 0, seconds = 0;
  bool exact = true; ///< `seconds` is no estimate
  double volume = 1; ///< 0 to 1
  bool muted = false;
  bool shuffle = false;
  Repeat repeat = Repeat::None;
};

/// One alteration of the page that is shown.
struct Change {
  enum class Kind { Text, Html, Style, Class };
  Kind kind = Kind::Text;
  std::string id, name, value; ///< `name`: of the style or the class
  bool on = false;             ///< the class
};

[[nodiscard]] std::string time_text(double seconds);

/// The page holds the rows that are seen and no others, and scrolls by itself:
/// what a change costs the desktop is the same for ten tracks and a thousand.
class PlayerView {
public:
  static constexpr int kHeader = 204; ///< pixels above the list
  static constexpr int kRow = 44;
  static constexpr int kCover = 96;

  /// The window; the page has to be made again when it says so.
  bool resize(std::uint32_t width, std::uint32_t height);

  [[nodiscard]] static std::string_view css();
  /// The whole page, for another list or another window.
  [[nodiscard]] std::string html(const Playlist &list, const Look &look);
  /// What is not as in the page before.
  [[nodiscard]] std::vector<Change> changes(const Playlist &list, const Look &look);

  /// The list, by pixels; to a place from 0 to 1; or as far as it takes to see
  /// a track, `middle`: in the middle.
  void scroll_by(double pixels) { m_Top += pixels; }
  void scroll_to(double part);
  void reveal(std::size_t track, bool middle);

  enum class Bar { None, Seek, Volume, List };
  /// The bar under the pointer.
  [[nodiscard]] Bar bar_at(double x, double y) const;
  /// Where along it, 0 to 1, also beyond its ends.
  [[nodiscard]] double along(Bar bar, double x, double y) const;
  /// The track whose row has this id, or -1.
  [[nodiscard]] static std::ptrdiff_t row_of(std::string_view id);

private:
  /// All of the header as it is written.
  struct Shown {
    std::string title, artist, album, cover, play, at, all, repeat, sound, rows;
    int seek = 0, volume = 0, thumb = 0;
    bool bad = false, shuffle = false, repeats = false;
  };
  struct Strip {
    int left = 0, width = 1, top = 0;
  };
  [[nodiscard]] Strip strip(Bar bar) const;
  [[nodiscard]] int list_height() const { return m_Height - kHeader - 1; }
  /// How far the list goes up at most, and how high the thumb of its bar is.
  [[nodiscard]] double most() const;
  [[nodiscard]] int thumb() const;
  [[nodiscard]] Shown shown(const Playlist &list, const Look &look);

  int m_Width = 520, m_Height = 640;
  double m_Top = 0;
  std::size_t m_Tracks = 0;
  Shown m_Shown;
};

} // namespace giraffa::player
