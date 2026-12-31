#pragma once

#include <foundation/sound.hxx>

#include <cstdint>
#include <optional>
#include <random>
#include <string>
#include <vector>

/// What the player plays, and in which order: no window, no sound.
namespace giraffa::player {

struct Track {
  std::string path;
  std::string title; ///< of its tags, else the file's name
  std::string artist, album;
  double seconds = 0; ///< 0: not known yet
  bool known = false; ///< its file has been looked into
  bool bad = false;   ///< and is no sound, or could not be played
};

enum class Repeat { None, All, One };

/// Files of these names are sounds for the system.
[[nodiscard]] bool is_sound(std::string_view name);

class Playlist {
public:
  static constexpr std::size_t kMost = 2000;

  /// A sound file with those beside it, or a folder with all in it and below.
  /// Empty: there is none.
  [[nodiscard]] static Playlist from(const std::string &path);

  [[nodiscard]] const std::vector<Track> &tracks() const noexcept { return m_Tracks; }
  [[nodiscard]] bool empty() const noexcept { return m_Tracks.empty(); }
  [[nodiscard]] std::size_t at() const noexcept { return m_At; }
  [[nodiscard]] const Track &now() const { return m_Tracks[m_At]; }
  [[nodiscard]] Track &track(std::size_t i) { return m_Tracks[i]; }

  void pick(std::size_t i);
  /// The next one: after a sound has ended (`ended`), or because a hand asked.
  /// False: the list is over, and stays where it is.
  bool next(Repeat repeat, bool ended);
  bool previous(Repeat repeat);

  /// The list in a random order, the present track first; or again as it is.
  void shuffle(bool on);
  [[nodiscard]] bool shuffled() const noexcept { return !m_Order.empty(); }

private:
  bool step(std::ptrdiff_t by, bool around);
  [[nodiscard]] std::optional<std::size_t> beside(std::ptrdiff_t by, bool around) const;

  std::vector<Track> m_Tracks;
  std::size_t m_At = 0;
  std::vector<std::size_t> m_Order; ///< empty: as they are
  std::minstd_rand m_Dice{std::random_device{}()};
};

} // namespace giraffa::player
