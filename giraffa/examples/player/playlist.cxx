#include "playlist.hxx"

#include <foundation/datatypes.hxx>
#include <foundation/files.hxx>

#include <algorithm>
#include <numeric>
#include <set>

namespace giraffa::player {

namespace files = foundation::files;

namespace {

/// How far below the folder.
constexpr int kDeep = 6;

std::string stem(const std::string &path) {
  const std::string name = files::name_of(path);
  const auto dot = name.rfind('.');
  return dot == std::string::npos || dot == 0 ? name : name.substr(0, dot);
}

void collect(const std::string &folder, int deep, std::vector<Track> &out) {
  auto found = files::list(folder);
  if (!found) return;
  // The sounds of a folder before those of the folders in it.
  for (const auto &file : *found) {
    if (out.size() >= Playlist::kMost) return;
    if (!file.directory && !file.name.starts_with('.') && is_sound(file.name)) {
      const std::string path = files::join(folder, file.name);
      out.push_back({.path = path, .title = stem(path)});
    }
  }
  for (const auto &file : *found) {
    if (deep > 0 && file.directory && !file.name.starts_with('.')) collect(files::join(folder, file.name), deep - 1, out);
  }
}

} // namespace

bool is_sound(std::string_view name) {
  static const std::set<std::string, std::less<>> known = [] {
    std::set<std::string, std::less<>> all;
    for (const auto &kind : foundation::DataTypes::shared().all()) {
      if (kind.family == "audio/*") all.insert(kind.extensions.begin(), kind.extensions.end());
    }
    return all;
  }();
  return known.contains(files::extension_of(name));
}

Playlist Playlist::from(const std::string &path) {
  Playlist out;
  const auto info = files::info(path);
  if (info && info->directory) {
    collect(path, kDeep, out.m_Tracks);
    return out;
  }
  const std::string name = files::name_of(path);
  const std::string folder = path.size() > name.size() ? path.substr(0, path.size() - name.size()) : ".";
  collect(folder, 0, out.m_Tracks);
  const auto same = std::ranges::find_if(out.m_Tracks, [&](const Track &t) { return files::name_of(t.path) == name; });
  // A folder that is not shown, or a name that says nothing: it is alone.
  if (same == out.m_Tracks.end()) out.m_Tracks = {Track{.path = path, .title = stem(path)}};
  else out.m_At = static_cast<std::size_t>(same - out.m_Tracks.begin());
  return out;
}

void Playlist::pick(std::size_t i) {
  if (i >= m_Tracks.size()) return;
  m_At = i;
  // From here the order begins again: a track picked by hand is no reason to
  // leave out those before it.
  if (shuffled()) shuffle(true);
}

std::optional<std::size_t> Playlist::beside(std::ptrdiff_t by, bool around) const {
  const auto n = static_cast<std::ptrdiff_t>(m_Tracks.size());
  if (n == 0) return std::nullopt;
  std::ptrdiff_t place = static_cast<std::ptrdiff_t>(m_At);
  if (shuffled()) place = std::ranges::find(m_Order, m_At) - m_Order.begin();
  place += by;
  if (place < 0 || place >= n) {
    if (!around) return std::nullopt;
    place = (place + n) % n;
  }
  const auto i = static_cast<std::size_t>(place);
  return shuffled() ? m_Order[i] : i;
}

bool Playlist::step(std::ptrdiff_t by, bool around) {
  const std::size_t from = m_At;
  // What cannot be played is passed by, once around.
  for (std::size_t tries = 0; tries < m_Tracks.size(); ++tries) {
    const auto to = beside(by, around);
    if (!to) break;
    m_At = *to;
    if (!now().bad) return true;
  }
  m_At = from;
  return false;
}

bool Playlist::next(Repeat repeat, bool ended) {
  if (m_Tracks.empty()) return false;
  if (ended && repeat == Repeat::One && !now().bad) return true;
  return step(1, repeat != Repeat::None);
}

bool Playlist::previous(Repeat repeat) {
  return step(-1, repeat != Repeat::None);
}

void Playlist::shuffle(bool on) {
  m_Order.clear();
  if (!on || m_Tracks.empty()) return;
  m_Order.resize(m_Tracks.size());
  std::iota(m_Order.begin(), m_Order.end(), std::size_t{0});
  std::ranges::shuffle(m_Order, m_Dice);
  std::iter_swap(m_Order.begin(), std::ranges::find(m_Order, m_At));
}

} // namespace giraffa::player
