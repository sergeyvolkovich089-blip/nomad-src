#include "installer_view.hxx"

#include <algorithm>
#include <charconv>
#include <sstream>
#include <utility>
#include <vector>

namespace giraffa::installer {

using ui::escape_html;
using Kind = Command::Kind;
using Phase = State::Phase;

namespace {

constexpr std::string_view kCss = R"(
.in-main { display: flex; flex-direction: column; padding: 26px 40px 96px 40px; gap: 18px; }
.in-title { font-size: 24px; font-weight: 700; color: var(--giraffa-fg); }
.in-sub { font-size: 15px; font-weight: 700; color: var(--giraffa-fg); }
.in-soft { font-size: var(--giraffa-text-body, 12px); line-height: 1.5; color: var(--giraffa-muted); }
.in-text { font-size: var(--giraffa-text-body, 12.5px); line-height: 1.5; color: var(--giraffa-fg); }
.in-note { padding: 9px 12px; border-radius: var(--giraffa-radius-control, 5px); background: var(--giraffa-surface-low); border: 1px solid var(--giraffa-border); font-size: var(--giraffa-text-body, 12px); line-height: 1.45; color: var(--giraffa-fg); }
.in-note.bad { background: var(--giraffa-danger-subtle); border-color: var(--giraffa-danger-bg); color: var(--giraffa-danger-text); }

.in-disk { display: flex; flex-direction: column; gap: 12px; padding: 16px 18px; border-radius: 10px; background: var(--giraffa-surface-elevated); border: 1px solid var(--giraffa-border); }
.in-head { display: flex; flex-direction: row; align-items: center; justify-content: space-between; gap: 12px; }
.in-size { font-size: 13px; color: var(--giraffa-muted); }
.in-map { display: flex; flex-direction: row; gap: 2px; height: 40px; }
.in-seg { height: 40px; min-width: 6px; box-sizing: border-box; padding: 5px 7px; overflow: hidden; border-radius: 3px; background: var(--giraffa-surface-active); color: var(--giraffa-fg); }
.in-seg.free { background: transparent; border: 1px dashed var(--giraffa-border-strong); padding: 4px 6px; color: var(--giraffa-muted); }
.in-seg.lost { background: var(--giraffa-danger-bg); color: var(--giraffa-danger-fg); }
.in-seg.taken { border: 2px solid var(--giraffa-win-primary); padding: 3px 5px; }
.in-seg.nomad { background: var(--giraffa-win-primary); color: var(--giraffa-on-win-primary); }
.in-seg-name { font-size: var(--giraffa-text-tiny, 10px); font-weight: 700; white-space: nowrap; }
.in-seg-size { font-size: var(--giraffa-text-tiny, 10px); white-space: nowrap; opacity: 0.85; }

.in-places { display: flex; flex-direction: column; border-top: 1px solid var(--giraffa-border); }
.in-place { display: flex; flex-direction: row; align-items: center; gap: 12px; padding: 9px 8px; border-bottom: 1px solid var(--giraffa-border); }
.in-place.last { border-bottom: 0; }
.in-place:hover { background: var(--giraffa-surface-hover); }
.in-place.on { background: var(--giraffa-surface-active); }
.in-words { display: flex; flex-direction: column; flex-grow: 1; gap: 2px; width: 60px; }
.in-name { font-size: 13px; font-weight: 700; color: var(--giraffa-fg); }
.in-hint { font-size: var(--giraffa-text-small, 11.5px); color: var(--giraffa-muted); }
.in-hint.lost { color: var(--giraffa-danger-text); }
.in-hint.kept { color: var(--giraffa-ok-text); }
.in-ring { width: 14px; height: 14px; box-sizing: border-box; flex-shrink: 0; border-radius: 7px; border: 2px solid var(--giraffa-muted); }
.in-ring.on { border: 5px solid var(--giraffa-win-primary); }
.in-tick { width: 16px; height: 16px; box-sizing: border-box; flex-shrink: 0; border-radius: 4px; border: 2px solid var(--giraffa-muted); }
.in-tick.on { border: 4px solid var(--giraffa-danger-bg); background: var(--giraffa-danger-fg); }

.in-group { display: flex; flex-direction: column; border-radius: var(--giraffa-radius-card, 6px); background: var(--giraffa-surface-elevated); border: 1px solid var(--giraffa-border); }
.in-group .in-place { padding: 10px 14px; }
.in-dot { width: 8px; height: 8px; border-radius: 4px; background: var(--giraffa-ok-bg); flex-shrink: 0; }
.in-dot.lost { background: var(--giraffa-danger-bg); }

.in-foot { position: fixed; left: 0; bottom: 0; width: 100%; box-sizing: border-box; display: flex; flex-direction: row; align-items: center; justify-content: space-between; padding: 14px 40px; background: var(--giraffa-surface); border-top: 1px solid var(--giraffa-border); }
.in-pill { min-width: 60px; padding: 7px 20px; border-radius: 16px; text-align: center; font-size: 12.5px; font-weight: 700; }
.in-pill.main { background: var(--giraffa-win-primary); color: var(--giraffa-on-win-primary); }
.in-pill.main:hover { opacity: 0.9; }
.in-pill.plain { background: var(--giraffa-surface-active); color: var(--giraffa-fg); }
.in-pill.plain:hover { background: var(--giraffa-surface-hover); }
.in-pill.danger { background: var(--giraffa-danger-bg); color: var(--giraffa-danger-fg); }
.in-pill.danger:hover { opacity: 0.9; }
.in-pill.off, .in-pill.off:hover { background: var(--giraffa-surface-low); color: var(--giraffa-muted); opacity: 0.6; }
.in-line { display: flex; flex-direction: row; align-items: center; gap: 12px; }
.in-path { font-family: var(--giraffa-font-mono, monospace); font-size: var(--giraffa-text-small, 11px); color: var(--giraffa-muted); }
.in-stage { display: flex; flex-direction: row; align-items: center; gap: 12px; padding: 5px 0; font-size: 13.5px; color: var(--giraffa-muted); }
.in-stage.now { font-weight: 700; color: var(--giraffa-fg); }
.in-stage.done { color: var(--giraffa-fg); }
.in-stage .in-dot { box-sizing: border-box; background: transparent; border: 2px solid var(--giraffa-muted); }
.in-stage.now .in-dot { background: var(--giraffa-win-primary); border-color: var(--giraffa-win-primary); }
.in-stage.done .in-dot { background: var(--giraffa-ok-bg); border-color: var(--giraffa-ok-bg); }
.in-mark { width: 18px; text-align: center; font-weight: 700; color: var(--giraffa-win-accent-text); }
)";

/// The volume a system in memory runs from, "mem\0" << 32: no disk of a
/// person's (abi/fs, FS_MEMORY_MEDIA_ID).
constexpr std::uint64_t kMemory = std::uint64_t{0x006D656D} << 32;

std::string size(std::uint64_t bytes) {
  char out[16];
  nm_install_size(out, sizeof out, bytes);
  return out;
}

template <std::size_t N> std::string text(const std::uint8_t (&field)[N]) {
  return {field, std::find(field, field + N, std::uint8_t{0})};
}

constexpr char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }

/// The size of a disk, and whether it is a stick or the like.
std::string disk_size(const nm_fs_disk_row &row) {
  return ((row.flags & NM_FS_DISK_BUILT_IN) != 0 ? "" : "removable, ") + size(row.bytes);
}

std::string disk_name(const nm_fs_disk_row &row) {
  auto name = text(row.name);
  return name.empty() ? "Disk" : name;
}

/// "Linux (ext) · backup": what it holds, and its name where that says more.
std::string part_name(const nm_fs_disk_row &row) {
  if (row.kind == NM_FS_DISK_FREE) return "Unused";
  std::string content = nm_install_content(&row);
  if (content[0] >= 'a' && content[0] <= 'z') content[0] = static_cast<char>(content[0] - 'a' + 'A');
  const auto name = text(row.name);
  // What partitioning programs call them all, and "Recovery" of "Windows recovery".
  constexpr std::string_view usual[] = {"Basic data partition", "EFI system partition", "Microsoft reserved partition", "Nomad boot"};
  const auto same = [](char x, char y) { return lower(x) == lower(y); };
  const auto said = std::ranges::search(content, name, same);
  const bool dull = std::ranges::any_of(usual, [&](auto word) { return std::ranges::equal(word, name, same); });
  return name.empty() || !said.empty() || dull ? content : content + " \u00b7 " + name;
}

/// The rows of the disk that go when `place` is taken.
bool inside(const nm_install_place &place, unsigned row) {
  if (row <= place.disk || row >= place.end) return false;
  return place.kind == NM_PLACE_WHOLE || (row >= place.row && row < place.row + std::max(place.count, 1u));
}

std::string pill(std::string_view id, std::string_view words, std::string_view look) {
  std::string out = "<div class=\"in-pill " + std::string(look) + "\"";
  if (look != "off") out += " id=\"" + std::string(id) + "\"";
  return out + ">" + std::string(words) + "</div>";
}

} // namespace

struct InstallerView::Drawing {
  const State &state;
  std::ostringstream h;

  [[nodiscard]] const nm_fs_disk_row &row(unsigned i) const { return state.disks.rows[i]; }
  [[nodiscard]] unsigned end_of(unsigned disk) const {
    unsigned end = disk + 1;
    while (end < state.disks.rows.size() && row(end).kind != NM_FS_DISK_WHOLE) ++end;
    return end;
  }

  void title(std::string_view words) { h << "<div class=\"in-title\">" << words << "</div>"; }
  void soft(std::string_view words) { h << "<div class=\"in-soft\">" << words << "</div>"; }
  void note(std::string_view words, bool bad = false) {
    h << "<div class=\"in-note" << (bad ? " bad" : "") << "\">" << escape_html(words) << "</div>";
  }
  void foot(std::string_view left, std::string_view right) {
    h << "</div><div class=\"in-foot\"><div>" << left << "</div><div class=\"in-line\">" << right << "</div></div>";
  }

  struct Segment {
    std::string_view look;
    std::string name;
    std::uint64_t bytes;
  };

  /// The disk as a strip. `taken`: the place marked in it; `after`: as it will be.
  void map(unsigned disk, const nm_install_place *taken, bool after) {
    std::vector<Segment> all;
    const auto end = end_of(disk);
    if (taken != nullptr && after && taken->kind == NM_PLACE_WHOLE) {
      all.push_back({"nomad", "Nomad", row(disk).bytes});
    } else {
      for (unsigned i = disk + 1; i < end; ++i) {
        const bool here = taken != nullptr && inside(*taken, i);
        if (here && after) {
          if (i == taken->row) all.push_back({"nomad", "Nomad", taken->bytes});
          continue;
        }
        const bool free = row(i).kind == NM_FS_DISK_FREE;
        all.push_back({free ? here ? "free taken" : "free" : here ? "lost" : "", part_name(row(i)), row(i).bytes});
      }
      if (end == disk + 1) all.push_back({taken != nullptr ? "lost" : "", "No partitions", row(disk).bytes});
    }
    // By size, yet every one can be seen.
    std::uint64_t sum = 0;
    for (const auto &s : all) sum += s.bytes;
    std::vector<double> width;
    double total = 0;
    for (const auto &s : all) {
      width.push_back(std::max(sum != 0 ? static_cast<double>(s.bytes) / static_cast<double>(sum) : 1.0, 0.015));
      total += width.back();
    }
    h << "<div class=\"in-map\">";
    for (std::size_t i = 0; i < all.size(); ++i) {
      const double percent = width[i] / total * 100;
      h << "<div class=\"in-seg " << all[i].look << "\" style=\"width:" << percent << "%\">";
      if (percent >= 11) {
        h << "<div class=\"in-seg-name\">" << escape_html(all[i].name) << "</div><div class=\"in-seg-size\">" << size(all[i].bytes) << "</div>";
      }
      h << "</div>";
    }
    h << "</div>";
  }

  void option(std::string_view id, bool on, bool last, std::string_view name, std::string_view hint, std::string_view look = {},
              std::string_view value = {}, std::string_view mark = "in-ring") {
    h << "<div id=\"" << id << "\" class=\"in-place" << (on && mark == "in-ring" ? " on" : "") << (last ? " last" : "") << "\"><div class=\"" << mark
      << (on ? " on" : "") << "\"></div><div class=\"in-words\"><div class=\"in-name\">"
      << escape_html(name) << "</div>";
    if (!hint.empty()) h << "<div class=\"in-hint " << look << "\">" << escape_html(hint) << "</div>";
    h << "</div>";
    if (!value.empty()) h << "<div class=\"in-size\">" << value << "</div>";
    h << "</div>";
  }

  void place(std::size_t n, bool on, bool last) {
    const auto &p = state.disks.places[n];
    const auto id = "place-" + std::to_string(state.disks.ids[n]), bytes = size(p.bytes);
    switch (p.kind) {
    case NM_PLACE_NOMAD:
      option(id, on, last, "The Nomad that is here", "Its programs, accounts and files are lost. The rest of the disk stays.", "lost", bytes);
      break;
    case NM_PLACE_FREE: option(id, on, last, "Unused space", "Nothing is lost.", "kept", bytes); break;
    case NM_PLACE_PART:
      option(id, on, last, "Instead of " + part_name(row(p.row)), "Everything in this partition is lost. The rest of the disk stays.", "lost", bytes);
      break;
    case NM_PLACE_WHOLE: option(id, on, last, "The whole disk", "Everything on this disk is lost.", "lost", bytes); break;
    }
  }

  /// What a place's disk is called, for a sentence.
  [[nodiscard]] std::string disk_of(const nm_install_place &p) const {
    return escape_html(disk_name(row(p.disk))) + " (" + disk_size(row(p.disk)) + ")";
  }
};

std::string_view InstallerView::css() { return kCss; }

std::optional<std::size_t> InstallerView::chosen(const State &state) const {
  const auto at = state.disks.index_of(m_Place);
  return m_Place != 0 && at < state.disks.places.size() ? std::optional(at) : std::nullopt;
}

std::string InstallerView::key(const State &state) const {
  const bool check = m_Check && chosen(state);
  return state.phase == Phase::Choice ? check ? "check" : "choice" : "page" + std::to_string(static_cast<int>(state.phase));
}

std::string InstallerView::html(const State &state) const {
  Drawing d{state, {}};
  auto &h = d.h;
  h << "<!DOCTYPE html><html><body><div class=\"g-app\"><div class=\"in-main\">";
  switch (state.phase) {
  case Phase::Looking:
    d.title("Install Nomad");
    d.soft("Looking at the disks\u2026");
    h << "</div>";
    break;
  case Phase::Absent:
    d.title("This system cannot install");
    d.soft("Only a system started from an installer\u2019s stick can put Nomad on a disk.");
    d.foot("", pill("close", "Close", "main"));
    break;
  case Phase::Choice:
    if (const auto place = chosen(state); m_Check && place) check(d, *place);
    else choice(d);
    break;
  case Phase::Work: {
    d.title("Installing Nomad");
    d.soft("To " + d.disk_of(state.place) + ". The computer must stay on, and the stick in it.");
    constexpr std::string_view names[] = {"Making the partitions", "The system\u2019s files", "The kernel", "The loader"};
    h << "<div>";
    for (int i = 0; i < 4; ++i) {
      const int at = static_cast<int>(state.stage);
      h << "<div class=\"in-stage" << (i < at ? " done" : i == at ? " now" : "") << "\"><div class=\"in-dot\"></div><div>" << names[i] << "</div></div>";
    }
    h << "</div>";
    if (state.stage == NM_INSTALL_PLACE || state.total == 0) {
      d.soft("This may take a while on a slow disk.");
    } else {
      const auto percent = std::min<std::uint64_t>(state.done * 100 / state.total, 100);
      h << "<div class=\"g-progress\"><div class=\"g-progress-fill\" style=\"width:" << percent << "%\"></div></div><div class=\"in-head\"><div class=\"in-path\">"
        << escape_html(state.path) << "</div><div class=\"in-size\">" << percent << "% of " << size(state.total) << "</div></div>";
    }
    d.foot("", state.stopping ? pill("", "Stopping\u2026", "off") : pill("stop", "Stop", "plain"));
    break;
  }
  case Phase::Done:
    d.title("Nomad is installed");
    d.soft("On " + d.disk_of(state.place) + ".");
    h << "<div class=\"in-group\">";
    {
      const auto step = [&](std::string_view n, std::string_view name, std::string_view hint, bool last = false) {
        h << "<div class=\"in-place" << (last ? " last" : "") << "\"><div class=\"in-mark\">" << n << "</div><div class=\"in-words\"><div class=\"in-name\">" << name
          << "</div><div class=\"in-hint\">" << hint << "</div></div></div>";
      };
      step("1", "Restart the computer", "Press Ctrl+Alt+Delete and choose \u201cRestart the computer\u201d.");
      step("2", "Leave the stick in for now", "It enters the new system in the computer\u2019s own list and starts it.");
      step("3", "Take the stick out", "When the new system asks who you are. You make its first account there.", true);
    }
    h << "</div>";
    d.soft(state.by_default ? "From then on the computer starts Nomad."
                            : "From then on the computer starts what it started before. Nomad is in the list its firmware shows when it is asked for one, often with F12.");
    d.foot("", pill("close", "Close", "main"));
    break;
  case Phase::Failed:
    d.title(state.stopped ? "The installation was stopped" : "It did not work");
    if (!state.stopped) d.note("Because " + state.why + (state.path.empty() ? "." : ": " + state.path), true);
    if (!state.touched) {
      d.soft("Nothing was written to the disks.");
    } else if (state.place.kind == NM_PLACE_WHOLE) {
      d.soft("What was on " + d.disk_of(state.place) + " is lost, and Nomad on it is unfinished. Install it again, to the same place or another.");
    } else {
      d.soft("The place chosen on " + d.disk_of(state.place) +
             " is no longer what it was, and Nomad there is unfinished. The disk\u2019s other partitions are whole. "
             "Install it again: the unfinished one is offered as a place.");
    }
    d.foot("", pill("again", "Choose a place", "main"));
    break;
  }
  h << "</div></body></html>";
  return std::move(d.h).str();
}

void InstallerView::choice(Drawing &d) const {
  auto &h = d.h;
  const auto &disks = d.state.disks;
  const auto on = chosen(d.state);
  d.title("Where should Nomad go?");
  d.soft("It needs " + size(disks.least) + ". Nothing is written until you confirm it on the next page.");
  if (m_Place != 0 && !on) d.note("The disk that was chosen is no longer what it was. Nothing was written: choose again.");
  std::string busy;
  for (unsigned i = 0; i < disks.rows.size(); ++i) {
    const auto &disk = d.row(i);
    if (disk.kind != NM_FS_DISK_WHOLE || disk.media_id == kMemory) continue;
    if ((disk.flags & NM_FS_DISK_IN_USE) != 0) {
      busy += (busy.empty() ? "" : ", ") + escape_html(disk_name(disk)) + " (" + size(disk.bytes) + ")";
      continue;
    }
    h << "<div class=\"in-disk\"><div class=\"in-head\"><div class=\"in-sub\">" << escape_html(disk_name(disk)) << "</div><div class=\"in-size\">"
      << disk_size(disk) << "</div></div>";
    std::vector<std::size_t> here;
    for (std::size_t n = 0; n < disks.places.size(); ++n) {
      if (disks.places[n].disk == i) here.push_back(n);
    }
    const bool marked = on && disks.places[*on].disk == i;
    d.map(i, marked ? &disks.places[*on] : nullptr, false);
    if (here.empty()) {
      d.soft((disk.flags & NM_FS_DISK_UNREAD) != 0      ? "It could not be read, so nothing is offered on it."
             : (disk.flags & NM_FS_DISK_READ_ONLY) != 0 ? "It cannot be written to."
                                                        : "It is too small.");
    } else {
      if ((disk.flags & NM_FS_DISK_TABLE) != 0 && (disk.flags & NM_FS_DISK_DIVIDES) == 0) {
        d.soft("Its partition table is of the old kind or damaged, so a place beside the others cannot be made.");
      }
      h << "<div class=\"in-places\">";
      for (const auto n : here) d.place(n, on == n, n == here.back());
      h << "</div>";
    }
    h << "</div>";
  }
  if (disks.places.empty()) d.note("There is no place for it yet: a disk or a partition of " + size(disks.least) + " is needed. What is plugged in now shows up here.");
  if (!busy.empty()) d.soft("Not offered, this system runs from it: " + busy + ".");
  d.foot("", pill("next", "Continue", on ? "main" : "off"));
}

void InstallerView::check(Drawing &d, std::size_t n) const {
  auto &h = d.h;
  const auto &place = d.state.disks.places[n];
  const bool harmless = place.kind == NM_PLACE_FREE;
  d.title(harmless ? "Install beside what is there" : "This will be lost");
  d.soft("On " + d.disk_of(place) + ".");

  h << "<div class=\"g-section\"><div class=\"in-soft\">Now</div>";
  d.map(place.disk, &place, false);
  h << "<div class=\"in-soft\">After</div>";
  d.map(place.disk, &place, true);
  h << "</div>";

  std::vector<unsigned> lost, kept;
  for (unsigned i = place.disk + 1; i < place.end; ++i) {
    if (d.row(i).kind == NM_FS_DISK_PART) (inside(place, i) ? lost : kept).push_back(i);
  }
  const auto list = [&](std::string_view head, const std::vector<unsigned> &rows, std::string_view look) {
    if (rows.empty()) return;
    h << "<div class=\"g-section\"><div class=\"in-sub\">" << head << "</div><div class=\"in-group\">";
    for (const auto i : rows) {
      h << "<div class=\"in-place" << (i == rows.back() ? " last" : "") << "\"><div class=\"in-dot " << look << "\"></div><div class=\"in-words\"><div class=\"in-name\">"
        << escape_html(part_name(d.row(i))) << "</div></div><div class=\"in-size\">" << size(d.row(i).bytes) << "</div></div>";
    }
    h << "</div></div>";
  };
  list("Lost for good", lost, "lost");
  if (place.kind == NM_PLACE_WHOLE && lost.empty()) d.note("No partitions are seen on this disk. Whatever it holds is lost.", true);
  list("Stays as it is", kept, "");

  h << "<div class=\"g-section\"><div class=\"in-sub\">When the computer is turned on</div><div class=\"in-group\">";
  d.option("boot-first", m_ByDefault, false, "Start Nomad", "What it starts now stays in its firmware\u2019s list.");
  d.option("boot-last", !m_ByDefault, true, "Start what it starts now", "Nomad is chosen in the firmware\u2019s list, often with F12.");
  h << "</div></div>";

  // Not where "Continue" was: a double click must not go this far.
  if (!harmless) {
    h << "<div class=\"in-group\">";
    d.option("agree", m_Agreed, true, "I do not need what is named above as lost", "It cannot be brought back.", {}, {}, "in-tick");
    h << "</div>";
  }
  h << "<div class=\"in-line\">" << pill("install", harmless ? "Install" : "Erase and install", harmless ? "main" : m_Agreed ? "danger" : "off") << "</div>";
  d.foot(pill("back", "Back", "plain"), "");
}

// ---- What the user does --------------------------------------------------------

Command InstallerView::click(const State &state, std::string_view target) {
  const Command redraw{Kind::Redraw};
  if (target == "close") return {Kind::Close};
  if (state.phase == Phase::Work) return target == "stop" && !state.stopping ? Command{Kind::Stop} : Command{};
  if (target == "again") {
    if (state.phase != Phase::Failed) return {};
    m_Place = 0;
    return {Kind::Look};
  }
  if (state.phase != Phase::Choice) return {};

  const auto place = chosen(state);
  if (!m_Check || !place) {
    if (target == "next" && place) {
      m_Check = true;
      m_Agreed = false;
      return redraw;
    }
    if (target.starts_with("place-")) {
      unsigned id = 0;
      const auto digits = target.substr(6);
      const auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), id);
      if (error != std::errc{} || end != digits.data() + digits.size() || state.disks.index_of(id) == state.disks.places.size()) return {};
      m_Place = id;
      m_Check = m_Agreed = false;
      return redraw;
    }
    return {};
  }
  if (target == "back") return m_Check = false, redraw;
  if (target == "agree") return m_Agreed = !m_Agreed, redraw;
  if (target == "boot-first" || target == "boot-last") return m_ByDefault = target == "boot-first", redraw;
  if (target == "install" && (m_Agreed || state.disks.places[*place].kind == NM_PLACE_FREE)) {
    m_Check = m_Agreed = false;
    return {Kind::Install, m_Place, m_ByDefault};
  }
  return {};
}

Command InstallerView::press(const State &state, ui::Key key) {
  const Command redraw{Kind::Redraw};
  if (state.phase != Phase::Choice) return {};
  const auto place = chosen(state);
  if (m_Check && place) return key == ui::Key::Escape ? click(state, "back") : Command{};
  // Only up to the page that says what is lost.
  if (key == ui::Key::Enter) return click(state, "next");
  const auto count = state.disks.places.size();
  if ((key != ui::Key::Up && key != ui::Key::Down) || count == 0) return {};
  const auto last = count - 1;
  const bool down = key == ui::Key::Down;
  m_Place = state.disks.ids[!place ? (down ? 0 : last) : down ? std::min(*place + 1, last) : *place - std::min<std::size_t>(*place, 1)];
  m_Check = false;
  return redraw;
}

} // namespace giraffa::installer
