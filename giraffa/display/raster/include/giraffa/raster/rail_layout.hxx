#pragma once

#include <giraffa/raster/shell_surface.hxx>

#include <algorithm>
#include <cstddef>
#include <optional>
#include <vector>

namespace giraffa::raster {

/// One line of the side panel's program list.
struct RailRow {
  std::optional<std::size_t> pin;    // index into ShellModel::launchers
  std::optional<std::size_t> window; // index into ShellModel::dock
  bool joined = false; // a tab of the same group as the row above
};

/// Pinned programs keep their place whether or not they run; their windows on
/// the active workspace take that place. Other windows follow in order. A tab
/// group stays together: all tabs in the open panel, the active one otherwise.
/// The column lists windows only: pinned programs live in the launcher.
[[nodiscard]] inline std::vector<RailRow> rail_rows(const ShellModel &m) {
  std::vector<RailRow> rows;
  std::vector<bool> claimed(m.dock.size(), false);
  auto pin_of = [&](const std::string &app_id) -> std::optional<std::size_t> {
    for (std::size_t p = 0; p < m.launchers.size(); ++p) {
      const auto &l = m.launchers[p];
      if (l.uri.empty() && !l.app_id.empty() && l.app_id == app_id) return p;
    }
    return std::nullopt;
  };
  auto add = [&](std::size_t d) {
    if (claimed[d] || !m.dock[d].on_active_board) return;
    const std::uint64_t g = m.dock[d].group;
    if (g == 0) {
      claimed[d] = true;
      rows.push_back(RailRow{pin_of(m.dock[d].app_id), d, false});
      return;
    }
    bool first = true;
    for (std::size_t k = 0; k < m.dock.size(); ++k) {
      if (m.dock[k].group != g || claimed[k]) continue;
      claimed[k] = true;
      if (m.rail_collapsed && !m.dock[k].active_tab) continue;
      rows.push_back(RailRow{pin_of(m.dock[k].app_id), k, !first});
      first = false;
    }
  };
  for (std::size_t p = 0; !m.column && p < m.launchers.size(); ++p) {
    const auto &l = m.launchers[p];
    bool any = false;
    if (l.uri.empty() && !l.app_id.empty()) {
      for (std::size_t d = 0; d < m.dock.size(); ++d) {
        if (m.dock[d].on_active_board && m.dock[d].app_id == l.app_id) {
          add(d);
          any = true;
        }
      }
    }
    if (!any) rows.push_back(RailRow{p, std::nullopt, false});
  }
  for (std::size_t d = 0; d < m.dock.size(); ++d) add(d);
  return rows;
}

/// Geometry of the side panel. The painter and the session both use it: the
/// session places live widget surfaces and resolves drops, so the two must
/// agree to the pixel. Widgets hang off the bottom edge, which keeps them
/// still while the program list above them grows and shrinks.
///
/// Two shapes. Below a top bar: workspace numbers in lines, then the list. As a
/// `column` over the whole height: the launcher button, then one name per
/// workspace, the windows of the active one right under its name.
struct RailLayout {
  static constexpr float kBoardH = 36.0f;
  static constexpr float kRowH = 34.0f;
  static constexpr float kRowStride = 38.0f;
  static constexpr float kPad = 10.0f;
  static constexpr float kWidgetHeaderH = 30.0f;
  static constexpr float kWidgetBodyH = 124.0f;
  static constexpr float kWidgetH = kWidgetHeaderH + kWidgetBodyH + 2.0f;
  static constexpr std::size_t kMinRows = 3;
  /// Width of the collapsed panel while the pointer rests on it.
  static constexpr float kPeekW = 210.0f;
  // Column
  static constexpr float kColumnTop = 8.0f;
  static constexpr float kSpaceStride = 38.0f;
  static constexpr float kColumnRowStride = 35.0f;
  static constexpr float kRowsGap = 10.0f; // below the active workspace's list
  static constexpr float kSystemH = 50.0f;
  static constexpr float kSliderH = 28.0f;
  static constexpr float kClockH = 34.0f; // under the icons when collapsed

  float x = 0.0f;      // left edge
  float top = 40.0f;   // below the top bar; also the bar thickness
  float width = 40.0f;
  float bottom = 0.0f; // screen height
  bool collapsed = true;
  std::size_t boards = 0;
  std::size_t widgets = 0;
  // Column only
  bool column = false;
  float bar = 40.0f;        // thickness of the collapsed panel
  bool keyboard = false;    // the letters of the keyboard's layout, with the switches
  std::size_t active = 0;   // workspace whose windows are listed
  std::size_t rows = 0;     // of that list
  std::uint32_t hidden = 0; // bit per workspace that is not shown

  [[nodiscard]] bool is_hidden(std::size_t board) const noexcept {
    return board < 32 && (hidden >> board & 1U) != 0;
  }
  /// Workspaces shown above `board`.
  [[nodiscard]] std::size_t slot_of(std::size_t board) const noexcept {
    std::size_t n = 0;
    for (std::size_t i = 0; i < board; ++i) n += is_hidden(i) ? 0 : 1;
    return n;
  }
  /// Side margin of buttons and rows in the column.
  [[nodiscard]] float inset() const noexcept { return collapsed ? 4.0f : 8.0f; }
  [[nodiscard]] RectF launcher_rect() const noexcept {
    return {x + inset(), kColumnTop, width - 2.0f * inset(), bar};
  }
  [[nodiscard]] float spaces_top() const noexcept {
    return kColumnTop + bar + 10.0f;
  }
  /// Rows drawn in the column; the last one says "+N" when they do not all fit.
  [[nodiscard]] std::size_t rows_shown() const noexcept {
    return std::min(rows, row_capacity());
  }
  [[nodiscard]] float rows_height() const noexcept {
    const std::size_t n = rows_shown();
    return n == 0 ? 0.0f : static_cast<float>(n) * kColumnRowStride + kRowsGap;
  }
  /// Lower edge of the workspaces and the list.
  [[nodiscard]] float spaces_bottom() const noexcept {
    return spaces_top() + static_cast<float>(slot_of(boards)) * kSpaceStride +
           rows_height();
  }

  [[nodiscard]] std::size_t boards_per_row() const noexcept {
    return collapsed ? 1
                     : std::max<std::size_t>(1, static_cast<std::size_t>(width / top));
  }
  [[nodiscard]] RectF board_rect(std::size_t i) const noexcept {
    if (column) {
      if (is_hidden(i)) return {};
      return {x,
              spaces_top() + static_cast<float>(slot_of(i)) * kSpaceStride +
                  (i > active ? rows_height() : 0.0f),
              width, kBoardH};
    }
    const std::size_t n = boards_per_row();
    return {x + static_cast<float>(i % n) * top,
            top + static_cast<float>(i / n) * kBoardH, top, kBoardH};
  }
  [[nodiscard]] float list_top() const noexcept {
    if (column) {
      return spaces_top() + static_cast<float>(slot_of(active) + 1) * kSpaceStride;
    }
    const std::size_t n = boards_per_row();
    return top + static_cast<float>((boards + n - 1) / n) * kBoardH + 8.0f;
  }
  [[nodiscard]] RectF row_rect(std::size_t i) const noexcept {
    if (column) {
      return {x + inset(), list_top() + static_cast<float>(i) * kColumnRowStride,
              width - 2.0f * inset(), kRowH};
    }
    return {x, list_top() + static_cast<float>(i) * kRowStride, width, kRowH};
  }
  /// Focus, Night Light and brightness: one line, or a column when collapsed.
  /// The column also has the panel's own switch and the clock there.
  [[nodiscard]] float system_top() const noexcept {
    if (column) {
      return bottom - (collapsed ? (keyboard ? 4.0f : 3.0f) * bar + kClockH : kSystemH + kSliderH);
    }
    return bottom - (collapsed ? 2.0f : 1.0f) * top;
  }
  [[nodiscard]] RectF widget_rect(std::size_t i) const noexcept {
    const float from_bottom = static_cast<float>(widgets - std::min(i, widgets));
    return {x + kPad, system_top() - from_bottom * (kWidgetH + kPad),
            width - 2.0f * kPad, kWidgetH};
  }
  /// Widgets show only in the expanded panel, and never squeeze the program
  /// list below kMinRows.
  [[nodiscard]] bool widget_visible(std::size_t i) const noexcept {
    const float list_end =
        column ? spaces_top() + static_cast<float>(slot_of(boards)) * kSpaceStride +
                     static_cast<float>(kMinRows) * kColumnRowStride + kRowsGap
               : list_top() + static_cast<float>(kMinRows) * kRowStride;
    return !collapsed && i < widgets && widget_rect(i).y >= list_end;
  }
  /// Lower edge of the space the list and the panel sections share.
  [[nodiscard]] float content_bottom() const noexcept {
    for (std::size_t i = 0; i < widgets; ++i) {
      if (widget_visible(i)) return widget_rect(i).y - 8.0f;
    }
    return system_top() - 8.0f;
  }
  [[nodiscard]] std::size_t row_capacity() const noexcept {
    if (column) {
      const float room = content_bottom() - spaces_top() - kRowsGap -
                         static_cast<float>(slot_of(boards)) * kSpaceStride;
      return static_cast<std::size_t>(std::max(1.0f, room / kColumnRowStride));
    }
    return static_cast<std::size_t>(
        std::max(1.0f, (content_bottom() - list_top()) / kRowStride));
  }
};

/// The panel of a `w` x `h` screen, as the model describes it.
[[nodiscard]] inline RailLayout rail_layout_of(const ShellModel &m, float w, float h,
                                               std::size_t widgets = 0) {
  RailLayout g;
  g.x = m.panel_x(w);
  g.top = m.panel_top();
  g.width = m.rail_width;
  g.bottom = h;
  g.collapsed = m.rail_collapsed;
  g.boards = m.boards.size();
  g.widgets = widgets;
  g.bar = m.top_height;
  g.column = m.column;
  g.keyboard = !m.keyboard_label.empty();
  if (m.column) {
    for (std::size_t i = 0; i < m.boards.size() && i < 32; ++i) {
      if (m.boards[i].active) g.active = i;
      if (m.boards[i].hidden) g.hidden |= 1U << i;
    }
    g.rows = rail_rows(m).size();
  }
  return g;
}

} // namespace giraffa::raster
