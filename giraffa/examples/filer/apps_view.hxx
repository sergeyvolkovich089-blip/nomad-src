#pragma once

// Apps window of giraffa-filer (`giraffa-filer --apps`): a flat grid of app
// and widget cards with search, Recent row, category chips, Running / On
// desktop status, sorting, grid/list layout and keyboard navigation.
//
// Pure logic: state + input -> state, HTML and commands. The process owns the
// connection and executes the returned commands, so this file has no IPC.

#include <giraffa/apps/app_registry.hxx>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::filer {

enum class AppsTab : std::uint8_t { Apps, Installed };
enum class AppsSort : std::uint8_t { Recent, Name, Category };
enum class AppsLayout : std::uint8_t { Grid, List };

/// What the session knew when it opened the window (`--running=`,
/// `--on-desktop=`, `--recent=`). Updated locally after launches and pins.
struct AppsContext {
  std::vector<std::string> running;
  std::vector<std::string> on_desktop;
  std::vector<std::string> recent; // most recent first

  /// Parses one `--running=a,b` style argument; returns false if not ours.
  bool parse_arg(std::string_view arg);
  [[nodiscard]] bool is_running(std::string_view id) const;
  [[nodiscard]] bool is_on_desktop(std::string_view id) const;
};

struct AppsViewState {
  AppsTab tab = AppsTab::Apps;
  AppsSort sort = AppsSort::Recent;
  AppsLayout layout = AppsLayout::Grid;
  std::string category; // empty = all
  std::string query;
  std::size_t selected = 0; // index into visible_apps()
  std::string note;         // last action, shown in the footer
};

/// Cards per row in grid layout (matches `.app-card` width in apps CSS).
inline constexpr std::size_t kAppsGridColumns = 3;

/// Category shown for a manifest ("Widgets" fallback for widgets).
[[nodiscard]] std::string apps_category_of(const apps::AppManifest &app);

/// Apps matching tab, query and category, in the chosen sort order.
[[nodiscard]] std::vector<const apps::AppManifest *>
visible_apps(const std::vector<apps::AppManifest> &all,
             const AppsViewState &st, const AppsContext &ctx);

struct AppsRender {
  std::string html;
  /// Category list behind `cat-<i>` chip ids.
  std::vector<std::string> categories;
  /// App ids behind `app-<i>` (visible list) and `recent-<i>` ids.
  std::vector<std::string> app_ids;
  std::vector<std::string> recent_ids;
};

[[nodiscard]] AppsRender build_apps_html(const std::vector<apps::AppManifest> &all,
                                         const AppsViewState &st,
                                         const AppsContext &ctx);

/// CSS for the Apps window; appended to the filer stylesheet.
[[nodiscard]] std::string_view apps_css();

enum class AppsCommandKind : std::uint8_t {
  None,        // nothing changed
  Redraw,      // state changed, re-render
  Launch,      // open app_id
  AddWidget,   // ask the shell to add widget app_id (shell://widget/<id>)
  Pin,         // ask the shell to pin app_id to the desktop (shell://pin/<id>)
  ShowFiles,   // switch the window to the Files view
  Close,       // close the window
};

struct AppsCommand {
  AppsCommandKind kind = AppsCommandKind::None;
  std::string app_id;
  /// AddWidget: the slot picked ("rail", "desktop"); empty = widget's default.
  std::string slot;
};

/// The shell's own widgets (no manifest), listed next to installed widgets
/// so they can be placed from the same window. Ids match the shell's
/// built-in providers ("shell.filer-sync").
[[nodiscard]] std::vector<apps::AppManifest> builtin_widget_manifests();

/// The slots a widget card offers buttons for (rail / desktop, in manifest
/// order; rail+desktop when the manifest lists none).
[[nodiscard]] std::vector<std::string> placeable_slots(const apps::AppManifest &app);

/// Logical keys the Apps window reacts to (subset of input::KeyCode).
enum class AppsKey : std::uint8_t {
  Other, Up, Down, Left, Right, Enter, Escape, Backspace, Home, End
};

/// Maps the protocol's logical key (`KeyEvent.key`, USB HID usage, same values
/// as `giraffa::input::KeyCode`) to an AppsKey.
[[nodiscard]] constexpr AppsKey apps_key_from_hid(std::uint16_t usage) noexcept {
  switch (usage) {
  case 0x28: return AppsKey::Enter;
  case 0x29: return AppsKey::Escape;
  case 0x2A: return AppsKey::Backspace;
  case 0x4A: return AppsKey::Home;
  case 0x4D: return AppsKey::End;
  case 0x4F: return AppsKey::Right;
  case 0x50: return AppsKey::Left;
  case 0x51: return AppsKey::Down;
  case 0x52: return AppsKey::Up;
  default: return AppsKey::Other;
  }
}

inline constexpr std::uint32_t kAppsModAlt = 1U << 2U; // input::ModAlt

AppsCommand apps_handle_key(AppsViewState &st,
                            const std::vector<apps::AppManifest> &all,
                            const AppsContext &ctx, AppsKey key,
                            std::uint32_t modifiers);

/// Typed text goes to the search field. Control characters are ignored.
AppsCommand apps_handle_text(AppsViewState &st, std::string_view utf8);

/// Click on an element id produced by build_apps_html().
AppsCommand apps_handle_click(AppsViewState &st, const AppsRender &render,
                              const std::vector<apps::AppManifest> &all,
                              const AppsContext &ctx, std::string_view target_id,
                              std::uint32_t modifiers);

} // namespace giraffa::filer
