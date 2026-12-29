#pragma once

// Giraffa Settings: the model and the HTML view, free of IPC so it can be
// unit-tested. main.cxx loads the pages, renders this view into a Document
// surface and saves what a command asks for.
//
// Pages come from two kinds of providers, both declarative:
//  - the shell's own pages (config::shell_settings_pages), saved as overrides
//    layered over session.conf, then applied live via shell://settings/reload;
//  - pages installed apps register: `[settings]` in their .giraffa-app
//    manifest or a `<app_id>.giraffa-settings` sidecar. Values are saved to
//    config::settings_store_path(state, app_id) and the app is told through
//    shell://settings/changed/<app_id>.
// Some of the shell's pages are live (live_page.hxx): they talk to a server of
// the system instead of a file.
// The sidebar groups pages by task class (config::settings_classes()).

#include "live_page.hxx"

#include <giraffa/apps/app_registry.hxx>
#include <giraffa/config/config_document.hxx>
#include <giraffa/config/settings_registry.hxx>
#include <giraffa/ui/text_field.hxx>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace giraffa::settings {

struct PageStore {
  config::SettingsPage page;
  /// Read-only layer under `doc` (the shell's pages: session.conf).
  config::ConfigDocument base;
  /// The values this app writes, saved to `path`.
  config::ConfigDocument doc;
  std::string path;
  /// `doc` as it was read from `path`; the difference is what the user changed.
  config::ConfigDocument loaded;
  /// Set: the page draws itself and `page` has only its names.
  std::shared_ptr<ILivePage> live;
};

/// Shows on `store` what its file says now (`disk`). The shell's pages share
/// one file, so each takes only the keys it declares.
void load_page(PageStore &store, const config::ConfigDocument &disk);

/// `disk` with the user's changes on top, and nothing else: the shell or another
/// window may have written the file since `store` was loaded.
[[nodiscard]] config::ConfigDocument with_changes(const PageStore &store,
                                                  config::ConfigDocument disk);

struct SettingsModel {
  /// Shell pages first, then app pages; sorted by task class in the sidebar.
  std::vector<PageStore> pages;
};

struct ViewState {
  std::size_t page = 0;
  /// Index (in the current page) of the text field being edited.
  std::optional<std::size_t> editing;
  /// Index (in the current page) of the choice field whose list is open.
  std::optional<std::size_t> open_choice;
  ui::TextField edit{{.limit = 2048}};
  std::string note;
};

enum class CommandKind : std::uint8_t { None, Redraw, Save, Pick };

struct Command {
  CommandKind kind = CommandKind::None;
  std::size_t page = 0;
  /// Pick: the field (in `page`) to fill with the system file picker's answer.
  std::size_t field = 0;
};

/// The picker's answer for field `field` of page `page` (a file:// URI;
/// empty = cancelled). Saves like an edit.
Command apply_picked(SettingsModel &model, ViewState &st, std::size_t page, std::size_t field,
                     std::string_view uri);

using Key = ui::Key;

/// A field's effective value: written value, else base layer, else default.
[[nodiscard]] std::string value_of(const PageStore &store, const config::SettingField &f);
/// Long choices (more than 4 options, or long labels) render as a drop-down
/// list instead of a segmented control.
[[nodiscard]] bool uses_dropdown(const config::SettingField &f);
/// False while the field's `show_if` condition does not hold.
[[nodiscard]] bool is_visible(const PageStore &store, const config::SettingField &f);

/// Pages in sidebar order: grouped by task class, the shell's pages first
/// within a class, then apps by title. Indices into model.pages.
[[nodiscard]] std::vector<std::size_t> sidebar_order(const SettingsModel &model);

[[nodiscard]] std::string build_settings_html(const SettingsModel &model, const ViewState &st);
[[nodiscard]] std::string_view settings_css();

Command handle_click(SettingsModel &model, ViewState &st, std::string_view target_id);
Command handle_key(SettingsModel &model, ViewState &st, Key key);
Command handle_text(SettingsModel &model, ViewState &st, std::string_view utf8);

/// What to tell the session after saving a page: the shell reloads its
/// settings; an app gets told its own page changed.
[[nodiscard]] std::string notify_uri_for(const PageStore &store);

/// Pages installed apps register. `sidecars` are (file stem, text) of
/// `.giraffa-settings` files. A page is kept only if an installed app owns
/// it (page id == app id, not "shell" / "shell.*"); a manifest's inline
/// `[settings]` wins over a sidecar for the same app.
[[nodiscard]] std::vector<config::SettingsPage>
collect_app_pages(const std::vector<apps::AppManifest> &apps,
                  const std::vector<std::pair<std::string, std::string>> &sidecars);

} // namespace giraffa::settings
