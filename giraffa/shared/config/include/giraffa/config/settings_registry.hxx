#pragma once

#include <giraffa/config/config_document.hxx>
#include <giraffa/config/theme_engine.hxx>

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::config {

/// Supported declarative setting field types.
enum class SettingFieldKind : std::uint8_t {
  Bool,
  Choice,
  Int,
  String,
  Color, ///< one of `choices` or any other "#RRGGBB"; "": nothing chosen
  List,  ///< some of `choices` in the user's order, with commas; one at least
};

/// Single configurable option declared on a `SettingsPage`.
struct SettingField {
  std::string id;
  std::string section;
  std::string key;
  std::string label;
  std::string description;
  std::string default_value;
  SettingFieldKind kind = SettingFieldKind::String;
  std::vector<std::string> choices;
  std::int64_t min_val = 0;
  std::int64_t max_val = 100;
  std::int64_t step = 1;
  /// The change takes effect after the session restarts (schema: `restart = true`).
  bool restart_required = false;
  /// Shown only while another field of the page (same section) has a value
  /// (schema: `show_if = "mode=carousel"`). Empty: always shown.
  std::string show_if_key;
  std::string show_if_value;
  /// Display names for `choices`, same order (schema: `labels = [...]`).
  std::vector<std::string> choice_labels;
  /// What the choices look like, same order: "#RRGGBB" of a desk, a window, its
  /// ink and its accent. Shown as cards.
  std::vector<std::array<std::string, 4>> choice_pictures;
  /// String fields: offer the system file picker (Powerbox). "folder" picks
  /// a folder; otherwise comma-separated MIME patterns of acceptable files
  /// ("image/*"), or "*" for any file (schema: `pick = "image/*"`).
  std::string picker;
};

/// A page of settings exposed by the desktop shell or an installed application.
struct SettingsPage {
  std::string id;
  std::string title;
  std::string category = "Applications";
  std::string description;
  /// Target ConfigDocument file path where values are read and persisted.
  /// If empty, callers typically default to `.giraffa_state/settings/<id>.conf`.
  std::string config_path;
  /// Optional URI sent via `Connection::open_object` after saving (e.g. "settings://reload").
  std::string reload_uri;
  std::vector<SettingField> fields;
  /// App whose manifest / sidecar declared the page; empty for the shell's own
  /// pages. The Settings app notifies this app after saving.
  std::string owner_app_id;
};

// ---- Task classes -----------------------------------------------------------

/// The classes of tasks the Settings app groups pages by, in sidebar order.
inline constexpr std::string_view kSettingsClassAppearance = "Appearance";
inline constexpr std::string_view kSettingsClassWindows = "Windows & Workspaces";
inline constexpr std::string_view kSettingsClassInput = "Keyboard & Input";
inline constexpr std::string_view kSettingsClassApps = "Applications";
inline constexpr std::string_view kSettingsClassSystem = "System";
[[nodiscard]] const std::vector<std::string_view> &settings_classes();

/// Maps a schema's free-form `category` onto one of the task classes
/// (case-insensitive: "theme" -> Appearance, "keyboard" -> Keyboard & Input,
/// ...). Unknown categories land in Applications.
[[nodiscard]] std::string_view settings_class_of(std::string_view category) noexcept;

// ---- Safety for schemas written by installed apps ---------------------------

/// Page ids: 1..64 of [a-z0-9._-], not starting with '.', no "..".
[[nodiscard]] bool is_valid_settings_id(std::string_view id) noexcept;
/// Field sections / keys: 1..64 of [A-Za-z0-9_.-].
[[nodiscard]] bool is_valid_settings_key(std::string_view key) noexcept;

/// Where an app page's values live: `<state_dir>/settings/<page_id>.conf`.
/// Empty for invalid ids and for the shell's reserved "shell" / "shell.*".
/// A schema's own `config_path` is never used for writing, so an installed
/// app cannot make Settings overwrite arbitrary files.
[[nodiscard]] std::string settings_store_path(std::string_view state_dir,
                                              std::string_view page_id);
/// The shell's overrides, layered over session.conf at load
/// (`<state_dir>/settings/shell.conf`; session.conf itself is never rewritten).
[[nodiscard]] std::string shell_overrides_path(std::string_view state_dir);

/// For apps: their own settings file, from the session's state dir
/// (`GIRAFFA_STATE_DIR`, set for launched apps; fallback `.giraffa_state`).
[[nodiscard]] std::string app_settings_path(std::string_view app_id);

// ---- Values -------------------------------------------------------------------

/// The stored value of `f` in `doc`, or its default.
[[nodiscard]] std::string field_value(const ConfigDocument &doc, const SettingField &f);
/// Stores `value` for `f` after validating it for the field's kind (bool,
/// choice from the list, a colour, int clamped to [min, max], single-line string of at
/// most 2048 bytes). Returns false and leaves `doc` unchanged if invalid.
bool set_field_value(ConfigDocument &doc, const SettingField &f, std::string_view value);

/// A `List` value taken apart; what is empty or there twice is left out.
[[nodiscard]] std::vector<std::string> list_items(std::string_view value);

/// What the shell's pages offer to choose from.
struct ShellChoices {
  std::vector<ThemeInfo> themes;
  std::vector<std::pair<std::string, std::string>> layouts; // id, name
};

/// The shell's own pages (theme, windows, keyboard, session), one or more per
/// task class; fields map onto session.conf sections / keys.
[[nodiscard]] std::vector<SettingsPage> shell_settings_pages(const ShellChoices &choices);

/// Pluggable settings provider seam (mirrors `IVfsBackend`, `IActionRegistry`).
/// Implementations may supply built-in desktop pages, scan `.giraffa-settings`
/// manifests via VFS, or query dynamic OS/application plugins.
class ISettingsProvider {
public:
  virtual ~ISettingsProvider() = default;

  [[nodiscard]] virtual std::string_view provider_name() const noexcept = 0;
  [[nodiscard]] virtual std::vector<SettingsPage> load_pages() const = 0;
};

/// Parses a declarative settings schema from a `ConfigDocument`: either a
/// `.giraffa-settings` sidecar (`[page]` + `[field.<id>]`) or an app manifest
/// (`.giraffa-app`) with the same keys under `[settings]` +
/// `[settings.field.<id>]`. Invalid page ids are rejected; fields with
/// invalid sections / keys are dropped.
///
/// Format:
///   [page]
///   id = "giraffa-filer"
///   title = "Filer"
///   category = "Applications"
///   description = "File manager defaults"
///   config_path = ".giraffa_state/settings/giraffa-filer.conf"
///   reload_uri = "settings://reload/giraffa-filer"
///
///   [field.view_mode]
///   section = "view"
///   key = "default_mode"
///   label = "Default View"
///   description = "Initial layout when opening a folder"
///   type = "choice"           # bool | choice | int | string
///   choices = ["icons", "list"]
///   default = "icons"
[[nodiscard]] bool parse_settings_schema(const ConfigDocument &doc,
                                         std::string_view default_id,
                                         std::string_view default_config_path,
                                         SettingsPage &out);

/// Convenience wrapper parsing raw `.giraffa-settings` text.
[[nodiscard]] bool parse_settings_schema_text(
    std::string_view text, std::string_view default_id,
    std::string_view default_config_path, SettingsPage &out);

/// Aggregates static and pluggable `ISettingsProvider` pages in registration
/// order, deduplicating by `page.id` (first registered wins).
class SettingsRegistry {
public:
  void add_provider(std::unique_ptr<ISettingsProvider> provider);
  void add_page(SettingsPage page);
  void clear() noexcept;

  [[nodiscard]] std::vector<SettingsPage> all_pages() const;
  [[nodiscard]] std::optional<SettingsPage>
  find_page(std::string_view id) const;

private:
  std::vector<SettingsPage> m_StaticPages;
  std::vector<std::unique_ptr<ISettingsProvider>> m_Providers;
};

} // namespace giraffa::config
