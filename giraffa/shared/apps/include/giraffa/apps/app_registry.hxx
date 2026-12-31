#pragma once

#include <giraffa/config/settings_registry.hxx>
#include <giraffa/vfs/vfs_backend.hxx>

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::apps {

/// Declarative application manifest (`<app_id>.giraffa-app`):
///
///   [app]
///   id = "giraffa-filer"
///   name = "Filer"
///   icon = "folder"
///   exec = ["/usr/lib/giraffa/giraffa_filer"]
///   accepts = ["giraffa/fs.dir"]
///   state_persistence = true
///   single_instance = false
///
/// Manifests are trusted only because of WHERE they live (the system apps
/// directory). `exec` is the only command the session ever runs for an app_id;
/// commands found in documents such as `.giraffa-project` are never executed.
struct AppManifest {
  std::string id;
  std::string name;
  std::string icon;
  /// Application class/category (e.g. "Development", "Office", "System", "Widgets").
  std::string category = "Utilities";
  /// argv; exec[0] is a path or a program name looked up in PATH. No shell.
  std::vector<std::string> exec;
  /// Giraffa/MIME types the app can open (file associations, Powerbox targets).
  std::vector<std::string> accepts;
  bool state_persistence = false;
  /// Relaunching a project starts at most one process for this app.
  bool single_instance = false;
  /// The session opens the app when it begins. Only for the system's own apps
  /// (AppRegistry::autostart): a package cannot ask for it.
  bool autostart = false;
  /// True when `[app] role = "widget"` (desktop/rail widget rather than app).
  bool is_widget = false;
  /// Widgets only: shell slots the widget may be placed in (`[widget] slots`),
  /// e.g. "rail", "desktop", "tray", "quick-settings". Defaults to rail+desktop.
  std::vector<std::string> slots;
  /// Widgets only: preferred size, "small" | "medium" | "large" (`[widget] size`).
  std::string size;
  /// Settings page the app registers (`[settings]` + `[settings.field.<id>]`
  /// in the manifest), shown by the Settings app under its task class.
  /// The page id is always the app id, so an app can only describe its own
  /// settings.
  std::optional<config::SettingsPage> settings;
  /// File the manifest was loaded from (diagnostics).
  std::string source_path;

  /// Returns std::nullopt when `[app] id` is missing, or `exec` is missing and
  /// no `default_exec` is given (GiraffaOS: the manifest is a fork of the
  /// executable itself, so exec defaults to that file).
  [[nodiscard]] static std::optional<AppManifest>
  parse(std::string_view text, std::string_view default_exec = {});
};

class IAppResources;

/// Installed applications, loaded from one or more trusted manifest directories.
class AppRegistry {
public:
  /// Loads every `*.giraffa-app` in `dir`. Later manifests do not replace an
  /// already registered id. Returns the number of manifests added.
  std::size_t load_dir(const vfs::IVfsBackend &vfs, std::string_view dir);

  /// Adds every manifest a platform provider discovers (see IAppResources).
  /// Returns the number added.
  std::size_t load_from(const IAppResources &resources);

  /// Adds `m` unless its id is already registered.
  bool add(AppManifest m);

  [[nodiscard]] const AppManifest *find(std::string_view app_id) const noexcept;

  /// Apps whose `accepts` contains `type` (exact match), in registration order.
  [[nodiscard]] std::vector<const AppManifest *>
  apps_for_type(std::string_view type) const;

  [[nodiscard]] const std::vector<AppManifest> &all() const noexcept {
    return m_Apps;
  }

  /// The apps that open with the session: those of `dir` (the system's own
  /// directory of manifests) that say `autostart = true`.
  [[nodiscard]] std::vector<const AppManifest *> autostart(std::string_view dir) const;

  /// All registered manifests with `is_widget == true`, in registration order.
  [[nodiscard]] std::vector<const AppManifest *> widgets() const;

private:
  std::vector<AppManifest> m_Apps;
};

} // namespace giraffa::apps
