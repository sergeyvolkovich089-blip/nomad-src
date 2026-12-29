#pragma once

#include <giraffa/apps/app_registry.hxx>

#include <memory>
#include <giraffa/vfs/vfs_backend.hxx>

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace giraffa::apps {

/// Canonical icon states, shared by every platform (dock, ┐-panel, drag ghost,
/// drop-target highlight). Missing states fall back to Idle.
enum class IconState : std::uint8_t {
  Idle = 0,
  Active,    // app running / window focused
  OnDrag,    // ghost while dragging the app's live object
  DropHover, // compatible drop target under the pointer
  Disabled,
};

/// "idle", "active", "on_drag", "drop_hover", "disabled".
[[nodiscard]] std::string_view icon_state_name(IconState s) noexcept;
[[nodiscard]] std::optional<IconState>
icon_state_from_name(std::string_view name) noexcept;

/// Raw icon bytes; the format is detected from the content by the consumer.
struct IconData {
  std::vector<std::uint8_t> bytes;
  /// Where it came from (diagnostics), e.g. "/a/b.exec::active.ico".
  std::string source;
};

/// Where installed apps, their manifests and resources live on this platform.
class IAppResources {
public:
  virtual ~IAppResources() = default;

  /// All installed app manifests, in trust order (first manifest per id wins
  /// in AppRegistry, so trusted locations must come first).
  [[nodiscard]] virtual std::vector<AppManifest> discover() const = 0;

  /// Icon for `state` (falls back to Idle). `size_px` is a hint for picking
  /// among raster sizes; 0 = largest / scalable.
  [[nodiscard]] virtual std::optional<IconData>
  icon(const AppManifest &app, IconState state, std::uint32_t size_px) const = 0;

  /// Named app resource (e.g. "style.css").
  [[nodiscard]] virtual std::optional<std::vector<std::uint8_t>>
  resource(const AppManifest &app, std::string_view name) const = 0;
};

/// GiraffaOS: an app is ONE file with flat forks, e.g.
///   //applications/PGZip/PGZIP.exec            (code)
///   //applications/PGZip/PGZIP.exec::file.mf   (manifest; exec defaults to the file)
///   //applications/PGZip/PGZIP.exec::active.ico (icon for IconState::Active)
/// Icons are matched by fork stem, so `active.ico`, `active.svg`, `active.png`
/// all serve Active. Other forks are resources by full fork name.
class ForkAppResources final : public IAppResources {
public:
  static constexpr std::string_view kManifestFork = "file.mf";

  ForkAppResources(const vfs::IVfsBackend &vfs, std::string applications_root);

  std::vector<AppManifest> discover() const override;
  std::optional<IconData> icon(const AppManifest &app, IconState state,
                               std::uint32_t size_px) const override;
  std::optional<std::vector<std::uint8_t>>
  resource(const AppManifest &app, std::string_view name) const override;

private:
  const vfs::IVfsBackend &m_Vfs;
  std::string m_Root;
};

/// Linux: freedesktop conventions.
///  * manifests: `<manifest_dir>/*.giraffa-app` (e.g. /usr/share/giraffa/apps)
///  * icons: `<data_dir>/icons/hicolor/{scalable,NxN}/apps/<icon>[-<state>].{svg,png}`
///    then `<data_dir>/pixmaps/`. State suffixes use dashes: `-active`,
///    `-on-drag`, `-drop-hover`, `-disabled`. Only the hicolor theme is read
///    (no index.theme / Inherits parsing yet).
///  * resources: `<data_dir>/<app_id>/<name>`.
class XdgAppResources final : public IAppResources {
public:
  /// `manifest_dirs` in trust order (system dirs first). `data_dirs` in XDG
  /// lookup order (user data home first is fine: icons are not trust-critical).
  XdgAppResources(const vfs::IVfsBackend &vfs,
                  std::vector<std::string> manifest_dirs,
                  std::vector<std::string> data_dirs);

  std::vector<AppManifest> discover() const override;
  std::optional<IconData> icon(const AppManifest &app, IconState state,
                               std::uint32_t size_px) const override;
  std::optional<std::vector<std::uint8_t>>
  resource(const AppManifest &app, std::string_view name) const override;

  /// $XDG_DATA_HOME (or ~/.local/share), then $XDG_DATA_DIRS
  /// (default /usr/local/share:/usr/share).
  [[nodiscard]] static std::vector<std::string> default_data_dirs();

private:
  std::optional<IconData> find_icon_named(std::string_view name,
                                          std::uint32_t size_px) const;

  const vfs::IVfsBackend &m_Vfs;
  std::vector<std::string> m_ManifestDirs;
  std::vector<std::string> m_DataDirs;
};

/// Apps installed by srv-pkg: `<root>/<package>/desktop.giraffa-app`, which the
/// package manager writes, and `res/icon.{svg,png}`, `res/<name>` beside it.
class PackageAppResources final : public IAppResources {
public:
  static constexpr std::string_view kRoot = "/apps";

  explicit PackageAppResources(const vfs::IVfsBackend &vfs, std::string root = std::string(kRoot));

  std::vector<AppManifest> discover() const override;
  std::optional<IconData> icon(const AppManifest &app, IconState state,
                               std::uint32_t size_px) const override;
  std::optional<std::vector<std::uint8_t>>
  resource(const AppManifest &app, std::string_view name) const override;

private:
  /// The folder of the app's package, or "".
  std::string folder_of(const AppManifest &app) const;

  const vfs::IVfsBackend &m_Vfs;
  std::string m_Root;
};

/// What a session has: the system's apps (`manifest_dirs` and `data_dirs` as in
/// XdgAppResources), then the installed ones.
[[nodiscard]] std::unique_ptr<IAppResources>
create_session_resources(const vfs::IVfsBackend &vfs, std::vector<std::string> manifest_dirs,
                         std::vector<std::string> data_dirs);

/// Resolves `app://<app_id>/icon/<state>[?size=N]` and
/// `app://<app_id>/res/<name>` through `registry` + `resources`.
/// Returns std::nullopt for other URIs or unknown apps.
[[nodiscard]] std::optional<std::vector<std::uint8_t>>
resolve_app_uri(std::string_view uri, const AppRegistry &registry,
                const IAppResources &resources);

/// The idle and active icons of every app, read beforehand. The shell shows
/// them all when its launcher opens, and the thread that paints cannot wait for
/// a disk that is busy.
class AppIcons {
public:
  AppIcons() = default;
  AppIcons(const AppRegistry &registry, const IAppResources &resources);

  /// What `app://<app_id>/icon/<state>[?size=N]` shows; an empty optional: the
  /// app has no icon. nullptr: not known here, ask resolve_app_uri().
  [[nodiscard]] const std::optional<std::vector<std::uint8_t>> *find(std::string_view uri) const;

private:
  std::map<std::pair<std::string, IconState>, std::optional<std::vector<std::uint8_t>>> m_Icons;
};

} // namespace giraffa::apps
