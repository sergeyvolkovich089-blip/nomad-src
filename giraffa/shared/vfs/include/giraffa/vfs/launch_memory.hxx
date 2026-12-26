#pragma once

#include <giraffa/config/config_document.hxx>
#include <giraffa/vfs/vfs_backend.hxx>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace giraffa::vfs {

/// Per-application live launch memory record ("Живой десктоп").
struct AppLaunchMemory {
  std::string app_id;
  std::uint64_t launch_count = 0;
  /// Order of last use across all apps (higher = more recent); 0 = never.
  /// A sequence rather than a clock, so it needs no OS time source.
  std::uint64_t last_used = 0;
  std::string last_context; // e.g. last directory or open file URI
  std::vector<std::string> open_tabs;
  std::int32_t last_x = 120;
  std::int32_t last_y = 60;
  std::uint32_t last_w = 540;
  std::uint32_t last_h = 420;
};

/// Remembers application launch history & last spatial context across sessions.
class LaunchMemoryStore {
public:
  void record_launch(std::string_view app_id, std::string_view context = {});
  void update_tabs(std::string_view app_id,
                   const std::vector<std::string> &tabs);
  void update_geometry(std::string_view app_id, std::int32_t x, std::int32_t y,
                       std::uint32_t w, std::uint32_t h);

  [[nodiscard]] std::optional<AppLaunchMemory>
  find(std::string_view app_id) const;
  [[nodiscard]] std::vector<AppLaunchMemory> sorted_by_frequency() const;
  /// App ids by last use, most recent first; at most `limit` entries.
  [[nodiscard]] std::vector<std::string> recent_app_ids(std::size_t limit) const;

  [[nodiscard]] config::ConfigDocument to_document() const;
  void load_from_document(const config::ConfigDocument &doc);

  bool save(IVfsBackend &vfs, std::string_view path) const;
  bool load(const IVfsBackend &vfs, std::string_view path);

private:
  std::unordered_map<std::string, AppLaunchMemory> m_Records;
  std::uint64_t m_LastUsedSeq = 0;
};

/// Presentation state of a window inside a saved `.giraffa-project` snapshot.
enum class SavedWindowMode : std::uint8_t {
  Window = 0,
  Widget = 1, // Morphed onto right ┐-panel
  Maximized = 2,
};

/// Per-window serialized state inside a `.giraffa-project` file.
/// NOTE: Only native Giraffa clients (`is_native == true`) participate in
/// state serialization; external Wayland clients are ephemeral and skipped.
struct NativeWindowSnapshot {
  std::string app_id;
  std::string title;
  bool is_native = true;
  SavedWindowMode mode = SavedWindowMode::Window;
  std::int32_t x = 0;
  std::int32_t y = 0;
  std::uint32_t width = 520;
  std::uint32_t height = 400;
  std::vector<std::string> tabs;
  /// Native app-defined opaque state (e.g. active path, cursor pos, draft).
  /// Arbitrary bytes; stored base64-encoded on disk.
  std::string state_schema;
  std::string state_payload;
  /// Command line to relaunch the app when the project is reopened.
  std::string restore_command;
};

/// Portable `.giraffa-project` snapshot representing an entire user Project board.
struct ProjectSnapshot {
  std::uint32_t format_version = 1;
  std::string project_name;
  std::string theme_name = "material-dark";
  std::string accent_color = "#7798BD";
  std::vector<std::string> board_object_uris;
  std::vector<std::string> shelf_object_uris;
  std::vector<NativeWindowSnapshot> native_windows;

  /// Appends a window snapshot ONLY if `win.is_native == true`.
  /// Returns false and skips ephemeral Wayland clients.
  bool add_window(const NativeWindowSnapshot &win);

  [[nodiscard]] std::string serialize() const;
  [[nodiscard]] static std::optional<ProjectSnapshot>
  parse(std::string_view text);

  bool save_to_vfs(IVfsBackend &vfs, std::string_view file_path) const;
  [[nodiscard]] static std::optional<ProjectSnapshot>
  load_from_vfs(const IVfsBackend &vfs, std::string_view file_path);
};

} // namespace giraffa::vfs
