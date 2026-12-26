#pragma once

// Shell widget registry: "slots and providers".
//
// A slot is a place in the shell that hosts widgets (rail, desktop, tray,
// quick settings). A widget declares which slots it supports and its size; the
// shell owns layout, animation and drag. Providers:
//   - External: a widget app (`.giraffa-app`, role = "widget") running as its
//     own process with a `SurfaceRole::Widget` surface. Crash-isolated.
//   - Builtin: painted natively by the shell surface (ShellSurfaceContent),
//     identified by a `shell.*` id.
// Both go through the same descriptors, so the session never special-cases ids.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::wm {

enum class WidgetSlot : std::uint8_t { Rail, Desktop, Tray, QuickSettings };
enum class WidgetSize : std::uint8_t { Small, Medium, Large };
enum class WidgetProvider : std::uint8_t { External, Builtin };

[[nodiscard]] std::optional<WidgetSlot> parse_widget_slot(std::string_view s) noexcept;
[[nodiscard]] std::string_view to_string(WidgetSlot slot) noexcept;
[[nodiscard]] WidgetSize parse_widget_size(std::string_view s) noexcept;

struct WidgetDescriptor {
  std::string id;   // app id (External) or "shell.*" (Builtin)
  std::string name;
  WidgetProvider provider = WidgetProvider::External;
  std::vector<WidgetSlot> slots;
  WidgetSize size = WidgetSize::Medium;

  [[nodiscard]] bool supports(WidgetSlot slot) const noexcept;
};

/// Built-in widget ids painted by the shell. (The time lives in the top
/// panel; the "Clock & Date" app is the clock widget.)
inline constexpr std::string_view kBuiltinFilerSyncWidget = "shell.filer-sync";

class WidgetRegistry {
public:
  /// Registry pre-filled with the shell's built-in widgets.
  [[nodiscard]] static WidgetRegistry with_builtins();

  /// Adds or replaces (by id) a descriptor. Returns false for an empty id.
  bool add(WidgetDescriptor d);
  /// Drops all External descriptors (before reloading manifests).
  void clear_external();

  [[nodiscard]] const WidgetDescriptor *find(std::string_view id) const noexcept;
  [[nodiscard]] bool is_builtin(std::string_view id) const noexcept;
  [[nodiscard]] const std::vector<WidgetDescriptor> &all() const noexcept {
    return m_Widgets;
  }
  [[nodiscard]] std::vector<const WidgetDescriptor *> for_slot(WidgetSlot slot) const;

private:
  std::vector<WidgetDescriptor> m_Widgets;
};

} // namespace giraffa::wm
