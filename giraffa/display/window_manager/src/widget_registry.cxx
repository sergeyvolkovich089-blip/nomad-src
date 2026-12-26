#include <giraffa/wm/widget_registry.hxx>

#include <algorithm>

namespace giraffa::wm {

std::optional<WidgetSlot> parse_widget_slot(std::string_view s) noexcept {
  if (s == "rail") return WidgetSlot::Rail;
  if (s == "desktop") return WidgetSlot::Desktop;
  if (s == "tray") return WidgetSlot::Tray;
  if (s == "quick-settings") return WidgetSlot::QuickSettings;
  return std::nullopt;
}

std::string_view to_string(WidgetSlot slot) noexcept {
  switch (slot) {
  case WidgetSlot::Rail: return "rail";
  case WidgetSlot::Desktop: return "desktop";
  case WidgetSlot::Tray: return "tray";
  case WidgetSlot::QuickSettings: return "quick-settings";
  }
  return "rail";
}

WidgetSize parse_widget_size(std::string_view s) noexcept {
  if (s == "small") return WidgetSize::Small;
  if (s == "large") return WidgetSize::Large;
  return WidgetSize::Medium;
}

bool WidgetDescriptor::supports(WidgetSlot slot) const noexcept {
  return std::find(slots.begin(), slots.end(), slot) != slots.end();
}

WidgetRegistry WidgetRegistry::with_builtins() {
  WidgetRegistry r;
  r.add(WidgetDescriptor{std::string(kBuiltinFilerSyncWidget), "Filer sync",
                         WidgetProvider::Builtin, {WidgetSlot::Desktop},
                         WidgetSize::Medium});
  return r;
}

bool WidgetRegistry::add(WidgetDescriptor d) {
  if (d.id.empty()) {
    return false;
  }
  for (auto &w : m_Widgets) {
    if (w.id == d.id) {
      w = std::move(d);
      return true;
    }
  }
  m_Widgets.push_back(std::move(d));
  return true;
}

void WidgetRegistry::clear_external() {
  std::erase_if(m_Widgets, [](const WidgetDescriptor &w) {
    return w.provider == WidgetProvider::External;
  });
}

const WidgetDescriptor *WidgetRegistry::find(std::string_view id) const noexcept {
  for (const auto &w : m_Widgets) {
    if (w.id == id) {
      return &w;
    }
  }
  return nullptr;
}

bool WidgetRegistry::is_builtin(std::string_view id) const noexcept {
  const auto *w = find(id);
  return w != nullptr && w->provider == WidgetProvider::Builtin;
}

std::vector<const WidgetDescriptor *>
WidgetRegistry::for_slot(WidgetSlot slot) const {
  std::vector<const WidgetDescriptor *> out;
  for (const auto &w : m_Widgets) {
    if (w.supports(slot)) {
      out.push_back(&w);
    }
  }
  return out;
}

} // namespace giraffa::wm
