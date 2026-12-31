#include <giraffa/apps/app_registry.hxx>
#include <giraffa/apps/app_resources.hxx>
#include <giraffa/config/config_document.hxx>

#include <algorithm>
#include <utility>

namespace giraffa::apps {

std::optional<AppManifest> AppManifest::parse(std::string_view text,
                                              std::string_view default_exec) {
  config::ConfigDocument doc;
  if (!doc.parse(text)) {
    return std::nullopt;
  }
  AppManifest m;
  m.id = doc.get_string_or("app", "id", "");
  m.exec = doc.get_string_list("app", "exec");
  if (m.exec.empty() && !default_exec.empty()) {
    m.exec = {std::string(default_exec)};
  }
  if (m.id.empty() || m.exec.empty() || m.exec.front().empty()) {
    return std::nullopt;
  }
  m.name = doc.get_string_or("app", "name", m.id);
  m.icon = doc.get_string_or("app", "icon", "");
  m.accepts = doc.get_string_list("app", "accepts");
  m.state_persistence = doc.get_bool_or("app", "state_persistence", false);
  m.single_instance = doc.get_bool_or("app", "single_instance", false);
  m.autostart = doc.get_bool_or("app", "autostart", false);
  m.is_widget = (doc.get_string_or("app", "role", "app") == "widget");
  m.category = doc.get_string_or(
      "app", "category",
      doc.get_string_or("app", "class", m.is_widget ? "Widgets" : "Utilities"));
  if (m.is_widget) {
    m.slots = doc.get_string_list("widget", "slots");
    if (m.slots.empty()) {
      m.slots = {"rail", "desktop"}; // what widgets could do before slots existed
    }
    m.size = doc.get_string_or("widget", "size", "medium");
    if (m.size != "small" && m.size != "medium" && m.size != "large") {
      m.size = "medium";
    }
  }
  if (!doc.keys("settings").empty()) {
    config::SettingsPage page;
    if (config::parse_settings_schema(doc, m.id, "", page) && page.id == m.id) {
      page.owner_app_id = m.id;
      if (page.title == page.id) page.title = m.name;
      m.settings = std::move(page);
    }
  }
  return m;
}

std::size_t AppRegistry::load_dir(const vfs::IVfsBackend &vfs,
                                  std::string_view dir) {
  if (!vfs.is_directory(dir)) {
    return 0;
  }
  auto entries = vfs.list_dir(dir);
  // Deterministic order regardless of the backend's listing order.
  std::sort(entries.begin(), entries.end(),
            [](const auto &a, const auto &b) { return a.name < b.name; });
  std::size_t added = 0;
  for (const auto &e : entries) {
    if (e.kind != vfs::EntryKind::File || !e.name.ends_with(".giraffa-app")) {
      continue;
    }
    const auto bytes = vfs.read_bytes(e.full_path);
    if (!bytes) {
      continue;
    }
    auto m = AppManifest::parse(std::string_view(
        reinterpret_cast<const char *>(bytes->data()), bytes->size()));
    if (!m) {
      continue;
    }
    m->source_path = e.full_path;
    if (add(std::move(*m))) {
      ++added;
    }
  }
  return added;
}

std::size_t AppRegistry::load_from(const IAppResources &resources) {
  std::size_t added = 0;
  for (auto &m : resources.discover()) {
    if (add(std::move(m))) {
      ++added;
    }
  }
  return added;
}

bool AppRegistry::add(AppManifest m) {
  if (m.id.empty() || find(m.id) != nullptr) {
    return false;
  }
  m_Apps.push_back(std::move(m));
  return true;
}

const AppManifest *AppRegistry::find(std::string_view app_id) const noexcept {
  for (const auto &m : m_Apps) {
    if (m.id == app_id) {
      return &m;
    }
  }
  return nullptr;
}

std::vector<const AppManifest *>
AppRegistry::apps_for_type(std::string_view type) const {
  std::vector<const AppManifest *> out;
  for (const auto &m : m_Apps) {
    if (std::find(m.accepts.begin(), m.accepts.end(), type) !=
        m.accepts.end()) {
      out.push_back(&m);
    }
  }
  return out;
}

std::vector<const AppManifest *> AppRegistry::autostart(std::string_view dir) const {
  std::vector<const AppManifest *> out;
  for (const auto &m : m_Apps) {
    const auto slash = m.source_path.rfind('/');
    if (m.autostart && slash != std::string::npos && std::string_view(m.source_path).substr(0, slash) == dir) {
      out.push_back(&m);
    }
  }
  return out;
}

std::vector<const AppManifest *> AppRegistry::widgets() const {
  std::vector<const AppManifest *> out;
  for (const auto &m : m_Apps) {
    if (m.is_widget) {
      out.push_back(&m);
    }
  }
  return out;
}

} // namespace giraffa::apps
