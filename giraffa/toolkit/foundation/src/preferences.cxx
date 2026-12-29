#include <foundation/preferences.hxx>

#include <foundation/files.hxx>
#include <foundation/json.hxx>

#include <giraffa/config/settings_registry.hxx>

#include <cstdlib>
#include <utility>

namespace foundation {

namespace {

std::pair<std::string_view, std::string_view> split(std::string_view key) {
  const auto dot = key.find('.');
  return dot == std::string_view::npos ? std::pair{std::string_view("general"), key}
                                       : std::pair{key.substr(0, dot), key.substr(dot + 1)};
}

} // namespace

Preferences::Preferences(std::string domain, std::string path) : m_Path(std::move(path)) {
  const std::string state = files::folder(files::Place::State);
  if (m_Path.empty()) {
    m_Shell = domain == "shell";
    m_Path = m_Shell ? giraffa::config::shell_overrides_path(state)
                     : giraffa::config::settings_store_path(state, domain);
  }
  reload();
}

void Preferences::reload() {
  m_File.clear();
  if (const auto text = files::read_text(m_Path)) (void)m_File.parse(*text);
}

bool Preferences::has(std::string_view key) const {
  const auto [section, name] = split(key);
  return m_File.has(section, name);
}

Value Preferences::read(std::string_view key, const Value &like) const {
  const auto [section, name] = split(key);
  if (m_File.has(section, name)) {
    switch (like.type()) {
    case Value::Type::Bool:
      if (const auto v = m_File.get_bool(section, name)) return *v;
      break;
    case Value::Type::Int:
      if (const auto v = m_File.get_int(section, name)) return *v;
      break;
    case Value::Type::Real: {
      const std::string text = m_File.get_string_or(section, name, "");
      char *end = nullptr;
      const double v = std::strtod(text.c_str(), &end);
      if (!text.empty() && *end == '\0') return v;
      break;
    }
    case Value::Type::Array: return Convert<std::vector<std::string>>::to(m_File.get_string_list(section, name));
    default: return m_File.get_string_or(section, name, "");
    }
  }
  return m_Defaults[key];
}

Result<void> Preferences::set(std::string_view key, const Value &value) {
  if (m_Path.empty() || m_Shell) {
    return Error{Error::Kind::Denied, "these settings are not this program's", m_Path};
  }
  const auto [section, name] = split(key);
  // A line's end or a bracket would become a line of the file's own.
  if (name.empty() || std::string_view(key).find_first_of("\r\n=[]#\"") != std::string_view::npos) {
    return Error{Error::Kind::BadData, "not a settings key", std::string(key)};
  }
  reload();
  switch (value.type()) {
  case Value::Type::Bool: m_File.set_bool(section, name, *value.boolean()); break;
  case Value::Type::Int: m_File.set_int(section, name, *value.integer()); break;
  case Value::Type::Real: m_File.set_string(section, name, json::write(value)); break;
  case Value::Type::Text: m_File.set_string(section, name, *value.text()); break;
  case Value::Type::Array: {
    const auto texts = Convert<std::vector<std::string>>::from(value);
    if (!texts) return Error{Error::Kind::BadData, "only lists of texts are kept", std::string(key)};
    m_File.set_string_list(section, name, *texts);
    break;
  }
  default: return Error{Error::Kind::BadData, "a settings file does not keep such a value", std::string(key)};
  }
  return files::write(m_Path, m_File.serialize());
}

} // namespace foundation
