#include <foundation/bundle.hxx>

#include <foundation/files.hxx>
#include <foundation/preferences.hxx>

#include <filesystem>

namespace foundation {

Bundle::Bundle(std::string id, std::string root) : m_Id(std::move(id)), m_Root(std::move(root)) {
  set_language(Preferences("shell").get("session.locale", "en"));
}

Bundle Bundle::of_program(std::string id, std::string_view argv0) {
  std::error_code ec;
  const auto path = std::filesystem::absolute(std::filesystem::path(argv0), ec).lexically_normal();
  auto root = path.parent_path();
  if (root.filename() == "bin") root = root.parent_path();
  return Bundle(std::move(id), root.string());
}

void Bundle::set_language(std::string_view tag) {
  m_Languages.clear();
  m_Texts.clear();
  // "uk-UA" looks into uk-UA and then into uk.
  std::string whole(tag.substr(0, tag.find('.')));
  for (char &c : whole) {
    if (c == '_') c = '-';
  }
  if (whole.find('/') != std::string::npos) return;
  if (!whole.empty()) m_Languages.push_back(whole);
  if (const auto dash = whole.find('-'); dash != std::string::npos) m_Languages.push_back(whole.substr(0, dash));
  for (const auto &language : m_Languages) {
    if (const auto text = files::read_text(files::join(m_Root, "res/" + language + "/strings"))) {
      giraffa::i18n::TranslationCatalog catalog;
      if (catalog.load_kv(*text)) m_Texts.push_back(std::move(catalog));
    }
  }
}

std::string Bundle::resource(std::string_view name) const {
  const std::string res = files::join(m_Root, "res");
  for (const auto &language : m_Languages) {
    if (std::string path = files::join(files::join(res, language), name); files::exists(path)) return path;
  }
  std::string path = files::join(res, name);
  return files::exists(path) ? path : std::string();
}

Result<Data> Bundle::read(std::string_view name) const {
  const std::string path = resource(name);
  if (path.empty()) return Error{Error::Kind::NotFound, "the program has no such resource", std::string(name)};
  return files::read(path);
}

std::string Bundle::text(std::string_view key, std::string_view fallback) const {
  for (const auto &catalog : m_Texts) {
    if (const auto *found = catalog.find(key)) return *found;
  }
  return std::string(fallback.empty() ? key : fallback);
}

} // namespace foundation
