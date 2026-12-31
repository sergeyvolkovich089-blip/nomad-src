#include <giraffa/objects/presentations.hxx>

#include <unordered_set>

namespace giraffa::objects {

namespace {

bool wildcard_match(std::string_view candidate,
                    std::string_view pattern) noexcept {
  if (pattern == "*" || pattern == "*/*") {
    return true;
  }
  if (candidate == pattern) {
    return true;
  }
  if (pattern.size() >= 2 && pattern.ends_with("/*")) {
    const std::string_view prefix = pattern.substr(0, pattern.size() - 1);
    return candidate.starts_with(prefix);
  }
  return false;
}

std::string dirname_uri(std::string_view uri) {
  const auto scheme_end = uri.find("://");
  const std::size_t min_pos =
      (scheme_end != std::string_view::npos) ? (scheme_end + 3) : 0;
  std::string_view trimmed = uri;
  while (trimmed.size() > min_pos + 1 && trimmed.back() == '/') {
    trimmed.remove_suffix(1);
  }
  const auto slash = trimmed.rfind('/');
  if (slash == std::string_view::npos || slash < min_pos) {
    return std::string(uri);
  }
  if (slash == min_pos) {
    return std::string(trimmed.substr(0, slash + 1));
  }
  return std::string(trimmed.substr(0, slash));
}

} // namespace

TypeRegistry::TypeRegistry() {
  // Default GiraffaOS semantic type hierarchy
  register_subtype("giraffa/fs.file", "giraffa/fs.path");
  register_subtype("giraffa/fs.dir", "giraffa/fs.path");
  register_subtype("giraffa/fs.path", "text/uri-list");
  register_subtype("giraffa/fs.path", "text/plain");
  register_subtype("giraffa/proc.pid", "giraffa/integer");
  register_subtype("giraffa/proc.pid", "text/plain");
  register_subtype("giraffa/net.ipv4", "text/plain");
  register_subtype("image/svg+xml", "image/*");
  register_subtype("image/png", "image/*");
  register_subtype("image/jpeg", "image/*");
  register_subtype("image/webp", "image/*");
  register_subtype("audio/mpeg", "audio/*");
  register_subtype("audio/flac", "audio/*");
  register_subtype("audio/ogg", "audio/*");
  register_subtype("audio/wav", "audio/*");

  // Built-in Genera-style translator: fs.file -> fs.dir (extracts parent directory)
  register_translator(
      "giraffa/fs.file", "giraffa/fs.dir",
      [](const LivePresentation &src) -> std::optional<LivePresentation> {
        LivePresentation out = src;
        out.object_type = "giraffa/fs.dir";
        out.object_uri = dirname_uri(src.object_uri);
        if (out.label.empty()) {
          out.label = out.object_uri;
        }
        return out;
      });
}

void TypeRegistry::register_subtype(std::string subtype,
                                    std::string supertype) {
  m_Supertypes[std::move(subtype)].push_back(std::move(supertype));
}

void TypeRegistry::register_translator(std::string from_type,
                                       std::string to_type, TranslatorFn fn) {
  m_Translators.push_back(
      TranslatorRule{std::move(from_type), std::move(to_type), std::move(fn)});
}

bool TypeRegistry::is_compatible(std::string_view candidate,
                                 std::string_view expected) const {
  if (candidate.empty() || expected.empty()) {
    return false;
  }
  if (wildcard_match(candidate, expected)) {
    return true;
  }

  std::vector<std::string> stack{std::string(candidate)};
  std::unordered_set<std::string> visited;

  while (!stack.empty()) {
    std::string cur = std::move(stack.back());
    stack.pop_back();
    if (!visited.insert(cur).second) {
      continue;
    }
    if (wildcard_match(cur, expected)) {
      return true;
    }
    if (auto it = m_Supertypes.find(cur); it != m_Supertypes.end()) {
      for (const auto &sup : it->second) {
        stack.push_back(sup);
      }
    }
  }
  return false;
}

std::optional<TranslatedPresentation> TypeRegistry::match_or_translate(
    const LivePresentation &source,
    const std::vector<std::string> &accepted_types) const {
  if (accepted_types.empty()) {
    return std::nullopt;
  }

  // 1) Direct or subtype match on primary object_type
  for (const auto &expected : accepted_types) {
    if (is_compatible(source.object_type, expected)) {
      return TranslatedPresentation{source, {}};
    }
  }

  // 2) Match against any offered export types (e.g. Save widget offering text/markdown)
  for (const auto &offered : source.offered_types) {
    for (const auto &expected : accepted_types) {
      if (is_compatible(offered, expected)) {
        LivePresentation adapted = source;
        adapted.object_type = offered;
        return TranslatedPresentation{std::move(adapted), source.object_type};
      }
    }
  }

  // 3) Registered Presentation Translators (e.g. giraffa/fs.file -> giraffa/fs.dir)
  for (const auto &rule : m_Translators) {
    if (!is_compatible(source.object_type, rule.from_type)) {
      continue;
    }
    for (const auto &expected : accepted_types) {
      if (is_compatible(rule.to_type, expected)) {
        if (auto translated = rule.fn(source); translated.has_value()) {
          return TranslatedPresentation{std::move(*translated),
                                        source.object_type};
        }
      }
    }
  }

  return std::nullopt;
}

} // namespace giraffa::objects
