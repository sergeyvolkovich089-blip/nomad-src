#include <giraffa/config/config_document.hxx>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

namespace giraffa::config {

namespace {

std::string trim(std::string_view sv) {
  std::size_t start = 0;
  while (start < sv.size() &&
         std::isspace(static_cast<unsigned char>(sv[start]))) {
    ++start;
  }
  std::size_t end = sv.size();
  while (end > start &&
         std::isspace(static_cast<unsigned char>(sv[end - 1]))) {
    --end;
  }
  return std::string(sv.substr(start, end - start));
}

/// Strips trailing `#` or `;` comment outside quotes.
std::string strip_comment(std::string_view line) {
  bool in_quotes = false;
  bool escaped = false;
  for (std::size_t i = 0; i < line.size(); ++i) {
    const char c = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (c == '\\' && in_quotes) {
      escaped = true;
      continue;
    }
    if (c == '"') {
      in_quotes = !in_quotes;
      continue;
    }
    if (!in_quotes && (c == '#' || c == ';')) {
      return std::string(line.substr(0, i));
    }
  }
  return std::string(line);
}

std::string unquote(std::string_view raw) {
  const std::string t = trim(raw);
  if (t.size() >= 2 && t.front() == '"' && t.back() == '"') {
    std::string out;
    out.reserve(t.size() - 2);
    for (std::size_t i = 1; i + 1 < t.size(); ++i) {
      if (t[i] == '\\' && i + 2 < t.size()) {
        ++i;
        switch (t[i]) {
        case 'n':  out.push_back('\n'); break;
        case 't':  out.push_back('\t'); break;
        case '"':  out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        default:   out.push_back(t[i]); break;
        }
      } else {
        out.push_back(t[i]);
      }
    }
    return out;
  }
  return t;
}

std::string quote_if_needed(std::string_view val) {
  std::string out;
  out.push_back('"');
  for (char c : val) {
    switch (c) {
    case '\n': out += "\\n"; break;
    case '\t': out += "\\t"; break;
    case '"':  out += "\\\""; break;
    case '\\': out += "\\\\"; break;
    default:   out.push_back(c); break;
    }
  }
  out.push_back('"');
  return out;
}

} // namespace

void ConfigDocument::clear() noexcept {
  m_Sections.clear();
  m_SectionOrder.clear();
}

void ConfigDocument::erase(std::string_view section) {
  m_Sections.erase(std::string(section));
  std::erase(m_SectionOrder, section);
}

bool ConfigDocument::parse(std::string_view text) {
  std::string current_section;
  std::size_t pos = 0;

  while (pos <= text.size()) {
    const std::size_t nl = text.find('\n', pos);
    const std::string_view raw_line =
        (nl == std::string_view::npos) ? text.substr(pos)
                                       : text.substr(pos, nl - pos);
    const std::string line = trim(strip_comment(raw_line));

    if (!line.empty()) {
      if (line.front() == '[' && line.back() == ']') {
        current_section = trim(line.substr(1, line.size() - 2));
        if (!m_Sections.contains(current_section)) {
          m_Sections.emplace(current_section, Section{});
          m_SectionOrder.push_back(current_section);
        }
      } else if (const std::size_t eq = line.find('=');
                 eq != std::string::npos) {
        const std::string key = trim(line.substr(0, eq));
        const std::string val = trim(line.substr(eq + 1));
        if (!key.empty()) {
          if (!m_Sections.contains(current_section)) {
            m_Sections.emplace(current_section, Section{});
            m_SectionOrder.push_back(current_section);
          }
          m_Sections[current_section][key] = val;
        }
      }
    }

    if (nl == std::string_view::npos) {
      break;
    }
    pos = nl + 1;
  }

  return true;
}

std::string ConfigDocument::serialize() const {
  std::ostringstream oss;
  bool first_section = true;

  for (const auto &sec_name : m_SectionOrder) {
    auto sit = m_Sections.find(sec_name);
    if (sit == m_Sections.end() || sit->second.empty()) {
      continue;
    }
    if (!first_section) {
      oss << '\n';
    }
    first_section = false;
    if (!sec_name.empty()) {
      oss << '[' << sec_name << "]\n";
    }
    std::vector<std::string> sorted_keys;
    sorted_keys.reserve(sit->second.size());
    for (const auto &[k, _] : sit->second) {
      sorted_keys.push_back(k);
    }
    std::sort(sorted_keys.begin(), sorted_keys.end());
    for (const auto &k : sorted_keys) {
      oss << k << " = " << sit->second.at(k) << '\n';
    }
  }

  return oss.str();
}

bool ConfigDocument::load_file(std::string_view path) {
  std::ifstream ifs{std::string(path)};
  if (!ifs) {
    return false;
  }
  std::ostringstream ss;
  ss << ifs.rdbuf();
  return parse(ss.str());
}

void ConfigDocument::merge_from(const ConfigDocument &other) {
  for (const auto &sec : other.m_SectionOrder) {
    const auto it = other.m_Sections.find(sec);
    if (it == other.m_Sections.end()) continue;
    if (m_Sections.find(sec) == m_Sections.end()) {
      m_SectionOrder.push_back(sec);
    }
    auto &dst = m_Sections[sec];
    for (const auto &[k, v] : it->second) {
      dst[k] = v;
    }
  }
}

bool ConfigDocument::save_file(std::string_view path) const {
  std::ofstream ofs{std::string(path), std::ios::trunc};
  if (!ofs) {
    return false;
  }
  ofs << serialize();
  ofs.close(); // only now a full disk shows
  return !ofs.fail();
}

bool ConfigDocument::has(std::string_view section,
                         std::string_view key) const noexcept {
  auto sit = m_Sections.find(std::string(section));
  if (sit == m_Sections.end()) {
    return false;
  }
  return sit->second.contains(std::string(key));
}

std::optional<std::string>
ConfigDocument::get_string(std::string_view section,
                           std::string_view key) const {
  auto sit = m_Sections.find(std::string(section));
  if (sit == m_Sections.end()) {
    return std::nullopt;
  }
  auto kit = sit->second.find(std::string(key));
  if (kit == sit->second.end()) {
    return std::nullopt;
  }
  return unquote(kit->second);
}

std::string ConfigDocument::get_string_or(std::string_view section,
                                          std::string_view key,
                                          std::string_view fallback) const {
  if (auto v = get_string(section, key)) {
    return *v;
  }
  return std::string(fallback);
}

std::optional<std::int64_t>
ConfigDocument::get_int(std::string_view section, std::string_view key) const {
  auto s = get_string(section, key);
  if (!s || s->empty()) {
    return std::nullopt;
  }
  try {
    std::size_t idx = 0;
    const long long parsed = std::stoll(*s, &idx, 10);
    if (idx != s->size()) {
      return std::nullopt;
    }
    return static_cast<std::int64_t>(parsed);
  } catch (...) {
    return std::nullopt;
  }
}

std::int64_t ConfigDocument::get_int_or(std::string_view section,
                                        std::string_view key,
                                        std::int64_t fallback) const {
  return get_int(section, key).value_or(fallback);
}

std::optional<bool> ConfigDocument::get_bool(std::string_view section,
                                             std::string_view key) const {
  auto s = get_string(section, key);
  if (!s) {
    return std::nullopt;
  }
  std::string lower;
  lower.reserve(s->size());
  for (unsigned char c : *s) {
    lower.push_back(static_cast<char>(std::tolower(c)));
  }
  if (lower == "true" || lower == "1" || lower == "yes" || lower == "on") {
    return true;
  }
  if (lower == "false" || lower == "0" || lower == "no" || lower == "off") {
    return false;
  }
  return std::nullopt;
}

bool ConfigDocument::get_bool_or(std::string_view section, std::string_view key,
                                 bool fallback) const {
  return get_bool(section, key).value_or(fallback);
}

std::vector<std::string>
ConfigDocument::get_string_list(std::string_view section,
                                std::string_view key) const {
  auto sit = m_Sections.find(std::string(section));
  if (sit == m_Sections.end()) {
    return {};
  }
  auto kit = sit->second.find(std::string(key));
  if (kit == sit->second.end()) {
    return {};
  }
  std::string raw = trim(kit->second);
  if (raw.size() >= 2 && raw.front() == '[' && raw.back() == ']') {
    raw = raw.substr(1, raw.size() - 2);
  }
  std::vector<std::string> out;
  std::string cur;
  bool in_quotes = false;
  bool escaped = false;
  for (std::size_t i = 0; i < raw.size(); ++i) {
    const char c = raw[i];
    if (escaped) {
      cur.push_back(c);
      escaped = false;
    } else if (c == '\\' && in_quotes) {
      cur.push_back(c);
      escaped = true;
    } else if (c == '"') {
      in_quotes = !in_quotes;
      cur.push_back(c);
    } else if (c == ',' && !in_quotes) {
      if (!trim(cur).empty()) {
        out.push_back(unquote(cur));
      }
      cur.clear();
    } else {
      cur.push_back(c);
    }
  }
  if (!trim(cur).empty()) {
    out.push_back(unquote(cur));
  }
  return out;
}

std::vector<std::string> ConfigDocument::sections() const {
  return m_SectionOrder;
}

std::vector<std::string>
ConfigDocument::keys(std::string_view section) const {
  std::vector<std::string> out;
  auto sit = m_Sections.find(std::string(section));
  if (sit == m_Sections.end()) {
    return out;
  }
  out.reserve(sit->second.size());
  for (const auto &[k, _] : sit->second) {
    out.push_back(k);
  }
  std::sort(out.begin(), out.end());
  return out;
}

void ConfigDocument::set_string(std::string_view section, std::string_view key,
                                std::string_view value) {
  std::string sec(section);
  if (!m_Sections.contains(sec)) {
    m_Sections.emplace(sec, Section{});
    m_SectionOrder.push_back(sec);
  }
  m_Sections[sec][std::string(key)] = quote_if_needed(value);
}

void ConfigDocument::set_int(std::string_view section, std::string_view key,
                             std::int64_t value) {
  std::string sec(section);
  if (!m_Sections.contains(sec)) {
    m_Sections.emplace(sec, Section{});
    m_SectionOrder.push_back(sec);
  }
  m_Sections[sec][std::string(key)] = std::to_string(value);
}

void ConfigDocument::set_bool(std::string_view section, std::string_view key,
                              bool value) {
  std::string sec(section);
  if (!m_Sections.contains(sec)) {
    m_Sections.emplace(sec, Section{});
    m_SectionOrder.push_back(sec);
  }
  m_Sections[sec][std::string(key)] = value ? "true" : "false";
}

void ConfigDocument::set_string_list(std::string_view section,
                                     std::string_view key,
                                     const std::vector<std::string> &values) {
  std::string sec(section);
  if (!m_Sections.contains(sec)) {
    m_Sections.emplace(sec, Section{});
    m_SectionOrder.push_back(sec);
  }
  std::string encoded = "[";
  for (std::size_t i = 0; i < values.size(); ++i) {
    if (i > 0) {
      encoded += ", ";
    }
    encoded += quote_if_needed(values[i]);
  }
  encoded.push_back(']');
  m_Sections[sec][std::string(key)] = std::move(encoded);
}

} // namespace giraffa::config
