#include <foundation/json.hxx>

#include <array>
#include <charconv>
#include <cmath>
#include <cstdio>

namespace foundation {

namespace {

constexpr std::string_view kBase64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Deeper than any honest document, shallower than the stack.
constexpr int kDepth = 200;

class Parser {
public:
  explicit Parser(std::string_view text) : m_Text(text) {}

  Result<Value> run() {
    Value out;
    space();
    if (value(out, 0)) {
      space();
      if (m_At == m_Text.size()) return out;
      fail("something follows the document");
    }
    std::size_t line = 1, column = 1;
    for (std::size_t i = 0; i < m_At && i < m_Text.size(); ++i) {
      if (m_Text[i] == '\n') {
        ++line;
        column = 1;
      } else if ((static_cast<unsigned char>(m_Text[i]) & 0xC0) != 0x80) {
        ++column;
      }
    }
    return Error{Error::Kind::BadData, m_Why,
                 "line " + std::to_string(line) + ", column " + std::to_string(column)};
  }

private:
  bool fail(const char *why) {
    if (m_Why.empty()) m_Why = why;
    return false;
  }
  void space() {
    while (m_At < m_Text.size() && (m_Text[m_At] == ' ' || m_Text[m_At] == '\t' || m_Text[m_At] == '\n' ||
                                    m_Text[m_At] == '\r')) {
      ++m_At;
    }
  }
  bool take(char c) {
    if (m_At >= m_Text.size() || m_Text[m_At] != c) return false;
    ++m_At;
    return true;
  }
  bool word(std::string_view w) {
    if (!m_Text.substr(m_At).starts_with(w)) return fail("not a JSON value");
    m_At += w.size();
    return true;
  }

  bool value(Value &out, int depth) {
    if (depth > kDepth) return fail("nested too deeply");
    if (m_At >= m_Text.size()) return fail("the document ends too early");
    switch (m_Text[m_At]) {
    case '{': return dict(out, depth);
    case '[': return array(out, depth);
    case '"': {
      std::string s;
      if (!string(s)) return false;
      out = std::move(s);
      return true;
    }
    case 't': out = true; return word("true");
    case 'f': out = false; return word("false");
    case 'n': out = nullptr; return word("null");
    default: return number(out);
    }
  }

  bool dict(Value &out, int depth) {
    ++m_At;
    Dict held;
    space();
    if (!take('}')) {
      do {
        space();
        std::string key;
        if (m_At >= m_Text.size() || m_Text[m_At] != '"') return fail("a key in quotes is missing");
        if (!string(key)) return false;
        space();
        if (!take(':')) return fail("\":\" is missing");
        space();
        if (!value(held[key], depth + 1)) return false;
        space();
      } while (take(','));
      if (!take('}')) return fail("\"}\" is missing");
    }
    out = std::move(held);
    return true;
  }

  bool array(Value &out, int depth) {
    ++m_At;
    Array held;
    space();
    if (!take(']')) {
      do {
        space();
        if (!value(held.emplace_back(), depth + 1)) return false;
        space();
      } while (take(','));
      if (!take(']')) return fail("\"]\" is missing");
    }
    out = std::move(held);
    return true;
  }

  bool hex4(std::uint32_t &code) {
    if (m_Text.size() - m_At < 4) return fail("an unfinished \\u");
    const char *p = m_Text.data() + m_At;
    const auto r = std::from_chars(p, p + 4, code, 16);
    if (r.ec != std::errc{} || r.ptr != p + 4) return fail("not a \\u number");
    m_At += 4;
    return true;
  }

  static void utf8(std::string &out, std::uint32_t c) {
    if (c < 0x80) {
      out += static_cast<char>(c);
    } else if (c < 0x800) {
      out += static_cast<char>(0xC0 | c >> 6);
      out += static_cast<char>(0x80 | (c & 0x3F));
    } else if (c < 0x10000) {
      out += static_cast<char>(0xE0 | c >> 12);
      out += static_cast<char>(0x80 | (c >> 6 & 0x3F));
      out += static_cast<char>(0x80 | (c & 0x3F));
    } else {
      out += static_cast<char>(0xF0 | c >> 18);
      out += static_cast<char>(0x80 | (c >> 12 & 0x3F));
      out += static_cast<char>(0x80 | (c >> 6 & 0x3F));
      out += static_cast<char>(0x80 | (c & 0x3F));
    }
  }

  bool string(std::string &out) {
    ++m_At;
    for (;;) {
      if (m_At >= m_Text.size()) return fail("the text has no closing quote");
      const char c = m_Text[m_At];
      if (c == '"') {
        ++m_At;
        return true;
      }
      if (static_cast<unsigned char>(c) < 0x20) return fail("a control character inside a text");
      ++m_At;
      if (c != '\\') {
        out += c;
        continue;
      }
      if (m_At >= m_Text.size()) return fail("the text has no closing quote");
      switch (m_Text[m_At++]) {
      case '"': out += '"'; break;
      case '\\': out += '\\'; break;
      case '/': out += '/'; break;
      case 'b': out += '\b'; break;
      case 'f': out += '\f'; break;
      case 'n': out += '\n'; break;
      case 'r': out += '\r'; break;
      case 't': out += '\t'; break;
      case 'u': {
        std::uint32_t code = 0;
        if (!hex4(code)) return false;
        if (code >= 0xD800 && code < 0xDC00) {
          std::uint32_t low = 0;
          if (!take('\\') || !take('u')) return fail("half of a \\u pair");
          if (!hex4(low)) return false;
          if (low < 0xDC00 || low > 0xDFFF) return fail("half of a \\u pair");
          code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
        } else if (code >= 0xDC00 && code < 0xE000) {
          return fail("half of a \\u pair");
        }
        utf8(out, code);
        break;
      }
      default: return fail("an unknown escape");
      }
    }
  }

  bool number(Value &out) {
    const std::size_t from = m_At;
    auto digits = [&] {
      const std::size_t first = m_At;
      while (m_At < m_Text.size() && m_Text[m_At] >= '0' && m_Text[m_At] <= '9') ++m_At;
      return m_At - first;
    };
    (void)take('-');
    const std::size_t lead = m_At;
    const std::size_t whole = digits();
    if (whole == 0) {
      m_At = from;
      return fail("not a JSON value");
    }
    if (whole > 1 && m_Text[lead] == '0') {
      m_At = lead;
      return fail("a number with a leading zero");
    }
    bool real = false;
    if (take('.')) {
      real = true;
      if (digits() == 0) return fail("a number without digits after the point");
    }
    if (m_At < m_Text.size() && (m_Text[m_At] == 'e' || m_Text[m_At] == 'E')) {
      real = true;
      ++m_At;
      if (!take('+')) (void)take('-');
      if (digits() == 0) return fail("a number without an exponent");
    }
    const std::string_view text = m_Text.substr(from, m_At - from);
    if (!real) {
      std::int64_t n = 0;
      if (std::from_chars(text.data(), text.data() + text.size(), n).ec == std::errc{}) {
        out = n;
        return true;
      }
    }
    out = std::strtod(std::string(text).c_str(), nullptr);
    return true;
  }

  std::string_view m_Text;
  std::size_t m_At = 0;
  std::string m_Why;
};

void quote(std::string &out, std::string_view s) {
  out += '"';
  for (const char c : s) {
    switch (c) {
    case '"': out += "\\\""; break;
    case '\\': out += "\\\\"; break;
    case '\n': out += "\\n"; break;
    case '\r': out += "\\r"; break;
    case '\t': out += "\\t"; break;
    default:
      if (static_cast<unsigned char>(c) < 0x20) {
        char buf[8];
        std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(c));
        out += buf;
      } else {
        out += c;
      }
    }
  }
  out += '"';
}

void put(std::string &out, const Value &v, bool pretty, int depth) {
  const auto line = [&](int d) {
    if (!pretty) return;
    out += '\n';
    out.append(static_cast<std::size_t>(d) * 2, ' ');
  };
  switch (v.type()) {
  case Value::Type::Null:
  case Value::Type::Object: out += "null"; break;
  case Value::Type::Bool: out += *v.boolean() ? "true" : "false"; break;
  case Value::Type::Int: out += std::to_string(*v.integer()); break;
  case Value::Type::Real: {
    const double d = *v.real();
    if (!std::isfinite(d)) {
      out += "null";
      break;
    }
    // The shortest text that is the same number, and still a real one.
    char buf[40];
    for (int precision = 15; precision <= 17; ++precision) {
      std::snprintf(buf, sizeof buf, "%.*g", precision, d);
      if (std::strtod(buf, nullptr) == d) break;
    }
    out += buf;
    if (std::string_view(buf).find_first_of(".e") == std::string_view::npos) out += ".0";
    break;
  }
  case Value::Type::Text: quote(out, *v.text()); break;
  case Value::Type::Data: quote(out, base64(*v.data())); break;
  case Value::Type::Date: quote(out, v.date()->iso()); break;
  case Value::Type::Array: {
    out += '[';
    bool first = true;
    for (const auto &item : *v.array()) {
      if (!first) out += ',';
      first = false;
      line(depth + 1);
      put(out, item, pretty, depth + 1);
    }
    if (!first) line(depth);
    out += ']';
    break;
  }
  case Value::Type::Dict: {
    out += '{';
    bool first = true;
    for (const auto &[key, item] : *v.dict()) {
      if (!first) out += ',';
      first = false;
      line(depth + 1);
      quote(out, key);
      out += pretty ? ": " : ":";
      put(out, item, pretty, depth + 1);
    }
    if (!first) line(depth);
    out += '}';
    break;
  }
  }
}

} // namespace

Result<Value> json::parse(std::string_view text) {
  if (text.starts_with("\xEF\xBB\xBF")) text.remove_prefix(3);
  return Parser(text).run();
}

std::string json::write(const Value &value, bool pretty) {
  std::string out;
  put(out, value, pretty, 0);
  if (pretty) out += '\n';
  return out;
}

std::string base64(const Data &bytes) {
  std::string out;
  out.reserve((bytes.size() + 2) / 3 * 4);
  for (std::size_t i = 0; i < bytes.size(); i += 3) {
    const std::size_t n = std::min<std::size_t>(3, bytes.size() - i);
    std::uint32_t word = 0;
    for (std::size_t k = 0; k < 3; ++k) word = word << 8 | (k < n ? bytes[i + k] : 0U);
    for (std::size_t k = 0; k < 4; ++k) out += k <= n ? kBase64[word >> (18 - 6 * k) & 63] : '=';
  }
  return out;
}

Result<Data> parse_base64(std::string_view text) {
  const auto bad = [] { return Error{Error::Kind::BadData, "not base64", {}}; };
  if (text.size() % 4 != 0) return bad();
  std::size_t pad = 0;
  while (pad < 2 && pad < text.size() && text[text.size() - 1 - pad] == '=') ++pad;
  Data out;
  out.reserve(text.size() / 4 * 3);
  std::uint32_t word = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    const auto at = i < text.size() - pad ? kBase64.find(text[i]) : 0;
    if (at == std::string_view::npos) return bad();
    word = word << 6 | static_cast<std::uint32_t>(at);
    if (i % 4 == 3) {
      const std::size_t n = i + 1 == text.size() ? 3 - pad : 3;
      for (std::size_t k = 0; k < n; ++k) out.push_back(static_cast<std::uint8_t>(word >> (16 - 8 * k)));
      word = 0;
    }
  }
  return out;
}

} // namespace foundation
