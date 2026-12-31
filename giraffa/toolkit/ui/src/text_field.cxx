#include <giraffa/ui/text_field.hxx>

#include <algorithm>
#include <stdexcept>

namespace giraffa::ui {
namespace {

bool continues(char c) noexcept { return (static_cast<unsigned char>(c) & 0xC0U) == 0x80U; }

std::size_t before(const std::string &s, std::size_t at) noexcept {
  if (at == 0) return 0;
  do --at;
  while (at > 0 && continues(s[at]));
  return at;
}

std::size_t after(const std::string &s, std::size_t at) noexcept {
  if (at >= s.size()) return s.size();
  do ++at;
  while (at < s.size() && continues(s[at]));
  return at;
}

} // namespace

Key key_of(std::uint32_t hid, std::uint32_t modifiers) noexcept {
  constexpr std::uint32_t kShift = 1U; // input::ModShift
  switch (hid) {
  case 0x28:
  case 0x58: return Key::Enter;
  case 0x29: return Key::Escape;
  case 0x2A: return Key::Backspace;
  case 0x2B: return (modifiers & kShift) != 0 ? Key::BackTab : Key::Tab;
  case 0x4A: return Key::Home;
  case 0x4C: return Key::Delete;
  case 0x4D: return Key::End;
  case 0x4F: return Key::Right;
  case 0x50: return Key::Left;
  case 0x51: return Key::Down;
  case 0x52: return Key::Up;
  default: return Key::Other;
  }
}

std::string escape_html(std::string_view text) {
  std::string out;
  out.reserve(text.size() + 8);
  for (const char c : text) {
    switch (c) {
    case '&': out += "&amp;"; break;
    case '<': out += "&lt;"; break;
    case '>': out += "&gt;"; break;
    case '"': out += "&quot;"; break;
    default: out.push_back(c); break;
    }
  }
  return out;
}

void TextField::set_text(std::string text) {
  m_Text = std::move(text);
  m_Caret = m_Text.size();
}

bool TextField::type(std::string_view utf8) {
  if (utf8.empty() || m_Text.size() + utf8.size() > m_Options.limit) return false;
  for (const char c : utf8) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte < 0x20U || byte == 0x7FU) return false;
  }
  m_Text.insert(m_Caret, utf8);
  m_Caret += utf8.size();
  return true;
}

bool TextField::key(Key key) {
  const std::size_t was = m_Caret;
  switch (key) {
  case Key::Left: m_Caret = before(m_Text, m_Caret); break;
  case Key::Right: m_Caret = after(m_Text, m_Caret); break;
  case Key::Home: m_Caret = 0; break;
  case Key::End: m_Caret = m_Text.size(); break;
  case Key::Backspace:
    m_Caret = before(m_Text, was);
    m_Text.erase(m_Caret, was - m_Caret);
    break;
  case Key::Delete: {
    const std::size_t end = after(m_Text, was);
    m_Text.erase(was, end - was);
    return end != was;
  }
  default: return false;
  }
  return m_Caret != was;
}

std::string TextField::html(std::string_view id, bool focused, std::string_view state) const {
  const auto shown = [&](std::string_view part) {
    if (!m_Options.secret) return escape_html(part);
    std::string dots;
    for (const char c : part) {
      if (!continues(c)) dots += "\u2022";
    }
    return dots;
  };
  std::string out = "<div id=\"" + escape_html(id) + "\" class=\"g-input";
  if (focused) out += " focused";
  if (!state.empty()) out += " " + std::string(state);
  out += "\">";
  const std::string_view text = m_Text;
  if (!focused) {
    out += text.empty() ? "<span class=\"g-input-empty\">" + escape_html(m_Options.placeholder) + "</span>"
                        : "<span class=\"g-input-text\">" + shown(text) + "</span>";
  } else {
    // No empty spans: they have no height of a line in the layout.
    if (m_Caret > 0) out += "<span class=\"g-input-text\">" + shown(text.substr(0, m_Caret)) + "</span>";
    out += "<span class=\"g-caret\"></span>";
    if (m_Caret < text.size()) out += "<span class=\"g-input-text\">" + shown(text.substr(m_Caret)) + "</span>";
    if (text.empty()) out += "<span class=\"g-input-empty\">" + escape_html(m_Options.placeholder) + "</span>";
  }
  return out + "</div>";
}

TextField &Form::add(std::string id, TextField::Options options) {
  return m_Fields.emplace_back(std::move(id), TextField(std::move(options))).second;
}

void Form::clear() noexcept {
  m_Fields.clear();
  m_Focus.reset();
}

std::size_t Form::find(std::string_view id) const noexcept {
  const auto it = std::find_if(m_Fields.begin(), m_Fields.end(), [&](const auto &f) { return f.first == id; });
  return static_cast<std::size_t>(it - m_Fields.begin());
}

bool Form::has(std::string_view id) const noexcept { return find(id) < m_Fields.size(); }

TextField &Form::operator[](std::string_view id) {
  const std::size_t at = find(id);
  if (at == m_Fields.size()) throw std::out_of_range("no such field: " + std::string(id));
  return m_Fields[at].second;
}

const TextField &Form::operator[](std::string_view id) const { return const_cast<Form &>(*this)[id]; }

std::string_view Form::focused() const noexcept {
  return m_Focus ? std::string_view(m_Fields[*m_Focus].first) : std::string_view();
}

void Form::focus(std::string_view id) noexcept {
  const std::size_t at = find(id);
  m_Focus = at < m_Fields.size() ? std::optional(at) : std::nullopt;
}

bool Form::click(std::string_view target) {
  const auto was = m_Focus;
  focus(target);
  return m_Focus != was;
}

bool Form::key(Key key) {
  if (!m_Focus) return false;
  const std::size_t n = m_Fields.size();
  if (key == Key::Tab || key == Key::BackTab) {
    m_Focus = (*m_Focus + (key == Key::Tab ? 1 : n - 1)) % n;
    return n > 1;
  }
  if (key == Key::Escape) {
    m_Focus.reset();
    return true;
  }
  return m_Fields[*m_Focus].second.key(key);
}

bool Form::type(std::string_view utf8) { return m_Focus && m_Fields[*m_Focus].second.type(utf8); }

std::string Form::html(std::string_view id, std::string_view state) const {
  return (*this)[id].html(id, id == focused(), state);
}

} // namespace giraffa::ui
