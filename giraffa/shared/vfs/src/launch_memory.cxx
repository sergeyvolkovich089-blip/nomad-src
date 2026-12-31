#include <giraffa/vfs/launch_memory.hxx>

#include <algorithm>
#include <cstdint>
#include <optional>

namespace giraffa::vfs {

namespace {

std::string mode_to_string(SavedWindowMode m) {
  switch (m) {
  case SavedWindowMode::Widget:    return "widget";
  case SavedWindowMode::Maximized: return "maximized";
  case SavedWindowMode::Window:
  default:                         return "window";
  }
}

constexpr char kB64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `state_payload` is opaque app bytes (may contain NUL, quotes, newlines);
/// it is stored base64-encoded so the text ConfigDocument stays byte-safe.
std::string base64_encode(std::string_view in) {
  std::string out;
  out.reserve((in.size() + 2) / 3 * 4);
  std::size_t i = 0;
  for (; i + 2 < in.size(); i += 3) {
    const auto n = (std::uint32_t(std::uint8_t(in[i])) << 16) |
                   (std::uint32_t(std::uint8_t(in[i + 1])) << 8) |
                   std::uint32_t(std::uint8_t(in[i + 2]));
    out += kB64[(n >> 18) & 63];
    out += kB64[(n >> 12) & 63];
    out += kB64[(n >> 6) & 63];
    out += kB64[n & 63];
  }
  if (const auto rem = in.size() - i; rem > 0) {
    std::uint32_t n = std::uint32_t(std::uint8_t(in[i])) << 16;
    if (rem == 2) {
      n |= std::uint32_t(std::uint8_t(in[i + 1])) << 8;
    }
    out += kB64[(n >> 18) & 63];
    out += kB64[(n >> 12) & 63];
    out += rem == 2 ? kB64[(n >> 6) & 63] : '=';
    out += '=';
  }
  return out;
}

std::optional<std::string> base64_decode(std::string_view in) {
  auto val = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  if (in.size() % 4 != 0) {
    return std::nullopt;
  }
  std::string out;
  out.reserve(in.size() / 4 * 3);
  for (std::size_t i = 0; i < in.size(); i += 4) {
    const int a = val(in[i]);
    const int b = val(in[i + 1]);
    const bool pad2 = in[i + 2] == '=';
    const bool pad3 = in[i + 3] == '=';
    const int c = pad2 ? 0 : val(in[i + 2]);
    const int d = pad3 ? 0 : val(in[i + 3]);
    if (a < 0 || b < 0 || c < 0 || d < 0 || (pad2 && !pad3) ||
        ((pad2 || pad3) && i + 4 != in.size())) {
      return std::nullopt;
    }
    const std::uint32_t n = (std::uint32_t(a) << 18) | (std::uint32_t(b) << 12) |
                            (std::uint32_t(c) << 6) | std::uint32_t(d);
    out += char((n >> 16) & 0xFF);
    if (!pad2) out += char((n >> 8) & 0xFF);
    if (!pad3) out += char(n & 0xFF);
  }
  return out;
}

SavedWindowMode mode_from_string(std::string_view s) {
  if (s == "widget") {
    return SavedWindowMode::Widget;
  }
  if (s == "maximized") {
    return SavedWindowMode::Maximized;
  }
  return SavedWindowMode::Window;
}

} // namespace

// ============================================================================
// LaunchMemoryStore
// ============================================================================

void LaunchMemoryStore::record_launch(std::string_view app_id,
                                      std::string_view context) {
  auto &rec = m_Records[std::string(app_id)];
  rec.app_id = std::string(app_id);
  ++rec.launch_count;
  rec.last_used = ++m_LastUsedSeq;
  if (!context.empty()) {
    rec.last_context = std::string(context);
  }
}

void LaunchMemoryStore::update_tabs(std::string_view app_id,
                                    const std::vector<std::string> &tabs) {
  auto &rec = m_Records[std::string(app_id)];
  rec.app_id = std::string(app_id);
  rec.open_tabs = tabs;
}

void LaunchMemoryStore::update_geometry(std::string_view app_id, std::int32_t x,
                                        std::int32_t y, std::uint32_t w,
                                        std::uint32_t h) {
  auto &rec = m_Records[std::string(app_id)];
  rec.app_id = std::string(app_id);
  rec.last_x = x;
  rec.last_y = y;
  rec.last_w = w;
  rec.last_h = h;
}

std::optional<AppLaunchMemory>
LaunchMemoryStore::find(std::string_view app_id) const {
  auto it = m_Records.find(std::string(app_id));
  if (it == m_Records.end()) {
    return std::nullopt;
  }
  return it->second;
}

std::vector<AppLaunchMemory> LaunchMemoryStore::sorted_by_frequency() const {
  std::vector<AppLaunchMemory> out;
  out.reserve(m_Records.size());
  for (const auto &[_, rec] : m_Records) {
    out.push_back(rec);
  }
  std::sort(out.begin(), out.end(),
            [](const AppLaunchMemory &a, const AppLaunchMemory &b) {
              if (a.launch_count != b.launch_count) {
                return a.launch_count > b.launch_count;
              }
              return a.app_id < b.app_id;
            });
  return out;
}

std::vector<std::string>
LaunchMemoryStore::recent_app_ids(std::size_t limit) const {
  std::vector<const AppLaunchMemory *> used;
  for (const auto &[_, rec] : m_Records) {
    if (rec.last_used != 0) {
      used.push_back(&rec);
    }
  }
  std::sort(used.begin(), used.end(),
            [](const AppLaunchMemory *a, const AppLaunchMemory *b) {
              return a->last_used > b->last_used;
            });
  std::vector<std::string> out;
  for (const auto *rec : used) {
    if (out.size() >= limit) {
      break;
    }
    out.push_back(rec->app_id);
  }
  return out;
}

config::ConfigDocument LaunchMemoryStore::to_document() const {
  config::ConfigDocument doc;
  for (const auto &rec : sorted_by_frequency()) {
    const std::string sec = "app." + rec.app_id;
    doc.set_int(sec, "launch_count",
                static_cast<std::int64_t>(rec.launch_count));
    doc.set_int(sec, "last_used", static_cast<std::int64_t>(rec.last_used));
    doc.set_string(sec, "last_context", rec.last_context);
    doc.set_string_list(sec, "open_tabs", rec.open_tabs);
    doc.set_int(sec, "last_x", rec.last_x);
    doc.set_int(sec, "last_y", rec.last_y);
    doc.set_int(sec, "last_w", rec.last_w);
    doc.set_int(sec, "last_h", rec.last_h);
  }
  return doc;
}

void LaunchMemoryStore::load_from_document(const config::ConfigDocument &doc) {
  m_Records.clear();
  m_LastUsedSeq = 0;
  for (const auto &sec : doc.sections()) {
    if (!sec.starts_with("app.") || sec.size() <= 4) {
      continue;
    }
    AppLaunchMemory rec;
    rec.app_id = sec.substr(4);
    rec.launch_count =
        static_cast<std::uint64_t>(std::max<std::int64_t>(
            0, doc.get_int_or(sec, "launch_count", 0)));
    rec.last_used = static_cast<std::uint64_t>(
        std::max<std::int64_t>(0, doc.get_int_or(sec, "last_used", 0)));
    m_LastUsedSeq = std::max(m_LastUsedSeq, rec.last_used);
    rec.last_context = doc.get_string_or(sec, "last_context", "");
    rec.open_tabs = doc.get_string_list(sec, "open_tabs");
    rec.last_x = static_cast<std::int32_t>(doc.get_int_or(sec, "last_x", 120));
    rec.last_y = static_cast<std::int32_t>(doc.get_int_or(sec, "last_y", 60));
    rec.last_w = static_cast<std::uint32_t>(doc.get_int_or(sec, "last_w", 540));
    rec.last_h = static_cast<std::uint32_t>(doc.get_int_or(sec, "last_h", 420));
    m_Records[rec.app_id] = std::move(rec);
  }
}

bool LaunchMemoryStore::save(IVfsBackend &vfs, std::string_view path) const {
  const std::string text = to_document().serialize();
  return vfs.write_bytes(
      path, std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t *>(text.data()),
                text.size()));
}

bool LaunchMemoryStore::load(const IVfsBackend &vfs, std::string_view path) {
  auto bytes = vfs.read_bytes(path);
  if (!bytes) {
    return false;
  }
  config::ConfigDocument doc;
  const std::string_view sv(reinterpret_cast<const char *>(bytes->data()),
                            bytes->size());
  if (!doc.parse(sv)) {
    return false;
  }
  load_from_document(doc);
  return true;
}

// ============================================================================
// ProjectSnapshot (`.giraffa-project` — Native Giraffa Apps Only!)
// ============================================================================

bool ProjectSnapshot::add_window(const NativeWindowSnapshot &win) {
  if (!win.is_native) {
    // Ephemeral external Wayland windows are intentionally excluded.
    return false;
  }
  native_windows.push_back(win);
  return true;
}

std::string ProjectSnapshot::serialize() const {
  config::ConfigDocument doc;
  doc.set_int("project", "format_version", format_version);
  doc.set_string("project", "name", project_name);
  doc.set_string("project", "theme", theme_name);
  doc.set_string("project", "accent", accent_color);
  doc.set_string_list("project", "board_objects", board_object_uris);
  doc.set_string_list("project", "shelf_objects", shelf_object_uris);
  doc.set_int("project", "native_window_count",
              static_cast<std::int64_t>(native_windows.size()));

  for (std::size_t i = 0; i < native_windows.size(); ++i) {
    const auto &w = native_windows[i];
    const std::string sec = "window." + std::to_string(i);
    doc.set_string(sec, "app_id", w.app_id);
    doc.set_string(sec, "title", w.title);
    doc.set_string(sec, "mode", mode_to_string(w.mode));
    doc.set_int(sec, "x", w.x);
    doc.set_int(sec, "y", w.y);
    doc.set_int(sec, "width", w.width);
    doc.set_int(sec, "height", w.height);
    doc.set_string_list(sec, "tabs", w.tabs);
    doc.set_string(sec, "state_schema", w.state_schema);
    doc.set_string(sec, "state_payload_b64", base64_encode(w.state_payload));
    if (!w.restore_command.empty()) {
      doc.set_string(sec, "restore_command", w.restore_command);
    }
  }
  return doc.serialize();
}

std::optional<ProjectSnapshot> ProjectSnapshot::parse(std::string_view text) {
  config::ConfigDocument doc;
  if (!doc.parse(text) || !doc.has("project", "name")) {
    return std::nullopt;
  }

  ProjectSnapshot snap;
  snap.format_version =
      static_cast<std::uint32_t>(doc.get_int_or("project", "format_version", 1));
  snap.project_name = doc.get_string_or("project", "name", "");
  snap.theme_name = doc.get_string_or("project", "theme", "material-dark");
  snap.accent_color = doc.get_string_or("project", "accent", "#7798BD");
  snap.board_object_uris = doc.get_string_list("project", "board_objects");
  snap.shelf_object_uris = doc.get_string_list("project", "shelf_objects");

  const auto max_sections = static_cast<std::int64_t>(doc.sections().size());
  const auto count = std::min<std::int64_t>(
      max_sections,
      std::max<std::int64_t>(0, doc.get_int_or("project", "native_window_count", 0)));
  for (std::int64_t i = 0; i < count; ++i) {
    const std::string sec = "window." + std::to_string(i);
    if (!doc.has(sec, "app_id")) {
      continue;
    }
    NativeWindowSnapshot w;
    w.is_native = true;
    w.app_id = doc.get_string_or(sec, "app_id", "");
    w.title = doc.get_string_or(sec, "title", "");
    w.mode = mode_from_string(doc.get_string_or(sec, "mode", "window"));
    w.x = static_cast<std::int32_t>(doc.get_int_or(sec, "x", 0));
    w.y = static_cast<std::int32_t>(doc.get_int_or(sec, "y", 0));
    w.width = static_cast<std::uint32_t>(
        std::max<std::int64_t>(0, doc.get_int_or(sec, "width", 520)));
    w.height = static_cast<std::uint32_t>(
        std::max<std::int64_t>(0, doc.get_int_or(sec, "height", 400)));
    w.tabs = doc.get_string_list(sec, "tabs");
    w.state_schema = doc.get_string_or(sec, "state_schema", "");
    if (doc.has(sec, "state_payload_b64")) {
      const auto decoded =
          base64_decode(doc.get_string_or(sec, "state_payload_b64", ""));
      w.state_payload = decoded.value_or(std::string{});
    } else {
      // Legacy plain-text payload (format written before base64 encoding).
      w.state_payload = doc.get_string_or(sec, "state_payload", "");
    }
    w.restore_command = doc.get_string_or(sec, "restore_command", "");
    snap.native_windows.push_back(std::move(w));
  }
  return snap;
}

bool ProjectSnapshot::save_to_vfs(IVfsBackend &vfs,
                                  std::string_view file_path) const {
  const std::string text = serialize();
  return vfs.write_bytes(
      file_path, std::span<const std::uint8_t>(
                     reinterpret_cast<const std::uint8_t *>(text.data()),
                     text.size()));
}

std::optional<ProjectSnapshot>
ProjectSnapshot::load_from_vfs(const IVfsBackend &vfs,
                               std::string_view file_path) {
  auto bytes = vfs.read_bytes(file_path);
  if (!bytes) {
    return std::nullopt;
  }
  return parse(std::string_view(reinterpret_cast<const char *>(bytes->data()),
                                bytes->size()));
}

} // namespace giraffa::vfs
