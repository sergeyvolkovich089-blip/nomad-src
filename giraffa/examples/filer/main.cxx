#include "apps_view.hxx"
#include "folder_art.hxx"

#include <giraffa/apps/app_registry.hxx>
#include <giraffa/apps/app_resources.hxx>
#include <giraffa/config/session_config.hxx>
#include <giraffa/config/settings_registry.hxx>
#include <giraffa/display/connection.hxx>
#include <giraffa/display/surface.hxx>
#include <giraffa/objects/presentations.hxx>
#include <giraffa/vfs/launch_memory.hxx>
#include <giraffa/vfs/thumbnail_backend.hxx>
#include <giraffa/vfs/trash_policy.hxx>
#include <giraffa/vfs/vfs_backend.hxx>

#if defined(GIRAFFA_HAS_SESSION_IPC)
#include <giraffa/ipc/session_transport.hxx>
#endif

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace giraffa;

enum class ViewMode { Grid, List };
enum class SortMode { Name, Size, Type };
enum class FilterMode { All, Folders, Code, Docs, Images };

struct PlaceItem {
  std::string label;
  std::string path;
  std::string icon_kind; // "home" | "work" | "folder" | "root"
};

std::filesystem::path resolve_project_path(std::string_view raw) {
  std::filesystem::path p(raw);
  std::error_code ec;
  if (p.is_absolute() || (!raw.empty() && std::filesystem::exists(p, ec))) {
    return p;
  }
  return std::filesystem::path(GIRAFFA_PROJECT_ROOT) / p;
}

std::string to_lower_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::string to_upper_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    out.push_back(static_cast<char>(std::toupper(c)));
  }
  return out;
}

std::string escape_html(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (char c : s) {
    switch (c) {
    case '&': out += "&amp;"; break;
    case '<': out += "&lt;"; break;
    case '>': out += "&gt;"; break;
    case '"': out += "&quot;"; break;
    default:  out.push_back(c); break;
    }
  }
  return out;
}

std::string truncate_utf8(std::string_view s, std::size_t max_chars) {
  std::size_t chars = 0;
  std::size_t i = 0;
  while (i < s.size()) {
    if (chars == max_chars) {
      return std::string(s.substr(0, i)) + "\xE2\x80\xA6";
    }
    const unsigned char c = static_cast<unsigned char>(s[i]);
    std::size_t step = 1;
    if ((c & 0xE0) == 0xC0) step = 2;
    else if ((c & 0xF0) == 0xE0) step = 3;
    else if ((c & 0xF8) == 0xF0) step = 4;
    i = std::min(s.size(), i + step);
    ++chars;
  }
  return std::string(s);
}

std::string format_bytes(std::uint64_t bytes) {
  char buf[32];
  if (bytes < 1024) {
    std::snprintf(buf, sizeof(buf), "%llu B",
                  static_cast<unsigned long long>(bytes));
  } else if (bytes < 1024ULL * 1024ULL) {
    std::snprintf(buf, sizeof(buf), "%.1f KB",
                  static_cast<double>(bytes) / 1024.0);
  } else if (bytes < 1024ULL * 1024ULL * 1024ULL) {
    std::snprintf(buf, sizeof(buf), "%.1f MB",
                  static_cast<double>(bytes) / (1024.0 * 1024.0));
  } else {
    std::snprintf(buf, sizeof(buf), "%.2f GB",
                  static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0));
  }
  return buf;
}

struct FileVisual {
  const char *category; // "folder" | "code" | "doc" | "image" | "audio" | "config" | "project" | "file"
  const char *color;
  std::string kind_label;
  std::string ext_tag;
  bool text_preview = false;
  bool is_image = false;
};

FileVisual classify_entry(const vfs::DirEntry &e) {
  if (e.kind == vfs::EntryKind::Directory) {
    return FileVisual{"folder", "#EAD39C", "Folder", "DIR", false, false};
  }
  const std::string ext =
      to_lower_ascii(std::filesystem::path(e.name).extension().string());
  const std::string tag =
      ext.size() > 1 ? to_upper_ascii(ext.substr(1, 5)) : "FILE";
  const std::string lower_name = to_lower_ascii(e.name);

  if (ext == ".png" || ext == ".jpg" || ext == ".jpeg" || ext == ".bmp" ||
      ext == ".svg" || ext == ".webp" || ext == ".ppm" ||
      e.mime_type.starts_with("image/")) {
    return FileVisual{"image", "#7DC399",
                      ext == ".svg" ? "SVG Vector" : "Image", tag, false, true};
  }
  if (e.mime_type.starts_with("audio/")) {
    return FileVisual{"audio", "#C79AD6", "Sound", tag, false, false};
  }
  if (ext == ".giraffa-project" || e.mime_type == "giraffa/project.snapshot") {
    return FileVisual{"project", "#7798BD", "Project", "PROJ", false, false};
  }
  if (ext == ".cxx" || ext == ".cpp" || ext == ".cc") {
    return FileVisual{"code", "#ADA8CE", "C++ Source", tag, true, false};
  }
  if (ext == ".hxx" || ext == ".hpp" || ext == ".h") {
    return FileVisual{"code", "#ADA8CE", "C/C++ Header", tag, true, false};
  }
  if (ext == ".c") {
    return FileVisual{"code", "#ADA8CE", "C Source", "C", true, false};
  }
  if (ext == ".py" || ext == ".rs" || ext == ".js" || ext == ".ts" ||
      ext == ".sh" || ext == ".cmake" || ext == ".fbs" ||
      lower_name == "cmakelists.txt") {
    std::string lbl = "Script";
    if (ext == ".py") lbl = "Python";
    else if (ext == ".rs") lbl = "Rust";
    else if (ext == ".cmake" || lower_name == "cmakelists.txt") lbl = "CMake";
    else if (ext == ".fbs") lbl = "Schema";
    return FileVisual{"code", "#ADA8CE", lbl,
                      lower_name == "cmakelists.txt" ? "CMAKE" : tag, true, false};
  }
  if (ext == ".md" || ext == ".markdown") {
    return FileVisual{"doc", "#8CC7A0", "Markdown", "MD", true, false};
  }
  if (ext == ".txt" || ext == ".log" || lower_name == "license" ||
      lower_name == "readme") {
    return FileVisual{"doc", "#8CC7A0", "Text", tag == "FILE" ? "TXT" : tag,
                      true, false};
  }
  if (ext == ".html" || ext == ".htm" || ext == ".css" || ext == ".json" ||
      ext == ".conf" || ext == ".toml" || ext == ".yaml" || ext == ".yml" ||
      ext == ".xml" || ext == ".giraffa-app") {
    std::string lbl = "Config";
    if (ext == ".html" || ext == ".htm") lbl = "HTML";
    else if (ext == ".css") lbl = "Stylesheet";
    else if (ext == ".json") lbl = "JSON";
    else if (ext == ".giraffa-app") lbl = "App Manifest";
    return FileVisual{"config", "#E5B887", lbl, tag, true, false};
  }
  return FileVisual{"file", "#96A3B8", tag == "FILE" ? "File" : (tag + " File"),
                    tag, false, false};
}

std::string svg_icon(std::string_view kind, std::string_view color, int px) {
  std::ostringstream s;
  s << "<svg width=\"" << px << "\" height=\"" << px
    << "\" viewBox=\"0 0 24 24\" xmlns=\"http://www.w3.org/2000/svg\">";
  if (kind == "folder") {
    s << "<path d=\"M2 6C2 4.9 2.9 4 4 4H9.2L11.2 6.5H20C21.1 6.5 22 7.4 22 8.5V18C22 19.1 21.1 20 20 20H4C2.9 20 2 19.1 2 18V6Z\" fill=\""
      << color << "\" fill-opacity=\"0.88\"/>"
      << "<path d=\"M2 9.5H22V18C22 19.1 21.1 20 20 20H4C2.9 20 2 19.1 2 18V9.5Z\" fill=\""
      << color << "\"/>";
  } else if (kind == "home") {
    s << "<path d=\"M4 11L12 4L20 11V19C20 19.6 19.6 20 19 20H14.5V14.5H9.5V20H5C4.4 20 4 19.6 4 19V11Z\" fill=\"none\" stroke=\""
      << color << "\" stroke-width=\"1.8\" stroke-linejoin=\"round\"/>";
  } else if (kind == "work") {
    s << "<rect x=\"3\" y=\"4\" width=\"8\" height=\"7\" rx=\"1.5\" fill=\""
      << color << "\"/><rect x=\"13\" y=\"4\" width=\"8\" height=\"7\" rx=\"1.5\" fill=\""
      << color << "\" fill-opacity=\"0.6\"/><rect x=\"3\" y=\"13\" width=\"18\" height=\"7\" rx=\"1.5\" fill=\""
      << color << "\" fill-opacity=\"0.4\"/>";
  } else if (kind == "root") {
    s << "<rect x=\"3\" y=\"6\" width=\"18\" height=\"12\" rx=\"2\" fill=\"none\" stroke=\""
      << color << "\" stroke-width=\"1.8\"/><circle cx=\"7.5\" cy=\"12\" r=\"1.5\" fill=\""
      << color << "\"/><line x1=\"11\" y1=\"12\" x2=\"17\" y2=\"12\" stroke=\""
      << color << "\" stroke-width=\"1.8\"/>";
  } else if (kind == "code") {
    s << "<path d=\"M8.5 7L3.5 12L8.5 17\" fill=\"none\" stroke=\"" << color
      << "\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>"
      << "<path d=\"M15.5 7L20.5 12L15.5 17\" fill=\"none\" stroke=\"" << color
      << "\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>"
      << "<line x1=\"13.5\" y1=\"5.5\" x2=\"10.5\" y2=\"18.5\" stroke=\""
      << color << "\" stroke-width=\"1.8\" stroke-linecap=\"round\"/>";
  } else if (kind == "doc") {
    s << "<path d=\"M5 3H14L19 8V20C19 20.6 18.6 21 18 21H5C4.4 21 4 20.6 4 20V4C4 3.4 4.4 3 5 3Z\" fill=\"none\" stroke=\""
      << color << "\" stroke-width=\"1.8\" stroke-linejoin=\"round\"/>"
      << "<line x1=\"8\" y1=\"11\" x2=\"15\" y2=\"11\" stroke=\"" << color
      << "\" stroke-width=\"1.6\" stroke-linecap=\"round\"/>"
      << "<line x1=\"8\" y1=\"14.5\" x2=\"15\" y2=\"14.5\" stroke=\"" << color
      << "\" stroke-width=\"1.6\" stroke-linecap=\"round\"/>"
      << "<line x1=\"8\" y1=\"18\" x2=\"12\" y2=\"18\" stroke=\"" << color
      << "\" stroke-width=\"1.6\" stroke-linecap=\"round\"/>";
  } else if (kind == "image") {
    s << "<rect x=\"3\" y=\"5\" width=\"18\" height=\"14\" rx=\"2\" fill=\"none\" stroke=\""
      << color << "\" stroke-width=\"1.8\"/>"
      << "<circle cx=\"8.5\" cy=\"9.5\" r=\"1.6\" fill=\"" << color << "\"/>"
      << "<path d=\"M4.5 17L9.5 12L13 15.5L15.8 12.5L19.5 17\" fill=\"none\" stroke=\""
      << color << "\" stroke-width=\"1.6\" stroke-linejoin=\"round\"/>";
  } else if (kind == "audio") {
    s << "<path d=\"M9 17.5V6L19 4V15.5\" fill=\"none\" stroke=\"" << color
      << "\" stroke-width=\"1.8\" stroke-linejoin=\"round\"/>"
      << "<circle cx=\"6.5\" cy=\"17.5\" r=\"2.6\" fill=\"" << color << "\"/>"
      << "<circle cx=\"16.5\" cy=\"15.5\" r=\"2.6\" fill=\"" << color << "\"/>";
  } else if (kind == "config") {
    s << "<line x1=\"4\" y1=\"7\" x2=\"20\" y2=\"7\" stroke=\"" << color
      << "\" stroke-width=\"1.8\" stroke-linecap=\"round\"/>"
      << "<circle cx=\"9\" cy=\"7\" r=\"2.2\" fill=\"" << color << "\"/>"
      << "<line x1=\"4\" y1=\"12\" x2=\"20\" y2=\"12\" stroke=\"" << color
      << "\" stroke-width=\"1.8\" stroke-linecap=\"round\"/>"
      << "<circle cx=\"15.5\" cy=\"12\" r=\"2.2\" fill=\"" << color << "\"/>"
      << "<line x1=\"4\" y1=\"17\" x2=\"20\" y2=\"17\" stroke=\"" << color
      << "\" stroke-width=\"1.8\" stroke-linecap=\"round\"/>"
      << "<circle cx=\"11\" cy=\"17\" r=\"2.2\" fill=\"" << color << "\"/>";
  } else if (kind == "project") {
    s << "<polygon points=\"12,3 21,8 12,13 3,8\" fill=\"" << color
      << "\" fill-opacity=\"0.85\"/>"
      << "<path d=\"M3 13L12 18L21 13\" fill=\"none\" stroke=\"" << color
      << "\" stroke-width=\"1.8\" stroke-linejoin=\"round\"/>"
      << "<path d=\"M3 17L12 22L21 17\" fill=\"none\" stroke=\"" << color
      << "\" stroke-width=\"1.5\" stroke-linejoin=\"round\" stroke-opacity=\"0.7\"/>";
  } else {
    s << "<path d=\"M5 3H14L19 8V20C19 20.6 18.6 21 18 21H5C4.4 21 4 20.6 4 20V4C4 3.4 4.4 3 5 3Z\" fill=\"none\" stroke=\""
      << color << "\" stroke-width=\"1.8\" stroke-linejoin=\"round\"/>"
      << "<path d=\"M14 3V8H19\" fill=\"none\" stroke=\"" << color
      << "\" stroke-width=\"1.6\" stroke-linejoin=\"round\"/>";
  }
  s << "</svg>";
  return s.str();
}

std::vector<std::string> read_text_snippet(const std::string &path,
                                           std::uint64_t size_bytes,
                                           std::size_t max_lines,
                                           std::size_t max_cols) {
  std::vector<std::string> lines;
  if (size_bytes == 0 || size_bytes > 1024ULL * 1024ULL) {
    return lines;
  }
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) {
    return lines;
  }
  char buf[512];
  ifs.read(buf, sizeof(buf));
  const std::streamsize n = ifs.gcount();
  if (n <= 0) {
    return lines;
  }
  std::string cur;
  for (std::streamsize i = 0; i < n && lines.size() < max_lines; ++i) {
    const unsigned char c = static_cast<unsigned char>(buf[i]);
    if (c == '\0') {
      return {}; // binary
    }
    if (c == '\r') {
      continue;
    }
    if (c == '\n') {
      if (!cur.empty() || !lines.empty()) {
        lines.push_back(truncate_utf8(cur, max_cols));
      }
      cur.clear();
    } else if (c == '\t') {
      cur += "  ";
    } else if (c >= 0x20) {
      cur.push_back(static_cast<char>(c));
    }
  }
  if (!cur.empty() && lines.size() < max_lines) {
    lines.push_back(truncate_utf8(cur, max_cols));
  }
  return lines;
}

bool matches_filter(const vfs::DirEntry &e, const FileVisual &fv, FilterMode f) {
  switch (f) {
  case FilterMode::All:     return true;
  case FilterMode::Folders: return e.kind == vfs::EntryKind::Directory;
  case FilterMode::Code:    return std::string_view(fv.category) == "code" ||
                                   std::string_view(fv.category) == "config";
  case FilterMode::Docs:    return std::string_view(fv.category) == "doc";
  case FilterMode::Images:  return fv.is_image;
  }
  return true;
}

std::vector<PlaceItem> build_places(const std::string &workspace_root) {
  std::vector<PlaceItem> places;
  auto add_if_exists = [&](std::string label, const std::filesystem::path &p,
                           std::string icon) {
    std::error_code ec;
    if (!p.empty() && std::filesystem::is_directory(p, ec)) {
      const std::string abs = std::filesystem::weakly_canonical(p, ec).string();
      const std::string final_p = abs.empty() ? p.string() : abs;
      for (const auto &ex : places) {
        if (ex.path == final_p) return;
      }
      places.push_back(PlaceItem{std::move(label), final_p, std::move(icon)});
    }
  };
  add_if_exists("Workspace", workspace_root, "work");
  if (const char *home = std::getenv("HOME"); home && home[0] != '\0') {
    const std::filesystem::path hp(home);
    add_if_exists("Home", hp, "home");
    add_if_exists("Desktop", hp / "Desktop", "folder");
    add_if_exists("Documents", hp / "Documents", "folder");
    add_if_exists("Downloads", hp / "Downloads", "folder");
    add_if_exists("Pictures", hp / "Pictures", "image");
  }
  add_if_exists("Root /", "/", "root");
  return places;
}

struct FilerState {
  std::string workspace_root;
  std::string current_dir;
  std::vector<std::string> back_stack;
  std::vector<std::string> forward_stack;
  std::string selected_path;
  std::string selected_category;
  std::string status_note;
  bool apps_mode = false;
  ViewMode view = ViewMode::Grid;
  SortMode sort = SortMode::Name;
  FilterMode filter = FilterMode::All;
  bool show_hidden = false;
  bool view_menu = false;      // sort / hidden / grid-list line is open
  bool opened_as_apps = false; // offer the way back to the Apps view
  // Powerbox pick mode (--pick=<token>): Filer is the system's file picker.
  std::string pick_token;
  std::string pick_title;
  std::vector<std::string> pick_accept; // MIME patterns, empty = any file
  bool pick_folder = false;
  [[nodiscard]] bool picking() const noexcept { return !pick_token.empty(); }
};

/// "image/*" matches "image/png"; exact types match themselves.
bool mime_matches(std::string_view mime, std::string_view pattern) {
  if (pattern == "*" || pattern == "*/*") return true;
  if (pattern.ends_with("/*")) return mime.starts_with(pattern.substr(0, pattern.size() - 1));
  return mime == pattern;
}

/// Whether `e` can be the answer of the current pick.
bool pick_accepts(const FilerState &st, const vfs::DirEntry &e) {
  if (st.pick_folder) return e.kind == vfs::EntryKind::Directory;
  if (e.kind == vfs::EntryKind::Directory) return false;
  if (st.pick_accept.empty()) return true;
  const std::string mime =
      e.mime_type.empty() ? vfs::infer_mime_type(e.name, e.kind) : e.mime_type;
  for (const auto &p : st.pick_accept) {
    if (mime_matches(mime, p)) return true;
  }
  return false;
}

constexpr std::string_view kFilerCss = R"(
.nav-btn {
  padding: 3px 7px;
  border-radius: 4px;
  color: var(--giraffa-fg);
  font-size: var(--giraffa-text-body, 12px);
}
.nav-btn:hover { background: var(--giraffa-surface-hover); }
.nav-btn.disabled { opacity: 0.3; }
.breadcrumbs {
  display: flex;
  flex-direction: row;
  flex-wrap: nowrap;
  align-items: center;
  white-space: nowrap;
  overflow: hidden;
}
.crumb {
  padding: 2px 5px;
  border-radius: 3px;
  font-size: var(--giraffa-text-body, 12px);
  white-space: nowrap;
  color: var(--giraffa-muted);
}
.crumb:hover { background: var(--giraffa-surface-hover); color: var(--giraffa-fg); }
.crumb.current { color: var(--giraffa-fg); }
.crumb-sep { font-size: var(--giraffa-text-body, 12px); color: var(--giraffa-muted); opacity: 0.5; }
.view-btn {
  padding: 3px 8px;
  border-radius: 4px;
  font-size: var(--giraffa-text-body, 12px);
  white-space: nowrap;
  color: var(--giraffa-muted);
}
.view-btn:hover { background: var(--giraffa-surface-hover); color: var(--giraffa-fg); }
.view-btn.active { background: var(--giraffa-surface-hover); color: var(--giraffa-fg); }
.view-menu {
  display: flex;
  flex-direction: row;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 4px;
  padding: 0 12px 6px 12px;
  background: var(--giraffa-page);
}
.filer-root-bar { border-bottom: none; }
.filer-body {
  display: flex;
  flex-direction: row;
  flex-grow: 1;
  width: 100%;
  min-height: 320px;
}
.sidebar {
  display: flex;
  flex-direction: column;
  gap: 10px;
  width: 132px;
  flex-shrink: 0;
  padding: 10px 8px;
  background: var(--giraffa-side);
}
.side-group { display: flex; flex-direction: column; gap: 2px; }
.side-item {
  display: flex;
  flex-direction: row;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding: 4px 6px;
  border-radius: 4px;
  font-size: var(--giraffa-text-body, 12px);
  color: var(--giraffa-muted);
}
.side-item:hover { background: var(--giraffa-surface-hover); color: var(--giraffa-fg); }
.side-item.active {
  background: var(--giraffa-surface-hover);
  color: var(--giraffa-fg);
}
.side-left { display: flex; flex-direction: row; align-items: center; gap: 6px; }
.main-pane {
  display: flex;
  flex-direction: column;
  flex-grow: 1;
  padding: 10px;
}
.grid {
  display: flex;
  flex-direction: row;
  flex-wrap: wrap;
  align-content: flex-start;
  gap: 8px;
}
.obj-card {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  width: 112px;
  padding: 8px 4px;
}
.thumb-box {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  width: 100%;
  height: 62px;
  border-radius: 4px;
  background: var(--giraffa-surface-low);
  overflow: hidden;
}
.thumb-img { width: 100%; height: 62px; }
.thumb-text {
  display: flex;
  flex-direction: column;
  justify-content: flex-start;
  gap: 2px;
  width: 100%;
  height: 62px;
  padding: 4px 6px;
  border-radius: 4px;
  background: var(--giraffa-surface-low);
  border-left: 2px solid var(--giraffa-accent);
  overflow: hidden;
}
.snip-line { font-size: 8px; line-height: 1.25; color: var(--giraffa-muted); }
.thumb-stub {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 3px;
  width: 100%;
  height: 100%;
}
.ext-pill {
  padding: 1px 4px;
  border-radius: 2px;
  background: var(--giraffa-surface);
  border: 1px solid var(--giraffa-border);
  font-size: 8px;
  font-weight: 700;
  color: var(--giraffa-muted);
}
.obj-name { width: 100%; text-align: center; font-size: var(--giraffa-text-body, 12px); white-space: nowrap; overflow: hidden; color: var(--giraffa-fg); }
/* No cards: space separates the items, a surface only marks hover/selection. */
.grid .obj-card { background: transparent; border: 1px solid transparent; border-radius: 6px; }
.grid .obj-card:hover { background: var(--giraffa-surface-hover); }
.grid .obj-card.g-card-selected {
  background: var(--giraffa-win-tint);
  border-color: var(--giraffa-win-primary);
}
.list-wrap { display: flex; flex-direction: column; gap: 2px; width: 100%; }
.list-head {
  display: flex;
  flex-direction: row;
  align-items: center;
  padding: 3px 8px;
  font-size: var(--giraffa-text-tiny, 9px);
  font-weight: 700;
  color: var(--giraffa-muted);
  border-bottom: 1px solid var(--giraffa-border);
}
.list-row {
  display: flex;
  flex-direction: row;
  align-items: center;
  padding: 4px 8px;
  border-radius: 4px;
  border: 1px solid transparent;
}
.list-row:hover { background: var(--giraffa-surface-hover); border-color: var(--giraffa-border); }
.list-row.selected { background: var(--giraffa-win-tint); border-color: var(--giraffa-win-primary); }
.col-name { display: flex; flex-direction: row; align-items: center; gap: 8px; flex-grow: 1; font-size: var(--giraffa-text-small, 11px); font-weight: 600; color: var(--giraffa-fg); }
.col-type { width: 100px; font-size: var(--giraffa-text-tiny, 10px); color: var(--giraffa-muted); }
.col-size { width: 70px; text-align: right; font-size: var(--giraffa-text-tiny, 10px); color: var(--giraffa-muted); }
.list-thumb { width: 16px; height: 16px; border-radius: 2px; }
.inspector {
  display: flex;
  flex-direction: row;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 7px 12px;
  background: var(--giraffa-surface-elevated);
  border-top: 1px solid var(--giraffa-border);
}
.insp-left { display: flex; flex-direction: row; align-items: center; gap: 10px; flex-grow: 1; }
.insp-thumb { width: 42px; height: 32px; border-radius: 4px; }
.insp-meta { display: flex; flex-direction: column; gap: 2px; }
.left-out { padding: 10px 6px; }
.empty-pane {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 48px 16px;
  width: 100%;
  color: var(--giraffa-muted);
}
.loc-path { font-weight: 700; color: var(--giraffa-fg); font-size: var(--giraffa-text-small, 11px); }
body.giraffa-mode-widget .sidebar,
body.giraffa-mode-widget .inspector,
body.giraffa-mode-widget .breadcrumbs,
body.giraffa-mode-widget .folder-art,
body.giraffa-mode-widget .thumb-box,
body.giraffa-mode-widget .thumb-text,
body.giraffa-mode-widget .g-statusbar,
body.giraffa-mode-widget .view-controls { display: none; }
body.giraffa-mode-widget .obj-card { width: 100%; padding: 5px 7px; }
body.giraffa-mode-widget .main-pane { padding: 6px; }
body.giraffa-mode-mini .g-toolbar,
body.giraffa-mode-mini .g-subbar,
body.giraffa-mode-mini .filer-body,
body.giraffa-mode-mini .inspector,
body.giraffa-mode-mini .apps-body,
body.giraffa-mode-mini .g-statusbar { display: none; }
)";

std::string build_filer_html(const vfs::IVfsBackend &vfs_backend,
                             const vfs::IThumbnailBackend &thumbnailer,
                             const FilerState &st,
                             const std::vector<PlaceItem> &places,
                             const std::vector<vfs::DirEntry> &all_visible,
                             const std::vector<vfs::DirEntry> &shown_entries,
                             std::size_t left_out,
                             const std::vector<vfs::TrashedItem> &trashed_items,
                             std::string_view policy_name,
                             std::vector<std::string> &out_crumbs) {
  out_crumbs.clear();

  // Compute filter counts & directory totals
  std::size_t cnt_all = all_visible.size(), cnt_dirs = 0, cnt_code = 0,
              cnt_docs = 0, cnt_imgs = 0;
  const vfs::DirEntry *selected_entry = nullptr;
  for (const auto &e : all_visible) {
    const auto fv = classify_entry(e);
    if (e.kind == vfs::EntryKind::Directory) {
      ++cnt_dirs;
    }
    if (std::string_view(fv.category) == "code" ||
        std::string_view(fv.category) == "config") ++cnt_code;
    if (std::string_view(fv.category) == "doc") ++cnt_docs;
    if (fv.is_image) ++cnt_imgs;
    if (e.full_path == st.selected_path) {
      selected_entry = &e;
    }
  }

  // Build breadcrumb segments
  std::vector<std::pair<std::string, std::string>> crumbs;
  {
    std::filesystem::path p(st.current_dir);
    std::filesystem::path accum;
    for (const auto &part : p) {
      accum /= part;
      const std::string lbl = part.string() == "/" ? "/" : part.string();
      crumbs.emplace_back(lbl, accum.string());
    }
    if (crumbs.empty()) {
      crumbs.emplace_back("/", "/");
    }
  }
  const std::size_t crumb_skip = (crumbs.size() > 3) ? (crumbs.size() - 3) : 0;

  const char *sort_label =
      st.sort == SortMode::Name ? "Name"
                                : (st.sort == SortMode::Size ? "Size" : "Type");
  const bool has_parent =
      std::filesystem::path(st.current_dir).has_parent_path() &&
      std::filesystem::path(st.current_dir).parent_path().string() !=
          st.current_dir;

  std::ostringstream h;
  h << "<!DOCTYPE html><html><body><div id=\"filer-root\" class=\"g-app\">"
    << "<div class=\"g-toolbar" << (st.view_menu ? " filer-root-bar" : "") << "\">"
    << "<div class=\"g-row\">"
    << (st.opened_as_apps && !st.picking()
            ? "<div class=\"g-tabs\"><div id=\"btn-mode-apps\" class=\"g-tab\">Apps</div>"
              "<div id=\"btn-mode-files\" class=\"g-tab active\">Files</div></div>"
            : "")
    << "<div class=\"g-row-sm\">"
    << "<div id=\"btn-back\" class=\"nav-btn"
    << (st.back_stack.empty() ? " disabled" : "") << "\">&lt;</div>"
    << "<div id=\"btn-fwd\" class=\"nav-btn"
    << (st.forward_stack.empty() ? " disabled" : "") << "\">&gt;</div>"
    << "<div id=\"btn-up\" class=\"nav-btn"
    << (!has_parent ? " disabled" : "") << "\">^</div>"
    << "</div>"
    << "<div class=\"breadcrumbs\">";

  if (crumb_skip > 0) {
    const std::size_t root_i = out_crumbs.size();
    out_crumbs.push_back(crumbs.front().second);
    h << "<span id=\"crumb-" << root_i << "\" class=\"crumb\">/</span>"
      << "<span class=\"crumb-sep\">…/</span>";
  }
  for (std::size_t i = crumb_skip; i < crumbs.size(); ++i) {
    if (i > crumb_skip && crumbs[i - 1].second != "/") {
      h << "<span class=\"crumb-sep\">/</span>";
    }
    const std::size_t ci = out_crumbs.size();
    out_crumbs.push_back(crumbs[i].second);
    const bool is_last = (i + 1 == crumbs.size());
    h << "<span id=\"crumb-" << ci << "\" class=\"crumb"
      << (is_last ? " current" : "") << "\">"
      << escape_html(truncate_utf8(crumbs[i].first, 16)) << "</span>";
  }
  h << "</div></div>"
    << "<div id=\"btn-view-menu\" class=\"view-btn view-controls"
    << (st.view_menu ? " active" : "") << "\">View</div></div>";
  if (st.view_menu) {
    auto option = [&h](const char *id, const std::string &label, bool active) {
      h << "<div id=\"" << id << "\" class=\"view-btn" << (active ? " active" : "")
        << "\">" << label << "</div>";
    };
    h << "<div class=\"view-menu view-controls\">";
    option("btn-view-grid", "Grid", st.view == ViewMode::Grid);
    option("btn-view-list", "List", st.view == ViewMode::List);
    option("btn-sort", std::string("Sort by ") + sort_label, false);
    option("btn-hidden", "Hidden files", st.show_hidden);
    h << "</div>";
  }

  // Body: sidebar + main pane
  h << "<div class=\"filer-body\"><div class=\"sidebar\">"
    << "<div class=\"side-group\">";
  for (std::size_t pi = 0; pi < places.size(); ++pi) {
    const auto &pl = places[pi];
    const bool active = (pl.path == st.current_dir);
    const char *icol = active ? "#7798BD" : "#96A3B8";
    h << "<div id=\"place-" << pi << "\" class=\"side-item"
      << (active ? " active" : "") << "\"><span class=\"side-left\">"
      << svg_icon(pl.icon_kind, icol, 13) << "<span>"
      << escape_html(pl.label) << "</span></span></div>";
  }
  h << "</div>";
  // Filters only where there is something to tell apart; empty ones stay out.
  const int kinds = (cnt_dirs > 0) + (cnt_code > 0) + (cnt_docs > 0) + (cnt_imgs > 0);
  if (kinds > 1 || st.filter != FilterMode::All) {
    h << "<div class=\"side-group\">";
    auto emit_filter = [&](const char *id, const char *label, FilterMode fm,
                           std::size_t cnt) {
      if (cnt == 0 && st.filter != fm) return;
      h << "<div id=\"" << id << "\" class=\"side-item"
        << (st.filter == fm ? " active" : "") << "\"><span>" << label
        << "</span></div>";
    };
    emit_filter("flt-all", "All", FilterMode::All, cnt_all);
    emit_filter("flt-folders", "Folders", FilterMode::Folders, cnt_dirs);
    emit_filter("flt-code", "Code", FilterMode::Code, cnt_code);
    emit_filter("flt-docs", "Docs", FilterMode::Docs, cnt_docs);
    emit_filter("flt-images", "Images", FilterMode::Images, cnt_imgs);
    h << "</div>";
  }
  h << "</div><div class=\"main-pane\">";

  if (shown_entries.empty()) {
    h << "<div class=\"empty-pane\">"
      << svg_icon("folder", "#64748B", 36)
      << "<span class=\"g-label\">"
      << (st.filter == FilterMode::All ? "Empty folder" : "No matching files")
      << "</span>";
    if (st.filter != FilterMode::All) {
      h << "<div id=\"btn-reset-filter\" class=\"g-btn g-btn-sm\">Show all</div>";
    }
    h << "</div>";
  } else if (st.view == ViewMode::List) {
    h << "<div class=\"list-wrap\">"
      << "<div class=\"list-head\"><span class=\"col-name\">NAME</span>"
      << "<span class=\"col-type\">TYPE</span>"
      << "<span class=\"col-size\">SIZE</span></div>";
    for (std::size_t idx = 0; idx < shown_entries.size(); ++idx) {
      const auto &e = shown_entries[idx];
      const auto fv = classify_entry(e);
      const bool sel = (e.full_path == st.selected_path);
      h << "<div id=\"entry-" << idx << "\" class=\"list-row"
        << (sel ? " selected" : "") << "\" "
        << "data-obj-type=\"" << escape_html(e.mime_type) << "\" "
        << "data-obj-ref=\"file://" << escape_html(e.full_path) << "\" "
        << "data-obj-label=\"" << escape_html(e.name) << "\" "
        << "data-obj-offers=\"" << escape_html(e.mime_type) << ", text/plain\">"
        << "<span class=\"col-name\">";
      if (fv.is_image) {
        h << "<img class=\"list-thumb\" src=\"file://"
          << escape_html(e.full_path) << "\" />";
      } else {
        h << svg_icon(fv.category, fv.color, 16);
      }
      h << "<span>" << escape_html(truncate_utf8(e.name, 42)) << "</span></span>"
        << "<span class=\"col-type\">" << escape_html(fv.kind_label) << "</span>"
        << "<span class=\"col-size g-mono\">"
        << (e.kind == vfs::EntryKind::Directory ? std::string()
                                                : format_bytes(e.size_bytes))
        << "</span></div>";
    }
    h << "</div>";
  } else {
    h << "<div class=\"grid\">";
    for (std::size_t idx = 0; idx < shown_entries.size(); ++idx) {
      const auto &e = shown_entries[idx];
      const auto fv = classify_entry(e);
      const bool sel = (e.full_path == st.selected_path);
      const bool is_dir = (e.kind == vfs::EntryKind::Directory);
      h << "<div id=\"entry-" << idx << "\" class=\"obj-card g-card-interactive"
        << (sel ? " g-card-selected" : "") << "\" "
        << "data-obj-type=\"" << escape_html(e.mime_type) << "\" "
        << "data-obj-ref=\"file://" << escape_html(e.full_path) << "\" "
        << "data-obj-label=\"" << escape_html(e.name) << "\" "
        << "data-obj-offers=\"" << escape_html(e.mime_type) << ", text/plain\">";

      if (is_dir) {
        const auto preview =
            thumbnailer.preview_folder(vfs_backend, e.full_path, 2, 64);
        h << filer::folder_art_html(preview);
      } else if (fv.is_image) {
        h << "<div class=\"thumb-box\"><img class=\"thumb-img\" src=\"file://"
          << escape_html(e.full_path) << "\" /></div>";
      } else {
        std::vector<std::string> snip;
        if (fv.text_preview) {
          snip = read_text_snippet(e.full_path, e.size_bytes, 4, 21);
        }
        if (!snip.empty()) {
          h << "<div class=\"thumb-text g-mono\" style=\"border-left-color:"
            << fv.color << "\">";
          for (const auto &ln : snip) {
            h << "<div class=\"snip-line\">"
              << (ln.empty() ? "&nbsp;" : escape_html(ln)) << "</div>";
          }
          h << "</div>";
        } else {
          h << "<div class=\"thumb-box\"><div class=\"thumb-stub\">"
            << svg_icon(fv.category, fv.color, 26)
            << "<span class=\"ext-pill g-mono\">" << escape_html(fv.ext_tag)
            << "</span></div></div>";
        }
      }

      h << "<div class=\"obj-name\">"
        << escape_html(truncate_utf8(e.name, 16)) << "</div></div>";
    }
    h << "</div>";
  }

  if (left_out > 0) {
    h << "<div class=\"g-caption left-out\">" << left_out
      << " more not shown. Use the filters or a subfolder to see them.</div>";
  }
  h << "</div></div>";

  // Selection inspector strip
  if (selected_entry != nullptr) {
    const auto fv = classify_entry(*selected_entry);
    h << "<div class=\"inspector\"><div class=\"insp-left\">";
    if (fv.is_image) {
      h << "<img class=\"insp-thumb\" src=\"file://"
        << escape_html(selected_entry->full_path) << "\" />";
    } else {
      h << svg_icon(fv.category, fv.color, 28);
    }
    h << "<div class=\"insp-meta\">"
      << "<span class=\"g-label\">"
      << escape_html(truncate_utf8(selected_entry->name, 48)) << "</span>"
      << "<span class=\"g-caption g-mono\">" << escape_html(fv.kind_label);
    if (selected_entry->kind == vfs::EntryKind::Directory) {
      const auto sub = vfs_backend.list_dir(selected_entry->full_path);
      std::size_t sd = 0, sf = 0;
      for (const auto &se : sub) {
        if (!se.name.empty() && se.name.front() != '.') {
          if (se.kind == vfs::EntryKind::Directory) ++sd;
          else ++sf;
        }
      }
      h << " · " << sd << " folders, " << sf << " files";
    } else {
      h << " · " << format_bytes(selected_entry->size_bytes) << " · "
        << escape_html(selected_entry->mime_type);
    }
    h << "</span></div></div>"
      << "<div class=\"g-row-sm\">";
    if (!st.picking()) {
      if (fv.is_image) {
        h << "<div id=\"btn-set-wallpaper\" class=\"g-btn g-btn-sm\">Wallpaper</div>";
      }
      h << "<div id=\"btn-open-sel\" class=\"g-btn g-btn-sm g-btn-primary\">Open</div>"
        << "<div id=\"btn-trash\" class=\"g-btn g-btn-sm\">Trash</div>"
        << "<div id=\"btn-shred\" class=\"g-btn g-btn-sm g-btn-danger\">Shred</div>";
    }
    h << "</div></div>";
  }

  // Pick mode: the answer bar replaces the status bar.
  if (st.picking()) {
    const bool can_choose =
        st.pick_folder || (selected_entry != nullptr && pick_accepts(st, *selected_entry));
    std::string chosen;
    if (selected_entry != nullptr && pick_accepts(st, *selected_entry)) {
      chosen = selected_entry->name;
    } else if (st.pick_folder) {
      chosen = std::filesystem::path(st.current_dir).filename().string();
    }
    h << "<div class=\"g-statusbar pick-bar\"><div class=\"g-row-sm\">"
      << "<span class=\"g-label\">" << escape_html(st.pick_title) << "</span>"
      << "<span class=\"g-caption\">"
      << (chosen.empty() ? std::string(st.pick_folder ? "" : "Select a file")
                         : escape_html(chosen))
      << "</span></div><div class=\"g-row-sm\">"
      << "<div id=\"pick-cancel\" class=\"g-btn g-btn-sm g-btn-ghost\">Cancel</div>"
      << "<div id=\"pick-choose\" class=\"g-btn g-btn-sm g-btn-primary"
      << (can_choose ? "" : " disabled") << "\">"
      << (st.pick_folder ? "Choose this folder" : "Choose") << "</div>"
      << "</div></div></div></body></html>";
    return h.str();
  }

  // Status line: only when there is something to say or to undo.
  if (!trashed_items.empty() || !st.status_note.empty()) {
    h << "<div class=\"g-statusbar\"><span class=\"g-caption\">"
      << escape_html(st.status_note) << "</span>";
    if (!trashed_items.empty()) {
      // Say which one: it is the last file trashed here, not the last by name.
      h << "<div id=\"btn-restore\" class=\"g-btn g-btn-sm\">Restore "
        << escape_html(truncate_utf8(trashed_items.back().display_name, 28)) << " ("
        << trashed_items.size() << ", " << policy_name << ")</div>";
    }
    h << "</div>";
  }
  h << "</div></body></html>";
  return h.str();
}

} // namespace

int main(int argc, char **argv) {
  std::string socket_path = "/tmp/giraffa-display.sock";
  std::string config_path = "config/session.conf";
  std::error_code cwd_ec;
  const auto cwd_p = std::filesystem::current_path(cwd_ec);
  std::string root_dir =
      (!cwd_ec && !cwd_p.empty()) ? cwd_p.string() : std::string(GIRAFFA_PROJECT_ROOT);
  bool apps_mode = false;
  bool run_once = false;
  std::string pick_token, pick_title;
  std::vector<std::string> pick_accept;
  bool pick_folder = false;
  filer::AppsContext apps_ctx;

  if (const char *env_sock = std::getenv("GIRAFFA_DISPLAY");
      env_sock != nullptr && env_sock[0] != '\0') {
    socket_path = env_sock;
  }
  if (const char *env_cfg = std::getenv("GIRAFFA_CONFIG");
      env_cfg != nullptr && env_cfg[0] != '\0') {
    config_path = env_cfg;
  }

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--socket" && i + 1 < argc) {
      socket_path = argv[++i];
    } else if (arg == "--config" && i + 1 < argc) {
      config_path = argv[++i];
    } else if (arg == "--root" && i + 1 < argc) {
      root_dir = argv[++i];
    } else if (arg == "--apps") {
      apps_mode = true;
    } else if (apps_ctx.parse_arg(arg)) {
      // --running= / --on-desktop= / --recent= snapshot from the session
    } else if (arg == "--pick") {
      // The one-time token comes in the environment, not argv (argv is
      // visible to every local process).
      if (const char *t = std::getenv("GIRAFFA_PICK_TOKEN"); t && t[0] != '\0') {
        pick_token = t;
      }
    } else if (arg.starts_with("--pick-title=")) {
      pick_title = arg.substr(13);
    } else if (arg.starts_with("--accept=")) {
      std::string_view rest = std::string_view(arg).substr(9);
      while (!rest.empty()) {
        const auto comma = rest.find(',');
        if (comma != 0) pick_accept.emplace_back(rest.substr(0, comma));
        if (comma == std::string_view::npos) break;
        rest.remove_prefix(comma + 1);
      }
    } else if (arg == "--pick-folder") {
      pick_folder = true;
    } else if (arg == "--once") {
      run_once = true;
    }
  }

#if !defined(GIRAFFA_HAS_SESSION_IPC)
  std::cerr << "[giraffa_filer] Built without IPC support.\n";
  return 1;
#else
  config::SessionConfig cfg;
  const auto resolved_cfg = resolve_project_path(config_path);
  // Same layering as the session: Settings app overrides over session.conf
  // (trash method / shredder passes live there).
  std::string state_dir;
  if (const char *env_state = std::getenv("GIRAFFA_STATE_DIR");
      env_state != nullptr && env_state[0] != '\0') {
    state_dir = env_state;
  } else if (config::SessionConfig base; config::SessionConfig::load_file(resolved_cfg.string(), base)) {
    const std::string pdir =
        base.projects_dir.empty() ? ".giraffa_state/projects" : base.projects_dir;
    state_dir = resolve_project_path(pdir).lexically_normal().parent_path().string();
  } else {
    state_dir = resolve_project_path(".giraffa_state").string();
  }
  if (!config::SessionConfig::load_layered(resolved_cfg.string(),
                                           config::shell_overrides_path(state_dir), cfg)) {
    std::cerr << "[giraffa_filer] Failed to load config: " << resolved_cfg
              << "\n";
    return 1;
  }

  auto vfs_backend = vfs::create_local_fs_vfs();
  auto thumbnail_backend = vfs::create_stub_thumbnail_backend();
  const auto vault_dir = resolve_project_path(cfg.trash_vault_dir);
  auto trash_policy =
      vfs::make_trash_policy(cfg.trash_policy, *vfs_backend, vault_dir.string());

  apps::AppRegistry app_registry;
  {
    const std::filesystem::path apps_dir =
        cfg.apps_dir.empty() ? std::filesystem::path(GIRAFFA_DEFAULT_APPS_DIR)
                             : resolve_project_path(cfg.apps_dir);
    auto data_dirs = apps::XdgAppResources::default_data_dirs();
    std::vector<std::string> manifest_dirs{apps_dir.string()};
    for (std::size_t i = 1; i < data_dirs.size(); ++i) {
      manifest_dirs.push_back(data_dirs[i] + "/giraffa/apps");
    }
    if (!data_dirs.empty()) {
      manifest_dirs.push_back(data_dirs.front() + "/giraffa/apps");
    }
    data_dirs.push_back(resolve_project_path("share").string());
    (void)app_registry.load_from(*apps::create_session_resources(
        *vfs_backend, std::move(manifest_dirs), std::move(data_dirs)));
  }
  const std::vector<apps::AppManifest> all_apps = app_registry.all();

  std::error_code root_ec;
  const std::string abs_root = [&] {
    auto c = std::filesystem::weakly_canonical(root_dir, root_ec);
    if (!root_ec && !c.empty() && vfs_backend->is_directory(c.string())) {
      return c.string();
    }
    root_ec.clear();
    auto a = std::filesystem::absolute(root_dir, root_ec);
    if (!root_ec && !a.empty() && vfs_backend->is_directory(a.string())) {
      return a.string();
    }
    return std::string(GIRAFFA_PROJECT_ROOT);
  }();

  vfs::LaunchMemoryStore launch_memory;
  const auto mem_path = resolve_project_path(cfg.launch_memory_path);
  (void)launch_memory.load(*vfs_backend, mem_path.string());
  if (pick_token.empty()) { // the picker is a dialog: it leaves Filer's memory alone
    launch_memory.record_launch("giraffa-filer", abs_root);
    launch_memory.update_tabs("giraffa-filer", {abs_root});
    (void)launch_memory.save(*vfs_backend, mem_path.string());
  }

  auto channel = ipc::connect_session(socket_path);
  if (!channel) {
    std::cerr << "[giraffa_filer] Failed to connect to compositor at "
              << socket_path << "\n";
    return 1;
  }

  auto shm = ipc::create_session_shm_allocator();
  display::Connection conn(std::move(channel), shm);
  auto welcome = conn.handshake("giraffa-filer");
  if (!welcome) {
    std::cerr << "[giraffa_filer] Handshake failed.\n";
    return 1;
  }

  const std::uint32_t win_w = apps_mode ? 620 : 760;
  const std::uint32_t win_h = apps_mode ? 560 : 500;
  display::SurfaceCreateDesc desc;
  desc.mode = protocol::SurfaceMode::Document;
  desc.role = protocol::SurfaceRole::Toplevel;
  desc.decoration = protocol::DecorationMode::Themed;
  desc.width = win_w;
  desc.height = win_h;
  desc.title = !pick_token.empty() ? (pick_title.empty() ? "Choose" : pick_title)
                                   : (apps_mode ? "Apps" : "Filer");
  desc.app_id = "giraffa-filer";
  desc.state_persistence = true;
  // Keys and text for the Apps window (search field, arrows, Enter, Alt+Enter).
  // Document windows get no keyboard otherwise.
  desc.want_raw_input = true;
  // Running / On desktop / Recent on the Apps cards, kept current by the session.
  desc.want_app_status = true;

  auto surf_opt = conn.create_surface(desc);
  if (!surf_opt) {
    std::cerr << "[giraffa_filer] create_surface failed.\n";
    return 1;
  }
  display::Surface surface = std::move(*surf_opt);
  (void)surface.set_geometry(protocol::Rect(
      48, 52, static_cast<std::int32_t>(win_w),
      static_cast<std::int32_t>(win_h)));

  std::vector<objects::LiveWidget> titlebar_actions;
  {
    objects::LiveWidget new_dir;
    new_dir.widget_id = "filer-new-dir";
    new_dir.slot = 0;
    new_dir.label = "+Dir";
    titlebar_actions.push_back(std::move(new_dir));

  }
  (void)surface.set_titlebar_widgets(titlebar_actions);

  FilerState state;
  state.workspace_root = abs_root;
  state.current_dir = abs_root;
  state.apps_mode = apps_mode && pick_token.empty();
  state.opened_as_apps = state.apps_mode;
  state.pick_token = pick_token;
  state.pick_title = pick_title.empty() ? (pick_folder ? "Choose a folder" : "Choose a file")
                                        : pick_title;
  state.pick_accept = pick_accept;
  state.pick_folder = pick_folder;
  bool running = true;
  bool pick_answered = false;
  // Report the choice (empty = cancelled) once, then close.
  auto finish_pick = [&](const std::string &path) {
    if (!state.picking() || pick_answered) return;
    pick_answered = true;
    (void)conn.complete_file_pick(state.pick_token, path.empty() ? "" : "file://" + path);
    running = false;
  };
  // Defaults from Filer's settings page (giraffa-filer.giraffa-settings).
  auto apply_settings = [&state]() {
    config::ConfigDocument doc;
    if (!doc.load_file(config::app_settings_path("giraffa-filer"))) return;
    state.show_hidden = doc.get_bool_or("view", "show_hidden", state.show_hidden);
    const auto sort = doc.get_string_or("view", "sort_by", "");
    if (sort == "name") state.sort = SortMode::Name;
    if (sort == "size") state.sort = SortMode::Size;
    if (sort == "type") state.sort = SortMode::Type;
    const auto view = doc.get_string_or("view", "view_mode", "");
    if (view == "list") state.view = ViewMode::List;
    if (view == "grid") state.view = ViewMode::Grid;
  };
  apply_settings();

  const auto places = build_places(abs_root);
  std::vector<vfs::DirEntry> all_visible;
  std::vector<vfs::DirEntry> shown_entries;
  std::size_t left_out = 0;
  std::vector<vfs::TrashedItem> trashed_items;
  std::vector<std::string> trash_order; // storage paths, as trashed in this window
  filer::AppsViewState apps_view;
  filer::AppsRender apps_render;
  std::vector<std::string> crumb_paths;
  std::uint64_t frame_token = 1;
  bool got_frame_done = false;

  const std::string filer_css =
      std::string(kFilerCss) + std::string(filer::apps_css()) +
      std::string(filer::folder_art_css());

  auto parse_index = [](std::string_view sv) -> std::optional<std::size_t> {
    std::size_t idx = 0;
    const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), idx);
    if (ec == std::errc{} && ptr == sv.data() + sv.size()) {
      return idx;
    }
    return std::nullopt;
  };

  std::string armed_shred_path;
  auto navigate_to = [&](const std::string &target, bool push_history = true) -> bool {
    if (target.empty() || target == state.current_dir ||
        !vfs_backend->is_directory(target)) {
      return false;
    }
    if (push_history) {
      state.back_stack.push_back(state.current_dir);
      state.forward_stack.clear();
    }
    state.current_dir = target;
    state.selected_path.clear();
    armed_shred_path.clear();
    state.filter = FilterMode::All;
    state.status_note.clear();
    if (!state.picking()) {
      const auto fname = std::filesystem::path(target).filename().string();
      (void)surface.set_title(fname.empty() ? "Filer — /" : ("Filer — " + fname));
    }
    return true;
  };

  // What the folder on screen looked like when it was listed. The main loop
  // compares, so changes made by other programs show up by themselves.
  auto listing_signature = [](const std::vector<vfs::DirEntry> &entries) {
    std::size_t sum = entries.size(); // order does not matter
    for (const auto &e : entries) {
      sum += std::hash<std::string>{}(e.name + '\0' + std::to_string(e.size_bytes) +
                                      (e.kind == vfs::EntryKind::Directory ? "d" : "f"));
    }
    return sum;
  };
  std::size_t listed_signature = 0;

  auto reload_and_commit = [&]() {
    std::string html;
    if (state.apps_mode) {
      apps_render = filer::build_apps_html(all_apps, apps_view, apps_ctx);
      html = apps_render.html;
    } else {
      all_visible.clear();
      auto listing = vfs_backend->list_dir(state.current_dir);
      listed_signature = listing_signature(listing);
      for (auto &e : listing) {
        if (trash_policy->is_trashed(e.full_path)) {
          continue;
        }
        if (!state.show_hidden && !e.name.empty() && e.name.front() == '.') {
          continue;
        }
        all_visible.push_back(std::move(e));
      }
      shown_entries.clear();
      for (const auto &e : all_visible) {
        if (state.picking() && e.kind != vfs::EntryKind::Directory && !pick_accepts(state, e)) {
          continue; // the picker shows folders and acceptable files only
        }
        if (matches_filter(e, classify_entry(e), state.filter)) {
          shown_entries.push_back(e);
        }
      }
      std::stable_sort(
          shown_entries.begin(), shown_entries.end(),
          [&](const vfs::DirEntry &a, const vfs::DirEntry &b) {
            if (a.kind != b.kind) {
              return a.kind == vfs::EntryKind::Directory;
            }
            if (state.sort == SortMode::Size) {
              if (a.size_bytes != b.size_bytes) {
                return a.size_bytes > b.size_bytes;
              }
            } else if (state.sort == SortMode::Type) {
              const auto ea =
                  to_lower_ascii(std::filesystem::path(a.name).extension().string());
              const auto eb =
                  to_lower_ascii(std::filesystem::path(b.name).extension().string());
              if (ea != eb) {
                return ea < eb;
              }
            }
            return to_lower_ascii(a.name) < to_lower_ascii(b.name);
          });
      // One document holds the whole list, and the shell takes 16 MiB at most:
      // past that the window would keep showing the folder before this one.
      constexpr std::size_t kMaxShown = 2000;
      left_out = shown_entries.size() > kMaxShown ? shown_entries.size() - kMaxShown : 0;
      shown_entries.resize(shown_entries.size() - left_out);
      trashed_items = trash_policy->list_trashed(state.current_dir);
      vfs::sort_by_trashing(trashed_items, trash_order);
      html = build_filer_html(*vfs_backend, *thumbnail_backend, state, places,
                              all_visible, shown_entries, left_out, trashed_items,
                              trash_policy->policy_name(), crumb_paths);
    }
    // The same list keeps its place when something in it is clicked or changes.
    const std::string view_key =
        state.apps_mode
            ? "apps\n" + std::to_string(static_cast<int>(apps_view.tab)) + '\n' +
                  apps_view.category + '\n' + apps_view.query
            : "dir\n" + state.current_dir + '\n' +
                  std::to_string(static_cast<int>(state.filter));
    (void)surface.load_document(html, filer_css, {}, std::nullopt, view_key);
    (void)surface.commit(frame_token++);
  };

  auto open_selected = [&]() {
    if (state.selected_path.empty()) return;
    for (const auto &e : all_visible) {
      if (e.full_path == state.selected_path) {
        if (e.kind == vfs::EntryKind::Directory) {
          navigate_to(e.full_path);
        } else if (state.picking()) {
          if (pick_accepts(state, e)) finish_pick(e.full_path); // double click = choose
          return;
        } else {
          (void)conn.open_object("file://" + e.full_path, e.mime_type);
          state.status_note = "Opening " + e.name;
        }
        reload_and_commit();
        return;
      }
    }
  };

  auto show_files = [&]() {
    state.apps_mode = false;
    state.status_note.clear();
    const auto fname = std::filesystem::path(state.current_dir).filename().string();
    (void)surface.set_title(fname.empty() ? "Filer" : ("Filer — " + fname));
    reload_and_commit();
  };

  // Executes what the Apps view asked for. Pins and widgets are shell
  // requests (shell://...), resolved by the session against its manifests.
  auto run_apps_command = [&](const filer::AppsCommand &cmd) {
    switch (cmd.kind) {
    case filer::AppsCommandKind::None:
      return;
    case filer::AppsCommandKind::Redraw:
      break;
    case filer::AppsCommandKind::Launch:
      (void)conn.open_object("app://" + cmd.app_id, "", cmd.app_id);
      if (std::find(apps_ctx.running.begin(), apps_ctx.running.end(),
                    cmd.app_id) == apps_ctx.running.end()) {
        apps_ctx.running.push_back(cmd.app_id);
      }
      std::erase(apps_ctx.recent, cmd.app_id);
      apps_ctx.recent.insert(apps_ctx.recent.begin(), cmd.app_id);
      break;
    case filer::AppsCommandKind::AddWidget:
      (void)conn.open_object("shell://widget/" + cmd.app_id +
                             (cmd.slot.empty() ? std::string() : "@" + cmd.slot));
      break;
    case filer::AppsCommandKind::Pin:
      (void)conn.open_object("shell://pin/" + cmd.app_id);
      if (std::find(apps_ctx.on_desktop.begin(), apps_ctx.on_desktop.end(),
                    cmd.app_id) == apps_ctx.on_desktop.end()) {
        apps_ctx.on_desktop.push_back(cmd.app_id);
      }
      break;
    case filer::AppsCommandKind::ShowFiles:
      show_files();
      return;
    case filer::AppsCommandKind::Close:
      running = false; // exiting closes the connection and the window
      return;
    }
    reload_and_commit();
  };

  display::EventCallbacks cb;
  cb.on_frame_done = [&](const display::FrameDoneInfo &fd) {
    if (fd.surface_id == surface.id()) {
      got_frame_done = true;
    }
  };
  cb.on_configure = [&](const display::ConfigureInfo &ci) {
    if (ci.surface_id == surface.id()) {
      (void)surface.ack_configure(ci.serial);
      (void)surface.commit(frame_token++);
    }
  };
  cb.on_surface_closed = [&](display::SurfaceId sid) {
    if (sid == surface.id()) {
      finish_pick(""); // closing the picker = cancel
      running = false;
    }
  };
  cb.on_titlebar_widget_activated =
      [&](const display::TitlebarWidgetActivatedInfo &ev) {
        if (ev.widget_id == "wm-close-tab") {
          const auto parent =
              std::filesystem::path(state.current_dir).parent_path();
          if (!parent.empty() && parent.string() != state.current_dir) {
            navigate_to(parent.string());
            reload_and_commit();
          } else {
            running = false;
          }
        } else if (ev.widget_id == "filer-new-dir") {
          if (state.apps_mode || state.picking()) {
            return;
          }
          std::size_t n = 1;
          std::filesystem::path new_path;
          do {
            new_path = std::filesystem::path(state.current_dir) /
                       ("Drawer_" + std::to_string(n++));
          } while (vfs_backend->exists(new_path.string()));
          if (vfs_backend->mkdir_p(new_path.string())) {
            state.selected_path = new_path.string();
            state.status_note = "Created " + new_path.filename().string();
            reload_and_commit();
          }
        }
      };
  cb.on_app_status_changed = [&](const display::AppStatusInfo &info) {
    if (info.surface_id != surface.id()) {
      return;
    }
    apps_ctx.running = info.running;
    apps_ctx.on_desktop = info.on_desktop;
    apps_ctx.recent = info.recent;
    if (state.apps_mode) {
      reload_and_commit();
    }
  };
  cb.on_input_event = [&](const protocol::InputEvent &ev) {
    if (!state.apps_mode) {
      return;
    }
    if (const auto *ke = ev.payload_as_KeyEvent()) {
      if (ke->state() == protocol::KeyState::Released) {
        return;
      }
      const filer::AppsKey key = filer::apps_key_from_hid(ke->key());
      if (ke->state() == protocol::KeyState::Repeat &&
          (key == filer::AppsKey::Enter || key == filer::AppsKey::Escape)) {
        return; // holding Enter must not open an app over and over
      }
      run_apps_command(filer::apps_handle_key(apps_view, all_apps,
                                              apps_ctx, key, ke->modifiers()));
    } else if (const auto *ti = ev.payload_as_TextInput()) {
      if (ti->utf8() != nullptr) {
        run_apps_command(filer::apps_handle_text(apps_view, ti->utf8()->string_view()));
      }
    }
  };
  cb.on_ui_event = [&](const display::UiEventInfo &ev) {
    if (ev.kind != protocol::UiEventKind::Click) {
      return;
    }
    const auto &tid = ev.target_id;
    if (state.picking() &&
        (tid == "btn-mode-apps" || tid == "btn-set-wallpaper" || tid == "btn-trash" ||
         tid == "btn-shred" || tid == "btn-restore")) {
      return; // the picker only browses and chooses
    }
    if (tid == "btn-mode-apps") {
      if (!state.apps_mode) {
        state.apps_mode = true;
        state.status_note.clear();
        apps_view.tab = filer::AppsTab::Apps;
        (void)surface.set_title("Apps");
        reload_and_commit();
      }
      return;
    }
    if (tid == "btn-mode-files") {
      if (state.apps_mode) {
        show_files();
      }
      return;
    }
    if (state.apps_mode) {
      run_apps_command(filer::apps_handle_click(apps_view, apps_render,
                                                all_apps, apps_ctx,
                                                tid, ev.modifiers));
      return;
    }

    if (tid == "btn-back" && !state.back_stack.empty()) {
      const std::string prev = state.back_stack.back();
      state.back_stack.pop_back();
      const std::string cur = state.current_dir;
      if (navigate_to(prev, /*push_history=*/false)) {
        state.forward_stack.push_back(cur);
      }
      reload_and_commit();
    } else if (tid == "btn-fwd" && !state.forward_stack.empty()) {
      const std::string next = state.forward_stack.back();
      state.forward_stack.pop_back();
      const std::string cur = state.current_dir;
      if (navigate_to(next, /*push_history=*/false)) {
        state.back_stack.push_back(cur);
      }
      reload_and_commit();
    } else if (tid == "btn-up") {
      const auto parent = std::filesystem::path(state.current_dir).parent_path();
      if (!parent.empty() && parent.string() != state.current_dir) {
        navigate_to(parent.string());
        reload_and_commit();
      }
    } else if (tid == "btn-view-menu") {
      state.view_menu = !state.view_menu;
      reload_and_commit();
    } else if (tid == "btn-view-grid") {
      state.view = ViewMode::Grid;
      reload_and_commit();
    } else if (tid == "btn-view-list") {
      state.view = ViewMode::List;
      reload_and_commit();
    } else if (tid == "btn-sort") {
      state.sort = (state.sort == SortMode::Name)
                       ? SortMode::Size
                       : (state.sort == SortMode::Size ? SortMode::Type
                                                       : SortMode::Name);
      reload_and_commit();
    } else if (tid == "btn-hidden") {
      state.show_hidden = !state.show_hidden;
      reload_and_commit();
    } else if (tid == "flt-all" || tid == "btn-reset-filter") {
      state.filter = FilterMode::All;
      reload_and_commit();
    } else if (tid == "flt-folders") {
      state.filter = FilterMode::Folders;
      reload_and_commit();
    } else if (tid == "flt-code") {
      state.filter = FilterMode::Code;
      reload_and_commit();
    } else if (tid == "flt-docs") {
      state.filter = FilterMode::Docs;
      reload_and_commit();
    } else if (tid == "flt-images") {
      state.filter = FilterMode::Images;
      reload_and_commit();
    } else if (tid.starts_with("crumb-")) {
      if (const auto idx = parse_index(std::string_view(tid).substr(6));
          idx && *idx < crumb_paths.size()) {
        navigate_to(crumb_paths[*idx]);
        reload_and_commit();
      }
    } else if (tid.starts_with("place-")) {
      if (const auto idx = parse_index(std::string_view(tid).substr(6));
          idx && *idx < places.size()) {
        navigate_to(places[*idx].path);
        reload_and_commit();
      }
    } else if (tid == "btn-set-wallpaper" && !state.selected_path.empty()) {
      (void)conn.open_object("wallpaper://" + state.selected_path,
                             vfs::infer_mime_type(state.selected_path,
                                                  vfs::EntryKind::File));
      state.status_note = "Wallpaper updated";
      reload_and_commit();
    } else if (tid == "btn-open-sel") {
      open_selected();
    } else if (tid == "pick-cancel") {
      finish_pick("");
    } else if (tid == "pick-choose") {
      std::string chosen;
      for (const auto &e : all_visible) {
        if (e.full_path == state.selected_path && pick_accepts(state, e)) chosen = e.full_path;
      }
      if (chosen.empty() && state.pick_folder) chosen = state.current_dir;
      if (!chosen.empty()) finish_pick(chosen);
    } else if (tid.starts_with("entry-")) {
      if (const auto idx = parse_index(std::string_view(tid).substr(6));
          idx && *idx < shown_entries.size()) {
        const auto &e = shown_entries[*idx];
        if (state.selected_path == e.full_path) {
          open_selected();
        } else {
          state.selected_path = e.full_path;
          armed_shred_path.clear();
          state.status_note.clear();
          reload_and_commit();
        }
      }
    } else if (tid == "btn-trash" && !state.selected_path.empty()) {
      armed_shred_path.clear();
      const std::string target = state.selected_path;
      if (auto item = trash_policy->move_to_trash(target)) {
        (void)conn.update_presentation_state("file://" + target, /*stale=*/true);
        state.status_note = "Trashed " + item->display_name;
        trash_order.push_back(item->storage_path);
        state.selected_path.clear();
      } else {
        state.status_note = "Could not move to Trash";
      }
      reload_and_commit();
    } else if (tid == "btn-shred" && !state.selected_path.empty()) {
      const std::string target = state.selected_path;
      if (vfs_backend->is_directory(target)) {
        armed_shred_path.clear();
        state.status_note = "Shred applies to regular files only";
        reload_and_commit();
      } else if (armed_shred_path != target) {
        armed_shred_path = target;
        state.status_note = "Click Shred again to permanently wipe " +
                            std::filesystem::path(target).filename().string();
        reload_and_commit();
      } else {
        armed_shred_path.clear();
        if (vfs_backend->shred_file(target, cfg.shredder_passes)) {
          (void)conn.update_presentation_state("file://" + target, /*stale=*/true);
          state.status_note = "Shredded permanently";
          state.selected_path.clear();
        } else {
          state.status_note = "Could not shred file";
        }
        reload_and_commit();
      }
    } else if (tid == "btn-restore" && !trashed_items.empty()) {
      const auto last = trashed_items.back();
      if (trash_policy->restore(last)) {
        (void)conn.update_presentation_state("file://" + last.original_path,
                                             /*stale=*/false);
        state.status_note = "Restored " + last.display_name;
      } else if (vfs_backend->exists(last.original_path)) {
        state.status_note = "Could not restore: " + last.display_name + " exists already";
      } else {
        state.status_note = "Could not restore " + last.display_name;
      }
      reload_and_commit();
    }
  };

  cb.on_state_snapshot_requested =
      [&](const display::StateSnapshotRequestInfo &req)
      -> std::optional<display::StateSnapshotReply> {
    if (req.surface_id != surface.id() || state.picking()) {
      return std::nullopt; // a pick dialog is not part of a saved project
    }
    config::ConfigDocument doc;
    doc.set_string("state", "dir", state.current_dir);
    doc.set_string("state", "selected", state.selected_path);
    const std::string text = doc.serialize();
    display::StateSnapshotReply reply;
    reply.status = protocol::SnapshotStatus::Ok;
    reply.schema_version = "giraffa.filer.v1";
    reply.state_bytes.assign(text.begin(), text.end());
    return reply;
  };

  cb.on_state_restore = [&](display::StateRestoreInfo &&info) {
    if (info.surface_id != surface.id() || state.picking() ||
        info.schema_version != "giraffa.filer.v1") {
      return;
    }
    const std::string text(info.state_bytes.begin(), info.state_bytes.end());
    config::ConfigDocument doc;
    if (!doc.parse(text)) {
      return;
    }
    const std::string restored_dir = doc.get_string_or("state", "dir", "");
    if (!restored_dir.empty() && vfs_backend->is_directory(restored_dir)) {
      state.apps_mode = false;
      state.current_dir = restored_dir;
      const std::string sel = doc.get_string_or("state", "selected", "");
      state.selected_path = (!sel.empty() && vfs_backend->exists(sel)) ? sel : "";
      armed_shred_path.clear();
      state.status_note = "Restored project state";
      const auto fname = std::filesystem::path(restored_dir).filename().string();
      (void)surface.set_title(fname.empty() ? "Filer — /" : ("Filer — " + fname));
      (void)launch_memory.load(*vfs_backend, mem_path.string());
      launch_memory.update_tabs("giraffa-filer", {state.current_dir});
      (void)launch_memory.save(*vfs_backend, mem_path.string());
      reload_and_commit();
    }
  };

  cb.on_presentation_mode_changed =
      [&](const display::PresentationModeChangedInfo &ev) {
        if (ev.surface_id != surface.id()) {
          return;
        }
        auto patch = surface.begin_patch();
        patch.toggle_class(
            "filer-root", "giraffa-mode-widget",
            ev.mode == protocol::SurfacePresentationMode::Widget);
        patch.toggle_class("filer-root", "giraffa-mode-mini",
                           ev.mode == protocol::SurfacePresentationMode::Mini);
        (void)patch.send();
        (void)surface.commit(frame_token++);
      };
  cb.on_presentation_action_invoked =
      [&](display::PresentationActionInvokedInfo &&ev) {
        if (ev.action_id == "filer.open-dir") {
          std::string_view p = ev.object.object_uri;
          if (p.starts_with("file://")) p.remove_prefix(7);
          if (!p.empty() && vfs_backend->is_directory(p)) {
            state.apps_mode = false;
            navigate_to(std::string(p));
            reload_and_commit();
          }
        }
      };
  cb.on_settings_changed = [&](const std::string &page_id) {
    if (page_id == "giraffa-filer") {
      apply_settings();
      reload_and_commit();
    }
  };
  conn.set_callbacks(std::move(cb));

  if (!state.picking()) {
    (void)conn.register_object_actions({
        objects::ObjectAction{
            "filer.open-dir", "Open in This Filer", {}, {}, {"giraffa/fs.dir"},
            false, 0},
    });
  }

  reload_and_commit();
  const auto start_tp = std::chrono::steady_clock::now();
  auto next_check = start_tp + std::chrono::seconds(2);

  while (running && conn.is_open()) {
    const auto st = conn.poll_once(16);
    if (st == ipc::TransportStatus::Closed ||
        st == ipc::TransportStatus::Error) {
      break;
    }
    (void)conn.dispatch_pending();

    if (const auto now = std::chrono::steady_clock::now();
        !state.apps_mode && now >= next_check) {
      if (listing_signature(vfs_backend->list_dir(state.current_dir)) !=
          listed_signature) {
        reload_and_commit();
      }
      // Huge or slow folders are checked less often (at most 2% of the time).
      const auto done = std::chrono::steady_clock::now();
      next_check = done + std::max<std::chrono::steady_clock::duration>(
                              std::chrono::seconds(2), (done - now) * 50);
    }

    if (run_once) {
      if (got_frame_done) {
        std::cout << "[giraffa_filer] --once completed ("
                  << shown_entries.size() << " entries, policy="
                  << trash_policy->policy_name() << ").\n";
        break;
      }
      if (std::chrono::steady_clock::now() - start_tp >
          std::chrono::seconds(5)) {
        std::cerr << "[giraffa_filer] Timed out waiting for FrameDone.\n";
        return 2;
      }
    }
  }

  finish_pick(""); // never leave the asking app waiting
  surface.destroy();
  conn.close();
  return 0;
#endif
}
