#include "folder_art.hxx"

#include <sstream>
#include <vector>

namespace giraffa::filer {
namespace {

std::string escape_attr(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (char c : s) {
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

constexpr std::string_view kCss = R"(
.folder-art { position: relative; width: 92px; height: 62px; }
.folder-back {
  position: absolute; left: 4px; top: 8px; width: 84px; height: 50px;
  border-radius: 2px 5px 5px 5px; background: #937A49;
}
.folder-tab {
  position: absolute; left: 4px; top: 2px; width: 34px; height: 8px;
  border-radius: 3px 3px 0 0; background: #937A49;
}
.peek {
  position: absolute; width: 44px; height: 32px; border-radius: 2px;
  border: 2px solid #F7F7F2; background: #2A3242;
}
.peek-1 { left: 12px; top: 10px; transform: rotate(-5deg); }
.peek-2 { left: 34px; top: 7px; transform: rotate(4deg); }
.peek-solo { left: 22px; top: 7px; }
.folder-front {
  position: absolute; left: 2px; top: 26px; width: 88px; height: 35px;
  border-radius: 4px; background: #C4AA75;
}
)";

} // namespace

std::string_view folder_art_css() { return kCss; }

std::string folder_art_html(const vfs::FolderPreview &preview) {
  std::vector<std::string> photos;
  for (const auto &child : preview.items) {
    if (child.thumbnail.kind == vfs::ThumbnailKind::ImageUri &&
        !child.thumbnail.uri.empty()) {
      photos.push_back(child.thumbnail.uri);
    }
  }
  std::ostringstream h;
  h << "<div class=\"folder-art\"><div class=\"folder-tab\"></div>"
       "<div class=\"folder-back\"></div>";
  if (photos.size() >= 2) {
    h << "<img class=\"peek peek-1\" src=\"" << escape_attr(photos[0])
      << "\" /><img class=\"peek peek-2\" src=\"" << escape_attr(photos[1])
      << "\" />";
  } else if (photos.size() == 1) {
    h << "<img class=\"peek peek-solo\" src=\"" << escape_attr(photos[0]) << "\" />";
  }
  h << "<div class=\"folder-front\">";
  h << "</div></div>";
  return h.str();
}

} // namespace giraffa::filer
