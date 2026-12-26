// giraffa-filer folder icon (Windows 7 / GNOME style): layout checked through
// the real HTML+CSS engine, since the icon is built from positioned boxes.
#include "folder_art.hxx"

#include <giraffa/raster/document_surface.hxx>
#include <giraffa/raster/font_engine.hxx>

#include <cstdlib>
#include <iostream>
#include <string>

namespace {

using namespace giraffa;

void require(bool ok, const char *expr, int line) {
  if (!ok) {
    std::cerr << "[FAIL] line " << line << ": " << expr << '\n';
    std::exit(1);
  }
}
#define CHECK(expr) require((expr), #expr, __LINE__)

vfs::FolderPreviewItem image(std::string name) {
  vfs::FolderPreviewItem it;
  it.name = name;
  it.thumbnail.kind = vfs::ThumbnailKind::ImageUri;
  it.thumbnail.uri = "file:///pics/" + name;
  return it;
}

vfs::FolderPreviewItem doc(std::string name, std::string accent) {
  vfs::FolderPreviewItem it;
  it.name = name;
  it.thumbnail.kind = vfs::ThumbnailKind::Badge;
  it.thumbnail.accent_hex = accent;
  return it;
}

struct Laid {
  raster::RectF art, back, tab, front, a, b;
};

Laid layout(raster::FontEngine &fonts, const vfs::FolderPreview &p,
            const char *a_sel, const char *b_sel) {
  raster::DocumentSurface d(fonts);
  d.set_viewport(400, 300, 1.0f);
  const std::string html = "<!DOCTYPE html><html><body><div id=\"wrap\">" +
                           filer::folder_art_html(p) + "</div></body></html>";
  const std::string css = std::string("body{margin:0;font-family:Roboto}") +
                          std::string(filer::folder_art_css());
  CHECK(d.load_document(html, css, "giraffa://app/"));
  (void)d.layout();
  return Laid{d.query_element_rect(".folder-art"), d.query_element_rect(".folder-back"),
              d.query_element_rect(".folder-tab"), d.query_element_rect(".folder-front"),
              d.query_element_rect(a_sel),        d.query_element_rect(b_sel)};
}

bool inside(const raster::RectF &inner, const raster::RectF &outer) {
  return inner.x >= outer.x - 0.5f && inner.y >= outer.y - 0.5f &&
         inner.x + inner.width <= outer.x + outer.width + 0.5f &&
         inner.y + inner.height <= outer.y + outer.height + 0.5f;
}

} // namespace

int main() {
  raster::FontEngine fonts;
  CHECK(fonts.register_font_file("Roboto", 400, false, GIRAFFA_TEST_FONT_PATH));
  fonts.set_default_family("Roboto");

  // Two photos: both peek out above the front wall and overlap each other.
  vfs::FolderPreview pics;
  pics.total_items = 12;
  pics.items = {image("a.png"), image("b.jpg")};
  const auto html = filer::folder_art_html(pics);
  CHECK(html.find("file:///pics/a.png") != std::string::npos);
  CHECK(html.find("file:///pics/b.jpg") != std::string::npos);
  CHECK(html.find("12") == std::string::npos); // no counts
  const auto l = layout(fonts, pics, ".peek-1", ".peek-2");
  CHECK(l.art.width > 80.0f && l.art.height > 55.0f);
  for (const auto &r : {l.back, l.tab, l.front, l.a, l.b}) {
    CHECK(r.width > 0.0f && r.height > 0.0f);
    CHECK(inside(r, l.art));
  }
  CHECK(l.tab.y < l.back.y);                         // tab sits on the back wall
  CHECK(l.a.y < l.front.y && l.b.y < l.front.y);     // photos stick out on top...
  CHECK(l.a.y + l.a.height > l.front.y);             // ...and go behind the front
  CHECK(l.b.y + l.b.height > l.front.y);
  CHECK(l.a.x < l.b.x && l.a.x + l.a.width > l.b.x); // layered, not side by side

  // One photo: centred single print.
  vfs::FolderPreview one;
  one.total_items = 1;
  one.items = {image("solo.png")};
  const auto lo = layout(fonts, one, ".peek-solo", ".folder-front");
  CHECK(lo.a.width > 0.0f && lo.a.y < lo.front.y);
  CHECK(filer::folder_art_html(one).find("peek-2") == std::string::npos);

  // No pictures: the plain folder, whatever is inside.
  vfs::FolderPreview docs;
  docs.total_items = 3;
  docs.items = {doc("a.md", "#C2DEC9"), doc("b.cxx", "#ADA8CE")};
  CHECK(filer::folder_art_html(docs) == filer::folder_art_html(vfs::FolderPreview{}));

  // Empty folder: just the folder, no count badge.
  vfs::FolderPreview empty;
  const auto eh = filer::folder_art_html(empty);
  CHECK(eh.find("sheet") == std::string::npos && eh.find("peek") == std::string::npos);
  CHECK(eh.find("folder-count") == std::string::npos);

  // Attribute values are escaped.
  vfs::FolderPreview evil;
  evil.items = {image("x\".png"), image("y.png")};
  CHECK(filer::folder_art_html(evil).find("x&quot;.png") != std::string::npos);

  std::cout << "[folder_art_test] All checks passed!\n";
  return 0;
}
