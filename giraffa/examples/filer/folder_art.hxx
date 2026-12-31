#pragma once

// Folder icon for giraffa-filer: two flat shapes, a back wall with a tab and a
// front wall. A folder with pictures lets one or two of them peek out; nothing
// else is drawn (no counts, no paper), so a full grid stays quiet.

#include <giraffa/vfs/thumbnail_backend.hxx>

#include <string>
#include <string_view>

namespace giraffa::filer {

/// HTML for one folder icon. Uses the first two pictures of `preview` (the
/// thumbnailer orders them pseudo-randomly but stably per folder).
[[nodiscard]] std::string folder_art_html(const vfs::FolderPreview &preview);

/// CSS for folder_art_html(); appended to the filer stylesheet.
[[nodiscard]] std::string_view folder_art_css();

} // namespace giraffa::filer
