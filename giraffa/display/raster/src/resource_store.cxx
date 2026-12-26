#include <giraffa/raster/image_decoder.hxx>
#include <giraffa/raster/resource_store.hxx>

#include <lunasvg.h>

#include <algorithm>
#include <cmath>
#include <cstring>

namespace giraffa::raster {

ResourceStore::ResourceStore() = default;
ResourceStore::~ResourceStore() = default;

std::string ResourceStore::resolve_uri(std::string_view uri,
                                       std::string_view base_uri) {
  if (uri.empty() || base_uri.empty() ||
      uri.find("://") != std::string_view::npos || uri.front() == '/') {
    return std::string(uri);
  }
  std::string out(base_uri);
  const auto slash = out.rfind('/');
  if (slash != std::string::npos) {
    out.resize(slash + 1);
  } else {
    out.push_back('/');
  }
  out.append(uri);
  return out;
}

bool ResourceStore::register_resource(std::string_view uri,
                                      protocol::ResourceKind kind,
                                      std::span<const std::uint8_t> data) {
  if (uri.empty()) {
    return false;
  }
  std::string key(uri);

  switch (kind) {
  case protocol::ResourceKind::Stylesheet:
    m_Stylesheets[key] =
        std::string(reinterpret_cast<const char *>(data.data()), data.size());
    return true;

  case protocol::ResourceKind::Image:
  case protocol::ResourceKind::Svg: {
    m_Registered[key] = std::vector<std::uint8_t>(data.begin(), data.end());
    if (auto it = m_Uris.find(key); it != m_Uris.end()) {
      it->second.tried = false;
      if (it->second.id != 0) {
        (void)resolve_image(key); // documents hold the id: new pixels under it
      }
    }
    return true;
  }

  case protocol::ResourceKind::Font:
    // Fonts are forwarded to FontEngine by DocumentSurface / RasterEngine.
    return true;
  }
  return false;
}

void ResourceStore::set_uri_loader(UriLoader loader, UriStamp stamp,
                                   std::chrono::milliseconds check_every) {
  m_UriLoader = std::move(loader);
  m_UriStamp = std::move(stamp);
  m_CheckEvery = check_every;
  for (auto &[uri, ref] : m_Uris) {
    ref.tried = ref.tried && ref.id != 0; // the new loader may know the misses
  }
}

void ResourceStore::set_pixel_limit(std::size_t bytes) {
  m_PixelLimit = bytes;
  trim_pixels();
}

void ResourceStore::unregister_resource(std::string_view uri) {
  std::string key(uri);
  m_Stylesheets.erase(key);
  m_Registered.erase(key);
  if (auto it = m_Uris.find(key); it != m_Uris.end()) {
    erase_image(it->second.id);
    m_Uris.erase(it);
  }
}

void ResourceStore::invalidate_uri(std::string_view uri) {
  std::string key(uri);
  m_Registered.erase(key);
  if (auto it = m_Uris.find(key); it != m_Uris.end()) {
    it->second.tried = false;
  }
}

const std::string *ResourceStore::find_stylesheet(std::string_view uri) const {
  auto it = m_Stylesheets.find(std::string(uri));
  if (it == m_Stylesheets.end()) {
    return nullptr;
  }
  return &it->second;
}

ImageId ResourceStore::resolve_image(std::string_view uri,
                                     std::string_view base_uri) {
  std::string key = resolve_uri(uri, base_uri);
  bool registered = m_Registered.contains(key);
  if (!registered) {
    // Also try exact literal URI in case caller registered without base_uri.
    if (std::string literal(uri); m_Registered.contains(literal)) {
      key = std::move(literal);
      registered = true;
    } else if (!m_UriLoader) {
      return 0;
    }
  }

  UriEntry &ref = m_Uris[key];
  if (!registered && m_UriStamp) {
    // A file still being written is read again when it has grown, and a replaced
    // one is shown anew. The stamp is taken before the bytes: a change between
    // the two is noticed next time.
    if (const auto now = Clock::now(); !ref.tried || now - ref.checked >= m_CheckEvery) {
      ref.checked = now;
      if (const auto stamp = m_UriStamp(key); stamp != ref.stamp) {
        ref.stamp = stamp;
        ref.tried = false;
      }
    }
  }
  if (!ref.tried) {
    ref.tried = true;
    // Layout asks for every picture of a document and painting only for those in
    // sight, so a new one is not decoded here. One that takes the place of
    // another is: if it is broken, the old one stays.
    if (auto entry = load(key, /*measure_only=*/ref.id == 0)) {
      if (ref.id == 0) {
        ref.id = m_NextImageId++;
      }
      put(ref.id, std::move(*entry));
    } // else: the picture that was there stays
  }
  return ref.id;
}

std::optional<ResourceStore::ImageEntry> ResourceStore::load(const std::string &uri,
                                                             bool measure_only) {
  std::optional<std::vector<std::uint8_t>> loaded;
  std::span<const std::uint8_t> bytes;
  if (auto it = m_Registered.find(uri); it != m_Registered.end()) {
    bytes = it->second;
  } else if (m_UriLoader) {
    // Platform resources (app://…) and files.
    loaded = m_UriLoader(uri);
    if (loaded) {
      bytes = *loaded;
    }
  }
  if (bytes.empty()) {
    return std::nullopt;
  }

  // Format comes from the bytes; the client's ResourceKind is only a hint.
  ImageEntry entry;
  entry.uri = uri;
  entry.is_svg = looks_like_svg(bytes);
  if (entry.is_svg) {
    // LunaSVG rejects a UTF-8 BOM; looks_like_svg() accepts it.
    if (bytes.size() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB &&
        bytes[2] == 0xBF) {
      bytes = bytes.subspan(3);
    }
    entry.svg_source.assign(reinterpret_cast<const char *>(bytes.data()),
                            bytes.size());
    entry.svg_doc = lunasvg::Document::loadFromData(entry.svg_source.data(),
                                                    entry.svg_source.size());
    if (!entry.svg_doc) {
      return std::nullopt;
    }
    entry.intrinsic_w = static_cast<std::uint32_t>(
        std::max(1.0f, std::ceil(entry.svg_doc->width())));
    entry.intrinsic_h = static_cast<std::uint32_t>(
        std::max(1.0f, std::ceil(entry.svg_doc->height())));
  } else {
    ImageBitmap bitmap;
    const auto decoder = ImageDecoderRegistry::instance().find(bytes);
    if (measure_only && decoder &&
        decoder->measure(bytes, entry.intrinsic_w, entry.intrinsic_h)) {
      return entry;
    }
    if (!decoder || !decoder->decode(bytes, bitmap) || !bitmap.valid()) {
      return std::nullopt;
    }
    entry.intrinsic_w = bitmap.width;
    entry.intrinsic_h = bitmap.height;
    (void)add_rendition(entry, entry.intrinsic_w, entry.intrinsic_h, {},
                        std::move(bitmap));
  }
  return entry;
}

void ResourceStore::put(ImageId id, ImageEntry entry) {
  ImageEntry &slot = m_Images[id];
  drop_pixels(slot);
  slot = std::move(entry);
  trim_pixels();
}

void ResourceStore::erase_image(ImageId id) {
  if (auto it = m_Images.find(id); it != m_Images.end()) {
    drop_pixels(it->second);
    m_Images.erase(it);
  }
}

void ResourceStore::drop_pixels(ImageEntry &entry) {
  for (const auto &r : entry.renditions) {
    m_PixelBytes -= r.bitmap->rgba.size();
  }
  entry.renditions.clear();
}

ResourceStore::Rendition *ResourceStore::find_rendition(ImageEntry &entry,
                                                        std::uint32_t w,
                                                        std::uint32_t h,
                                                        std::string_view css) {
  for (auto &r : entry.renditions) {
    if (r.width == w && r.height == h && r.css == css) {
      r.used = ++m_UseCount;
      return &r;
    }
  }
  return nullptr;
}

std::shared_ptr<const ImageBitmap>
ResourceStore::add_rendition(ImageEntry &entry, std::uint32_t w, std::uint32_t h,
                             std::string_view css, ImageBitmap bitmap) {
  bitmap.id = m_NextImageId++;
  m_PixelBytes += bitmap.rgba.size();
  auto shared = std::make_shared<const ImageBitmap>(std::move(bitmap));
  entry.renditions.push_back({w, h, std::string(css), shared, ++m_UseCount});
  return shared;
}

void ResourceStore::trim_pixels() {
  if (m_PixelBytes <= m_PixelLimit) {
    return;
  }
  struct Candidate {
    bool shown; // false: the full size of a picture that is shown smaller
    std::uint64_t used;
    ImageEntry *entry;
  };
  std::vector<Candidate> oldest;
  for (auto &[id, entry] : m_Images) {
    for (const auto &r : entry.renditions) {
      const bool full = r.width == entry.intrinsic_w && r.height == entry.intrinsic_h;
      oldest.push_back({!full || entry.renditions.size() == 1, r.used, &entry});
    }
  }
  std::ranges::sort(oldest, [](const Candidate &a, const Candidate &b) {
    return a.shown != b.shown ? b.shown : a.used < b.used;
  });
  // Some room to spare, so that this does not run for every new picture.
  const std::size_t goal = m_PixelLimit - m_PixelLimit / 4;
  for (const auto &c : oldest) {
    if (m_PixelBytes <= goal) {
      break;
    }
    if (c.used == m_UseCount) {
      continue; // about to be drawn
    }
    std::erase_if(c.entry->renditions, [&](const Rendition &r) {
      if (r.used != c.used) {
        return false;
      }
      m_PixelBytes -= r.bitmap->rgba.size();
      return true;
    });
  }
}

ImageId ResourceStore::load_inline_svg(std::string_view svg_markup) {
  if (svg_markup.empty()) {
    return 0;
  }
  std::string markup(svg_markup);
  if (auto it = m_InlineSvgs.find(markup); it != m_InlineSvgs.end()) {
    m_Images[it->second].document = m_Document;
    return it->second;
  }
  auto doc = lunasvg::Document::loadFromData(markup.data(), markup.size());
  if (!doc) {
    return 0;
  }

  ImageEntry entry;
  entry.is_svg = true;
  entry.intrinsic_w =
      static_cast<std::uint32_t>(std::max(1.0f, std::ceil(doc->width())));
  entry.intrinsic_h =
      static_cast<std::uint32_t>(std::max(1.0f, std::ceil(doc->height())));
  entry.svg_source = markup;
  entry.svg_doc = std::move(doc);
  entry.document = m_Document;

  const ImageId id = m_NextImageId++;
  m_InlineSvgs.emplace(std::move(markup), id);
  m_Images.emplace(id, std::move(entry));
  return id;
}

void ResourceStore::next_document() {
  ++m_Document;
  std::erase_if(m_InlineSvgs, [&](const auto &item) {
    const ImageId id = item.second;
    if (m_Images.at(id).document + 1 >= m_Document) {
      return false; // of the document being replaced: the next one is often alike
    }
    erase_image(id);
    return true;
  });
}

bool ResourceStore::get_image_size(ImageId id, std::uint32_t &out_w,
                                   std::uint32_t &out_h) const noexcept {
  auto it = m_Images.find(id);
  if (it == m_Images.end()) {
    return false;
  }
  out_w = it->second.intrinsic_w;
  out_h = it->second.intrinsic_h;
  return true;
}

std::shared_ptr<const ImageBitmap>
ResourceStore::acquire_bitmap(ImageId id, std::uint32_t target_w,
                              std::uint32_t target_h,
                              std::string_view svg_override_css) {
  auto it = m_Images.find(id);
  if (it == m_Images.end()) {
    return nullptr;
  }

  ImageEntry &entry = it->second;
  std::uint32_t w = entry.intrinsic_w;
  std::uint32_t h = entry.intrinsic_h;
  if (entry.is_svg) {
    w = (target_w > 0) ? target_w : w;
    h = (target_h > 0) ? target_h : h;
  } else {
    svg_override_css = {};
    if (target_w > 0 && target_h > 0) {
      // Aspect-preserving cover-fit downscale when source is substantially larger
      // than the requested viewport (avoids copying 30+ MB 4K wallpapers every frame).
      const float scale = std::max(static_cast<float>(target_w) / static_cast<float>(w),
                                   static_cast<float>(target_h) / static_cast<float>(h));
      if (scale < 0.85f) {
        w = std::max<std::uint32_t>(1, static_cast<std::uint32_t>(std::round(w * scale)));
        h = std::max<std::uint32_t>(1, static_cast<std::uint32_t>(std::round(h * scale)));
      }
    }
  }
  if (const auto *r = find_rendition(entry, w, h, svg_override_css)) {
    return r->bitmap;
  }

  ImageBitmap out;
  if (entry.is_svg) {
    if (!entry.svg_doc) {
      return nullptr;
    }
    if (entry.svg_css != svg_override_css) {
      if (auto fresh = lunasvg::Document::loadFromData(entry.svg_source.data(),
                                                       entry.svg_source.size())) {
        entry.svg_doc = std::move(fresh);
      }
      if (!svg_override_css.empty()) {
        entry.svg_doc->applyStyleSheet(std::string(svg_override_css));
      }
      entry.svg_css = std::string(svg_override_css);
    }
    auto bmp = entry.svg_doc->renderToBitmap(static_cast<int>(w), static_cast<int>(h));
    if (bmp.isNull()) {
      return nullptr;
    }
    bmp.convertToRGBA();
    out.width = static_cast<std::uint32_t>(bmp.width());
    out.height = static_cast<std::uint32_t>(bmp.height());
    out.rgba.assign(bmp.data(),
                    bmp.data() + static_cast<std::size_t>(out.width) * out.height * 4U);
  } else {
    const auto *source = find_rendition(entry, entry.intrinsic_w, entry.intrinsic_h, {});
    if (source == nullptr) { // not decoded yet, or dropped by trim_pixels()
      auto fresh = entry.unreadable ? std::nullopt : load(entry.uri, false);
      if (!fresh) {
        entry.unreadable = true; // until resolve_image() finds it changed
        return entry.renditions.empty() ? nullptr : entry.renditions.back().bitmap;
      }
      drop_pixels(entry);
      entry = std::move(*fresh);
      auto bitmap = acquire_bitmap(id, target_w, target_h, svg_override_css);
      trim_pixels();
      return bitmap;
    }
    if (!downscale_rgba(*source->bitmap, w, h, out)) {
      return source->bitmap;
    }
  }
  auto bitmap = add_rendition(entry, w, h, svg_override_css, std::move(out));
  trim_pixels();
  return bitmap;
}

} // namespace giraffa::raster
