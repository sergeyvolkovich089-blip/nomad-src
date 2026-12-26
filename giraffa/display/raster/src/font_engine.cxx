#include <giraffa/raster/font_engine.hxx>

#include <hb-ot.h>
#include <hb.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <fstream>
#include <limits>
#include <utility>

namespace giraffa::raster {

namespace {

constexpr float kHbScale = 64.0f;

std::string to_lower_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::string trim_family_token(std::string_view tok) {
  while (!tok.empty() &&
         (std::isspace(static_cast<unsigned char>(tok.front())) ||
          tok.front() == '"' || tok.front() == '\'')) {
    tok.remove_prefix(1);
  }
  while (!tok.empty() &&
         (std::isspace(static_cast<unsigned char>(tok.back())) ||
          tok.back() == '"' || tok.back() == '\'')) {
    tok.remove_suffix(1);
  }
  return to_lower_ascii(tok);
}

std::vector<std::string> split_family_list(std::string_view list) {
  std::vector<std::string> out;
  std::size_t start = 0;
  while (start <= list.size()) {
    const std::size_t comma = list.find(',', start);
    const std::string_view part = (comma == std::string_view::npos)
                                      ? list.substr(start)
                                      : list.substr(start, comma - start);
    std::string cleaned = trim_family_token(part);
    if (!cleaned.empty()) {
      out.push_back(std::move(cleaned));
    }
    if (comma == std::string_view::npos) {
      break;
    }
    start = comma + 1;
  }
  return out;
}

FontMetrics fallback_metrics(float size_px) noexcept {
  FontMetrics fm;
  fm.font_size = size_px;
  fm.ascent = size_px * 0.80f;
  fm.descent = size_px * 0.20f;
  fm.height = fm.ascent + fm.descent;
  fm.x_height = size_px * 0.50f;
  fm.ch_width = size_px * 0.55f;
  fm.line_height = size_px * 1.20f;
  fm.sub_shift = size_px * 0.20f;
  fm.super_shift = size_px * 0.35f;
  return fm;
}

std::size_t count_utf8_codepoints(std::string_view utf8) noexcept {
  std::size_t count = 0;
  for (unsigned char c : utf8) {
    if ((c & 0xC0U) != 0x80U) {
      ++count;
    }
  }
  return count;
}

} // namespace

FontEngine::FontFaceRecord::~FontFaceRecord() {
  if (face != nullptr) {
    hb_face_destroy(face);
  }
  if (blob != nullptr) {
    hb_blob_destroy(blob);
  }
}

FontEngine::FontFaceRecord::FontFaceRecord(FontFaceRecord &&other) noexcept
    : family_lower(std::move(other.family_lower)), weight(other.weight),
      italic(other.italic), bytes(std::move(other.bytes)),
      blob(std::exchange(other.blob, nullptr)),
      face(std::exchange(other.face, nullptr)), upem(other.upem) {}

FontEngine::FontFaceRecord &
FontEngine::FontFaceRecord::operator=(FontFaceRecord &&other) noexcept {
  if (this != &other) {
    if (face != nullptr) {
      hb_face_destroy(face);
    }
    if (blob != nullptr) {
      hb_blob_destroy(blob);
    }
    family_lower = std::move(other.family_lower);
    weight = other.weight;
    italic = other.italic;
    bytes = std::move(other.bytes);
    blob = std::exchange(other.blob, nullptr);
    face = std::exchange(other.face, nullptr);
    upem = other.upem;
  }
  return *this;
}

FontEngine::SizedFontInstance::~SizedFontInstance() {
  if (hb_font != nullptr) {
    hb_font_destroy(hb_font);
  }
}

FontEngine::SizedFontInstance::SizedFontInstance(
    SizedFontInstance &&other) noexcept
    : spec(std::move(other.spec)), face_index(other.face_index),
      hb_font(std::exchange(other.hb_font, nullptr)), metrics(other.metrics) {}

FontEngine::SizedFontInstance &
FontEngine::SizedFontInstance::operator=(SizedFontInstance &&other) noexcept {
  if (this != &other) {
    if (hb_font != nullptr) {
      hb_font_destroy(hb_font);
    }
    spec = std::move(other.spec);
    face_index = other.face_index;
    hb_font = std::exchange(other.hb_font, nullptr);
    metrics = other.metrics;
  }
  return *this;
}

FontEngine::FontEngine() = default;
FontEngine::~FontEngine() = default;

bool FontEngine::register_font_memory(std::string_view family, int weight,
                                      bool italic,
                                      std::span<const std::uint8_t> bytes) {
  if (bytes.empty()) {
    return false;
  }

  FontFaceRecord rec;
  rec.family_lower = trim_family_token(family);
  if (rec.family_lower.empty()) {
    rec.family_lower = "sans-serif";
  }
  rec.weight = weight;
  rec.italic = italic;
  rec.bytes.assign(bytes.begin(), bytes.end());

  rec.blob = hb_blob_create(reinterpret_cast<const char *>(rec.bytes.data()),
                            static_cast<unsigned int>(rec.bytes.size()),
                            HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  if (rec.blob == nullptr || hb_blob_get_length(rec.blob) == 0) {
    return false;
  }

  rec.face = hb_face_create(rec.blob, 0);
  if (rec.face == nullptr || hb_face_get_glyph_count(rec.face) == 0) {
    return false;
  }

  rec.upem = hb_face_get_upem(rec.face);
  if (rec.upem == 0) {
    rec.upem = 1000;
  }

  m_Faces.push_back(std::move(rec));
  return true;
}

bool FontEngine::register_font_file(std::string_view family, int weight,
                                    bool italic, std::string_view path) {
  std::ifstream ifs(std::string(path), std::ios::binary | std::ios::ate);
  if (!ifs) {
    return false;
  }
  const std::streamsize size = ifs.tellg();
  if (size <= 0) {
    return false;
  }
  std::vector<std::uint8_t> buffer(static_cast<std::size_t>(size));
  ifs.seekg(0, std::ios::beg);
  if (!ifs.read(reinterpret_cast<char *>(buffer.data()), size)) {
    return false;
  }
  return register_font_memory(family, weight, italic, buffer);
}

std::size_t FontEngine::match_face(std::string_view family_list, int weight,
                                   bool italic) const {
  if (m_Faces.empty()) {
    return kNoFace;
  }

  const auto requested = split_family_list(family_list);

  auto best_in_family = [&](const std::string &target) -> std::size_t {
    std::size_t best_idx = kNoFace;
    int best_score = std::numeric_limits<int>::max();
    for (std::size_t i = 0; i < m_Faces.size(); ++i) {
      if (!target.empty() && m_Faces[i].family_lower != target) {
        continue;
      }
      const int weight_diff = std::abs(m_Faces[i].weight - weight);
      const int italic_penalty = (m_Faces[i].italic == italic) ? 0 : 1000;
      const int score = weight_diff + italic_penalty;
      if (score < best_score) {
        best_score = score;
        best_idx = i;
      }
    }
    return best_idx;
  };

  for (const auto &fam : requested) {
    const std::size_t idx = best_in_family(fam);
    if (idx != kNoFace) {
      return idx;
    }
  }

  const std::size_t def_idx = best_in_family(to_lower_ascii(m_DefaultFamily));
  if (def_idx != kNoFace) {
    return def_idx;
  }

  return best_in_family("");
}

FontMetrics FontEngine::compute_metrics(const SizedFontInstance &inst) const {
  const float size_px = std::max(1.0f, inst.spec.size_px);
  FontMetrics fm = fallback_metrics(size_px);
  if (inst.hb_font == nullptr) {
    return fm;
  }

  hb_font_extents_t extents{};
  if (hb_font_get_h_extents(inst.hb_font, &extents)) {
    const float asc = static_cast<float>(extents.ascender) / kHbScale;
    const float desc = static_cast<float>(-extents.descender) / kHbScale;
    const float gap = static_cast<float>(extents.line_gap) / kHbScale;
    if (asc > 0.0f) {
      fm.ascent = asc;
      fm.descent = std::max(0.0f, desc);
      fm.height = fm.ascent + fm.descent;
      fm.line_height = fm.height + std::max(0.0f, gap);
    }
  }

  // Measure 'x' height and '0' width for CSS ex/ch units.
  hb_codepoint_t gid = 0;
  if (hb_font_get_nominal_glyph(inst.hb_font, 'x', &gid)) {
    hb_glyph_extents_t gx{};
    if (hb_font_get_glyph_extents(inst.hb_font, gid, &gx) && gx.height < 0) {
      fm.x_height = static_cast<float>(-gx.height) / kHbScale;
    }
  }
  if (hb_font_get_nominal_glyph(inst.hb_font, '0', &gid)) {
    const hb_position_t adv = hb_font_get_glyph_h_advance(inst.hb_font, gid);
    if (adv > 0) {
      fm.ch_width = static_cast<float>(adv) / kHbScale;
    }
  }

  fm.sub_shift = fm.ascent * 0.25f;
  fm.super_shift = fm.ascent * 0.45f;
  return fm;
}

FontId FontEngine::resolve_font(const FontSpec &spec,
                                FontMetrics *out_metrics) {
  SizedFontInstance inst;
  inst.spec = spec;
  inst.spec.size_px = std::max(1.0f, spec.size_px);
  inst.face_index = match_face(spec.family, spec.weight, spec.italic);

  if (inst.face_index != kNoFace) {
    const auto &face_rec = m_Faces[inst.face_index];
    inst.hb_font = hb_font_create(face_rec.face);
    if (inst.hb_font != nullptr) {
      hb_ot_font_set_funcs(inst.hb_font);
      const int scaled =
          static_cast<int>(std::lround(inst.spec.size_px * kHbScale));
      hb_font_set_scale(inst.hb_font, scaled, scaled);
      hb_font_set_ppem(
          inst.hb_font,
          static_cast<unsigned int>(std::lround(inst.spec.size_px)),
          static_cast<unsigned int>(std::lround(inst.spec.size_px)));
    }
  }

  inst.metrics = compute_metrics(inst);
  if (out_metrics != nullptr) {
    *out_metrics = inst.metrics;
  }

  const FontId id = m_NextId++;
  m_Instances.emplace(id, std::move(inst));
  return id;
}

void FontEngine::release_font(FontId id) { m_Instances.erase(id); }

std::string FontEngine::fit_text(FontId id, std::string_view text, float max_w) const {
  std::string s(text);
  if (measure_text(id, s) <= max_w) {
    return s;
  }
  while (!s.empty()) {
    while (s.size() > 1 && (static_cast<unsigned char>(s.back()) & 0xC0U) == 0x80U) {
      s.pop_back(); // the rest of a character of several bytes
    }
    s.pop_back();
    if (measure_text(id, s + "\xE2\x80\xA6") <= max_w) {
      return s + "\xE2\x80\xA6";
    }
  }
  return s;
}

FontMetrics FontEngine::get_metrics(FontId id) const {
  if (auto it = m_Instances.find(id); it != m_Instances.end()) {
    return it->second.metrics;
  }
  return fallback_metrics(16.0f);
}

const FontSpec *FontEngine::get_spec(FontId id) const noexcept {
  if (auto it = m_Instances.find(id); it != m_Instances.end()) {
    return &it->second.spec;
  }
  return nullptr;
}

std::vector<ShapedGlyph> FontEngine::shape_text(FontId id,
                                                std::string_view utf8) const {
  std::vector<ShapedGlyph> out;
  if (utf8.empty()) {
    return out;
  }

  auto it = m_Instances.find(id);
  if (it == m_Instances.end() || it->second.hb_font == nullptr) {
    return out;
  }

  hb_buffer_t *buf = hb_buffer_create();
  hb_buffer_add_utf8(buf, utf8.data(), static_cast<int>(utf8.size()), 0,
                     static_cast<int>(utf8.size()));
  hb_buffer_guess_segment_properties(buf);
  hb_shape(it->second.hb_font, buf, nullptr, 0);

  unsigned int count = 0;
  const hb_glyph_info_t *infos = hb_buffer_get_glyph_infos(buf, &count);
  const hb_glyph_position_t *pos = hb_buffer_get_glyph_positions(buf, &count);

  out.reserve(count);
  for (unsigned int i = 0; i < count; ++i) {
    out.push_back(ShapedGlyph{
        infos[i].codepoint,
        infos[i].cluster,
        static_cast<float>(pos[i].x_advance) / kHbScale,
        static_cast<float>(pos[i].y_advance) / kHbScale,
        static_cast<float>(pos[i].x_offset) / kHbScale,
        static_cast<float>(pos[i].y_offset) / kHbScale,
    });
  }

  hb_buffer_destroy(buf);
  return out;
}

float FontEngine::measure_text(FontId id, std::string_view utf8) const {
  if (utf8.empty()) {
    return 0.0f;
  }
  auto it = m_Instances.find(id);
  if (it == m_Instances.end()) {
    return static_cast<float>(count_utf8_codepoints(utf8)) * 8.0f;
  }
  if (it->second.hb_font == nullptr) {
    return static_cast<float>(count_utf8_codepoints(utf8)) *
           it->second.metrics.ch_width;
  }

  const auto glyphs = shape_text(id, utf8);
  float width = 0.0f;
  for (const auto &g : glyphs) {
    width += g.x_advance;
  }
  return width;
}

std::span<const std::uint8_t> FontEngine::font_bytes(FontId id) const noexcept {
  auto it = m_Instances.find(id);
  if (it == m_Instances.end() || it->second.face_index == kNoFace) {
    return {};
  }
  const auto &bytes = m_Faces[it->second.face_index].bytes;
  return {bytes.data(), bytes.size()};
}

FontId FontEngine::face_id(FontId id) const noexcept {
  auto it = m_Instances.find(id);
  if (it == m_Instances.end() || it->second.face_index == kNoFace) {
    return 0;
  }
  return static_cast<FontId>(it->second.face_index + 1);
}

} // namespace giraffa::raster
