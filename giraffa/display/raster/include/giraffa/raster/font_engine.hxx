#pragma once

#include <giraffa/raster/canvas.hxx>

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

struct hb_blob_t;
struct hb_face_t;
struct hb_font_t;

namespace giraffa::raster {

struct FontMetrics {
  float font_size = 16.0f;
  float ascent = 12.0f;
  float descent = 4.0f;
  float height = 16.0f;
  float x_height = 8.0f;
  float ch_width = 8.0f;
  float line_height = 20.0f;
  float sub_shift = 4.0f;
  float super_shift = 6.0f;
};

struct ShapedGlyph {
  std::uint32_t glyph_id = 0;
  std::uint32_t cluster = 0;
  float x_advance = 0.0f;
  float y_advance = 0.0f;
  float x_offset = 0.0f;
  float y_offset = 0.0f;
};

struct FontSpec {
  std::string family;
  float size_px = 16.0f;
  int weight = 400;
  bool italic = false;
  bool underline = false;
  bool line_through = false;
  bool overline = false;
  Color decoration_color;
};

/// OS-agnostic OpenType font registry, metrics calculator, and text shaper
/// powered by HarfBuzz (hb-ot-font). Requires no FreeType or Fontconfig at
/// core.
class FontEngine {
public:
  FontEngine();
  ~FontEngine();

  FontEngine(const FontEngine &) = delete;
  FontEngine &operator=(const FontEngine &) = delete;

  /// Registers a TTF/OTF font face from memory bytes under `family`.
  bool register_font_memory(std::string_view family, int weight, bool italic,
                            std::span<const std::uint8_t> bytes);

  /// Convenience helper to load a TTF/OTF file from disk (host/dev
  /// environments).
  bool register_font_file(std::string_view family, int weight, bool italic,
                          std::string_view path);

  /// Resolves or creates a sized font instance matching `spec`.
  [[nodiscard]] FontId resolve_font(const FontSpec &spec,
                                    FontMetrics *out_metrics = nullptr);

  void release_font(FontId id);
  [[nodiscard]] std::size_t instance_count() const noexcept { return m_Instances.size(); }

  /// `text`, or as much of its beginning as fits into `max_w` with an ellipsis.
  [[nodiscard]] std::string fit_text(FontId id, std::string_view text, float max_w) const;

  [[nodiscard]] FontMetrics get_metrics(FontId id) const;
  [[nodiscard]] const FontSpec *get_spec(FontId id) const noexcept;

  /// Measures UTF-8 text advance width in CSS pixels using HarfBuzz shaping.
  [[nodiscard]] float measure_text(FontId id, std::string_view utf8) const;

  /// Shapes UTF-8 text into positioned glyphs (in pixels) for GPU glyph-atlas
  /// renderers or accurate layout.
  [[nodiscard]] std::vector<ShapedGlyph>
  shape_text(FontId id, std::string_view utf8) const;

  /// Returns the raw TTF/OTF bytes backing `id` (e.g. for syncing to
  /// NanoVGCanvas).
  [[nodiscard]] std::span<const std::uint8_t>
  font_bytes(FontId id) const noexcept;

  /// Returns the 1-based registered face ID backing `id` (matching backend
  /// `register_font` order), or `0` when no face is registered.
  [[nodiscard]] FontId face_id(FontId id) const noexcept;

  [[nodiscard]] std::string default_family() const { return m_DefaultFamily; }
  void set_default_family(std::string family) {
    m_DefaultFamily = std::move(family);
  }

private:
  struct FontFaceRecord {
    std::string family_lower;

    int weight = 400;
    bool italic = false;

    std::vector<std::uint8_t> bytes;

    hb_blob_t *blob = nullptr;
    hb_face_t *face = nullptr;

    unsigned int upem = 1000;

    FontFaceRecord() = default;
    ~FontFaceRecord();
    FontFaceRecord(const FontFaceRecord &) = delete;
    FontFaceRecord &operator=(const FontFaceRecord &) = delete;
    FontFaceRecord(FontFaceRecord &&other) noexcept;
    FontFaceRecord &operator=(FontFaceRecord &&other) noexcept;
  };

  struct SizedFontInstance {
    FontSpec spec;
    std::size_t face_index = kNoFace;
    hb_font_t *hb_font = nullptr;
    FontMetrics metrics;

    SizedFontInstance() = default;
    ~SizedFontInstance();
    SizedFontInstance(const SizedFontInstance &) = delete;
    SizedFontInstance &operator=(const SizedFontInstance &) = delete;
    SizedFontInstance(SizedFontInstance &&other) noexcept;
    SizedFontInstance &operator=(SizedFontInstance &&other) noexcept;
  };

  static constexpr std::size_t kNoFace = static_cast<std::size_t>(-1);

  [[nodiscard]] std::size_t match_face(std::string_view family_list, int weight,
                                       bool italic) const;
  [[nodiscard]] FontMetrics
  compute_metrics(const SizedFontInstance &inst) const;

  std::string m_DefaultFamily = "sans-serif";

  std::vector<FontFaceRecord> m_Faces;
  std::unordered_map<FontId, SizedFontInstance> m_Instances;

  FontId m_NextId = 1;
};

} // namespace giraffa::raster
