#include <giraffa/raster/document_surface.hxx>

#include <litehtml.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <sstream>
#include <utility>

namespace giraffa::raster {

namespace {

Color to_color(const litehtml::web_color &c) noexcept {
  return Color{c.red, c.green, c.blue, c.alpha};
}

RectF to_rect(const litehtml::position &p) noexcept {
  return RectF{static_cast<float>(p.x), static_cast<float>(p.y),
               static_cast<float>(p.width), static_cast<float>(p.height)};
}

Radii to_radii(const litehtml::border_radiuses &r) noexcept {
  return Radii{
      static_cast<float>(std::max(r.top_left_x, r.top_left_y)),
      static_cast<float>(std::max(r.top_right_x, r.top_right_y)),
      static_cast<float>(std::max(r.bottom_right_x, r.bottom_right_y)),
      static_cast<float>(std::max(r.bottom_left_x, r.bottom_left_y)),
  };
}

BorderStyle to_border_style(litehtml::border_style s) noexcept {
  switch (s) {
  case litehtml::border_style_solid:
  case litehtml::border_style_groove:
  case litehtml::border_style_ridge:
  case litehtml::border_style_inset:
  case litehtml::border_style_outset:
    return BorderStyle::Solid;
  case litehtml::border_style_dashed:
    return BorderStyle::Dashed;
  case litehtml::border_style_dotted:
    return BorderStyle::Dotted;
  case litehtml::border_style_double:
    return BorderStyle::Double;
  case litehtml::border_style_none:
  case litehtml::border_style_hidden:
  default:
    return BorderStyle::None;
  }
}

BorderEdge to_border_edge(const litehtml::border &b) noexcept {
  return BorderEdge{static_cast<float>(b.width), to_border_style(b.style),
                    to_color(b.color)};
}

std::string escape_html(std::string_view text) {
  std::string out;
  out.reserve(text.size() + 16);
  for (char c : text) {
    switch (c) {
    case '&':
      out.append("&amp;");
      break;
    case '<':
      out.append("&lt;");
      break;
    case '>':
      out.append("&gt;");
      break;
    case '"':
      out.append("&quot;");
      break;
    default:
      out.push_back(c);
      break;
    }
  }
  return out;
}

std::string normalize_selector(std::string_view target_id) {
  if (target_id.empty()) {
    return {};
  }
  const char first = target_id.front();
  if (first == '#' || first == '.' || first == '[' ||
      target_id.find(' ') != std::string_view::npos ||
      target_id.find('>') != std::string_view::npos) {
    return std::string(target_id);
  }
  std::string sel;
  sel.reserve(target_id.size() + 1);
  sel.push_back('#');
  sel.append(target_id);
  return sel;
}

std::string nearest_element_id(const litehtml::element::ptr &el) {
  for (auto cur = el; cur != nullptr; cur = cur->parent()) {
    if (const char *id = cur->get_attr("id"); id != nullptr && id[0] != '\0') {
      return std::string(id);
    }
  }
  if (el != nullptr) {
    if (const char *tag = el->get_tagName(); tag != nullptr) {
      return std::string(tag);
    }
  }
  return {};
}

std::string format_css_color(const litehtml::web_color &c) {
  char buf[64];
  std::snprintf(buf, sizeof(buf), "rgba(%u,%u,%u,%.3f)",
                static_cast<unsigned>(c.red), static_cast<unsigned>(c.green),
                static_cast<unsigned>(c.blue),
                static_cast<double>(c.alpha) / 255.0);
  return std::string(buf);
}

litehtml::mouse_modifiers to_litehtml_mods(std::uint32_t mods) noexcept {
  litehtml::mouse_modifiers out = litehtml::mouse_modifier_none;
  if ((mods & static_cast<std::uint32_t>(protocol::ModifierFlag::Shift)) != 0) {
    out = out | litehtml::mouse_modifier_shift;
  }
  if ((mods & static_cast<std::uint32_t>(protocol::ModifierFlag::Control)) !=
      0) {
    out = out | litehtml::mouse_modifier_ctrl;
  }
  return out;
}

void apply_clip_chain(ICanvas2D &canvas, const litehtml::clipping *clip) {
  if (clip == nullptr) {
    return;
  }
  std::vector<const litehtml::clipping *> chain;
  for (const auto *c = clip; c != nullptr; c = c->parent()) {
    chain.push_back(c);
  }
  for (auto it = chain.rbegin(); it != chain.rend(); ++it) {
    const auto *c = *it;
    RectF r = to_rect(c->pos());
    if (!c->clips_x()) {
      r.x = -1e6f;
      r.width = 2e6f;
    }
    if (!c->clips_y()) {
      r.y = -1e6f;
      r.height = 2e6f;
    }
    canvas.clip_rect(r, to_radii(c->radius()));
  }
}

std::string update_inline_style(std::string_view existing,
                                std::string_view prop,
                                std::string_view value) {
  std::vector<std::pair<std::string, std::string>> decls;
  std::size_t pos = 0;
  bool replaced = false;

  auto trim = [](std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
      sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
      sv.remove_suffix(1);
    }
    return sv;
  };

  while (pos < existing.size()) {
    const std::size_t semi = existing.find(';', pos);
    const std::string_view item = (semi == std::string_view::npos)
                                      ? existing.substr(pos)
                                      : existing.substr(pos, semi - pos);
    const std::size_t colon = item.find(':');
    if (colon != std::string_view::npos) {
      const std::string_view k = trim(item.substr(0, colon));
      const std::string_view v = trim(item.substr(colon + 1));
      if (!k.empty()) {
        if (k == prop) {
          if (!value.empty()) {
            decls.emplace_back(std::string(k), std::string(value));
          }
          replaced = true;
        } else {
          decls.emplace_back(std::string(k), std::string(v));
        }
      }
    }
    if (semi == std::string_view::npos) {
      break;
    }
    pos = semi + 1;
  }

  if (!replaced && !value.empty()) {
    decls.emplace_back(std::string(prop), std::string(value));
  }

  std::string out;
  for (const auto &[k, v] : decls) {
    out.append(k);
    out.append(": ");
    out.append(v);
    out.append("; ");
  }
  return out;
}

std::vector<std::string> split_csv_trimmed(std::string_view csv) {
  std::vector<std::string> out;
  std::size_t pos = 0;
  while (pos <= csv.size()) {
    const auto comma = csv.find(',', pos);
    std::string_view part = (comma == std::string_view::npos)
                                ? csv.substr(pos)
                                : csv.substr(pos, comma - pos);
    while (!part.empty() &&
           std::isspace(static_cast<unsigned char>(part.front()))) {
      part.remove_prefix(1);
    }
    while (!part.empty() &&
           std::isspace(static_cast<unsigned char>(part.back()))) {
      part.remove_suffix(1);
    }
    if (!part.empty()) {
      out.emplace_back(part);
    }
    if (comma == std::string_view::npos) {
      break;
    }
    pos = comma + 1;
  }
  return out;
}

std::string extract_catalog_lang_tag(std::string_view uri) {
  // Accept either bare tag ("uk", "uk-UA") or URI ("i18n://app/uk.mo").
  std::string_view tag = uri;
  if (const auto slash = tag.rfind('/'); slash != std::string_view::npos) {
    tag = tag.substr(slash + 1);
  }
  if (const auto dot = tag.find('.'); dot != std::string_view::npos) {
    tag = tag.substr(0, dot);
  }
  return std::string(tag);
}

void toggle_class_on_element(const litehtml::element::ptr &el,
                             std::string_view target_cls, bool enabled) {
  const char *cur = el->get_attr("class", "");
  std::istringstream iss(cur ? cur : "");
  std::vector<std::string> classes;
  std::string tok;
  bool found = false;
  while (iss >> tok) {
    if (tok == target_cls) {
      found = true;
      if (enabled) {
        classes.push_back(tok);
      }
    } else {
      classes.push_back(tok);
    }
  }
  if (enabled && !found) {
    classes.emplace_back(target_cls);
  }

  std::string joined;
  for (std::size_t i = 0; i < classes.size(); ++i) {
    if (i > 0) {
      joined.push_back(' ');
    }
    joined.append(classes[i]);
  }
  el->set_attr("class", joined.c_str());
}

void collect_presentations_recursive(
    const litehtml::element::ptr &el,
    std::vector<objects::PresentationHitEntry> &out) {
  if (!el || el->is_in_display_none_subtree()) {
    return;
  }

  const char *obj_type = el->get_attr("data-obj-type");
  const char *accepts = el->get_attr("data-accepts");
  const char *widget_id = el->get_attr("data-widget-id");

  if ((obj_type != nullptr && obj_type[0] != '\0') ||
      (accepts != nullptr && accepts[0] != '\0') ||
      (widget_id != nullptr && widget_id[0] != '\0')) {
    const litehtml::position pos = el->get_placement();
    objects::PresentationHitEntry entry;
    if (const char *id = el->get_attr("id"); id != nullptr) {
      entry.element_id = id;
    }
    if (widget_id != nullptr) {
      entry.titlebar_widget_id = widget_id;
    }
    entry.bounds = objects::BoxF{static_cast<float>(pos.x),
                                 static_cast<float>(pos.y),
                                 static_cast<float>(pos.width),
                                 static_cast<float>(pos.height)};

    if (obj_type != nullptr && obj_type[0] != '\0') {
      objects::LivePresentation pres;
      pres.object_type = obj_type;
      if (const char *ref = el->get_attr("data-obj-ref"); ref != nullptr) {
        pres.object_uri = ref;
      } else if (!entry.element_id.empty()) {
        pres.object_uri = "dom://" + entry.element_id;
      }
      if (const char *lbl = el->get_attr("data-obj-label"); lbl != nullptr) {
        pres.label = lbl;
      } else {
        pres.label = el->get_inner_text();
      }
      if (const char *prev = el->get_attr("data-obj-preview");
          prev != nullptr) {
        pres.preview_uri = prev;
      }
      if (const char *offered = el->get_attr("data-obj-offered");
          offered != nullptr) {
        pres.offered_types = split_csv_trimmed(offered);
      }
      if (const char *cls = el->get_attr("class");
          cls != nullptr &&
          std::string_view(cls).find("obj-stale") != std::string_view::npos) {
        pres.stale = true;
      }
      entry.presentation = std::move(pres);
    }

    if (accepts != nullptr && accepts[0] != '\0') {
      entry.accepted_drop_types = split_csv_trimmed(accepts);
    }

    out.push_back(std::move(entry));
  }

  for (const auto &child : el->children()) {
    collect_presentations_recursive(child, out);
  }
}

void walk_elements_recursive(
    const litehtml::element::ptr &el,
    const std::function<void(const litehtml::element::ptr &)> &fn) {
  if (!el) {
    return;
  }
  fn(el);
  for (const auto &child : el->children()) {
    walk_elements_recursive(child, fn);
  }
}

/// Theme CSS is one leading `:root { --giraffa-*: ...; }` block and the rules
/// after it. Returns the declarations of the block and the rest.
std::pair<std::string_view, std::string_view>
split_theme_css(std::string_view css) {
  constexpr std::string_view kRoot = ":root";
  const auto start = css.find_first_not_of(" \t\r\n");
  if (start == std::string_view::npos || !css.substr(start).starts_with(kRoot)) {
    return {{}, css};
  }
  const auto open = css.find_first_not_of(" \t\r\n", start + kRoot.size());
  if (open == std::string_view::npos || css[open] != '{') {
    return {{}, css};
  }
  const auto close = css.find('}', open);
  if (close == std::string_view::npos) {
    return {{}, css};
  }
  return {css.substr(open + 1, close - open - 1), css.substr(close + 1)};
}

} // namespace

// ============================================================================
// DocumentSurface::Container (litehtml::document_container bridge)
// ============================================================================

class DocumentSurface::Container final : public litehtml::document_container {
public:
  explicit Container(DocumentSurface &owner) noexcept : m_Owner(owner) {}

  /// Theme tokens (`--giraffa-*`) are defaults for var(): whatever the document
  /// itself declares on `:root` stays stronger, before and after a theme switch.
  void set_theme_tokens(std::string_view declarations) {
    m_ThemeTokens = litehtml::style{};
    m_ThemeTokens.add(std::string(declarations), "", this);
  }

  bool theme_token(litehtml::string_id name,
                   litehtml::css_token_vector &result) const {
    const auto *value = m_ThemeTokens.find_property(name);
    if (value == nullptr || !value->is<litehtml::css_token_vector>()) {
      return false;
    }
    result = value->get<litehtml::css_token_vector>();
    return true;
  }

  litehtml::uint_ptr create_font(const litehtml::font_description &descr,
                                 const litehtml::document * /*doc*/,
                                 litehtml::font_metrics *fm) override {
    FontSpec spec;
    spec.family = descr.family;
    spec.size_px = static_cast<float>(descr.size);
    spec.weight = descr.weight;
    spec.italic = (descr.style != litehtml::font_style_normal);
    spec.underline =
        (descr.decoration_line & litehtml::text_decoration_line_underline) != 0;
    spec.line_through =
        (descr.decoration_line & litehtml::text_decoration_line_line_through) !=
        0;
    spec.overline =
        (descr.decoration_line & litehtml::text_decoration_line_overline) != 0;
    spec.decoration_color = to_color(descr.decoration_color);

    FontMetrics out_fm{};
    const FontId id = m_Owner.m_FontEngine.resolve_font(spec, &out_fm);

    if (fm != nullptr) {
      fm->font_size = out_fm.font_size;
      fm->height = out_fm.height;
      fm->ascent = out_fm.ascent;
      fm->descent = out_fm.descent;
      fm->x_height = out_fm.x_height;
      fm->ch_width = out_fm.ch_width;
      fm->line_height = out_fm.line_height;
      fm->draw_spaces = (spec.underline || spec.line_through || spec.overline);
      fm->sub_shift = out_fm.sub_shift;
      fm->super_shift = out_fm.super_shift;
    }

    return static_cast<litehtml::uint_ptr>(id);
  }

  void delete_font(litehtml::uint_ptr hFont) override {
    m_Owner.m_FontEngine.release_font(static_cast<FontId>(hFont));
  }

  litehtml::pixel_t text_width(const char *text,
                               litehtml::uint_ptr hFont) override {
    if (text == nullptr) {
      return litehtml::pixel_t(0.0f);
    }
    return m_Owner.m_FontEngine.measure_text(static_cast<FontId>(hFont), text);
  }

  void draw_text(litehtml::uint_ptr hdc, const char *text,
                 const litehtml::draw_text_opt &opt) override {
    auto *canvas = reinterpret_cast<ICanvas2D *>(hdc);
    if (canvas == nullptr || text == nullptr || text[0] == '\0') {
      return;
    }

    const FontId fid = static_cast<FontId>(opt.font);
    const FontMetrics fm = m_Owner.m_FontEngine.get_metrics(fid);
    const FontSpec *spec = m_Owner.m_FontEngine.get_spec(fid);

    TextDrawParams params;
    const FontId face = m_Owner.m_FontEngine.face_id(fid);
    params.font_id = face != 0 ? face : fid;
    params.font_size = fm.font_size;
    params.bounds = to_rect(opt.pos);
    params.baseline_y = params.bounds.y + fm.ascent;
    params.color = to_color(opt.color);
    params.text = text;
    if (spec != nullptr) {
      params.underline = spec->underline;
      params.line_through = spec->line_through;
      params.overline = spec->overline;
      params.decoration_color = spec->decoration_color;
    }

    canvas->save();
    apply_clip_chain(*canvas, opt.clip);
    canvas->draw_text(params);
    canvas->restore();
  }

  litehtml::pixel_t pt_to_px(float pt) const override {
    return pt * (96.0f / 72.0f);
  }

  litehtml::pixel_t get_default_font_size() const override {
    return litehtml::pixel_t(16.0f);
  }

  const char *get_default_font_name() const override {
    m_DefaultFontNameCache = m_Owner.m_FontEngine.default_family();
    return m_DefaultFontNameCache.c_str();
  }

  void draw_list_marker(litehtml::uint_ptr hdc,
                        const litehtml::list_marker &marker,
                        const litehtml::clipping *clip) override {
    auto *canvas = reinterpret_cast<ICanvas2D *>(hdc);
    if (canvas == nullptr) {
      return;
    }
    canvas->save();
    apply_clip_chain(*canvas, clip);
    const RectF r = to_rect(marker.pos);
    const Color c = to_color(marker.color);
    if (marker.marker_type == litehtml::list_style_type_disc ||
        marker.marker_type == litehtml::list_style_type_circle) {
      const float rad = std::min(r.width, r.height) * 0.5f;
      canvas->fill_rect(r, Radii{rad, rad, rad, rad}, c);
    } else if (marker.marker_type == litehtml::list_style_type_square) {
      canvas->fill_rect(r, {}, c);
    }
    canvas->restore();
  }

  litehtml::uint_ptr load_image(const std::string &src,
                                const std::string &baseurl,
                                bool /*redraw_on_ready*/) override {
    const std::string_view base =
        baseurl.empty() ? std::string_view(m_Owner.m_BaseUri)
                        : std::string_view(baseurl);
    ImageId id = m_Owner.m_LocalResources.resolve_image(src, base);
    if (id != 0) {
      return encode_image_handle(/*shared=*/false, id);
    }
    if (m_Owner.m_SharedResources != nullptr) {
      id = m_Owner.m_SharedResources->resolve_image(src, base);
      if (id != 0) {
        return encode_image_handle(/*shared=*/true, id);
      }
    }
    return 0;
  }

  void get_image_size(litehtml::uint_ptr image_id,
                      litehtml::size &sz) override {
    bool is_shared = false;
    const ImageId id = decode_image_handle(image_id, is_shared);
    if (id == 0) {
      sz.width = 0;
      sz.height = 0;
      return;
    }
    ResourceStore *store =
        is_shared ? m_Owner.m_SharedResources : &m_Owner.m_LocalResources;
    std::uint32_t w = 0;
    std::uint32_t h = 0;
    if (store != nullptr && store->get_image_size(id, w, h)) {
      sz.width = static_cast<float>(w);
      sz.height = static_cast<float>(h);
    }
  }

  void draw_image(litehtml::uint_ptr hdc, const litehtml::background_layer &layer,
                  litehtml::uint_ptr image_id,
                  const litehtml::clipping *clip) override {
    auto *canvas = reinterpret_cast<ICanvas2D *>(hdc);
    if (canvas == nullptr || image_id == 0) {
      return;
    }

    bool is_shared = false;
    const ImageId id = decode_image_handle(image_id, is_shared);
    ResourceStore *store =
        is_shared ? m_Owner.m_SharedResources : &m_Owner.m_LocalResources;
    if (store == nullptr) {
      return;
    }

    const RectF dst = to_rect(layer.origin_box);
    const auto phys_w = static_cast<std::uint32_t>(
        std::max(1.0f, std::ceil(dst.width * m_Owner.m_ScaleFactor)));
    const auto phys_h = static_cast<std::uint32_t>(
        std::max(1.0f, std::ceil(dst.height * m_Owner.m_ScaleFactor)));

    const auto bmp = store->acquire_bitmap(id, phys_w, phys_h);
    if (bmp == nullptr || !bmp->valid()) {
      return;
    }

    const ImageId canvas_img_id = encode_image_handle(is_shared, bmp->id);
    canvas->upload_image(canvas_img_id, *bmp);

    canvas->save();
    apply_clip_chain(*canvas, clip);
    canvas->clip_rect(to_rect(layer.clip_box), to_radii(layer.border_radius));
    canvas->draw_image(canvas_img_id, dst, to_radii(layer.border_radius), 1.0f);
    canvas->restore();
  }

  void draw_solid_fill(litehtml::uint_ptr hdc,
                       const litehtml::background_layer &layer,
                       const litehtml::web_color &color,
                       const litehtml::clipping *clip) override {
    auto *canvas = reinterpret_cast<ICanvas2D *>(hdc);
    if (canvas == nullptr || color.alpha == 0) {
      return;
    }
    canvas->save();
    apply_clip_chain(*canvas, clip);
    canvas->clip_rect(to_rect(layer.clip_box), to_radii(layer.border_radius));
    canvas->fill_rect(to_rect(layer.border_box), to_radii(layer.border_radius),
                      to_color(color));
    canvas->restore();
  }

  void draw_linear_gradient(
      litehtml::uint_ptr hdc, const litehtml::background_layer &layer,
      const litehtml::background_layer::linear_gradient &gradient,
      const litehtml::clipping *clip) override {
    auto *canvas = reinterpret_cast<ICanvas2D *>(hdc);
    if (canvas == nullptr || gradient.color_points.empty()) {
      return;
    }

    LinearGradient g;
    g.x0 = gradient.start.x;
    g.y0 = gradient.start.y;
    g.x1 = gradient.end.x;
    g.y1 = gradient.end.y;
    g.stops.reserve(gradient.color_points.size());
    for (const auto &pt : gradient.color_points) {
      g.stops.push_back(GradientStop{pt.offset, to_color(pt.color)});
    }

    canvas->save();
    apply_clip_chain(*canvas, clip);
    canvas->clip_rect(to_rect(layer.clip_box), to_radii(layer.border_radius));
    canvas->fill_linear_gradient(to_rect(layer.border_box),
                                 to_radii(layer.border_radius), g);
    canvas->restore();
  }

  void draw_radial_gradient(
      litehtml::uint_ptr hdc, const litehtml::background_layer &layer,
      const litehtml::background_layer::radial_gradient &gradient,
      const litehtml::clipping *clip) override {
    auto *canvas = reinterpret_cast<ICanvas2D *>(hdc);
    if (canvas == nullptr || gradient.color_points.empty()) {
      return;
    }

    RadialGradient g;
    g.cx = gradient.position.x;
    g.cy = gradient.position.y;
    g.radius = std::max(gradient.radius.x, gradient.radius.y);
    g.stops.reserve(gradient.color_points.size());
    for (const auto &pt : gradient.color_points) {
      g.stops.push_back(GradientStop{pt.offset, to_color(pt.color)});
    }

    canvas->save();
    apply_clip_chain(*canvas, clip);
    canvas->clip_rect(to_rect(layer.clip_box), to_radii(layer.border_radius));
    canvas->fill_radial_gradient(to_rect(layer.border_box),
                                 to_radii(layer.border_radius), g);
    canvas->restore();
  }

  void draw_conic_gradient(
      litehtml::uint_ptr hdc, const litehtml::background_layer &layer,
      const litehtml::background_layer::conic_gradient &gradient,
      const litehtml::clipping *clip) override {
    if (!gradient.color_points.empty()) {
      draw_solid_fill(hdc, layer, gradient.color_points.front().color, clip);
    }
  }

  void draw_borders(litehtml::uint_ptr hdc, const litehtml::borders &borders,
                    const litehtml::position &draw_pos, bool /*root*/,
                    const litehtml::clipping *clip) override {
    auto *canvas = reinterpret_cast<ICanvas2D *>(hdc);
    if (canvas == nullptr) {
      return;
    }

    Borders b;
    b.top = to_border_edge(borders.top);
    b.right = to_border_edge(borders.right);
    b.bottom = to_border_edge(borders.bottom);
    b.left = to_border_edge(borders.left);
    b.radius = to_radii(borders.radius);

    canvas->save();
    apply_clip_chain(*canvas, clip);
    canvas->draw_borders(to_rect(draw_pos), b);
    canvas->restore();
  }

  void draw_box_shadow(litehtml::uint_ptr hdc, const litehtml::position &box,
                       const litehtml::border_radiuses &radius,
                       const litehtml::shadow_paint &shadow,
                       const litehtml::clipping *clip) override {
    auto *canvas = reinterpret_cast<ICanvas2D *>(hdc);
    if (canvas == nullptr) {
      return;
    }
    BoxShadow s;
    s.box = to_rect(box);
    s.radius = to_radii(radius);
    s.offset_x = static_cast<float>(shadow.x);
    s.offset_y = static_cast<float>(shadow.y);
    s.blur = static_cast<float>(shadow.blur);
    s.spread = static_cast<float>(shadow.spread);
    s.color = to_color(shadow.color);
    s.inset = shadow.inset;

    canvas->save();
    apply_clip_chain(*canvas, clip);
    canvas->draw_box_shadow(s);
    canvas->restore();
  }

  void draw_scrollbar(litehtml::uint_ptr hdc, litehtml::scrollbar_type type,
                      const litehtml::position &pos,
                      const litehtml::position &thumb_pos,
                      const litehtml::web_color &color_track,
                      const litehtml::web_color &color_thumb,
                      const litehtml::clipping *clip) override {
    auto *canvas = reinterpret_cast<ICanvas2D *>(hdc);
    if (canvas == nullptr) {
      return;
    }
    const bool thin = (type == litehtml::scrollbar_vertical_thin ||
                       type == litehtml::scrollbar_horizontal_thin);
    canvas->save();
    apply_clip_chain(*canvas, clip);
    canvas->draw_scrollbar(to_rect(pos), to_rect(thumb_pos),
                           to_color(color_track), to_color(color_thumb), thin);
    canvas->restore();
  }

  void draw_combobox_marker(litehtml::uint_ptr hdc,
                            const litehtml::position &pos,
                            const litehtml::web_color &color,
                            const litehtml::clipping *clip) override {
    auto *canvas = reinterpret_cast<ICanvas2D *>(hdc);
    if (canvas == nullptr) {
      return;
    }
    canvas->save();
    apply_clip_chain(*canvas, clip);
    canvas->draw_combobox_chevron(to_rect(pos), to_color(color));
    canvas->restore();
  }

  void draw_checkbox_marker(litehtml::uint_ptr hdc,
                            const litehtml::position &pos,
                            const litehtml::web_color &color,
                            const litehtml::clipping *clip) override {
    auto *canvas = reinterpret_cast<ICanvas2D *>(hdc);
    if (canvas == nullptr) {
      return;
    }
    canvas->save();
    apply_clip_chain(*canvas, clip);
    canvas->draw_checkbox_mark(to_rect(pos), to_color(color));
    canvas->restore();
  }

  void push_opacity(litehtml::uint_ptr hdc, float opacity) override {
    if (auto *canvas = reinterpret_cast<ICanvas2D *>(hdc)) {
      const bool use_layer = opacity < 0.999f;
      m_OpacityLayerStack.push_back(use_layer);
      if (use_layer) {
        canvas->push_layer(RectF{}, opacity);
      } else {
        canvas->save();
      }
    }
  }

  void pop_opacity(litehtml::uint_ptr hdc) override {
    if (auto *canvas = reinterpret_cast<ICanvas2D *>(hdc)) {
      bool was_layer = false;
      if (!m_OpacityLayerStack.empty()) {
        was_layer = m_OpacityLayerStack.back();
        m_OpacityLayerStack.pop_back();
      }
      if (was_layer) {
        canvas->pop_layer();
      } else {
        canvas->restore();
      }
    }
  }

  void push_transform(litehtml::uint_ptr hdc,
                      const litehtml::transform_matrix &m) override {
    if (auto *canvas = reinterpret_cast<ICanvas2D *>(hdc)) {
      canvas->save();
      canvas->concat_transform(Transform2D{
          static_cast<float>(m.xx), static_cast<float>(m.yx),
          static_cast<float>(m.xy), static_cast<float>(m.yy),
          static_cast<float>(m.x0), static_cast<float>(m.y0)});
    }
  }

  void pop_transform(litehtml::uint_ptr hdc) override {
    if (auto *canvas = reinterpret_cast<ICanvas2D *>(hdc)) {
      canvas->restore();
    }
  }

  litehtml::uint_ptr svg_load(const char *svg_code) override {
    if (svg_code == nullptr) {
      return 0;
    }
    const ImageId id = m_Owner.m_LocalResources.load_inline_svg(svg_code);
    return id != 0 ? encode_image_handle(/*shared=*/false, id) : 0;
  }

  litehtml::size svg_size(litehtml::uint_ptr svg_id) override {
    litehtml::size sz{};
    get_image_size(svg_id, sz);
    return sz;
  }

  void svg_draw(litehtml::uint_ptr hdc, litehtml::uint_ptr svg_id,
                const litehtml::position &pos,
                const litehtml::web_color &current_color,
                const litehtml::svg_paint &fill,
                const litehtml::clipping *clip) override {
    auto *canvas = reinterpret_cast<ICanvas2D *>(hdc);
    if (canvas == nullptr || svg_id == 0) {
      return;
    }
    bool is_shared = false;
    const ImageId id = decode_image_handle(svg_id, is_shared);
    if (id == 0) {
      return;
    }

    const RectF dst = to_rect(pos);
    const auto phys_w = static_cast<std::uint32_t>(
        std::max(1.0f, std::ceil(dst.width * m_Owner.m_ScaleFactor)));
    const auto phys_h = static_cast<std::uint32_t>(
        std::max(1.0f, std::ceil(dst.height * m_Owner.m_ScaleFactor)));

    std::string override_css;
    if (fill.type == litehtml::svg_paint::paint_color) {
      const auto &col =
          fill.color.is_current_color ? current_color : fill.color;
      override_css = "svg { color: " + format_css_color(current_color) +
                     "; fill: " + format_css_color(col) + "; }";
    } else if (fill.type == litehtml::svg_paint::paint_none) {
      override_css =
          "svg { color: " + format_css_color(current_color) + "; fill: none; }";
    }

    const auto bmp =
        m_Owner.m_LocalResources.acquire_bitmap(id, phys_w, phys_h, override_css);
    if (bmp == nullptr || !bmp->valid()) {
      return;
    }

    const ImageId canvas_img_id = encode_image_handle(is_shared, bmp->id);
    canvas->upload_image(canvas_img_id, *bmp);

    canvas->save();
    apply_clip_chain(*canvas, clip);
    canvas->draw_image(canvas_img_id, dst, {}, 1.0f);
    canvas->restore();
  }

  void set_caption(const char *caption) override {
    m_Owner.m_Title = caption != nullptr ? caption : "";
  }

  void set_base_url(const char *base_url) override {
    if (base_url != nullptr) {
      m_Owner.m_BaseUri = base_url;
    }
  }

  void link(const std::shared_ptr<litehtml::document> &doc,
            const litehtml::element::ptr &el) override {
    if (!doc || !el) {
      return;
    }
    const char *rel = el->get_attr("rel");
    const char *href = el->get_attr("href");
    if (rel != nullptr && href != nullptr &&
        std::string_view(rel) == "stylesheet") {
      std::string css_text;
      std::string base = m_Owner.m_BaseUri;
      import_css(css_text, href, base);
      if (!css_text.empty()) {
        doc->add_stylesheet(css_text.c_str(), base.c_str(),
                            el->get_attr("media"), href);
      }
    }
  }

  void on_anchor_click(const char *url,
                       const litehtml::element::ptr &el) override {
    SemanticUiEvent ev;
    ev.kind = protocol::UiEventKind::Click;
    ev.target_id = nearest_element_id(el);
    ev.value = url != nullptr ? url : "";
    ev.local_x = m_Owner.m_LastPointerX;
    ev.local_y = m_Owner.m_LastPointerY;
    ev.modifiers = m_Owner.m_LastModifiers;
    m_Owner.emit_ui_event(std::move(ev));
  }

  bool on_element_click(const litehtml::element::ptr &el) override {
    const std::string tid = nearest_element_id(el);
    if (tid.empty()) {
      return false;
    }
    SemanticUiEvent ev;
    ev.kind = protocol::UiEventKind::Click;
    ev.target_id = tid;
    if (el != nullptr) {
      if (const char *val = el->get_attr("value"); val != nullptr) {
        ev.value = val;
      }
    }
    ev.local_x = m_Owner.m_LastPointerX;
    ev.local_y = m_Owner.m_LastPointerY;
    ev.modifiers = m_Owner.m_LastModifiers;
    m_Owner.emit_ui_event(std::move(ev));
    return true;
  }

  void on_mouse_event(const litehtml::element::ptr &el,
                      litehtml::mouse_event event) override {
    const std::string tid = nearest_element_id(el);
    if (tid.empty()) {
      return;
    }
    SemanticUiEvent ev;
    ev.kind = (event == litehtml::mouse_event_enter)
                  ? protocol::UiEventKind::HoverEnter
                  : protocol::UiEventKind::HoverLeave;
    ev.target_id = tid;
    ev.local_x = m_Owner.m_LastPointerX;
    ev.local_y = m_Owner.m_LastPointerY;
    ev.modifiers = m_Owner.m_LastModifiers;
    m_Owner.emit_ui_event(std::move(ev));
  }

  void on_focus_change(const litehtml::element::ptr &el, const char *element_id,
                       litehtml::control_type /*type*/,
                       const litehtml::control_data & /*data*/) override {
    SemanticUiEvent ev;
    ev.kind = (el != nullptr) ? protocol::UiEventKind::FocusIn
                              : protocol::UiEventKind::FocusOut;
    ev.target_id = (element_id != nullptr) ? element_id : nearest_element_id(el);
    ev.local_x = m_Owner.m_LastPointerX;
    ev.local_y = m_Owner.m_LastPointerY;
    ev.modifiers = m_Owner.m_LastModifiers;
    m_Owner.emit_ui_event(std::move(ev));
  }

  void on_change(const litehtml::element::ptr &el, const char *element_id,
                 const litehtml::control_data &data) override {
    SemanticUiEvent ev;
    ev.kind = protocol::UiEventKind::InputChange;
    ev.target_id = (element_id != nullptr) ? element_id : nearest_element_id(el);
    if (const auto *b = std::get_if<bool>(&data)) {
      ev.value = *b ? "true" : "false";
    } else if (const auto *t = std::get_if<litehtml::text_control_data>(&data)) {
      ev.value = t->text;
    }
    m_Owner.emit_ui_event(std::move(ev));
  }

  void on_submit(const litehtml::form_data &data) override {
    SemanticUiEvent ev;
    ev.kind = protocol::UiEventKind::Submit;
    ev.target_id = data.id;
    ev.value = data.action;
    m_Owner.emit_ui_event(std::move(ev));
  }

  void set_cursor(const char *cursor) override {
    m_Owner.m_Cursor = cursor != nullptr ? cursor : "default";
  }

  void transform_text(std::string &text, litehtml::text_transform tt) override {
    switch (tt) {
    case litehtml::text_transform_uppercase:
      text = m_Owner.m_Translator.to_upper(text);
      break;
    case litehtml::text_transform_lowercase:
      text = m_Owner.m_Translator.to_lower(text);
      break;
    case litehtml::text_transform_capitalize:
      text = m_Owner.m_Translator.to_title(text);
      break;
    case litehtml::text_transform_none:
    default:
      break;
    }
  }

  void import_css(std::string &text, const std::string &url,
                  std::string &baseurl) override {
    const std::string resolved = ResourceStore::resolve_uri(
        url, baseurl.empty() ? std::string_view(m_Owner.m_BaseUri)
                             : std::string_view(baseurl));
    if (const auto *found = m_Owner.m_LocalResources.find_stylesheet(resolved)) {
      text = *found;
      return;
    }
    if (const auto *found = m_Owner.m_LocalResources.find_stylesheet(url)) {
      text = *found;
      return;
    }
    if (m_Owner.m_SharedResources != nullptr) {
      if (const auto *found =
              m_Owner.m_SharedResources->find_stylesheet(resolved)) {
        text = *found;
        return;
      }
      if (const auto *found = m_Owner.m_SharedResources->find_stylesheet(url)) {
        text = *found;
        return;
      }
    }
  }

  void get_viewport(litehtml::position &viewport) const override {
    viewport.x = 0;
    viewport.y = 0;
    viewport.width = static_cast<float>(m_Owner.m_ViewportW);
    viewport.height = static_cast<float>(m_Owner.m_ViewportH);
  }

  litehtml::element::ptr
  create_element(const char *tag_name,
                 const litehtml::string_map & /*attributes*/,
                 const std::shared_ptr<litehtml::document> &doc) override {
    if (std::string_view(tag_name) == "html") {
      return std::make_shared<RootElement>(doc, *this);
    }
    return nullptr;
  }

  void get_media_features(litehtml::media_features &media) const override {
    media.type = litehtml::media_type_screen;
    media.width = static_cast<float>(m_Owner.m_ViewportW);
    media.height = static_cast<float>(m_Owner.m_ViewportH);
    media.device_width = media.width;
    media.device_height = media.height;
    media.color = 8;
    media.monochrome = 0;
    media.color_index = 256;
    media.resolution = 96.0f * m_Owner.m_ScaleFactor;
    media.hover = litehtml::media_hover_hover;
    media.any_hover = litehtml::media_hover_hover;
    media.pointer = litehtml::media_pointer_fine;
    media.any_pointer = litehtml::media_pointer_fine;
  }

  void get_language(std::string &language, std::string &culture) const override {
    language = m_Owner.m_Translator.locale().language;
    culture = m_Owner.m_Translator.locale().tag();
  }

private:
  /// `<html>`: var() climbs up to it, and past it asks for the theme tokens.
  class RootElement final : public litehtml::html_tag {
  public:
    RootElement(const std::shared_ptr<litehtml::document> &doc,
                const Container &container)
        : litehtml::html_tag(doc), m_Container(container) {}

    bool get_custom_property(litehtml::string_id name,
                             litehtml::css_token_vector &result) const override {
      return litehtml::html_tag::get_custom_property(name, result) ||
             m_Container.theme_token(name, result);
    }

  private:
    const Container &m_Container; // owned by the surface, like the document
  };

  std::vector<bool> m_OpacityLayerStack;
  static constexpr litehtml::uint_ptr kSharedBit =
      litehtml::uint_ptr{1} << (sizeof(litehtml::uint_ptr) * 8 - 1);
  static constexpr litehtml::uint_ptr kDocumentLocalBit =
      litehtml::uint_ptr{1} << (sizeof(litehtml::uint_ptr) * 8 - 3);

  litehtml::uint_ptr encode_image_handle(bool shared,
                                         ImageId id) const noexcept {
    if (shared) {
      return static_cast<litehtml::uint_ptr>(id) | kSharedBit;
    }
    const litehtml::uint_ptr inst =
        static_cast<litehtml::uint_ptr>(m_Owner.m_InstanceId & 0x1FFFFFFFULL)
        << 32;
    return kDocumentLocalBit | inst |
           static_cast<litehtml::uint_ptr>(id & 0xFFFFFFFFULL);
  }

  static ImageId decode_image_handle(litehtml::uint_ptr h,
                                     bool &out_shared) noexcept {
    out_shared = (h & kSharedBit) != 0;
    if (out_shared) {
      return static_cast<ImageId>(h & ~kSharedBit);
    }
    return static_cast<ImageId>(h & 0xFFFFFFFFULL);
  }

  DocumentSurface &m_Owner;
  litehtml::style m_ThemeTokens;
  mutable std::string m_DefaultFontNameCache;
};

// ============================================================================
// DocumentSurface
// ============================================================================

DocumentSurface::DocumentSurface(FontEngine &font_engine,
                                 ResourceStore *shared_resources)
    : m_FontEngine(font_engine), m_SharedResources(shared_resources),
      m_Container(std::make_unique<Container>(*this)) {
  static std::atomic<std::uint64_t> s_NextInstanceId{1};
  m_InstanceId = s_NextInstanceId.fetch_add(1, std::memory_order_relaxed);
}

DocumentSurface::~DocumentSurface() = default;

void DocumentSurface::set_viewport(std::uint32_t width, std::uint32_t height,
                                   float scale_factor) {
  const float safe_scale = std::max(0.25f, scale_factor);
  if (m_ViewportW == width && m_ViewportH == height &&
      std::abs(m_ScaleFactor - safe_scale) < 0.001f) {
    return;
  }
  m_ViewportW = width;
  m_ViewportH = height;
  m_ScaleFactor = safe_scale;
  m_LayoutDirty = true;
  mark_dirty();
  if (m_Document) {
    m_Document->media_changed();
    m_Document->invalidate_layout_cache();
  }
}

void DocumentSurface::set_locale(const i18n::LocaleId &locale) {
  m_Translator.set_locale(locale);
  if (m_Document && m_Document->root()) {
    const char *dir =
        (locale.direction == protocol::TextDirection::Rtl) ? "rtl" : "ltr";
    m_Document->root()->set_attr("dir", dir);
    m_Document->root()->set_attr("lang", locale.tag().c_str());
    apply_translations();
    m_Document->lang_changed();
    m_Document->root()->compute_styles(true);
    m_Document->invalidate_layout_cache();
  }
  m_LayoutDirty = true;
  mark_dirty();
}

void DocumentSurface::set_theme_css(std::string css) {
  if (css == m_ThemeCss) {
    return;
  }
  m_ThemeCss = std::move(css);
  const auto [tokens, rules] = split_theme_css(m_ThemeCss);
  m_Container->set_theme_tokens(tokens);
  if (m_Document) {
    // The rules (the shared kit) read the tokens and are the same in every
    // theme, so a document already on screen only needs its var() resolved anew.
    m_Document->lang_changed(); // litehtml's "restyle everything"
    m_Document->invalidate_layout_cache();
  }
  m_LayoutDirty = true;
  mark_dirty();
}

void DocumentSurface::apply_state_classes() {
  if (!m_Document || !m_Document->root()) {
    return;
  }
  const bool is_window =
      (m_PresentationMode == protocol::SurfacePresentationMode::Window);
  const bool is_widget =
      (m_PresentationMode == protocol::SurfacePresentationMode::Widget);
  const bool is_mini =
      (m_PresentationMode == protocol::SurfacePresentationMode::Mini);
  auto apply_to = [&](const litehtml::element::ptr &el) {
    if (!el) return;
    toggle_class_on_element(el, "giraffa-mode-window", is_window);
    toggle_class_on_element(el, "giraffa-mode-widget", is_widget);
    toggle_class_on_element(el, "giraffa-mode-mini", is_mini);
    toggle_class_on_element(el, "giraffa-focused", m_Focused);
    toggle_class_on_element(el, "giraffa-inactive", !m_Focused);
    el->parse_attributes();
  };
  apply_to(m_Document->root());
  if (auto body = m_Document->root()->select_one("body")) {
    apply_to(body);
  }
}

void DocumentSurface::set_presentation_mode(
    protocol::SurfacePresentationMode mode) {
  if (m_PresentationMode == mode) {
    return;
  }
  m_PresentationMode = mode;
  if (m_Document && m_Document->root()) {
    apply_state_classes();
    m_Document->root()->compute_styles(true);
    m_LayoutDirty = true;
    mark_dirty();
  }
}

void DocumentSurface::set_focused(bool focused) {
  if (m_Focused == focused) {
    return;
  }
  m_Focused = focused;
  if (m_Document && m_Document->root()) {
    apply_state_classes();
    m_Document->root()->compute_styles(true);
    m_LayoutDirty = true;
    mark_dirty();
  }
}

void DocumentSurface::apply_translations() {
  if (!m_Document || !m_Document->root()) {
    return;
  }

  std::vector<std::pair<litehtml::element::ptr, std::string>> text_updates;

  walk_elements_recursive(
      m_Document->root(), [&](const litehtml::element::ptr &el) {
        // set_attr() moves the element's attributes: what get_attr() returned
        // before is dangling afterwards, so everything is copied first.
        auto attr_of = [&el](const char *name) {
          const char *v = el->get_attr(name);
          return std::string(v != nullptr ? v : "");
        };
        if (const std::string key = attr_of("data-i18n"); !key.empty()) {
          const std::string ctx = attr_of("data-i18n-ctx");
          const char *orig = el->get_attr("data-i18n-orig");
          std::string fallback;
          if (orig != nullptr) {
            fallback = orig;
          } else {
            fallback = el->get_inner_text();
            el->set_attr("data-i18n-orig", fallback.c_str());
          }
          const std::string translated =
              m_Translator.translate(key, fallback, ctx);
          text_updates.emplace_back(el, translated);
        }

        if (const std::string title_key = attr_of("data-i18n-title");
            !title_key.empty()) {
          const char *orig_t = el->get_attr("data-i18n-title-orig");
          std::string fallback = orig_t ? orig_t : el->get_attr("title", "");
          if (orig_t == nullptr) {
            el->set_attr("data-i18n-title-orig", fallback.c_str());
          }
          const std::string tr = m_Translator.translate(title_key, fallback);
          el->set_attr("title", tr.c_str());
        }

        if (const std::string attr_spec = attr_of("data-i18n-attr");
            !attr_spec.empty()) {
          // Format: "title:tooltip.save;placeholder:search.hint"
          std::string_view sv(attr_spec);
          std::size_t pos = 0;
          while (pos <= sv.size()) {
            const auto semi = sv.find(';', pos);
            std::string_view pair = (semi == std::string_view::npos)
                                        ? sv.substr(pos)
                                        : sv.substr(pos, semi - pos);
            if (const auto colon = pair.find(':');
                colon != std::string_view::npos) {
              std::string attr(pair.substr(0, colon));
              std::string key(pair.substr(colon + 1));
              const std::string orig_attr = "data-i18n-orig-" + attr;
              const char *saved = el->get_attr(orig_attr.c_str());
              std::string fb =
                  saved ? saved : el->get_attr(attr.c_str(), "");
              if (saved == nullptr) {
                el->set_attr(orig_attr.c_str(), fb.c_str());
              }
              const std::string tr = m_Translator.translate(key, fb);
              el->set_attr(attr.c_str(), tr.c_str());
            }
            if (semi == std::string_view::npos) {
              break;
            }
            pos = semi + 1;
          }
        }
      });

  for (const auto &[el, text] : text_updates) {
    const std::string escaped = escape_html(text);
    m_Document->append_children_from_string(*el, escaped.c_str(),
                                            /*replace_existing=*/true);
  }
}

bool DocumentSurface::register_resource(std::string_view uri,
                                        protocol::ResourceKind kind,
                                        std::span<const std::uint8_t> data) {
  if (kind == protocol::ResourceKind::Font) {
    const bool ok =
        m_FontEngine.register_font_memory(uri, /*weight=*/400, /*italic=*/false,
                                          data);
    if (ok) {
      m_LayoutDirty = true;
      mark_dirty();
    }
    return ok;
  }
  if (kind == protocol::ResourceKind::TranslationCatalog) {
    const std::string lang = extract_catalog_lang_tag(uri);
    const bool ok = m_Translator.register_catalog_memory(lang, data);
    if (ok && m_Document) {
      apply_translations();
      m_Document->invalidate_layout_cache();
      m_LayoutDirty = true;
      mark_dirty();
    }
    return ok;
  }
  const bool ok = m_LocalResources.register_resource(uri, kind, data);
  if (ok) {
    m_LayoutDirty = true;
    mark_dirty();
  }
  return ok;
}

void DocumentSurface::unregister_resource(std::string_view uri) {
  m_LocalResources.unregister_resource(uri);
  mark_dirty();
}

bool DocumentSurface::load_document(std::string_view html, std::string_view css,
                                    std::string_view base_uri,
                                    std::string_view view_key) {
  if (std::string view = std::string(base_uri) + '\n' + std::string(view_key);
      view != m_View) {
    m_View = std::move(view);
    m_HeldId.clear();
    m_ScrollX = 0.0f;
    m_ScrollY = 0.0f;
  } // else layout() keeps the position inside the new document
  m_LocalResources.next_document();
  m_BaseUri = std::string(base_uri);
  m_UserCss = std::string(css);

  std::string combined_css(split_theme_css(m_ThemeCss).second);
  if (!m_UserCss.empty()) {
    if (!combined_css.empty()) {
      combined_css.push_back('\n');
    }
    combined_css.append(m_UserCss);
  }

  const std::string html_str(html);
  m_Document = litehtml::document::createFromString(
      html_str, m_Container.get(), litehtml::master_css, combined_css);
  if (!m_Document) {
    return false;
  }

  if (m_Document->root()) {
    const char *dir =
        (m_Translator.locale().direction == protocol::TextDirection::Rtl)
            ? "rtl"
            : "ltr";
    m_Document->root()->set_attr("dir", dir);
    m_Document->root()->set_attr("lang", m_Translator.locale().tag().c_str());
    apply_translations();
    apply_state_classes();
    m_Document->root()->compute_styles(true);
  }

  m_PointerLost = true;
  m_LayoutDirty = true;
  mark_dirty();
  return true;
}

void DocumentSurface::resume_pointer() {
  if (!std::exchange(m_PointerLost, false) || !m_PointerInside) {
    return;
  }
  m_ResumingPointer = true;
  const auto redraw = [](const litehtml::position &) {}; // all of it is drawn anew
  const auto mods = to_litehtml_mods(m_LastModifiers);
  const float x = m_LastPointerX, y = m_LastPointerY;
  (void)m_Document->on_mouse_over(x + m_ScrollX, y + m_ScrollY, x, y, mods, redraw);
  if (!m_HeldId.empty() && id_under_pointer() == m_HeldId) {
    (void)m_Document->on_lbutton_down(x + m_ScrollX, y + m_ScrollY, x, y, mods, redraw);
  }
  m_ResumingPointer = false;
}

std::string DocumentSurface::id_under_pointer() const {
  return nearest_element_id(std::const_pointer_cast<litehtml::element>(m_Document->get_over_element()));
}

bool DocumentSurface::set_slot_html(std::string_view slot_name,
                                    std::string_view html) {
  if (!m_Document || !m_Document->root() || slot_name.empty()) {
    return false;
  }
  const std::string selector =
      "[data-slot=\"" + std::string(slot_name) + "\"]";
  auto el = m_Document->root()->select_one(selector);
  if (!el) {
    return false;
  }
  const std::string html_str(html);
  m_Document->append_children_from_string(*el, html_str.c_str(),
                                          /*replace_existing=*/true);
  apply_translations();
  m_Document->root()->compute_styles(true);
  m_Document->invalidate_layout_cache();
  m_LayoutDirty = true;
  mark_dirty();
  return true;
}

bool DocumentSurface::update_presentation_state(std::string_view object_uri,
                                                bool stale,
                                                std::string_view new_label) {
  if (!m_Document || !m_Document->root() || object_uri.empty()) {
    return false;
  }

  std::vector<litehtml::element::ptr> matched;
  walk_elements_recursive(
      m_Document->root(), [&](const litehtml::element::ptr &el) {
        if (const char *ref = el->get_attr("data-obj-ref");
            ref != nullptr && std::string_view(ref) == object_uri) {
          matched.push_back(el);
        }
      });

  if (matched.empty()) {
    return false;
  }

  for (const auto &el : matched) {
    toggle_class_on_element(el, "obj-stale", stale);
    if (!new_label.empty()) {
      const std::string lbl(new_label);
      el->set_attr("data-obj-label", lbl.c_str());
      const std::string escaped = escape_html(lbl);
      m_Document->append_children_from_string(*el, escaped.c_str(),
                                              /*replace_existing=*/true);
    }
    m_Document->restyle(*el);
  }

  m_Document->root()->compute_styles(true);
  m_Document->append_children_from_string(*m_Document->root(), "", false);
  m_Document->invalidate_layout_cache();
  m_LayoutDirty = true;
  mark_dirty();
  return true;
}

bool DocumentSurface::apply_dom_patch(const protocol::ApplyDomPatch &patch) {
  if (!m_Document || !m_Document->root() || patch.ops() == nullptr) {
    return false;
  }

  bool any_changed = false;
  bool style_recompute_needed = false;
  bool render_tree_dirty = false;
  bool new_elements = false;
  auto root = m_Document->root();
  // Its attributes say which rules fit it, and whether it is shown at all.
  const auto restyled = [&](const litehtml::element::ptr &el) {
    m_Document->restyle(*el);
    style_recompute_needed = true;
    render_tree_dirty = true;
  };

  for (const auto *entry : *patch.ops()) {
    if (entry == nullptr) {
      continue;
    }

    switch (entry->op_type()) {
    case protocol::DomPatchOp::PatchSetText: {
      const auto *op = entry->op_as_PatchSetText();
      if (op && op->target_id() && op->text()) {
        if (auto el = root->select_one(
                normalize_selector(op->target_id()->string_view()))) {
          const std::string escaped = escape_html(op->text()->string_view());
          m_Document->append_children_from_string(*el, escaped.c_str(),
                                                  /*replace_existing=*/true,
                                                  /*rebuild=*/false);
          render_tree_dirty = true;
          any_changed = true;
        }
      }
      break;
    }

    case protocol::DomPatchOp::PatchSetAttr: {
      const auto *op = entry->op_as_PatchSetAttr();
      if (op && op->target_id() && op->name() && op->value()) {
        if (auto el = root->select_one(
                normalize_selector(op->target_id()->string_view()))) {
          el->set_attr(op->name()->c_str(), op->value()->c_str());
          restyled(el);
          any_changed = true;
        }
      }
      break;
    }

    case protocol::DomPatchOp::PatchRemoveAttr: {
      const auto *op = entry->op_as_PatchRemoveAttr();
      if (op && op->target_id() && op->name()) {
        if (auto el = root->select_one(
                normalize_selector(op->target_id()->string_view()))) {
          el->remove_attr(op->name()->c_str());
          restyled(el);
          any_changed = true;
        }
      }
      break;
    }

    case protocol::DomPatchOp::PatchToggleClass: {
      const auto *op = entry->op_as_PatchToggleClass();
      if (op && op->target_id() && op->class_name()) {
        if (auto el = root->select_one(
                normalize_selector(op->target_id()->string_view()))) {
          toggle_class_on_element(el, op->class_name()->string_view(),
                                  op->enabled());
          restyled(el);
          any_changed = true;
        }
      }
      break;
    }

    case protocol::DomPatchOp::PatchSetInlineStyle: {
      const auto *op = entry->op_as_PatchSetInlineStyle();
      if (op && op->target_id() && op->property() && op->value()) {
        if (auto el = root->select_one(
                normalize_selector(op->target_id()->string_view()))) {
          const char *cur = el->get_attr("style", "");
          const std::string updated = update_inline_style(
              cur ? cur : "", op->property()->string_view(),
              op->value()->string_view());
          el->set_attr("style", updated.c_str());
          el->parse_attributes();
          el->refresh_styles(true);
          style_recompute_needed = true;
          any_changed = true;
        }
      }
      break;
    }

    case protocol::DomPatchOp::PatchSetInnerHtml: {
      const auto *op = entry->op_as_PatchSetInnerHtml();
      if (op && op->target_id() && op->html()) {
        if (auto el = root->select_one(
                normalize_selector(op->target_id()->string_view()))) {
          m_Document->append_children_from_string(*el, op->html()->c_str(),
                                                  /*replace_existing=*/true,
                                                  /*rebuild=*/false);
          new_elements = true;
          any_changed = true;
        }
      }
      break;
    }

    case protocol::DomPatchOp::PatchInsertHtml: {
      const auto *op = entry->op_as_PatchInsertHtml();
      if (op && op->target_id() && op->html()) {
        if (auto el = root->select_one(
                normalize_selector(op->target_id()->string_view()))) {
          if (op->position() == protocol::InsertPosition::BeforeEnd ||
              op->position() == protocol::InsertPosition::AfterBegin) {
            m_Document->append_children_from_string(*el, op->html()->c_str(),
                                                    /*replace_existing=*/false,
                                                    /*rebuild=*/false);
          } else if (auto par = el->parent()) {
            m_Document->append_children_from_string(*par, op->html()->c_str(),
                                                    /*replace_existing=*/false,
                                                    /*rebuild=*/false);
          }
          new_elements = true;
          any_changed = true;
        }
      }
      break;
    }

    case protocol::DomPatchOp::PatchRemoveNode: {
      const auto *op = entry->op_as_PatchRemoveNode();
      if (op && op->target_id()) {
        if (auto el = root->select_one(
                normalize_selector(op->target_id()->string_view()))) {
          if (auto par = el->parent()) {
            par->removeChild(el);
            render_tree_dirty = true;
            any_changed = true;
          }
        }
      }
      break;
    }

    case protocol::DomPatchOp::PatchAppendCss: {
      const auto *op = entry->op_as_PatchAppendCss();
      if (op && op->css()) {
        m_UserCss.append("\n");
        m_UserCss.append(op->css()->string_view());

        m_Document->add_user_styles(op->css()->str(), m_BaseUri);
        style_recompute_needed = true;
        any_changed = true;
      }
      break;
    }

    case protocol::DomPatchOp::NONE:
    default:
      break;
    }
  }

  if (any_changed) {
    if (new_elements) {
      apply_translations();
      render_tree_dirty = true;
    }
    if (style_recompute_needed) {
      root->compute_styles(true);
    }
    if (render_tree_dirty) {
      m_Document->append_children_from_string(*root, "", false);
    }
    m_Document->invalidate_layout_cache();
    m_LayoutDirty = true;
    mark_dirty();
  }

  return any_changed;
}

float DocumentSurface::layout() {
  if (!m_Document) {
    m_ContentHeight = 0.0f;
    m_ScrollY = 0.0f;
    return 0.0f;
  }
  const float w = static_cast<float>(std::max<std::uint32_t>(1, m_ViewportW));
  if (m_LayoutDirty) {
    m_Document->render(w);
    m_LayoutDirty = false;
    m_PresentationsDirty = true;
  } else {
    m_Document->render_if_needed(w);
  }
  m_ContentHeight = static_cast<float>(m_Document->height());
  const float max_scroll =
      std::max(0.0f, m_ContentHeight - static_cast<float>(m_ViewportH));
  m_ScrollY = std::clamp(m_ScrollY, 0.0f, max_scroll);
  resume_pointer();
  return m_ContentHeight;
}

const DisplayList &DocumentSurface::ensure_display_list() {
  if (!m_Document) {
    m_DisplayList.clear();
    m_Dirty = false;
    return m_DisplayList;
  }

  if (m_LayoutDirty) {
    (void)layout();
  }

  if (m_Dirty) {
    m_DisplayList.clear();
    const float vw = static_cast<float>(m_ViewportW);
    const float vh = static_cast<float>(m_ViewportH);
    const litehtml::position clip(0, 0, vw, vh);
    m_DisplayList.save();
    m_DisplayList.clip_rect(RectF{0.0f, 0.0f, vw, vh});
    m_Document->draw(
        reinterpret_cast<litehtml::uint_ptr>(static_cast<ICanvas2D *>(&m_DisplayList)),
        -m_ScrollX, -m_ScrollY, &clip);

    // Draw sleek overlay scrollbar whenever document overflows viewport height
    if (m_ContentHeight > vh + 1.0f && vw > 12.0f && vh > 12.0f) {
      const float track_w = 6.0f;
      const float track_x = vw - track_w - 3.0f;
      const float track_h = vh - 8.0f;
      const float thumb_h = std::min(
          track_h,
          std::max(24.0f, track_h * (vh / std::max(vh, m_ContentHeight))));
      const float max_scroll = std::max(1.0f, m_ContentHeight - vh);
      const float frac = std::clamp(m_ScrollY / max_scroll, 0.0f, 1.0f);
      const float thumb_y = 4.0f + frac * (track_h - thumb_h);
      m_DisplayList.draw_scrollbar(
          RectF{track_x, 4.0f, track_w, track_h},
          RectF{track_x, thumb_y, track_w, thumb_h},
          Color{0, 0, 0, 0}, Color{148, 163, 184, 150}, /*thin=*/true);
    }

    m_DisplayList.restore();
    m_Dirty = false;
  }

  return m_DisplayList;
}

std::shared_ptr<const objects::PresentationSnapshot>
DocumentSurface::ensure_presentation_snapshot() {
  if (!m_Document || !m_Document->root()) {
    if (!m_Presentations) {
      m_Presentations = std::make_shared<objects::PresentationSnapshot>();
    }
    return m_Presentations;
  }

  if (m_LayoutDirty) {
    (void)layout();
  }

  if (m_PresentationsDirty || !m_Presentations) {
    auto snap = std::make_shared<objects::PresentationSnapshot>();
    snap->generation = ++m_PresentationGen;
    collect_presentations_recursive(m_Document->root(), snap->entries);
    if (m_ScrollX != 0.0f || m_ScrollY != 0.0f) {
      for (auto &e : snap->entries) {
        e.bounds.x -= m_ScrollX;
        e.bounds.y -= m_ScrollY;
      }
    }
    m_Presentations = std::move(snap);
    m_PresentationsDirty = false;
  }
  return m_Presentations;
}

void DocumentSurface::paint(ICanvas2D &canvas) {
  const auto &dl = ensure_display_list();
  dl.replay(canvas);
}

std::string
DocumentSurface::query_inner_text(std::string_view selector) const {
  if (!m_Document || !m_Document->root()) {
    return {};
  }
  const auto el = m_Document->root()->select_one(normalize_selector(selector));
  return el ? el->get_inner_text() : std::string{};
}

std::string DocumentSurface::query_attr(std::string_view selector,
                                        std::string_view attr_name) const {
  if (!m_Document || !m_Document->root()) {
    return {};
  }
  const auto el = m_Document->root()->select_one(normalize_selector(selector));
  if (!el) {
    return {};
  }
  const std::string name(attr_name);
  const char *val = el->get_attr(name.c_str());
  return val ? std::string(val) : std::string{};
}

RectF DocumentSurface::query_element_rect(std::string_view selector) const {
  if (!m_Document || !m_Document->root()) {
    return {};
  }
  const auto el = m_Document->root()->select_one(normalize_selector(selector));
  return el ? to_rect(el->get_placement()) : RectF{};
}

bool DocumentSurface::on_pointer_move(float x, float y,
                                      std::uint32_t modifiers) {
  if (!m_Document) {
    return false;
  }
  if (m_LayoutDirty) {
    (void)layout();
  }
  m_LastPointerX = x;
  m_LastPointerY = y;
  m_LastModifiers = modifiers;
  m_PointerInside = true;

  bool needs_redraw = false;
  const float doc_x = x + m_ScrollX;
  const float doc_y = y + m_ScrollY;
  const bool changed = m_Document->on_mouse_over(
      doc_x, doc_y, x, y, to_litehtml_mods(modifiers),
      [&needs_redraw](const litehtml::position &) { needs_redraw = true; });
  if (changed || needs_redraw) {
    m_Dirty = true;
  }
  return changed || needs_redraw;
}

bool DocumentSurface::on_pointer_button(std::uint32_t button, bool pressed,
                                        float x, float y,
                                        std::uint32_t modifiers) {
  if (!m_Document || button != 0) {
    return false;
  }
  if (m_LayoutDirty) {
    (void)layout();
  }
  m_LastPointerX = x;
  m_LastPointerY = y;
  m_LastModifiers = modifiers;
  m_PointerInside = true;

  bool needs_redraw = false;
  auto redraw_cb = [&needs_redraw](const litehtml::position &) {
    needs_redraw = true;
  };
  const float doc_x = x + m_ScrollX;
  const float doc_y = y + m_ScrollY;
  const bool changed =
      pressed ? m_Document->on_lbutton_down(
                    doc_x, doc_y, x, y, to_litehtml_mods(modifiers), redraw_cb)
              : m_Document->on_lbutton_up(doc_x, doc_y, x, y,
                                          to_litehtml_mods(modifiers),
                                          redraw_cb);
  m_HeldId = pressed ? id_under_pointer() : std::string{};
  if (changed || needs_redraw) {
    m_Dirty = true;
  }
  return changed || needs_redraw;
}

bool DocumentSurface::on_pointer_leave() {
  m_PointerInside = false;
  m_HeldId.clear();
  if (!m_Document) {
    return false;
  }
  bool needs_redraw = false;
  const bool changed = m_Document->on_mouse_leave(
      [&needs_redraw](const litehtml::position &) { needs_redraw = true; });
  if (changed || needs_redraw) {
    m_Dirty = true;
  }
  return changed || needs_redraw;
}

void DocumentSurface::set_scroll_offset(float sx, float sy) noexcept {
  const float max_y =
      std::max(0.0f, m_ContentHeight - static_cast<float>(m_ViewportH));
  const float clamped_x = std::max(0.0f, sx);
  const float clamped_y = std::clamp(sy, 0.0f, max_y);
  if (clamped_x != m_ScrollX || clamped_y != m_ScrollY) {
    m_ScrollX = clamped_x;
    m_ScrollY = clamped_y;
    mark_dirty();
  }
}

bool DocumentSurface::on_scroll(float dx, float dy, float x, float y) {
  if (!m_Document) {
    return false;
  }
  if (m_LayoutDirty) {
    (void)layout();
  }
  const auto scrolled =
      m_Document->on_scroll(dx, dy, x + m_ScrollX, y + m_ScrollY, x, y);
  if (!scrolled.empty()) {
    mark_dirty();
    return true;
  }

  // Root document scroll when no inner scrollable container consumed the event
  const float max_y =
      std::max(0.0f, m_ContentHeight - static_cast<float>(m_ViewportH));
  if (max_y <= 0.0f) {
    return false;
  }
  const float next_y = std::clamp(m_ScrollY + dy * 2.5f, 0.0f, max_y);
  if (next_y != m_ScrollY) {
    m_ScrollY = next_y;
    mark_dirty();
    return true;
  }
  return false;
}

void DocumentSurface::emit_ui_event(SemanticUiEvent ev) {
  if (m_ResumingPointer) {
    return;
  }
  m_PendingUiEvents.push_back(std::move(ev));
}

std::vector<SemanticUiEvent> DocumentSurface::drain_ui_events() {
  std::vector<SemanticUiEvent> out;
  out.swap(m_PendingUiEvents);
  return out;
}

} // namespace giraffa::raster
