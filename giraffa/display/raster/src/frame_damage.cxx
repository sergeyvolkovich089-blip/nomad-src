#include <giraffa/raster/frame_damage.hxx>

#include <bit>
#include <cmath>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace giraffa::raster {
namespace {

class Hash {
public:
  explicit Hash(std::uint64_t seed) noexcept : m_Value(seed) {}

  Hash &add(std::uint64_t v) noexcept {
    m_Value = (m_Value ^ v) * 0x9E3779B97F4A7C15U;
    m_Value ^= m_Value >> 32U;
    return *this;
  }
  Hash &add(float v) noexcept { return add(std::uint64_t{std::bit_cast<std::uint32_t>(v)}); }
  Hash &add(Color c) noexcept {
    return add(std::uint64_t{c.r} | std::uint64_t{c.g} << 8U | std::uint64_t{c.b} << 16U | std::uint64_t{c.a} << 24U);
  }
  Hash &add(RectF r) noexcept { return add(r.x).add(r.y).add(r.width).add(r.height); }
  Hash &add(Radii r) noexcept {
    return add(r.top_left).add(r.top_right).add(r.bottom_right).add(r.bottom_left);
  }
  Hash &add(const Transform2D &m) noexcept {
    return add(m.xx).add(m.yx).add(m.xy).add(m.yy).add(m.x0).add(m.y0);
  }
  Hash &add(const RectI &r) noexcept {
    return add(static_cast<std::uint64_t>(static_cast<std::uint32_t>(r.x0)) << 32U | static_cast<std::uint32_t>(r.y0))
        .add(static_cast<std::uint64_t>(static_cast<std::uint32_t>(r.x1)) << 32U | static_cast<std::uint32_t>(r.y1));
  }
  Hash &add(const std::vector<GradientStop> &stops) noexcept {
    for (const auto &s : stops) add(s.offset).add(s.color);
    return *this;
  }
  Hash &add(const BorderEdge &e) noexcept {
    return add(e.width).add(static_cast<std::uint64_t>(e.style)).add(e.color);
  }
  Hash &add(std::string_view s) noexcept { return add(std::uint64_t{std::hash<std::string_view>{}(s)}); }

  [[nodiscard]] std::uint64_t value() const noexcept { return m_Value; }

private:
  std::uint64_t m_Value;
};

/// Notes what every command draws and where.
class Recorder final : public ICanvas2D {
public:
  Recorder(std::vector<FrameDamage::Item> &out, RectI viewport) : m_Out(out) {
    m_States.push_back({{}, viewport, 1});
  }

  void save() override { m_States.push_back(state()); }
  void restore() override {
    if (m_States.size() > 1) m_States.pop_back();
  }
  void clip_rect(RectF rect, Radii radius) override {
    State &st = state();
    // One pixel more: a straight clip rounds to the nearest pixel.
    st.clip = st.clip.intersect(device_bounds(st.transform, rect).inflate(1));
    st.hash = Hash(st.hash).add(st.transform).add(rect).add(radius).value();
  }
  void concat_transform(Transform2D matrix) override { state().transform = concat(state().transform, matrix); }
  void multiply_opacity(float alpha) override { state().hash = Hash(state().hash).add(alpha).value(); }
  void push_layer(RectF bounds, float opacity, Radii clip_radius) override {
    save();
    if (!bounds.empty()) clip_rect(bounds, clip_radius);
    multiply_opacity(opacity);
  }
  void pop_layer() override { restore(); }

  void draw_backdrop_blur(const BackdropBlur &b) override {
    const float k = scale();
    const RectI reads = device_bounds(state().transform, b.rect).inflate(static_cast<int>(std::ceil(b.blur_radius * k * 1.5f)) + 5);
    note(b.rect, 0, hash(1).add(b.rect).add(b.radius).add(b.blur_radius).add(b.tint).add(b.saturation).add(b.rim_alpha));
    if (!m_Out.empty()) m_Out.back().reads = reads;
  }
  void fill_rect(RectF rect, Radii radius, Color color) override { note(rect, 0, hash(2).add(rect).add(radius).add(color)); }
  void fill_linear_gradient(RectF rect, Radii radius, const LinearGradient &g) override {
    note(rect, 0, hash(3).add(rect).add(radius).add(g.x0).add(g.y0).add(g.x1).add(g.y1).add(g.stops));
  }
  void fill_radial_gradient(RectF rect, Radii radius, const RadialGradient &g) override {
    note(rect, 0, hash(4).add(rect).add(radius).add(g.cx).add(g.cy).add(g.radius).add(g.stops));
  }
  void draw_borders(RectF rect, const Borders &b) override {
    note(rect, 1, hash(5).add(rect).add(b.radius).add(b.top).add(b.right).add(b.bottom).add(b.left));
  }
  void draw_gradient_border(RectF rect, Radii radius, float width, const LinearGradient &g) override {
    note(rect, 1, hash(6).add(rect).add(radius).add(width).add(g.x0).add(g.y0).add(g.x1).add(g.y1).add(g.stops));
  }
  void fill_inverted_corner(RectF box, Corner corner, Color color) override {
    note(box, 0, hash(7).add(box).add(static_cast<std::uint64_t>(corner)).add(color));
  }
  void draw_box_shadow(const BoxShadow &s) override {
    const float reach = s.inset ? 0.0f : s.blur * 1.5f + std::abs(s.spread) + std::max(std::abs(s.offset_x), std::abs(s.offset_y)) + 3.0f;
    note(s.box, reach, hash(8).add(s.box).add(s.radius).add(s.offset_x).add(s.offset_y).add(s.blur).add(s.spread).add(s.color).add(std::uint64_t{s.inset}));
  }
  void draw_text(const TextDrawParams &p) override {
    // Letters may lean out of the box the text was measured by.
    const RectF box{p.bounds.x, p.baseline_y - p.font_size * 1.2f, p.bounds.width, p.font_size * 1.7f};
    note(box, p.font_size * 0.5f,
         hash(9).add(p.font_id).add(p.font_size).add(p.bounds).add(p.baseline_y).add(p.color).add(std::string_view(p.text))
             .add(std::uint64_t{p.underline} | std::uint64_t{p.line_through} << 1U | std::uint64_t{p.overline} << 2U).add(p.decoration_color));
  }
  void draw_image(ImageId id, RectF dst, Radii radius, float opacity) override {
    note(dst, 0, hash(10).add(id).add(generation(id)).add(dst).add(radius).add(opacity));
  }
  void draw_image_region(ImageId id, RectF image, RectF dst, Radii radius) override {
    note(dst, 0, hash(11).add(id).add(generation(id)).add(image).add(dst).add(radius));
  }
  void draw_image_inverted_corner(ImageId id, RectF image, RectF box, Corner corner) override {
    note(box, 0, hash(12).add(id).add(generation(id)).add(image).add(box).add(static_cast<std::uint64_t>(corner)));
  }
  void upload_image(ImageId id, const ImageBitmap &bitmap) override { m_Generations[id] = bitmap.generation; }
  void release_image(ImageId) override {}
  void draw_scrollbar(RectF track, RectF thumb, Color track_color, Color thumb_color, bool thin) override {
    note(track, 0, hash(13).add(track).add(track_color).add(std::uint64_t{thin}));
    note(thumb, 0, hash(14).add(thumb).add(thumb_color));
  }
  void draw_checkbox_mark(RectF rect, Color color) override { note(rect, 1, hash(15).add(rect).add(color)); }
  void draw_combobox_chevron(RectF rect, Color color) override { note(rect, 1, hash(16).add(rect).add(color)); }

private:
  struct State {
    Transform2D transform;
    RectI clip;
    std::uint64_t hash;
  };
  State &state() { return m_States.back(); }
  [[nodiscard]] float scale() { return std::sqrt(std::abs(state().transform.xx * state().transform.yy - state().transform.xy * state().transform.yx)); }
  Hash hash(std::uint64_t kind) { return Hash(state().hash).add(kind).add(state().transform); }
  std::uint64_t generation(ImageId id) {
    const auto it = m_Generations.find(id);
    return it != m_Generations.end() ? it->second : 0;
  }
  void note(RectF rect, float reach, const Hash &h) {
    if (rect.empty()) return;
    const RectF grown{rect.x - reach, rect.y - reach, rect.width + 2 * reach, rect.height + 2 * reach};
    const RectI bounds = device_bounds(state().transform, grown).intersect(state().clip);
    if (!bounds.empty()) m_Out.push_back({Hash(h).add(bounds).value(), bounds, {}});
  }

  std::vector<FrameDamage::Item> &m_Out;
  std::vector<State> m_States;
  std::unordered_map<ImageId, std::uint64_t> m_Generations;
};

/// Adds a rectangle, joining those it touches: drawing one bigger rectangle
/// costs less than walking the list once more.
void join(std::vector<RectI> &rects, RectI r) {
  constexpr std::size_t kMaxRects = 6;
  if (r.empty()) return;
  for (bool again = true; again;) {
    again = false;
    for (auto it = rects.begin(); it != rects.end(); ++it) {
      const RectI both = it->unite(r);
      if (!it->intersect(r).empty() || both.area() <= (it->area() + r.area()) * 5 / 4) {
        r = both;
        rects.erase(it);
        again = true;
        break;
      }
    }
  }
  rects.push_back(r);
  if (rects.size() > kMaxRects) {
    // Too many: the pair that wastes the least becomes one.
    std::size_t a = 0, b = 1;
    std::int64_t least = INT64_MAX;
    for (std::size_t i = 0; i < rects.size(); ++i) {
      for (std::size_t j = i + 1; j < rects.size(); ++j) {
        const std::int64_t waste = rects[i].unite(rects[j]).area() - rects[i].area() - rects[j].area();
        if (waste < least) least = waste, a = i, b = j;
      }
    }
    const RectI both = rects[a].unite(rects[b]);
    rects.erase(rects.begin() + static_cast<std::ptrdiff_t>(b));
    rects.erase(rects.begin() + static_cast<std::ptrdiff_t>(a));
    join(rects, both);
  }
}

} // namespace

std::vector<RectI> FrameDamage::update(const DisplayList &list, RectI viewport) {
  std::vector<Item> items;
  items.reserve(list.command_count());
  Recorder recorder(items, viewport);
  list.replay(recorder);

  std::vector<RectI> rects;
  if (!m_Known || !(viewport == m_Viewport)) {
    rects.push_back(viewport);
  } else {
    // What only one of the frames draws is damage.
    std::unordered_map<std::uint64_t, int> count;
    for (const Item &i : m_Items) ++count[i.hash];
    std::vector<const Item *> now, before;
    for (const Item &i : items) {
      const auto it = count.find(i.hash);
      if (it != count.end() && it->second > 0) {
        --it->second;
        now.push_back(&i);
      } else {
        join(rects, i.bounds);
      }
    }
    for (auto it = m_Items.rbegin(); it != m_Items.rend(); ++it) {
      const auto left = count.find(it->hash);
      if (left->second > 0) {
        --left->second;
        join(rects, it->bounds);
      } else {
        before.push_back(&*it);
      }
    }
    // The rest is in both: where the order changed, the top is another one.
    for (std::size_t i = 0; i < now.size(); ++i) {
      const Item &a = *now[i];
      const Item &b = *before[before.size() - 1 - i];
      if (a.hash != b.hash) {
        join(rects, a.bounds);
        join(rects, b.bounds);
      }
    }
    // Blurred glass shows its surroundings: when those change, so does it.
    // It reads the picture below it, so all it reads is drawn again.
    for (bool again = true; again;) {
      again = false;
      for (const Item &i : items) {
        if (i.reads.empty()) continue;
        const RectI reads = i.reads.intersect(viewport);
        for (const RectI &r : rects) {
          if (!r.intersect(reads).empty() && !(r.unite(reads) == r)) {
            join(rects, reads);
            again = true;
            break;
          }
        }
        if (again) break;
      }
    }
  }
  m_Items = std::move(items);
  m_Viewport = viewport;
  m_Known = true;
  return rects;
}

} // namespace giraffa::raster
