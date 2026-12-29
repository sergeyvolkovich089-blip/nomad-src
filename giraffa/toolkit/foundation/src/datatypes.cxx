#include <foundation/datatypes.hxx>

#include <foundation/files.hxx>
#include <foundation/json.hxx>

#include <giraffa/config/config_document.hxx>
#include <giraffa/objects/datatype_registry.hxx>

#include <algorithm>
#include <cstring>

namespace foundation {

namespace {

using Bytes = std::span<const std::uint8_t>;

bool has(Bytes b, std::size_t at, std::string_view mark) {
  return b.size() >= at + mark.size() && std::memcmp(b.data() + at, mark.data(), mark.size()) == 0;
}

std::uint32_t little(Bytes b, std::size_t at, unsigned n) {
  std::uint32_t v = 0;
  for (unsigned i = 0; i < n; ++i) v |= static_cast<std::uint32_t>(b[at + i]) << (8 * i);
  return v;
}

std::uint32_t big(Bytes b, std::size_t at, unsigned n) {
  std::uint32_t v = 0;
  for (unsigned i = 0; i < n; ++i) v = v << 8 | b[at + i];
  return v;
}

/// UTF-8 without control characters, whose last letter may be cut off.
bool is_text(Bytes b) {
  for (std::size_t i = 0; i < b.size();) {
    const std::uint8_t c = b[i];
    if (c < 0x80) {
      if (c < 0x20 && c != '\n' && c != '\r' && c != '\t' && c != '\f' && c != 0x1B) return false;
      ++i;
      continue;
    }
    const unsigned more = c >= 0xC2 && c < 0xE0 ? 1 : c >= 0xE0 && c < 0xF0 ? 2 : c >= 0xF0 && c < 0xF5 ? 3 : 0;
    if (more == 0) return false;
    for (unsigned k = 1; k <= more; ++k) {
      if (i + k >= b.size()) return true;
      if ((b[i + k] & 0xC0) != 0x80) return false;
    }
    i += more + 1;
  }
  return true;
}

std::string_view as_text(Bytes b) { return {reinterpret_cast<const char *>(b.data()), b.size()}; }

Data as_data(std::string_view s) { return {s.begin(), s.end()}; }

Error damaged(std::string_view what) { return {Error::Kind::BadData, "the file is damaged", std::string(what)}; }

struct Size {
  std::uint32_t width = 0, height = 0;
};

/// The size in a JPEG stands in one of its frame headers.
Size jpeg_size(Bytes b) {
  for (std::size_t at = 2; at + 9 <= b.size() && b[at] == 0xFF;) {
    const std::uint8_t kind = b[at + 1];
    if (kind == 0xFF) {
      ++at;
      continue;
    }
    if (kind >= 0xC0 && kind <= 0xCF && kind != 0xC4 && kind != 0xC8 && kind != 0xCC) {
      return {big(b, at + 7, 2), big(b, at + 5, 2)};
    }
    if (kind == 0xD9 || kind == 0xDA) break;
    at += 2 + big(b, at + 2, 2);
  }
  return {};
}

Size webp_size(Bytes b) {
  if (b.size() < 30) return {};
  if (has(b, 12, "VP8X")) return {little(b, 24, 3) + 1, little(b, 27, 3) + 1};
  if (has(b, 12, "VP8L")) {
    const std::uint32_t bits = little(b, 21, 4);
    return {(bits & 0x3FFF) + 1, (bits >> 14 & 0x3FFF) + 1};
  }
  return {little(b, 26, 2) & 0x3FFF, little(b, 28, 2) & 0x3FFF};
}

/// A picture whose pixels need a decoder: what it is and how large.
DataType picture(std::string id, std::string name, std::string mime, std::vector<std::string> extensions,
                 std::function<bool(Bytes)> mark, std::function<Size(Bytes)> size) {
  DataType t;
  t.id = "foundation.datatype." + std::move(id);
  t.name = std::move(name);
  t.mime = std::move(mime);
  t.family = "image/*";
  t.extensions = std::move(extensions);
  t.match = [mark](Bytes b) { return mark(b) ? 2 : 0; };
  t.read = [size, what = t.name](Bytes b) -> Result<Ref<DataObject>> {
    const Size s = size(b);
    if (s.width == 0 || s.height == 0) return damaged(what);
    auto out = make<PictureObject>();
    out->set_pixels(s.width, s.height, {});
    return Ref<DataObject>(out);
  };
  return t;
}

DataType plain_text() {
  DataType t;
  t.id = "foundation.datatype.text";
  t.name = "Text";
  t.mime = "text/plain";
  t.family = "text/*";
  t.extensions = {".txt", ".md", ".log"};
  t.match = [](Bytes b) { return is_text(b) ? 1 : 0; };
  t.read = [](Bytes b) -> Result<Ref<DataObject>> {
    auto out = make<TextObject>();
    std::string_view text = as_text(b);
    if (text.starts_with("\xEF\xBB\xBF")) text.remove_prefix(3);
    out->set_text(std::string(text));
    return Ref<DataObject>(out);
  };
  t.write = [](const DataObject &o) -> Result<Data> {
    const auto *text = dynamic_cast<const TextObject *>(&o);
    if (text == nullptr) return Error{Error::Kind::Unsupported, "only a text is written as text", o.name()};
    return as_data(text->text());
  };
  return t;
}

DataType json_document() {
  DataType t;
  t.id = "foundation.datatype.json";
  t.name = "JSON document";
  t.mime = "application/json";
  t.family = "text/*";
  t.extensions = {".json"};
  t.match = [](Bytes b) {
    const auto first = as_text(b).find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos || (b[first] != '{' && b[first] != '[')) return 0;
    // Only the whole of a file can prove it: in a large one the name helps.
    return b.size() <= 64 * 1024 && json::parse(as_text(b)).ok() ? 2 : is_text(b) ? 1 : 0;
  };
  t.read = [](Bytes b) -> Result<Ref<DataObject>> {
    auto root = json::parse(as_text(b));
    if (!root) return root.error();
    auto out = make<RecordObject>();
    out->set_root(std::move(*root));
    return Ref<DataObject>(out);
  };
  t.write = [](const DataObject &o) -> Result<Data> {
    const auto *records = dynamic_cast<const RecordObject *>(&o);
    if (records == nullptr) return Error{Error::Kind::Unsupported, "only records are written as JSON", o.name()};
    return as_data(json::write(records->root(), true));
  };
  return t;
}

DataType settings_file() {
  DataType t;
  t.id = "foundation.datatype.settings";
  t.name = "Settings file";
  t.mime = "text/x-settings";
  t.family = "text/*";
  t.extensions = {".conf", ".ini", ".giraffa-app", ".giraffa-settings"};
  // Its look proves nothing: any text may have such lines.
  t.match = [](Bytes b) { return is_text(b) && as_text(b).find('=') != std::string_view::npos ? 1 : 0; };
  t.read = [](Bytes b) -> Result<Ref<DataObject>> {
    giraffa::config::ConfigDocument file;
    if (!file.parse(as_text(b))) return damaged("Settings file");
    Dict root;
    for (const auto &section : file.sections()) {
      Dict rows;
      auto keys = file.keys(section);
      std::sort(keys.begin(), keys.end());
      for (const auto &key : keys) rows[key] = file.get_string_or(section, key, "");
      root[section] = std::move(rows);
    }
    auto out = make<RecordObject>();
    out->set_root(std::move(root));
    return Ref<DataObject>(out);
  };
  return t;
}

void append(Data &out, std::uint32_t v, unsigned n) {
  for (unsigned i = 0; i < n; ++i) out.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}

DataType wave_sound() {
  DataType t;
  t.id = "foundation.datatype.wav";
  t.name = "WAV sound";
  t.mime = "audio/wav";
  t.family = "audio/*";
  t.extensions = {".wav"};
  t.match = [](Bytes b) { return has(b, 0, "RIFF") && has(b, 8, "WAVE") ? 2 : 0; };
  t.read = [](Bytes b) -> Result<Ref<DataObject>> {
    std::uint32_t format = 0, channels = 0, rate = 0, bits = 0;
    for (std::size_t at = 12; at + 8 <= b.size();) {
      const std::size_t size = little(b, at + 4, 4), body = at + 8;
      if (has(b, at, "fmt ") && size >= 16 && body + 16 <= b.size()) {
        format = little(b, body, 2);
        channels = little(b, body + 2, 2);
        rate = little(b, body + 4, 4);
        bits = little(b, body + 14, 2);
        if (format == 0xFFFE && size >= 26 && body + 26 <= b.size()) format = little(b, body + 24, 2);
      } else if (has(b, at, "data")) {
        if (format != 1 || channels == 0 || channels > 32 || rate == 0) break;
        if (bits != 8 && bits != 16 && bits != 24 && bits != 32) break;
        const std::size_t width = bits / 8;
        // A recording that was cut off is played as far as it goes.
        const std::size_t count = std::min(size, b.size() - body) / width / channels * channels;
        std::vector<std::int16_t> samples(count);
        for (std::size_t i = 0; i < count; ++i) {
          const std::size_t from = body + i * width;
          samples[i] = width == 1 ? static_cast<std::int16_t>((static_cast<int>(b[from]) - 128) * 256)
                                  : static_cast<std::int16_t>(little(b, from + width - 2, 2));
        }
        auto out = make<SoundObject>();
        out->set_samples(rate, channels, std::move(samples));
        return Ref<DataObject>(out);
      }
      at = body + size + (size & 1);
    }
    return Error{Error::Kind::Unsupported, "only WAV files with plain samples are read", {}};
  };
  t.write = [](const DataObject &o) -> Result<Data> {
    const auto *sound = dynamic_cast<const SoundObject *>(&o);
    if (sound == nullptr) return Error{Error::Kind::Unsupported, "only a sound is written as WAV", o.name()};
    const auto bytes = static_cast<std::uint32_t>(sound->samples().size() * 2);
    Data out = as_data("RIFF");
    const auto word = [&](std::string_view s) { out.insert(out.end(), s.begin(), s.end()); };
    append(out, 36 + bytes, 4);
    word("WAVEfmt ");
    append(out, 16, 4);
    append(out, 1, 2);
    append(out, sound->channels(), 2);
    append(out, sound->rate(), 4);
    append(out, sound->rate() * sound->channels() * 2, 4);
    append(out, sound->channels() * 2, 2);
    append(out, 16, 2);
    word("data");
    append(out, bytes, 4);
    for (const std::int16_t s : sound->samples()) append(out, static_cast<std::uint16_t>(s), 2);
    return out;
  };
  return t;
}

/// "a, b" -> ".a" ".b"
std::vector<std::string> extensions_of(const char *hint) {
  std::vector<std::string> out;
  std::string_view rest = hint != nullptr ? hint : "";
  while (!rest.empty()) {
    const auto comma = std::min(rest.find(','), rest.size());
    std::string one;
    for (const char c : rest.substr(0, comma)) {
      if (c != ' ') one += c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    }
    if (!one.empty()) out.push_back(one.starts_with('.') ? one : "." + one);
    rest.remove_prefix(std::min(comma + 1, rest.size()));
  }
  return out;
}

} // namespace

const Class &DataObject::type() {
  static const Class c = ClassBuilder<DataObject>("DataObject", Object::type())
                             .read_only("name", &DataObject::name)
                             .read_only("mime", &DataObject::mime)
                             .read_only("format", &DataObject::format)
                             .read_only("summary", &DataObject::summary)
                             .read_only("size", &DataObject::size)
                             .build();
  return c;
}

const Class &TextObject::type() {
  static const Class c = ClassBuilder<TextObject>("TextObject", DataObject::type())
                             .property("text", &TextObject::m_Text)
                             .read_only("lines", &TextObject::lines)
                             .build();
  return c;
}

std::int64_t TextObject::lines() const {
  if (m_Text.empty()) return 0;
  return std::count(m_Text.begin(), m_Text.end(), '\n') + (m_Text.ends_with('\n') ? 0 : 1);
}

const Class &PictureObject::type() {
  static const Class c = ClassBuilder<PictureObject>("PictureObject", DataObject::type())
                             .read_only("width", &PictureObject::width)
                             .read_only("height", &PictureObject::height)
                             .build();
  return c;
}

void PictureObject::set_pixels(std::uint32_t width, std::uint32_t height, Data rgba) {
  m_Pixels = std::move(rgba);
  update("width", m_Width, width);
  update("height", m_Height, height);
}

const Class &SoundObject::type() {
  static const Class c = ClassBuilder<SoundObject>("SoundObject", DataObject::type())
                             .read_only("rate", &SoundObject::rate)
                             .read_only("channels", &SoundObject::channels)
                             .read_only("seconds", &SoundObject::seconds)
                             .build();
  return c;
}

double SoundObject::seconds() const {
  const double rate = static_cast<double>(m_Rate) * m_Channels;
  return rate > 0 ? static_cast<double>(m_Samples.size()) / rate : 0;
}

void SoundObject::set_samples(std::uint32_t rate, std::uint32_t channels, std::vector<std::int16_t> samples) {
  const Value before = seconds();
  m_Samples = std::move(samples);
  update("rate", m_Rate, rate);
  update("channels", m_Channels, channels);
  if (const Value after = seconds(); !(before == after)) told("seconds", before, after);
}

const Class &RecordObject::type() {
  static const Class c = ClassBuilder<RecordObject>("RecordObject", DataObject::type())
                             .property("root", &RecordObject::m_Root)
                             .build();
  return c;
}

DataTypes::DataTypes() {
  add(plain_text());
  add(settings_file());
  add(json_document());
  add(wave_sound());
  add(picture("bmp", "BMP picture", "image/bmp", {".bmp"},
              [](Bytes b) { return b.size() >= 26 && has(b, 0, "BM") && little(b, 14, 4) >= 40; },
              [](Bytes b) {
                const auto height = static_cast<std::int32_t>(little(b, 22, 4)); // below 0: the top row first
                return Size{little(b, 18, 4), height < 0 ? 0U - static_cast<std::uint32_t>(height)
                                                         : static_cast<std::uint32_t>(height)};
              }));
  add(picture("webp", "WebP picture", "image/webp", {".webp"},
              [](Bytes b) { return has(b, 0, "RIFF") && has(b, 8, "WEBPVP8"); }, webp_size));
  add(picture("gif", "GIF picture", "image/gif", {".gif"},
              [](Bytes b) { return b.size() >= 10 && (has(b, 0, "GIF87a") || has(b, 0, "GIF89a")); },
              [](Bytes b) { return Size{little(b, 6, 2), little(b, 8, 2)}; }));
  add(picture("jpeg", "JPEG picture", "image/jpeg", {".jpg", ".jpeg"},
              [](Bytes b) { return has(b, 0, "\xFF\xD8\xFF"); }, jpeg_size));
  add(picture("png", "PNG picture", "image/png", {".png"},
              [](Bytes b) { return b.size() >= 24 && has(b, 0, "\x89PNG\r\n\x1A\n") && has(b, 12, "IHDR"); },
              [](Bytes b) { return Size{big(b, 16, 4), big(b, 20, 4)}; }));
}

DataTypes &DataTypes::shared() {
  static DataTypes types;
  return types;
}

void DataTypes::add(DataType kind) {
  std::lock_guard lock(m_Mutex);
  std::erase_if(m_Kinds, [&](const auto &k) { return k->id == kind.id; });
  m_Kinds.insert(m_Kinds.begin(), std::make_shared<const DataType>(std::move(kind)));
}

bool DataTypes::add(const GiraffaDatatypeVTable *plugin, std::shared_ptr<void> keep) {
  if (plugin == nullptr || plugin->abi_version != GIRAFFA_DATATYPE_ABI_VERSION || plugin->id == nullptr ||
      plugin->mime_type == nullptr || plugin->sniff == nullptr) {
    return false;
  }
  using Registry = giraffa::objects::DatatypeRegistry;
  giraffa::objects::LoadedDatatype loaded;
  loaded.vtable = plugin;
  DataType t;
  t.id = plugin->id;
  t.name = plugin->name != nullptr ? plugin->name : plugin->id;
  t.mime = plugin->mime_type;
  t.family = plugin->superclass != nullptr ? plugin->superclass : "";
  t.extensions = extensions_of(plugin->extension_hint);
  t.match = [plugin, keep](Bytes b) { return plugin->sniff(b.data(), b.size()) != 0 ? 2 : 0; };
  t.read = [loaded, keep, family = t.family](Bytes b) -> Result<Ref<DataObject>> {
    Ref<DataObject> out;
    if (loaded.vtable->decode_rgba != nullptr) {
      auto pixels = Registry::decode_rgba(loaded, b);
      if (!pixels) return damaged(loaded.vtable->id);
      auto picture = make<PictureObject>();
      picture->set_pixels(pixels->width, pixels->height, std::move(pixels->rgba));
      out = picture;
    } else if (family.starts_with("text/") && is_text(b)) {
      auto text = make<TextObject>();
      text->set_text(std::string(as_text(b)));
      out = text;
    } else {
      out = make<DataObject>();
    }
    out->m_Summary = Registry::summarize(loaded, b);
    return out;
  };
  add(std::move(t));
  return true;
}

std::vector<DataType> DataTypes::all() const {
  std::lock_guard lock(m_Mutex);
  std::vector<DataType> out;
  for (const auto &k : m_Kinds) out.push_back(*k);
  return out;
}

std::shared_ptr<const DataType> DataTypes::find(std::string_view id_or_mime) const {
  std::lock_guard lock(m_Mutex);
  for (const auto &k : m_Kinds) {
    if (k->id == id_or_mime || k->mime == id_or_mime) return k;
  }
  return nullptr;
}

std::shared_ptr<const DataType> DataTypes::identify(Bytes bytes, std::string_view name) const {
  std::vector<std::shared_ptr<const DataType>> kinds;
  {
    std::lock_guard lock(m_Mutex);
    kinds = m_Kinds;
  }
  const std::string extension = files::extension_of(name);
  std::shared_ptr<const DataType> best;
  int score = 0;
  for (const auto &k : kinds) {
    const int sure = k->match ? k->match(bytes) : 0;
    if (sure <= 0) continue;
    const bool named = std::find(k->extensions.begin(), k->extensions.end(), extension) != k->extensions.end();
    // Without a name to go by a text is a plain one.
    const int now = sure * 4 + (named ? 2 : 0) + (sure == 1 && !named && k->id == "foundation.datatype.text" ? 1 : 0);
    if (now > score) {
      score = now;
      best = k;
    }
  }
  return best;
}

Result<Ref<DataObject>> DataTypes::open(const std::string &path) const {
  auto bytes = files::read(path);
  if (!bytes) return bytes.error();
  auto out = read(*bytes, files::name_of(path));
  if (!out && out.error().subject.empty()) return Error{out.error().kind, out.error().message, path};
  return out;
}

Result<Ref<DataObject>> DataTypes::read(Bytes bytes, std::string_view name) const {
  const auto kind = identify(bytes, name);
  if (!kind) return Error{Error::Kind::Unsupported, "no datatype knows this file", std::string(name)};
  auto out = kind->read(bytes);
  if (!out) return out;
  DataObject &o = **out;
  o.m_Name = std::string(name);
  o.m_Mime = kind->mime;
  o.m_Format = kind->name;
  o.m_Size = bytes.size();
  if (o.m_Summary.empty()) {
    o.m_Summary = kind->name;
    if (const auto *picture = dynamic_cast<const PictureObject *>(&o)) {
      o.m_Summary += ", " + std::to_string(picture->width()) + " x " + std::to_string(picture->height());
    }
  }
  return out;
}

Result<Data> DataTypes::write(const DataObject &object, std::string_view mime) const {
  const auto kind = find(mime.empty() ? std::string_view(object.mime()) : mime);
  if (!kind || !kind->write) {
    return Error{Error::Kind::Unsupported, "this format is not written",
                 std::string(mime.empty() ? std::string_view(object.mime()) : mime)};
  }
  return kind->write(object);
}

} // namespace foundation
