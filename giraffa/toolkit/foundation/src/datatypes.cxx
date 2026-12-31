#include <foundation/datatypes.hxx>

#include <foundation/files.hxx>
#include <foundation/json.hxx>

#include "sound_files.hxx"

#include <giraffa/config/config_document.hxx>
#include <giraffa/imaging/decoder.hxx>
#include <giraffa/objects/datatype_registry.hxx>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <tuple>
#include <utility>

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

/// What a file is told by before it is read.
constexpr std::size_t kHead = 65536;

std::string_view as_text(Bytes b) { return {reinterpret_cast<const char *>(b.data()), b.size()}; }

Data as_data(std::string_view s) { return {s.begin(), s.end()}; }

Error damaged(std::string_view what) { return {Error::Kind::BadData, "the file is damaged", std::string(what)}; }

/// A picture the system's decoders know (giraffa/imaging): its size at once, its
/// pixels when they are asked for.
DataType picture(std::string id, std::string name, std::string mime, std::vector<std::string> extensions,
                 bool (*mark)(Bytes)) {
  DataType t;
  t.id = "foundation.datatype." + std::move(id);
  t.name = std::move(name);
  t.mime = std::move(mime);
  t.family = "image/*";
  t.extensions = std::move(extensions);
  t.match = [mark](Bytes b) { return mark(b) ? 2 : 0; };
  t.read = [what = t.name](Bytes b) -> Result<Ref<DataObject>> {
    std::uint32_t width = 0, height = 0;
    if (!giraffa::imaging::measure(b, width, height)) return damaged(what);
    auto out = make<PictureObject>();
    out->set_pixels(width, height, [=, file = Data(b.begin(), b.end())]() -> Result<Data> {
      if (static_cast<std::uint64_t>(width) * height > giraffa::imaging::kMaxPixels) {
        return Error{Error::Kind::TooLarge, "the picture is too large", what};
      }
      giraffa::imaging::Bitmap bitmap;
      bool no_memory = false;
      const bool done = giraffa::imaging::decode(file, bitmap, &no_memory);
      if (no_memory) return Error{Error::Kind::NoMemory, "there is not enough memory", what};
      if (!done || bitmap.width != width || bitmap.height != height) return damaged(what);
      return std::move(bitmap.rgba);
    });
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

/// A sound, wherever its bytes are.
Result<Ref<DataObject>> sound_object(Result<sound::Sound> opened) {
  if (!opened) return opened.error();
  auto out = make<SoundObject>();
  out->set_source(opened->rate, opened->channels, opened->frames, std::move(opened->tags), std::move(opened->open));
  return Ref<DataObject>(out);
}

DataType sound_file(std::string id, std::string name, std::string mime, std::vector<std::string> extensions,
                    int (*match)(Bytes), Result<sound::Sound> (*open)(const sound::Place &)) {
  DataType t;
  t.id = "foundation.datatype." + id;
  t.name = std::move(name);
  t.mime = std::move(mime);
  t.family = "audio/*";
  t.extensions = std::move(extensions);
  t.match = match;
  t.read = [open](Bytes b) { return sound_object(open({{}, std::make_shared<const Data>(b.begin(), b.end())})); };
  t.open = [open](const std::string &path) { return sound_object(open({path, nullptr})); };
  return t;
}

DataType wave_sound() {
  DataType t = sound_file("wav", "WAV sound", "audio/wav", {".wav"}, sound::match_wav, sound::open_wav);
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

Result<void> PictureObject::decode() const {
  if (const auto work = std::exchange(m_Decode, nullptr)) {
    auto pixels = work();
    if (pixels) m_Pixels = std::move(*pixels);
    else m_Decoded = pixels.error();
  }
  return m_Decoded;
}

const Data &PictureObject::pixels() const {
  (void)decode();
  return m_Pixels;
}

Data PictureObject::take_pixels() {
  (void)decode();
  return std::exchange(m_Pixels, {});
}

void PictureObject::set_pixels(std::uint32_t width, std::uint32_t height, Data rgba) {
  m_Decode = nullptr;
  m_Decoded = {};
  m_Pixels = std::move(rgba);
  update("width", m_Width, width);
  update("height", m_Height, height);
}

void PictureObject::set_pixels(std::uint32_t width, std::uint32_t height, std::function<Result<Data>()> decode) {
  set_pixels(width, height, Data{});
  m_Decode = std::move(decode);
}

const Class &SoundObject::type() {
  static const Class c = ClassBuilder<SoundObject>("SoundObject", DataObject::type())
                             .read_only("rate", &SoundObject::rate)
                             .read_only("channels", &SoundObject::channels)
                             .read_only("seconds", &SoundObject::seconds)
                             .read_only("title", &SoundObject::title)
                             .read_only("artist", &SoundObject::artist)
                             .read_only("album", &SoundObject::album)
                             .read_only("track", &SoundObject::track)
                             .build();
  return c;
}

double SoundObject::seconds() const { return m_Rate != 0 ? static_cast<double>(m_Frames) / m_Rate : 0; }

Result<std::unique_ptr<SoundReader>> SoundObject::reader() const {
  if (!m_Source) return Error{Error::Kind::NotFound, "there is no sound", name()};
  return m_Source();
}

const std::vector<std::int16_t> &SoundObject::samples() const {
  if (m_Samples) return *m_Samples;
  auto all = std::make_shared<std::vector<std::int16_t>>();
  if (auto opened = reader()) {
    SoundReader &in = **opened;
    constexpr std::size_t kPiece = 16384;
    for (std::size_t got = kPiece; got == kPiece;) {
      const std::size_t at = all->size();
      all->resize(at + kPiece * in.channels());
      got = in.read(all->data() + at, kPiece);
      all->resize(at + got * in.channels());
    }
  }
  m_Samples = std::move(all);
  return *m_Samples;
}

void SoundObject::change(std::uint32_t rate, std::uint32_t channels, std::uint64_t frames) {
  const Value before = seconds();
  m_Frames = frames;
  update("rate", m_Rate, rate);
  update("channels", m_Channels, channels);
  if (const Value after = seconds(); !(before == after)) told("seconds", before, after);
}

namespace {

/// Samples somebody else keeps.
class Remembered final : public SoundReader {
public:
  Remembered(std::uint32_t rate, std::uint32_t channels, std::shared_ptr<const std::vector<std::int16_t>> samples)
      : m_Samples(std::move(samples)), m_Wide(channels) {
    m_Rate = rate;
    m_Channels = std::min(channels, 2U);
    m_Frames = m_Samples->size() / channels;
  }
  std::size_t read(std::int16_t *out, std::size_t frames) override {
    const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(frames, m_Frames - m_At));
    for (std::size_t i = 0; i < n; ++i, ++m_At) {
      for (std::uint32_t c = 0; c < m_Channels; ++c) *out++ = (*m_Samples)[static_cast<std::size_t>(m_At) * m_Wide + c];
    }
    return n;
  }
  bool seek(std::uint64_t frame) override {
    m_At = std::min(frame, m_Frames);
    return true;
  }
  [[nodiscard]] bool failed() const override { return false; }

private:
  std::shared_ptr<const std::vector<std::int16_t>> m_Samples;
  std::uint32_t m_Wide;
  std::uint64_t m_At = 0;
};

} // namespace

void SoundObject::set_samples(std::uint32_t rate, std::uint32_t channels, std::vector<std::int16_t> samples) {
  const std::uint64_t frames = channels != 0 ? samples.size() / channels : 0;
  const auto kept = std::make_shared<const std::vector<std::int16_t>>(std::move(samples));
  m_Samples = kept;
  m_Tags = {};
  m_Source = nullptr;
  if (frames != 0) {
    m_Source = [=]() -> Result<std::unique_ptr<SoundReader>> { return std::unique_ptr<SoundReader>(new Remembered(rate, channels, kept)); };
  }
  change(rate, channels, frames);
}

void SoundObject::set_source(std::uint32_t rate, std::uint32_t channels, std::uint64_t frames, SoundTags tags, SoundSource source) {
  m_Samples = nullptr;
  m_Source = std::move(source);
  const SoundTags before = std::exchange(m_Tags, std::move(tags));
  change(rate, channels, frames);
  for (const auto &[name, was, now] : {std::tuple("title", &before.title, &m_Tags.title), std::tuple("artist", &before.artist, &m_Tags.artist),
                                       std::tuple("album", &before.album, &m_Tags.album)}) {
    if (*was != *now) told(name, *was, *now);
  }
  if (before.track != m_Tags.track) told("track", static_cast<std::int64_t>(before.track), static_cast<std::int64_t>(m_Tags.track));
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
  add(sound_file("mp3", "MP3 sound", "audio/mpeg", {".mp3", ".mp2", ".mpga"}, sound::match_mp3, sound::open_mp3));
  add(sound_file("ogg", "Ogg Vorbis sound", "audio/ogg", {".ogg", ".oga"}, sound::match_ogg, sound::open_ogg));
  add(sound_file("flac", "FLAC sound", "audio/flac", {".flac"}, sound::match_flac, sound::open_flac));
  add(picture("bmp", "BMP picture", "image/bmp", {".bmp"}, [](Bytes b) {
    return b.size() >= 26 && has(b, 0, "BM") && (little(b, 14, 4) == 12 || little(b, 14, 4) >= 40);
  }));
  add(picture("webp", "WebP picture", "image/webp", {".webp"},
              [](Bytes b) { return has(b, 0, "RIFF") && has(b, 8, "WEBPVP8"); }));
  add(picture("gif", "GIF picture", "image/gif", {".gif"},
              [](Bytes b) { return has(b, 0, "GIF87a") || has(b, 0, "GIF89a"); }));
  add(picture("jpeg", "JPEG picture", "image/jpeg", {".jpg", ".jpeg"},
              [](Bytes b) { return has(b, 0, "\xFF\xD8\xFF"); }));
  add(picture("png", "PNG picture", "image/png", {".png"},
              [](Bytes b) { return has(b, 0, "\x89PNG\r\n\x1A\n") && has(b, 12, "IHDR"); }));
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
  const std::string name = files::name_of(path);
  auto head = files::read_head(path, kHead);
  if (!head) return head.error();
  // Only the kinds that read their files themselves are told by the beginning.
  if (const auto kind = identify(*head, name); kind && kind->open) {
    auto out = kind->open(path);
    if (out) {
      const auto info = files::info(path);
      describe(**out, *kind, name, info ? info->size : 0);
    } else if (out.error().subject.empty()) {
      return Error{out.error().kind, out.error().message, path};
    }
    return out;
  }
  if (head->size() == kHead) head = files::read(path);
  if (!head) return head.error();
  auto out = read(*head, name);
  if (!out && out.error().subject.empty()) return Error{out.error().kind, out.error().message, path};
  return out;
}

Result<Ref<DataObject>> DataTypes::read(Bytes bytes, std::string_view name) const {
  const auto kind = identify(bytes, name);
  if (!kind) return Error{Error::Kind::Unsupported, "no datatype knows this file", std::string(name)};
  auto out = kind->read(bytes);
  if (out) describe(**out, *kind, name, bytes.size());
  return out;
}

void DataTypes::describe(DataObject &o, const DataType &kind, std::string_view name, std::uint64_t size) {
  o.m_Name = std::string(name);
  o.m_Mime = kind.mime;
  o.m_Format = kind.name;
  o.m_Size = size;
  if (!o.m_Summary.empty()) return;
  o.m_Summary = kind.name;
  if (const auto *picture = dynamic_cast<const PictureObject *>(&o)) {
    o.m_Summary += ", " + std::to_string(picture->width()) + " x " + std::to_string(picture->height());
  } else if (const auto *sound = dynamic_cast<const SoundObject *>(&o); sound != nullptr && sound->seconds() > 0) {
    const auto s = static_cast<unsigned long long>(std::llround(sound->seconds()));
    char length[32];
    if (s >= 3600) (void)std::snprintf(length, sizeof length, ", %llu:%02llu:%02llu", s / 3600, s / 60 % 60, s % 60);
    else (void)std::snprintf(length, sizeof length, ", %llu:%02llu", s / 60, s % 60);
    o.m_Summary += length;
  }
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
