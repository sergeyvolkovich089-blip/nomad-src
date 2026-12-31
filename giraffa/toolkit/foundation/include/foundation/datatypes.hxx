#pragma once

#include <foundation/object.hxx>
#include <foundation/result.hxx>
#include <foundation/sound.hxx>

#include <giraffa/objects/datatype_abi.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

/// DataTypes after AmigaOS: a program opens a file and gets an object of the
/// right class, without knowing the format. A new format is one more datatype
/// in the system, and every program can read it.
///
///   auto object = DataTypes::shared().open("/home/ada/note.txt");
///   if (auto text = object_cast<TextObject>(*object)) show(text->text());
namespace foundation {

/// Anything opened through a datatype. Its properties: `name`, `mime`,
/// `format`, `summary`, `size`; each class adds its own.
class DataObject : public Object {
public:
  [[nodiscard]] static const Class &type();
  [[nodiscard]] const Class &object_class() const override { return type(); }

  [[nodiscard]] const std::string &name() const noexcept { return m_Name; }
  [[nodiscard]] const std::string &mime() const noexcept { return m_Mime; }
  [[nodiscard]] const std::string &format() const noexcept { return m_Format; }
  [[nodiscard]] const std::string &summary() const noexcept { return m_Summary; }
  [[nodiscard]] std::uint64_t size() const noexcept { return m_Size; }

private:
  friend class DataTypes;
  std::string m_Name, m_Mime, m_Format, m_Summary;
  std::uint64_t m_Size = 0;
};

class TextObject : public DataObject {
public:
  [[nodiscard]] static const Class &type();
  [[nodiscard]] const Class &object_class() const override { return type(); }

  [[nodiscard]] const std::string &text() const noexcept { return m_Text; }
  void set_text(std::string text) { update("text", m_Text, std::move(text)); }
  [[nodiscard]] std::int64_t lines() const;

private:
  std::string m_Text;
};

class PictureObject : public DataObject {
public:
  [[nodiscard]] static const Class &type();
  [[nodiscard]] const Class &object_class() const override { return type(); }

  [[nodiscard]] std::uint32_t width() const noexcept { return m_Width; }
  [[nodiscard]] std::uint32_t height() const noexcept { return m_Height; }
  /// Rows of RGBA, 8 bits each, not multiplied by alpha. They are decoded at
  /// the first call, which takes a while for a photo; empty: see decode().
  [[nodiscard]] const Data &pixels() const;
  /// Decodes the pixels now, on a thread that may wait, and tells why there are
  /// none. An object is one thread's at a time.
  Result<void> decode() const;
  /// The pixels without a copy: the object has them no longer.
  [[nodiscard]] Data take_pixels();

  void set_pixels(std::uint32_t width, std::uint32_t height, Data rgba);
  /// The size now, the pixels when somebody asks for them.
  void set_pixels(std::uint32_t width, std::uint32_t height, std::function<Result<Data>()> decode);

private:
  std::uint32_t m_Width = 0, m_Height = 0;
  mutable Data m_Pixels;
  mutable std::function<Result<Data>()> m_Decode;
  mutable Result<void> m_Decoded;
};

/// A sound file is opened, not read: it plays through a reader().
class SoundObject : public DataObject {
public:
  [[nodiscard]] static const Class &type();
  [[nodiscard]] const Class &object_class() const override { return type(); }

  [[nodiscard]] std::uint32_t rate() const noexcept { return m_Rate; }
  [[nodiscard]] std::uint32_t channels() const noexcept { return m_Channels; }
  /// 0: not known. An MP3 without a header of its own tells it roughly.
  [[nodiscard]] double seconds() const;

  /// What the file says of itself, empty or 0 where it says nothing.
  [[nodiscard]] const std::string &title() const noexcept { return m_Tags.title; }
  [[nodiscard]] const std::string &artist() const noexcept { return m_Tags.artist; }
  [[nodiscard]] const std::string &album() const noexcept { return m_Tags.album; }
  [[nodiscard]] unsigned track() const noexcept { return m_Tags.track; }
  /// The album's picture: a file DataTypes reads. It is fetched at each call.
  [[nodiscard]] Data cover() const { return m_Tags.cover ? m_Tags.cover() : Data{}; }

  /// The samples from the beginning, for a thread of the caller's.
  [[nodiscard]] Result<std::unique_ptr<SoundReader>> reader() const;
  [[nodiscard]] const SoundSource &source() const noexcept { return m_Source; }

  /// All of it at once, the channels in turn; decoded at the first call. An hour
  /// takes 600 MB: longer sounds go through reader().
  [[nodiscard]] const std::vector<std::int16_t> &samples() const;
  void set_samples(std::uint32_t rate, std::uint32_t channels, std::vector<std::int16_t> samples);
  void set_source(std::uint32_t rate, std::uint32_t channels, std::uint64_t frames, SoundTags tags, SoundSource source);

private:
  void change(std::uint32_t rate, std::uint32_t channels, std::uint64_t frames);

  std::uint32_t m_Rate = 0, m_Channels = 0;
  std::uint64_t m_Frames = 0;
  SoundTags m_Tags;
  SoundSource m_Source;
  mutable std::shared_ptr<const std::vector<std::int16_t>> m_Samples; ///< null: still in the file
};

/// Data with names: JSON, settings files.
class RecordObject : public DataObject {
public:
  [[nodiscard]] static const Class &type();
  [[nodiscard]] const Class &object_class() const override { return type(); }

  [[nodiscard]] const Value &root() const noexcept { return m_Root; }
  void set_root(Value root) { update("root", m_Root, std::move(root)); }

private:
  Value m_Root;
};

/// One format.
struct DataType {
  std::string id;     ///< "foundation.datatype.json"
  std::string name;   ///< "JSON document"
  std::string mime;   ///< "application/json"
  std::string family; ///< "text/*", "image/*", "audio/*"
  std::vector<std::string> extensions; ///< ".json"

  /// How sure it is that these are its bytes: 0 no, 1 possible (any text is a
  /// text), 2 the content says so. The file's extension decides between equals.
  std::function<int(std::span<const std::uint8_t>)> match;
  std::function<Result<Ref<DataObject>>(std::span<const std::uint8_t>)> read;
  /// Optional: for files too long to be held in memory. The object reads the
  /// file by itself, as far as it is asked to; `match` sees its beginning only.
  std::function<Result<Ref<DataObject>>(const std::string &path)> open;
  /// Optional: the object as a file of this format.
  std::function<Result<Data>(const DataObject &)> write;
};

class DataTypes {
public:
  /// With the formats that need no plugin: plain text, JSON, settings files,
  /// WAV, MP3, FLAC and Ogg Vorbis sounds, and PNG, JPEG, GIF (its first
  /// frame), WebP and BMP pictures.
  DataTypes();
  [[nodiscard]] static DataTypes &shared();

  /// Takes the place of one with the same id. A later one is asked first.
  void add(DataType kind);
  /// A plugin of the desktop's own C interface. `keep` holds its library.
  bool add(const GiraffaDatatypeVTable *plugin, std::shared_ptr<void> keep = nullptr);

  [[nodiscard]] std::vector<DataType> all() const;
  /// By id or MIME type.
  [[nodiscard]] std::shared_ptr<const DataType> find(std::string_view id_or_mime) const;
  /// By content, and by the name's extension between equals.
  [[nodiscard]] std::shared_ptr<const DataType> identify(std::span<const std::uint8_t> bytes,
                                                         std::string_view name = {}) const;

  [[nodiscard]] Result<Ref<DataObject>> open(const std::string &path) const;
  [[nodiscard]] Result<Ref<DataObject>> read(std::span<const std::uint8_t> bytes,
                                             std::string_view name = {}) const;
  /// In the format of that MIME type, or in the one the object came from.
  [[nodiscard]] Result<Data> write(const DataObject &object, std::string_view mime = {}) const;

private:
  static void describe(DataObject &object, const DataType &kind, std::string_view name, std::uint64_t size);

  mutable std::mutex m_Mutex;
  std::vector<std::shared_ptr<const DataType>> m_Kinds;
};

} // namespace foundation
