#include "system_demo.hxx"

#include <nomad/fsfile.h>

#include <algorithm>
#include <cstring>
#include <thread>

namespace giraffa::installer {

namespace {

constexpr std::uint64_t kGb = 1000000000, kPiece = 64 * 1024;
using Bytes = std::vector<std::uint8_t>;

Bytes bytes_of(std::string_view text) { return {text.begin(), text.end()}; }

void le(Bytes &out, std::uint64_t value, unsigned n) {
  for (; n != 0; --n, value >>= 8) out.push_back(static_cast<std::uint8_t>(value));
}

/// A boot pack (abi/bootpak) of one file: the facts, where the engine writes
/// the GUID of the new root volume.
Bytes boot_pack() {
  std::uint64_t id = 0xCBF29CE484222325;
  for (const char c : std::string_view("fs.root.guid")) id = (id ^ static_cast<std::uint8_t>(c)) * 0x100000001B3;
  constexpr std::uint64_t head = 64, entry = 64, facts = head + entry, facts_len = 40 + 40 + 37;
  Bytes out = bytes_of("NMDBPAK1");
  le(out, 1, 4), le(out, 1, 4), le(out, facts + facts_len, 8), le(out, 64, 8);
  out.resize(head);
  auto name = bytes_of("facts-fs.bin");
  name.resize(48);
  out.insert(out.end(), name.begin(), name.end());
  le(out, facts, 8), le(out, facts_len, 8);
  le(out, 5, 8), le(out, 1, 8), le(out, 40, 8), le(out, 80, 8), le(out, 37, 8);
  le(out, id, 8), le(out, 2, 8), le(out, 0, 8), le(out, 0, 8), le(out, 37, 8);
  const auto guid = bytes_of("00000000-0000-0000-0000-000000000000");
  out.insert(out.end(), guid.begin(), guid.end());
  out.push_back(0);
  return out;
}

} // namespace

/// The engine's calls. Each takes the lock: the test looks on from its thread.
struct DemoSystem::Calls {
  static DemoSystem &of(void *self) { return *static_cast<DemoSystem *>(self); }

  static std::uint64_t handle(DemoSystem &s, std::string path) {
    s.m_Open[++s.m_Next] = std::move(path);
    ++s.handles;
    return s.m_Next;
  }

  static std::uint64_t disks(void *self, std::uint64_t cursor, nm_fs_disk_row *rows, unsigned max, unsigned *count, std::uint64_t *next) {
    auto &s = of(self);
    const std::lock_guard lock(s.mutex);
    for (*count = 0; *count < max && cursor < s.rows.size(); ++*count) rows[*count] = s.rows[cursor++];
    *next = cursor < s.rows.size() ? cursor : 0;
    return NM_FS_OK;
  }

  static std::uint64_t install(void *self, std::uint64_t media, std::uint64_t flags, const nm_fs_install_frame *frame, std::uint64_t parts[2]) {
    auto &s = of(self);
    std::this_thread::sleep_for(s.m_Delay * 10);
    const std::lock_guard lock(s.mutex);
    const auto disk = std::ranges::find_if(s.rows, [&](const auto &r) { return r.media_id == media && r.kind == NM_FS_DISK_WHOLE; });
    if (disk == s.rows.end() || s.installs != s.finishes) return NM_FS_E_NOT_FOUND;
    if (s.fail_at == "disk") return NM_FS_E_IO;
    const auto head = *disk;
    const bool all = (flags & NM_FS_INSTALL_WHOLE) != 0;
    // Out go the rows of the place, in come the two partitions.
    std::erase_if(s.rows, [&](const auto &r) {
      return r.media_id == media && r.kind != NM_FS_DISK_WHOLE && (all || (r.start >= frame->start && r.start < frame->start + frame->bytes));
    });
    const auto make = [&](std::string_view name, std::uint32_t number, std::uint64_t start, std::uint64_t bytes, std::uint64_t content,
                          const std::array<std::uint8_t, 16> &type, const std::uint8_t *guid) {
      nm_fs_disk_row row{};
      row.media_id = media;
      row.kind = NM_FS_DISK_PART;
      row.partition = number;
      row.start = start, row.bytes = bytes, row.content = content, row.sector = 512;
      std::ranges::copy(type, row.type_guid);
      std::copy_n(guid, 16, row.guid);
      std::ranges::copy(name, row.name);
      return row;
    };
    const auto at = std::ranges::find_if(s.rows, [&](const auto &r) { return r.media_id == media && r.kind == NM_FS_DISK_WHOLE; });
    at->flags |= NM_FS_DISK_TABLE | NM_FS_DISK_DIVIDES;
    auto to = at + 1;
    while (to != s.rows.end() && to->kind != NM_FS_DISK_WHOLE && to->start < frame->start) ++to;
    const nm_fs_disk_row made[] = {make("Nomad boot", 8, frame->start, frame->boot_bytes, NM_FS_FORMAT_FAT, kEfiType, frame->boot_guid),
                                   make("Nomad", 9, frame->start + frame->boot_bytes, frame->bytes - frame->boot_bytes, NM_FS_FORMAT_HLFS,
                                        kNomadType, frame->root_guid)};
    s.rows.insert(to, std::begin(made), std::end(made));
    const std::string volume = "/" + std::string(reinterpret_cast<const char *>(head.volume));
    for (const std::string n : {".8/", ".9/"}) {
      std::erase_if(s.files, [&](const auto &file) { return file.first.starts_with(volume + n); });
      s.files[volume + n] = {};
    }
    parts[0] = 8, parts[1] = 9;
    s.whole = flags;
    ++s.installs;
    return NM_FS_OK;
  }

  static std::uint64_t installed(void *self, std::uint64_t) {
    auto &s = of(self);
    const std::lock_guard lock(s.mutex);
    ++s.finishes;
    return NM_FS_OK;
  }

  static std::uint64_t open(void *self, const char *path, std::uint64_t *out) {
    auto &s = of(self);
    const std::lock_guard lock(s.mutex);
    for (const auto &name : {std::string(path), std::string(path) + "/"}) {
      if (s.files.contains(name)) return *out = handle(s, name), NM_FS_OK;
    }
    return NM_FS_E_NOT_FOUND;
  }

  static std::uint64_t create(void *self, const char *path, unsigned kind, std::uint64_t *out) {
    auto &s = of(self);
    const std::lock_guard lock(s.mutex);
    if (!s.fail_at.empty() && std::string_view(path).find(s.fail_at) != std::string_view::npos) return NM_FS_E_IO;
    const std::string name = std::string(path) + (kind == NM_FS_KIND_DIR ? "/" : "");
    if (s.files.contains(name)) return NM_FS_E_EXISTS;
    if (!s.files.contains(name.substr(0, name.rfind('/', name.size() - 2) + 1))) return NM_FS_E_NOT_FOUND;
    s.files[name] = {};
    *out = handle(s, name);
    return NM_FS_OK;
  }

  static std::uint64_t copy(void *self, std::uint64_t from, std::uint64_t to, std::uint64_t offset, std::uint64_t *n) {
    auto &s = of(self);
    std::this_thread::sleep_for(s.m_Delay);
    const std::lock_guard lock(s.mutex);
    const Bytes &a = s.files[s.m_Open.at(from)];
    Bytes &b = s.files[s.m_Open.at(to)];
    *n = offset >= a.size() ? 0 : std::min<std::uint64_t>(a.size() - offset, kPiece);
    b.resize(std::max<std::size_t>(b.size(), offset + *n));
    if (*n != 0) std::copy_n(a.begin() + static_cast<std::ptrdiff_t>(offset), *n, b.begin() + static_cast<std::ptrdiff_t>(offset));
    return NM_FS_OK;
  }

  static std::uint64_t read(void *self, std::uint64_t file, std::uint64_t offset, void *out, std::size_t len, std::size_t *n) {
    auto &s = of(self);
    const std::lock_guard lock(s.mutex);
    const Bytes &a = s.files[s.m_Open.at(file)];
    *n = offset >= a.size() ? 0 : std::min<std::size_t>(a.size() - offset, len);
    if (*n != 0) std::memcpy(out, a.data() + offset, *n);
    return NM_FS_OK;
  }

  static std::uint64_t write(void *self, std::uint64_t file, std::uint64_t offset, const void *in, std::size_t len) {
    auto &s = of(self);
    const std::lock_guard lock(s.mutex);
    Bytes &a = s.files[s.m_Open.at(file)];
    a.resize(std::max<std::size_t>(a.size(), offset + len));
    std::memcpy(a.data() + offset, in, len);
    return NM_FS_OK;
  }

  static std::uint64_t sync(void *, std::uint64_t) { return NM_FS_OK; }

  static void close(void *self, std::uint64_t file) {
    auto &s = of(self);
    const std::lock_guard lock(s.mutex);
    s.handles -= static_cast<int>(s.m_Open.erase(file));
  }

  static int random(void *self, void *out, std::size_t len) {
    auto &s = of(self);
    const std::lock_guard lock(s.mutex);
    std::memset(out, static_cast<int>(++s.m_Next & 0xFF) | 1, len);
    return 0;
  }
};

DemoSystem::DemoSystem(std::chrono::milliseconds delay) : m_Delay(delay) {
  const std::pair<std::string_view, std::size_t> system[] = {
      {"binaries/nsh", 700000}, {"giraffa/giraffa-desktop", 5200000}, {"giraffa/fonts/Roboto-Regular.ttf", 500000}, {"lib/libc.so", 1300000}};
  const std::pair<std::string_view, Bytes> boot[] = {
      {"kernel.elf", Bytes(900000, 'k')}, {"init.elf", Bytes(60000, 'i')}, {"boot.pak", boot_pack()}, {"BOOTX64.EFI", Bytes(200000, 'l')}};
  std::uint64_t total = 0;
  std::string list = "d home\nd releases\nd releases/7\nd releases/7/binaries\nd releases/7/giraffa\nd releases/7/giraffa/fonts\nd releases/7/lib\n";
  for (const auto &[name, len] : system) {
    files["/system/" + std::string(name)] = Bytes(len, 's');
    list += "f " + std::to_string(len) + " releases/7/" + std::string(name) + "\n";
    total += len;
  }
  for (const auto &[name, content] : boot) {
    files["/system/install/boot/" + std::string(name)] = content;
    total += content.size();
  }
  files["/system/install/list"] = bytes_of("nomad-install 1 " + std::to_string(total) + " releases/7\n" + list);
}

System DemoSystem::system() {
  return {.open =
              [this](nm_install_io &io) {
                io = {this,          Calls::disks, Calls::install, Calls::installed, Calls::open,  Calls::create,
                      Calls::copy,   Calls::read,  Calls::write,   Calls::sync,      Calls::close, Calls::random};
                return !absent;
              },
          .close = [](nm_install_io &) {}};
}

void DemoSystem::add_disk(std::string_view name, std::uint64_t bytes, std::uint32_t flags) {
  nm_fs_disk_row row{};
  row.media_id = 100 + rows.size();
  row.kind = NM_FS_DISK_WHOLE;
  row.bytes = bytes, row.flags = flags, row.sector = 512;
  if ((flags & NM_FS_DISK_DIVIDES) != 0) std::ranges::fill(row.guid, static_cast<std::uint8_t>(0xD0 + rows.size()));
  std::ranges::copy(name.substr(0, sizeof row.name - 1), row.name);
  std::ranges::copy("disk" + std::to_string(rows.size()), row.volume);
  rows.push_back(row);
}

void DemoSystem::add_part(std::string_view name, std::uint64_t bytes, std::uint64_t content, const std::array<std::uint8_t, 16> &type,
                          std::uint32_t kind) {
  const auto &last = rows.back();
  nm_fs_disk_row row{};
  row.media_id = last.media_id;
  row.kind = kind;
  row.start = last.kind == NM_FS_DISK_WHOLE ? 1 << 20 : last.start + last.bytes;
  row.bytes = bytes, row.content = content, row.sector = 512;
  if (kind == NM_FS_DISK_PART) {
    row.partition = last.kind == NM_FS_DISK_WHOLE ? 1 : last.partition + 1;
    std::ranges::fill(row.guid, static_cast<std::uint8_t>(rows.size()));
    std::ranges::copy(type, row.type_guid);
    std::ranges::copy(name.substr(0, sizeof row.name - 1), row.name);
  }
  rows.push_back(row);
}

void DemoSystem::add_machine() {
  constexpr std::uint32_t divided = NM_FS_DISK_TABLE | NM_FS_DISK_DIVIDES;
  add_disk("Aurora NVMe 1000", 1000 * kGb, NM_FS_DISK_BUILT_IN | divided);
  add_part("EFI system partition", 300000000, NM_FS_FORMAT_FAT, kEfiType);
  add_part("Basic data partition", 420 * kGb, NM_FS_CONTENT_NTFS);
  add_part("", 900000000, NM_FS_CONTENT_NTFS, kRecoveryType);
  add_part("projects", 330 * kGb, NM_FS_CONTENT_EXT);
  add_part("", 248 * kGb, 0, {}, NM_FS_DISK_FREE);
  add_disk("Borey SATA 240", 240 * kGb, NM_FS_DISK_BUILT_IN);
  add_disk("Old Photo Card", 32 * kGb, NM_FS_DISK_READ_ONLY | NM_FS_DISK_TABLE);
  add_part("", 31 * kGb, NM_FS_FORMAT_FAT);
  add_disk("Nomad Stick", 16 * kGb, NM_FS_DISK_IN_USE | divided);
}

} // namespace giraffa::installer
