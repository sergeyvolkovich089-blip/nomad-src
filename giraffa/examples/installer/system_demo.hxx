#pragma once

#include "installer.hxx"

#include <array>
#include <chrono>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::installer {

/// Disks and files in memory, for a look at the pages off Nomad and for the
/// test. Nothing here opens a device or a file of this machine.
class DemoSystem {
public:
  /// `delay` for each piece that is copied.
  explicit DemoSystem(std::chrono::milliseconds delay = {});

  [[nodiscard]] System system();

  /// A disk at the end of the list; the rows after it are of this disk.
  void add_disk(std::string_view name, std::uint64_t bytes, std::uint32_t flags);
  /// `type`: first bytes of the GUID as it lies on a disk; NM_FS_DISK_FREE takes none.
  void add_part(std::string_view name, std::uint64_t bytes, std::uint64_t content, const std::array<std::uint8_t, 16> &type = {},
                std::uint32_t kind = NM_FS_DISK_PART);
  /// A machine with Windows and Linux on one disk, an empty one, and the stick.
  void add_machine();

  std::mutex mutex; ///< of what follows, for the test's thread
  std::vector<nm_fs_disk_row> rows;
  std::map<std::string, std::vector<std::uint8_t>> files; ///< by path; a folder ends with '/'
  int installs = 0, finishes = 0;                         ///< of a disk begun and let go
  std::uint64_t whole = 0;                                ///< flags of the last one begun
  int handles = 0;                                        ///< open now
  bool absent = false;                                    ///< this is no installer's system
  std::string fail_at;                                    ///< what is made under this path fails

private:
  struct Calls;
  std::uint64_t m_Next = 0;
  std::map<std::uint64_t, std::string> m_Open;
  std::chrono::milliseconds m_Delay;
};

inline constexpr std::array<std::uint8_t, 16> kEfiType = {0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11,
                                                          0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b};
inline constexpr std::array<std::uint8_t, 16> kRecoveryType = {0xa4, 0xbb, 0x94, 0xde, 0xd1, 0x06, 0x40, 0x4d,
                                                               0xa1, 0x6a, 0xbf, 0xd5, 0x01, 0x79, 0xd6, 0xac};
inline constexpr std::array<std::uint8_t, 16> kNomadType = {0xa4, 0xae, 0xc5, 0xe6, 0x10, 0x51, 0xfa, 0x45,
                                                            0x82, 0xe7, 0x1b, 0x72, 0x9b, 0xd0, 0xa6, 0xfb};

} // namespace giraffa::installer
