#include "installer.hxx"

namespace giraffa::installer {

namespace {

/// Beside the store's (0x5C22.., 0x5C23..) and Foundation's.
constexpr std::uint64_t kWindow = 0x5C2400000000;

} // namespace

System this_system() {
  return {.open = [](nm_install_io &io) { return nm_install_system(&io, kWindow) == 0; },
          .close = [](nm_install_io &io) { nm_install_system_close(&io); }};
}

} // namespace giraffa::installer
