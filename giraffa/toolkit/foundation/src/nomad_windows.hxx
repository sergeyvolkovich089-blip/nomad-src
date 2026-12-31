#pragma once

#include <cstdint>

/// Where Foundation maps its sessions with the system's servers: beside the
/// desktop's (0x5A..) and those of giraffa::ipc (0x5B..), below the C library's.
namespace foundation::windows {

inline constexpr std::uint64_t kFiles = 0x5C0000000000;
inline constexpr std::uint64_t kManager = 0x5C0100000000;
/// One slot of kNetSlot bytes for each open connection.
inline constexpr std::uint64_t kNet = 0x5C1000000000;
inline constexpr std::uint64_t kNetSlot = 0x100000;
inline constexpr unsigned kNetSlots = 64;
/// The same for streams of sound.
inline constexpr std::uint64_t kSound = 0x5C2000000000;
inline constexpr std::uint64_t kSoundSlot = 0x100000;
inline constexpr unsigned kSoundSlots = 16;

} // namespace foundation::windows
