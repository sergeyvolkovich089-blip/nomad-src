#pragma once

#include <giraffa/ipc/handle.hxx>

#include <cstddef>
#include <cstdint>

namespace giraffa::ipc::nomad {

/// Address space for shared memory: this process maps it where it says itself.
/// `bytes` is rounded up to pages, with a free page after each span.
/// 0: no room.
[[nodiscard]] std::uint64_t take_span(std::size_t bytes);
void give_span(std::uint64_t address, std::size_t bytes);

/// An OsHandle's value here: the capability, and in this bit its table (an
/// owned one, else a reference). The two tables number their entries apart.
inline constexpr std::uint64_t kOwnedTag = std::uint64_t{1} << 62;

/// `value` as above. Its copies are references; what travels to a peer too.
[[nodiscard]] OsHandle wrap_cap(std::uint64_t value) noexcept;

} // namespace giraffa::ipc::nomad
