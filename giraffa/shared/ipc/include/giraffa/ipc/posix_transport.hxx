#pragma once

#include <giraffa/ipc/shared_memory.hxx>
#include <giraffa/ipc/transport.hxx>

#include <memory>
#include <string_view>

namespace giraffa::ipc::posix {

/// Creates a POSIX AF_UNIX stream server bound to `socket_path`.
/// Existing stale socket file at `socket_path` is unlinked before bind.
[[nodiscard]] std::unique_ptr<ITransportServer>
create_unix_server(std::string_view socket_path);

/// Connects to an existing POSIX AF_UNIX server at `socket_path`.
[[nodiscard]] std::unique_ptr<ITransportChannel>
connect_unix_socket(std::string_view socket_path);

/// Returns a POSIX shared memory allocator backed by memfd_create + mmap.
[[nodiscard]] std::shared_ptr<ISharedMemoryAllocator>
create_posix_shm_allocator();

/// Wraps a raw POSIX file descriptor into an OsHandle (owning).
[[nodiscard]] OsHandle wrap_fd(int fd) noexcept;

} // namespace giraffa::ipc::posix
