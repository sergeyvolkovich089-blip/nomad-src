#pragma once

#include <giraffa/ipc/shared_memory.hxx>
#include <giraffa/ipc/transport.hxx>

#include <memory>
#include <string_view>

#if defined(__nomad__)
struct nm_waiter;
#endif

namespace giraffa::ipc {

/// How apps and the desktop meet on this system. `address` is the socket path
/// on POSIX. On Nomad it only names the session in messages: an app is started
/// with the desktop's door in its hands, and the desktop with the other end.
[[nodiscard]] std::unique_ptr<ITransportChannel> connect_session(std::string_view address);
[[nodiscard]] std::unique_ptr<ITransportServer> listen_session(std::string_view address);

/// Memory whose handles travel through these channels.
[[nodiscard]] std::shared_ptr<ISharedMemoryAllocator> create_session_shm_allocator();

#if defined(__nomad__)
/// The sleeper recv() of a session's channel sleeps on: a program that serves
/// something of its own on the same thread watches it here too, with any bit
/// but the lowest. A wake with such a bit ends recv() with Timeout.
[[nodiscard]] nm_waiter *session_waiter(ITransportChannel &channel) noexcept;
#endif

} // namespace giraffa::ipc
