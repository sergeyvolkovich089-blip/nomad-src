#include <giraffa/ipc/posix_transport.hxx>
#include <giraffa/ipc/session_transport.hxx>

namespace giraffa::ipc {

std::unique_ptr<ITransportChannel> connect_session(std::string_view address) {
  return posix::connect_unix_socket(address);
}

std::unique_ptr<ITransportServer> listen_session(std::string_view address) {
  return posix::create_unix_server(address);
}

std::shared_ptr<ISharedMemoryAllocator> create_session_shm_allocator() {
  return posix::create_posix_shm_allocator();
}

} // namespace giraffa::ipc
