#pragma once

#include <giraffa/ipc/transport.hxx>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <span>
#include <vector>

namespace giraffa::ipc {

/// Bytes in order both ways, and handles beside them. Nothing here waits.
class IByteStream {
public:
  virtual ~IByteStream() = default;
  /// Bytes taken, 0: no room now, -1: the peer is gone.
  virtual std::ptrdiff_t write(std::span<const std::uint8_t> bytes) = 0;
  /// Bytes given, 0: none now, -1: none, and none will come.
  virtual std::ptrdiff_t read(std::span<std::uint8_t> bytes) = 0;
  /// 1: the handle is with the peer (and spent), 0: no room now, -1: gone.
  virtual int send_handle(OsHandle &handle) = 0;
  /// The next handle that came, or an invalid one: none now.
  virtual OsHandle take_handle() = 0;
};

/// Packets out: an 8-byte header (payload size, number of handles) and the
/// payload. The handles of a packet leave before its bytes.
class PacketWriter {
public:
  /// False: too large, or a handle is not valid.
  [[nodiscard]] bool enqueue(Packet &&packet);
  /// Ok: everything is with the peer. Timeout: the rest waits for room.
  TransportStatus flush(IByteStream &stream);
  [[nodiscard]] std::size_t queued_bytes() const noexcept { return m_Queued; }
  void clear();

private:
  struct Outgoing {
    std::vector<std::uint8_t> bytes;
    std::vector<OsHandle> handles;
    std::size_t handles_sent = 0;
    std::size_t sent = 0;
  };
  std::deque<Outgoing> m_Queue;
  std::size_t m_Queued = 0;
};

/// Packets in, however the bytes are cut up on the way.
class PacketReader {
public:
  /// Ok: `out` is the next packet. Timeout: not all of it is here yet.
  /// Error: the peer sends something else.
  TransportStatus poll(IByteStream &stream, Packet &out);

private:
  std::uint8_t m_Header[8]{};
  std::size_t m_HeaderRead = 0;
  std::size_t m_PayloadSize = 0;
  std::size_t m_HandleCount = 0;
  std::size_t m_PayloadRead = 0;
  Packet m_Packet;
};

} // namespace giraffa::ipc
