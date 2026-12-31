#include <giraffa/ipc/packet_stream.hxx>
#include <giraffa/protocol/codec.hxx>

#include <algorithm>
#include <cstring>
#include <utility>

namespace giraffa::ipc {

namespace {

constexpr std::size_t kHeaderBytes = 8;
/// A packet's memory grows as its bytes come: a peer that only announces a
/// large one gets nothing for it.
constexpr std::size_t kGrowth = 64U * 1024U;

} // namespace

bool PacketWriter::enqueue(Packet &&packet) {
  if (packet.payload.size() > protocol::kMaxPacketBytes ||
      packet.handles.size() > protocol::kMaxHandlesPerPacket ||
      !std::all_of(packet.handles.begin(), packet.handles.end(),
                   [](const OsHandle &h) { return h.valid(); })) {
    return false;
  }
  const std::uint32_t header[2] = {
      static_cast<std::uint32_t>(packet.payload.size()),
      static_cast<std::uint32_t>(packet.handles.size()),
  };
  static_assert(sizeof(header) == kHeaderBytes);
  Outgoing out;
  out.bytes.resize(kHeaderBytes + packet.payload.size());
  std::memcpy(out.bytes.data(), header, kHeaderBytes);
  std::copy(packet.payload.begin(), packet.payload.end(),
            out.bytes.begin() + kHeaderBytes);
  out.handles = std::move(packet.handles);
  m_Queued += out.bytes.size();
  m_Queue.push_back(std::move(out));
  return true;
}

TransportStatus PacketWriter::flush(IByteStream &stream) {
  while (!m_Queue.empty()) {
    Outgoing &out = m_Queue.front();
    while (out.handles_sent < out.handles.size()) {
      const int r = stream.send_handle(out.handles[out.handles_sent]);
      if (r <= 0) {
        return r == 0 ? TransportStatus::Timeout : TransportStatus::Closed;
      }
      ++out.handles_sent;
    }
    const auto n = stream.write(std::span(out.bytes).subspan(out.sent));
    if (n <= 0) {
      return n == 0 ? TransportStatus::Timeout : TransportStatus::Closed;
    }
    out.sent += static_cast<std::size_t>(n);
    m_Queued -= static_cast<std::size_t>(n);
    if (out.sent == out.bytes.size()) {
      m_Queue.pop_front();
    }
  }
  return TransportStatus::Ok;
}

void PacketWriter::clear() {
  m_Queue.clear();
  m_Queued = 0;
}

TransportStatus PacketReader::poll(IByteStream &stream, Packet &out) {
  while (m_HeaderRead < kHeaderBytes) {
    const auto n = stream.read(std::span(m_Header).subspan(m_HeaderRead));
    if (n <= 0) {
      return n == 0 ? TransportStatus::Timeout : TransportStatus::Closed;
    }
    m_HeaderRead += static_cast<std::size_t>(n);
    if (m_HeaderRead == kHeaderBytes) {
      std::uint32_t header[2];
      std::memcpy(header, m_Header, kHeaderBytes);
      m_PayloadSize = header[0];
      m_HandleCount = header[1];
      m_PayloadRead = 0;
      if (m_PayloadSize > protocol::kMaxPacketBytes ||
          m_HandleCount > protocol::kMaxHandlesPerPacket) {
        return TransportStatus::Error;
      }
    }
  }
  // They left before the header did, so they are here already.
  while (m_Packet.handles.size() < m_HandleCount) {
    OsHandle handle = stream.take_handle();
    if (!handle.valid()) {
      return TransportStatus::Error;
    }
    m_Packet.handles.push_back(std::move(handle));
  }
  while (m_PayloadRead < m_PayloadSize) {
    if (m_PayloadRead == m_Packet.payload.size()) {
      m_Packet.payload.resize(std::min(m_PayloadSize, m_PayloadRead + kGrowth));
    }
    const auto n = stream.read(std::span(m_Packet.payload).subspan(m_PayloadRead));
    if (n <= 0) {
      return n == 0 ? TransportStatus::Timeout : TransportStatus::Closed;
    }
    m_PayloadRead += static_cast<std::size_t>(n);
  }
  out = std::exchange(m_Packet, {});
  m_HeaderRead = 0;
  return TransportStatus::Ok;
}

} // namespace giraffa::ipc
