#pragma once

#include <giraffa/protocol/messages_generated.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace giraffa::protocol {

inline constexpr std::uint32_t kProtocolVersion = 1;
inline constexpr std::size_t kMaxPacketBytes = 16U * 1024U * 1024U; // 16 MiB safety cap
inline constexpr std::uint32_t kMaxHandlesPerPacket = 16U;

/// Zero-copy verified decode of a ClientEnvelope from raw bytes.
/// Returns nullptr if the buffer fails FlatBuffers verification.
[[nodiscard]] inline const ClientEnvelope *
decode_client_envelope(std::span<const std::uint8_t> bytes) noexcept {
  if (bytes.empty() || bytes.size() > kMaxPacketBytes) {
    return nullptr;
  }
  flatbuffers::Verifier verifier(bytes.data(), bytes.size());
  if (!verifier.VerifyBuffer<ClientEnvelope>(nullptr)) {
    return nullptr;
  }
  return flatbuffers::GetRoot<ClientEnvelope>(bytes.data());
}

/// Zero-copy verified decode of a ServerEnvelope from raw bytes.
/// Returns nullptr if the buffer fails FlatBuffers verification.
[[nodiscard]] inline const ServerEnvelope *
decode_server_envelope(std::span<const std::uint8_t> bytes) noexcept {
  if (bytes.empty() || bytes.size() > kMaxPacketBytes) {
    return nullptr;
  }
  flatbuffers::Verifier verifier(bytes.data(), bytes.size());
  if (!verifier.VerifyBuffer<ServerEnvelope>(nullptr)) {
    return nullptr;
  }
  return flatbuffers::GetRoot<ServerEnvelope>(bytes.data());
}

/// Copies the finished FlatBufferBuilder payload into a byte vector.
[[nodiscard]] inline std::vector<std::uint8_t>
extract_bytes(const flatbuffers::FlatBufferBuilder &builder) {
  const auto *ptr = builder.GetBufferPointer();
  return std::vector<std::uint8_t>(ptr, ptr + builder.GetSize());
}

} // namespace giraffa::protocol
