// Packets over a byte stream: what the Nomad transport stands on.
#include <giraffa/ipc/packet_stream.hxx>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <iostream>
#include <vector>

namespace {

using namespace giraffa::ipc;

void require(bool cond, const char *expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] line " << line << ": " << expr << '\n';
    std::exit(1);
  }
}

#define CHECK(expr) require((expr), #expr, __LINE__)

/// Takes `room` bytes and `handle_room` handles, then has no more room.
class ScriptedStream final : public IByteStream {
public:
  std::vector<std::uint8_t> bytes;
  std::deque<OsHandle> handles;
  std::size_t room = 0;
  std::size_t handle_room = 0;
  bool gone = false;

  std::ptrdiff_t write(std::span<const std::uint8_t> in) override {
    if (gone) return -1;
    const auto n = std::min(room, in.size());
    bytes.insert(bytes.end(), in.begin(), in.begin() + static_cast<std::ptrdiff_t>(n));
    room -= n;
    return static_cast<std::ptrdiff_t>(n);
  }
  std::ptrdiff_t read(std::span<std::uint8_t> out) override {
    const auto n = std::min(bytes.size(), out.size());
    if (n == 0) return gone ? -1 : 0;
    std::copy_n(bytes.begin(), n, out.begin());
    bytes.erase(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(n));
    return static_cast<std::ptrdiff_t>(n);
  }
  int send_handle(OsHandle &handle) override {
    if (gone) return -1;
    if (handle_room == 0) return 0;
    --handle_room;
    handles.push_back(std::move(handle));
    return 1;
  }
  OsHandle take_handle() override {
    if (handles.empty()) return {};
    auto h = std::move(handles.front());
    handles.pop_front();
    return h;
  }
};

int closed = 0;

OsHandle handle(std::intptr_t v) {
  return OsHandle(static_cast<OsHandle::NativeValue>(v),
                  [](OsHandle::NativeValue) noexcept { ++closed; },
                  [](OsHandle::NativeValue raw) noexcept { return raw; });
}

Packet packet(std::size_t size, int handles) {
  Packet p;
  for (std::size_t i = 0; i < size; ++i) p.payload.push_back(static_cast<std::uint8_t>(i * 13));
  for (int i = 0; i < handles; ++i) p.handles.push_back(handle(100 + i));
  return p;
}

/// Three packets through a pipe that takes a few bytes and one handle a turn.
void test_cut_up() {
  ScriptedStream pipe;
  PacketWriter writer;
  PacketReader reader;
  const std::size_t sizes[] = {200000, 0, 5};
  const int counts[] = {2, 0, 1};
  for (int i = 0; i < 3; ++i) CHECK(writer.enqueue(packet(sizes[i], counts[i])));
  CHECK(writer.queued_bytes() == 200005 + 3 * 8);
  int got = 0;
  for (int turn = 0; turn < 100000 && got < 3; ++turn) {
    pipe.room = static_cast<std::size_t>(turn % 97) + 1;
    pipe.handle_room = turn % 3 == 0 ? 1 : 0;
    CHECK(writer.flush(pipe) != TransportStatus::Closed);
    Packet in;
    const auto st = reader.poll(pipe, in);
    CHECK(st == TransportStatus::Ok || st == TransportStatus::Timeout);
    if (st != TransportStatus::Ok) continue;
    const auto want = packet(sizes[got], counts[got]);
    CHECK(in.payload == want.payload && in.handles.size() == want.handles.size());
    for (std::size_t i = 0; i < in.handles.size(); ++i) {
      CHECK(in.handles[i].raw() == want.handles[i].raw());
    }
    ++got;
  }
  CHECK(got == 3);
  CHECK(writer.queued_bytes() == 0 && writer.flush(pipe) == TransportStatus::Ok);
}

/// The end of the peer comes after what it wrote.
void test_last_words() {
  ScriptedStream pipe;
  PacketWriter writer;
  PacketReader reader;
  pipe.room = 1000;
  CHECK(writer.enqueue(packet(3, 0)) && writer.flush(pipe) == TransportStatus::Ok);
  pipe.gone = true;
  Packet in;
  CHECK(reader.poll(pipe, in) == TransportStatus::Ok && in.payload.size() == 3);
  CHECK(reader.poll(pipe, in) == TransportStatus::Closed);
}

/// What is no packet of ours: too large, too many handles, handles missing.
void test_refusals() {
  const std::uint32_t bad[][2] = {{16U * 1024U * 1024U + 1U, 0}, {0, 17}, {4, 1}};
  for (const auto &header : bad) {
    ScriptedStream s;
    s.bytes.resize(8);
    std::memcpy(s.bytes.data(), header, 8);
    PacketReader reader;
    Packet in;
    CHECK(reader.poll(s, in) == TransportStatus::Error);
  }
  PacketWriter writer;
  Packet invalid;
  invalid.handles.emplace_back();
  CHECK(!writer.enqueue(std::move(invalid)));
  // Nothing of what never left stays open.
  closed = 0;
  CHECK(writer.enqueue(packet(1, 3)));
  writer.clear();
  CHECK(closed == 3);
}

} // namespace

int main() {
  test_cut_up();
  test_last_words();
  test_refusals();
  std::cout << "All packet stream tests passed.\n";
  return 0;
}
