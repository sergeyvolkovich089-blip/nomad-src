// SoundPlayer against a card made up here: what it gets, in which order, and
// what the player says meanwhile. The card's time runs twenty times as fast.
#include <foundation/foundation.hxx>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <iostream>
#include <mutex>
#include <thread>

using namespace foundation;
using namespace std::chrono_literals;
using State = SoundPlayer::State;

namespace {

std::atomic<int> g_Failed = 0;

void check(bool good, const char *what, int line) {
  if (!good) {
    ++g_Failed;
    std::cerr << "player_test.cxx:" << line << ": " << what << "\n";
  }
}
#define CHECK(x) check((x), #x, __LINE__)

const std::string kSounds = SOUND_FILES;

/// What the test sees of the card, and does to it.
struct Card {
  std::mutex mutex;
  std::vector<std::int16_t> played; ///< since the last open()
  std::atomic<int> opened = 0;
  std::atomic<double> gain = -1;
  std::atomic<int> late = 0;        ///< so many calls of open() find no server yet
  std::atomic<bool> absent = false; ///< no card at all
  std::atomic<bool> stuck = false;  ///< takes nothing
  std::atomic<std::uint64_t> lose_after = 0; ///< once
  std::atomic<std::uint64_t> lose_each = 0;  ///< every time so much was heard

  std::size_t frames() {
    std::lock_guard lock(mutex);
    return played.size() / 2;
  }
};

class Output final : public SoundOutput {
  using Time = std::chrono::steady_clock;
  static constexpr double kSpeed = 20;
  static constexpr std::size_t kRoom = 15360;

public:
  explicit Output(std::shared_ptr<Card> card) : m_Card(std::move(card)) {}
  Result<void> open() override {
    std::lock_guard lock(m_Card->mutex);
    CHECK(!m_Open);
    if (m_Card->absent) return Error{Error::Kind::NotFound, "no card", {}};
    if (m_Card->late > 0) {
      --m_Card->late;
      return Error{Error::Kind::TimedOut, "not yet", {}};
    }
    ++m_Card->opened;
    m_Card->played.clear();
    m_Ring.clear();
    m_Open = true;
    m_On = m_End = false;
    m_Heard = 0;
    return {};
  }
  void close() override {
    m_Open = m_On = false;
  }
  std::size_t write(const std::int16_t *frames, std::size_t count) override {
    advance();
    CHECK(m_Open && !m_End);
    const std::size_t n = std::min(count, kRoom - m_Ring.size() / 2);
    m_Ring.insert(m_Ring.end(), frames, frames + 2 * n);
    return n;
  }
  void end() override { m_End = true; }
  bool play(bool on) override {
    advance();
    m_On = on;
    m_Since = Time::now();
    return true;
  }
  bool set_volume(double gain) override {
    std::lock_guard lock(m_Card->mutex);
    m_Card->gain = gain;
    return true;
  }
  std::optional<std::uint64_t> heard() override {
    advance();
    return m_Heard;
  }
  State look() override {
    advance();
    std::lock_guard lock(m_Card->mutex);
    if (m_Card->lose_after != 0 && m_Heard >= m_Card->lose_after) {
      m_Card->lose_after = 0;
      return State::Lost;
    }
    if (m_Card->lose_each != 0 && m_Heard >= m_Card->lose_each) return State::Lost;
    return m_End && m_Ring.empty() ? State::Over : State::On;
  }
  void wait(std::chrono::milliseconds most) override {
    std::unique_lock lock(m_Mutex);
    m_Wake.wait_for(lock, m_On ? std::min(most, 2ms) : most, [this] { return m_Poked; });
    m_Poked = false;
  }
  void poke() override {
    std::lock_guard lock(m_Mutex);
    m_Poked = true;
    m_Wake.notify_all();
  }

private:
  void advance() {
    std::lock_guard lock(m_Card->mutex);
    if (!m_On || m_Card->stuck) return;
    const auto now = Time::now();
    auto n = static_cast<std::size_t>(std::chrono::duration<double>(now - m_Since).count() * kRate * kSpeed);
    m_Since = now;
    n = std::min(n, m_Ring.size() / 2);
    m_Card->played.insert(m_Card->played.end(), m_Ring.begin(), m_Ring.begin() + static_cast<std::ptrdiff_t>(2 * n));
    m_Ring.erase(m_Ring.begin(), m_Ring.begin() + static_cast<std::ptrdiff_t>(2 * n));
    m_Heard += n;
  }

  std::shared_ptr<Card> m_Card;
  std::vector<std::int16_t> m_Ring;
  bool m_Open = false, m_On = false, m_End = false;
  std::uint64_t m_Heard = 0;
  Time::time_point m_Since;
  std::mutex m_Mutex;
  std::condition_variable m_Wake;
  bool m_Poked = false;
};

bool until(const std::function<bool()> &what, std::chrono::milliseconds most = 5000ms) {
  const auto end = std::chrono::steady_clock::now() + most;
  while (!what()) {
    if (std::chrono::steady_clock::now() > end) return false;
    std::this_thread::sleep_for(1ms);
  }
  return true;
}

bool reaches(const SoundPlayer &p, State state, std::chrono::milliseconds most = 5000ms) {
  return until([&] { return p.status().state == state; }, most);
}

/// Each frame tells its number.
Ref<SoundObject> numbers(std::size_t frames) {
  std::vector<std::int16_t> s;
  for (std::size_t i = 0; i < frames; ++i) s.insert(s.end(), {static_cast<std::int16_t>(i & 0x7FFF), static_cast<std::int16_t>(i >> 15)});
  auto o = make<SoundObject>();
  o->set_samples(48000, 2, std::move(s));
  return o;
}

std::size_t number(const std::vector<std::int16_t> &s, std::size_t frame) {
  return static_cast<std::size_t>(s[2 * frame]) | static_cast<std::size_t>(s[2 * frame + 1]) << 15;
}

/// Whether the card got frames one after another, beginning with `first`.
bool in_order(Card &card, std::size_t first, std::size_t least) {
  std::lock_guard lock(card.mutex);
  if (card.played.size() / 2 < least) return false;
  for (std::size_t i = 0; i < card.played.size() / 2; ++i) {
    if (number(card.played, i) != first + i) return false;
  }
  return true;
}

void whole(SoundPlayer &p, Card &card) {
  const auto sound = numbers(200000);
  CHECK(p.status().state == State::Empty);
  p.open(sound->source());
  CHECK(p.status().state == State::Opening);
  CHECK(reaches(p, State::Playing));
  CHECK(std::abs(p.status().seconds - 200000 / 48000.0) < 1e-9 && p.status().exact);
  CHECK(reaches(p, State::Ended));
  CHECK(card.frames() == 200000 && in_order(card, 0, 200000) && p.status().position == p.status().seconds);
  p.play(); // once more
  CHECK(p.status().position == 0 && reaches(p, State::Playing) && reaches(p, State::Ended) && in_order(card, 0, 200000));
}

void hands(SoundPlayer &p, Card &card) {
  const auto sound = numbers(3000000);
  p.set_volume(0.5);
  p.open(sound->source());
  CHECK(reaches(p, State::Playing) && until([&] { return card.frames() > 50000; }));
  CHECK(card.gain == 0.25);
  p.set_volume(1);
  CHECK(until([&] { return card.gain == 1; }));
  p.pause();
  CHECK(reaches(p, State::Paused));
  const std::size_t stopped = card.frames();
  std::this_thread::sleep_for(30ms);
  CHECK(card.frames() == stopped);
  p.play();
  CHECK(reaches(p, State::Playing) && until([&] { return card.frames() > stopped + 1000; }) && in_order(card, 0, stopped));
  // Pause and play before anybody has moved.
  for (int i = 0; i < 20; ++i) {
    p.pause();
    p.play();
  }
  CHECK(reaches(p, State::Playing));

  for (const double to : {30.0, 5.0, 0.0, 21.0}) {
    p.seek(to);
    CHECK(p.status().position == to && reaches(p, State::Playing));
    const auto first = static_cast<std::size_t>(to * 48000);
    CHECK(until([&] { return in_order(card, first, 20000); }));
    CHECK(until([&] { return p.status().position > to + 0.3; }) && p.status().position < to + 30);
  }
  // Many in a row, as when a finger is drawn along.
  for (int i = 0; i < 100; ++i) p.seek(i * 0.5);
  CHECK(until([&] { return in_order(card, static_cast<std::size_t>(49.5 * 48000), 20000); }));

  p.pause();
  CHECK(reaches(p, State::Paused));
  p.seek(10);
  std::this_thread::sleep_for(20ms);
  CHECK(p.status().state == State::Paused && p.status().position == 10);
  p.play();
  CHECK(until([&] { return in_order(card, 480000, 10000); }));

  p.open(numbers(1000000)->source(), false, 2);
  std::this_thread::sleep_for(20ms);
  CHECK(p.status().state == State::Paused && p.status().position == 2 && p.status().seconds > 20);
  p.play();
  CHECK(until([&] { return in_order(card, 96000, 10000); }));
  p.seek(1000); // behind the end
  CHECK(reaches(p, State::Ended));
  p.close();
  CHECK(p.status().state == State::Empty && p.status().seconds == 0);
  p.play();
  p.seek(3);
  CHECK(p.status().state == State::Empty);
}

void trouble(SoundPlayer &p, Card &card) {
  const auto sound = numbers(2000000);
  card.late = 3;
  p.open(sound->source());
  CHECK(reaches(p, State::Playing));
  const int before = card.opened;
  card.lose_after = 100000;
  CHECK(until([&] { return card.opened == before + 1 && card.frames() > 1000; }));
  {
    std::lock_guard lock(card.mutex);
    const std::size_t first = number(card.played, 0);
    CHECK(first > 20000 && first <= 200000);
  }
  CHECK(reaches(p, State::Playing) && p.status().position > 0.4);

  // A server that dies now and then is put up with, one that cannot stay is not.
  card.lose_each = SoundOutput::kRate * 2;
  const int since = card.opened;
  CHECK(until([&] { return card.opened >= since + 8 || p.status().state == State::Failed; }, 10000ms));
  CHECK(p.status().state != State::Failed);
  card.lose_each = SoundOutput::kRate / 4;
  CHECK(until([&] { return p.status().state == State::Failed; }, 10000ms));
  CHECK(p.status().error.message == "the sound card is gone");
  card.lose_each = 0;
  p.play();
  CHECK(reaches(p, State::Playing));

  card.stuck = true;
  CHECK(reaches(p, State::Failed) && p.status().error.message == "the sound card stands still");
  card.stuck = false;
  const double at = p.status().position;
  p.play();
  CHECK(reaches(p, State::Playing) && p.status().position >= at);

  card.absent = true;
  p.open(sound->source());
  CHECK(reaches(p, State::Failed) && p.status().error.message == "no card" && p.status().output);
  card.absent = false;
  p.play();
  CHECK(reaches(p, State::Playing) && until([&] { return in_order(card, 0, 1000); }));

  p.open([]() -> Result<std::unique_ptr<SoundReader>> { return Error{Error::Kind::NotFound, "gone", {}}; });
  CHECK(reaches(p, State::Failed) && p.status().error.message == "gone" && !p.status().output);
}

void real_files(SoundPlayer &p, Card &card) {
  const DataTypes types;
  RunLoop loop;
  int told = 0;
  p.on_change(loop, [&] { ++told; });
  for (const char *name : {"cbr.mp3", "vbr.mp3", "stereo.ogg", "mono.flac"}) {
    const auto o = types.open(kSounds + name);
    CHECK(o.ok());
    if (!o) continue;
    const auto sound = object_cast<SoundObject>(*o);
    p.open(sound->source());
    CHECK(reaches(p, State::Ended));
    const auto s = p.status();
    const double heard = static_cast<double>(card.frames()) / 48000;
    CHECK(s.exact && std::abs(s.seconds - heard) < 0.001); // the first one learned it on its way
    p.seek(s.seconds / 2);
    p.play();
    CHECK(reaches(p, State::Ended) && std::abs(static_cast<double>(card.frames()) / 48000 - heard / 2) < 0.001);
  }
  (void)loop.turn(0ms);
  CHECK(told > 10);
}

void ends() {
  // It goes away in the middle of anything.
  const DataTypes types;
  const auto mp3 = types.open(kSounds + "cbr.mp3");
  for (int i = 0; i < 60; ++i) {
    const auto card = std::make_shared<Card>();
    if (i % 5 == 4) card->late = 100;
    SoundPlayer p(std::make_unique<Output>(card));
    p.open(object_cast<SoundObject>(*mp3)->source(), true, i * 0.04);
    std::this_thread::sleep_for(std::chrono::microseconds(i * 300));
    if (i % 3 == 0) p.seek(1);
  }
  SoundPlayer silent; // this system's own
  silent.open(numbers(9600)->source());
  CHECK(reaches(silent, State::Ended));
}

} // namespace

int main() {
  const auto card = std::make_shared<Card>();
  {
    SoundPlayer p(std::make_unique<Output>(card));
    whole(p, *card);
    hands(p, *card);
    trouble(p, *card);
    real_files(p, *card);
  }
  ends();
  if (g_Failed == 0) std::cout << "player: all is well\n";
  return g_Failed != 0;
}
