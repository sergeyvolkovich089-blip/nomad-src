// No sound outside Nomad: the time passes as if there were some, for the
// desktop's development on another system.
#include <foundation/player.hxx>

#include "sound_rate.hxx"

#include <algorithm>
#include <array>
#include <condition_variable>
#include <mutex>

namespace foundation {

namespace {

class Clock final : public SoundOutput {
  using Time = std::chrono::steady_clock;

public:
  Result<void> open() override {
    m_Written = m_Heard = 0;
    m_On = m_End = false;
    return {};
  }
  void close() override { m_On = false; }

  std::size_t write(const std::int16_t *, std::size_t count) override {
    advance();
    const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(count, kRoom - (m_Written - m_Heard)));
    m_Written += n;
    return n;
  }
  void end() override { m_End = true; }
  bool play(bool on) override {
    advance();
    m_On = on;
    m_Since = Time::now();
    return true;
  }
  bool set_volume(double) override { return true; }
  std::optional<std::uint64_t> heard() override {
    advance();
    return m_Heard;
  }
  State look() override {
    advance();
    return m_End && m_Heard == m_Written ? State::Over : State::On;
  }
  void wait(std::chrono::milliseconds most) override {
    std::unique_lock lock(m_Mutex);
    m_Wake.wait_for(lock, m_On ? std::min(most, std::chrono::milliseconds(20)) : most, [this] { return m_Poked; });
    m_Poked = false;
  }
  void poke() override {
    std::lock_guard lock(m_Mutex);
    m_Poked = true;
    m_Wake.notify_all();
  }

private:
  static constexpr std::uint64_t kRoom = 15360;

  void advance() {
    if (!m_On) return;
    const auto now = Time::now();
    const auto frames = static_cast<std::uint64_t>(std::chrono::duration<double>(now - m_Since).count() * kRate);
    m_Since += std::chrono::duration_cast<Time::duration>(std::chrono::duration<double>(static_cast<double>(frames) / kRate));
    m_Heard = std::min(m_Heard + frames, m_Written);
  }

  std::uint64_t m_Written = 0, m_Heard = 0;
  bool m_On = false, m_End = false;
  Time::time_point m_Since;
  std::mutex m_Mutex;
  std::condition_variable m_Wake;
  bool m_Poked = false;
};

/// Straight lines between the samples: good enough for nobody's ear.
class Lines final : public sound::Rate {
public:
  Lines(std::uint32_t rate, std::uint32_t channels) : m_Step(static_cast<double>(rate) / SoundOutput::kRate), m_Channels(channels) {}
  std::size_t run(const std::int16_t *&in, std::size_t &left, bool end, std::int16_t *out, std::size_t max) override {
    std::size_t made = 0;
    while (made < max) {
      while (m_At >= 1) {
        if (left == 0 && (!end || m_Ended)) return made;
        m_Before = m_After;
        if (left == 0) m_Ended = true;
        else {
          for (std::uint32_t c = 0; c < 2; ++c) m_After[c] = in[m_Channels == 2 ? c : 0];
          in += m_Channels;
          --left;
        }
        m_At -= 1;
      }
      for (std::uint32_t c = 0; c < 2; ++c) *out++ = static_cast<std::int16_t>(m_Before[c] + (m_After[c] - m_Before[c]) * m_At);
      ++made;
      m_At += m_Step;
    }
    return made;
  }

private:
  double m_Step, m_At = 2; ///< between the two; 2: neither is there yet
  std::uint32_t m_Channels;
  std::array<std::int16_t, 2> m_Before{}, m_After{};
  bool m_Ended = false;
};

} // namespace

std::unique_ptr<SoundOutput> SoundOutput::standard() { return std::make_unique<Clock>(); }

std::unique_ptr<sound::Rate> sound::Rate::make(std::uint32_t rate, std::uint32_t channels) {
  return rate >= 4000 && rate <= 384000 ? std::make_unique<Lines>(rate, channels) : nullptr;
}

} // namespace foundation
