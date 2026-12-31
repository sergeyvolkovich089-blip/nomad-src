// The sound card through srv-audio (nomad/sound.h).
#include <foundation/player.hxx>

#include "nomad_windows.hxx"
#include "sound_rate.hxx"

#include <nomad.h>
#include <nomad/rate.h>
#include <nomad/sound.h>

#include <algorithm>
#include <cmath>
#include <mutex>

namespace foundation {

namespace {

static_assert(NM_SOUND_SPAN <= windows::kSoundSlot);
static_assert(SoundOutput::kRate == 48000 && NM_AUDIO_CHANNELS == 2);

constexpr std::uint64_t kSoundBit = 1, kPokeBit = 2;

/// A place for a stream, with what its thread sleeps on: made once, kept.
struct Slot {
  nm_waiter waiter{};
  std::uint64_t poke = 0;       ///< sends to
  std::uint64_t poked = 0;      ///< this channel
  bool made = false, used = false;

  bool make() {
    if (made) return true;
    if (waiter.sync == 0 && nm_waiter_init(&waiter) != 0) return false;
    const std::int64_t lane = nm_wake_lane(&waiter, kPokeBit, &poke);
    if (lane < 0) return false;
    poked = static_cast<std::uint64_t>(lane);
    return made = true;
  }
};

struct Slots {
  std::mutex mutex;
  Slot all[windows::kSoundSlots];
};

Slots &slots() {
  static Slots s;
  return s;
}

class Card final : public SoundOutput {
public:
  Card() {
    Slots &s = slots();
    std::lock_guard lock(s.mutex);
    for (unsigned i = 0; i < windows::kSoundSlots; ++i) {
      if (s.all[i].used || !s.all[i].make()) continue;
      s.all[i].used = true;
      m_Slot = &s.all[i];
      m_Address = windows::kSound + i * windows::kSoundSlot;
      break;
    }
  }
  ~Card() override {
    close();
    std::lock_guard lock(slots().mutex);
    if (m_Slot != nullptr) m_Slot->used = false;
  }

  Result<void> open() override {
    if (m_Slot == nullptr) return Error{Error::Kind::Io, "too many sounds in this program", {}};
    if (nm_sound_granted() == 0) return Error{Error::Kind::Denied, "this system has no sound, or keeps it from this program", {}};
    const std::int64_t code = nm_sound_open(&m_Sound, m_Address, &m_Slot->waiter, kSoundBit, nm_deadline_ms(2000));
    if (code == NM_AUDIO_E_NO_CARD) return Error{Error::Kind::NotFound, "there is no sound card with an output", {}};
    if (code == NM_AUDIO_E_RESOURCES) return Error{Error::Kind::Io, "too many programs play sound", {}};
    if (code != 0) return Error{Error::Kind::TimedOut, "the sound server does not answer", {}};
    m_Open = true;
    std::uint64_t jacks = 0;
    if (nm_sound_info(&m_Sound, &jacks, &m_Latency) != 0) m_Latency = 0;
    return {};
  }
  void close() override {
    if (m_Open) nm_sound_close(&m_Sound);
    m_Open = false;
  }

  std::size_t write(const std::int16_t *frames, std::size_t count) override { return m_Open ? nm_sound_write(&m_Sound, frames, count) : 0; }
  void end() override { nm_sound_end(&m_Sound); }
  bool play(bool on) override { return m_Open && (on ? nm_sound_play(&m_Sound) : nm_sound_pause(&m_Sound)) == 0; }
  bool set_volume(double gain) override {
    return m_Open && nm_sound_volume(&m_Sound, static_cast<std::uint64_t>(std::lrint(std::clamp(gain, 0.0, 1.0) * NM_AUDIO_GAIN_ONE))) == 0;
  }
  std::optional<std::uint64_t> heard() override {
    std::uint64_t frames = 0, gaps = 0;
    if (!m_Open || nm_sound_position(&m_Sound, &frames, &gaps) != 0) return std::nullopt;
    return frames > m_Latency ? frames - m_Latency : 0;
  }
  State look() override {
    if (!m_Open) return State::Lost;
    const nm_sound_state now = nm_sound_look(&m_Sound);
    return now == NM_SOUND_OVER ? State::Over : now == NM_SOUND_LOST ? State::Lost : State::On;
  }

  void wait(std::chrono::milliseconds most) override {
    if (m_Slot == nullptr) return nm_sleep_ms(20);
    const auto ms = static_cast<unsigned>(std::clamp<std::int64_t>(most.count(), 0, 3'600'000));
    if ((nm_waiter_wait(&m_Slot->waiter, nm_deadline_ms(ms)) & kPokeBit) != 0) (void)nm_drain(m_Slot->poked);
  }
  // When the channel is full, the bit is on its way already.
  void poke() override {
    if (m_Slot != nullptr) (void)nomad_ipc_try_send(m_Slot->poke, NOMAD_CAP_REF, 1);
  }

private:
  Slot *m_Slot = nullptr;
  std::uint64_t m_Address = 0, m_Latency = 0;
  nm_sound m_Sound{};
  bool m_Open = false;
};

class Sinc final : public sound::Rate {
public:
  explicit Sinc(nm_rate *rate) : m_Rate(rate) {}
  ~Sinc() override { nm_rate_free(m_Rate); }
  std::size_t run(const std::int16_t *&in, std::size_t &left, bool end, std::int16_t *out, std::size_t max) override {
    return nm_rate_run(m_Rate, &in, &left, end ? 1 : 0, out, max);
  }

private:
  nm_rate *m_Rate;
};

} // namespace

std::unique_ptr<SoundOutput> SoundOutput::standard() { return std::make_unique<Card>(); }

std::unique_ptr<sound::Rate> sound::Rate::make(std::uint32_t rate, std::uint32_t channels) {
  nm_rate *made = nm_rate_new(rate, channels);
  return made != nullptr ? std::make_unique<Sinc>(made) : nullptr;
}

} // namespace foundation
