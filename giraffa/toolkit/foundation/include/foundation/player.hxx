#pragma once

#include <foundation/result.hxx>
#include <foundation/sound.hxx>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>

namespace foundation {

class RunLoop;

/// Where sound goes: 48 kHz, two channels, 16-bit samples. One thread's at a
/// time but for poke().
class SoundOutput {
public:
  static constexpr std::uint32_t kRate = 48000;

  /// The sound card. The program needs `audio` in its manifest. Off Nomad a
  /// clock that nobody hears.
  [[nodiscard]] static std::unique_ptr<SoundOutput> standard();
  virtual ~SoundOutput() = default;

  /// A new stream, paused. Error::Kind::TimedOut: not yet, ask again; the card's
  /// driver starts with the first sound.
  virtual Result<void> open() = 0;
  /// What has not been heard is dropped.
  virtual void close() = 0;

  /// Returns how many frames it had room for.
  virtual std::size_t write(const std::int16_t *frames, std::size_t count) = 0;
  /// No frame will follow.
  virtual void end() = 0;
  virtual bool play(bool on) = 0;
  virtual bool set_volume(double gain) = 0; ///< 0 to 1, as a factor
  /// The frames that have reached the ear since open().
  virtual std::optional<std::uint64_t> heard() = 0;

  enum class State {
    On,
    Over, ///< the last frame before end() has been played
    Lost, ///< no server or no card any more
  };
  virtual State look() = 0;

  /// Sleeps until there may be room, until poke(), or for as long as `most`.
  virtual void wait(std::chrono::milliseconds most) = 0;
  /// From any thread, also before the wait.
  virtual void poke() = 0;
};

/// Plays a sound: on threads of its own, so nothing here waits. A window asks
/// status() when it draws and is told of changes through on_change().
class SoundPlayer {
public:
  enum class State {
    Empty,
    Opening, ///< will play as soon as it can
    Playing,
    Paused,
    Ended, ///< play() begins again
    Failed ///< see `error`; play() tries again
  };
  struct Status {
    State state = State::Empty;
    double position = 0, seconds = 0; ///< `seconds` 0: not known
    bool exact = true;                ///< `seconds` is no estimate
    Error error{};
    bool output = false; ///< it is the sound card that failed, not this sound
  };

  explicit SoundPlayer(std::unique_ptr<SoundOutput> output = SoundOutput::standard());
  ~SoundPlayer();
  SoundPlayer(const SoundPlayer &) = delete;
  SoundPlayer &operator=(const SoundPlayer &) = delete;

  /// Instead of what is played now.
  void open(SoundSource source, bool play = true, double from = 0);
  void close();
  void play();
  void pause();
  void seek(double seconds);
  void set_volume(double volume); ///< 0 to 1, as loud as it seems

  [[nodiscard]] Status status() const;
  /// `changed` on the loop's thread when the state or the length is another
  /// one; not for each moment of the position. The loop outlives the player.
  void on_change(RunLoop &loop, std::function<void()> changed);

private:
  struct Core;
  std::unique_ptr<Core> m_Core;
};

} // namespace foundation
