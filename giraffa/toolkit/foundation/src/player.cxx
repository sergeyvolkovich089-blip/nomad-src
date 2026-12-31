// SoundPlayer: one thread decodes some seconds ahead, another gives them to the
// sound card; a third reads through an MP3 file to learn where its seconds are.
#include <foundation/player.hxx>
#include <foundation/run_loop.hxx>

#include "sound_rate.hxx"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace foundation {

namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

constexpr std::uint32_t kRate = SoundOutput::kRate;
constexpr std::size_t kPiece = 2048;
/// Decoded ahead, for a disk that is busy with something else.
constexpr std::size_t kAhead = 2 * kRate;
/// Enough to begin with.
constexpr std::size_t kFirst = kRate / 4;
/// The driver of the card has to be started.
constexpr auto kPatience = 15s;
/// A card that plays takes frames all the time.
constexpr auto kStandsStill = 3s;
/// How often in a row the sound is taken up again after the card was lost.
constexpr unsigned kLosses = 5;

} // namespace

struct SoundPlayer::Core {
  std::unique_ptr<SoundOutput> output;
  mutable std::mutex mutex;
  std::condition_variable decode_wake;

  // What is wanted. Each jump is another `epoch`, each file another `track`;
  // the threads compare them with what they work at.
  bool quit = false, active = false, playing = false;
  SoundSource source;
  std::uint64_t track = 0, epoch = 0;
  double start = 0; ///< where this epoch begins, in seconds
  double volume = 1;
  bool new_volume = true;
  unsigned losses = 0;

  // From the decoder to the card: a ring of frames of the epoch `ready`.
  std::vector<std::int16_t> ring = std::vector<std::int16_t>(2 * kAhead);
  std::size_t at = 0, have = 0;
  std::uint64_t ready = 0;
  bool ended = false;

  // The index of `indexed`, when it is made.
  std::optional<SoundReader::Index> index;
  std::uint64_t indexed = 0;
  std::atomic<bool> index_stop = false;

  Status shown;
  std::function<void()> changed;

  std::thread decoder, feeder, indexer;

  void tell() {
    if (changed) changed();
  }
  void show(State state) {
    if (shown.state == state) return;
    shown.state = state;
    if (state != State::Failed) shown.error = {};
    tell();
  }
  /// With the mutex.
  void wake() {
    decode_wake.notify_all();
    output->poke();
  }
  void jump(double to) {
    start = shown.position = std::max(to, 0.0);
    ++epoch;
    active = true;
    show(playing ? State::Opening : State::Paused);
    wake();
  }
  void fail(Error error, bool of_output = false) {
    active = playing = false;
    shown.output = of_output;
    shown.error = std::move(error);
    show(State::Failed);
    wake();
  }

  // ---- Decoding ----

  void stop_index() {
    index_stop = true;
    if (indexer.joinable()) indexer.join();
    index_stop = false;
  }

  void make_index(const SoundSource &from, std::uint64_t of) {
    indexer = std::thread([this, from, of] {
      auto reader = from();
      if (!reader) return;
      auto made = (*reader)->index(index_stop);
      std::lock_guard lock(mutex);
      if (!made || of != track) return;
      index = std::move(made);
      indexed = of;
      decode_wake.notify_all();
    });
  }

  void show_length(const SoundReader &reader) {
    const double seconds = static_cast<double>(reader.frames()) / reader.rate();
    if (seconds == shown.seconds && reader.exact() == shown.exact) return;
    shown.seconds = seconds;
    shown.exact = reader.exact();
    tell();
  }

  void decode() {
    std::unique_ptr<SoundReader> reader;
    std::unique_ptr<sound::Rate> rate;
    std::uint64_t mine = 0, my_track = 0;
    std::vector<std::int16_t> raw(2 * kPiece), out(2 * kPiece);
    const std::int16_t *next = nullptr;
    std::size_t left = 0;
    bool last = false;

    std::unique_lock lock(mutex);
    for (;;) {
      decode_wake.wait(lock, [&] {
        if (quit || (index && indexed == my_track && reader)) return true;
        return active ? mine != epoch || (reader && !ended && have + kPiece <= kAhead) : my_track != track;
      });
      if (quit) break;

      if (!active && my_track != track) { // closed: let go of the file
        my_track = track;
        mine = 0;
        index.reset();
        lock.unlock();
        stop_index();
        reader.reset();
        lock.lock();
        continue;
      }
      if (index && indexed == my_track && reader) {
        const auto made = std::exchange(index, std::nullopt);
        reader->use(*made);
        if (my_track == track) show_length(*reader);
        continue;
      }

      if (mine != epoch) {
        const std::uint64_t want = epoch, want_track = track;
        const SoundSource from = source;
        const double begin = start;
        at = have = 0;
        ended = false;
        lock.unlock();
        std::optional<Error> error;
        if (want_track != my_track || !reader) {
          stop_index();
          reader.reset();
          auto opened = from ? from() : Result<std::unique_ptr<SoundReader>>(Error{Error::Kind::NotFound, "there is no sound", {}});
          if (opened) {
            reader = std::move(*opened);
            if (reader->wants_index()) make_index(from, want_track);
          } else {
            error = opened.error();
          }
        }
        if (reader) {
          rate = sound::Rate::make(reader->rate(), reader->channels());
          if (!rate) {
            error = Error{Error::Kind::Unsupported, "no sound card plays such a rate", std::to_string(reader->rate())};
          } else if (!reader->seek(static_cast<std::uint64_t>(begin * reader->rate()))) {
            error = reader->failed() ? Error{Error::Kind::Io, "the file cannot be read", {}} : Error{Error::Kind::BadData, "the file is damaged", {}};
          }
        }
        next = raw.data();
        left = 0;
        last = false;
        lock.lock();
        mine = want;
        my_track = want_track;
        if (epoch != want) continue;
        if (error) {
          reader.reset();
          fail(std::move(*error));
          continue;
        }
        show_length(*reader);
        ready = want;
        continue;
      }

      lock.unlock();
      if (left == 0 && !last) {
        next = raw.data();
        left = reader->read(raw.data(), kPiece);
        last = left < kPiece;
      }
      const std::size_t made = rate->run(next, left, last, out.data(), kPiece);
      lock.lock();
      if (mine != epoch || !active) continue;
      for (std::size_t done = 0; done < made;) {
        const std::size_t to = (at + have) % kAhead, n = std::min(made - done, kAhead - to);
        std::copy_n(&out[2 * done], 2 * n, &ring[2 * to]);
        have += n;
        done += n;
      }
      if (made == 0 && last && left == 0) {
        ended = true;
        if (reader->failed()) {
          fail({Error::Kind::Io, "the file cannot be read", {}});
          continue;
        }
      }
      // The card's thread waits for the first of them, and after a hole.
      if (ended || have < kFirst + kPiece) output->poke();
    }
    lock.unlock();
    stop_index();
  }

  // ---- The card ----

  void feed() {
    std::uint64_t mine = 0, moved = 0;
    bool open = false, on = false, told_end = false;
    std::optional<Clock::time_point> asked_since;
    Clock::time_point moved_at, looked_at;

    std::unique_lock lock(mutex);
    // The output may take its time, the window must not.
    const auto apart = [&](auto work) {
      lock.unlock();
      if constexpr (std::is_void_v<decltype(work())>) {
        work();
        lock.lock();
      } else {
        auto result = work();
        lock.lock();
        return result;
      }
    };
    const auto close = [&] {
      if (open) apart([&] { output->close(); });
      open = on = told_end = false;
      moved = 0;
    };

    const auto over = [&] {
      active = playing = false;
      if (shown.seconds > 0) shown.position = shown.seconds;
      show(State::Ended);
    };

    while (!quit) {
      if (!active || mine != epoch) {
        close();
        if (!active) {
          mine = 0;
          apart([&] { output->wait(1h); });
        } else {
          mine = epoch;
          asked_since.reset();
        }
        continue;
      }

      if (!open) {
        if (!playing || ready != epoch || (have < kFirst && !ended)) {
          apart([&] { output->wait(1h); });
          continue;
        }
        if (have == 0) { // the jump went to the very end
          over();
          continue;
        }
        if (!asked_since) asked_since = Clock::now();
        const auto opened = apart([&] { return output->open(); });
        if (opened) {
          open = new_volume = true;
          moved_at = looked_at = Clock::now();
        } else if (mine == epoch && active) {
          if (opened.error().kind != Error::Kind::TimedOut || Clock::now() - *asked_since > kPatience) {
            fail(opened.error(), true);
          } else {
            apart([&] { output->wait(200ms); });
          }
        }
        continue;
      }

      if (new_volume) {
        new_volume = false;
        // Loudness goes with the square, as near as an ear can tell.
        const double gain = volume * volume;
        (void)apart([&] { return output->set_volume(gain); });
        continue;
      }

      while (have != 0) {
        const std::size_t n = output->write(&ring[2 * at], std::min(have, kAhead - at));
        if (n == 0) break;
        at = (at + n) % kAhead;
        have -= n;
        decode_wake.notify_all();
      }
      if (ended && have == 0 && !told_end) {
        output->end();
        told_end = true;
      }

      bool lost = false;
      if (on != playing) {
        const bool want = playing;
        lost = !apart([&] { return output->play(want); });
        if (mine != epoch || !active) continue;
        on = want;
        moved_at = Clock::now();
      }
      if (!lost && on == playing) show(on ? State::Playing : State::Paused);

      const SoundOutput::State state = output->look();
      const auto now = Clock::now();
      if (state == SoundOutput::State::On && !lost && now - looked_at >= 100ms) {
        looked_at = now;
        const auto heard = apart([&] { return output->heard(); });
        if (mine != epoch || !active) continue;
        if (!heard) {
          lost = true;
        } else {
          shown.position = start + static_cast<double>(*heard) / kRate;
          if (shown.exact && shown.seconds > 0) shown.position = std::min(shown.position, shown.seconds);
          if (*heard != moved || !on || have == 0) {
            if (*heard > kRate) losses = 0; // a second since it was opened
            moved = *heard;
            moved_at = now;
          } else if (now - moved_at > kStandsStill) {
            fail({Error::Kind::Io, "the sound card stands still", {}}, true);
            continue;
          }
        }
      }

      if (state == SoundOutput::State::Over) {
        over();
        continue;
      }
      if (lost || state == SoundOutput::State::Lost) {
        if (++losses > kLosses) {
          fail({Error::Kind::Io, "the sound card is gone", {}}, true);
        } else {
          close();
          apart([&] { output->wait(200ms); });
          if (mine == epoch && active) jump(shown.position);
        }
        continue;
      }
      apart([&] { output->wait(on ? 100ms : 1h); });
    }
    close();
  }
};

SoundPlayer::SoundPlayer(std::unique_ptr<SoundOutput> output) : m_Core(std::make_unique<Core>()) {
  m_Core->output = std::move(output);
  m_Core->decoder = std::thread([c = m_Core.get()] { c->decode(); });
  m_Core->feeder = std::thread([c = m_Core.get()] { c->feed(); });
}

SoundPlayer::~SoundPlayer() {
  {
    std::lock_guard lock(m_Core->mutex);
    m_Core->quit = true;
    m_Core->changed = nullptr;
    m_Core->index_stop = true;
    m_Core->wake();
  }
  m_Core->decoder.join();
  m_Core->feeder.join();
}

void SoundPlayer::open(SoundSource source, bool play, double from) {
  std::lock_guard lock(m_Core->mutex);
  m_Core->source = std::move(source);
  ++m_Core->track;
  m_Core->playing = play;
  m_Core->losses = 0;
  m_Core->shown.seconds = 0;
  m_Core->shown.exact = true;
  m_Core->index.reset();
  m_Core->jump(from);
}

void SoundPlayer::close() {
  std::lock_guard lock(m_Core->mutex);
  m_Core->source = nullptr;
  ++m_Core->track;
  m_Core->active = m_Core->playing = false;
  m_Core->index.reset();
  m_Core->shown = {};
  m_Core->tell();
  m_Core->wake();
}

void SoundPlayer::play() {
  Core &c = *m_Core;
  std::lock_guard lock(c.mutex);
  if (!c.source || c.playing) return;
  c.playing = true;
  c.losses = 0;
  if (!c.active) return c.jump(c.shown.state == State::Ended ? 0 : c.shown.position);
  c.show(State::Opening);
  c.wake();
}

void SoundPlayer::pause() {
  Core &c = *m_Core;
  std::lock_guard lock(c.mutex);
  if (!c.playing) return;
  c.playing = false;
  // The card's thread says it when the sound has stopped.
  if (c.shown.state == State::Opening) c.show(State::Paused);
  c.wake();
}

void SoundPlayer::seek(double seconds) {
  std::lock_guard lock(m_Core->mutex);
  if (!m_Core->source) return;
  if (m_Core->shown.exact && m_Core->shown.seconds > 0) seconds = std::min(seconds, m_Core->shown.seconds);
  m_Core->jump(seconds);
}

void SoundPlayer::set_volume(double volume) {
  std::lock_guard lock(m_Core->mutex);
  m_Core->volume = std::clamp(volume, 0.0, 1.0);
  m_Core->new_volume = true;
  m_Core->output->poke();
}

SoundPlayer::Status SoundPlayer::status() const {
  std::lock_guard lock(m_Core->mutex);
  return m_Core->shown;
}

void SoundPlayer::on_change(RunLoop &loop, std::function<void()> changed) {
  std::lock_guard lock(m_Core->mutex);
  m_Core->changed = [post = loop.poster(), changed = std::move(changed)] { post(changed); };
}

} // namespace foundation
