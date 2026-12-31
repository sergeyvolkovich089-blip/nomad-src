#pragma once

#include <foundation/date.hxx>
#include <foundation/object.hxx>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace foundation {

/// One thread's loop of events: work given to it, timers, and what a program
/// waits for besides (its window).
class RunLoop {
public:
  using Work = std::function<void()>;
  using Clock = std::chrono::steady_clock;

  RunLoop();
  ~RunLoop();
  RunLoop(const RunLoop &) = delete;
  RunLoop &operator=(const RunLoop &) = delete;

  /// The loop that runs on this thread now, or null.
  [[nodiscard]] static RunLoop *current() noexcept;

  /// Runs `work` on the loop's thread. From any thread.
  void post(Work work);
  /// `post` for whoever may outlive the loop: afterwards it does nothing.
  [[nodiscard]] std::function<void(Work)> poster();
  /// Once after `delay`, or again and again. It stops with the observation.
  Observation after(Duration delay, Work work);
  Observation every(Duration interval, Work work);

  /// How the loop waits when it has nothing to do, for a program with a window:
  /// `wait(ms)` handles what came within that time and answers false when the
  /// window is gone, which ends the loop. Such a wait cannot be interrupted, so
  /// while work of a TaskQueue is on its way it is asked for short ones.
  void set_wait(std::function<bool(int ms)> wait);

  void run();
  /// One turn: waits up to `limit` for something to do. False: the loop is over.
  bool turn(Duration limit = std::chrono::hours(1));
  /// From any thread.
  void stop();

  /// While one of these lives, an answer from another thread is expected.
  [[nodiscard]] std::shared_ptr<void> expect();

private:
  struct Timer {
    Clock::time_point at;
    Clock::duration interval{};
    std::shared_ptr<Work> work;
  };
  struct State;

  Observation add(Duration delay, Duration interval, Work work);
  bool work(); ///< does what is due; false: there was nothing

  std::shared_ptr<State> m_State;
};

/// Threads that take work in turn. `workers` = 1 keeps the order.
class TaskQueue {
public:
  explicit TaskQueue(unsigned workers = 1);
  /// Work that has not begun is dropped; what runs is waited for.
  ~TaskQueue();
  TaskQueue(const TaskQueue &) = delete;
  TaskQueue &operator=(const TaskQueue &) = delete;

  void run(std::function<void()> work);

  /// `work` on a thread of the queue, then `done(result)` on `loop`. Both are
  /// kept in std::function, so they must be copyable.
  template <class F, class Done> void run(RunLoop &loop, F work, Done done) {
    run([post = loop.poster(), token = loop.expect(), work = std::move(work), done = std::move(done)]() mutable {
      auto result = std::make_shared<std::invoke_result_t<F &>>(work());
      post([result, token = std::move(token), done = std::move(done)]() mutable { done(std::move(*result)); });
    });
  }

private:
  void work();

  std::mutex m_Mutex;
  std::condition_variable m_Wake;
  std::deque<std::function<void()>> m_Work;
  bool m_Stop = false;
  std::vector<std::thread> m_Threads;
};

} // namespace foundation
