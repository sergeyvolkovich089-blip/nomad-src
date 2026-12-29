#include <foundation/run_loop.hxx>

#include <algorithm>
#include <utility>

namespace foundation {

namespace {

thread_local RunLoop *t_Current = nullptr;

/// How long a wait that cannot be interrupted may last while an answer from
/// another thread is on its way: a frame.
constexpr auto kShortWait = std::chrono::milliseconds(16);

} // namespace

/// Shared with those who post: they may do it after the loop is gone.
struct RunLoop::State {
  std::mutex mutex;
  std::condition_variable wake;
  std::vector<Work> posted;
  std::map<std::uint64_t, Timer> timers; // by number, in the order they were made
  std::uint64_t last_timer = 0;
  unsigned expected = 0;
  bool stop = false;
  std::function<bool(int)> wait; // the loop's thread only
};

RunLoop::RunLoop() : m_State(std::make_shared<State>()) {}
RunLoop::~RunLoop() = default;

RunLoop *RunLoop::current() noexcept { return t_Current; }

std::function<void(RunLoop::Work)> RunLoop::poster() {
  return [state = std::weak_ptr(m_State)](Work work) {
    if (const auto s = state.lock()) {
      {
        std::lock_guard lock(s->mutex);
        s->posted.push_back(std::move(work));
      }
      s->wake.notify_one();
    }
  };
}

void RunLoop::post(Work work) { poster()(std::move(work)); }

Observation RunLoop::add(Duration delay, Duration interval, Work work) {
  std::uint64_t id = 0;
  {
    std::lock_guard lock(m_State->mutex);
    id = ++m_State->last_timer;
    m_State->timers.emplace(id, Timer{Clock::now() + std::chrono::duration_cast<Clock::duration>(delay),
                                      std::chrono::duration_cast<Clock::duration>(interval),
                                      std::make_shared<Work>(std::move(work))});
  }
  m_State->wake.notify_one();
  return Observation([state = std::weak_ptr(m_State), id] {
    if (const auto s = state.lock()) {
      std::lock_guard lock(s->mutex);
      s->timers.erase(id);
    }
  });
}

Observation RunLoop::after(Duration delay, Work work) { return add(delay, Duration::zero(), std::move(work)); }

Observation RunLoop::every(Duration interval, Work work) {
  interval = std::max<Duration>(interval, std::chrono::milliseconds(1));
  return add(interval, interval, std::move(work));
}

void RunLoop::set_wait(std::function<bool(int)> wait) { m_State->wait = std::move(wait); }

void RunLoop::stop() {
  {
    std::lock_guard lock(m_State->mutex);
    m_State->stop = true;
  }
  m_State->wake.notify_one();
}

std::shared_ptr<void> RunLoop::expect() {
  {
    std::lock_guard lock(m_State->mutex);
    ++m_State->expected;
  }
  return {nullptr, [state = std::weak_ptr(m_State)](void *) {
            if (const auto s = state.lock()) {
              std::lock_guard lock(s->mutex);
              --s->expected;
            }
          }};
}

bool RunLoop::work() {
  bool did = false;
  std::vector<Work> posted;
  std::vector<std::uint64_t> due;
  {
    std::lock_guard lock(m_State->mutex);
    posted.swap(m_State->posted);
    const auto now = Clock::now();
    for (const auto &[id, timer] : m_State->timers) {
      if (timer.at <= now) due.push_back(id);
    }
  }
  for (auto &w : posted) {
    did = true;
    w();
  }
  for (const auto id : due) {
    std::shared_ptr<Work> w;
    {
      // One of the earlier ones may have ended this one.
      std::lock_guard lock(m_State->mutex);
      const auto it = m_State->timers.find(id);
      if (it == m_State->timers.end()) continue;
      w = it->second.work;
      if (it->second.interval == Clock::duration::zero()) {
        m_State->timers.erase(it);
      } else {
        // Turns that were missed are not made up for.
        it->second.at = std::max(it->second.at + it->second.interval, Clock::now());
      }
    }
    did = true;
    (*w)();
  }
  return did;
}

bool RunLoop::turn(Duration limit) {
  RunLoop *const outer = std::exchange(t_Current, this);
  struct Back {
    RunLoop *loop;
    ~Back() { t_Current = loop; }
  } back{outer};

  if (!work()) {
    std::unique_lock lock(m_State->mutex);
    auto until = Clock::now() + std::chrono::duration_cast<Clock::duration>(limit);
    for (const auto &[id, timer] : m_State->timers) until = std::min(until, timer.at);
    if (!m_State->stop && m_State->posted.empty()) {
      if (m_State->wait) {
        Clock::duration rest = std::max(until - Clock::now(), Clock::duration::zero());
        if (m_State->expected > 0) rest = std::min<Clock::duration>(rest, kShortWait);
        lock.unlock();
        // Rounded up: a timer is not asked for again and again before its time.
        const auto ms = std::chrono::ceil<std::chrono::milliseconds>(rest).count();
        if (!m_State->wait(static_cast<int>(std::min<std::int64_t>(ms, 3'600'000)))) stop();
      } else {
        m_State->wake.wait_until(lock, until, [this] { return m_State->stop || !m_State->posted.empty(); });
        lock.unlock();
      }
    } else {
      lock.unlock();
    }
    (void)work();
  } else if (m_State->wait && !m_State->wait(0)) {
    stop(); // the window is not forgotten while there is always work
  }
  std::lock_guard lock(m_State->mutex);
  return !m_State->stop;
}

void RunLoop::run() {
  while (turn()) {
  }
  std::lock_guard lock(m_State->mutex);
  m_State->stop = false; // it may run again
}

TaskQueue::TaskQueue(unsigned workers) {
  for (unsigned i = 0; i < std::max(workers, 1U); ++i) m_Threads.emplace_back([this] { work(); });
}

TaskQueue::~TaskQueue() {
  std::deque<std::function<void()>> dropped;
  {
    std::lock_guard lock(m_Mutex);
    m_Stop = true;
    dropped.swap(m_Work);
  }
  m_Wake.notify_all();
  for (auto &t : m_Threads) t.join();
}

void TaskQueue::run(std::function<void()> work) {
  {
    std::lock_guard lock(m_Mutex);
    m_Work.push_back(std::move(work));
  }
  m_Wake.notify_one();
}

void TaskQueue::work() {
  for (;;) {
    std::function<void()> next;
    {
      std::unique_lock lock(m_Mutex);
      m_Wake.wait(lock, [this] { return m_Stop || !m_Work.empty(); });
      if (m_Stop) return;
      next = std::move(m_Work.front());
      m_Work.pop_front();
    }
    next();
  }
}

} // namespace foundation
