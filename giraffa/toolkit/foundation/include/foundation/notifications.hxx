#pragma once

#include <foundation/object.hxx>

#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace foundation {

/// News inside a program, for whoever listens: the sender does not know them.
struct Notification {
  std::string name;
  Ref<Object> sender; ///< may be null
  Dict details;
};

class NotificationCenter {
public:
  using Listener = std::function<void(const Notification &)>;

  NotificationCenter();
  ~NotificationCenter();
  /// The program's own. One thread's at a time, as the objects are.
  [[nodiscard]] static NotificationCenter &shared();

  /// An empty name: all of them. With a sender only that object's.
  Observation listen(std::string_view name, Listener listener, const Ref<Object> &sender = nullptr);
  void post(std::string_view name, const Ref<Object> &sender = nullptr, Dict details = {});

private:
  struct State;
  std::shared_ptr<State> m_State;
};

} // namespace foundation
