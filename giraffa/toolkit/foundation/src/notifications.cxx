#include <foundation/notifications.hxx>

#include <algorithm>
#include <cstdint>
#include <vector>

namespace foundation {

struct NotificationCenter::State {
  struct One {
    std::uint64_t id;
    std::string name;
    bool of_one = false; ///< only `sender`'s
    std::weak_ptr<Object> sender;
    std::shared_ptr<Listener> call;
  };
  std::vector<One> list;
  std::uint64_t last = 0;
};

NotificationCenter::NotificationCenter() : m_State(std::make_shared<State>()) {}
NotificationCenter::~NotificationCenter() = default;

NotificationCenter &NotificationCenter::shared() {
  static NotificationCenter center;
  return center;
}

Observation NotificationCenter::listen(std::string_view name, Listener listener, const Ref<Object> &sender) {
  const std::uint64_t id = ++m_State->last;
  m_State->list.push_back(
      {id, std::string(name), sender != nullptr, sender, std::make_shared<Listener>(std::move(listener))});
  return Observation([state = std::weak_ptr(m_State), id] {
    if (const auto s = state.lock()) {
      std::erase_if(s->list, [id](const State::One &o) { return o.id == id; });
    }
  });
}

void NotificationCenter::post(std::string_view name, const Ref<Object> &sender, Dict details) {
  const auto state = m_State;
  const Notification news{std::string(name), sender, std::move(details)};
  std::vector<std::uint64_t> ids;
  for (const auto &o : state->list) {
    if ((o.name.empty() || o.name == name) && (!o.of_one || (sender && o.sender.lock() == sender))) {
      ids.push_back(o.id);
    }
  }
  for (const auto id : ids) {
    // One of the earlier calls may have ended this one.
    const auto it =
        std::find_if(state->list.begin(), state->list.end(), [id](const State::One &o) { return o.id == id; });
    if (it == state->list.end()) continue;
    const auto call = it->call;
    (*call)(news);
  }
}

} // namespace foundation
