#include <giraffa/objects/action_registry.hxx>

#include <algorithm>
#include <mutex>
#include <unordered_map>

namespace giraffa::objects {
namespace {

class InMemoryActionRegistry final : public IActionRegistry {
public:
  [[nodiscard]] std::string_view registry_name() const noexcept override {
    return "in-memory";
  }

  void register_actions(std::uint64_t owner_client_id,
                        std::vector<ObjectAction> actions,
                        bool replace) override {
    std::lock_guard lock(m_Mutex);
    auto &slot = m_ByOwner[owner_client_id];
    if (replace) {
      slot.clear();
    }
    for (auto &a : actions) {
      if (a.action_id.empty() || a.label.empty() || a.accepted_types.empty()) {
        continue;
      }
      a.owner_client_id = owner_client_id;
      slot.push_back(std::move(a));
    }
    if (slot.empty()) {
      m_ByOwner.erase(owner_client_id);
    }
  }

  void unregister_client(std::uint64_t owner_client_id) override {
    std::lock_guard lock(m_Mutex);
    m_ByOwner.erase(owner_client_id);
  }

  [[nodiscard]] std::vector<ResolvedObjectAction>
  query(const LivePresentation &object,
        const TypeRegistry &types) const override {
    std::vector<ResolvedObjectAction> out;
    if (object.object_type.empty() || object.object_uri.empty()) {
      return out;
    }

    std::vector<std::uint64_t> owners;
    {
      std::lock_guard lock(m_Mutex);
      owners.reserve(m_ByOwner.size());
      for (const auto &[owner, _] : m_ByOwner) {
        owners.push_back(owner);
      }
      std::sort(owners.begin(), owners.end());
      for (const auto owner : owners) {
        for (const auto &act : m_ByOwner.at(owner)) {
          if (auto match =
                  types.match_or_translate(object, act.accepted_types)) {
            ResolvedObjectAction ra;
            ra.action = act;
            ra.target_object = std::move(match->presentation);
            ra.translated_from_type = std::move(match->translated_from_type);
            out.push_back(std::move(ra));
          }
        }
      }
    }

    std::stable_sort(
        out.begin(), out.end(),
        [](const ResolvedObjectAction &a, const ResolvedObjectAction &b) {
          if (a.action.destructive != b.action.destructive) {
            return !a.action.destructive;
          }
          const bool a_dir = a.translated_from_type.empty();
          const bool b_dir = b.translated_from_type.empty();
          if (a_dir != b_dir) {
            return a_dir;
          }
          return a.action.owner_client_id < b.action.owner_client_id;
        });
    return out;
  }

private:
  mutable std::mutex m_Mutex;
  std::unordered_map<std::uint64_t, std::vector<ObjectAction>> m_ByOwner;
};

} // namespace

std::unique_ptr<IActionRegistry> create_in_memory_action_registry() {
  return std::make_unique<InMemoryActionRegistry>();
}

} // namespace giraffa::objects
