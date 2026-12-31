#include <giraffa/wm/grouping_policy.hxx>

namespace giraffa::wm {
namespace {

class GroupAllPolicy final : public IWindowGroupingPolicy {
public:
  [[nodiscard]] std::string_view policy_name() const noexcept override {
    return "all";
  }

  [[nodiscard]] std::optional<raster::SurfaceId> choose_group_target(
      const WindowGroupCandidate &incoming,
      std::span<const WindowGroupCandidate> existing) const override {
    for (const auto &cand : existing) {
      if (cand.id != 0 && cand.id != incoming.id) {
        return cand.id;
      }
    }
    return std::nullopt;
  }
};

class GroupSameAppPolicy final : public IWindowGroupingPolicy {
public:
  [[nodiscard]] std::string_view policy_name() const noexcept override {
    return "same_app";
  }

  [[nodiscard]] std::optional<raster::SurfaceId> choose_group_target(
      const WindowGroupCandidate &incoming,
      std::span<const WindowGroupCandidate> existing) const override {
    if (incoming.app_id.empty()) {
      return std::nullopt;
    }
    for (const auto &cand : existing) {
      if (cand.id != 0 && cand.id != incoming.id &&
          cand.app_id == incoming.app_id) {
        return cand.id;
      }
    }
    return std::nullopt;
  }
};

class NoGroupingPolicy final : public IWindowGroupingPolicy {
public:
  [[nodiscard]] std::string_view policy_name() const noexcept override {
    return "none";
  }

  [[nodiscard]] std::optional<raster::SurfaceId> choose_group_target(
      const WindowGroupCandidate & /*incoming*/,
      std::span<const WindowGroupCandidate> /*existing*/) const override {
    return std::nullopt;
  }
};

} // namespace

std::unique_ptr<IWindowGroupingPolicy> create_group_all_policy() {
  return std::make_unique<GroupAllPolicy>();
}

std::unique_ptr<IWindowGroupingPolicy> create_group_same_app_policy() {
  return std::make_unique<GroupSameAppPolicy>();
}

std::unique_ptr<IWindowGroupingPolicy> create_no_grouping_policy() {
  return std::make_unique<NoGroupingPolicy>();
}

std::unique_ptr<IWindowGroupingPolicy>
make_window_grouping_policy(std::string_view policy_name) {
  if (policy_name == "all") {
    return create_group_all_policy();
  }
  if (policy_name == "same_app") {
    return create_group_same_app_policy();
  }
  return create_no_grouping_policy();
}

} // namespace giraffa::wm
