#pragma once

#include <giraffa/objects/presentations.hxx>

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::objects {

/// Declarative semantic verb ("action") applicable to typed Live Presentations
/// (mirrors `protocol::ObjectActionDesc`).
struct ObjectAction {
  std::string action_id;
  std::string label;
  std::string i18n_key;
  std::string icon_uri;
  std::vector<std::string> accepted_types;
  bool destructive = false;
  /// Owning IPC client id (0 = trusted built-in session/compositor action).
  std::uint64_t owner_client_id = 0;
};

/// An action matched against a specific LivePresentation (directly or translated).
struct ResolvedObjectAction {
  ObjectAction action;
  /// Presentation after optional TypeRegistry translation (e.g. fs.file -> fs.dir).
  LivePresentation target_object;
  /// Empty if matched directly; otherwise holds original type before translation.
  std::string translated_from_type;
};

/// Pluggable Genera-style semantic verb registry.
/// Maps typed LivePresentations to applicable actions using `TypeRegistry`.
/// Follows the same contract style as `IVfsBackend` and `ITrashPolicy`.
class IActionRegistry {
public:
  virtual ~IActionRegistry() = default;

  [[nodiscard]] virtual std::string_view registry_name() const noexcept = 0;

  /// Registers actions owned by `owner_client_id`. When `replace` is true,
  /// replaces previously registered actions for that owner.
  virtual void register_actions(std::uint64_t owner_client_id,
                                std::vector<ObjectAction> actions,
                                bool replace = true) = 0;

  /// Removes all actions owned by `owner_client_id` (e.g. on client disconnect).
  virtual void unregister_client(std::uint64_t owner_client_id) = 0;

  /// Returns all actions applicable to `object` (directly or via `types`
  /// translators). Direct matches precede translated matches; non-destructive
  /// actions precede destructive actions.
  [[nodiscard]] virtual std::vector<ResolvedObjectAction>
  query(const LivePresentation &object, const TypeRegistry &types) const = 0;
};

/// Default thread-safe in-memory action registry.
[[nodiscard]] std::unique_ptr<IActionRegistry>
create_in_memory_action_registry();

} // namespace giraffa::objects
