#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace giraffa::objects {

struct BoxF {
  float x = 0.0f;
  float y = 0.0f;
  float width = 0.0f;
  float height = 0.0f;

  [[nodiscard]] bool contains(float px, float py) const noexcept {
    return px >= x && py >= y && px < x + width && py < y + height;
  }
};

/// In-memory representation of a Genera-style Live Presentation.
struct LivePresentation {
  std::string object_type;
  std::string object_uri;
  std::string label;
  std::string preview_uri;
  std::vector<std::string> offered_types;
  std::vector<std::pair<std::string, std::string>> metadata;
  bool stale = false;
};

/// Declarative titlebar Live Widget descriptor (mirrors protocol::LiveWidgetDesc).
struct LiveWidget {
  std::string widget_id;
  std::uint8_t slot = 0; // 0=Left, 1=Center, 2=Right
  std::string label;
  std::string i18n_key;
  std::string tooltip;
  std::string tooltip_i18n_key;
  std::string icon_uri;
  std::string badge_text;
  bool enabled = true;
  bool toggled = false;
  std::optional<LivePresentation> presentation;
  std::vector<std::string> accepted_drop_types;
};

/// Single hit-testable Live Object or drop target inside a surface.
struct PresentationHitEntry {
  std::string element_id;
  BoxF bounds;
  std::optional<LivePresentation> presentation;
  std::vector<std::string> accepted_drop_types;
  /// Non-empty when this entry originates from a WM titlebar Live Widget.
  std::string titlebar_widget_id;
  /// Set when the shell shows another window's titlebar widget (the merged
  /// header of a maximized window): clicks and drags belong to that window.
  std::uint64_t owner_surface_id = 0;
  /// A disabled titlebar widget takes the click and does nothing with it.
  bool enabled = true;
};

/// Immutable snapshot of all Live Presentations and drop targets in a surface.
/// Published atomically alongside DisplayList by worker threads (e.g. Desktop thread)
/// so the compositor can perform lock-free hit-testing at display refresh rate.
struct PresentationSnapshot {
  std::uint64_t generation = 0;
  std::vector<PresentationHitEntry> entries;

  [[nodiscard]] const PresentationHitEntry *
  hit_test_presentation(float x, float y) const noexcept {
    // Walk reverse so innermost/topmost element wins.
    for (auto it = entries.rbegin(); it != entries.rend(); ++it) {
      if (it->presentation.has_value() && it->bounds.contains(x, y)) {
        return &(*it);
      }
    }
    return nullptr;
  }

  [[nodiscard]] const PresentationHitEntry *
  hit_test_drop_target(float x, float y) const noexcept {
    for (auto it = entries.rbegin(); it != entries.rend(); ++it) {
      if (!it->accepted_drop_types.empty() && it->bounds.contains(x, y)) {
        return &(*it);
      }
    }
    return nullptr;
  }

  [[nodiscard]] const PresentationHitEntry *
  find_by_widget_id(std::string_view widget_id) const noexcept {
    for (const auto &e : entries) {
      if (e.titlebar_widget_id == widget_id) {
        return &e;
      }
    }
    return nullptr;
  }
};

struct TranslatedPresentation {
  LivePresentation presentation;
  /// Empty if matched directly; otherwise holds the original type before translation.
  std::string translated_from_type;
};

/// Hierarchical presentation type registry & Genera-style Presentation Translators.
class TypeRegistry {
public:
  using TranslatorFn =
      std::function<std::optional<LivePresentation>(const LivePresentation &)>;

  /// Constructs a registry pre-populated with standard GiraffaOS type hierarchy
  /// and built-in translators (e.g. fs.file -> fs.dir, fs.path -> text/plain).
  TypeRegistry();

  void register_subtype(std::string subtype, std::string supertype);

  void register_translator(std::string from_type, std::string to_type,
                           TranslatorFn fn);

  /// True if `candidate` is identical to, wildcard-matches, or is a subtype of `expected`.
  [[nodiscard]] bool is_compatible(std::string_view candidate,
                                   std::string_view expected) const;

  /// Attempts to match or translate `source` into one of `accepted_types`.
  [[nodiscard]] std::optional<TranslatedPresentation>
  match_or_translate(const LivePresentation &source,
                     const std::vector<std::string> &accepted_types) const;

private:
  struct TranslatorRule {
    std::string from_type;
    std::string to_type;
    TranslatorFn fn;
  };

  std::unordered_map<std::string, std::vector<std::string>> m_Supertypes;
  std::vector<TranslatorRule> m_Translators;
};

} // namespace giraffa::objects
