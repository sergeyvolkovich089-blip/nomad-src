#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::objects {

struct FlowPayload {
  std::string mime_type;
  std::string suggested_name;
  std::vector<std::uint8_t> bytes;
};

struct FlowTransformResult {
  std::string output_mime;
  std::string output_filename;
  std::vector<std::uint8_t> output_bytes;
  std::string summary;
};

/// Pluggable transformer backing the `┐`-panel Flow Transformer drop zone.
class IFlowTransformer {
public:
  virtual ~IFlowTransformer() = default;
  [[nodiscard]] virtual std::string_view id() const noexcept = 0;
  [[nodiscard]] virtual std::string_view label() const noexcept = 0;
  [[nodiscard]] virtual bool accepts(std::string_view mime_type) const noexcept = 0;
  [[nodiscard]] virtual std::optional<FlowTransformResult>
  transform(const FlowPayload &input) const = 0;
};

/// Ordered list of Flow Transformers (later registrations take priority).
class FlowTransformerRegistry {
public:
  static FlowTransformerRegistry create_default();

  void register_transformer(std::shared_ptr<const IFlowTransformer> transformer);

  [[nodiscard]] std::optional<FlowTransformResult>
  transform(const FlowPayload &input) const;

  [[nodiscard]] std::size_t size() const noexcept {
    return m_Transformers.size();
  }

private:
  std::vector<std::shared_ptr<const IFlowTransformer>> m_Transformers;
};

} // namespace giraffa::objects
