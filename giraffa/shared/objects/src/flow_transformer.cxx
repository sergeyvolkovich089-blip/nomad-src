#include <giraffa/objects/flow_transformer.hxx>

#include <algorithm>
#include <sstream>

namespace giraffa::objects {
namespace {

std::string escape_html(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 16);
  for (char c : s) {
    switch (c) {
    case '&': out += "&amp;"; break;
    case '<': out += "&lt;"; break;
    case '>': out += "&gt;"; break;
    case '"': out += "&quot;"; break;
    default:  out.push_back(c); break;
    }
  }
  return out;
}

std::string stem_of(std::string_view name, std::string_view fallback) {
  if (name.empty()) {
    return std::string(fallback);
  }
  if (const auto slash = name.rfind('/'); slash != std::string_view::npos) {
    name = name.substr(slash + 1);
  }
  if (const auto dot = name.rfind('.'); dot != std::string_view::npos && dot > 0) {
    name = name.substr(0, dot);
  }
  return name.empty() ? std::string(fallback) : std::string(name);
}

class MarkdownToHtmlTransformer final : public IFlowTransformer {
public:
  std::string_view id() const noexcept override { return "md-to-html"; }
  std::string_view label() const noexcept override { return "Markdown -> HTML"; }
  bool accepts(std::string_view mime_type) const noexcept override {
    return mime_type == "text/markdown" || mime_type == "text/x-markdown";
  }

  std::optional<FlowTransformResult>
  transform(const FlowPayload &input) const override {
    const std::string src(input.bytes.begin(), input.bytes.end());
    std::ostringstream html;
    html << "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
         << "<title>" << escape_html(stem_of(input.suggested_name, "note"))
         << "</title></head><body>\n";

    std::size_t pos = 0;
    bool in_list = false;
    while (pos < src.size()) {
      const std::size_t nl = src.find('\n', pos);
      std::string_view line = (nl == std::string::npos)
                                  ? std::string_view(src).substr(pos)
                                  : std::string_view(src).substr(pos, nl - pos);
      pos = (nl == std::string::npos) ? src.size() : nl + 1;
      if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
      }

      if (line.starts_with("- ") || line.starts_with("* ")) {
        if (!in_list) {
          html << "<ul>\n";
          in_list = true;
        }
        html << "  <li>" << escape_html(line.substr(2)) << "</li>\n";
        continue;
      }
      if (in_list) {
        html << "</ul>\n";
        in_list = false;
      }
      if (line.empty()) {
        continue;
      }
      if (line.starts_with("### ")) {
        html << "<h3>" << escape_html(line.substr(4)) << "</h3>\n";
      } else if (line.starts_with("## ")) {
        html << "<h2>" << escape_html(line.substr(3)) << "</h2>\n";
      } else if (line.starts_with("# ")) {
        html << "<h1>" << escape_html(line.substr(2)) << "</h1>\n";
      } else {
        html << "<p>" << escape_html(line) << "</p>\n";
      }
    }
    if (in_list) {
      html << "</ul>\n";
    }
    html << "</body></html>\n";

    const std::string out_str = html.str();
    FlowTransformResult res;
    res.output_mime = "text/html";
    res.output_filename = stem_of(input.suggested_name, "exported") + ".html";
    res.output_bytes.assign(out_str.begin(), out_str.end());
    res.summary = "Converted Markdown to " + res.output_filename;
    return res;
  }
};

class PlainTextReportTransformer final : public IFlowTransformer {
public:
  std::string_view id() const noexcept override { return "text-report"; }
  std::string_view label() const noexcept override { return "Text -> Report"; }
  bool accepts(std::string_view mime_type) const noexcept override {
    return mime_type == "text/plain" || mime_type.starts_with("text/");
  }

  std::optional<FlowTransformResult>
  transform(const FlowPayload &input) const override {
    const std::string src(input.bytes.begin(), input.bytes.end());
    const std::size_t lines =
        src.empty() ? 0 : static_cast<std::size_t>(std::count(src.begin(), src.end(), '\n')) + 1;
    std::ostringstream html;
    html << "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
         << "<title>" << escape_html(stem_of(input.suggested_name, "log"))
         << " Report</title></head><body>\n"
         << "<h1>" << escape_html(stem_of(input.suggested_name, "log"))
         << "</h1>\n<p>Lines: " << lines << " | Bytes: " << src.size()
         << "</p>\n<pre>" << escape_html(src) << "</pre>\n</body></html>\n";

    const std::string out_str = html.str();
    FlowTransformResult res;
    res.output_mime = "text/html";
    res.output_filename =
        stem_of(input.suggested_name, "report") + ".report.html";
    res.output_bytes.assign(out_str.begin(), out_str.end());
    res.summary = "Wrapped text into " + res.output_filename;
    return res;
  }
};

} // namespace

FlowTransformerRegistry FlowTransformerRegistry::create_default() {
  FlowTransformerRegistry reg;
  // Registered lowest-priority first (transform() scans in reverse).
  reg.register_transformer(std::make_shared<PlainTextReportTransformer>());
  reg.register_transformer(std::make_shared<MarkdownToHtmlTransformer>());
  return reg;
}

void FlowTransformerRegistry::register_transformer(
    std::shared_ptr<const IFlowTransformer> transformer) {
  if (transformer) {
    m_Transformers.push_back(std::move(transformer));
  }
}

std::optional<FlowTransformResult>
FlowTransformerRegistry::transform(const FlowPayload &input) const {
  for (auto it = m_Transformers.rbegin(); it != m_Transformers.rend(); ++it) {
    if ((*it)->accepts(input.mime_type)) {
      if (auto res = (*it)->transform(input)) {
        return res;
      }
    }
  }
  return std::nullopt;
}

} // namespace giraffa::objects
