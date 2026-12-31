#pragma once

#include <giraffa/i18n/translator.hxx>
#include <giraffa/objects/presentations.hxx>
#include <giraffa/protocol/document_mode_generated.h>
#include <giraffa/protocol/input_generated.h>
#include <giraffa/protocol/messages_generated.h>
#include <giraffa/raster/canvas.hxx>
#include <giraffa/raster/display_list.hxx>
#include <giraffa/raster/font_engine.hxx>
#include <giraffa/raster/resource_store.hxx>

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace litehtml {
class document;
}

namespace giraffa::raster {

/// High-level semantic UI event produced by DocumentSurface hit-testing / controls.
struct SemanticUiEvent {
  protocol::UiEventKind kind = protocol::UiEventKind::Click;
  std::string target_id;
  std::string value;
  float local_x = 0.0f;
  float local_y = 0.0f;
  std::uint32_t modifiers = 0;
};

/// Mode 2 (HTML+CSS) surface backed by litehtml + HarfBuzz FontEngine +
/// LunaSVG ResourceStore + Boost.Locale Translator + Genera PresentationSnapshot.
class DocumentSurface {
public:
  DocumentSurface(FontEngine &font_engine,
                  ResourceStore *shared_resources = nullptr);
  ~DocumentSurface();

  DocumentSurface(const DocumentSurface &) = delete;
  DocumentSurface &operator=(const DocumentSurface &) = delete;

  void set_viewport(std::uint32_t width, std::uint32_t height,
                    float scale_factor = 1.0f);

  [[nodiscard]] std::uint32_t viewport_width() const noexcept {
    return m_ViewportW;
  }
  [[nodiscard]] std::uint32_t viewport_height() const noexcept {
    return m_ViewportH;
  }
  [[nodiscard]] float scale_factor() const noexcept { return m_ScaleFactor; }

  // ---- Localization (i18n) ----
  void set_locale(const i18n::LocaleId &locale);
  [[nodiscard]] const i18n::LocaleId &locale() const noexcept {
    return m_Translator.locale();
  }
  [[nodiscard]] i18n::Translator &translator() noexcept { return m_Translator; }
  [[nodiscard]] const i18n::Translator &translator() const noexcept {
    return m_Translator;
  }

  /// Sets the system theme CSS: a leading `:root` block with the tokens, then
  /// the shared rules. The tokens apply at once to a loaded document too, and
  /// are defaults: the document's own `:root` wins. The rules go before the
  /// document's CSS at the next load.
  void set_theme_css(std::string css);

  /// Automatically reflects compositor presentation mode (`giraffa-mode-*`)
  /// and focus (`giraffa-focused` / `giraffa-inactive`) on `<html>` / `<body>`.
  void set_presentation_mode(protocol::SurfacePresentationMode mode);
  void set_focused(bool focused);

  /// Registers a surface-scoped resource (Image, Svg, Stylesheet, Font, TranslationCatalog).
  bool register_resource(std::string_view uri, protocol::ResourceKind kind,
                         std::span<const std::uint8_t> data);
  void unregister_resource(std::string_view uri);

  /// Loads or replaces the HTML+CSS document. The scroll position stays when it
  /// shows the same thing as before: the same `base_uri` and `view_key`.
  bool load_document(std::string_view html, std::string_view css = {},
                     std::string_view base_uri = {}, std::string_view view_key = {});

  /// Applies an atomic batch of protocol DOM/CSS patch operations.
  bool apply_dom_patch(const protocol::ApplyDomPatch &patch);

  /// Injects HTML into a named `[data-slot="<slot_name>"]` container (used by HTML+CSS WM themes).
  bool set_slot_html(std::string_view slot_name, std::string_view html);

  /// Reactively updates all `[data-obj-ref="<object_uri>"]` presentations in this document.
  bool update_presentation_state(std::string_view object_uri, bool stale,
                                 std::string_view new_label = {});

  /// Runs layout if needed and returns content height in CSS pixels.
  float layout();

  /// Ensures the cached DisplayList is up-to-date and returns it.
  [[nodiscard]] const DisplayList &ensure_display_list();

  /// Ensures the immutable PresentationSnapshot (live objects + drop targets + bounds)
  /// is up-to-date and returns it.
  [[nodiscard]] std::shared_ptr<const objects::PresentationSnapshot>
  ensure_presentation_snapshot();

  /// Paints directly to `canvas` (replaying the cached DisplayList).
  void paint(ICanvas2D &canvas);

  /// Queries computed inner text of an element matching CSS selector (e.g. "#status").
  [[nodiscard]] std::string query_inner_text(std::string_view selector) const;

  /// Queries an attribute value of an element matching CSS selector.
  [[nodiscard]] std::string query_attr(std::string_view selector,
                                       std::string_view attr_name) const;

  /// Queries bounding box of an element matching CSS selector (in CSS pixels).
  [[nodiscard]] RectF query_element_rect(std::string_view selector) const;

  // ---- Input routing (updates :hover/:active/:focus and queues SemanticUiEvent) ----
  bool on_pointer_move(float x, float y, std::uint32_t modifiers = 0);
  bool on_pointer_button(std::uint32_t button, bool pressed, float x, float y,
                         std::uint32_t modifiers = 0);
  bool on_pointer_leave();
  bool on_scroll(float dx, float dy, float x, float y);

  void set_scroll_offset(float sx, float sy) noexcept;
  [[nodiscard]] float scroll_x() const noexcept { return m_ScrollX; }
  [[nodiscard]] float scroll_y() const noexcept { return m_ScrollY; }
  [[nodiscard]] float content_height() const noexcept { return m_ContentHeight; }

  /// Drains semantic UI events emitted since the previous call.
  [[nodiscard]] std::vector<SemanticUiEvent> drain_ui_events();

  [[nodiscard]] bool is_dirty() const noexcept { return m_Dirty; }
  [[nodiscard]] const std::string &title() const noexcept { return m_Title; }
  [[nodiscard]] const std::string &cursor() const noexcept { return m_Cursor; }
  [[nodiscard]] bool has_document() const noexcept {
    return m_Document != nullptr;
  }

  /// Exposes the local resource store for inspection or preloading.
  [[nodiscard]] ResourceStore &resources() noexcept { return m_LocalResources; }

private:
  class Container;

  void apply_translations();
  void apply_state_classes();
  void mark_dirty() noexcept {
    m_Dirty = true;
    m_PresentationsDirty = true;
  }
  void emit_ui_event(SemanticUiEvent ev);
  /// The pointer is where it was when a new document takes the old one's place:
  /// what is under it stays highlighted, and a button held down over an element
  /// with the same id still clicks it. Otherwise nobody could click in a window
  /// that shows its progress.
  void resume_pointer();
  [[nodiscard]] std::string id_under_pointer() const;

  FontEngine &m_FontEngine;
  ResourceStore *m_SharedResources = nullptr;
  ResourceStore m_LocalResources;
  i18n::Translator m_Translator;

  std::unique_ptr<Container> m_Container;
  std::shared_ptr<litehtml::document> m_Document;
  DisplayList m_DisplayList;
  std::shared_ptr<const objects::PresentationSnapshot> m_Presentations;
  std::uint64_t m_PresentationGen = 0;

  std::string m_BaseUri;
  std::string m_View; // what the document shows: base_uri + view_key
  std::string m_ThemeCss;
  std::string m_UserCss;
  std::string m_Title;
  std::string m_Cursor = "default";

  std::uint32_t m_ViewportW = 800;
  std::uint32_t m_ViewportH = 600;
  std::uint64_t m_InstanceId = 0;
  float m_ScaleFactor = 1.0f;
  float m_ScrollX = 0.0f;
  float m_ScrollY = 0.0f;
  float m_ContentHeight = 0.0f;
  float m_LastPointerX = 0.0f;
  float m_LastPointerY = 0.0f;
  std::uint32_t m_LastModifiers = 0;
  std::string m_HeldId;          // the element the button went down on
  bool m_PointerInside = false;
  bool m_PointerLost = false;    // the document does not know of the pointer
  bool m_ResumingPointer = false; // the client knows what happens now

  protocol::SurfacePresentationMode m_PresentationMode =
      protocol::SurfacePresentationMode::Window;
  bool m_Focused = true;
  bool m_Dirty = true;
  bool m_LayoutDirty = true;
  bool m_PresentationsDirty = true;
  std::vector<SemanticUiEvent> m_PendingUiEvents;
};

} // namespace giraffa::raster
