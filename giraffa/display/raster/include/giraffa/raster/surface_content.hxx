#pragma once

#include <giraffa/i18n/translator.hxx>
#include <giraffa/objects/presentations.hxx>
#include <giraffa/protocol/common_generated.h>
#include <giraffa/raster/canvas.hxx>
#include <giraffa/raster/document_surface.hxx>
#include <giraffa/raster/raster_worker.hxx>

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace giraffa::raster {

enum class ContentKind : std::uint8_t {
  Pixel = 0,
  Document = 1,
  Worker = 2,
  /// Natively drawn (no HTML) content such as the session shell.
  Native = 3,
};

/// Native pixel buffer snapshot preserving the client's original PixelFormat
/// (so Vulkan/DMA-BUF backends can sample BGRA/XRGB directly without CPU swizzle).
struct PixelFrame {
  std::uint32_t width = 0;
  std::uint32_t height = 0;
  std::uint32_t stride = 0;
  protocol::PixelFormat format = protocol::PixelFormat::Unknown;
  std::uint64_t generation = 0;
  std::vector<std::uint8_t> data;

  [[nodiscard]] bool valid() const noexcept {
    return width > 0 && height > 0 && stride >= width * 4U && !data.empty();
  }
};

/// Protocol-agnostic surface content interface.
/// Knows nothing about WM decorations, window geometry, or IPC framing —
/// works identically for Wayland wl_surface, Giraffa Mode 1, Giraffa Mode 2,
/// and async RasterWorker threads.
class ISurfaceContent {
public:
  virtual ~ISurfaceContent() = default;

  [[nodiscard]] virtual ContentKind kind() const noexcept = 0;

  virtual void set_viewport(std::uint32_t width, std::uint32_t height,
                            float scale_factor) = 0;
  virtual void set_locale(const i18n::LocaleId &locale) = 0;
  virtual void set_theme_css(std::string_view css) = 0;
  /// Optional Mode 2 presentation mode (`window` / `widget` / `mini`) and focus state.
  virtual void set_presentation_mode(protocol::SurfacePresentationMode /*mode*/) {}
  virtual void set_focused(bool /*focused*/) {}
  virtual void update_presentation_state(std::string_view object_uri,
                                         bool stale,
                                         std::string_view new_label) = 0;

  [[nodiscard]] virtual std::shared_ptr<const objects::PresentationSnapshot>
  presentation_snapshot() = 0;

  /// Paints this content into `dst_rect` (in current canvas coordinates).
  virtual void paint(ICanvas2D &canvas, RectF dst_rect,
                     Radii clip_radius = {}) = 0;

  // Optional Mode 2 pointer/scroll/cursor hooks (no-op for pixel buffers).
  virtual std::vector<SemanticUiEvent>
  on_pointer_move(float /*x*/, float /*y*/, std::uint32_t /*mods*/) {
    return {};
  }
  virtual std::vector<SemanticUiEvent>
  on_pointer_button(std::uint32_t /*button*/, bool /*pressed*/, float /*x*/,
                    float /*y*/, std::uint32_t /*mods*/) {
    return {};
  }
  virtual std::vector<SemanticUiEvent> on_pointer_leave() { return {}; }
  virtual bool on_scroll(float /*dx*/, float /*dy*/, float /*x*/, float /*y*/) {
    return false;
  }
  [[nodiscard]] virtual std::string_view cursor_name() const noexcept {
    return "default";
  }
  /// The colour of its upper edge, if that is one colour and opaque: the
  /// title bar above runs into it.
  [[nodiscard]] virtual std::optional<Color> edge_color() const { return std::nullopt; }
};

/// Mode 1 pixel buffer content — shared by Wayland (wl_shm / dmabuf) and Giraffa Pixel mode.
class PixelSurfaceContent final : public ISurfaceContent {
public:
  explicit PixelSurfaceContent(ImageId image_id) noexcept
      : m_ImageId(image_id) {}

  [[nodiscard]] ContentKind kind() const noexcept override {
    return ContentKind::Pixel;
  }

  void set_viewport(std::uint32_t /*width*/, std::uint32_t /*height*/,
                    float /*scale_factor*/) override {}
  void set_locale(const i18n::LocaleId & /*locale*/) override {}
  void set_theme_css(std::string_view /*css*/) override {}
  void update_presentation_state(std::string_view /*object_uri*/,
                                 bool /*stale*/,
                                 std::string_view /*new_label*/) override {}

  [[nodiscard]] std::shared_ptr<const objects::PresentationSnapshot>
  presentation_snapshot() override {
    return nullptr;
  }

  /// Commits raw pixels in their native PixelFormat (zero CPU swizzle on commit).
  bool commit_pixels(std::uint32_t width, std::uint32_t height,
                     std::uint32_t stride, protocol::PixelFormat format,
                     std::span<const std::uint8_t> bytes);

  [[nodiscard]] const PixelFrame &native_frame() const noexcept {
    return m_Frame;
  }

  /// Lazily converts native pixels to RGBA8888 (cached by generation) for canvases
  /// such as NanoVG that require RGBA8888 uploads.
  [[nodiscard]] const ImageBitmap &rgba_bitmap() const;

  [[nodiscard]] ImageId image_id() const noexcept { return m_ImageId; }

  /// Pixels of a Wayland app: colours come multiplied by alpha, and a frame of
  /// another size than the window (drawn before it heard of the new one, or
  /// not able to follow) is shown as it is, not stretched.
  void set_wayland_pixels() noexcept { m_WaylandPixels = true; }

  /// CSS cursor name the app asked for over this surface ("text", "pointer"...).
  void set_cursor_name(std::string name) { m_CursorName = std::move(name); }
  [[nodiscard]] std::string_view cursor_name() const noexcept override {
    return m_CursorName;
  }

  void paint(ICanvas2D &canvas, RectF dst_rect,
             Radii clip_radius = {}) override;
  [[nodiscard]] std::optional<Color> edge_color() const override { return m_Edge; }

private:
  void find_edge();
  std::optional<Color> m_Edge;
  ImageId m_ImageId = 0;
  std::string m_CursorName = "default";
  bool m_WaylandPixels = false;
  PixelFrame m_Frame;
  mutable ImageBitmap m_RgbaCache;
  mutable std::uint64_t m_RgbaCacheGen = 0;
};

/// Mode 2 HTML+CSS content backed by DocumentSurface (litehtml + HarfBuzz + LunaSVG).
class DocumentSurfaceContent final : public ISurfaceContent {
public:
  DocumentSurfaceContent(FontEngine &fonts,
                         ResourceStore *shared_resources = nullptr);

  [[nodiscard]] ContentKind kind() const noexcept override {
    return ContentKind::Document;
  }

  [[nodiscard]] DocumentSurface &document() noexcept { return m_Document; }
  [[nodiscard]] const DocumentSurface &document() const noexcept {
    return m_Document;
  }

  void set_viewport(std::uint32_t width, std::uint32_t height,
                    float scale_factor) override;
  void set_locale(const i18n::LocaleId &locale) override;
  void set_theme_css(std::string_view css) override;
  void set_presentation_mode(protocol::SurfacePresentationMode mode) override;
  void set_focused(bool focused) override;
  void update_presentation_state(std::string_view object_uri, bool stale,
                                 std::string_view new_label) override;

  [[nodiscard]] std::shared_ptr<const objects::PresentationSnapshot>
  presentation_snapshot() override;

  void paint(ICanvas2D &canvas, RectF dst_rect,
             Radii clip_radius = {}) override;

  std::vector<SemanticUiEvent> on_pointer_move(float x, float y,
                                               std::uint32_t mods) override;
  std::vector<SemanticUiEvent> on_pointer_button(std::uint32_t button,
                                                 bool pressed, float x, float y,
                                                 std::uint32_t mods) override;
  std::vector<SemanticUiEvent> on_pointer_leave() override;
  bool on_scroll(float dx, float dy, float x, float y) override;
  [[nodiscard]] std::string_view cursor_name() const noexcept override {
    return m_Document.cursor();
  }

private:
  DocumentSurface m_Document;
};

/// Async RasterWorker-backed content (e.g. Desktop surface running on its own thread).
class WorkerSurfaceContent final : public ISurfaceContent {
public:
  explicit WorkerSurfaceContent(RasterWorker *worker) noexcept
      : m_Worker(worker) {}

  [[nodiscard]] ContentKind kind() const noexcept override {
    return ContentKind::Worker;
  }

  [[nodiscard]] RasterWorker *worker() const noexcept { return m_Worker; }

  void set_viewport(std::uint32_t width, std::uint32_t height,
                    float scale_factor) override;
  void set_locale(const i18n::LocaleId &locale) override;
  void set_theme_css(std::string_view /*css*/) override {}
  void update_presentation_state(std::string_view object_uri, bool stale,
                                 std::string_view new_label) override;

  [[nodiscard]] std::shared_ptr<const objects::PresentationSnapshot>
  presentation_snapshot() override;

  void paint(ICanvas2D &canvas, RectF dst_rect,
             Radii clip_radius = {}) override;

  std::vector<SemanticUiEvent> on_pointer_move(float x, float y,
                                               std::uint32_t mods) override;
  std::vector<SemanticUiEvent> on_pointer_button(std::uint32_t button,
                                                 bool pressed, float x, float y,
                                                 std::uint32_t mods) override;
  bool on_scroll(float dx, float dy, float x, float y) override;

private:
  RasterWorker *m_Worker = nullptr;
};

} // namespace giraffa::raster
