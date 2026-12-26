#pragma once

#include <giraffa/i18n/translator.hxx>
#include <giraffa/objects/presentations.hxx>
#include <giraffa/raster/display_list.hxx>
#include <giraffa/raster/document_surface.hxx>
#include <giraffa/raster/font_engine.hxx>

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace giraffa::raster {

/// Immutable frame snapshot published by a RasterWorker thread to the compositor.
/// Can be painted and hit-tested on the compositor thread without locking the worker.
struct SurfaceFrameSnapshot {
  std::uint64_t frame_id = 0;
  std::shared_ptr<const DisplayList> display_list;
  std::shared_ptr<const objects::PresentationSnapshot> presentations;
};

/// Dedicated background rasterizer thread owning an isolated FontEngine and
/// DocumentSurface (e.g. for running the Desktop surface on its own thread).
class RasterWorker {
public:
  RasterWorker();
  ~RasterWorker();

  RasterWorker(const RasterWorker &) = delete;
  RasterWorker &operator=(const RasterWorker &) = delete;

  void start();
  void stop();

  void post_register_font_file(std::string family, int weight, bool italic,
                               std::string path);
  void post_set_viewport(std::uint32_t width, std::uint32_t height,
                         float scale_factor = 1.0f);
  void post_set_locale(i18n::LocaleId locale);
  void post_register_resource(std::string uri, protocol::ResourceKind kind,
                              std::vector<std::uint8_t> data);
  void post_load_document(std::string html, std::string css = {},
                          std::string base_uri = {});
  void post_update_presentation_state(std::string object_uri, bool stale,
                                      std::string new_label = {});
  void post_pointer_move(float x, float y, std::uint32_t modifiers = 0);
  void post_pointer_button(std::uint32_t button, bool pressed, float x, float y,
                           std::uint32_t modifiers = 0);
  void post_scroll(float dx, float dy, float x, float y);

  /// Blocks until all previously posted tasks have completed and published a snapshot.
  void wait_idle();

  /// Returns the latest immutable DisplayList + PresentationSnapshot published by the worker.
  [[nodiscard]] std::shared_ptr<const SurfaceFrameSnapshot>
  latest_snapshot() const;

private:
  void thread_main();
  void publish_snapshot_locked(DocumentSurface &doc);

  std::mutex m_QueueMutex;
  std::condition_variable m_QueueCv;
  std::condition_variable m_IdleCv;
  std::deque<std::function<void(FontEngine &, DocumentSurface &)>> m_Tasks;
  bool m_Running = false;
  bool m_StopRequested = false;
  bool m_Busy = false;

  mutable std::mutex m_SnapMutex;
  std::shared_ptr<const SurfaceFrameSnapshot> m_LatestSnapshot;
  std::uint64_t m_FrameSeq = 0;

  std::thread m_Thread;
};

} // namespace giraffa::raster
