#include <giraffa/raster/raster_worker.hxx>

#include <utility>

namespace giraffa::raster {

RasterWorker::RasterWorker() = default;

RasterWorker::~RasterWorker() { stop(); }

void RasterWorker::start() {
  std::lock_guard lock(m_QueueMutex);
  if (m_Running) {
    return;
  }
  m_StopRequested = false;
  m_Running = true;
  m_Thread = std::thread(&RasterWorker::thread_main, this);
}

void RasterWorker::stop() {
  {
    std::lock_guard lock(m_QueueMutex);
    if (!m_Running) {
      return;
    }
    m_StopRequested = true;
  }
  m_QueueCv.notify_all();
  if (m_Thread.joinable()) {
    m_Thread.join();
  }
  std::lock_guard lock(m_QueueMutex);
  m_Running = false;
  m_Tasks.clear();
}

void RasterWorker::post_register_font_file(std::string family, int weight,
                                           bool italic, std::string path) {
  {
    std::lock_guard lock(m_QueueMutex);
    m_Tasks.emplace_back([family = std::move(family), weight, italic,
                          path = std::move(path)](FontEngine &fonts,
                                                  DocumentSurface &) {
      if (fonts.register_font_file(family, weight, italic, path)) {
        fonts.set_default_family(family);
      }
    });
  }
  m_QueueCv.notify_one();
}

void RasterWorker::post_set_viewport(std::uint32_t width, std::uint32_t height,
                                     float scale_factor) {
  {
    std::lock_guard lock(m_QueueMutex);
    m_Tasks.emplace_back([width, height, scale_factor](FontEngine &,
                                                       DocumentSurface &doc) {
      doc.set_viewport(width, height, scale_factor);
    });
  }
  m_QueueCv.notify_one();
}

void RasterWorker::post_set_locale(i18n::LocaleId locale) {
  {
    std::lock_guard lock(m_QueueMutex);
    m_Tasks.emplace_back(
        [locale = std::move(locale)](FontEngine &, DocumentSurface &doc) {
          doc.set_locale(locale);
        });
  }
  m_QueueCv.notify_one();
}

void RasterWorker::post_register_resource(std::string uri,
                                          protocol::ResourceKind kind,
                                          std::vector<std::uint8_t> data) {
  {
    std::lock_guard lock(m_QueueMutex);
    m_Tasks.emplace_back([uri = std::move(uri), kind, data = std::move(data)](
                             FontEngine &, DocumentSurface &doc) {
      doc.register_resource(uri, kind, data);
    });
  }
  m_QueueCv.notify_one();
}

void RasterWorker::post_load_document(std::string html, std::string css,
                                      std::string base_uri) {
  {
    std::lock_guard lock(m_QueueMutex);
    m_Tasks.emplace_back([html = std::move(html), css = std::move(css),
                          base_uri = std::move(base_uri)](
                             FontEngine &, DocumentSurface &doc) {
      doc.load_document(html, css, base_uri);
    });
  }
  m_QueueCv.notify_one();
}

void RasterWorker::post_update_presentation_state(std::string object_uri,
                                                  bool stale,
                                                  std::string new_label) {
  {
    std::lock_guard lock(m_QueueMutex);
    m_Tasks.emplace_back([object_uri = std::move(object_uri), stale,
                          new_label = std::move(new_label)](
                             FontEngine &, DocumentSurface &doc) {
      doc.update_presentation_state(object_uri, stale, new_label);
    });
  }
  m_QueueCv.notify_one();
}

void RasterWorker::post_pointer_move(float x, float y,
                                     std::uint32_t modifiers) {
  {
    std::lock_guard lock(m_QueueMutex);
    m_Tasks.emplace_back([x, y, modifiers](FontEngine &, DocumentSurface &doc) {
      (void)doc.on_pointer_move(x, y, modifiers);
    });
  }
  m_QueueCv.notify_one();
}

void RasterWorker::post_pointer_button(std::uint32_t button, bool pressed,
                                       float x, float y,
                                       std::uint32_t modifiers) {
  {
    std::lock_guard lock(m_QueueMutex);
    m_Tasks.emplace_back(
        [button, pressed, x, y, modifiers](FontEngine &, DocumentSurface &doc) {
          (void)doc.on_pointer_button(button, pressed, x, y, modifiers);
        });
  }
  m_QueueCv.notify_one();
}

void RasterWorker::post_scroll(float dx, float dy, float x, float y) {
  {
    std::lock_guard lock(m_QueueMutex);
    m_Tasks.emplace_back([dx, dy, x, y](FontEngine &, DocumentSurface &doc) {
      (void)doc.on_scroll(dx, dy, x, y);
    });
  }
  m_QueueCv.notify_one();
}

void RasterWorker::wait_idle() {
  std::unique_lock lock(m_QueueMutex);
  m_IdleCv.wait(lock,
                [this]() { return !m_Running || (m_Tasks.empty() && !m_Busy); });
}

std::shared_ptr<const SurfaceFrameSnapshot>
RasterWorker::latest_snapshot() const {
  std::lock_guard lock(m_SnapMutex);
  return m_LatestSnapshot;
}

void RasterWorker::publish_snapshot_locked(DocumentSurface &doc) {
  if (!doc.has_document()) {
    return;
  }
  auto snap = std::make_shared<SurfaceFrameSnapshot>();
  snap->frame_id = ++m_FrameSeq;
  snap->display_list = std::make_shared<DisplayList>(doc.ensure_display_list());
  snap->presentations = doc.ensure_presentation_snapshot();

  std::lock_guard slock(m_SnapMutex);
  m_LatestSnapshot = std::move(snap);
}

void RasterWorker::thread_main() {
  FontEngine fonts;
  DocumentSurface doc(fonts);

  while (true) {
    std::function<void(FontEngine &, DocumentSurface &)> task;
    {
      std::unique_lock lock(m_QueueMutex);
      m_QueueCv.wait(lock,
                     [this]() { return m_StopRequested || !m_Tasks.empty(); });
      if (m_StopRequested && m_Tasks.empty()) {
        break;
      }
      task = std::move(m_Tasks.front());
      m_Tasks.pop_front();
      m_Busy = true;
    }

    task(fonts, doc);

    // Drain any immediately queued tasks before re-publishing snapshot
    // (coalesces viewport + catalog + load_document into one clean render).
    bool more_pending = false;
    {
      std::lock_guard lock(m_QueueMutex);
      more_pending = !m_Tasks.empty();
    }
    if (!more_pending && doc.has_document() && doc.is_dirty()) {
      publish_snapshot_locked(doc);
    }

    {
      std::lock_guard lock(m_QueueMutex);
      m_Busy = false;
      if (m_Tasks.empty()) {
        m_IdleCv.notify_all();
      }
    }
  }
}

} // namespace giraffa::raster
