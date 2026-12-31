#include <giraffa/display/connection.hxx>
#include <giraffa/display/surface.hxx>
#include <giraffa/protocol/codec.hxx>

#include <algorithm>
#include <limits>
#include <utility>

namespace giraffa::display {

// ============================================================================
// DomPatchBuilder
// ============================================================================

DomPatchBuilder::DomPatchBuilder(Connection &conn, SurfaceId surface_id)
    : m_Connection(&conn), m_SurfaceId(surface_id), m_Builder(512) {}

DomPatchBuilder &DomPatchBuilder::set_text(std::string_view target_id,
                                           std::string_view text) {
  const auto tid = m_Builder.CreateString(target_id.data(), target_id.size());
  const auto txt = m_Builder.CreateString(text.data(), text.size());
  const auto op = protocol::CreatePatchSetText(m_Builder, tid, txt);
  m_Ops.push_back(protocol::CreateDomPatch(
      m_Builder, protocol::DomPatchOp::PatchSetText, op.Union()));
  return *this;
}

DomPatchBuilder &DomPatchBuilder::set_attr(std::string_view target_id,
                                           std::string_view name,
                                           std::string_view value) {
  const auto tid = m_Builder.CreateString(target_id.data(), target_id.size());
  const auto nm = m_Builder.CreateString(name.data(), name.size());
  const auto val = m_Builder.CreateString(value.data(), value.size());
  const auto op = protocol::CreatePatchSetAttr(m_Builder, tid, nm, val);
  m_Ops.push_back(protocol::CreateDomPatch(
      m_Builder, protocol::DomPatchOp::PatchSetAttr, op.Union()));
  return *this;
}

DomPatchBuilder &DomPatchBuilder::remove_attr(std::string_view target_id,
                                              std::string_view name) {
  const auto tid = m_Builder.CreateString(target_id.data(), target_id.size());
  const auto nm = m_Builder.CreateString(name.data(), name.size());
  const auto op = protocol::CreatePatchRemoveAttr(m_Builder, tid, nm);
  m_Ops.push_back(protocol::CreateDomPatch(
      m_Builder, protocol::DomPatchOp::PatchRemoveAttr, op.Union()));
  return *this;
}

DomPatchBuilder &DomPatchBuilder::toggle_class(std::string_view target_id,
                                               std::string_view class_name,
                                               bool enabled) {
  const auto tid = m_Builder.CreateString(target_id.data(), target_id.size());
  const auto cls = m_Builder.CreateString(class_name.data(), class_name.size());
  const auto op =
      protocol::CreatePatchToggleClass(m_Builder, tid, cls, enabled);
  m_Ops.push_back(protocol::CreateDomPatch(
      m_Builder, protocol::DomPatchOp::PatchToggleClass, op.Union()));
  return *this;
}

DomPatchBuilder &DomPatchBuilder::set_inline_style(std::string_view target_id,
                                                   std::string_view property,
                                                   std::string_view value) {
  const auto tid = m_Builder.CreateString(target_id.data(), target_id.size());
  const auto prop = m_Builder.CreateString(property.data(), property.size());
  const auto val = m_Builder.CreateString(value.data(), value.size());
  const auto op =
      protocol::CreatePatchSetInlineStyle(m_Builder, tid, prop, val);
  m_Ops.push_back(protocol::CreateDomPatch(
      m_Builder, protocol::DomPatchOp::PatchSetInlineStyle, op.Union()));
  return *this;
}

DomPatchBuilder &DomPatchBuilder::set_inner_html(std::string_view target_id,
                                                 std::string_view html) {
  const auto tid = m_Builder.CreateString(target_id.data(), target_id.size());
  const auto h = m_Builder.CreateString(html.data(), html.size());
  const auto op = protocol::CreatePatchSetInnerHtml(m_Builder, tid, h);
  m_Ops.push_back(protocol::CreateDomPatch(
      m_Builder, protocol::DomPatchOp::PatchSetInnerHtml, op.Union()));
  return *this;
}

DomPatchBuilder &DomPatchBuilder::insert_html(std::string_view target_id,
                                              protocol::InsertPosition pos,
                                              std::string_view html) {
  const auto tid = m_Builder.CreateString(target_id.data(), target_id.size());
  const auto h = m_Builder.CreateString(html.data(), html.size());
  const auto op = protocol::CreatePatchInsertHtml(m_Builder, tid, pos, h);
  m_Ops.push_back(protocol::CreateDomPatch(
      m_Builder, protocol::DomPatchOp::PatchInsertHtml, op.Union()));
  return *this;
}

DomPatchBuilder &DomPatchBuilder::remove_node(std::string_view target_id) {
  const auto tid = m_Builder.CreateString(target_id.data(), target_id.size());
  const auto op = protocol::CreatePatchRemoveNode(m_Builder, tid);
  m_Ops.push_back(protocol::CreateDomPatch(
      m_Builder, protocol::DomPatchOp::PatchRemoveNode, op.Union()));
  return *this;
}

DomPatchBuilder &DomPatchBuilder::append_css(std::string_view css) {
  const auto c = m_Builder.CreateString(css.data(), css.size());
  const auto op = protocol::CreatePatchAppendCss(m_Builder, c);
  m_Ops.push_back(protocol::CreateDomPatch(
      m_Builder, protocol::DomPatchOp::PatchAppendCss, op.Union()));
  return *this;
}

ipc::TransportStatus DomPatchBuilder::send() {
  if (m_Connection == nullptr || m_SurfaceId == 0) {
    return ipc::TransportStatus::Error;
  }
  if (m_Ops.empty()) {
    return ipc::TransportStatus::Ok;
  }

  const auto ops_vec = m_Builder.CreateVector(m_Ops);
  const auto req = protocol::CreateApplyDomPatch(m_Builder, m_SurfaceId, ops_vec);
  const auto st = m_Connection->send_client_envelope(
      m_Builder, protocol::ClientMessage::ApplyDomPatch, req.Union());
  m_Ops.clear();
  m_Builder.Clear();
  return st;
}

// ============================================================================
// Surface
// ============================================================================

Surface::Surface(Connection &conn, SurfaceId id,
                 protocol::SurfaceMode mode) noexcept
    : m_Connection(&conn), m_Id(id), m_Mode(mode) {}

Surface::~Surface() { destroy(); }

Surface::Surface(Surface &&other) noexcept
    : m_Connection(std::exchange(other.m_Connection, nullptr)),
      m_Id(std::exchange(other.m_Id, 0)), m_Mode(other.m_Mode) {}

Surface &Surface::operator=(Surface &&other) noexcept {
  if (this != &other) {
    destroy();
    m_Connection = std::exchange(other.m_Connection, nullptr);
    m_Id = std::exchange(other.m_Id, 0);
    m_Mode = other.m_Mode;
  }
  return *this;
}

ipc::TransportStatus Surface::set_mode(protocol::SurfaceMode mode) {
  if (!valid()) {
    return ipc::TransportStatus::Error;
  }
  flatbuffers::FlatBufferBuilder builder(64);
  const auto req = protocol::CreateSetSurfaceMode(builder, m_Id, mode);
  const auto st = m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::SetSurfaceMode, req.Union());
  if (st == ipc::TransportStatus::Ok) {
    m_Mode = mode;
  }
  return st;
}

ipc::TransportStatus
Surface::set_decoration_mode(protocol::DecorationMode mode) {
  if (!valid()) {
    return ipc::TransportStatus::Error;
  }
  flatbuffers::FlatBufferBuilder builder(64);
  const auto req = protocol::CreateSetDecorationMode(builder, m_Id, mode);
  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::SetDecorationMode, req.Union());
}

ipc::TransportStatus Surface::request_attention(bool active) {
  if (!valid()) {
    return ipc::TransportStatus::Error;
  }
  flatbuffers::FlatBufferBuilder builder(64);
  const auto req = protocol::CreateRequestAttention(builder, m_Id, active);
  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::RequestAttention, req.Union());
}

ipc::TransportStatus Surface::set_locale(const i18n::LocaleId &locale) {
  if (!valid()) {
    return ipc::TransportStatus::Error;
  }
  flatbuffers::FlatBufferBuilder builder(128);
  const auto lang = builder.CreateString(locale.language);
  const auto reg = locale.region.empty()
                       ? flatbuffers::Offset<flatbuffers::String>{}
                       : builder.CreateString(locale.region);
  std::vector<flatbuffers::Offset<flatbuffers::String>> fbs;
  fbs.reserve(locale.fallbacks.size());
  for (const auto &fb : locale.fallbacks) {
    fbs.push_back(builder.CreateString(fb));
  }
  const auto fb_vec =
      fbs.empty()
          ? flatbuffers::Offset<
                flatbuffers::Vector<flatbuffers::Offset<flatbuffers::String>>>{}
          : builder.CreateVector(fbs);
  const auto loc = protocol::CreateLocaleInfo(builder, lang, reg,
                                              locale.direction, fb_vec);
  const auto req = protocol::CreateSetSurfaceLocale(builder, m_Id, loc);
  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::SetSurfaceLocale, req.Union());
}

ipc::TransportStatus
Surface::set_titlebar_widgets(std::span<const objects::LiveWidget> widgets) {
  if (!valid()) {
    return ipc::TransportStatus::Error;
  }

  flatbuffers::FlatBufferBuilder builder(512);
  std::vector<flatbuffers::Offset<protocol::LiveWidgetDesc>> desc_offsets;
  desc_offsets.reserve(widgets.size());

  for (const auto &w : widgets) {
    const auto wid = builder.CreateString(w.widget_id);
    const auto lbl = w.label.empty()
                         ? flatbuffers::Offset<flatbuffers::String>{}
                         : builder.CreateString(w.label);
    const auto i18n_k = w.i18n_key.empty()
                            ? flatbuffers::Offset<flatbuffers::String>{}
                            : builder.CreateString(w.i18n_key);
    const auto tip = w.tooltip.empty()
                         ? flatbuffers::Offset<flatbuffers::String>{}
                         : builder.CreateString(w.tooltip);
    const auto tip_k = w.tooltip_i18n_key.empty()
                           ? flatbuffers::Offset<flatbuffers::String>{}
                           : builder.CreateString(w.tooltip_i18n_key);
    const auto icon = w.icon_uri.empty()
                          ? flatbuffers::Offset<flatbuffers::String>{}
                          : builder.CreateString(w.icon_uri);
    const auto badge = w.badge_text.empty()
                           ? flatbuffers::Offset<flatbuffers::String>{}
                           : builder.CreateString(w.badge_text);

    flatbuffers::Offset<protocol::PresentationRef> pres_off{};
    if (w.presentation.has_value()) {
      const auto &p = *w.presentation;
      const auto p_type = builder.CreateString(p.object_type);
      const auto p_uri = builder.CreateString(p.object_uri);
      const auto p_lbl = p.label.empty()
                             ? flatbuffers::Offset<flatbuffers::String>{}
                             : builder.CreateString(p.label);
      const auto p_prev = p.preview_uri.empty()
                              ? flatbuffers::Offset<flatbuffers::String>{}
                              : builder.CreateString(p.preview_uri);
      std::vector<flatbuffers::Offset<flatbuffers::String>> offered;
      for (const auto &t : p.offered_types) {
        offered.push_back(builder.CreateString(t));
      }
      const auto offered_vec =
          offered.empty()
              ? flatbuffers::Offset<flatbuffers::Vector<
                    flatbuffers::Offset<flatbuffers::String>>>{}
              : builder.CreateVector(offered);
      std::vector<flatbuffers::Offset<protocol::KeyValue>> meta;
      for (const auto &[k, v] : p.metadata) {
        meta.push_back(protocol::CreateKeyValue(builder, builder.CreateString(k),
                                                builder.CreateString(v)));
      }
      const auto meta_vec =
          meta.empty()
              ? flatbuffers::Offset<flatbuffers::Vector<
                    flatbuffers::Offset<protocol::KeyValue>>>{}
              : builder.CreateVector(meta);
      pres_off = protocol::CreatePresentationRef(
          builder, p_type, p_uri, p_lbl, p_prev, offered_vec, meta_vec, -1);
    }

    std::vector<flatbuffers::Offset<flatbuffers::String>> drops;
    for (const auto &dt : w.accepted_drop_types) {
      drops.push_back(builder.CreateString(dt));
    }
    const auto drops_vec =
        drops.empty()
            ? flatbuffers::Offset<flatbuffers::Vector<
                  flatbuffers::Offset<flatbuffers::String>>>{}
            : builder.CreateVector(drops);

    desc_offsets.push_back(protocol::CreateLiveWidgetDesc(
        builder, wid, static_cast<protocol::WidgetSlot>(w.slot), lbl, i18n_k,
        tip, tip_k, icon, badge, w.enabled, w.toggled, pres_off, drops_vec));
  }

  const auto vec = builder.CreateVector(desc_offsets);
  const auto req = protocol::CreateSetTitlebarWidgets(builder, m_Id, vec);
  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::SetTitlebarWidgets, req.Union());
}

ipc::TransportStatus Surface::set_input_expectation(
    std::uint64_t expectation_id, std::span<const std::string> accepted_types,
    std::string_view prompt) {
  if (!valid()) {
    return ipc::TransportStatus::Error;
  }
  flatbuffers::FlatBufferBuilder builder(256);
  std::vector<flatbuffers::Offset<flatbuffers::String>> types;
  types.reserve(accepted_types.size());
  for (const auto &t : accepted_types) {
    types.push_back(builder.CreateString(t));
  }
  const auto types_vec =
      types.empty()
          ? flatbuffers::Offset<flatbuffers::Vector<
                flatbuffers::Offset<flatbuffers::String>>>{}
          : builder.CreateVector(types);
  const auto prompt_off =
      prompt.empty() ? flatbuffers::Offset<flatbuffers::String>{}
                     : builder.CreateString(prompt.data(), prompt.size());
  const auto req = protocol::CreateSetInputExpectation(
      builder, m_Id, expectation_id, types_vec, prompt_off);
  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::SetInputExpectation, req.Union());
}

ipc::TransportStatus Surface::register_translation_catalog(
    std::string_view language_tag,
    std::span<const std::uint8_t> catalog_bytes) {
  return register_resource_inline(language_tag,
                                  protocol::ResourceKind::TranslationCatalog,
                                  catalog_bytes);
}

ipc::TransportStatus Surface::set_title(std::string_view title) {
  if (!valid()) {
    return ipc::TransportStatus::Error;
  }
  flatbuffers::FlatBufferBuilder builder(128);
  const auto t = builder.CreateString(title.data(), title.size());
  const auto req = protocol::CreateSetSurfaceTitle(builder, m_Id, t);
  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::SetSurfaceTitle, req.Union());
}

ipc::TransportStatus Surface::set_geometry(protocol::Rect rect) {
  if (!valid()) {
    return ipc::TransportStatus::Error;
  }
  flatbuffers::FlatBufferBuilder builder(64);
  const auto req = protocol::CreateSetSurfaceGeometry(builder, m_Id, &rect);
  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::SetSurfaceGeometry, req.Union());
}

ipc::TransportStatus Surface::ack_configure(std::uint64_t serial) {
  if (!valid()) {
    return ipc::TransportStatus::Error;
  }
  flatbuffers::FlatBufferBuilder builder(64);
  const auto req = protocol::CreateAckConfigure(builder, m_Id, serial);
  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::AckConfigure, req.Union());
}

ipc::TransportStatus Surface::commit(std::uint64_t frame_token) {
  if (!valid()) {
    return ipc::TransportStatus::Error;
  }
  flatbuffers::FlatBufferBuilder builder(64);
  const auto req = protocol::CreateCommitSurface(builder, m_Id, frame_token);
  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::CommitSurface, req.Union());
}

void Surface::destroy() noexcept {
  if (valid() && m_Connection->is_open()) {
    flatbuffers::FlatBufferBuilder builder(64);
    const auto req = protocol::CreateDestroySurface(builder, m_Id);
    (void)m_Connection->send_client_envelope(
        builder, protocol::ClientMessage::DestroySurface, req.Union());
  }
  m_Connection = nullptr;
  m_Id = 0;
}

std::optional<PixelBuffer>
Surface::allocate_pixel_buffer(std::uint32_t width, std::uint32_t height,
                               protocol::PixelFormat format) {
  if (!valid() || width == 0 || height == 0) {
    return std::nullopt;
  }
  const std::uint32_t bpp = bytes_per_pixel(format);
  if (bpp == 0 || width > std::numeric_limits<std::uint32_t>::max() / bpp) {
    return std::nullopt;
  }
  const std::uint32_t stride = width * bpp;
  if (stride > std::numeric_limits<std::size_t>::max() / height) {
    return std::nullopt;
  }
  const std::size_t total_bytes =
      static_cast<std::size_t>(stride) * static_cast<std::size_t>(height);

  auto alloc = m_Connection->shm_allocator();
  if (!alloc) {
    return std::nullopt;
  }
  auto region = alloc->allocate_parts(total_bytes, protocol::kMaxHandlesPerPacket, "giraffa-surface-buf");
  if (!region.valid()) {
    return std::nullopt;
  }

  PixelBuffer buf;
  buf.id = m_Connection->next_buffer_id();
  buf.width = width;
  buf.height = height;
  buf.stride = stride;
  buf.format = format;
  buf.memory = std::move(region);
  return buf;
}

ipc::TransportStatus
Surface::attach_buffer(const PixelBuffer &buffer,
                       std::span<const protocol::Rect> damage) {
  if (!valid() || !buffer.valid()) {
    return ipc::TransportStatus::Error;
  }
  return attach_shm_buffer(buffer.id, buffer.width, buffer.height,
                           buffer.stride, buffer.format,
                           buffer.memory.duplicate_handles(), 0, damage);
}

ipc::TransportStatus Surface::attach_shm_buffer(
    BufferId buffer_id, std::uint32_t width, std::uint32_t height,
    std::uint32_t stride, protocol::PixelFormat format, ipc::OsHandle handle,
    std::uint64_t offset, std::span<const protocol::Rect> damage) {
  std::vector<ipc::OsHandle> handles;
  handles.push_back(std::move(handle));
  return attach_shm_buffer(buffer_id, width, height, stride, format, std::move(handles), offset, damage);
}

ipc::TransportStatus Surface::attach_shm_buffer(
    BufferId buffer_id, std::uint32_t width, std::uint32_t height,
    std::uint32_t stride, protocol::PixelFormat format,
    std::vector<ipc::OsHandle> handles, std::uint64_t offset,
    std::span<const protocol::Rect> damage) {
  if (!valid() || handles.empty() || handles.size() > protocol::kMaxHandlesPerPacket ||
      !std::all_of(handles.begin(), handles.end(), [](const auto &h) { return h.valid(); })) {
    return ipc::TransportStatus::Error;
  }

  flatbuffers::FlatBufferBuilder builder(256);
  const auto desc = protocol::CreatePixelBufferDesc(
      builder, buffer_id, protocol::BufferKind::Shm, width, height, stride,
      offset, format, /*handle_index=*/0, /*modifier=*/0,
      /*inline_data=*/0, static_cast<std::uint32_t>(handles.size()));
  const auto damage_vec =
      damage.empty()
          ? flatbuffers::Offset<flatbuffers::Vector<const protocol::Rect *>>{}
          : builder.CreateVectorOfStructs(damage.data(), damage.size());
  const auto req = protocol::CreateAttachBuffer(builder, m_Id, desc, damage_vec);

  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::AttachBuffer, req.Union(),
      std::move(handles));
}

ipc::TransportStatus Surface::attach_inline_buffer(
    BufferId buffer_id, std::uint32_t width, std::uint32_t height,
    std::uint32_t stride, protocol::PixelFormat format,
    std::span<const std::uint8_t> pixels,
    std::span<const protocol::Rect> damage) {
  if (!valid()) {
    return ipc::TransportStatus::Error;
  }

  flatbuffers::FlatBufferBuilder builder(256 + pixels.size());
  const auto data_vec = builder.CreateVector(pixels.data(), pixels.size());
  const auto desc = protocol::CreatePixelBufferDesc(
      builder, buffer_id, protocol::BufferKind::Inline, width, height, stride,
      /*offset=*/0, format, /*handle_index=*/-1, /*modifier=*/0, data_vec);
  const auto damage_vec =
      damage.empty()
          ? flatbuffers::Offset<flatbuffers::Vector<const protocol::Rect *>>{}
          : builder.CreateVectorOfStructs(damage.data(), damage.size());
  const auto req = protocol::CreateAttachBuffer(builder, m_Id, desc, damage_vec);

  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::AttachBuffer, req.Union());
}

ipc::TransportStatus
Surface::load_document(std::string_view html, std::string_view css,
                       std::string_view base_uri,
                       std::optional<protocol::Size> viewport,
                       std::string_view view_key) {
  if (!valid()) {
    return ipc::TransportStatus::Error;
  }

  flatbuffers::FlatBufferBuilder builder(256 + html.size() + css.size());
  const auto html_off = builder.CreateString(html.data(), html.size());
  const auto css_off = css.empty()
                           ? flatbuffers::Offset<flatbuffers::String>{}
                           : builder.CreateString(css.data(), css.size());
  const auto base_off = base_uri.empty()
                            ? flatbuffers::Offset<flatbuffers::String>{}
                            : builder.CreateString(base_uri.data(),
                                                   base_uri.size());
  const auto key_off = view_key.empty()
                           ? flatbuffers::Offset<flatbuffers::String>{}
                           : builder.CreateString(view_key.data(), view_key.size());
  const protocol::Size *vp_ptr = viewport ? &(*viewport) : nullptr;
  const auto req = protocol::CreateLoadDocument(builder, m_Id, html_off, css_off,
                                                base_off, vp_ptr, key_off);

  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::LoadDocument, req.Union());
}

ipc::TransportStatus Surface::register_resource_inline(
    std::string_view uri, protocol::ResourceKind kind,
    std::span<const std::uint8_t> data) {
  if (!valid()) {
    return ipc::TransportStatus::Error;
  }

  flatbuffers::FlatBufferBuilder builder(128 + uri.size() + data.size());
  const auto uri_off = builder.CreateString(uri.data(), uri.size());
  const auto data_vec = builder.CreateVector(data.data(), data.size());
  const auto req = protocol::CreateRegisterResource(
      builder, m_Id, uri_off, kind, data_vec, /*shm_handle_index=*/-1, 0, 0);

  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::RegisterResource, req.Union());
}

ipc::TransportStatus Surface::register_resource_shm(std::string_view uri,
                                                    protocol::ResourceKind kind,
                                                    ipc::OsHandle handle,
                                                    std::uint64_t size,
                                                    std::uint64_t offset) {
  if (!valid() || !handle.valid()) {
    return ipc::TransportStatus::Error;
  }

  flatbuffers::FlatBufferBuilder builder(128 + uri.size());
  const auto uri_off = builder.CreateString(uri.data(), uri.size());
  const auto req = protocol::CreateRegisterResource(
      builder, m_Id, uri_off, kind, /*inline_data=*/0, /*shm_handle_index=*/0,
      offset, size);

  std::vector<ipc::OsHandle> handles;
  handles.push_back(std::move(handle));
  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::RegisterResource, req.Union(),
      std::move(handles));
}

ipc::TransportStatus Surface::unregister_resource(std::string_view uri) {
  if (!valid()) {
    return ipc::TransportStatus::Error;
  }

  flatbuffers::FlatBufferBuilder builder(128 + uri.size());
  const auto uri_off = builder.CreateString(uri.data(), uri.size());
  const auto req = protocol::CreateUnregisterResource(builder, m_Id, uri_off);

  return m_Connection->send_client_envelope(
      builder, protocol::ClientMessage::UnregisterResource, req.Union());
}

DomPatchBuilder Surface::begin_patch() {
  return DomPatchBuilder(*m_Connection, m_Id);
}

} // namespace giraffa::display
