#include <giraffa/display/connection.hxx>
#include <giraffa/protocol/codec.hxx>

#include <cstring>
#include <utility>

namespace giraffa::display {

namespace {

constexpr std::size_t kStateShmThreshold = 32 * 1024;
constexpr std::size_t kMaxStateShmBytes = 16 * 1024 * 1024;

i18n::LocaleId decode_locale(const protocol::LocaleInfo *loc) {
  i18n::LocaleId out;
  if (loc == nullptr) {
    return out;
  }
  if (loc->language() != nullptr) {
    out.language = loc->language()->str();
  }
  if (loc->region() != nullptr) {
    out.region = loc->region()->str();
  } else {
    out.region.clear();
  }
  out.direction = loc->direction();
  if (loc->fallback_languages() != nullptr) {
    for (const auto *fb : *loc->fallback_languages()) {
      if (fb != nullptr) {
        out.fallbacks.push_back(fb->str());
      }
    }
  }
  return out;
}

objects::LivePresentation
decode_presentation(const protocol::PresentationRef *ref) {
  objects::LivePresentation out;
  if (ref == nullptr) {
    return out;
  }
  if (ref->object_type()) {
    out.object_type = ref->object_type()->str();
  }
  if (ref->object_uri()) {
    out.object_uri = ref->object_uri()->str();
  }
  if (ref->label()) {
    out.label = ref->label()->str();
  }
  if (ref->preview_uri()) {
    out.preview_uri = ref->preview_uri()->str();
  }
  if (ref->offered_types()) {
    for (const auto *t : *ref->offered_types()) {
      if (t != nullptr) {
        out.offered_types.push_back(t->str());
      }
    }
  }
  if (ref->metadata()) {
    for (const auto *kv : *ref->metadata()) {
      if (kv && kv->key()) {
        out.metadata.emplace_back(kv->key()->str(),
                                  kv->value() ? kv->value()->str() : "");
      }
    }
  }
  return out;
}

ipc::OsHandle take_handle(std::vector<ipc::OsHandle> &handles,
                          std::int32_t index) {
  if (index >= 0 && static_cast<std::size_t>(index) < handles.size()) {
    return std::move(handles[static_cast<std::size_t>(index)]);
  }
  return {};
}

} // namespace

Connection::Connection(
    std::unique_ptr<ipc::ITransportChannel> channel,
    std::shared_ptr<ipc::ISharedMemoryAllocator> shm_allocator)
    : m_Channel(std::move(channel)),
      m_ShmAllocator(shm_allocator ? std::move(shm_allocator)
                                   : ipc::create_in_memory_shm_allocator()) {}

Connection::~Connection() { close(); }

bool Connection::is_open() const noexcept {
  return m_Channel && m_Channel->is_open();
}

void Connection::close() noexcept {
  if (m_Channel) {
    m_Channel->close();
  }
}

void Connection::set_callbacks(EventCallbacks callbacks) {
  m_Callbacks = std::move(callbacks);
}

ipc::TransportStatus Connection::send_client_envelope(
    flatbuffers::FlatBufferBuilder &builder,
    protocol::ClientMessage payload_type,
    flatbuffers::Offset<void> payload_offset,
    std::vector<ipc::OsHandle> handles) {
  if (!is_open()) {
    return ipc::TransportStatus::Closed;
  }

  const auto seq = m_NextSeq.fetch_add(1, std::memory_order_relaxed);
  const auto env = protocol::CreateClientEnvelope(builder, seq, payload_type,
                                                  payload_offset);
  builder.Finish(env);

  ipc::Packet pkt;
  pkt.payload = protocol::extract_bytes(builder);
  pkt.handles = std::move(handles);
  return m_Channel->send(std::move(pkt));
}

std::optional<WelcomeInfo>
Connection::handshake(std::string_view client_name,
                      std::uint32_t requested_capabilities,
                      std::int32_t timeout_ms) {
  flatbuffers::FlatBufferBuilder builder(256);
  const auto name_off =
      builder.CreateString(client_name.data(), client_name.size());
  const auto hello_off = protocol::CreateHello(
      builder, protocol::kProtocolVersion, name_off, requested_capabilities);

  if (send_client_envelope(builder, protocol::ClientMessage::Hello,
                           hello_off.Union()) != ipc::TransportStatus::Ok) {
    return std::nullopt;
  }

  ipc::Packet pkt;
  if (m_Channel->recv(pkt, timeout_ms) != ipc::TransportStatus::Ok) {
    return std::nullopt;
  }

  const auto *env = protocol::decode_server_envelope(pkt.payload);
  if (env == nullptr || env->payload_type() != protocol::ServerMessage::Welcome) {
    return std::nullopt;
  }

  const auto *welcome = env->payload_as_Welcome();
  if (welcome == nullptr) {
    return std::nullopt;
  }

  WelcomeInfo info;
  info.protocol_version = welcome->protocol_version();
  if (welcome->server_name() != nullptr) {
    info.server_name = welcome->server_name()->str();
  }
  info.capabilities = welcome->capabilities();
  info.locale = decode_locale(welcome->locale());
  info.surface_id_base = welcome->surface_id_base();
  adopt_surface_id_base(info.surface_id_base);

  if (m_Callbacks.on_welcome) {
    m_Callbacks.on_welcome(info);
  }
  return info;
}

std::optional<Surface>
Connection::create_surface(const SurfaceCreateDesc &desc) {
  if (!is_open()) {
    return std::nullopt;
  }

  const SurfaceId id = m_NextSurfaceId.fetch_add(1, std::memory_order_relaxed);

  flatbuffers::FlatBufferBuilder builder(256);
  const auto title_off =
      desc.title.empty() ? flatbuffers::Offset<flatbuffers::String>{}
                         : builder.CreateString(desc.title);
  const auto app_id_off =
      desc.app_id.empty() ? flatbuffers::Offset<flatbuffers::String>{}
                          : builder.CreateString(desc.app_id);
  const protocol::Size size(desc.width, desc.height);
  const auto req = protocol::CreateCreateSurface(
      builder, id, desc.mode, desc.role, &size, desc.parent_surface_id,
      title_off, desc.decoration, app_id_off, desc.state_persistence,
      desc.want_raw_input, desc.want_app_status);

  if (send_client_envelope(builder, protocol::ClientMessage::CreateSurface,
                           req.Union()) != ipc::TransportStatus::Ok) {
    return std::nullopt;
  }

  return Surface(*this, id, desc.mode);
}

std::optional<Surface>
Connection::create_pixel_surface(std::uint32_t width, std::uint32_t height,
                                 std::string_view title,
                                 protocol::SurfaceRole role) {
  SurfaceCreateDesc desc;
  desc.mode = protocol::SurfaceMode::Pixel;
  desc.role = role;
  desc.width = width;
  desc.height = height;
  desc.title = std::string(title);
  return create_surface(desc);
}

std::optional<Surface>
Connection::create_document_surface(std::uint32_t width, std::uint32_t height,
                                    std::string_view title,
                                    protocol::SurfaceRole role) {
  SurfaceCreateDesc desc;
  desc.mode = protocol::SurfaceMode::Document;
  desc.role = role;
  desc.width = width;
  desc.height = height;
  desc.title = std::string(title);
  return create_surface(desc);
}

ipc::TransportStatus Connection::ping(std::uint64_t timestamp_ns) {
  flatbuffers::FlatBufferBuilder builder(64);
  const auto req = protocol::CreatePing(builder, timestamp_ns);
  return send_client_envelope(builder, protocol::ClientMessage::Ping,
                              req.Union());
}

ipc::TransportStatus Connection::register_object_actions(
    const std::vector<objects::ObjectAction> &actions) {
  flatbuffers::FlatBufferBuilder builder(256 + actions.size() * 96);
  std::vector<flatbuffers::Offset<protocol::ObjectActionDesc>> offs;
  offs.reserve(actions.size());
  for (const auto &a : actions) {
    const auto id_off = builder.CreateString(a.action_id);
    const auto lbl_off = builder.CreateString(a.label);
    const auto i18n_off = a.i18n_key.empty()
                              ? flatbuffers::Offset<flatbuffers::String>{}
                              : builder.CreateString(a.i18n_key);
    const auto icon_off = a.icon_uri.empty()
                              ? flatbuffers::Offset<flatbuffers::String>{}
                              : builder.CreateString(a.icon_uri);
    std::vector<flatbuffers::Offset<flatbuffers::String>> type_offs;
    type_offs.reserve(a.accepted_types.size());
    for (const auto &t : a.accepted_types) {
      type_offs.push_back(builder.CreateString(t));
    }
    const auto types_vec = builder.CreateVector(type_offs);
    offs.push_back(protocol::CreateObjectActionDesc(
        builder, id_off, lbl_off, i18n_off, icon_off, types_vec, a.destructive));
  }
  const auto vec = builder.CreateVector(offs);
  const auto req = protocol::CreateRegisterObjectActions(builder, vec);
  return send_client_envelope(
      builder, protocol::ClientMessage::RegisterObjectActions, req.Union());
}

ipc::TransportStatus
Connection::update_presentation_state(std::string_view object_uri, bool stale,
                                      std::string_view new_label) {
  flatbuffers::FlatBufferBuilder builder(128 + object_uri.size() +
                                         new_label.size());
  const auto uri_off =
      builder.CreateString(object_uri.data(), object_uri.size());
  const auto lbl_off =
      new_label.empty()
          ? flatbuffers::Offset<flatbuffers::String>{}
          : builder.CreateString(new_label.data(), new_label.size());
  const auto req =
      protocol::CreateUpdatePresentationState(builder, uri_off, stale, lbl_off);
  return send_client_envelope(
      builder, protocol::ClientMessage::UpdatePresentationState, req.Union());
}

ipc::TransportStatus Connection::accept_transfer(
    TransferId transfer_id, bool accepted, std::string_view negotiated_type,
    std::string_view target_uri, ipc::OsHandle target_handle) {
  flatbuffers::FlatBufferBuilder builder(128 + negotiated_type.size() +
                                         target_uri.size());
  const auto type_off =
      negotiated_type.empty()
          ? flatbuffers::Offset<flatbuffers::String>{}
          : builder.CreateString(negotiated_type.data(), negotiated_type.size());
  const auto uri_off =
      target_uri.empty()
          ? flatbuffers::Offset<flatbuffers::String>{}
          : builder.CreateString(target_uri.data(), target_uri.size());

  std::vector<ipc::OsHandle> handles;
  std::int32_t handle_idx = -1;
  if (target_handle.valid()) {
    handle_idx = 0;
    handles.push_back(std::move(target_handle));
  }

  const auto req = protocol::CreateAcceptTransfer(
      builder, transfer_id, accepted, type_off, uri_off, handle_idx);
  return send_client_envelope(builder, protocol::ClientMessage::AcceptTransfer,
                              req.Union(), std::move(handles));
}

ipc::TransportStatus
Connection::complete_transfer(TransferId transfer_id,
                              protocol::TransferStatus status,
                              std::string_view message) {
  flatbuffers::FlatBufferBuilder builder(128 + message.size());
  const auto msg_off =
      message.empty() ? flatbuffers::Offset<flatbuffers::String>{}
                      : builder.CreateString(message.data(), message.size());
  const auto req =
      protocol::CreateCompleteTransfer(builder, transfer_id, status, msg_off);
  return send_client_envelope(
      builder, protocol::ClientMessage::CompleteTransfer, req.Union());
}

ipc::TransportStatus
Connection::submit_state_snapshot(std::uint64_t snapshot_id,
                                  SurfaceId surface_id,
                                  const StateSnapshotReply &reply) {
  std::vector<ipc::OsHandle> handles;
  std::int32_t handle_idx = -1;
  std::uint64_t state_size = 0;
  bool use_shm = false;

  if (reply.state_bytes.size() > kStateShmThreshold &&
      reply.state_bytes.size() <= kMaxStateShmBytes && m_ShmAllocator) {
    auto region = m_ShmAllocator->allocate(reply.state_bytes.size(),
                                           "giraffa-state-snap");
    if (region.valid()) {
      auto dup = region.duplicate_handle();
      if (dup.valid()) {
        std::memcpy(region.data(), reply.state_bytes.data(),
                    reply.state_bytes.size());
        handles.push_back(std::move(dup));
        handle_idx = 0;
        state_size = static_cast<std::uint64_t>(reply.state_bytes.size());
        use_shm = true;
      }
    }
  }

  flatbuffers::FlatBufferBuilder builder(
      128 + (use_shm ? 0 : reply.state_bytes.size()) +
      reply.schema_version.size() + reply.restore_command.size());
  const auto schema_off =
      reply.schema_version.empty()
          ? flatbuffers::Offset<flatbuffers::String>{}
          : builder.CreateString(reply.schema_version);
  const auto bytes_off =
      (use_shm || reply.state_bytes.empty())
          ? flatbuffers::Offset<flatbuffers::Vector<std::uint8_t>>{}
          : builder.CreateVector(reply.state_bytes);
  const auto cmd_off =
      reply.restore_command.empty()
          ? flatbuffers::Offset<flatbuffers::String>{}
          : builder.CreateString(reply.restore_command);
  const auto req = protocol::CreateSubmitStateSnapshot(
      builder, snapshot_id, surface_id, schema_off, reply.status, bytes_off,
      handle_idx, cmd_off, state_size);
  return send_client_envelope(
      builder, protocol::ClientMessage::SubmitStateSnapshot, req.Union(),
      std::move(handles));
}

ipc::TransportStatus Connection::publish_shell_item(const ShellItemDesc &item) {
  flatbuffers::FlatBufferBuilder b(128 + item.item_id.size() + item.label.size() +
                                   item.value.size() + item.icon.size());
  const auto id = b.CreateString(item.item_id);
  const auto icon = b.CreateString(item.icon);
  const auto label = b.CreateString(item.label);
  const auto value = b.CreateString(item.value);
  const auto req = protocol::CreatePublishShellItem(
      b, id,
      item.quick_settings ? protocol::ShellItemSlot::QuickSettings
                          : protocol::ShellItemSlot::Tray,
      icon, label, value, item.active, /*remove=*/false);
  return send_client_envelope(b, protocol::ClientMessage::PublishShellItem,
                              req.Union());
}

ipc::TransportStatus Connection::request_file_pick(std::uint64_t request_id,
                                                   std::string_view title,
                                                   const std::vector<std::string> &accept,
                                                   bool folder) {
  flatbuffers::FlatBufferBuilder b(128 + title.size());
  const auto t = b.CreateString(title.data(), title.size());
  std::vector<flatbuffers::Offset<flatbuffers::String>> acc;
  for (const auto &a : accept) acc.push_back(b.CreateString(a));
  const auto av = b.CreateVector(acc);
  const auto req = protocol::CreateRequestFilePick(b, request_id, t, av, folder);
  return send_client_envelope(b, protocol::ClientMessage::RequestFilePick, req.Union());
}

ipc::TransportStatus Connection::complete_file_pick(std::string_view token,
                                                    std::string_view uri) {
  flatbuffers::FlatBufferBuilder b(64 + token.size() + uri.size());
  const auto t = b.CreateString(token.data(), token.size());
  const auto u = b.CreateString(uri.data(), uri.size());
  const auto req = protocol::CreateCompleteFilePick(b, t, u);
  return send_client_envelope(b, protocol::ClientMessage::CompleteFilePick, req.Union());
}

ipc::TransportStatus Connection::remove_shell_item(std::string_view item_id) {
  flatbuffers::FlatBufferBuilder b(64 + item_id.size());
  const auto id = b.CreateString(item_id.data(), item_id.size());
  const auto req = protocol::CreatePublishShellItem(
      b, id, protocol::ShellItemSlot::Tray, 0, 0, 0, false, /*remove=*/true);
  return send_client_envelope(b, protocol::ClientMessage::PublishShellItem,
                              req.Union());
}

ipc::TransportStatus
Connection::open_object(std::string_view target_uri, std::string_view mime_type,
                        std::string_view preferred_app_id) {
  flatbuffers::FlatBufferBuilder builder(128 + target_uri.size() +
                                         mime_type.size() +
                                         preferred_app_id.size());
  const auto uri_off =
      builder.CreateString(target_uri.data(), target_uri.size());
  const auto mime_off =
      mime_type.empty()
          ? flatbuffers::Offset<flatbuffers::String>{}
          : builder.CreateString(mime_type.data(), mime_type.size());
  const auto app_off =
      preferred_app_id.empty()
          ? flatbuffers::Offset<flatbuffers::String>{}
          : builder.CreateString(preferred_app_id.data(),
                                 preferred_app_id.size());
  const auto req =
      protocol::CreateOpenObject(builder, uri_off, mime_off, app_off);
  return send_client_envelope(builder, protocol::ClientMessage::OpenObject,
                              req.Union());
}

void Connection::adopt_surface_id_base(SurfaceId base) noexcept {
  if (base == 0) {
    return; // legacy / in-process compositor: keep ids starting at 1
  }
  // Only before the first surface was created: existing ids must stay valid.
  SurfaceId expected = 1;
  (void)m_NextSurfaceId.compare_exchange_strong(expected, base + 1,
                                                std::memory_order_relaxed);
}

ipc::TransportStatus Connection::poll_once(std::int32_t timeout_ms) {
  if (!is_open()) {
    return ipc::TransportStatus::Closed;
  }

  ipc::Packet pkt;
  const auto st = m_Channel->recv(pkt, timeout_ms);
  if (st != ipc::TransportStatus::Ok) {
    if (st == ipc::TransportStatus::Closed) {
      m_Channel->close();
    }
    return st;
  }

  const auto *env = protocol::decode_server_envelope(pkt.payload);
  if (env == nullptr) {
    return ipc::TransportStatus::Error;
  }

  dispatch_envelope(*env, pkt.handles);
  return ipc::TransportStatus::Ok;
}

std::size_t Connection::dispatch_pending() {
  std::size_t count = 0;
  while (poll_once(0) == ipc::TransportStatus::Ok) {
    ++count;
  }
  return count;
}

void Connection::dispatch_envelope(const protocol::ServerEnvelope &env,
                                   std::vector<ipc::OsHandle> &handles) {
  switch (env.payload_type()) {
  case protocol::ServerMessage::Welcome: {
    const auto *w = env.payload_as_Welcome();
    if (w != nullptr) {
      adopt_surface_id_base(w->surface_id_base());
    }
    if (w && m_Callbacks.on_welcome) {
      WelcomeInfo info;
      info.surface_id_base = w->surface_id_base();
      info.protocol_version = w->protocol_version();
      if (w->server_name()) {
        info.server_name = w->server_name()->str();
      }
      info.capabilities = w->capabilities();
      info.locale = decode_locale(w->locale());
      m_Callbacks.on_welcome(info);
    }
    break;
  }
  case protocol::ServerMessage::ErrorEvent: {
    if (const auto *e = env.payload_as_ErrorEvent(); e && m_Callbacks.on_error) {
      ErrorInfo info;
      info.request_seq = e->request_seq();
      info.code = e->code();
      if (e->message()) {
        info.message = e->message()->str();
      }
      m_Callbacks.on_error(info);
    }
    break;
  }
  case protocol::ServerMessage::ConfigureSurface: {
    if (const auto *c = env.payload_as_ConfigureSurface();
        c && m_Callbacks.on_configure) {
      ConfigureInfo info;
      info.surface_id = c->surface_id();
      info.serial = c->serial();
      if (c->size()) {
        info.width = c->size()->width();
        info.height = c->size()->height();
      }
      info.scale_factor = c->scale_factor();
      info.states = c->states();
      m_Callbacks.on_configure(info);
    }
    break;
  }
  case protocol::ServerMessage::FrameDone: {
    if (const auto *f = env.payload_as_FrameDone();
        f && m_Callbacks.on_frame_done) {
      FrameDoneInfo info{f->surface_id(), f->frame_token(), f->timestamp_ns()};
      m_Callbacks.on_frame_done(info);
    }
    break;
  }
  case protocol::ServerMessage::BufferRelease: {
    if (const auto *b = env.payload_as_BufferRelease();
        b && m_Callbacks.on_buffer_release) {
      BufferReleaseInfo info{b->surface_id(), b->buffer_id()};
      m_Callbacks.on_buffer_release(info);
    }
    break;
  }
  case protocol::ServerMessage::SurfaceClosed: {
    if (const auto *s = env.payload_as_SurfaceClosed();
        s && m_Callbacks.on_surface_closed) {
      m_Callbacks.on_surface_closed(s->surface_id());
    }
    break;
  }
  case protocol::ServerMessage::InputEvent: {
    if (const auto *in = env.payload_as_InputEvent();
        in && m_Callbacks.on_input_event) {
      m_Callbacks.on_input_event(*in);
    }
    break;
  }
  case protocol::ServerMessage::UiEvent: {
    if (const auto *ui = env.payload_as_UiEvent();
        ui && m_Callbacks.on_ui_event) {
      UiEventInfo info;
      info.surface_id = ui->surface_id();
      info.timestamp_ns = ui->timestamp_ns();
      info.kind = ui->kind();
      if (ui->target_id()) {
        info.target_id = ui->target_id()->str();
      }
      if (ui->value()) {
        info.value = ui->value()->str();
      }
      if (ui->local_pos()) {
        info.local_x = ui->local_pos()->x();
        info.local_y = ui->local_pos()->y();
      }
      info.modifiers = ui->modifiers();
      m_Callbacks.on_ui_event(info);
    }
    break;
  }
  case protocol::ServerMessage::Pong: {
    if (const auto *p = env.payload_as_Pong(); p && m_Callbacks.on_pong) {
      m_Callbacks.on_pong(p->timestamp_ns());
    }
    break;
  }
  case protocol::ServerMessage::LocaleChanged: {
    if (const auto *lc = env.payload_as_LocaleChanged();
        lc && m_Callbacks.on_locale_changed) {
      m_Callbacks.on_locale_changed(decode_locale(lc->locale()));
    }
    break;
  }
  case protocol::ServerMessage::PresentationPicked: {
    if (const auto *pp = env.payload_as_PresentationPicked();
        pp && m_Callbacks.on_presentation_picked) {
      PresentationPickedInfo info;
      info.target_surface_id = pp->target_surface_id();
      info.expectation_id = pp->expectation_id();
      info.source_surface_id = pp->source_surface_id();
      info.object = decode_presentation(pp->object());
      if (pp->translated_from_type()) {
        info.translated_from_type = pp->translated_from_type()->str();
      }
      if (pp->object()) {
        info.capability_handle =
            take_handle(handles, pp->object()->capability_handle_index());
      }
      m_Callbacks.on_presentation_picked(std::move(info));
    }
    break;
  }
  case protocol::ServerMessage::PresentationDropped: {
    if (const auto *pd = env.payload_as_PresentationDropped();
        pd && m_Callbacks.on_presentation_dropped) {
      PresentationDroppedInfo info;
      info.transfer_id = pd->transfer_id();
      info.target_surface_id = pd->target_surface_id();
      if (pd->target_element_id()) {
        info.target_element_id = pd->target_element_id()->str();
      }
      info.source_surface_id = pd->source_surface_id();
      info.object = decode_presentation(pd->object());
      if (pd->local_pos()) {
        info.local_x = pd->local_pos()->x();
        info.local_y = pd->local_pos()->y();
      }
      if (pd->object()) {
        info.capability_handle =
            take_handle(handles, pd->object()->capability_handle_index());
      }
      m_Callbacks.on_presentation_dropped(std::move(info));
    }
    break;
  }
  case protocol::ServerMessage::TransferRequested: {
    if (const auto *tr = env.payload_as_TransferRequested();
        tr && !m_Callbacks.on_transfer_requested) {
      // The receiver waits for an answer.
      (void)complete_transfer(tr->transfer_id(), protocol::TransferStatus::UnsupportedType,
                              "not supported by the source");
    } else if (tr) {
      TransferRequestedInfo info;
      info.transfer_id = tr->transfer_id();
      info.source_surface_id = tr->source_surface_id();
      if (tr->object_uri()) {
        info.object_uri = tr->object_uri()->str();
      }
      if (tr->negotiated_type()) {
        info.negotiated_type = tr->negotiated_type()->str();
      }
      if (tr->target_uri()) {
        info.target_uri = tr->target_uri()->str();
      }
      info.target_handle = take_handle(handles, tr->target_handle_index());
      m_Callbacks.on_transfer_requested(std::move(info));
    }
    break;
  }
  case protocol::ServerMessage::TransferFinished: {
    if (const auto *tf = env.payload_as_TransferFinished();
        tf && m_Callbacks.on_transfer_finished) {
      TransferFinishedInfo info;
      info.transfer_id = tf->transfer_id();
      info.status = tf->status();
      if (tf->message()) {
        info.message = tf->message()->str();
      }
      m_Callbacks.on_transfer_finished(info);
    }
    break;
  }
  case protocol::ServerMessage::PresentationActionInvoked: {
    if (const auto *pa = env.payload_as_PresentationActionInvoked();
        pa && m_Callbacks.on_presentation_action_invoked) {
      PresentationActionInvokedInfo info;
      if (pa->action_id()) {
        info.action_id = pa->action_id()->str();
      }
      info.object = decode_presentation(pa->object());
      info.source_surface_id = pa->source_surface_id();
      if (pa->object()) {
        info.capability_handle =
            take_handle(handles, pa->object()->capability_handle_index());
      }
      m_Callbacks.on_presentation_action_invoked(std::move(info));
    }
    break;
  }
  case protocol::ServerMessage::TitlebarWidgetActivated: {
    if (const auto *tw = env.payload_as_TitlebarWidgetActivated();
        tw && m_Callbacks.on_titlebar_widget_activated) {
      TitlebarWidgetActivatedInfo info;
      info.surface_id = tw->surface_id();
      if (tw->widget_id()) {
        info.widget_id = tw->widget_id()->str();
      }
      m_Callbacks.on_titlebar_widget_activated(info);
    }
    break;
  }
  case protocol::ServerMessage::RequestStateSnapshot: {
    const auto *rq = env.payload_as_RequestStateSnapshot();
    if (rq == nullptr) {
      break;
    }
    StateSnapshotRequestInfo info{rq->snapshot_id(), rq->surface_id(),
                                  rq->reason()};
    std::optional<StateSnapshotReply> reply;
    if (m_Callbacks.on_state_snapshot_requested) {
      reply = m_Callbacks.on_state_snapshot_requested(info);
    }
    if (!reply) {
      // Always answer so the compositor does not wait for its timeout.
      reply = StateSnapshotReply{};
      reply->status = protocol::SnapshotStatus::Unsupported;
    }
    (void)submit_state_snapshot(info.snapshot_id, info.surface_id, *reply);
    break;
  }
  case protocol::ServerMessage::RestoreStateSnapshot: {
    if (const auto *rs = env.payload_as_RestoreStateSnapshot();
        rs && m_Callbacks.on_state_restore) {
      StateRestoreInfo info;
      info.surface_id = rs->surface_id();
      if (rs->schema_version()) {
        info.schema_version = rs->schema_version()->str();
      }
      if (rs->state_bytes()) {
        info.state_bytes.assign(rs->state_bytes()->begin(),
                                rs->state_bytes()->end());
      }
      info.state_handle = take_handle(handles, rs->state_handle_index());
      if (info.state_bytes.empty() && info.state_handle.valid() &&
          rs->state_size() > 0 && rs->state_size() <= kMaxStateShmBytes &&
          m_ShmAllocator) {
        auto region = m_ShmAllocator->map(
            info.state_handle.duplicate(),
            static_cast<std::size_t>(rs->state_size()), false);
        if (region.valid()) {
          info.state_bytes.assign(
              region.data(),
              region.data() + static_cast<std::size_t>(rs->state_size()));
        }
      }
      m_Callbacks.on_state_restore(std::move(info));
    }
    break;
  }
  case protocol::ServerMessage::PresentationModeChanged: {
    if (const auto *pm = env.payload_as_PresentationModeChanged();
        pm && m_Callbacks.on_presentation_mode_changed) {
      m_Callbacks.on_presentation_mode_changed(
          PresentationModeChangedInfo{pm->surface_id(), pm->mode()});
    }
    break;
  }
  case protocol::ServerMessage::FilePicked: {
    if (const auto *fp = env.payload_as_FilePicked(); fp && m_Callbacks.on_file_picked) {
      m_Callbacks.on_file_picked(fp->request_id(), fp->uri() ? fp->uri()->str() : std::string());
    }
    break;
  }
  case protocol::ServerMessage::SettingsChanged: {
    if (const auto *sc = env.payload_as_SettingsChanged();
        sc && sc->page_id() && m_Callbacks.on_settings_changed) {
      m_Callbacks.on_settings_changed(sc->page_id()->str());
    }
    break;
  }
  case protocol::ServerMessage::ShellItemActivated: {
    if (const auto *ia = env.payload_as_ShellItemActivated();
        ia && ia->item_id() && m_Callbacks.on_shell_item_activated) {
      m_Callbacks.on_shell_item_activated(ia->item_id()->str());
    }
    break;
  }
  case protocol::ServerMessage::AppStatusChanged: {
    if (const auto *as = env.payload_as_AppStatusChanged();
        as && m_Callbacks.on_app_status_changed) {
      auto strings = [](const auto *vec) {
        std::vector<std::string> out;
        if (vec != nullptr) {
          for (const auto *s : *vec) {
            if (s != nullptr) {
              out.push_back(s->str());
            }
          }
        }
        return out;
      };
      m_Callbacks.on_app_status_changed(AppStatusInfo{
          as->surface_id(), strings(as->running()), strings(as->on_desktop()),
          strings(as->recent())});
    }
    break;
  }
  case protocol::ServerMessage::NONE:
  default:
    break;
  }
}

} // namespace giraffa::display
