#include <giraffa/protocol/codec.hxx>
#include <giraffa/raster/raster_engine.hxx>

#include <algorithm>
#include <cmath>
#include <iterator>
#include <limits>
#include <utility>

namespace giraffa::raster {

namespace {

/// Cuts `v` to at most `max` bytes without leaving half a UTF-8 sequence.
std::string clip_utf8(std::string v, std::size_t max) {
  if (v.size() <= max) {
    return v;
  }
  std::size_t end = max;
  // Step back to the start of the sequence that straddles the cut.
  while (end > 0 && (static_cast<unsigned char>(v[end]) & 0xC0U) == 0x80U) {
    --end;
  }
  v.resize(end);
  return v;
}

i18n::LocaleId decode_locale_fb(const protocol::LocaleInfo *loc) {
  i18n::LocaleId out;
  if (loc == nullptr) {
    return out;
  }
  if (loc->language()) {
    out.language = loc->language()->str();
  }
  if (loc->region()) {
    out.region = loc->region()->str();
  } else {
    out.region.clear();
  }
  out.direction = loc->direction();
  if (loc->fallback_languages()) {
    for (const auto *fb : *loc->fallback_languages()) {
      if (fb) {
        out.fallbacks.push_back(fb->str());
      }
    }
  }
  return out;
}

objects::LiveWidget decode_widget_fb(const protocol::LiveWidgetDesc &w) {
  objects::LiveWidget out;
  if (w.widget_id()) {
    out.widget_id = w.widget_id()->str();
  }
  out.slot = static_cast<std::uint8_t>(w.slot());
  if (w.label()) {
    out.label = w.label()->str();
  }
  if (w.i18n_key()) {
    out.i18n_key = w.i18n_key()->str();
  }
  if (w.tooltip()) {
    out.tooltip = w.tooltip()->str();
  }
  if (w.tooltip_i18n_key()) {
    out.tooltip_i18n_key = w.tooltip_i18n_key()->str();
  }
  if (w.icon_uri()) {
    out.icon_uri = w.icon_uri()->str();
  }
  if (w.badge_text()) {
    out.badge_text = w.badge_text()->str();
  }
  out.enabled = w.enabled();
  out.toggled = w.toggled();

  if (const auto *p = w.presentation()) {
    objects::LivePresentation pres;
    if (p->object_type()) {
      pres.object_type = p->object_type()->str();
    }
    if (p->object_uri()) {
      pres.object_uri = p->object_uri()->str();
    }
    if (p->label()) {
      pres.label = p->label()->str();
    }
    if (p->preview_uri()) {
      pres.preview_uri = p->preview_uri()->str();
    }
    if (p->offered_types()) {
      for (const auto *t : *p->offered_types()) {
        if (t) {
          pres.offered_types.push_back(t->str());
        }
      }
    }
    if (p->metadata()) {
      for (const auto *kv : *p->metadata()) {
        if (kv && kv->key()) {
          pres.metadata.emplace_back(kv->key()->str(),
                                     kv->value() ? kv->value()->str() : "");
        }
      }
    }
    out.presentation = std::move(pres);
  }

  if (w.accepted_drop_types()) {
    for (const auto *dt : *w.accepted_drop_types()) {
      if (dt) {
        out.accepted_drop_types.push_back(dt->str());
      }
    }
  }
  return out;
}

} // namespace

RasterEngine::RasterEngine(
    std::shared_ptr<ipc::ISharedMemoryAllocator> shm_allocator)
    : m_ShmAllocator(shm_allocator ? std::move(shm_allocator)
                                   : ipc::create_in_memory_shm_allocator()) {}

flatbuffers::Offset<protocol::LocaleInfo>
RasterEngine::build_locale_fb(flatbuffers::FlatBufferBuilder &b,
                              const i18n::LocaleId &loc) const {
  const auto lang = b.CreateString(loc.language);
  const auto reg = loc.region.empty() ? flatbuffers::Offset<flatbuffers::String>{}
                                      : b.CreateString(loc.region);
  std::vector<flatbuffers::Offset<flatbuffers::String>> fbs;
  for (const auto &fb : loc.fallbacks) {
    fbs.push_back(b.CreateString(fb));
  }
  const auto fb_vec =
      fbs.empty()
          ? flatbuffers::Offset<
                flatbuffers::Vector<flatbuffers::Offset<flatbuffers::String>>>{}
          : b.CreateVector(fbs);
  return protocol::CreateLocaleInfo(b, lang, reg, loc.direction, fb_vec);
}

flatbuffers::Offset<protocol::PresentationRef>
RasterEngine::build_presentation_fb(flatbuffers::FlatBufferBuilder &b,
                                    const objects::LivePresentation &pres,
                                    std::int32_t cap_handle_index) const {
  const auto p_type = b.CreateString(pres.object_type);
  const auto p_uri = b.CreateString(pres.object_uri);
  const auto p_lbl = pres.label.empty()
                         ? flatbuffers::Offset<flatbuffers::String>{}
                         : b.CreateString(pres.label);
  const auto p_prev = pres.preview_uri.empty()
                          ? flatbuffers::Offset<flatbuffers::String>{}
                          : b.CreateString(pres.preview_uri);
  std::vector<flatbuffers::Offset<flatbuffers::String>> offered;
  for (const auto &t : pres.offered_types) {
    offered.push_back(b.CreateString(t));
  }
  const auto offered_vec =
      offered.empty()
          ? flatbuffers::Offset<
                flatbuffers::Vector<flatbuffers::Offset<flatbuffers::String>>>{}
          : b.CreateVector(offered);
  std::vector<flatbuffers::Offset<protocol::KeyValue>> meta;
  for (const auto &[k, v] : pres.metadata) {
    meta.push_back(protocol::CreateKeyValue(b, b.CreateString(k),
                                            b.CreateString(v)));
  }
  const auto meta_vec =
      meta.empty()
          ? flatbuffers::Offset<
                flatbuffers::Vector<flatbuffers::Offset<protocol::KeyValue>>>{}
          : b.CreateVector(meta);
  return protocol::CreatePresentationRef(b, p_type, p_uri, p_lbl, p_prev,
                                         offered_vec, meta_vec,
                                         cap_handle_index);
}

void RasterEngine::push_server_envelope(
    std::vector<RoutedPacket> &out, SurfaceId destination,
    flatbuffers::FlatBufferBuilder &builder, protocol::ServerMessage type,
    flatbuffers::Offset<void> payload, std::vector<ipc::OsHandle> handles) {
  const auto env =
      protocol::CreateServerEnvelope(builder, m_NextServerSeq++, type, payload);
  builder.Finish(env);
  ipc::Packet pkt;
  pkt.payload = protocol::extract_bytes(builder);
  pkt.handles = std::move(handles);
  out.push_back(RoutedPacket{destination, std::move(pkt)});
}

void RasterEngine::push_error(std::vector<RoutedPacket> &out,
                              std::uint64_t req_seq,
                              protocol::ProtocolErrorCode code,
                              std::string_view msg) {
  flatbuffers::FlatBufferBuilder builder(128 + msg.size());
  const auto m = builder.CreateString(msg.data(), msg.size());
  const auto err = protocol::CreateErrorEvent(builder, req_seq, code, m);
  push_server_envelope(out, 0, builder, protocol::ServerMessage::ErrorEvent,
                       err.Union());
}

ipc::Packet RasterEngine::set_system_locale(const i18n::LocaleId &locale) {
  m_Scene.set_system_locale(locale);

  flatbuffers::FlatBufferBuilder b(128);
  const auto loc_off = build_locale_fb(b, locale);
  const auto lc = protocol::CreateLocaleChanged(b, loc_off);
  const auto env = protocol::CreateServerEnvelope(
      b, m_NextServerSeq++, protocol::ServerMessage::LocaleChanged, lc.Union());
  b.Finish(env);

  ipc::Packet pkt;
  pkt.payload = protocol::extract_bytes(b);
  return pkt;
}

bool RasterEngine::register_worker_surface(SurfaceId id, RectF geometry,
                                           RasterWorker *worker,
                                           protocol::SurfaceRole role) {
  if (id == 0 || worker == nullptr) {
    return false;
  }
  WindowCreateParams params;
  params.id = id;
  params.origin = ClientOrigin::InternalWorker;
  params.role = role;
  params.decoration = protocol::DecorationMode::Custom;
  params.geometry = geometry;
  auto content = std::make_shared<WorkerSurfaceContent>(worker);
  return m_Scene.create_window(params, std::move(content)) != nullptr;
}

bool RasterEngine::register_native_surface(
    SurfaceId id, RectF geometry, std::shared_ptr<ISurfaceContent> content,
    protocol::SurfaceRole role) {
  if (id == 0 || !content) {
    return false;
  }
  WindowCreateParams params;
  params.id = id;
  params.origin = ClientOrigin::InternalWorker;
  params.role = role;
  params.decoration = protocol::DecorationMode::Custom;
  params.geometry = geometry;
  if (role == protocol::SurfaceRole::Desktop) {
    m_DesktopSurfaceId = id;
  }
  return m_Scene.create_window(params, std::move(content)) != nullptr;
}

void RasterEngine::unregister_client_actions(ClientId client) {
  m_Scene.actions().unregister_client(client);
}

bool RasterEngine::handle_client_packet(ipc::Packet &&packet,
                                        std::vector<ipc::Packet> &out_responses,
                                        std::uint64_t now_ns) {
  std::vector<RoutedPacket> routed;
  const bool ok =
      handle_client_packet_routed(std::move(packet), routed, now_ns);
  for (auto &rp : routed) {
    out_responses.push_back(std::move(rp.packet));
  }
  return ok;
}

namespace {

/// True if every surface id referenced by `env` lies in `client`'s range.
/// A zero id means "none" where the protocol allows it (parent, resource scope,
/// clearing an input expectation).
bool references_only_own_surfaces(const protocol::ClientEnvelope &env,
                                  ClientId client) {
  const auto own = [client](SurfaceId id) {
    return id != 0 && client_of_surface(id) == client;
  };
  const auto own_or_none = [&](SurfaceId id) { return id == 0 || own(id); };

  switch (env.payload_type()) {
  case protocol::ClientMessage::CreateSurface: {
    const auto *m = env.payload_as_CreateSurface();
    return m && own(m->surface_id()) && own_or_none(m->parent_surface_id());
  }
#define GIRAFFA_OWN_SURFACE(Type)                                              \
  case protocol::ClientMessage::Type: {                                        \
    const auto *m = env.payload_as_##Type();                                   \
    return m && own(m->surface_id());                                          \
  }
    GIRAFFA_OWN_SURFACE(DestroySurface)
    GIRAFFA_OWN_SURFACE(SetSurfaceMode)
    GIRAFFA_OWN_SURFACE(SetSurfaceGeometry)
    GIRAFFA_OWN_SURFACE(SetSurfaceTitle)
    GIRAFFA_OWN_SURFACE(CommitSurface)
    GIRAFFA_OWN_SURFACE(AckConfigure)
    GIRAFFA_OWN_SURFACE(AttachBuffer)
    GIRAFFA_OWN_SURFACE(LoadDocument)
    GIRAFFA_OWN_SURFACE(ApplyDomPatch)
    GIRAFFA_OWN_SURFACE(SetSurfaceLocale)
    GIRAFFA_OWN_SURFACE(SetDecorationMode)
    GIRAFFA_OWN_SURFACE(SetTitlebarWidgets)
    GIRAFFA_OWN_SURFACE(RequestAttention)
    GIRAFFA_OWN_SURFACE(SubmitStateSnapshot)
    GIRAFFA_OWN_SURFACE(RegisterResource)
    GIRAFFA_OWN_SURFACE(UnregisterResource)
#undef GIRAFFA_OWN_SURFACE
  case protocol::ClientMessage::SetInputExpectation: {
    const auto *m = env.payload_as_SetInputExpectation();
    return m && (m->expectation_id() == 0 ? own_or_none(m->surface_id())
                                          : own(m->surface_id()));
  }
  default:
    // Hello, Ping, RegisterObjectActions, UpdatePresentationState carry no
    // surface; Accept/CompleteTransfer are checked against the transfer itself.
    return true;
  }
}

} // namespace

bool RasterEngine::handle_client_packet_routed(
    ipc::Packet &&packet, std::vector<RoutedPacket> &out_routed,
    std::uint64_t now_ns, ClientId client) {
  const std::size_t first_new = out_routed.size();
  const bool ok =
      handle_client_packet_impl(std::move(packet), out_routed, now_ns, client);
  // Surface-less replies belong to the requesting connection only.
  for (std::size_t i = first_new; i < out_routed.size(); ++i) {
    if (out_routed[i].destination_surface == 0) {
      out_routed[i].destination_client = client;
    }
  }
  return ok;
}

bool RasterEngine::handle_client_packet_impl(
    ipc::Packet &&packet, std::vector<RoutedPacket> &out_routed,
    std::uint64_t now_ns, ClientId client) {
  const auto *env = protocol::decode_client_envelope(packet.payload);
  if (env == nullptr) {
    push_error(out_routed, 0, protocol::ProtocolErrorCode::MalformedMessage,
               "Failed to verify ClientEnvelope");
    return false;
  }

  const std::uint64_t seq = env->seq();

  if (client != 0 && !references_only_own_surfaces(*env, client)) {
    push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
               "Surface does not belong to this client");
    return false;
  }

  switch (env->payload_type()) {
  case protocol::ClientMessage::Hello: {
    const auto *hello = env->payload_as_Hello();
    if (hello == nullptr ||
        hello->protocol_version() != protocol::kProtocolVersion) {
      push_error(out_routed, seq,
                 protocol::ProtocolErrorCode::UnsupportedVersion,
                 "Unsupported Giraffa protocol version");
      return false;
    }

    const std::uint32_t supported =
        static_cast<std::uint32_t>(protocol::CapabilityFlag::PixelShm) |
        static_cast<std::uint32_t>(protocol::CapabilityFlag::PixelInline) |
        static_cast<std::uint32_t>(protocol::CapabilityFlag::DocumentHtmlCss) |
        static_cast<std::uint32_t>(protocol::CapabilityFlag::DocumentDomPatch) |
        static_cast<std::uint32_t>(
            protocol::CapabilityFlag::DynamicModeSwitch) |
        static_cast<std::uint32_t>(protocol::CapabilityFlag::DeclarativeI18n) |
        static_cast<std::uint32_t>(
            protocol::CapabilityFlag::LivePresentations) |
        static_cast<std::uint32_t>(
            protocol::CapabilityFlag::TitlebarLiveWidgets) |
        static_cast<std::uint32_t>(protocol::CapabilityFlag::StatePersistence);

    flatbuffers::FlatBufferBuilder b(256);
    const auto name = b.CreateString("GiraffaRasterEngine");
    const auto loc = build_locale_fb(b, m_Scene.system_locale());
    const auto welcome = protocol::CreateWelcome(
        b, protocol::kProtocolVersion, name,
        hello->requested_capabilities() & supported, loc,
        surface_id_base(client));
    push_server_envelope(out_routed, 0, b, protocol::ServerMessage::Welcome,
                         welcome.Union());
    return true;
  }

  case protocol::ClientMessage::CreateSurface: {
    const auto *req = env->payload_as_CreateSurface();
    if (req == nullptr || req->surface_id() == 0) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                 "Invalid surface_id");
      return false;
    }
    if (m_Scene.find_window(req->surface_id()) != nullptr) {
      push_error(out_routed, seq,
                 protocol::ProtocolErrorCode::SurfaceAlreadyExists,
                 "Surface ID already exists");
      return false;
    }

    GiraffaSurfaceBinding binding;
    binding.mode = req->mode();
    binding.state_persistence = req->state_persistence();
    binding.pixel_content =
        std::make_shared<PixelSurfaceContent>(m_Scene.allocate_pixel_image_id());
    binding.document_content = std::make_shared<DocumentSurfaceContent>(
        m_Scene.fonts(), &m_Scene.shared_resources());

    std::shared_ptr<ISurfaceContent> active_content =
        (req->mode() == protocol::SurfaceMode::Pixel)
            ? std::static_pointer_cast<ISurfaceContent>(binding.pixel_content)
            : std::static_pointer_cast<ISurfaceContent>(
                  binding.document_content);

    WindowCreateParams params;
    params.id = req->surface_id();
    params.origin = ClientOrigin::Giraffa;
    params.role = req->role();
    params.decoration = req->decoration();
    params.parent_id = req->parent_surface_id();
    if (req->title() != nullptr) {
      params.title = req->title()->str();
    }
    if (req->app_id() != nullptr) {
      params.app_id = req->app_id()->str();
    }
    params.want_raw_input = req->want_raw_input();
    const std::uint32_t w = req->size() ? req->size()->width() : 800;
    const std::uint32_t h = req->size() ? req->size()->height() : 600;
    params.geometry =
        RectF{0.0f, 0.0f, static_cast<float>(w), static_cast<float>(h)};

    if (m_Scene.create_window(params, std::move(active_content)) == nullptr) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                 "Failed to create window in CompositorScene");
      return false;
    }
    const bool persistent = binding.state_persistence;
    binding.last_cfg_w = w;
    binding.last_cfg_h = h;
    m_Bindings.emplace(req->surface_id(), std::move(binding));

    // Reopened `.giraffa-project`: place the window and hand saved state
    // back to the matching native app.
    if (!params.app_id.empty() && params.role == protocol::SurfaceRole::Toplevel) {
      auto it = std::find_if(m_PendingRestores.begin(), m_PendingRestores.end(),
                             [&](const PendingWindowRestore &r) {
                               return r.app_id == params.app_id;
                             });
      if (it != m_PendingRestores.end()) {
        if (it->geometry) {
          m_Scene.set_window_geometry(req->surface_id(), *it->geometry);
        }
        if (it->maximized) {
          m_PendingChromeActions.push_back(SceneWindowAction{
              req->surface_id(), WindowChromeAction::ToggleMaximize});
        } else if (it->morphed_widget) {
          m_PendingChromeActions.push_back(SceneWindowAction{
              req->surface_id(), WindowChromeAction::MorphToWidget});
        }
        if (persistent && !it->schema_version.empty()) {
          constexpr std::size_t kStateShmThreshold = 32 * 1024;
          constexpr std::size_t kMaxStateShmBytes = 16 * 1024 * 1024;
          std::vector<ipc::OsHandle> handles;
          std::int32_t handle_idx = -1;
          std::uint64_t state_size = 0;
          bool use_shm = false;
          if (it->state_bytes.size() > kStateShmThreshold &&
              it->state_bytes.size() <= kMaxStateShmBytes && m_ShmAllocator) {
            auto region = m_ShmAllocator->allocate(it->state_bytes.size(),
                                                   "giraffa-state-restore");
            if (region.valid()) {
              std::memcpy(region.data(), it->state_bytes.data(),
                          it->state_bytes.size());
              handles.push_back(region.duplicate_handle());
              handle_idx = 0;
              state_size = static_cast<std::uint64_t>(it->state_bytes.size());
              use_shm = true;
            }
          }
          flatbuffers::FlatBufferBuilder b(
              128 + (use_shm ? 0 : it->state_bytes.size()));
          const auto schema = b.CreateString(it->schema_version);
          const auto bytes =
              use_shm ? flatbuffers::Offset<flatbuffers::Vector<std::uint8_t>>{}
                      : b.CreateVector(it->state_bytes);
          const auto rs = protocol::CreateRestoreStateSnapshot(
              b, req->surface_id(), schema, bytes, handle_idx, state_size);
          push_server_envelope(out_routed, req->surface_id(), b,
                               protocol::ServerMessage::RestoreStateSnapshot,
                               rs.Union(), std::move(handles));
        }
        m_PendingRestores.erase(it);
      }
    }
    return true;
  }

  case protocol::ClientMessage::DestroySurface: {
    const auto *req = env->payload_as_DestroySurface();
    if (req == nullptr) {
      return false;
    }
    destroy_surface_host(req->surface_id());
    return true;
  }

  case protocol::ClientMessage::SetSurfaceMode: {
    const auto *req = env->payload_as_SetSurfaceMode();
    auto it = req ? m_Bindings.find(req->surface_id()) : m_Bindings.end();
    if (it == m_Bindings.end()) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                 "Unknown surface in SetSurfaceMode");
      return false;
    }
    it->second.pending_mode = req->mode();
    return true;
  }

  case protocol::ClientMessage::SetDecorationMode: {
    const auto *req = env->payload_as_SetDecorationMode();
    auto it = req ? m_Bindings.find(req->surface_id()) : m_Bindings.end();
    if (it == m_Bindings.end()) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                 "Unknown surface in SetDecorationMode");
      return false;
    }
    it->second.pending_decoration = req->mode();
    return true;
  }

  case protocol::ClientMessage::SetSurfaceGeometry: {
    const auto *req = env->payload_as_SetSurfaceGeometry();
    auto it = req ? m_Bindings.find(req->surface_id()) : m_Bindings.end();
    if (it == m_Bindings.end() || req->geometry() == nullptr) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                 "Invalid SetSurfaceGeometry");
      return false;
    }
    const auto *g = req->geometry();
    it->second.pending_geometry =
        RectF{static_cast<float>(g->x()), static_cast<float>(g->y()),
              static_cast<float>(g->width()), static_cast<float>(g->height())};
    return true;
  }

  case protocol::ClientMessage::SetSurfaceTitle: {
    const auto *req = env->payload_as_SetSurfaceTitle();
    if (req == nullptr || req->title() == nullptr) {
      return false;
    }
    return m_Scene.set_window_title(req->surface_id(), req->title()->str());
  }

  case protocol::ClientMessage::SetSurfaceLocale: {
    const auto *req = env->payload_as_SetSurfaceLocale();
    if (req == nullptr) {
      return false;
    }
    const i18n::LocaleId loc =
        req->locale() ? decode_locale_fb(req->locale())
                      : m_Scene.system_locale();
    return m_Scene.set_window_locale(req->surface_id(), loc);
  }

  case protocol::ClientMessage::RequestAttention: {
    // Nothing changes in the scene: the session marks the window in the panel.
    const auto *req = env->payload_as_RequestAttention();
    if (req == nullptr || m_Scene.find_window(req->surface_id()) == nullptr) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                 "Unknown surface in RequestAttention");
      return false;
    }
    return true;
  }

  case protocol::ClientMessage::SetTitlebarWidgets: {
    const auto *req = env->payload_as_SetTitlebarWidgets();
    if (req == nullptr || m_Scene.find_window(req->surface_id()) == nullptr) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                 "Unknown surface in SetTitlebarWidgets");
      return false;
    }
    std::vector<objects::LiveWidget> widgets;
    if (req->widgets() != nullptr) {
      widgets.reserve(req->widgets()->size());
      for (const auto *w : *req->widgets()) {
        if (w != nullptr) {
          widgets.push_back(decode_widget_fb(*w));
        }
      }
    }
    return m_Scene.set_window_titlebar_widgets(req->surface_id(),
                                               std::move(widgets));
  }

  case protocol::ClientMessage::SetInputExpectation: {
    const auto *req = env->payload_as_SetInputExpectation();
    if (req == nullptr) {
      return false;
    }
    if (req->expectation_id() == 0) {
      if (client != 0 && m_Scene.active_expectation().active() &&
          client_of_surface(m_Scene.active_expectation().surface_id) != client) {
        push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                   "Cannot clear another client's input expectation");
        return false;
      }
      m_Scene.clear_input_expectation();
      return true;
    }
    InputExpectation exp;
    exp.surface_id = req->surface_id();
    exp.expectation_id = req->expectation_id();
    if (req->accepted_types()) {
      for (const auto *t : *req->accepted_types()) {
        if (t) {
          exp.accepted_types.push_back(t->str());
        }
      }
    }
    exp.prompt = req->prompt() ? req->prompt()->str() : "";
    m_Scene.set_input_expectation(std::move(exp));
    return true;
  }

  case protocol::ClientMessage::RegisterObjectActions: {
    const auto *req = env->payload_as_RegisterObjectActions();
    if (req == nullptr || req->actions() == nullptr) {
      return true;
    }
    std::vector<objects::ObjectAction> list;
    list.reserve(req->actions()->size());
    for (const auto *ad : *req->actions()) {
      if (ad == nullptr || ad->action_id() == nullptr ||
          ad->label() == nullptr) {
        continue;
      }
      objects::ObjectAction oa;
      oa.action_id = ad->action_id()->str();
      oa.label = ad->label()->str();
      if (ad->i18n_key()) oa.i18n_key = ad->i18n_key()->str();
      if (ad->icon_uri()) oa.icon_uri = ad->icon_uri()->str();
      oa.destructive = ad->destructive();
      if (ad->accepted_types()) {
        for (const auto *t : *ad->accepted_types()) {
          if (t) oa.accepted_types.push_back(t->str());
        }
      }
      list.push_back(std::move(oa));
    }
    m_Scene.actions().register_actions(client, std::move(list), /*replace=*/true);
    return true;
  }

  case protocol::ClientMessage::UpdatePresentationState: {
    const auto *req = env->payload_as_UpdatePresentationState();
    if (req == nullptr || req->object_uri() == nullptr) {
      return false;
    }
    m_Scene.update_presentation_state(
        req->object_uri()->string_view(), req->stale(),
        req->new_label() ? req->new_label()->string_view()
                         : std::string_view{});
    return true;
  }

  case protocol::ClientMessage::AcceptTransfer: {
    const auto *req = env->payload_as_AcceptTransfer();
    if (req == nullptr) {
      return false;
    }
    auto it = m_ActiveTransfers.find(req->transfer_id());
    if (it == m_ActiveTransfers.end()) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                 "Unknown transfer_id in AcceptTransfer");
      return false;
    }
    const ActiveTransfer xfer = it->second;
    if (client != 0 && client_of_surface(xfer.target_surface_id) != client) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                 "AcceptTransfer from a client that is not the drop target");
      return false;
    }
    if (it->second.accepted) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                 "Duplicate AcceptTransfer");
      return false;
    }

    if (!req->accepted()) {
      m_ActiveTransfers.erase(it);
      flatbuffers::FlatBufferBuilder b(128);
      const auto msg = b.CreateString("Transfer rejected by target");
      const auto fin = protocol::CreateTransferFinished(
          b, xfer.id, protocol::TransferStatus::Rejected, msg);
      push_server_envelope(out_routed, xfer.source_surface_id, b,
                           protocol::ServerMessage::TransferFinished,
                           fin.Union());
      return true;
    }
    it->second.accepted = true;

    std::vector<ipc::OsHandle> fwd_handles;
    std::int32_t fwd_idx = -1;
    if (req->target_handle_index() >= 0) {
      const auto hidx = static_cast<std::size_t>(req->target_handle_index());
      if (hidx < packet.handles.size() && packet.handles[hidx].valid()) {
        fwd_idx = 0;
        fwd_handles.push_back(std::move(packet.handles[hidx]));
      }
    }

    flatbuffers::FlatBufferBuilder b(256);
    const auto obj_uri = b.CreateString(xfer.object_uri);
    const auto neg_type = b.CreateString(
        req->negotiated_type() ? req->negotiated_type()->str() : "");
    const auto tgt_uri =
        req->target_uri() ? b.CreateString(req->target_uri()->str())
                          : flatbuffers::Offset<flatbuffers::String>{};
    const auto tr = protocol::CreateTransferRequested(
        b, xfer.id, xfer.source_surface_id, obj_uri, neg_type, tgt_uri,
        fwd_idx);
    push_server_envelope(out_routed, xfer.source_surface_id, b,
                         protocol::ServerMessage::TransferRequested, tr.Union(),
                         std::move(fwd_handles));
    return true;
  }

  case protocol::ClientMessage::CompleteTransfer: {
    const auto *req = env->payload_as_CompleteTransfer();
    if (req == nullptr) {
      return false;
    }
    auto it = m_ActiveTransfers.find(req->transfer_id());
    if (it == m_ActiveTransfers.end()) {
      return false;
    }
    if (client != 0 && client_of_surface(it->second.source_surface_id) != client) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                 "CompleteTransfer from a client that is not the source");
      return false;
    }
    const ActiveTransfer xfer = it->second;
    m_ActiveTransfers.erase(it);

    flatbuffers::FlatBufferBuilder b(128);
    const auto msg = req->message()
                         ? b.CreateString(req->message()->str())
                         : flatbuffers::Offset<flatbuffers::String>{};
    const auto fin =
        protocol::CreateTransferFinished(b, xfer.id, req->status(), msg);
    push_server_envelope(out_routed, xfer.target_surface_id, b,
                         protocol::ServerMessage::TransferFinished,
                         fin.Union());
    return true;
  }

  case protocol::ClientMessage::AttachBuffer: {
    const auto *req = env->payload_as_AttachBuffer();
    auto it = req ? m_Bindings.find(req->surface_id()) : m_Bindings.end();
    if (it == m_Bindings.end() || req->buffer() == nullptr) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidBuffer,
                 "Unknown surface or missing buffer descriptor");
      return false;
    }

    auto &bind = it->second;
    const auto *desc = req->buffer();
    const std::uint32_t w = desc->width();
    const std::uint32_t h = desc->height();
    const std::uint32_t stride = desc->stride();

    std::vector<std::uint8_t> raw_bytes;
    bool ok = false;

    if (desc->kind() == protocol::BufferKind::Inline) {
      if (desc->inline_data() != nullptr) {
        raw_bytes.assign(desc->inline_data()->begin(),
                         desc->inline_data()->end());
        ok = true;
      }
    } else if (desc->kind() == protocol::BufferKind::Shm) {
      const std::int32_t hidx = desc->handle_index();
      const std::size_t hcount = desc->handle_count();
      const std::uint64_t row_min = static_cast<std::uint64_t>(w) * 4ULL;
      const std::uint64_t px_bytes =
          static_cast<std::uint64_t>(stride) * static_cast<std::uint64_t>(h);
      const bool dims_ok = w > 0 && h > 0 && w <= 16384 && h <= 16384 &&
                           static_cast<std::uint64_t>(stride) >= row_min &&
                           px_bytes <= 256ULL * 1024ULL * 1024ULL &&
                           desc->offset() <=
                               std::numeric_limits<std::uint64_t>::max() - px_bytes;
      if (dims_ok && hidx >= 0 && hcount > 0 &&
          static_cast<std::size_t>(hidx) < packet.handles.size() &&
          hcount <= packet.handles.size() - static_cast<std::size_t>(hidx) &&
          m_ShmAllocator != nullptr) {
        const std::uint64_t map_len64 = desc->offset() + px_bytes;
        if (map_len64 <= std::numeric_limits<std::size_t>::max()) {
          const auto map_len = static_cast<std::size_t>(map_len64);
          const auto first = packet.handles.begin() + hidx;
          auto mapped = m_ShmAllocator->map_parts(
              {std::make_move_iterator(first), std::make_move_iterator(first + static_cast<std::ptrdiff_t>(hcount))},
              map_len, /*writable=*/false);
          if (mapped.valid() && mapped.size() >= map_len) {
            raw_bytes.assign(mapped.data() + desc->offset(),
                             mapped.data() + map_len);
            ok = true;
          }
        }
      }
    }

    if (!ok || w == 0 || h == 0 ||
        static_cast<std::uint64_t>(stride) < static_cast<std::uint64_t>(w) * 4ULL) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidBuffer,
                 "Failed to read attached pixel buffer");
      return false;
    }

    if (bind.has_pending_pixels && bind.pending_buffer_id != 0) {
      flatbuffers::FlatBufferBuilder b(64);
      const auto rel = protocol::CreateBufferRelease(b, req->surface_id(),
                                                     bind.pending_buffer_id);
      push_server_envelope(out_routed, req->surface_id(), b,
                           protocol::ServerMessage::BufferRelease, rel.Union());
    }

    bind.has_pending_pixels = true;
    bind.pending_buffer_id = desc->buffer_id();
    bind.pending_px_w = w;
    bind.pending_px_h = h;
    bind.pending_px_stride = stride;
    bind.pending_px_fmt = desc->format();
    bind.pending_px_bytes = std::move(raw_bytes);
    return true;
  }

  case protocol::ClientMessage::RegisterResource: {
    const auto *req = env->payload_as_RegisterResource();
    if (req == nullptr || req->uri() == nullptr) {
      return false;
    }

    std::vector<std::uint8_t> data;
    if (req->shm_handle_index() >= 0) {
      const auto hidx = static_cast<std::size_t>(req->shm_handle_index());
      if (hidx >= packet.handles.size() || !m_ShmAllocator ||
          req->shm_size() == 0) {
        push_error(out_routed, seq,
                   protocol::ProtocolErrorCode::ResourceNotFound,
                   "Invalid SHM handle in RegisterResource");
        return false;
      }
      constexpr std::uint64_t kMaxResourceShmBytes = 64ULL * 1024ULL * 1024ULL;
      if (req->shm_size() > kMaxResourceShmBytes ||
          req->shm_offset() >
              std::numeric_limits<std::uint64_t>::max() - req->shm_size()) {
        push_error(out_routed, seq,
                   protocol::ProtocolErrorCode::ResourceNotFound,
                   "Invalid SHM range in RegisterResource");
        return false;
      }
      const std::uint64_t map_len64 = req->shm_offset() + req->shm_size();
      if (map_len64 > std::numeric_limits<std::size_t>::max()) {
        push_error(out_routed, seq,
                   protocol::ProtocolErrorCode::ResourceNotFound,
                   "Resource SHM range too large");
        return false;
      }
      const auto map_len = static_cast<std::size_t>(map_len64);
      auto mapped =
          m_ShmAllocator->map(std::move(packet.handles[hidx]), map_len, false);
      if (!mapped.valid() || mapped.size() < map_len) {
        push_error(out_routed, seq,
                   protocol::ProtocolErrorCode::ResourceNotFound,
                   "Failed to map resource SHM");
        return false;
      }
      data.assign(mapped.data() + req->shm_offset(),
                  mapped.data() + map_len);
    } else if (req->inline_data() != nullptr) {
      data.assign(req->inline_data()->begin(), req->inline_data()->end());
    }

    if (req->surface_id() == 0) {
      if (req->kind() == protocol::ResourceKind::Font) {
        m_Scene.fonts().register_font_memory(req->uri()->string_view(), 400,
                                             false, data);
      } else {
        m_Scene.shared_resources().register_resource(req->uri()->string_view(),
                                                     req->kind(), data);
      }
      return true;
    }

    auto it = m_Bindings.find(req->surface_id());
    auto *win = m_Scene.find_window(req->surface_id());
    if (it == m_Bindings.end() || win == nullptr) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                 "Unknown surface in RegisterResource");
      return false;
    }
    if (it->second.document_content) {
      it->second.document_content->document().register_resource(
          req->uri()->string_view(), req->kind(), data);
    }
    if (win->chrome &&
        req->kind() == protocol::ResourceKind::TranslationCatalog) {
      win->chrome->register_catalog(req->uri()->string_view(), data);
    }
    return true;
  }

  case protocol::ClientMessage::UnregisterResource: {
    const auto *req = env->payload_as_UnregisterResource();
    if (req == nullptr || req->uri() == nullptr) {
      return false;
    }
    if (req->surface_id() == 0) {
      m_Scene.shared_resources().unregister_resource(req->uri()->string_view());
    } else if (auto it = m_Bindings.find(req->surface_id());
               it != m_Bindings.end() && it->second.document_content) {
      it->second.document_content->document().unregister_resource(
          req->uri()->string_view());
    }
    return true;
  }

  case protocol::ClientMessage::LoadDocument: {
    const auto *req = env->payload_as_LoadDocument();
    auto it = req ? m_Bindings.find(req->surface_id()) : m_Bindings.end();
    if (it == m_Bindings.end() || req->html() == nullptr) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidDocument,
                 "Invalid surface or empty HTML in LoadDocument");
      return false;
    }

    auto &bind = it->second;
    bind.has_pending_doc = true;
    bind.pending_html = req->html()->str();
    bind.pending_css = req->css() ? req->css()->str() : std::string{};
    bind.pending_base_uri =
        req->base_uri() ? req->base_uri()->str() : std::string{};
    bind.pending_view_key = req->view_key() ? req->view_key()->str() : std::string{};
    if (req->viewport() != nullptr) {
      bind.pending_viewport = std::make_pair(req->viewport()->width(),
                                             req->viewport()->height());
    } else {
      bind.pending_viewport.reset();
    }
    bind.pending_patches.clear();
    return true;
  }

  case protocol::ClientMessage::ApplyDomPatch: {
    const auto *req = env->payload_as_ApplyDomPatch();
    auto it = req ? m_Bindings.find(req->surface_id()) : m_Bindings.end();
    if (it == m_Bindings.end() || req->ops() == nullptr) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidPatch,
                 "Invalid surface or ops in ApplyDomPatch");
      return false;
    }
    it->second.pending_patches.push_back(packet.payload);
    return true;
  }

  case protocol::ClientMessage::CommitSurface: {
    const auto *req = env->payload_as_CommitSurface();
    const SurfaceId sid = req ? req->surface_id() : 0;
    auto it = m_Bindings.find(sid);
    auto *win = m_Scene.find_window(sid);
    if (it == m_Bindings.end() || win == nullptr) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                 "Unknown surface in CommitSurface");
      return false;
    }

    auto &bind = it->second;

    if (bind.pending_mode.has_value()) {
      bind.mode = *bind.pending_mode;
      bind.pending_mode.reset();
      std::shared_ptr<ISurfaceContent> next_content =
          (bind.mode == protocol::SurfaceMode::Pixel)
              ? std::static_pointer_cast<ISurfaceContent>(bind.pixel_content)
              : std::static_pointer_cast<ISurfaceContent>(
                    bind.document_content);
      m_Scene.set_window_content(sid, std::move(next_content));
    }
    if (bind.pending_decoration.has_value()) {
      m_Scene.set_window_decoration(sid, *bind.pending_decoration);
      bind.pending_decoration.reset();
    }
    if (bind.pending_geometry.has_value()) {
      m_Scene.set_window_geometry(sid, *bind.pending_geometry);
      bind.pending_geometry.reset();
    }

    // Commit Mode 1 native pixel frame (without forcing eager CPU swizzle)
    if (bind.has_pending_pixels && bind.pixel_content) {
      const BufferId committed_id = bind.pending_buffer_id;
      (void)bind.pixel_content->commit_pixels(
          bind.pending_px_w, bind.pending_px_h, bind.pending_px_stride,
          bind.pending_px_fmt, bind.pending_px_bytes);
      bind.has_pending_pixels = false;
      bind.pending_buffer_id = 0;
      bind.committed_buffer_id = 0;
      bind.pending_px_bytes.clear();

      // Pixels were copied into PixelSurfaceContent, so the client buffer can
      // be released once immediately.
      if (committed_id != 0) {
        flatbuffers::FlatBufferBuilder b(64);
        const auto rel = protocol::CreateBufferRelease(b, sid, committed_id);
        push_server_envelope(out_routed, sid, b,
                             protocol::ServerMessage::BufferRelease,
                             rel.Union());
      }
    }

    // Commit Mode 2 document load + atomic DOM patch batch
    if (bind.document_content) {
      auto &doc = bind.document_content->document();
      if (bind.has_pending_doc) {
        if (bind.pending_viewport.has_value()) {
          doc.set_viewport(bind.pending_viewport->first,
                           bind.pending_viewport->second, win->scale_factor);
        }
        doc.load_document(bind.pending_html, bind.pending_css,
                          bind.pending_base_uri, bind.pending_view_key);
        bind.has_pending_doc = false;
        bind.pending_html.clear();
        bind.pending_css.clear();
        bind.pending_base_uri.clear();
        bind.pending_view_key.clear();
        bind.pending_viewport.reset();
      }

      for (const auto &raw_patch : bind.pending_patches) {
        const auto *patch_env = protocol::decode_client_envelope(raw_patch);
        if (patch_env != nullptr &&
            patch_env->payload_type() ==
                protocol::ClientMessage::ApplyDomPatch) {
          if (const auto *patch = patch_env->payload_as_ApplyDomPatch()) {
            doc.apply_dom_patch(*patch);
          }
        }
      }
      bind.pending_patches.clear();

      if (bind.mode == protocol::SurfaceMode::Document && doc.has_document()) {
        (void)doc.ensure_display_list();
        (void)doc.ensure_presentation_snapshot();
      }
    }

    if (req->frame_token() != 0) {
      flatbuffers::FlatBufferBuilder b(64);
      const auto fd =
          protocol::CreateFrameDone(b, sid, req->frame_token(), now_ns);
      push_server_envelope(out_routed, sid, b,
                           protocol::ServerMessage::FrameDone, fd.Union());
    }
    return true;
  }

  case protocol::ClientMessage::AckConfigure:
    return true;

  case protocol::ClientMessage::Ping: {
    if (const auto *ping = env->payload_as_Ping()) {
      flatbuffers::FlatBufferBuilder b(64);
      const auto pong = protocol::CreatePong(b, ping->timestamp_ns());
      push_server_envelope(out_routed, 0, b, protocol::ServerMessage::Pong,
                           pong.Union());
    }
    return true;
  }

  case protocol::ClientMessage::SubmitStateSnapshot: {
    const auto *req = env->payload_as_SubmitStateSnapshot();
    if (req == nullptr) {
      return false;
    }
    const auto key = std::make_pair(req->snapshot_id(), req->surface_id());
    auto it = std::find(m_OutstandingSnapshots.begin(),
                        m_OutstandingSnapshots.end(), key);
    if (it == m_OutstandingSnapshots.end()) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::InvalidSurface,
                 "Unsolicited SubmitStateSnapshot");
      return false;
    }
    m_OutstandingSnapshots.erase(it);

    SubmittedStateSnapshot sub;
    sub.snapshot_id = req->snapshot_id();
    sub.surface_id = req->surface_id();
    sub.status = req->status();
    if (req->schema_version()) {
      sub.schema_version = req->schema_version()->str();
    }
    if (req->state_bytes() && req->state_bytes()->size() > 0) {
      sub.state_bytes.assign(req->state_bytes()->begin(),
                             req->state_bytes()->end());
    } else if (req->state_handle_index() >= 0 && req->state_size() > 0) {
      constexpr std::uint64_t kMaxStateShmBytes = 16 * 1024 * 1024;
      const auto hidx = static_cast<std::size_t>(req->state_handle_index());
      if (req->state_size() <= kMaxStateShmBytes &&
          hidx < packet.handles.size() && packet.handles[hidx].valid() &&
          m_ShmAllocator) {
        auto region = m_ShmAllocator->map(
            std::move(packet.handles[hidx]),
            static_cast<std::size_t>(req->state_size()), false);
        if (region.valid() &&
            region.size() >= static_cast<std::size_t>(req->state_size())) {
          sub.state_bytes.assign(
              region.data(),
              region.data() + static_cast<std::size_t>(req->state_size()));
        }
      }
    }
    if (req->restore_command()) {
      sub.restore_command = req->restore_command()->str();
    }
    m_SubmittedSnapshots.push_back(std::move(sub));
    return true;
  }

  case protocol::ClientMessage::OpenObject: {
    const auto *req = env->payload_as_OpenObject();
    if (req == nullptr || req->target_uri() == nullptr ||
        req->target_uri()->size() == 0) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::MalformedMessage,
                 "OpenObject requires non-empty target_uri");
      return false;
    }
    ObjectOpenRequest open_req;
    open_req.client = client;
    open_req.target_uri = req->target_uri()->str();
    if (req->mime_type()) {
      open_req.mime_type = req->mime_type()->str();
    }
    if (req->preferred_app_id()) {
      open_req.preferred_app_id = req->preferred_app_id()->str();
    }
    m_ObjectOpenRequests.push_back(std::move(open_req));
    return true;
  }

  case protocol::ClientMessage::PublishShellItem: {
    const auto *req = env->payload_as_PublishShellItem();
    constexpr std::size_t kMaxId = 64;
    constexpr std::size_t kMaxText = 96;
    if (req == nullptr || req->item_id() == nullptr ||
        req->item_id()->size() == 0 || req->item_id()->size() > kMaxId) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::MalformedMessage,
                 "PublishShellItem requires an item_id of 1-64 bytes");
      return false;
    }
    auto clip = [](const flatbuffers::String *s) {
      return clip_utf8(s ? s->str() : std::string(), kMaxText);
    };
    ShellItemUpdate up;
    up.client = client;
    up.item_id = req->item_id()->str();
    up.quick_settings = req->slot() == protocol::ShellItemSlot::QuickSettings;
    up.icon = clip(req->icon());
    up.label = clip(req->label());
    up.value = clip(req->value());
    up.active = req->active();
    up.remove = req->remove();
    m_ShellItemUpdates.push_back(std::move(up));
    return true;
  }

  case protocol::ClientMessage::RequestFilePick: {
    const auto *req = env->payload_as_RequestFilePick();
    if (req == nullptr) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::MalformedMessage,
                 "RequestFilePick is empty");
      return false;
    }
    FilePickMessage m;
    m.client = client;
    m.request_id = req->request_id();
    m.title = req->title() ? clip_utf8(req->title()->str(), 96) : std::string();
    if (req->accept()) {
      for (const auto *a : *req->accept()) {
        if (a != nullptr && a->size() > 0 && a->size() <= 64 && m.accept.size() < 16) {
          m.accept.push_back(a->str());
        }
      }
    }
    m.folder = req->folder();
    m_FilePickMessages.push_back(std::move(m));
    return true;
  }

  case protocol::ClientMessage::CompleteFilePick: {
    const auto *req = env->payload_as_CompleteFilePick();
    if (req == nullptr || req->token() == nullptr || req->token()->size() > 128) {
      push_error(out_routed, seq, protocol::ProtocolErrorCode::MalformedMessage,
                 "CompleteFilePick requires a token");
      return false;
    }
    FilePickMessage m;
    m.client = client;
    m.complete = true;
    m.token = req->token()->str();
    if (req->uri() != nullptr && req->uri()->size() <= 4096) m.uri = req->uri()->str();
    m_FilePickMessages.push_back(std::move(m));
    return true;
  }

  case protocol::ClientMessage::NONE:
  default:
    return false;
  }
}

bool RasterEngine::supports_state_persistence(SurfaceId id) const noexcept {
  const auto *win = m_Scene.find_window(id);
  if (win == nullptr || win->origin != ClientOrigin::Giraffa) {
    return false;
  }
  auto it = m_Bindings.find(id);
  return it != m_Bindings.end() && it->second.state_persistence;
}

std::vector<SurfaceId>
RasterEngine::request_state_snapshots(std::uint64_t snapshot_id,
                                      const std::vector<SurfaceId> &surfaces,
                                      protocol::SnapshotReason reason) {
  std::vector<SurfaceId> asked;
  for (const SurfaceId sid : surfaces) {
    if (!supports_state_persistence(sid)) {
      continue; // Ephemeral (Wayland / internal / non-opted-in) surface.
    }
    flatbuffers::FlatBufferBuilder b(96);
    const auto rq =
        protocol::CreateRequestStateSnapshot(b, snapshot_id, sid, reason);
    push_server_envelope(m_PendingOut, sid, b,
                         protocol::ServerMessage::RequestStateSnapshot,
                         rq.Union());
    m_OutstandingSnapshots.emplace_back(snapshot_id, sid);
    asked.push_back(sid);
  }
  return asked;
}

void RasterEngine::cancel_state_snapshot(std::uint64_t snapshot_id) {
  std::erase_if(m_OutstandingSnapshots,
                [&](const auto &o) { return o.first == snapshot_id; });
}

std::vector<SubmittedStateSnapshot> RasterEngine::take_submitted_snapshots() {
  return std::exchange(m_SubmittedSnapshots, {});
}

void RasterEngine::queue_window_restore(PendingWindowRestore restore) {
  if (!restore.app_id.empty()) {
    m_PendingRestores.push_back(std::move(restore));
  }
}

void RasterEngine::clear_pending_restores() noexcept {
  m_PendingRestores.clear();
}

std::size_t RasterEngine::pending_restore_count() const noexcept {
  return m_PendingRestores.size();
}

std::vector<SceneWindowAction> RasterEngine::take_pending_chrome_actions() {
  std::vector<SceneWindowAction> out;
  out.swap(m_PendingChromeActions);
  return out;
}

std::vector<ObjectOpenRequest> RasterEngine::take_object_open_requests() {
  std::vector<ObjectOpenRequest> out;
  out.swap(m_ObjectOpenRequests);
  return out;
}

bool RasterEngine::notify_presentation_mode(
    SurfaceId id, protocol::SurfacePresentationMode mode) {
  auto *win = m_Scene.find_window(id);
  if (win == nullptr || win->origin != ClientOrigin::Giraffa) {
    return false;
  }
  if (win->content) {
    win->content->set_presentation_mode(mode);
  }
  flatbuffers::FlatBufferBuilder b(64);
  const auto pm = protocol::CreatePresentationModeChanged(b, id, mode);
  push_server_envelope(m_PendingOut, id, b,
                       protocol::ServerMessage::PresentationModeChanged,
                       pm.Union());
  return true;
}

bool RasterEngine::notify_app_status(SurfaceId id,
                                     const std::vector<std::string> &running,
                                     const std::vector<std::string> &on_desktop,
                                     const std::vector<std::string> &recent) {
  auto *win = m_Scene.find_window(id);
  if (win == nullptr || win->origin != ClientOrigin::Giraffa) {
    return false;
  }
  flatbuffers::FlatBufferBuilder b(256);
  const auto r = b.CreateVectorOfStrings(running);
  const auto d = b.CreateVectorOfStrings(on_desktop);
  const auto rc = b.CreateVectorOfStrings(recent);
  const auto msg = protocol::CreateAppStatusChanged(b, id, r, d, rc);
  push_server_envelope(m_PendingOut, id, b,
                       protocol::ServerMessage::AppStatusChanged, msg.Union());
  return true;
}

void RasterEngine::destroy_surface_host(SurfaceId id) {
  m_Bindings.erase(id);
  std::erase_if(m_OutstandingSnapshots, [&](const auto &o) {
    return o.second == id;
  });
  for (auto it = m_ActiveTransfers.begin(); it != m_ActiveTransfers.end();) {
    if (it->second.source_surface_id == id ||
        it->second.target_surface_id == id) {
      it = m_ActiveTransfers.erase(it);
    } else {
      ++it;
    }
  }
  m_Scene.destroy_window(id);
}

void RasterEngine::notify_surface_closed(SurfaceId id) {
  auto *win = m_Scene.find_window(id);
  if (win == nullptr || win->origin != ClientOrigin::Giraffa) {
    return;
  }
  flatbuffers::FlatBufferBuilder b(64);
  const auto cl = protocol::CreateSurfaceClosed(b, id);
  push_server_envelope(m_PendingOut, id, b,
                       protocol::ServerMessage::SurfaceClosed, cl.Union());
}

void RasterEngine::sync_native_configures(std::vector<RoutedPacket> &out_routed) {
  for (auto &[sid, bind] : m_Bindings) {
    const auto *w = m_Scene.find_window(sid);
    if (w == nullptr || w->origin != ClientOrigin::Giraffa ||
        w->role == protocol::SurfaceRole::Desktop) {
      continue;
    }
    const RectF cr = w->content_rect_local();
    const auto cw = static_cast<std::uint32_t>(std::max(1.0f, std::round(cr.width)));
    const auto ch = static_cast<std::uint32_t>(std::max(1.0f, std::round(cr.height)));
    if (!bind.has_last_cfg) {
      // The client knows what it asked for. It is told at once when it got
      // another room, as with a title bar in the same window.
      bind.has_last_cfg = true;
      bind.last_cfg_focused = w->focused;
      bind.last_cfg_maximized = w->maximized;
    }
    if (bind.last_cfg_w == cw && bind.last_cfg_h == ch &&
        bind.last_cfg_focused == w->focused &&
        bind.last_cfg_maximized == w->maximized) {
      continue;
    }
    bind.last_cfg_w = cw;
    bind.last_cfg_h = ch;
    bind.last_cfg_focused = w->focused;
    bind.last_cfg_maximized = w->maximized;

    flatbuffers::FlatBufferBuilder b(128);
    const protocol::Size sz(cw, ch);
    std::uint32_t states = 0;
    if (w->focused) {
      states |= static_cast<std::uint32_t>(
          protocol::SurfaceStateFlag::Activated);
    }
    if (w->maximized) {
      states |= static_cast<std::uint32_t>(
          protocol::SurfaceStateFlag::Maximized);
    }
    const auto cfg = protocol::CreateConfigureSurface(
        b, sid, m_NextServerSeq, &sz, w->scale_factor, states);
    push_server_envelope(out_routed, sid, b,
                         protocol::ServerMessage::ConfigureSurface,
                         cfg.Union());
  }
}

std::vector<ShellItemUpdate> RasterEngine::take_shell_item_updates() {
  std::vector<ShellItemUpdate> out;
  out.swap(m_ShellItemUpdates);
  return out;
}

void RasterEngine::notify_shell_item_activated(ClientId client,
                                               std::string_view item_id) {
  if (client == 0) {
    return; // in-process publishers have no connection to notify
  }
  flatbuffers::FlatBufferBuilder b(64 + item_id.size());
  const auto id = b.CreateString(item_id.data(), item_id.size());
  const auto msg = protocol::CreateShellItemActivated(b, id);
  push_server_envelope(m_PendingOut, 0, b,
                       protocol::ServerMessage::ShellItemActivated, msg.Union());
  m_PendingOut.back().destination_client = client;
}

std::vector<FilePickMessage> RasterEngine::take_file_pick_messages() {
  std::vector<FilePickMessage> out;
  out.swap(m_FilePickMessages);
  return out;
}

void RasterEngine::notify_file_picked(ClientId client, std::uint64_t request_id,
                                      std::string_view uri) {
  if (client == 0) {
    return;
  }
  flatbuffers::FlatBufferBuilder b(64 + uri.size());
  const auto u = b.CreateString(uri.data(), uri.size());
  const auto msg = protocol::CreateFilePicked(b, request_id, u);
  push_server_envelope(m_PendingOut, 0, b, protocol::ServerMessage::FilePicked, msg.Union());
  m_PendingOut.back().destination_client = client;
}

void RasterEngine::notify_settings_changed(ClientId client, std::string_view page_id) {
  if (client == 0) {
    return;
  }
  flatbuffers::FlatBufferBuilder b(64 + page_id.size());
  const auto id = b.CreateString(page_id.data(), page_id.size());
  const auto msg = protocol::CreateSettingsChanged(b, id);
  push_server_envelope(m_PendingOut, 0, b, protocol::ServerMessage::SettingsChanged,
                       msg.Union());
  m_PendingOut.back().destination_client = client;
}

void RasterEngine::drain_pending_outgoing(std::vector<RoutedPacket> &out) {
  for (auto &rp : m_PendingOut) {
    out.push_back(std::move(rp));
  }
  m_PendingOut.clear();
}

void RasterEngine::serialize_scene_events(
    const std::vector<SceneEvent> &scene_events,
    std::vector<RoutedPacket> &out_routed, std::uint64_t now_ns) {
  for (const auto &ev : scene_events) {
    std::visit(
        [&](const auto &e) {
          using T = std::decay_t<decltype(e)>;
          if constexpr (std::is_same_v<T, SceneUiEvent>) {
            flatbuffers::FlatBufferBuilder b(128);
            const auto tid = b.CreateString(e.event.target_id);
            const auto val = e.event.value.empty()
                                 ? flatbuffers::Offset<flatbuffers::String>{}
                                 : b.CreateString(e.event.value);
            const protocol::PointF pos(e.event.local_x, e.event.local_y);
            const auto msg = protocol::CreateUiEvent(
                b, e.surface_id, now_ns, e.event.kind, tid, val, &pos,
                e.event.modifiers);
            push_server_envelope(out_routed, e.surface_id, b,
                                 protocol::ServerMessage::UiEvent, msg.Union());
          } else if constexpr (std::is_same_v<T, SceneTitlebarWidgetActivated>) {
            flatbuffers::FlatBufferBuilder b(128);
            const auto wid = b.CreateString(e.widget_id);
            const auto msg =
                protocol::CreateTitlebarWidgetActivated(b, e.surface_id, wid);
            push_server_envelope(
                out_routed, e.surface_id, b,
                protocol::ServerMessage::TitlebarWidgetActivated, msg.Union());
          } else if constexpr (std::is_same_v<T, ScenePresentationPicked>) {
            flatbuffers::FlatBufferBuilder b(256);
            const auto pres_off = build_presentation_fb(b, e.object);
            const auto from_off =
                e.translated_from_type.empty()
                    ? flatbuffers::Offset<flatbuffers::String>{}
                    : b.CreateString(e.translated_from_type);
            const auto msg = protocol::CreatePresentationPicked(
                b, e.target_surface_id, e.expectation_id, e.source_surface_id,
                pres_off, from_off);
            push_server_envelope(out_routed, e.target_surface_id, b,
                                 protocol::ServerMessage::PresentationPicked,
                                 msg.Union());
          } else if constexpr (std::is_same_v<T, ScenePresentationDrop>) {
            const TransferId xfer_id = m_NextTransferId++;
            m_ActiveTransfers[xfer_id] = ActiveTransfer{
                xfer_id, e.source_surface_id, e.target_surface_id,
                e.object.object_uri};
            flatbuffers::FlatBufferBuilder b(256);
            const auto target_el = b.CreateString(e.target_element_id);
            const auto pres_off = build_presentation_fb(b, e.object);
            const protocol::PointF lpos(e.local_x, e.local_y);
            const auto msg = protocol::CreatePresentationDropped(
                b, xfer_id, e.target_surface_id, target_el, e.source_surface_id,
                pres_off, &lpos);
            push_server_envelope(out_routed, e.target_surface_id, b,
                                 protocol::ServerMessage::PresentationDropped,
                                 msg.Union());
          } else if constexpr (std::is_same_v<T, SceneWindowConfigured>) {
            if (auto it = m_Bindings.find(e.surface_id); it != m_Bindings.end()) {
              it->second.has_last_cfg = true;
              it->second.last_cfg_w = e.content_width;
              it->second.last_cfg_h = e.content_height;
              it->second.last_cfg_focused = e.focused;
              it->second.last_cfg_maximized = e.maximized;
            }
            flatbuffers::FlatBufferBuilder b(128);
            const protocol::Size sz(e.content_width, e.content_height);
            std::uint32_t states = 0;
            if (e.focused) {
              states |= static_cast<std::uint32_t>(
                  protocol::SurfaceStateFlag::Activated);
            }
            if (e.maximized) {
              states |= static_cast<std::uint32_t>(
                  protocol::SurfaceStateFlag::Maximized);
            }
            const auto cfg = protocol::CreateConfigureSurface(
                b, e.surface_id, m_NextServerSeq, &sz, e.scale_factor, states);
            push_server_envelope(out_routed, e.surface_id, b,
                                 protocol::ServerMessage::ConfigureSurface,
                                 cfg.Union());
          } else if constexpr (std::is_same_v<T, SceneWindowAction>) {
            if (e.action == WindowChromeAction::Close) {
              flatbuffers::FlatBufferBuilder b(64);
              const auto closed =
                  protocol::CreateSurfaceClosed(b, e.surface_id);
              push_server_envelope(out_routed, e.surface_id, b,
                                   protocol::ServerMessage::SurfaceClosed,
                                   closed.Union());
            } else if (e.action == WindowChromeAction::CloseTab) {
              flatbuffers::FlatBufferBuilder b(96);
              const auto wid = b.CreateString("wm-close-tab");
              const auto msg = protocol::CreateTitlebarWidgetActivated(
                  b, e.surface_id, wid);
              push_server_envelope(
                  out_routed, e.surface_id, b,
                  protocol::ServerMessage::TitlebarWidgetActivated,
                  msg.Union());
            } else if (e.action == WindowChromeAction::ToggleMaximize ||
                       e.action == WindowChromeAction::MorphToWidget) {
              // Handled directly as typed ShellHookEvent by the WM / SessionManager;
              // never broadcast as a synthetic UiEvent over client IPC.
            }
          } else if constexpr (std::is_same_v<T, SceneActionInvoked>) {
            flatbuffers::FlatBufferBuilder b(256);
            const auto aid_off = b.CreateString(e.action_id);
            const auto pres_off = build_presentation_fb(b, e.object);
            const auto msg = protocol::CreatePresentationActionInvoked(
                b, aid_off, pres_off, e.source_surface_id);
            const SurfaceId dst_surf =
                (e.owner_client_id == 0) ? m_DesktopSurfaceId : 0;
            const std::size_t idx = out_routed.size();
            push_server_envelope(
                out_routed, dst_surf, b,
                protocol::ServerMessage::PresentationActionInvoked, msg.Union());
            if (e.owner_client_id != 0 && idx < out_routed.size()) {
              out_routed[idx].destination_client = e.owner_client_id;
            }
          } else if constexpr (std::is_same_v<T, SceneFocusChanged>) {
            flatbuffers::FlatBufferBuilder b(96);
            const auto fev = protocol::CreateFocusEvent(b, e.focused);
            const auto in = protocol::CreateInputEvent(
                b, e.surface_id, now_ns, protocol::RawInputPayload::FocusEvent,
                fev.Union());
            push_server_envelope(out_routed, e.surface_id, b,
                                 protocol::ServerMessage::InputEvent,
                                 in.Union());
          } else if constexpr (std::is_same_v<T, SceneRawInputEvent>) {
            flatbuffers::FlatBufferBuilder b(128);
            std::visit(
                [&](const auto &raw) {
                  using R = std::decay_t<decltype(raw)>;
                  if constexpr (std::is_same_v<R, input::PointerMoveEvent>) {
                    const protocol::PointF p(raw.x, raw.y);
                    const auto pm =
                        protocol::CreatePointerMove(b, &p, raw.modifiers);
                    const auto in = protocol::CreateInputEvent(
                        b, e.surface_id,
                        raw.timestamp_ns ? raw.timestamp_ns : now_ns,
                        protocol::RawInputPayload::PointerMove, pm.Union());
                    push_server_envelope(out_routed, e.surface_id, b,
                                         protocol::ServerMessage::InputEvent,
                                         in.Union());
                  } else if constexpr (std::is_same_v<
                                           R, input::PointerButtonEvent>) {
                    const protocol::PointF p(raw.x, raw.y);
                    const auto st =
                        (raw.action == input::ButtonAction::Pressed)
                            ? protocol::ButtonState::Pressed
                            : protocol::ButtonState::Released;
                    const auto pb = protocol::CreatePointerButton(
                        b, raw.button, st, &p, raw.modifiers);
                    const auto in = protocol::CreateInputEvent(
                        b, e.surface_id,
                        raw.timestamp_ns ? raw.timestamp_ns : now_ns,
                        protocol::RawInputPayload::PointerButton, pb.Union());
                    push_server_envelope(out_routed, e.surface_id, b,
                                         protocol::ServerMessage::InputEvent,
                                         in.Union());
                  } else if constexpr (std::is_same_v<
                                           R, input::PointerScrollEvent>) {
                    const protocol::PointF p(raw.x, raw.y);
                    const auto ps = protocol::CreatePointerScroll(
                        b, raw.delta_x, raw.delta_y, &p, raw.modifiers);
                    const auto in = protocol::CreateInputEvent(
                        b, e.surface_id,
                        raw.timestamp_ns ? raw.timestamp_ns : now_ns,
                        protocol::RawInputPayload::PointerScroll, ps.Union());
                    push_server_envelope(out_routed, e.surface_id, b,
                                         protocol::ServerMessage::InputEvent,
                                         in.Union());
                  } else if constexpr (std::is_same_v<R, input::KeyInputEvent>) {
                    const auto ks =
                        (raw.action == input::KeyAction::Released)
                            ? protocol::KeyState::Released
                            : (raw.action == input::KeyAction::Repeat
                                   ? protocol::KeyState::Repeat
                                   : protocol::KeyState::Pressed);
                    const auto ke = protocol::CreateKeyEvent(
                        b, raw.scancode, raw.keysym, ks, raw.modifiers,
                        static_cast<std::uint16_t>(raw.key));
                    const auto in = protocol::CreateInputEvent(
                        b, e.surface_id,
                        raw.timestamp_ns ? raw.timestamp_ns : now_ns,
                        protocol::RawInputPayload::KeyEvent, ke.Union());
                    push_server_envelope(out_routed, e.surface_id, b,
                                         protocol::ServerMessage::InputEvent,
                                         in.Union());
                  } else if constexpr (std::is_same_v<R,
                                                      input::TextInputEvent>) {
                    const auto u = b.CreateString(raw.utf8);
                    const auto ti = protocol::CreateTextInput(b, u);
                    const auto in = protocol::CreateInputEvent(
                        b, e.surface_id,
                        raw.timestamp_ns ? raw.timestamp_ns : now_ns,
                        protocol::RawInputPayload::TextInput, ti.Union());
                    push_server_envelope(out_routed, e.surface_id, b,
                                         protocol::ServerMessage::InputEvent,
                                         in.Union());
                  }
                },
                e.event);
          }
        },
        ev);
  }
}

void RasterEngine::process_input(const input::InputEvent &event,
                                 std::vector<RoutedPacket> &out_events,
                                 std::uint64_t now_ns) {
  serialize_scene_events(m_Scene.process_input(event), out_events, now_ns);
}

void RasterEngine::emit_scene_events(const std::vector<SceneEvent> &events,
                                     std::vector<RoutedPacket> &out_events,
                                     std::uint64_t now_ns) {
  serialize_scene_events(events, out_events, now_ns);
}

void RasterEngine::dispatch_pointer_move(float x, float y,
                                         std::uint32_t modifiers,
                                         std::vector<ipc::Packet> &out_events,
                                         std::uint64_t now_ns) {
  std::vector<RoutedPacket> routed;
  serialize_scene_events(m_Scene.dispatch_pointer_move(x, y, modifiers), routed,
                         now_ns);
  for (auto &rp : routed) {
    out_events.push_back(std::move(rp.packet));
  }
}

void RasterEngine::dispatch_pointer_button(std::uint32_t button, bool pressed,
                                           float x, float y,
                                           std::uint32_t modifiers,
                                           std::vector<ipc::Packet> &out_events,
                                           std::uint64_t now_ns) {
  std::vector<RoutedPacket> routed;
  dispatch_pointer_button_routed(button, pressed, x, y, modifiers, routed,
                                 now_ns);
  for (auto &rp : routed) {
    out_events.push_back(std::move(rp.packet));
  }
}

void RasterEngine::dispatch_pointer_button_routed(
    std::uint32_t button, bool pressed, float x, float y,
    std::uint32_t modifiers, std::vector<RoutedPacket> &out_events,
    std::uint64_t now_ns) {
  serialize_scene_events(
      m_Scene.dispatch_pointer_button(button, pressed, x, y, modifiers),
      out_events, now_ns);
}

bool RasterEngine::drop_drag(float x, float y,
                             std::vector<RoutedPacket> &out_events) {
  auto dropped_opt = m_Scene.drop_drag(x, y);
  if (!dropped_opt.has_value()) {
    return false;
  }
  const auto &drop = *dropped_opt;
  const TransferId xfer_id = m_NextTransferId++;
  m_ActiveTransfers[xfer_id] = ActiveTransfer{
      xfer_id, drop.source_surface_id, drop.target_surface_id,
      drop.object.object_uri};

  flatbuffers::FlatBufferBuilder b(256);
  const auto target_el = b.CreateString(drop.target_element_id);
  const auto pres_off = build_presentation_fb(b, drop.object);
  const protocol::PointF lpos(drop.local_x, drop.local_y);
  const auto msg = protocol::CreatePresentationDropped(
      b, xfer_id, drop.target_surface_id, target_el, drop.source_surface_id,
      pres_off, &lpos);
  push_server_envelope(out_events, drop.target_surface_id, b,
                       protocol::ServerMessage::PresentationDropped,
                       msg.Union());
  return true;
}

} // namespace giraffa::raster
