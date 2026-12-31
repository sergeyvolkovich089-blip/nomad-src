#include <giraffa/objects/datatype_registry.hxx>

#include <algorithm>
#include <cstring>

namespace giraffa::objects {

DatatypeRegistry::DatatypeRegistry(
    std::shared_ptr<const IDynamicLibraryLoader> loader)
    : m_Loader(std::move(loader)) {}

bool DatatypeRegistry::register_vtable(const GiraffaDatatypeVTable *vtable,
                                       std::string module_path,
                                       std::shared_ptr<IDynamicLibrary> library) {
  if (vtable == nullptr ||
      vtable->abi_version != GIRAFFA_DATATYPE_ABI_VERSION ||
      vtable->id == nullptr || vtable->id[0] == '\0' ||
      vtable->mime_type == nullptr || vtable->mime_type[0] == '\0' ||
      vtable->sniff == nullptr) {
    return false;
  }

  LoadedDatatype dt;
  dt.id = vtable->id;
  dt.name = (vtable->name && vtable->name[0] != '\0') ? vtable->name : dt.id;
  dt.mime_type = vtable->mime_type;
  dt.superclass =
      (vtable->superclass && vtable->superclass[0] != '\0')
          ? vtable->superclass
          : "giraffa/fs.file";
  if (vtable->extension_hint) {
    dt.extension_hint = vtable->extension_hint;
  }
  dt.module_path = std::move(module_path);
  dt.vtable = vtable;
  dt.library = std::move(library);

  // Replace existing datatype with the same id (supports hot override).
  m_Datatypes.erase(
      std::remove_if(m_Datatypes.begin(), m_Datatypes.end(),
                     [&](const LoadedDatatype &x) { return x.id == dt.id; }),
      m_Datatypes.end());
  m_Datatypes.push_back(std::move(dt));
  return true;
}

bool DatatypeRegistry::load_module(std::string_view path,
                                   std::string *out_error) {
  if (!m_Loader) {
    if (out_error) *out_error = "no IDynamicLibraryLoader configured";
    return false;
  }
  auto lib = m_Loader->open(path, out_error);
  if (!lib) {
    return false;
  }
  void *sym = lib->symbol(GIRAFFA_DATATYPE_QUERY_SYMBOL);
  if (sym == nullptr) {
    if (out_error) *out_error = "missing giraffa_datatype_query symbol";
    return false;
  }
  GiraffaDatatypeQueryFn query_fn = nullptr;
  static_assert(sizeof(query_fn) == sizeof(sym));
  std::memcpy(&query_fn, &sym, sizeof(query_fn));
  const GiraffaDatatypeVTable *vt = query_fn();
  if (vt == nullptr) {
    if (out_error) *out_error = "giraffa_datatype_query returned null";
    return false;
  }
  if (vt->abi_version != GIRAFFA_DATATYPE_ABI_VERSION) {
    if (out_error) *out_error = "incompatible datatype ABI version";
    return false;
  }
  std::shared_ptr<IDynamicLibrary> shared_lib(std::move(lib));
  if (!register_vtable(vt, std::string(path), std::move(shared_lib))) {
    if (out_error) *out_error = "invalid datatype vtable fields";
    return false;
  }
  return true;
}

void DatatypeRegistry::register_subtypes_into(TypeRegistry &types) const {
  for (const auto &dt : m_Datatypes) {
    if (!dt.mime_type.empty() && !dt.superclass.empty() &&
        dt.mime_type != dt.superclass) {
      types.register_subtype(dt.mime_type, dt.superclass);
    }
  }
}

const LoadedDatatype *DatatypeRegistry::identify(
    std::span<const std::uint8_t> bytes) const noexcept {
  if (bytes.empty()) {
    return nullptr;
  }
  for (auto it = m_Datatypes.rbegin(); it != m_Datatypes.rend(); ++it) {
    if (it->vtable && it->vtable->sniff &&
        it->vtable->sniff(bytes.data(), bytes.size()) != 0) {
      return &(*it);
    }
  }
  return nullptr;
}

const LoadedDatatype *
DatatypeRegistry::find(std::string_view id_or_mime) const noexcept {
  for (const auto &dt : m_Datatypes) {
    if (dt.id == id_or_mime || dt.mime_type == id_or_mime) {
      return &dt;
    }
  }
  return nullptr;
}

std::optional<DecodedRgba>
DatatypeRegistry::decode_rgba(const LoadedDatatype &dt,
                              std::span<const std::uint8_t> bytes) {
  if (dt.vtable == nullptr || dt.vtable->decode_rgba == nullptr ||
      bytes.empty()) {
    return std::nullopt;
  }
  DecodedRgba out;
  auto alloc_cb = [](size_t n, void *ctx) noexcept -> uint8_t * {
    constexpr size_t kMaxDecodedBytes = 256ULL * 1024ULL * 1024ULL;
    if (n == 0 || n > kMaxDecodedBytes) {
      return nullptr;
    }
    try {
      auto *vec = static_cast<std::vector<std::uint8_t> *>(ctx);
      vec->resize(n);
      return vec->empty() ? nullptr : vec->data();
    } catch (...) {
      return nullptr;
    }
  };
  uint32_t w = 0, h = 0;
  if (dt.vtable->decode_rgba(bytes.data(), bytes.size(), &w, &h, alloc_cb,
                             &out.rgba) == 0 ||
      w == 0 || h == 0 ||
      out.rgba.size() < static_cast<std::size_t>(w) * h * 4U) {
    return std::nullopt;
  }
  out.width = w;
  out.height = h;
  return out;
}

std::string DatatypeRegistry::summarize(const LoadedDatatype &dt,
                                        std::span<const std::uint8_t> bytes) {
  if (dt.vtable == nullptr || dt.vtable->summarize == nullptr ||
      bytes.empty()) {
    return {};
  }
  char buf[512];
  const size_t n =
      dt.vtable->summarize(bytes.data(), bytes.size(), buf, sizeof(buf));
  if (n == 0) {
    return {};
  }
  return std::string(buf, std::min<size_t>(n, sizeof(buf) - 1));
}

} // namespace giraffa::objects
