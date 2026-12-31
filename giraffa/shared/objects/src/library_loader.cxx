#include <giraffa/objects/library_loader.hxx>

#if defined(__unix__) || defined(__APPLE__)
#include <dlfcn.h>
#define GIRAFFA_HAS_POSIX_DLOPEN 1
#endif

namespace giraffa::objects {

#if defined(GIRAFFA_HAS_POSIX_DLOPEN)
namespace {

class PosixDynamicLibrary final : public IDynamicLibrary {
public:
  PosixDynamicLibrary(void *handle, std::string path) noexcept
      : m_Handle(handle), m_Path(std::move(path)) {}

  ~PosixDynamicLibrary() override {
    if (m_Handle != nullptr) {
      dlclose(m_Handle);
    }
  }

  PosixDynamicLibrary(const PosixDynamicLibrary &) = delete;
  PosixDynamicLibrary &operator=(const PosixDynamicLibrary &) = delete;

  [[nodiscard]] void *symbol(std::string_view name) noexcept override {
    if (m_Handle == nullptr || name.empty()) {
      return nullptr;
    }
    const std::string zname(name);
    return dlsym(m_Handle, zname.c_str());
  }

  [[nodiscard]] std::string_view path() const noexcept override {
    return m_Path;
  }

private:
  void *m_Handle = nullptr;
  std::string m_Path;
};

class PosixLibraryLoader final : public IDynamicLibraryLoader {
public:
  [[nodiscard]] std::string_view loader_name() const noexcept override {
    return "posix-dlopen";
  }

  [[nodiscard]] std::unique_ptr<IDynamicLibrary>
  open(std::string_view path, std::string *out_error) const override {
    if (path.empty()) {
      if (out_error) *out_error = "empty library path";
      return nullptr;
    }
    const std::string zpath(path);
    void *h = dlopen(zpath.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
      if (out_error) {
        const char *err = dlerror();
        *out_error = err ? err : "dlopen failed";
      }
      return nullptr;
    }
    return std::make_unique<PosixDynamicLibrary>(h, zpath);
  }
};

} // namespace

std::unique_ptr<IDynamicLibraryLoader> create_posix_library_loader() {
  return std::make_unique<PosixLibraryLoader>();
}
#else
std::unique_ptr<IDynamicLibraryLoader> create_posix_library_loader() {
  return nullptr;
}
#endif

} // namespace giraffa::objects
