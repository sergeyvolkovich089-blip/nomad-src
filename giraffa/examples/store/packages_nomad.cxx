// The package manager on Nomad: srv-pkg.
#include "packages.hxx"

#include <nomad.h>
#include <nomad/fsc.h>
#include <nomad/fsfile.h>
#include <nomad/pkg.h>
#include <nomad/proto/fs.h>

#include <algorithm>
#include <cstdlib>

namespace giraffa::store {

using foundation::Error;
using foundation::Result;

namespace {

// Beside foundation::windows (toolkit/foundation/src/nomad_windows.hxx).
constexpr std::uint64_t kPackagesWindow = 0x5C2200000000;
constexpr std::uint64_t kFilesWindow = 0x5C2300000000;
constexpr unsigned kLookMs = 40;

Error words(std::int64_t status) {
  using Kind = Error::Kind;
  switch (status) {
  case NM_PKG_E_DENIED: return {Kind::Denied, "Only an administrator can do this"};
  case NM_PKG_E_NOT_FOUND: return {Kind::NotFound, "There is no such package"};
  case NM_PKG_E_BAD_ARCHIVE: return {Kind::BadData, "The package is damaged"};
  case NM_PKG_E_BAD_SIG: return {Kind::Denied, "It is signed by nobody this system trusts"};
  case NM_PKG_E_REVOKED: return {Kind::Denied, "Its author's key was revoked"};
  case NM_PKG_E_MISSING_DEP: return {Kind::NotFound, "Something it needs is missing"};
  case NM_PKG_E_CONFLICT: return {Kind::Exists, "Something else is in its place"};
  case NM_PKG_E_NEEDED: return {Kind::Refused, "Another program needs it"};
  case NM_PKG_E_CANCELLED: return {Kind::Cancelled, "Cancelled"};
  case NM_PKG_E_NO_FS: return {Kind::Io, "The package manager was started anew. Open the store again"};
  case NM_PKG_E_NO_STORE:
  case NM_PKG_E_BAD_STORE: return {Kind::Io, "The packages of this system cannot be read"};
  default: return {Kind::Unknown, status < 0 ? "The package manager does not answer" : "The package manager refused", status < 0 ? "" : std::to_string(status)};
  }
}

class NomadPackages final : public IPackages {
public:
  ~NomadPackages() override {
    if (m_Open) nm_pkg_close(&m_Packages);
    if (m_FilesOpen) nm_fs_disconnect(&m_Files);
  }

  May may() const override {
    switch (nm_pkg_may()) {
    case NM_PKG_MAY_CHANGE: return May::Change;
    case NM_PKG_MAY_LOOK: return May::Look;
    default: return May::Nothing;
    }
  }

  Result<std::string> repositories() override { return ask(NM_PKG_OP_SOURCES, 0, nullptr); }
  Result<std::string> installed() override { return ask(NM_PKG_OP_LIST, 0, nullptr); }
  Result<std::string> index(const std::string &key) override { return ask(NM_PKG_OP_INDEX, 0, key.c_str()); }

  Result<void> set_repository(const std::string &file, const std::string &url, const std::string &key) override {
    Handles handles(m_Files);
    if (auto given = give({file}, handles); !given) return given;
    std::uint64_t job = 0;
    const auto status = nm_pkg_set_source(&m_Packages, handles.all.front(), url.c_str(), key.c_str(), &job);
    return status == NM_PKG_OK ? follow(job, {}, {}) : words(status);
  }

  Result<void> remove_repository(const std::string &key) override {
    std::uint64_t out[2]{};
    if (!open()) return words(-1);
    const auto status = nm_pkg_call(&m_Packages, NM_PKG_OP_SOURCE_REMOVE, 0, 0, key.c_str(), out);
    return status == NM_PKG_OK ? follow(out[0], {}, {}) : words(status);
  }

  Result<void> change(const std::vector<std::string> &files, const std::vector<std::string> &names,
                      const Progress &progress, const Cancel &cancel) override {
    Handles handles(m_Files);
    if (auto given = give(files, handles); !given) return given;
    std::vector<const char *> out;
    for (const auto &name : names) out.push_back(name.c_str());
    std::uint64_t job = 0;
    const auto status =
        nm_pkg_change(&m_Packages, handles.all.data(), handles.all.size(), out.data(), out.size(), &job);
    return status == NM_PKG_OK ? follow(job, progress, cancel) : words(status);
  }

private:
  /// Files the server reads until the job is over.
  struct Handles {
    explicit Handles(nm_fs &files) : m_Files(files) {}
    ~Handles() {
      for (const auto handle : all) nm_fs_close(&m_Files, handle);
    }
    Handles(const Handles &) = delete;
    std::vector<std::uint64_t> all;

  private:
    nm_fs &m_Files;
  };

  bool open() {
    if (!m_Open) m_Open = nm_pkg_open(&m_Packages, kPackagesWindow) == 0;
    return m_Open;
  }

  /// A server that ended and was started anew has forgotten this program.
  void hang_up() {
    if (m_Open) nm_pkg_close(&m_Packages);
    m_Open = false;
  }

  Result<std::string> ask(std::uint64_t op, std::uint64_t a, const char *query) {
    if (!open()) return words(-1);
    char *text = nullptr;
    auto status = nm_pkg_text(&m_Packages, op, a, query, &text);
    for (int i = 0; i < 100 && status == NM_PKG_E_BUSY; ++i) {
      nm_sleep_ms(kLookMs);
      status = nm_pkg_text(&m_Packages, op, a, query, &text);
    }
    if (status != NM_PKG_OK) {
      if (status < 0) hang_up();
      return words(status);
    }
    std::string out(text);
    std::free(text);
    return out;
  }

  /// Opens files for the server to read.
  Result<void> give(const std::vector<std::string> &files, Handles &handles) {
    if (!open()) return words(-1);
    if (files.empty()) return {};
    if (!m_FilesOpen) {
      m_FilesOpen = nm_fs_connect(&m_Files, kFilesWindow) == 0;
      if (!m_FilesOpen) return Error{Error::Kind::Io, "The files cannot be opened"};
    }
    if (!m_Given) {
      if (const auto status = nm_pkg_attach_fs(&m_Packages); status != NM_PKG_OK) return words(status);
      m_Given = true;
    }
    for (const auto &file : files) {
      std::uint64_t handle = 0;
      if (nm_fs_open(&m_Files, nullptr, file.data(), file.size(), &handle) != NM_FS_OK) {
        return Error{Error::Kind::Io, "The file cannot be opened", file};
      }
      handles.all.push_back(handle);
    }
    return {};
  }

  Result<void> follow(std::uint64_t job, const Progress &progress, const Cancel &cancel) {
    bool told = false;
    for (;;) {
      nm_pkg_job_info info{};
      if (const auto status = nm_pkg_job(&m_Packages, job, &info); status != NM_PKG_OK) {
        if (status < 0) hang_up();
        return words(status);
      }
      if (info.state >= NM_PKG_STATE_DONE) {
        if (info.state == NM_PKG_STATE_DONE) return {};
        if (info.state == NM_PKG_STATE_CANCELLED) return words(NM_PKG_E_CANCELLED);
        auto error = words(static_cast<std::int64_t>(info.status));
        char *text = nullptr; // why, in the server's words
        if (nm_pkg_text(&m_Packages, NM_PKG_OP_JOB_TEXT, job, nullptr, &text) == NM_PKG_OK) {
          error.subject = text;
          while (error.subject.ends_with('\n')) error.subject.pop_back();
        }
        std::free(text);
        return error;
      }
      if (progress) progress(share(info));
      if (cancel && cancel->cancelled() && !told) {
        told = true;
        (void)nm_pkg_call(&m_Packages, NM_PKG_OP_JOB_CANCEL, job, 0, nullptr, nullptr);
      }
      nm_sleep_ms(kLookMs);
    }
  }

  /// READ, CHECK, STORE and STAGE take most of the time; each is a part.
  static double share(const nm_pkg_job_info &info) {
    if (info.state != NM_PKG_STATE_RUNNING) return 0;
    constexpr double kEnds[] = {0, 0.2, 0.4, 0.7, 0.95, 1};
    const auto phase = std::clamp<std::uint64_t>(info.phase, 1, 5);
    const double done = info.total != 0 ? std::min(1.0, static_cast<double>(info.done) / static_cast<double>(info.total)) : 0;
    return kEnds[phase - 1] + (kEnds[phase] - kEnds[phase - 1]) * done;
  }

  nm_pkg m_Packages{};
  nm_fs m_Files{};
  bool m_Open = false;
  bool m_FilesOpen = false;
  bool m_Given = false;
};

} // namespace

std::unique_ptr<IPackages> system_packages() {
  return nm_pkg_may() == NM_PKG_MAY_NOTHING ? nullptr : std::make_unique<NomadPackages>();
}

} // namespace giraffa::store
