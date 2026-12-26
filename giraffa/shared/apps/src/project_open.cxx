#include <giraffa/apps/launcher.hxx>

#include <algorithm>

namespace giraffa::apps {

#if !defined(GIRAFFA_HAS_POSIX_LAUNCHER)
std::unique_ptr<IAppLauncher> create_posix_launcher() { return nullptr; }
#endif
#if !defined(__nomad__) // nomad_launcher.cxx
std::unique_ptr<IAppLauncher> create_session_launcher() { return create_posix_launcher(); }
#endif

ProjectOpenPlan plan_project_open(const vfs::ProjectSnapshot &snap,
                                  const AppRegistry &registry,
                                  std::string_view display_socket) {
  ProjectOpenPlan plan;
  std::vector<std::string> started_single;

  for (const auto &w : snap.native_windows) {
    if (!w.is_native || w.app_id.empty()) {
      continue;
    }
    const AppManifest *m = registry.find(w.app_id);
    if (m == nullptr) {
      if (std::find(plan.unknown_apps.begin(), plan.unknown_apps.end(),
                    w.app_id) == plan.unknown_apps.end()) {
        plan.unknown_apps.push_back(w.app_id);
      }
      continue;
    }
    if (m->single_instance) {
      if (std::find(started_single.begin(), started_single.end(), m->id) !=
          started_single.end()) {
        continue;
      }
      started_single.push_back(m->id);
    }
    LaunchRequest rq;
    rq.app_id = m->id;
    rq.argv = m->exec; // never w.restore_command: untrusted document data
    if (!display_socket.empty()) {
      rq.env.emplace_back("GIRAFFA_DISPLAY", std::string(display_socket));
    }
    plan.launches.push_back(std::move(rq));
  }
  return plan;
}

std::optional<LaunchRequest>
plan_object_open(std::string_view target_uri, std::string_view mime_type,
                 std::string_view preferred_app_id, const AppRegistry &registry,
                 std::string_view display_socket) {
  if (target_uri.empty()) {
    return std::nullopt;
  }
  const AppManifest *manifest = nullptr;
  if (!preferred_app_id.empty()) {
    manifest = registry.find(preferred_app_id);
  }
  if (manifest == nullptr && !mime_type.empty()) {
    const auto matches = registry.apps_for_type(mime_type);
    if (!matches.empty()) {
      manifest = matches.front();
    }
  }
  if (manifest == nullptr || manifest->exec.empty()) {
    return std::nullopt;
  }

  LaunchRequest rq;
  rq.app_id = manifest->id;
  rq.argv = manifest->exec;
  if (target_uri.starts_with("file://")) {
    const std::string local_path(target_uri.substr(7));
    if (!local_path.empty()) {
      if (manifest->id == "giraffa-filer" && mime_type == "giraffa/fs.dir") {
        rq.argv.push_back("--root");
      }
      rq.argv.push_back(local_path);
    }
  }
  if (!display_socket.empty()) {
    rq.env.emplace_back("GIRAFFA_DISPLAY", std::string(display_socket));
  }
  return rq;
}

} // namespace giraffa::apps
