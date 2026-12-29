#include "store.hxx"

#include <foundation/digest.hxx>
#include <foundation/files.hxx>
#include <foundation/http.hxx>
#include <giraffa/apps/app_registry.hxx>

#include <algorithm>
#include <chrono>
#include <utility>

namespace giraffa::store {

using foundation::CancelFlag;
using foundation::Data;
using foundation::Error;
using foundation::Result;
namespace files = foundation::files;
namespace http = foundation::http;

namespace {

constexpr std::uint64_t kIndexLimit = 1U << 20; // npkg_format::index::INDEX_MAX
constexpr std::uint64_t kPictureLimit = 256U << 10;

bool is_folder(std::string_view address) { return address.starts_with('/'); }

/// The bytes at `at`, a path or an http address.
Result<Data> fetch(const std::string &at, std::uint64_t limit, std::shared_ptr<const CancelFlag> cancel) {
  if (is_folder(at)) return files::read(at, limit);
  auto answer = http::send({.url = at, .limit = limit, .cancel = std::move(cancel)});
  if (!answer) return answer.error();
  if (!answer->good()) {
    return answer->status == 404
               ? Error{Error::Kind::NotFound, "There is nothing at this address", at}
               : Error{Error::Kind::Refused, "The web server answers " + std::to_string(answer->status), at};
  }
  return std::move(answer->body);
}

std::string_view as_text(const Data &bytes) { return {reinterpret_cast<const char *>(bytes.data()), bytes.size()}; }

Result<std::pair<Data, Index>> fetch_index(const std::string &url, std::shared_ptr<const CancelFlag> cancel) {
  auto bytes = fetch(address(url, "index"), kIndexLimit, std::move(cancel));
  if (!bytes) return bytes.error();
  auto index = parse_index(as_text(*bytes));
  if (!index) return Error{Error::Kind::BadData, "This is not a repository", url};
  return std::pair(std::move(*bytes), std::move(*index));
}

/// Files that go when this does.
struct Temporary {
  std::vector<std::string> paths;
  ~Temporary() {
    for (const auto &path : paths) (void)files::remove(path);
  }
};

/// Hands an index over to the package manager, which checks it.
Result<void> give_index(IPackages &packages, const std::string &cache, const std::string &url, const std::string &key,
                        const Data &bytes) {
  if (const auto made = files::make_folder(cache); !made) return made;
  const Temporary file{{files::join(cache, key.substr(0, 16) + ".index")}};
  if (const auto written = files::write(file.paths.front(), bytes); !written) return written;
  return packages.set_repository(file.paths.front(), url, key);
}

/// The id of the app a program shows its window as, or "".
std::string window_of(const std::string &folder) {
  const auto text = files::read_text(files::join(folder, "desktop.giraffa-app"), 64U << 10);
  const auto app = text ? apps::AppManifest::parse(*text) : std::nullopt;
  return app ? app->id : std::string();
}

} // namespace

const Repository *State::repository(std::string_view key) const {
  const auto at = std::ranges::find(repositories, key, &Repository::key);
  return at == repositories.end() ? nullptr : &*at;
}

std::string picture_address(const Entry &entry) {
  return entry.icon.empty() ? std::string() : "store://" + entry.icon_sha256;
}

Store::Store(foundation::RunLoop &loop, std::unique_ptr<IPackages> packages, std::string cache, Listener listener)
    : m_Loop(loop), m_Packages(std::move(packages)), m_Cache(std::move(cache)), m_Listener(std::move(listener)),
      m_Work(1), m_Pictures(1) {
  if (m_Packages) m_State.may = m_Packages->may();
}

Store::~Store() {
  m_Ending->cancel();
  for (auto &[name, task] : m_State.tasks) task.cancel->cancel();
}

void Store::say(std::string note, bool bad) {
  if (!note.empty() && note[0] >= 'a' && note[0] <= 'z') note[0] = static_cast<char>(note[0] - 32);
  m_State.note = std::move(note);
  m_State.note_bad = bad;
  m_Listener.changed();
}

void Store::hush() {
  m_State.note.clear();
  m_State.note_bad = false;
}

/// `job` on the thread that talks to the package manager.
void Store::work(std::function<Result<void>()> job, std::function<void(const Result<void> &)> done) {
  ++m_Busy;
  m_Work.run(m_Loop, std::move(job), [this, done = std::move(done)](Result<void> outcome) {
    --m_Busy;
    done(outcome);
  });
}

// ---- What is here ------------------------------------------------------------

/// Nothing when it is all as in the texts given.
std::optional<Store::Reading> Store::read(IPackages &packages, const std::optional<std::string> &repositories,
                                          const std::optional<std::string> &installed) {
  Reading out;
  const auto sources = packages.repositories(), list = packages.installed();
  if (!sources || !list) {
    out.outcome = !sources ? sources.error() : list.error();
    return out;
  }
  if (*sources == repositories && *list == installed) return std::nullopt;
  out.repositories_text = *sources, out.installed_text = *list;
  out.repositories = parse_repositories(*sources);
  out.installed = parse_installed(*list);
  for (const auto &r : out.repositories) {
    const auto text = packages.index(r.key);
    if (auto index = text ? parse_index(*text) : Result<Index>(text.error())) out.indexes.push_back(std::move(*index));
  }
  for (const auto &[name, what] : out.installed) {
    if (what.kind != "app" && what.kind != "widget") continue;
    if (auto id = window_of(packages.folder_of(name)); !id.empty()) out.windows.emplace(name, std::move(id));
  }
  return out;
}

void Store::take(std::optional<Reading> reading) {
  if (!reading) return;
  if (!reading->outcome) {
    say(reading->outcome.error().text(), true);
    return;
  }
  m_RepositoriesText = std::move(reading->repositories_text);
  m_InstalledText = std::move(reading->installed_text);
  m_State.known = true;
  m_State.repositories = std::move(reading->repositories);
  m_State.catalog = Catalog(reading->indexes);
  m_State.installed = std::move(reading->installed);
  m_State.windows = std::move(reading->windows);
  m_Listener.changed();
}

void Store::read_again() {
  ++m_Busy;
  m_Work.run(
      m_Loop,
      [packages = m_Packages, repositories = m_RepositoriesText, installed = m_InstalledText] {
        return read(*packages, repositories, installed);
      },
      [this](std::optional<Reading> reading) {
        --m_Busy;
        take(std::move(reading));
      });
}

void Store::start() {
  if (m_State.may == IPackages::May::Nothing) return;
  read_again();
  // After it: the lists are asked for from what was read.
  ++m_Busy;
  m_Work.run(m_Loop, [] { return true; }, [this](bool) {
    --m_Busy;
    if (m_State.may == IPackages::May::Change && !m_State.repositories.empty()) refresh(false);
  });
}

void Store::look() {
  if (m_State.may != IPackages::May::Nothing && m_Busy == 0) read_again();
}

void Store::refresh(bool asked) {
  if (m_State.refreshing || m_State.may != IPackages::May::Change) return;
  m_State.refreshing = true;
  if (asked) hush();
  m_Listener.changed();
  work(
      [packages = m_Packages, cache = m_Cache, ending = m_Ending, all = m_State.repositories]() -> Result<void> {
        Result<void> outcome;
        for (const auto &r : all) {
          auto got = fetch_index(r.url, ending);
          if (got && got->second.key != r.key) got = Error{Error::Kind::Denied, "Another repository is at this address now", r.url};
          const auto given = got ? give_index(*packages, cache, r.url, r.key, got->first) : Result<void>(got.error());
          if (!given && outcome) outcome = Error{given.error().kind, r.name + ": " + given.error().message, given.error().subject};
        }
        return outcome;
      },
      [this, asked](const Result<void> &outcome) {
        m_State.refreshing = false;
        if (!outcome) say(outcome.error().text(), asked);
        m_Listener.changed();
        read_again();
      });
}

// ---- Packages ----------------------------------------------------------------

void Store::install(const std::vector<std::string> &names) {
  if (m_State.may != IPackages::May::Change) return;
  hush();
  const auto catalog = std::make_shared<const Catalog>(m_State.catalog);
  std::map<std::string, std::string> urls;
  for (const auto &r : m_State.repositories) urls[r.key] = r.url;

  for (const auto &name : names) {
    if (m_State.tasks.contains(name)) continue;
    const auto cancel = std::make_shared<CancelFlag>();
    m_State.tasks[name] = {.cancel = cancel};
    const auto tell = [this, name, post = m_Loop.poster()](Task::Phase phase, double part) {
      post([this, name, phase, part] {
        const auto at = m_State.tasks.find(name);
        if (at == m_State.tasks.end()) return;
        at->second.phase = phase, at->second.part = part;
        m_Listener.changed();
      });
    };
    work(
        [packages = m_Packages, cache = m_Cache, catalog, urls, name, cancel, tell]() -> Result<void> {
          const auto cancelled = Error{Error::Kind::Cancelled, "Cancelled"};
          if (cancel->cancelled()) return cancelled;
          const auto here = packages->installed();
          if (!here) return here.error();
          const auto plan = catalog->plan({name}, parse_installed(*here));
          if (!plan) return plan.error();
          if (const auto made = files::make_folder(cache); !made) return made;

          std::uint64_t all = 0, before = 0;
          for (const auto *e : *plan) all += e->size;
          Temporary downloaded;
          std::vector<std::string> archives;
          auto told = std::chrono::steady_clock::time_point{};
          for (const auto *e : *plan) {
            const auto url = urls.find(e->repository);
            if (url == urls.end()) return Error{Error::Kind::NotFound, "Its repository was removed", e->name};
            std::string path = address(url->second, e->file);
            if (!is_folder(path)) {
              http::Request request{.url = path, .limit = e->size, .cancel = cancel};
              request.progress = [&](std::uint64_t done, std::uint64_t) {
                const auto now = std::chrono::steady_clock::now();
                if (now - told < std::chrono::milliseconds(80)) return;
                told = now;
                tell(Task::Phase::Download, all != 0 ? static_cast<double>(before + done) / static_cast<double>(all) : -1);
              };
              path = files::join(cache, e->sha256 + ".npk");
              downloaded.paths.push_back(path);
              if (const auto got = http::download(request, path); !got) return got.error();
            }
            // What arrived is what the signed list says, or it goes no further.
            const auto sum = foundation::Sha256::of_file(path);
            if (!sum) return sum.error();
            if (*sum != e->sha256) return Error{Error::Kind::BadData, "What was downloaded is not what the repository's list says", e->title};
            if (cancel->cancelled()) return cancelled;
            archives.push_back(std::move(path));
            before += e->size;
          }
          tell(Task::Phase::Install, 0);
          return packages->change(archives, {}, [&](double part) { tell(Task::Phase::Install, part); }, cancel);
        },
        [this, name](const Result<void> &outcome) {
          m_State.tasks.erase(name);
          if (!outcome && outcome.error().kind != Error::Kind::Cancelled) say(name + ": " + outcome.error().text(), true);
          m_Listener.changed();
          read_again();
          if (outcome) m_Listener.programs_changed();
        });
  }
  m_Listener.changed();
}

void Store::remove(const std::string &name) {
  if (m_State.may != IPackages::May::Change || m_State.tasks.contains(name)) return;
  hush();
  const auto cancel = std::make_shared<CancelFlag>();
  m_State.tasks[name] = {.phase = Task::Phase::Remove, .cancel = cancel};
  m_Listener.changed();
  work([packages = m_Packages, name, cancel] { return packages->change({}, {name}, {}, cancel); },
       [this, name](const Result<void> &outcome) {
         m_State.tasks.erase(name);
         if (!outcome && outcome.error().kind != Error::Kind::Cancelled) say(name + ": " + outcome.error().text(), true);
         m_Listener.changed();
         read_again();
         if (outcome) m_Listener.programs_changed();
       });
}

void Store::cancel(const std::string &name) {
  if (const auto at = m_State.tasks.find(name); at != m_State.tasks.end()) at->second.cancel->cancel();
}

// ---- Repositories ------------------------------------------------------------

void Store::ask_repository(std::string_view typed) {
  if (m_State.looking || m_State.may != IPackages::May::Change) return;
  const auto url = repository_address(typed);
  if (url.empty()) return say("Type the address of a repository, as http://example.org/packages", true);
  m_State.looking = true;
  m_State.offer.reset();
  hush();
  m_Listener.changed();
  m_Work.run(m_Loop, [url, ending = m_Ending] { return fetch_index(url, ending); },
             [this, url](Result<std::pair<Data, Index>> got) {
               m_State.looking = false;
               if (!got) return say(got.error().text(), true);
               if (const auto *known = m_State.repository(got->second.key); known != nullptr && known->url == url)
                 return say(known->name + " is among the repositories already", false);
               m_State.offer = Offer{std::move(got->second), url};
               m_Listener.changed();
             });
}

void Store::drop_offer() {
  m_State.offer.reset();
  m_Listener.changed();
}

void Store::accept_offer() {
  if (!m_State.offer || m_State.looking) return;
  m_State.looking = true;
  m_Listener.changed();
  work(
      // Once more, and with the key the user has seen.
      [packages = m_Packages, cache = m_Cache, ending = m_Ending, url = m_State.offer->url,
       key = m_State.offer->index.key]() -> Result<void> {
        const auto got = fetch_index(url, ending);
        if (!got) return got.error();
        if (got->second.key != key) return Error{Error::Kind::Denied, "Another key came this time", url};
        return give_index(*packages, cache, url, key, got->first);
      },
      [this](const Result<void> &outcome) {
        m_State.looking = false;
        if (!outcome) return say(outcome.error().text(), true);
        const auto name = m_State.offer ? m_State.offer->index.name : std::string();
        m_State.offer.reset();
        say(name.empty() ? "Added" : name + " was added", false);
        read_again();
      });
}

void Store::forget(const std::string &key) {
  hush();
  work([packages = m_Packages, key] { return packages->remove_repository(key); },
       [this](const Result<void> &outcome) {
         if (!outcome) say(outcome.error().text(), true);
         read_again();
       });
}

// ---- Pictures ----------------------------------------------------------------

void Store::want_picture(const Entry &entry) {
  const auto uri = picture_address(entry);
  const auto *repository = m_State.repository(entry.repository);
  if (uri.empty() || repository == nullptr || !m_Asked.insert(uri).second) return;
  const auto from = address(repository->url, entry.icon);
  m_Pictures.run(
      m_Loop,
      [from, cache = files::join(m_Cache, "pictures"), sum = entry.icon_sha256, ending = m_Ending]() -> Result<Data> {
        const auto kept = files::join(cache, sum);
        if (auto bytes = files::read(kept, kPictureLimit); bytes && foundation::Sha256::of(*bytes) == sum) return bytes;
        auto bytes = fetch(from, kPictureLimit, ending);
        if (bytes && foundation::Sha256::of(*bytes) != sum) return Error{Error::Kind::BadData, "Another picture", from};
        if (bytes && files::make_folder(cache)) (void)files::write(kept, *bytes);
        return bytes;
      },
      [this, uri, svg = entry.icon.ends_with(".svg")](Result<Data> bytes) {
        if (!bytes) return; // its place shows a letter
        m_Listener.picture(uri, *bytes, svg);
        m_State.pictures.insert(uri);
        m_Listener.changed();
      });
}

} // namespace giraffa::store
