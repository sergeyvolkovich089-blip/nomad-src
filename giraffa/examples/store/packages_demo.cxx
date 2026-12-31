// A package manager that is not there, for a look at the store on a machine
// that is not Nomad (GIRAFFA_DEMO_SYSTEM) and for its test.
#include "packages_demo.hxx"

#include <foundation/digest.hxx>
#include <foundation/files.hxx>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <thread>

namespace giraffa::store {

using foundation::Error;
using foundation::Result;
namespace files = foundation::files;

namespace {

struct Sample {
  const char *name, *version, *kind, *title, *category, *summary, *developer;
  unsigned grants;
  const char *needs, *color, *path;
  bool featured;
  const char *description;
};

constexpr const char *kDisc = "M12 5a7 7 0 1 0 0 14a7 7 0 0 0 0-14zm0 4.5a2.5 2.5 0 1 1 0 5a2.5 2.5 0 0 1 0-5z";
constexpr const char *kBars = "M5 13h3v6H5zM10.500 8h3v11h-3zM16 5h3v14h-3z";
constexpr const char *kPen = "M5 16.500V19h2.500L17 9.500 14.500 7zM18.700 7.800l-2.500-2.500 1.200-1.200 2.500 2.500z";
constexpr const char *kLeaf = "M6 18C5 10 10 5 19 5c0 9-5 14-12 13l-1.500 1.500L4.500 18.500z";
constexpr const char *kBox = "M12 4l7 4v8l-7 4-7-4V8zM12 6.300L7.500 8.900 12 11.500l4.500-2.600z";

constexpr Sample kSamples[] = {
    {"easel", "2.4", "app", "Easel", "Create", "Drawing with layers and a hundred brushes", "Nomad Works", 65, "libeasel",
     "#4F63D9", kPen, true,
     "Easel is a canvas that stays out of the way: brushes, layers and a palette that remembers what you mixed.\n\n"
     "Pictures are kept in an open format, with every layer in its place."},
    {"libeasel", "2.4", "library", "libeasel", "", "", "Nomad Works", 0, "", "", kBox, false, ""},
    {"garden", "1.1", "app", "Garden", "Life", "What to sow, water and pick this week", "Olena Bondar", 67, "", "#2E8B57",
     kLeaf, true, "A calendar of a kitchen garden. It knows the weather and says which beds are dry."},
    {"tuner", "0.9", "app", "Tuner", "Music", "Tune a guitar, a violin or a bandura", "Harmonia", 65, "", "#C2577A", kDisc,
     true, "Play a string and watch the needle. It hears the instrument through any microphone."},
    {"ledger", "3.2", "app", "Ledger", "Work", "A small book of income and spending", "Nomad Works", 65, "", "#2F7F8F",
     kBars, false, "Accounts, budgets and a clear picture of the month."},
    {"chalk", "1.0", "theme", "Chalk", "Themes", "Quiet greys with a warm accent", "Mira", 0, "", "#8A7F72", kDisc, false,
     "A light theme for long days of reading."},
    {"midnight", "1.3", "theme", "Midnight", "Themes", "Deep blue, soft light", "Mira", 0, "", "#28407A", kDisc, false,
     "A dark theme."},
    {"weather", "2.0", "widget", "Weather", "Life", "Today and the next three days on the desktop", "Olena Bondar", 66, "",
     "#3D8BD9", kLeaf, false, "A small window of the sky."},
    {"hexview", "1.5", "app", "Hexview", "Develop", "Any file, byte by byte", "Tools for Nomad", 1, "", "#6B6F7A", kBars,
     false, "A command for the Terminal that shows a file as numbers and letters."},
    {"notebook", "1.10", "app", "Notebook", "Work", "Notes that find each other", "Papirna", 65, "", "#D98A2B", kPen, false,
     "Write, link, search. Every note is a plain text file."},
    {"orbit", "0.4", "app", "Orbit", "Play", "A calm game about moons", "Two Moons", 65, "", "#7A4FC2", kDisc, false,
     "Put moons on their way and keep them there."},
};

std::string archive_of(const Sample &s) {
  std::string out = std::string(s.name) + "\t" + s.version + "\t" + s.kind + "\tdemo-" + s.name + "\n";
  return out.append((s.name[0] % 7 + 1) * 210'000ULL, '.');
}

std::string svg_of(const Sample &s) {
  return std::string("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\" width=\"24\" height=\"24\">"
                     "<rect width=\"24\" height=\"24\" rx=\"5.4\" fill=\"") +
         s.color + "\"/><path d=\"" + s.path + "\" fill=\"#FFFFFF\"/></svg>\n";
}

std::span<const std::uint8_t> bytes_of(const std::string &s) {
  return {reinterpret_cast<const std::uint8_t *>(s.data()), s.size()};
}

} // namespace

std::string make_demo_repository(const std::string &folder, unsigned edition) {
  const std::string key = foundation::Sha256::of(bytes_of("a key"));
  std::string index = "nomad-index 1\nname=Nomad Works\nabout=Programs for every day\nkey=" + key +
                      "\nserial=" + std::to_string(edition) + "\ntime=1798500000\n";
  (void)files::make_folder(files::join(folder, "icons"));
  for (const auto &s : kSamples) {
    const auto archive = archive_of(s), svg = svg_of(s);
    const std::string file = std::string(s.name) + ".npk", icon = std::string("icons/") + s.name + ".svg";
    (void)files::write(files::join(folder, file), archive);
    (void)files::write(files::join(folder, icon), svg);
    std::string description = s.description;
    for (std::size_t at = 0; (at = description.find('\n', at)) != std::string::npos;) description.replace(at, 1, "\\n");
    index += std::string("\n[") + s.name + "]\nversion=" + s.version + "\nkind=" + s.kind + "\nfile=" + file +
             "\nsize=" + std::to_string(archive.size()) + "\nsha256=" + foundation::Sha256::of(bytes_of(archive)) +
             "\nicon=" + icon + " " + foundation::Sha256::of(bytes_of(svg)) + "\ntitle=" + s.title + "\nsummary=" + s.summary +
             "\ndescription=" + description + "\ndeveloper=" + s.developer + "\ncategory=" + s.category +
             "\ngrants=" + std::to_string(s.grants) + "\nneeds=" + s.needs + (s.featured ? "\nfeatured=1\n" : "\n");
  }
  (void)files::write(files::join(folder, "index"), index + "\nsignature=" + std::string(128, '0') + "\n");
  return key;
}

Result<std::string> DemoPackages::repositories() {
  std::string out;
  for (const auto &[key, r] : m_Repositories) {
    const auto index = parse_index(r.body);
    if (!index) continue;
    out += key + "\t" + std::to_string(index->serial) + "\t" + std::to_string(index->time) + "\t0\t" +
           std::to_string(index->entries.size()) + "\t" + r.url + "\t" + index->name + "\t" + index->about + "\n";
  }
  return out;
}

Result<std::string> DemoPackages::installed() {
  std::string out;
  for (const auto &[name, line] : m_Installed) out += line + "\n";
  return out;
}

Result<std::string> DemoPackages::index(const std::string &key) {
  const auto at = m_Repositories.find(key);
  if (at == m_Repositories.end()) return Error{Error::Kind::NotFound, "no such repository"};
  return at->second.body;
}

Result<void> DemoPackages::set_repository(const std::string &file, const std::string &url, const std::string &key) {
  const auto text = files::read_text(file);
  if (!text) return text.error();
  const auto index = parse_index(*text);
  if (!index || index->key != key) return Error{Error::Kind::Denied, "The list is not signed with the repository's key"};
  m_Repositories[key] = {url, *text};
  return {};
}

Result<void> DemoPackages::remove_repository(const std::string &key) {
  return m_Repositories.erase(key) != 0 ? Result<void>() : Error{Error::Kind::NotFound, "no such repository"};
}

Result<void> DemoPackages::change(const std::vector<std::string> &archives, const std::vector<std::string> &names,
                                  const Progress &progress, const Cancel &cancel) {
  auto next = m_Installed;
  for (const auto &name : names) {
    if (next.erase(name) == 0) return Error{Error::Kind::NotFound, "There is no such package", name};
  }
  for (const auto &archive : archives) {
    const auto text = files::read_text(archive);
    if (!text) return text.error();
    const auto line = text->substr(0, text->find('\n'));
    next[line.substr(0, line.find('\t'))] = line;
  }
  constexpr int kSteps = 20;
  for (int i = 0; i < kSteps; ++i) {
    if (cancel && cancel->cancelled()) return Error{Error::Kind::Cancelled, "Cancelled"};
    if (progress) progress(static_cast<double>(i) / kSteps);
    std::this_thread::sleep_for(m_Pause / kSteps);
  }
  m_Installed = std::move(next);
  return {};
}

} // namespace giraffa::store
