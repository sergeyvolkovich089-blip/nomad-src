// describe FILE|http://ADDRESS...: what each of them is. The program knows no
// format itself: the system's datatypes do.
#include <foundation/foundation.hxx>

#include <iostream>

using namespace foundation;

namespace {

Result<Ref<DataObject>> open(const std::string &what) {
  if (!what.starts_with("http://")) return DataTypes::shared().open(what);
  const auto answer = http::send({.url = what});
  if (!answer) return answer.error();
  if (!answer->good()) return Error{Error::Kind::NotFound, "the server answered " + std::to_string(answer->status), what};
  return DataTypes::shared().read(answer->body, files::name_of(Url::parse(answer->url)->path));
}

} // namespace

int main(int argc, char **argv) {
  const Locale locale = Locale::current();
  int code = argc > 1 ? 0 : 2;
  if (argc < 2) std::cout << "usage: describe FILE|http://ADDRESS...\n";
  for (int i = 1; i < argc; ++i) {
    const auto object = open(argv[i]);
    if (!object) {
      std::cout << object.error().text() << "\n";
      code = 1;
      continue;
    }
    std::cout << argv[i] << ": " << (*object)->summary() << ", " << locale.bytes((*object)->size()) << "\n";
    // Every class of objects tells its properties by name.
    for (const Property *p : (*object)->object_class().all_properties()) {
      const std::string text = json::write(p->get(**object));
      std::cout << "  " << p->name << " = " << (text.size() > 60 ? text.substr(0, 57) + "..." : text) << "\n";
    }
  }
  return code;
}
