// Foundation without a system: values, JSON, objects, archives, dates,
// addresses, HTTP over a made-up connection, files, settings, datatypes.
#include "pictures.hxx"

#include <foundation/foundation.hxx>

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <thread>
#include <utility>

using namespace foundation;
using namespace std::chrono_literals;

namespace {

int g_Failed = 0;

void check(bool good, const char *what, int line) {
  if (!good) {
    ++g_Failed;
    std::cerr << "foundation_test.cxx:" << line << ": " << what << "\n";
  }
}
#define CHECK(x) check((x), #x, __LINE__)

class Address : public Object {
public:
  static const Class &type() {
    static const Class c =
        ClassBuilder<Address>("Address", Object::type()).property("city", &Address::m_City).build();
    return c;
  }
  const Class &object_class() const override { return type(); }
  std::string m_City;
};

class Person : public Object {
public:
  static const Class &type() {
    static const Class c = ClassBuilder<Person>("Person", Object::type())
                               .property("name", &Person::m_Name)
                               .property("age", &Person::age, &Person::set_age)
                               .property("address", &Person::m_Address)
                               .property("friends", &Person::m_Friends)
                               .property("notes", &Person::m_Notes)
                               .property("born", &Person::m_Born)
                               .property("key", &Person::m_Key)
                               .read_only("adult", &Person::adult)
                               .build();
    return c;
  }
  const Class &object_class() const override { return type(); }

  int age() const { return m_Age; }
  bool set_age(int age) {
    if (age < 0) return false;
    const bool was = adult();
    update("age", m_Age, age);
    if (was != adult()) told("adult", was, adult());
    return true;
  }
  bool adult() const { return m_Age >= 18; }

  std::string m_Name;
  Ref<Address> m_Address;
  std::vector<Ref<Person>> m_Friends;
  Dict m_Notes;
  Date m_Born;
  Data m_Key;

private:
  int m_Age = 0;
};

class Student : public Person {
public:
  static const Class &type() {
    static const Class c = ClassBuilder<Student>("Student", Person::type()).property("school", &Student::m_School).build();
    return c;
  }
  const Class &object_class() const override { return type(); }
  std::string m_School;
};

void values() {
  Dict d{{"b", 1}, {"a", 2.5}, {"on", true}};
  CHECK(d.begin()->first == "b");
  CHECK((d == Dict{{"on", true}, {"a", 2.5}, {"b", 1}}));
  CHECK(std::as_const(d)["none"].is_null() && d.size() == 3);
  CHECK(d["a"].real() == 2.5 && !d["a"].integer());
  CHECK(Value(3.0).integer() == 3);
  CHECK(!Value(0x1p63).integer());
  CHECK(!Value(true).integer() && !Value(1).boolean());
  CHECK(!Convert<std::uint8_t>::from(Value(256)));
  CHECK(Convert<std::vector<int>>::from(Array{1, 2}) == std::vector<int>({1, 2}));
  CHECK(!Convert<std::vector<int>>::from(Array{1, "2"}));
  CHECK(d.erase("b") && !d.erase("b") && d.size() == 2);
}

void documents() {
  const auto v = json::parse(R"( {"a":[1,-2.5e1,true,null,"x\n\u0416\ud83d\ude00"],"b":{"c":""},"big":9223372036854775808} )");
  CHECK(v.ok());
  if (v) {
    CHECK((*v)["a"].at(0).integer() == 1 && (*v)["a"].at(1).real() == -25.0);
    CHECK((*v)["a"].at(4).text_or("") == "x\nЖ😀");
    CHECK((*v)["big"].type() == Value::Type::Real);
    const auto again = json::parse(json::write(*v, true));
    CHECK(again && *again == *v);
  }
  for (const char *bad : {"", "{", "[1,]", "{\"a\" 1}", "01", "1.", "\"\\x\"", "\"\\ud800\"", "tru", "[1] 2", "\"a\nb\"", "-",
                          "{\"a\":1,}", "nan"}) {
    CHECK(!json::parse(bad).ok());
  }
  CHECK(!json::parse(std::string(100000, '[')).ok());
  CHECK(json::parse(std::string(150, '[') + std::string(150, ']')).ok());
  const auto where = json::parse("{\n  \"ж\": ?\n}");
  CHECK(!where && where.error().subject == "line 2, column 8");
  CHECK(json::write(0.1) == "0.1" && json::write(2.0) == "2.0" && json::write(1e300) == "1e+300");
  CHECK(json::write(std::string("\x01\"\\")) == "\"\\u0001\\\"\\\\\"");
  CHECK(json::write(Array{}) == "[]" && json::write(Dict{}, true) == "{}\n");

  for (const char *text : {"", "f", "fo", "foo", "foob"}) {
    const std::string s = text;
    const Data bytes(s.begin(), s.end());
    const auto back = parse_base64(base64(bytes));
    CHECK(back && *back == bytes);
  }
  CHECK(base64({'f', 'o'}) == "Zm8=" && !parse_base64("Zm8").ok() && !parse_base64("Zm=8").ok());
}

void objects() {
  auto ada = make<Student>();
  int changes = 0, any = 0, adult = 0;
  Value last;
  auto one = ada->observe("name", [&](const Change &c) {
    ++changes;
    last = c.after;
    CHECK(c.before.text_or("?") == "");
  });
  auto all = ada->observe("", [&](const Change &) { ++any; });
  auto grown = ada->observe("adult", [&](const Change &c) { adult += c.after.boolean_or(false) ? 1 : -1; });
  CHECK(ada->set("name", "Ada").ok() && changes == 1 && last.text_or("") == "Ada");
  CHECK(ada->set("name", "Ada").ok() && changes == 1); // the same again is no change
  one.stop();
  CHECK(ada->set("name", "Ada L.").ok() && changes == 1 && any == 2);
  CHECK(ada->set("age", 36).ok() && adult == 1 && ada->get("adult").boolean_or(false));
  CHECK(ada->set("age", -1).error().kind == Error::Kind::BadData && ada->age() == 36);
  CHECK(ada->set("age", "x").error().kind == Error::Kind::BadData);
  CHECK(ada->set("adult", true).error().kind == Error::Kind::Denied);
  CHECK(ada->set("height", 1).error().kind == Error::Kind::NotFound);
  CHECK(ada->is(Person::type()) && ada->is(Object::type()) && !ada->is(Address::type()));
  CHECK(ada->set("address", Value(ada)).error().kind == Error::Kind::BadData); // another class

  ada->m_Address = make<Address>();
  CHECK(ada->set_path("address.city", "London").ok() && ada->get_path("address.city").text_or("") == "London");
  CHECK(ada->set_path("notes.work.title", "Notes").ok());
  CHECK(ada->get_path("notes.work.title").text_or("") == "Notes");
  CHECK(!ada->set_path("name.first", "A").ok());

  // An observer that ends itself and another one while they are called.
  auto bob = make<Person>();
  Observation first, second;
  int called = 0;
  first = bob->observe("name", [&](const Change &) {
    ++called;
    second.stop();
    first.stop();
  });
  second = bob->observe("name", [&](const Change &) { ++called; });
  CHECK(bob->set("name", "Bob").ok() && bob->set("name", "Rob").ok() && called == 1);
  Observation late = bob->observe("name", [](const Change &) {});
  bob.reset();
  late.stop(); // the object is gone already
}

void archives() {
  register_classes<Person, Student, Address>();
  auto ada = make<Student>();
  auto bob = make<Person>();
  auto home = make<Address>();
  home->m_City = "Київ";
  ada->m_Name = "Ada";
  ada->m_School = "Home";
  ada->m_Address = bob->m_Address = home;
  ada->m_Friends = {bob};
  bob->m_Friends = {ada, bob};
  ada->m_Notes = Dict{{"$ref", 7}, {"$$", "x"}, {"who", Value(bob)}, {"list", Array{Date(5), Data{1, 2, 3}}}};
  ada->m_Born = Date(-123456789012345);
  ada->m_Key = {0, 255};
  CHECK(ada->set_age(36));

  const auto text = archive(ada);
  CHECK(text.ok());
  if (text) {
    const auto back = unarchive_as<Student>(*text);
    CHECK(back.ok());
    if (back) {
      const Student &s = **back;
      CHECK(s.m_Name == "Ada" && s.m_School == "Home" && s.age() == 36 && s.m_Born == ada->m_Born && s.m_Key == ada->m_Key);
      CHECK(s.m_Friends.size() == 1 && s.m_Friends[0]->m_Address == s.m_Address && s.m_Address->m_City == "Київ");
      CHECK(s.m_Friends[0]->m_Friends.size() == 2 && s.m_Friends[0]->m_Friends[0] == *back);
      CHECK(s.m_Notes["$ref"].integer() == 7 && s.m_Notes["$$"].text_or("") == "x");
      CHECK(s.m_Notes["who"].object() == s.m_Friends[0]);
      CHECK((s.m_Notes["list"] == Value(Array{Date(5), Data{1, 2, 3}})));
      s.m_Friends[0]->m_Friends.clear(); // the ring
    }
    CHECK(!unarchive_as<Address>(*text).ok());
  }
  CHECK(!archive(make<Object>()).ok()); // not a known class
  CHECK(unarchive(R"({"archive":1,"objects":[{"class":"Bomb","fields":{}}]})").error().kind == Error::Kind::Unsupported);
  CHECK(!unarchive(R"({"archive":1,"objects":[{"class":"Person","fields":{"address":{"$ref":9}}}]})").ok());
  CHECK(!unarchive(R"({"archive":1,"objects":[{"class":"Person","fields":{"friends":[{"$ref":0}],"age":-5}}]})").ok());
  CHECK(unarchive(R"({"archive":1,"objects":[{"class":"Person","fields":{"gone":1}}]})").ok());
  CHECK(!unarchive("[]").ok() && !unarchive(R"({"archive":2,"objects":[]})").ok());
  bob->m_Friends.clear();

  // A long chain must not use up the stack. Letting go of one does, link by
  // link, as with any shared pointers, so it is taken apart here.
  const auto let_go = [](Ref<Person> at) {
    while (at && !at->m_Friends.empty()) at = Ref<Person>(std::exchange(at->m_Friends, {}).front());
  };
#ifdef __nomad__
  constexpr int kLinks = 4000; // a program may have as little as 16 MiB there
#else
  constexpr int kLinks = 20000;
#endif
  auto head = make<Person>();
  for (auto [i, at] = std::pair{0, head}; i < kLinks; ++i) {
    at->m_Friends = {make<Person>()};
    at = at->m_Friends[0];
  }
  const auto chain = archive(head);
  CHECK(chain.ok());
  auto again = unarchive_as<Person>(*chain);
  CHECK(again.ok());
  if (again) let_go(std::exchange(*again, nullptr));
  let_go(std::exchange(head, nullptr));
}

void dates() {
  CHECK(Date::parse_iso("1970-01-01")->unix_ns() == 0);
  CHECK(Date::parse_iso("2026-12-29T10:15:30Z")->iso() == "2026-12-29T10:15:30Z");
  CHECK(Date::parse_iso("2026-12-29T10:15:30.25+02:00")->iso() == "2026-12-29T08:15:30.25Z");
  CHECK(Date::parse_iso("1969-12-31T23:59:59.5Z")->unix_ns() == -500'000'000);
  CHECK(Date::parse_iso("1969-12-31T23:59:59.5Z")->iso() == "1969-12-31T23:59:59.5Z");
  for (const char *bad : {"", "2026", "2026-13-01", "2026-02-29", "2026-12-29T", "2026-12-29T25:00Z", "2026-12-29T10:15:30.Z",
                          "2026-12-29T10:15x", "2026-12-29T10:15:30+99:00"}) {
    CHECK(!Date::parse_iso(bad).ok());
  }
  CHECK(Date::parse_iso("2028-02-29")->parts().weekday == 2);
  CHECK(Date::parse_iso("2026-12-29")->parts().weekday == 2);
  const auto p = Date::parse_iso("2026-12-31T23:30:00Z")->parts(120);
  CHECK(p.year == 2027 && p.month == 1 && p.day == 1 && p.hour == 1 && p.minute == 30);
  CHECK(Date::from_parts(p, 120) == *Date::parse_iso("2026-12-31T23:30:00Z"));

  const Date d = *Date::parse_iso("2026-03-05T15:04:00Z");
  const Locale en("en-US"), gb("en-GB"), uk("uk-UA"), es("es"), other("xx");
  CHECK(en.date(d) == "3/5/2026" && en.date(d, Locale::DateStyle::Long) == "March 5, 2026" && en.time(d) == "3:04 PM");
  CHECK(gb.date(d) == "05/03/2026" && gb.time(d) == "15:04");
  CHECK(uk.date(d) == "05.03.2026" && uk.date(d, Locale::DateStyle::Long) == "5 березня 2026");
  CHECK(es.date(d, Locale::DateStyle::Long) == "5 de marzo de 2026" && other.date(d) == "2026-03-05");
  CHECK(en.number(std::int64_t{-1234567}) == "-1,234,567" && en.number(std::int64_t{999}) == "999");
  CHECK(uk.number(std::int64_t{1234}) == "1234" && uk.number(std::int64_t{12345}) == "12\u202F345");
  CHECK(uk.number(-0.5, 1) == "-0,5" && en.number(1234.567, 2) == "1,234.57");
  CHECK(en.bytes(999) == "999 B" && en.bytes(1500) == "1.5 kB" && en.bytes(123'456'789) == "123 MB");
  CHECK(en.bytes(999'999) == "1.0 MB" && uk.bytes(1500) == "1,5 кБ" && en.percent(0.255) == "26%");
  CHECK(uk.plural(1) == 0 && uk.plural(22) == 1 && uk.plural(11) == 2 && uk.plural(112) == 2 && uk.plural(5) == 2);
  CHECK(en.plural(1) == 0 && en.plural(0) == 2);
}

void addresses() {
  const auto u = Url::parse("HTTP://Example.ORG:8080/a%20b/c?x=1&y=a+b%26#top");
  CHECK(u.ok());
  if (u) {
    CHECK(u->scheme == "http" && u->host == "example.org" && u->port == 8080 && u->path == "/a%20b/c" && u->fragment == "top");
    CHECK(u->text() == "http://example.org:8080/a%20b/c?x=1&y=a+b%26#top");
    const auto items = u->query_items();
    CHECK(items.size() == 2 && items[1].second == "a b&");
    CHECK(u->resolve("d")->text() == "http://example.org:8080/a%20b/d");
    CHECK(u->resolve("../../../z/./w/")->text() == "http://example.org:8080/z/w/");
    CHECK(u->resolve("/q?n")->text() == "http://example.org:8080/q?n");
    CHECK(u->resolve("?n=2")->text() == "http://example.org:8080/a%20b/c?n=2");
    CHECK(u->resolve("//other/x")->text() == "http://other/x");
    CHECK(u->resolve("https://z/")->text() == "https://z/");
  }
  for (const char *bad : {"", "example.org", "http://", "http:// x", "http://a:99999/", "http://u:p@h/", "http://a/\r\nX: y"}) {
    CHECK(!Url::parse(bad).ok());
  }
  CHECK(Url::file("/a b/ж").text() == "file:///a%20b/%D0%B6" && Url::parse("file:///a%20b/%D0%B6")->file_path() == "/a b/ж");
  CHECK(Url::parse("http://[::1]:80/")->host == "[::1]" && Url::parse("https://h")->port_or_default() == 443);
  CHECK(percent_decode("%4") == "%4" && percent_decode("%zz%41") == "%zzA");
}

/// Gives a prepared answer in small parts.
class Scripted final : public Connection {
public:
  Scripted(std::string answer, std::string &sent, std::size_t part) : m_Answer(std::move(answer)), m_Sent(sent), m_Part(part) {}
  Result<void> send(std::span<const std::uint8_t> bytes) override {
    m_Sent.append(bytes.begin(), bytes.end());
    return {};
  }
  Result<std::size_t> receive(std::span<std::uint8_t> into) override {
    const std::size_t n = std::min({into.size(), m_Part, m_Answer.size() - m_At});
    std::copy_n(m_Answer.begin() + static_cast<std::ptrdiff_t>(m_At), n, into.begin());
    m_At += n;
    return n;
  }

private:
  std::string m_Answer;
  std::string &m_Sent;
  std::size_t m_At = 0, m_Part;
};

void web(const std::string &folder) {
  std::string sent, host;
  std::vector<std::string> answers;
  std::size_t part = 1;
  http::set_opener([&](const std::string &h, std::uint16_t port, std::chrono::milliseconds,
                       std::shared_ptr<const CancelFlag>) -> Result<std::unique_ptr<Connection>> {
    if (answers.empty()) return Error{Error::Kind::Refused, "no more", h};
    host = h + ":" + std::to_string(port);
    auto c = std::make_unique<Scripted>(answers.front(), sent, part);
    answers.erase(answers.begin());
    return std::unique_ptr<Connection>(std::move(c));
  });
  const auto get = [&](std::string answer, http::Request r = {}) {
    if (r.url.empty()) r.url = "http://h/x?y";
    sent.clear();
    answers.insert(answers.begin(), std::move(answer));
    return http::send(r);
  };
  for (part = 1; part < 40; part += 7) {
    const auto plain = get("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-A:  b \r\n\r\nhelloJUNK");
    CHECK(plain && plain->text() == "hello" && plain->header("x-a") == "b" && plain->good());
    const auto chunked = get("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\n"
                             "4;x=y\r\nWiki\r\nA\r\n0123456789\r\n0\r\n\r\n");
    CHECK(chunked && chunked->text() == "Wiki0123456789");
    const auto to_end = get("HTTP/1.0 404 No\n\nnope");
    CHECK(to_end && to_end->status == 404 && to_end->text() == "nope" && !to_end->good());
  }
  CHECK(sent == "GET /x?y HTTP/1.1\r\nHost: h\r\nConnection: close\r\nAccept-Encoding: identity\r\nUser-Agent: Nomad\r\n\r\n");
  for (const char *bad : {"", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", "SSH-2.0\r\n\r\n",
                          "HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
                          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n0\r\n\r\n", "HTTP/1.1 200 OK\r\n: x\r\n\r\n",
                          "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nx"}) {
    CHECK(!get(bad).ok());
  }
  CHECK(!get("HTTP/1.1 200 OK\r\nX: " + std::string(100000, 'a') + "\r\n\r\n").ok());
  http::Request r;
  r.limit = 4;
  CHECK(get("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", r).error().kind == Error::Kind::TooLarge);
  CHECK(get("HTTP/1.1 200 OK\r\n\r\nhello", r).error().kind == Error::Kind::TooLarge);
  r = {};
  r.method = "HEAD";
  CHECK(get("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", r)->body.empty());
  r = {};
  r.headers = {{"X", "a\r\nY: b"}};
  CHECK(!get("", r).ok());
  answers.clear();
  r = {};
  r.method = "POST";
  r.body = {'h', 'i'};
  CHECK(get("HTTP/1.1 204 No\r\n\r\n", r)->status == 204 && sent.ends_with("Content-Length: 2\r\n\r\nhi"));

  answers = {"HTTP/1.1 302 Found\r\nLocation: http://o:81/z\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nend"};
  const auto moved = http::send({.url = "http://h/"});
  CHECK(moved && moved->text() == "end" && moved->url == "http://o:81/z" && host == "o:81");
  answers.assign(10, "HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n");
  CHECK(!http::send({.url = "http://h/"}).ok());
  answers = {"HTTP/1.1 302 Found\r\nLocation: https://h/\r\n\r\n"};
  CHECK(http::send({.url = "http://h/"}).error().kind == Error::Kind::Unsupported);

  const std::string file = folder + "/down/load.bin";
  std::uint64_t seen = 0, all = 0;
  r = {};
  r.url = "http://h/f";
  r.progress = [&](std::uint64_t n, std::uint64_t of) { seen = n, all = of; };
  answers = {"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"};
  CHECK(http::download(r, file).value_or(0) == 5 && files::read_text(file).value_or("") == "hello" && seen == 5 && all == 5);
  answers = {"HTTP/1.1 404 No\r\nContent-Length: 5\r\n\r\nnever"};
  CHECK(http::download(r, file).error().kind == Error::Kind::NotFound);
  answers = {"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\ncut"};
  CHECK(!http::download(r, file).ok());
  CHECK(files::read_text(file).value_or("") == "hello" && files::list(folder + "/down")->size() == 1);
  r.cancel = [] {
    auto flag = std::make_shared<CancelFlag>();
    flag->cancel();
    return flag;
  }();
  answers = {"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"};
  CHECK(http::send(r).error().kind == Error::Kind::Cancelled);
  http::set_opener({});
}

void disk(const std::string &folder) {
  const std::string path = files::join(folder, "a/b/note.TXT");
  CHECK(files::write(path, "one").ok() && files::write(path, "two").ok());
  CHECK(files::read_text(path).value_or("") == "two" && files::list(folder + "/a/b")->size() == 1);
  CHECK(files::info(path)->size == 3 && !files::info(path)->directory && files::info(folder + "/a")->directory);
  const auto age = Date::now() - files::info(path)->modified;
  CHECK(age > -5s && age < 60s);
  CHECK(files::read(path, 2).error().kind == Error::Kind::TooLarge);
  CHECK(files::read(folder + "/none").error().kind == Error::Kind::NotFound && !files::read(folder).ok());
  CHECK(files::move(path, folder + "/moved").ok() && !files::exists(path) && files::remove(folder + "/a").ok());
  CHECK(files::remove(folder + "/a").error().kind == Error::Kind::NotFound);
  CHECK(files::extension_of("/x.d/A.Tar") == ".tar" && files::extension_of(".conf").empty() && files::name_of("/a/b/") == "b");
  CHECK(files::join("a/", "b") == "a/b" && files::join("a", "/b") == "/b");

  const std::string settings = folder + "/settings/org.example.conf";
  Preferences p("org.example", settings);
  p.set_defaults({{"view.size", 12}, {"title", "none"}});
  CHECK(p.get<int>("view.size") == 12 && p.get("title", "x") == "none" && p.get<bool>("view.dark", true));
  CHECK(p.set("view.size", 20).ok() && p.set("title", "a = \"b\" # c").ok() && p.set("view.ratio", 1.5).ok());
  CHECK(p.set("view.dark", false).ok() && p.set("tags", Array{"x", "y, z"}).ok());
  CHECK(!p.set("bad\nkey", 1).ok() && !p.set("view.d", Dict{}).ok());
  Preferences q("org.example", settings);
  CHECK(q.get<int>("view.size") == 20 && q.get("title", "") == "a = \"b\" # c" && q.get<double>("view.ratio") == 1.5);
  CHECK(!q.get<bool>("view.dark", true) && q.get<std::vector<std::string>>("tags") == std::vector<std::string>({"x", "y, z"}));
  CHECK(q.set("other", 1).ok() && p.set("title", "t").ok()); // neither loses the other's
  q.reload();
  CHECK(q.get<int>("other") == 1 && q.get("title", "") == "t" && q.has("title") && !q.has("none"));
  CHECK(!Preferences("shell").set("a", 1).ok() && !Preferences("../x").set("a", 1).ok());

#if !defined(__nomad__) // its C library does not change the environment
  ::setenv("GIRAFFA_STATE_DIR", folder.c_str(), 1);
  CHECK(files::folder(files::Place::Settings) == folder + "/settings" && Preferences("org.example").has("title"));
  CHECK(files::write(folder + "/settings/shell.conf", "[session]\nlocale = \"uk-UA\"\n").ok());
  CHECK(Locale::current().language() == "uk");
#endif
  const std::string root = folder + "/apps/demo";
  CHECK(files::write(root + "/res/uk/strings", "hello = Привіт\n").ok() && files::write(root + "/res/page.html", "en").ok() &&
        files::write(root + "/res/uk/page.html", "uk").ok());
  Bundle b = Bundle::of_program("demo", root + "/bin/demo");
  b.set_language("uk-UA");
  CHECK(b.root() == root && b.text("hello", "Hello") == "Привіт" && b.text("bye", "Bye") == "Bye" && b.text("bye") == "bye");
  CHECK(b.resource("page.html") == root + "/res/uk/page.html" && b.resource("none").empty() && !b.read("none").ok());
  b.set_language("de");
  CHECK(b.text("hello", "Hello") == "Hello" && b.resource("page.html") == root + "/res/page.html");
}

void loops() {
  RunLoop loop;
  std::vector<int> order;
  int ticks = 0;
  auto early = loop.after(20ms, [&] { order.push_back(2); });
  auto never = loop.after(5ms, [&] { order.push_back(9); });
  never.stop();
  Observation tick;
  tick = loop.every(2ms, [&] {
    if (++ticks == 3) tick.stop();
  });
  loop.post([&] {
    CHECK(RunLoop::current() == &loop);
    order.push_back(1);
  });
  TaskQueue queue(2);
  const auto here = std::this_thread::get_id();
  queue.run(loop, [] { return std::this_thread::get_id(); }, [&](std::thread::id id) {
    CHECK(id != here && std::this_thread::get_id() == here);
    order.push_back(0);
  });
  auto end = loop.after(60ms, [&] { loop.stop(); });
  loop.run();
  CHECK(order.size() == 3 && order.back() == 2 && ticks == 3 && RunLoop::current() == nullptr);

  // With a wait of its own: short ones while an answer is expected.
  std::vector<int> waits;
  loop.set_wait([&](int ms) {
    waits.push_back(ms);
    std::this_thread::sleep_for(1ms);
    return waits.size() < 50;
  });
  bool answered = false;
  queue.run(loop, [] { std::this_thread::sleep_for(10ms); return 7; }, [&](int n) { answered = n == 7; });
  while (!answered && loop.turn()) {
  }
  CHECK(answered && std::ranges::all_of(waits, [](int ms) { return ms <= 16; }));
  CHECK(loop.turn(30ms) && waits.back() > 16);
  while (loop.turn(1ms)) { // the window closes
  }
  CHECK(waits.size() == 50);

  auto post = [] { return RunLoop().poster(); }();
  post([] { CHECK(false); }); // its loop is gone

  auto a = make<Address>(), b = make<Address>();
  NotificationCenter center;
  int all = 0, mine = 0;
  auto l1 = center.listen("saved", [&](const Notification &n) { all += static_cast<int>(n.details["n"].integer_or(0)); });
  auto l2 = center.listen("saved", [&](const Notification &) { ++mine; }, a);
  center.post("saved", b, {{"n", 2}});
  center.post("saved", a, {{"n", 3}});
  center.post("closed", a);
  l1.stop();
  center.post("saved", a, {{"n", 3}});
  CHECK(all == 5 && mine == 2);
}

int sniff_fake(const std::uint8_t *b, size_t n) { return n >= 4 && b[0] == 'F' && b[1] == 'A' && b[2] == 'K' && b[3] == 'E'; }
int decode_fake(const std::uint8_t *, size_t, std::uint32_t *w, std::uint32_t *h, GiraffaDatatypeAllocFn alloc, void *ctx) {
  *w = 2, *h = 1;
  std::uint8_t *out = alloc(8, ctx);
  if (out == nullptr) return 0;
  std::fill_n(out, 8, std::uint8_t{7});
  return 1;
}

void datatypes(const std::string &folder) {
  DataTypes types;
  const auto read = [&](std::string_view s, std::string_view name = {}) {
    return types.read({reinterpret_cast<const std::uint8_t *>(s.data()), s.size()}, name);
  };
  const auto text = read("Привіт\nсвіт", "n.txt");
  CHECK(text && object_cast<TextObject>(*text)->lines() == 2 && (*text)->mime() == "text/plain" && (*text)->size() == 21);
  CHECK((*text)->get("lines").integer() == 2 && (*text)->get("format").text_or("") == "Text");
  CHECK(!read(std::string_view("\x00\x01\x02", 3)).ok() && !read("\xC3(").ok());

  const auto json = read("{\"a\":[1]}", "x.txt"); // the content is surer than the name
  CHECK(json && object_cast<RecordObject>(*json) && (*json)->get_path("root.a") == Value(Array{1}));
  CHECK(read("[broken", "a.json").error().subject == "line 1, column 2"); // named JSON, so its error is told
  const auto conf = read("[a]\nb = 1\n", "x.conf");
  CHECK(conf && (*conf)->get_path("root.a.b").text_or("") == "1");
  CHECK((*read("[a]\nb = 1\n"))->mime() == "text/plain");

  const auto png = pictures::bytes(pictures::kPng);
  const auto opened = types.read(png, "p.txt");
  CHECK(opened && (*opened)->get("width").integer() == 48 && (*opened)->get("height").integer() == 32);
  CHECK((*opened)->summary() == "PNG picture, 48 x 32" && (*opened)->mime() == "image/png");
  auto picture = object_cast<PictureObject>(*opened);
  CHECK(picture && picture->decode() && picture->pixels().size() == 48 * 32 * 4 && picture->pixels()[0] == 230);
  CHECK(picture->take_pixels().size() == 48 * 32 * 4 && picture->pixels().empty());
  for (const auto &[text, mime] : {std::pair{pictures::kGif, "image/gif"}, {pictures::kBmp, "image/bmp"},
                                   {pictures::kWebp, "image/webp"}, {pictures::kJpeg, "image/jpeg"}}) {
    const auto one = types.read(pictures::bytes(text));
    CHECK(one && (*one)->mime() == mime && object_cast<PictureObject>(*one)->pixels().size() == 48 * 32 * 4);
  }
  // The head is whole and the pixels are not: it opens, and says so when they are asked for.
  const auto cut = types.read(std::span(png).first(png.size() / 2));
  CHECK(cut && object_cast<PictureObject>(*cut)->decode().error().kind == Error::Kind::BadData);
  CHECK(object_cast<PictureObject>(*cut)->pixels().empty() && !object_cast<PictureObject>(*cut)->decode());
  auto large = png;
  large[18] = 0x20, large[22] = 0x40; // 8240 x 16416
  const auto wide = types.read(large);
  CHECK(wide && object_cast<PictureObject>(*wide)->decode().error().kind == Error::Kind::TooLarge);
  const std::string jpeg("\xFF\xD8\xFF\xE0\0\4ab\xFF\xC0\0\x0B\x08\0\x10\0\x20\1\1\x11\0", 21);
  CHECK((*read(jpeg))->get("width").integer() == 32 && (*read(jpeg))->get("height").integer() == 16);
  CHECK(!read(std::string_view(jpeg).substr(0, 8)).ok());

  auto tone = make<SoundObject>();
  tone->set_samples(8000, 2, {1, -2, 300, -32768});
  const auto wav = types.write(*tone, "audio/wav");
  CHECK(wav.ok());
  if (wav) {
    CHECK(files::write(folder + "/t.wav", *wav).ok());
    const auto back = types.open(folder + "/t.wav");
    CHECK(back && object_cast<SoundObject>(*back)->samples() == tone->samples() && (*back)->get("rate").integer() == 8000);
    for (std::size_t n = 0; n < wav->size(); ++n) (void)types.read(std::span(*wav).first(n)); // cut anywhere
  }
  CHECK(types.write(*tone, "text/plain").error().kind == Error::Kind::Unsupported);

  const GiraffaDatatypeVTable fake{GIRAFFA_DATATYPE_ABI_VERSION, "t.fake", "Fake", "image/x-fake", "image/*", "fake", sniff_fake, decode_fake, nullptr};
  CHECK(types.add(&fake));
  const auto made = read("FAKE");
  CHECK(made && object_cast<PictureObject>(*made)->pixels() == Data(8, 7) && (*made)->summary() == "Fake, 2 x 1");
  GiraffaDatatypeVTable old = fake;
  old.abi_version = 99;
  CHECK(!types.add(&old) && types.find("t.fake") && types.find("image/x-fake") && !types.find("x"));
}

void programs() {
#if !defined(__nomad__) // the test has no other program there
  auto p = Process::start({"/bin/sh", {"-c", "exit $CODE"}, {"CODE=3"}});
  CHECK(p.ok());
  if (p) {
    while (!p->ended()) std::this_thread::sleep_for(1ms);
    CHECK(p->ended() == 3 && p->stop().ok());
  }
  auto s = Process::start({"/bin/sh", {"-c", "sleep 30"}, {}});
  CHECK(s && s->stop().ok());
  if (s) {
    while (!s->ended()) std::this_thread::sleep_for(1ms);
    CHECK(s->ended() == 128 + 15);
  }
  CHECK(!Process::start({"/none", {}, {}}).ok());
#endif
  std::string line;
  log::set_sink([&](log::Level, const std::string &l) { line = l; });
  log::debug("t", "no");
  CHECK(line.empty());
  log::warning("t", "a\nb");
  CHECK(line == "[t] warning: a b");
  log::set_sink({});
}

void digests() {
  const auto of = [](const std::string &text, std::size_t step) {
    Sha256 sum;
    const std::span<const std::uint8_t> all(reinterpret_cast<const std::uint8_t *>(text.data()), text.size());
    for (std::size_t i = 0; i < all.size(); i += step) sum.add(all.subspan(i, std::min(step, all.size() - i)));
    return sum.finish();
  };
  CHECK(of("", 1) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  CHECK(of("abc", 2) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  CHECK(of(std::string(1'000'000, 'a'), 4099) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
  // Around the ends of a block, however it is cut.
  for (std::size_t n = 54; n < 130; ++n) CHECK(of(std::string(n, 'x'), 7) == of(std::string(n, 'x'), n));
  CHECK(!Sha256::of_file("/no/such/file"));
}

} // namespace

int main() {
  // Said before each part: where a crash was is then known on any system.
  const auto part = [](const char *name, auto &&run) {
    std::cout << name << std::endl;
    try {
      run();
    } catch (const std::exception &e) {
      std::cout << name << ": " << e.what() << std::endl;
      ++g_Failed;
    }
  };
  std::string folder;
  part("folder", [&] {
    folder = (std::filesystem::temp_directory_path() / ("foundation-test-" + std::to_string(Date::now().unix_ns()))).string();
    std::filesystem::create_directories(folder);
  });
  part("values", values);
  part("digests", digests);
  part("documents", documents);
  part("objects", objects);
  part("archives", archives);
  part("dates", dates);
  part("addresses", addresses);
  part("web", [&] { web(folder); });
  part("disk", [&] { disk(folder); });
  part("loops", loops);
  part("datatypes", [&] { datatypes(folder); });
  part("programs", programs);
  std::filesystem::remove_all(folder);
  std::cout << (g_Failed == 0 ? "foundation: all good" : "foundation: FAILED") << "\n";
  return g_Failed == 0 ? 0 : 1;
}
