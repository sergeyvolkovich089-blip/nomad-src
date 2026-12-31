# Foundation

Основа программ на C++20: то, что нужно любой программе, есть у неё окно или нет. Место в системе — как у Foundation в macOS. От рабочего стола (`libdisplay`) не зависит. Исключений не бросает: что может не получиться, возвращает `Result<T>`.

```cpp
#include <foundation/foundation.hxx>
using namespace foundation;
```

## Объекты

`Object` — общий предок. Класс описывает свои свойства один раз, и дальше они доступны по именам:

```cpp
class Note : public Object {
public:
  static const Class &type() {
    static const Class c = ClassBuilder<Note>("Note", Object::type())
                               .property("title", &Note::m_Title)
                               .property("tags", &Note::m_Tags)
                               .build();
    return c;
  }
  const Class &object_class() const override { return type(); }

  void set_title(std::string t) { update("title", m_Title, std::move(t)); }

private:
  std::string m_Title;
  std::vector<std::string> m_Tags;
};
```

- `note->get("title")`, `note->set("title", "Список")`, `note->get_path("owner.address.city")`.
- `auto watching = note->observe("title", [](const Change &c) { ... });` — слышно, пока жив `watching`. Известие приходит от `update` и `set`, запись в поле напрямую наблюдатели не заметят.
- `archive(note)` пишет объект и всё, на что он ссылается, в JSON; общие объекты и кольца восстанавливаются как были. `unarchive_as<Note>(text)` создаёт только классы, названные в `register_classes<Note, ...>()`, что бы ни просил текст.

Объекты держит `Ref<T>` (`std::shared_ptr`), обратные ссылки — `WeakRef<T>`: кольцо из `Ref` само не освободится. Объект и его наблюдатели принадлежат одному потоку.

## DataTypes

Как в AmigaOS: программа открывает файл и получает объект нужного класса, а разбирает формат система.

```cpp
auto object = DataTypes::shared().open("/home/ada/photo.png");
if (!object) return log::error("app", object.error().text());
if (auto picture = object_cast<PictureObject>(*object)) ...
```

Формат определяется по содержимому, имя файла решает только между равными. Без плагинов известны текст, JSON, файлы настроек, картинки (PNG, JPEG, GIF — первый кадр, WebP, BMP) и звук: WAV, MP3, FLAC и Ogg Vorbis.

У картинки сразу известен размер, а точки разбираются при первом `pixels()`: описать сто фотографий — это прочитать сто заголовков. Для большой фотографии зовите `decode()` в `TaskQueue`; он же скажет, почему точек нет — файл испорчен или в нём больше 64 миллионов точек. Снимок уже стоит прямо: поворот, который камера записала в EXIF, учтён. `take_pixels()` отдаёт точки без копии.

У звука (`SoundObject`) сразу известны название, исполнитель, альбом, обложка (`cover()` — файл картинки, его открывает тот же DataTypes) и длина. Сам файл читается кусками: `reader()` даёт отсчёты по порядку и переходит к любому месту. У MP3 с переменным потоком длина поначалу приблизительная (`exact` ложно), пока файл не пройден до конца.

Новый формат — `DataType` с функциями `match`, `read` и, если нужно, `write`, либо плагин рабочего стола с интерфейсом C (`giraffa/objects/datatype_abi.h`): `DataTypes::shared().add(giraffa_datatype_query())`. На Nomad программы статические, поэтому разборщик пока входит в саму программу. Отдельные процессы без прав для чужих разборщиков — следующий шаг.

## Звук

```cpp
SoundPlayer player;
player.on_change(loop, [&] { show(player.status()); });
player.open(sound->source());
player.seek(60);
player.set_volume(0.5);
```

`SoundPlayer` играет один звук. Файл читает и раскодирует отдельный поток с запасом в две секунды, поэтому медленный диск не слышно, а вызовы не ждут ни диска, ни карты. `status()` называет состояние, место и длину; если звук оборвался, `output` отличает отказ карты от испорченного файла. На Nomad звук идёт в `srv-audio`, в манифесте нужен сервис `audio`. На машине сборки играет беззвучная замена с настоящим временем.

## Цикл событий

```cpp
RunLoop loop;
TaskQueue background;
background.run(loop, [] { return http::send({.url = "http://example.org/"}); },
               [](Result<http::Response> answer) { /* снова в потоке цикла */ });
auto tick = loop.every(std::chrono::seconds(1), [] { ... });
loop.run();
```

Программе с окном нужно, чтобы цикл заодно слушал рабочий стол:

```cpp
loop.set_wait([&](int ms) { return desktop.poll_once(ms), desktop.is_open(); });
```

Такое ожидание нельзя прервать из другого потока, поэтому пока ответ в пути, цикл просыпается не реже чем раз в 16 мс.

## Настройки, ресурсы, сеть

- `Preferences("org.example.app")` — тот же файл, который меняет приложение «Настройки» по странице `<id>.giraffa-settings`. Ключ — `раздел.имя`.
- `Bundle::of_program(id, argv[0])` ищет `res/<язык>/<имя>`, затем `res/<имя>`; переводы — в `res/<язык>/strings`, строки `ключ = текст`.
- `http::send` и `http::download` ждут ответа, их место — в `TaskQueue`. Файл появляется только целиком. TLS нет, адрес `https` вернёт `Unsupported`. Нужен сервис `net` в манифесте.
- `Process::start` на Nomad запускает программу в сессии того же пользователя и не даёт ей больше прав, чем есть у запускающей.

Тесты: `tests/foundation_test.cxx`, `tests/sound_test.cxx`, `tests/player_test.cxx`. Пример: `examples/describe`, команда `describe` в окне Terminal; он же лежит в SDK как `share/examples/foundation`.
