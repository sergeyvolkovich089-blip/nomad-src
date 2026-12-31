# `npkg` / `srv-pkg` — пакетный менеджер для Nomad OS

Nix-подобный пакетный менеджер с **удобством `rpm`**, **управлением по IPC (`srv-pkg`)** и **поддержкой GiraffaDesktop** для Nomad:

- **Строго в `/apps`** (вместо прежней идеи с `/system/apps`).
- **Обновление ОС не входит в задачи менеджера**: любые пакеты вне видов `App | Library | Widget | Datatype | Theme` и любые пути в `/system`, `/boot`, `/nomad`, `/lib`, `/dev`, `/proc`, `/etc`, `/home`, `/tmp` или с выходом `..` отвергаются (*fail-closed*).
- **Без симлинков, жёстких ссылок и `setup.exe`/произвольных скриптов** (нативно для HLFS).
- **Полная совместимость с подписями и сертификатами Nomad OS (`libtrust` / `srv-keys`)** и **манифестами capability (`srv-exec`)**.
- **Интеграция с GiraffaDesktop**: двойные форки на бинарнике (`nomad.manifest` для ОС + `file.mf` и иконки состояний для `ForkAppResources`), пакеты `Widget`, `Datatype` (`/apps/.datatypes/`), `Theme` (`/apps/.themes/`).

## Структура каталогов в `/apps`

```text
/apps/
  .store/
    <hash16>-<name>-<version>/   # неизменяемые деривации (все 5 видов пакетов)
      pkg.meta                   # метаданные пакета (+ fork nomad.pkg.receipt)
      pkg.sig                    # подпись Ed25519 и цепочка сертификатов libtrust
      files/...                  # файлы (+ nomad.manifest, file.mf, иконки состояний)
  .db/
    state.db                     # состояние v3 (атомарная замена tmp -> fsync -> rename)
    receipts/<store-id>.receipt  # квитанция подписи установки (NRCP1)
    generations/gen-<N>.snapshot # снимки поколений (apps + datatypes + themes)
    sources/<ключ>               # репозитории: адрес, ключ и проверенный список пакетов
  .datatypes/                    # плагины GiraffaDesktop .datatype (ABI v1)
  .themes/<theme>/               # data-only темы оформления (HTML/CSS/ассеты)
  <app>/                         # активный изолированный профиль App или Widget
    bin/<exe>                    # + форки nomad.manifest, file.mf, idle.svg/active.svg/...
    res/...                      # страницы, CSS, картинки (в десктопе app://<id>/res/<имя>)
    desktop.giraffa-app          # окно в столе: file.mf, а команду дописывает srv-pkg
    lib/<soname>                 # изолированные версии библиотек по SHA-256 pin
    .profile                     # привязка к store_id и замыканию библиотек
```

### Что куда класть

- **Форк на Nomad — не больше 4096 байт вместе с именем** (один кадр `FS_OP_XSET`), до 64 форков на файл. В форках живут манифесты и маленькие иконки; `pack`, `build` и `install` отвергают всё, что не поместится.
- **Страницы, CSS и картинки — обычными файлами** `asset:res/...`:

```toml
[files]
exe:bin/calc = "calc"
asset:res/index.html = "index.html"
asset:res/style.css = "style.css"
```

- На хосте форки лежат в `<каталог>/.forks/<файл>/<форк>`.
- Подпись пакета — ровно 64 байта (`sha256(домен) || digest`), столько принимает `srv-keys` `VERIFY`. Архивы, собранные до этого изменения, нужно пересобрать.

## Обрыв питания и ошибки

Всё в `/apps`, кроме `.store` и `.db`, — копии из хранилища. Поэтому изменение идёт в три шага:

1. Записи хранилища и новые копии пишутся рядом, под именами `.staging-*`.
2. Заменяется `.db/state.db`. Это и есть момент изменения: до него действует прежнее состояние, после него новое.
3. Копии меняются местами переименованием, прежние уходят в `.prev-*` и удаляются.

Если работа оборвалась, `StoreEngine::recover` сверяет `/apps` с базой, делает недостающие копии заново и убирает лишнее. `srv-pkg` вызывает его при запуске, а движок — ещё и перед изменением, если предыдущее закончилось ошибкой. Повторная установка того же пакета чинит повреждённые файлы.

Папку или файл, которые не принадлежат пакету, `npkg` не заменяет и не удаляет: установка поверх них отвечает `PKG_E_CONFLICT`.

`usr.sbin/npkg/store/tests/crash.rs` обрывает установку, обновление, удаление, `rollback` и `gc` на каждом шаге записи и проверяет, что `/apps` совпадает либо с прежним состоянием, либо с новым.

## IPC-протокол `srv-pkg` (`include/proto/pkg.nidl` / `include/abi/pkgabi`), версия 3

Сервис: `PKG_SERVICE_BRAND = tag("pkgs")`. Клиент — команда `npkg`, магазин или любая другая программа; готовые клиенты — `usr.sbin/npkg/nomad/src/pkg_client.rs` и `nomad/pkg.h` для C. Полное описание каждого слова — в `include/proto/pkg.nidl`.

- **Любой клиент**: `LIST`, `INFO`, `FILES`, `OWNER`, `PROVIDES`, `REQUIRES`, `WHATREQUIRES`, `RECEIPT`, `GENERATIONS`, `SOURCES`, `INDEX`, `PREPARE_RUN`, `WATCH`; операции `VERIFY`, `AUDIT`, `INSPECT` и пробная транзакция (`TXN_FLAG_TEST`).
- **Администратор** (метка двери `PKG_ADMIN_TAG`): `TXN_*`, `ROLLBACK`, `GC`, `SOURCE_SET`, `SOURCE_REMOVE`.
- **Архивы**: клиент один раз отдаёт отправитель своей сессии `srv-fs` (`ATTACH_FS`; другой канал сервер не возьмёт), дальше называет открытые им файлы номерами. Сервер читает их с правами клиента. Закрывать файлы можно, когда операция прошла фазу `READ`.
- **Длинные ответы** идут страницами. Если состояние между страницами сменилось, сервер отвечает `PKG_E_STALE` и клиент начинает заново.

### Операции

Всё, что меняет `/apps` или долго читает, — операция с номером:

- стоит в очереди, меняющие идут раньше проверок;
- говорит фазу и сделанную долю (`JOB_STATUS`), о новом можно ждать без опроса (`JOB_WAIT`);
- останавливается (`JOB_CANCEL`) до того, как программы начали меняться местами;
- доводится до конца без клиента, как только его архивы прочитаны; если он ушёл раньше, его файлы уже закрыты, и установка кончается ошибкой. Проверки ушедшего клиента отменяются;
- видна всем (`JOB_LIST`), её текст — только хозяину и администратору.

В `srv-pkg` два потока. Первый отвечает по своей копии состояния и никогда не ждёт, второй выполняет операции. Пока программы меняются местами, `PREPARE_RUN` отвечает `PKG_E_BUSY`, и клиент спрашивает снова.

## Репозитории

Репозиторий — папка или адрес HTTP с файлом `index` и пакетами. Он **говорит, что бывает, но доверия не даёт**: пакет по-прежнему подписан ключом, который знает `srv-keys`.

- **Ключ репозитория** (Ed25519) подписывает только список. Его запоминают, когда репозиторий добавляют, и показывают отпечаток: сверить его должен человек. Другой ключ по тому же адресу — это другой репозиторий.
- **Список** проверяет сервер: ключ, подпись и номер издания. Назад номер не идёт, поэтому старый список с уязвимыми версиями подсунуть нельзя.
- **Скачивает клиент**, у `srv-pkg` нет сети. Клиент сверяет размер и SHA-256 каждого архива со списком и отдаёт файл серверу.
- HTTPS пока нет. Подмену по дороге видно по подписи списка и по SHA-256, но кто что скачивает — не скрыто.

```sh
npkg source add http://packages.example/nomad                 # показывает отпечаток ключа
npkg source add http://packages.example/nomad 1a2b 3c4d ...   # отпечаток сверен
npkg search editor
npkg install calc                               # с тем, что ему нужно
npkg update && npkg upgrade
```

В столе то же самое делает **магазин** (`giraffa/examples/store`, приложение `giraffa-store`): главная страница с разделами, поиск, страница программы с тем, что ей будет разрешено, обновления, установленное и репозитории. Без права менять пакеты он только показывает. Установленные программы и виджеты стол находит сам по `/apps/<пакет>/desktop.giraffa-app`, темы — в Settings.

Собрать репозиторий на машине сборки: `npkg repo <папка> --key <ключ> --name <имя>`. Он читает все `.npk` в папке и слова о них из `about/<пакет>.txt` (`title`, `summary`, `developer`, `category`, `icon`, `featured=1`, `description`), иконку берёт из `res/icon.svg` или `res/icon.png` пакета.

## Состав

Пути — от `user-servers/`.

| Где | Что |
|---|---|
| `include/proto/pkg.nidl`, `include/abi/pkgabi` | протокол `srv-pkg`: схема, сгенерированные из неё слова, кодек фреймов и событий `WATCH` |
| `usr.sbin/npkg/format` | `no_std + alloc`: архив `.npk` (`NPK1`), XML-манифесты, `desktop.rs` (`file.mf`), `elf.rs` (`DT_SONAME`/`DT_NEEDED`), квитанции `NRCP1` |
| `usr.sbin/npkg/trust` | `no_std + alloc`: сертификаты в формате `libtrust`, `TrustOracle`, `LocalTrustOracle` (`NTRST1`) |
| `usr.sbin/npkg/store` | `no_std + alloc`: `PkgFs`, `MemFs`, `StoreEngine` (пакетные транзакции, RPM-запросы, `Widget`/`Datatype`/`Theme`, `rollback`, `gc`, `audit`) |
| `usr.sbin/npkg/server` | `no_std + alloc`: ядро сервера. `PkgServer` — вопросы, транзакции, очередь; `Worker` — сами операции |
| `usr.sbin/npkg/cli` | `npkg` для машины сборки (вкл. `npkg build <spec>`, `install --test`, `files`/`owner`/`provides`/`requires`/`whatrequires`) |
| `usr.sbin/npkg/nomad` | программы для Nomad на Rust `std`: `npkg` и `srv-pkg`. Клиенты `srv-fs`, `srv-keys` и `srv-pkg`; на Linux проверяются против настоящих ядер этих серверов |

## Сборка и проверка

```sh
# из user-servers/
cargo test -p mimoza-pkgabi -p npkg-format -p npkg-trust -p npkg-store -p npkg-server -p npkg-cli -p npkg-nomad
cargo build -p npkg-cli                       # npkg для машины сборки
python3 -B tools/toolchain/rust-std/prepare.py -p npkg-nomad --features boot --bins --release   # npkg и srv-pkg для Nomad
cargo run -p nidl                             # после правки include/proto/pkg.nidl
```

## Запуск

- **Linux**: `npkg --root <каталог> run <app>[/<exe>] [аргументы]` проверяет подпись и отзыв, сверяет хеши программы и закреплённых библиотек, ставит `LD_LIBRARY_PATH` и становится программой (тот же PID). GiraffaDesktop запускает пакеты этой командой.
- **Nomad**: `npkg run <app>` ставит `/apps/<app>/lib` на место `/lib` в своей сессии `srv-fs` и запускает программу; сам файл проверяет гейт загрузчика. Программа получает своё окно в оболочке, а `npkg run '!<app>'` даёт ей весь экран как терминал. Ctrl+C доходит до неё.
- Программа не получает больше служб и памяти, чем есть у того, кто её запустил. У команды `npkg` это `fs`, `pkg` и 1 ГиБ. Магазин или рабочий стол запускают пакеты сами (`npkg_nomad::program::run`), и потолок у них свой.
- Гейт загрузчика знает только корневые ключи `srv-keys`, цепочку сертификатов он не видит. Программа, подписанная ключом разработчика с сертификатом, установится, но `srv-exec` при включённой проверке подписей её не запустит.

## В системе

- **Старт**: роль `pkg` в плане загрузки, приоритет 100. Корневой том приходит позже сервера: до него на вопросы отвечает `PKG_E_NO_STORE`, потом сервер исправляет то, что оборвалось, и открывается.
- **`/apps`** меняет только `srv-pkg`: `srv-fs` узнаёт его сессию по метке `FS_PKG_BRAND`. Остальные читают, администратор тоже.
- **Служба `pkg`** в манифесте программы и право `pkg` учётной записи (`usr rights`). Записям, созданным раньше, право добавляет администратор.
- **Кто меняет пакеты**: программы того, кто управляет учётными записями (`usr admin`). Это `srv-exec` пишет в метку двери при запуске. Остальные спрашивают, проверяют и запускают.

### Приёмка в QEMU

```sh
python3 usr.sbin/npkg/acceptance/make.py      # тестовые пакеты в out/pkg-test
python3 scripts/build.py usb --profile pkg
```

В системе: `pkg-smoke`. Он ставит программу с библиотекой, спрашивает список во время установки, отменяет её на середине, пробует повреждённый и чужой архив, обновляет, откатывает, удаляет и пишет в `/apps` мимо сервера. Тестовый ключ лежит в дереве, поэтому доверяет ему только профиль `pkg`.

Магазин и репозитории:

```sh
python3 scripts/build.py image --profile store
python3 usr.sbin/npkg/acceptance/repository.py            # пакеты и список в out/repository
python3 usr.sbin/npkg/acceptance/repository.py --serve    # http://10.0.2.2:8000 из гостя
python3 scripts/debug.py run --profile store --gpu --net --usb-mouse
```

`repository.py --edition 2` кладёт в репозиторий новую версию одной программы, чтобы проверить обновление.

### Чего ещё нет

- Пакетов чужих авторов: `srv-keys` в обычных образах знает один ключ, а добавить свой ещё нельзя.
- HTTPS для репозиториев.
- Манифест программы проверяется только корневым ключом (см. «Запуск»).
- На томе только для чтения сервер не открывает хранилище, если ему нужно что-то записать.

## Примеры RPM-подобных команд `npkg`

```sh
# Декларативная сборка с авто-вычислением <lib pin> из ELF DT_NEEDED и генерацией file.mf
npkg build app.spec --key leaf.key --cert leaf.cert --cert inter.cert --lib-dir ./libs --out app-1.0.npk

# Сухой прогон пакетной транзакции (как rpm --test) и реальная атомарная установка
npkg --root ./sysroot install app-1.0.npk libmath-1.0.npk --test
npkg --root ./sysroot install app-1.0.npk libmath-1.0.npk --user alice

# Запросы в стиле rpm
npkg --root ./sysroot files app
npkg --root ./sysroot owner /apps/app/lib/libmath.so
npkg --root ./sysroot provides mime:text/x-calc
npkg --root ./sysroot requires app
npkg --root ./sysroot whatrequires libmath.so

# Запуск с проверкой
npkg --root ./sysroot run app --help

# Подписи, целостность, откат и очистка
npkg --root ./sysroot sig app
npkg --root ./sysroot verify
npkg --root ./sysroot audit
npkg --root ./sysroot rollback 1
npkg --root ./sysroot gc --keep 2
```
