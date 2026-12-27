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
  .datatypes/                    # плагины GiraffaDesktop .datatype (ABI v1)
  .themes/<theme>/               # data-only темы оформления (HTML/CSS/ассеты)
  <app>/                         # активный изолированный профиль App или Widget
    bin/<exe>                    # + форки nomad.manifest, file.mf, idle.svg/active.svg/...
    res/...                      # страницы, CSS, картинки (в десктопе app://<id>/res/<имя>)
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

`npkg/store/tests/crash.rs` обрывает установку, обновление, удаление, `rollback` и `gc` на каждом шаге записи и проверяет, что `/apps` совпадает либо с прежним состоянием, либо с новым.

## IPC-протокол `srv-pkg` (`proto/pkg.nidl` / `abi/pkgabi`)

Сервис: `PKG_SERVICE_BRAND = tag("pkgs")`. Права задаются битами `badge` двери:

- **Любая дверь (чтение)**: `LIST`, `INFO`, `FILES`, `OWNER`, `PROVIDES`, `REQUIRES`, `WHATREQUIRES`, `RECEIPT`, `VERIFY`, `AUDIT`, `GENERATIONS`, `INSPECT_HANDLE`, `WATCH`.
- **`PKG_BADGE_LAUNCH` / `PKG_BADGE_ADMIN`**: `PREPARE_RUN` с запросом `<app>` или `<app>/<exe>` (проверяет живой отзыв в `srv-keys` и возвращает пути `/apps/<app>/bin/...` и `/apps/<app>/lib` для `FS_OP_MOUNT`).
- **`PKG_BADGE_ADMIN`**: `TXN_BEGIN` (вкл. `TXN_FLAG_TEST` dry-run), `TXN_ADD_HANDLE` (zero-trust передача `(fs_cap, file_handle)`), `TXN_REMOVE`, `TXN_COMMIT`, `TXN_ABORT`, `ROLLBACK`, `GC`.
- **События `WATCH`**: `INSTALLED`, `REMOVED`, `ROLLED_BACK`, `GC`, `REVOKED` (при отзыве ключа в `srv-keys` через `on_keys_event()`).

## Состав

Пути — от `user-servers/`.

| Где | Что |
|---|---|
| `proto/pkg.nidl`, `abi/pkgabi` | протокол `srv-pkg`: схема, сгенерированные из неё слова, кодек фреймов и событий `WATCH` |
| `npkg/format` | `no_std + alloc`: архив `.npk` (`NPK1`), XML-манифесты, `desktop.rs` (`file.mf`), `elf.rs` (`DT_SONAME`/`DT_NEEDED`), квитанции `NRCP1` |
| `npkg/trust` | `no_std + alloc`: сертификаты в формате `libtrust`, `TrustOracle`, `LocalTrustOracle` (`NTRST1`) |
| `npkg/store` | `no_std + alloc`: `PkgFs`, `MemFs`, `StoreEngine` (пакетные транзакции, RPM-запросы, `Widget`/`Datatype`/`Theme`, `rollback`, `gc`, `audit`) |
| `npkg/server` | `no_std + alloc`: ядро сервера `PkgServer` с правами в `badge`, `TXN_*`, `WATCH` и чтением `.npk` через сеанс клиента |
| `npkg/cli` | `npkg` для машины сборки (вкл. `npkg build <spec>`, `install --test`, `files`/`owner`/`provides`/`requires`/`whatrequires`) |
| `npkg/nomad` | программы для Nomad: `npkg` и `srv-pkg`. Клиенты `srv-fs`, `srv-keys` и `srv-exec`; на Linux проверяются против настоящих ядер этих серверов |

## Сборка и проверка

```sh
# из user-servers/
cargo test -p mimoza-pkgabi -p npkg-format -p npkg-trust -p npkg-store -p npkg-server -p npkg-cli -p npkg-nomad
cargo build -p npkg-cli                       # npkg для машины сборки
cargo build --release --target x86_64-unknown-none -p npkg-nomad --features boot   # npkg и srv-pkg для Nomad
cargo run -p nidl                             # после правки proto/pkg.nidl
```

## Запуск

- **Linux**: `npkg --root <каталог> run <app>[/<exe>] [аргументы]` проверяет подпись и отзыв, сверяет хеши программы и закреплённых библиотек, ставит `LD_LIBRARY_PATH` и становится программой (тот же PID). GiraffaDesktop запускает пакеты этой командой.
- **Nomad**: `npkg run` монтирует `/apps/<app>/lib` в `/lib` своей сессии `srv-fs` и передаёт образ `srv-exec`; сам файл проверяет гейт загрузчика.
- Гейт загрузчика знает только корневые ключи `srv-keys`, цепочку сертификатов он не видит. Программа, подписанная ключом разработчика с сертификатом, установится, но `srv-exec` при включённой проверке подписей её не запустит.

### Чего ещё нет в системе

`srv-pkg` и `npkg` собираются под Nomad, но в образ пока не включены: в `srv-init` нет роли `pkg`, в `permabi` — сервисов `keys` и `pkg`. Без них `npkg`, запущенный как обычное приложение, завершается с кодом 4.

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
