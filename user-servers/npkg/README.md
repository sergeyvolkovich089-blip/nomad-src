# `npkg` / `srv-pkg` — пакетный менеджер для Nomad OS

Nix-подобный пакетный менеджер с **удобством `rpm`**, **управлением по IPC (`srv-pkg`)** и **поддержкой GiraffaDesktop** для операционной системы Nomad (`../nomad2/nomad/`):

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
    state.db                     # состояние v2 (атомарная замена tmp -> fsync -> rename)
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

## IPC-протокол `srv-pkg` (`proto/pkg.nidl` / `npkg-abi`)

Сервис: `PKG_SERVICE_BRAND = tag("pkgs")`. Права задаются битами `badge` двери:

- **Любая дверь (чтение)**: `LIST`, `INFO`, `FILES`, `OWNER`, `PROVIDES`, `REQUIRES`, `WHATREQUIRES`, `RECEIPT`, `VERIFY`, `AUDIT`, `GENERATIONS`, `INSPECT_HANDLE`, `WATCH`.
- **`PKG_BADGE_LAUNCH` / `PKG_BADGE_ADMIN`**: `PREPARE_RUN` с запросом `<app>` или `<app>/<exe>` (проверяет живой отзыв в `srv-keys` и возвращает пути `/apps/<app>/bin/...` и `/apps/<app>/lib` для `FS_OP_MOUNT`).
- **`PKG_BADGE_ADMIN`**: `TXN_BEGIN` (вкл. `TXN_FLAG_TEST` dry-run), `TXN_ADD_HANDLE` (zero-trust передача `(fs_cap, file_handle)`), `TXN_REMOVE`, `TXN_COMMIT`, `TXN_ABORT`, `ROLLBACK`, `GC`.
- **События `WATCH`**: `INSTALLED`, `REMOVED`, `ROLLED_BACK`, `GC`, `REVOKED` (при отзыве ключа в `srv-keys` через `on_keys_event()`).

## Состав проекта

| Компонент | Описание |
|---|---|
| `proto/pkg.nidl` | NIDL-схема IPC-протокола `srv-pkg` |
| `crates/npkg-abi` | `no_std`, zero-deps: константы, кодек фреймов `QueryFrame`, события `WATCH` |
| `crates/npkg-format` | `no_std + alloc`: архив `.npk` (`NPK1`), XML-манифесты, `desktop.rs` (`file.mf`), `elf.rs` (`DT_SONAME`/`DT_NEEDED`), квитанции `NRCP1` |
| `crates/npkg-trust` | `no_std + alloc`: `libtrust`-совместимые 512B сертификаты, `TrustOracle`, `LocalTrustOracle` (`NTRST1`) |
| `crates/npkg-store` | `no_std + alloc`: `PkgFs`, `MemFs`, `StoreEngine` (пакетные транзакции, RPM-запросы, `Widget`/`Datatype`/`Theme`, `rollback`, `gc`, `audit`) |
| `crates/npkg-server` | `no_std + alloc`: ядро IPC-сервера `PkgServer` с `badge`-правами, `TXN_*`, `WATCH` и zero-trust чтением `.npk` |
| `crates/npkg-cli` | Хост-утилита `npkg` (вкл. `npkg build <spec>`, batch `install --test`, `files`/`owner`/`provides`/`requires`/`whatrequires`) |
| `nomad-target` | Целевые бинарники для `x86_64-unknown-none`: `npkg.elf` и `srv-pkg.elf`. Клиенты `srv-fs`, `srv-keys` и `srv-exec`; на хосте проверяются против настоящих ядер этих серверов |

## Сборка и проверка

```sh
# Тесты, clippy и сборка всех no_std-крейтов под x86_64-unknown-none (оффлайн)
python3 build.py all

# Клиенты и сервер Nomad на хосте, против ядер srv-fs и srv-keys из ../nomad2/nomad
python3 build.py nomad-host

# Сборка целевых бинарников Nomad OS (out/nomad/{npkg,srv-pkg}.elf)
python3 build.py nomad
```

## Запуск

- **Linux**: `npkg --root <каталог> run <app>[/<exe>] [аргументы]` проверяет подпись и отзыв, сверяет хеши программы и закреплённых библиотек, ставит `LD_LIBRARY_PATH` и становится программой (тот же PID). GiraffaDesktop запускает пакеты этой командой.
- **Nomad**: `npkg.elf run` монтирует `/apps/<app>/lib` в `/lib` своей сессии `srv-fs` и передаёт образ `srv-exec`; сам файл проверяет гейт загрузчика.
- Гейт загрузчика знает только корневые ключи `srv-keys`, цепочку сертификатов он не видит. Программа, подписанная ключом разработчика с сертификатом, установится, но `srv-exec` при включённой проверке подписей её не запустит.

### Чего ещё нет в системе

`srv-pkg` и `npkg` собираются под Nomad, но в образ пока не включены: в `srv-init` нет роли `pkg`, в `permabi` — сервисов `keys` и `pkg`. Без них `npkg.elf`, запущенный как обычное приложение, завершается с кодом 4.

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
