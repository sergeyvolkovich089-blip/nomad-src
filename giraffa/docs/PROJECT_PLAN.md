# GiraffaDesktop / GiraffaOS — Архитектурный и дизайн-план проекта

> Модульный, ОС-агностичный гибридный тулкит визуализации, композитор и среда рабочего стола для кастомной операционной системы.
> Объединяет **режим пиксельных буферов (Mode 1 / Wayland)** и **встроенный HTML+CSS растеризатор (Mode 2)**, идеи **Genera OS (Живые объекты / Powerbox)**, **Haiku + AmigaOS + macOS**, эстетику **Material Design 3 Tonal** и концепцию **Scott Jenson (Responsive Windows, Project Spaces, Fluid Data Flows)**.

---

## 1. Интерактивные макеты внешнего вида

Все актуальные прототипы сохранены в репозитории (открываются в любом браузере, полностью автономные):

- **Основная сессия (GiraffaOS Next v4 — актуальный эталон):** [giraffa_next_v4.html](file:///home/sergey/Documents/GiraffaDesktop/docs/mockups/giraffa_next_v4.html)
  - Монолитная `┐`-панель с округлым внутренним скосом (`R = 24px`) и сжатием в `32px`-миниатюры;
  - Предопределённые системные доски (`🔒 System`) + пользовательские Проекты (`GiraffaOS`, `Design`, `Inbox`, `+`);
  - Морфинг любого окна в живой интерактивный виджет на `┐`-панели перетаскиванием за иконку-ручку;
  - Сплошной `30px` двухцветный заголовок с индивидуальными цветами окон, слиянием при `⤢` и кнопками `⤢` / `✕` во всю высоту заголовка;
  - Поток-трансформер, Полка потока, подсветка совместимых drop-целей, встроенные Мусорка + 450мс Шредер внутри Filer, кнопка сохранения проекта `💾 .project`.
- **Экран входа / блокировки (Greeter):** [giraffa_greeter.html](file:///home/sergey/Documents/GiraffaDesktop/docs/mockups/giraffa_greeter.html)
  - Та же монолитная `┐`-рама с округлым скосом и `30px`-шапкой, живые виджеты экрана блокировки справа, переключение 4 тем в реальном времени (подстройка под тему выбранного профиля) и бесшовный переход в сессию без чёрного мигания.
- **Классическая сессия (v3 — референс со списком приложений слева и `session.conf`):** [giraffa_session_v3.html](file:///home/sergey/Documents/GiraffaDesktop/docs/mockups/giraffa_session_v3.html)

---

## 2. Визуальная анатомия интерфейса

### 2.1. Монолитная `┐`-панель и пространство сессии

Кнопки «Пуск» нет. Точка взаимодействия с системой — **Пространственная доска**, **Файловый менеджер (Filer)** с памятью запусков и **монолитная `┐`-панель**.

```text
+----------------------------------------------------------------------+-----------------+
| [🔒 System] | [GiraffaOS] [Design] [Inbox] [+]    [статус / слияние] | 💾 RU 09:33  ›  | <- Верх ┐ (34px)
+--------------------------------------------------------------------╮ |                 |
|  Пространственная доска Проекта        (округлый внутренний скос)  | | ┌─────────────┐ |
|                                        R = 24px                    | | │ Build (live)│ |
|  ┌──────────┐   +===============================================+  | | │ 6/6 OK  [↖] │ | <- Правая ветвь ┐
|  │ Живой    │   |[📁][+][⊞][→] \\ \ Projects: \ Home: \ [⤢][✕] |  | | └─────────────┘ |    (224px или
|  │ объект   │   +-----------------------------------------------+  | | ┌─────────────┐ |    сжато в 32px
|  │ на доске │   |  [MD]  [CXX]  [DIR]  [TMP]                    |  | | │Полка потока │ |    миниатюры!)
|  └──────────┘   |                                               |  | | │(Flow Shelf) │ |
|                 |  (Мусорка 0) (Шредер 0.45s)            4 obj  |  | | └─────────────┘ |
|                 +===============================================+  | | ┌─────────────┐ |
|                                                                    | | │Трансформер  │ |
|┌───────────────────────┐                                           | | │Drop -> PDF  │ |
|│ [📁] [📄] [>_] (Док)  │ <- Угол 0px (Закон Фиттса)                | | └─────────────┘ |
+--------------------------------------------------------------------+-------------------+
```

### 2.2. Единая `30px`-шапка окна (сплошная во всю ширину)

```text
|<-- Цвет A (действия) -->|\\|<-------- Цвет B (вкладки) ---------->|<-- Кнопки (30px) -->|
+-------------------------+--+--------------------------------------+----------+----------+
| [Иконка-ручка] | + ⊞ →   \\  \  Projects:  \  Home:  \            |    ⤢     |    ✕     |  30px
+-------------------------+--+--------------------------------------+----------+----------+
        │                                                                │          │
        ├─ ЛКМ + тянуть: перенос окна (дотащил до ┐-панели → виджет!)    │          └─ Мягкий красный
        ├─ ПКМ: закрыть только текущую вкладку                           └─ Мягкий зелёный (слияние с верхом ┐)
        └─ СКМ: закрыть всё окно целиком
```

**Ключевые правила геометрии и цвета:**
- **Высота заголовка:** `30px` (настраивается в `session.conf`: `window.header_height = 30`). Вкладки и кнопки `⤢` / `✕` имеют ровно ту же полную высоту `30px` без ступенек.
- **Индивидуальные мягкие Material 3 Tonal пары цветов по `app_id`:**
  - `Filer`: медово-песочный `#EAD39C` → `\\` `#B4C8DF` → джинсово-синий `#7798BD`
  - `Notes`: мягкий шалфейный `#C2DEC9` → `\\` `#9FC4BE` → сланцево-бирюзовый `#68978E`
  - `Build / Terminal`: тёплый сиреневый `#D6CCE8` → `\\` `#ADA8CE` → приглушённый индиго `#7B74A8`
  - При потере фокуса цвета мягко приглушаются (не серые, сохраняется узнаваемость).
- **Кнопки управления:** ровно две — **Развернуть** (`⤢`, мягкий шалфейно-зелёный `#7DC399`) и **Закрыть** (`✕`, мягкий кораллово-красный `#DC8383`).
- **Поведение при `⤢` (развёрнутое окно):**
  1. Шапка окна **бесшовно вливается в верхнюю ветвь `┐`-панели** (нет двойного «бутерброда» шапок).
  2. Тело окна становится безрамочным (`0px`) и идеально повторяет **округлый внутренний скос (`R = 24px`)** монолитной `┐`-рамы.
  3. Правая панель виджетов **автоматически сжимается в `32px`-миниатюры** (остаётся видимой, можно раскрыть кликом прямо рядом с развёрнутым окном; при выходе из `⤢` восстанавливает прежнее состояние).
  4. Нижний левый док мягко прячется за край экрана и выезжает при наведении курсора в левый нижний угол (`0px`).

### 2.3. Сменность тем (`themes/<name>/`)

Темы полностью описаны декларативными HTML+CSS пакетами (работают и для окон Wayland Mode 1, и для Mode 2, и для `┐`-панели, и для Greeter):

| Тема | Характер | Внутренний скос `┐` | Поверхность оболочки |
|---|---|---|---|
| `material-dark` | Тёмная Material 3 Tonal (по умолчанию) | `24px` | `#161A21` / `#1C222D` |
| `material-light` | Светлая бумажно-тональная Material 3 | `24px` | `#E6ECF4` / `#F3F6FA` |
| `haiku-classic` | Классическая светло-янтарная Haiku | `16px` | `#D8DCE3` / `#4B79A8` |
| `amiga-slate` | Тактильный сланцево-терракотовый Amiga | `14px` | `#1C212A` / `#263144` |

---

## 3. Ключевые концепции UX и ОС-архитектуры

### 3.1. Морфинг «Окно ↔ Живой виджет» (Responsive Windows)

Перетаскивание любого окна за иконку-ручку на правую ветвь `┐`-панели не «убивает» его в иконку, а переводит в **режим живого виджета** (`SurfacePresentationMode::Widget`):
- Для **Mode 2 (HTML+CSS)** окон композитор просто меняет контейнер и класс `.giraffa-mode-widget` (и `.giraffa-mode-mini` при сжатии `┐` до `32px`) — приложение автоматически адаптирует вёрстку как responsive-страница.
- Для **Mode 1 (Wayland)** окон композитор может отображать живой уменьшенный буфер-превью (или заголовок+статус).
- Клик по `↖` (или перетаскивание влево на рабочую область) возвращает виджет обратно в полноценное окно (`SurfacePresentationMode::Window`).

### 3.2. Предопределённые системные доски (`Immutable OS Boards`) и Проекты (`Project Spaces`)

В верхней ветви `┐`-панели живут две чётко разделённые категории досок:

1. **Предопределённые системные доски (защищённые, с замком `🔒`, удалить нельзя):**
   - **`🔒 System`** — живые сервисы ОС: статус композитора (Vulkan FPS/VRAM), `libinput` / устройства ввода, Powerbox-брокер, политика корзины/VFS, сетевые и аудио-демоны, системный журнал.
   - *(Опционально расширяемые ОС)* **`🔒 Devices`** (мониторы, накопители, периферия) и **`🔒 Control`** (темы, конфиг `session.conf`, локализация).
   - Сервисы ОС отображаются на доске как живые визуальные объекты/карточки (заменяя разрозненные «Панель управления», «Диспетчер задач» и «Системный трей»).
2. **Пользовательские Проекты (`GiraffaOS`, `Design`, `Inbox`, `+`):**
   - Каждый Проект — это самостоятельное пространственное рабочее пространство, хранящее:
     - открытые окна, их вкладки и режим (`window` / `widget` / `maximized`);
     - контекст Filer (активные папки/вкладки и память запусков приложений);
     - закреплённые на фоне **Живые визуальные объекты**;
     - локальную историю и акцентное свечение доски.
   - **Полка потока (`Flow Shelf`)** в `┐`-панели сквозная — позволяет переносить живые объекты и файлы между любыми Проектами.

### 3.3. Сохранение состояния проекта как файл (`.giraffa-project`) — Native State Snapshot API

> Доступно **только для нативных приложений Giraffa** (`ClientOrigin::Giraffa`). Внешние Wayland-приложения считаются эфемерными (`ephemeral`) — их внутреннее состояние не сериализуется в файл проекта.

Пользователь может сохранить текущую работу Проекта целиком в переносимый файл `my_work.giraffa-project` (который сам является **Живым Объектом** типа `giraffa/project.snapshot` — его можно положить в Filer, на Полку потока, передать или открыть двойным кликом для полного восстановления среды).

```mermaid
sequenceDiagram
    participant User as Пользователь / Session
    participant WM as SessionManager / WM
    participant App1 as Нативный Filer (libdisplay)
    participant App2 as Нативный Notes (libdisplay)
    participant WL as Wayland App (Mode 1)
    participant VFS as VFS / .giraffa-project

    User->>WM: SaveProjectState("GiraffaOS", target_path)
    Note over WM,WL: Wayland-клиенты помечаются ephemeral (пропускаются)
    WM->>App1: RequestStateSnapshot(snapshot_id, OsHandle shm)
    WM->>App2: RequestStateSnapshot(snapshot_id, OsHandle shm)
    App1-->>WM: StateSnapshotReady(snapshot_id, schema="giraffa.filer.v1", bytes)
    App2-->>WM: StateSnapshotReady(snapshot_id, schema="giraffa.notes.v1", bytes)
    WM->>VFS: Запись архива/контейнера .giraffa-project (layout + widgets + board + native states)
    VFS-->>User: Живой объект giraffa/project.snapshot на Полке / в Filer
```

**Что добавляется в протокол (`shared/protocol`) и `toolkit/libdisplay`:**
- `CapabilityFlag::StatePersistence` — нативное приложение объявляет поддержку сохранения/восстановления состояния при `Hello`.
- **Server → Client:**
  - `RequestStateSnapshot { snapshot_id, surface_id, reason }` (+ опциональный `OsHandle` для больших состояний)
  - `RestoreStateSnapshot { surface_id, schema_version, state_bytes }` (+ опциональный `OsHandle`)
- **Client → Server:**
  - `SubmitStateSnapshot { snapshot_id, surface_id, schema_version, status, state_bytes, restore_command }`
- **Формат файла `.giraffa-project`:** FlatBuffers/JSON-манифест (версия схемы, имя проекта, тема/акцент, раскладка окон + свёрнутые виджеты на `┐`-панели, объекты пространственной доски, и секция `native_apps[]` с бинарным/JSON состоянием каждого нативного приложения и его `app_id`).

### 3.4. Файловый менеджер (`giraffa_filer`), абстрактная Мусорка и Шредер

- **Встроенные drop-зоны внизу слева окна Filer:**
  - **Мусорка (`ITrashPolicy` — переносимая абстракция):**
    1. `SuffixTrashPolicy` — переименование в `filename.trashed` (100% переносимо на любую ФС кастомной ОС);
    2. `XattrTrashPolicy` — выставление расширенного атрибута `user.giraffa.trashed=1` (не ломает имя файла на ФС с xattr);
    3. `VaultTrashPolicy` — перенос в выделенное хранилище корзины с журналом восстановления.
  - **Шредер (`IVfsBackend::shred`):** физическая защита от случайного промаха — **удержание перетаскиваемого файла `450 мс`** с круговым прогрессом раскрытия створок (ноль модальных диалогов «Вы уверены?»), затем многопроходная перезапись и безвозвратное удаление.
- **Память запусков («Живой десктоп»):** Filer ведёт `LaunchMemoryStore` — хранит историю/частоту запусков, последний контекст и открытые вкладки приложений.
- **Жестовый интерфейс:** Drag & Drop с подсветкой всех совместимых drop-целей + радиальное жестовое меню (ПКМ) + перетаскивание виджета `💾 Save` из шапки окна в Filer через Powerbox.

### 3.5. Бесшовный Greeter (Экран входа и блокировки)

- Работает на том же `RasterWorker` + `WindowManagerThread` и на той же монолитной `┐`-раме с `R = 24px` и `30px`-шапкой.
- Переключение профиля мгновенно подгружает **личную тему пользователя (`tokens.css`)** и тихий статус его живой сессии.
- При разблокировке карточка входа пружинно растворяется без переинициализации видеовывода (ноль чёрного мигания).

---

## 4. Общая архитектура системы

```mermaid
flowchart TB
    subgraph Backends["HAL / Платформенные бэкенды"]
        WL["WaylandVulkanBackend (Nested Dev)"]
        LI["LibinputSource + evdev_keymap"]
        DRM["DRM/KMS (Custom OS / Bare Metal)"]
    end

    subgraph Core["Ядро композитора и сессии (display/)"]
        WMT["WindowManagerThread (Spring Physics + Layouts + Projects)"]
        RE["RasterEngine + CompositorScene (Grabs + 30px Themes)"]
        SM["SessionManager (┐-Panel + System Boards + .giraffa-project)"]
        RW["RasterWorker Threads (Desktop / ┐-Panel / Greeter)"]
    end

    subgraph Shared["Общие ОС-агностичные модули (shared/)"]
        PROTO["protocol (FlatBuffers + StatePersistence)"]
        IPC["ipc (InMemory + POSIX AF_UNIX/memfd)"]
        CFG["config (session.conf + hot-reload)"]
        VFS["vfs (IVfsBackend + ITrashPolicy + Shredder + LaunchMemory)"]
        OBJ["objects (Genera Live Presentations + Translators)"]
        I18N["i18n (Boost.Locale + .mo/KV)"]
        INP["input (InputQueue + IKeymap)"]
    end

    subgraph Apps["Приложения (toolkit/libdisplay + Wayland)"]
        FILER["giraffa_filer (Native Mode 2 + StatePersistence)"]
        NOTES["giraffa_demo_editor / Notes (Native Mode 2)"]
        WAYAPP["Wayland Client (Mode 1 Pixel / Ephemeral)"]
    end

    Backends --> WMT
    WMT <--> RE
    WMT <--> SM
    SM --> RW
    Core --> Shared
    Apps <--> IPC
    IPC <--> Core
```

---

## 5. Текущий статус и дорожная карта реализации

### Уже реализовано и покрыто тестами (12/12 CTest suites ✅)
- [x] `shared/protocol` — FlatBuffers-протокол (Mode 1, Mode 2, Input, i18n, Live Presentations, Titlebar Widgets, Powerbox Transfer, StatePersistence, `PresentationModeChanged`).
- [x] `shared/ipc` — `OsHandle`, `SharedMemoryRegion`, `InMemoryTransport` + `POSIX AF_UNIX` (`SCM_RIGHTS` + `memfd_create`).
- [x] `shared/config` — `ConfigDocument`, `SessionConfig` ([session.conf](file:///home/sergey/Documents/GiraffaDesktop/config/session.conf)), `ThemePack` (4 встроенных темы: `material-dark`, `material-light`, `haiku-classic`, `amiga-slate`).
- [x] `shared/vfs` — `IVfsBackend` (`LocalFsBackend` + `InMemoryVfsBackend` с поддержкой именованных форков `file::fork`), `ITrashPolicy` (`Suffix` / `Xattr` / `Vault`), `shred_file`, `LaunchMemoryStore`, `ProjectSnapshot`.
- [x] `shared/apps` — `.giraffa-app` манифесты (`AppRegistry`), `IAppLauncher` (`posix_spawnp`), платформенные ресурсы приложений `IAppResources` (`ForkAppResources` для GiraffaOS `file::fork` и `XdgAppResources` для Linux hicolor/pixmaps) + резолвер `app://<id>/icon/<state>`.
- [x] `shared/i18n` — `Boost.Locale`, `.mo`/KV каталоги, живой `[data-i18n]`, RTL.
- [x] `shared/objects` — `TypeRegistry`, трансляторы (`fs.file -> fs.dir`), `PresentationSnapshot`.
- [x] `shared/input` — ОС-агностичные события, `IInputSource`, `IKeymap`, `InputQueue` с coalescing/clamping.
- [x] `display/raster` — `ICanvas2D`, `DisplayList`, `NanoVGCanvas`, `FontEngine` (HarfBuzz), `ResourceStore` (LunaSVG + `ImageDecoderRegistry` с magic-byte sniffing и `app://` URI-загрузчиком), `DocumentSurface` (litehtml), нативные `WindowChrome` и `ShellSurfaceContent` (с `app://` иконками состояний в шапке и доке), `WindowTheme`, `RasterWorker`, `CompositorScene` с Grab-машиной.
- [x] `display/window_manager` — `SpringFloat`/`SpringRect`, `LayoutEngine`, `WorkspaceManager` (`SystemLocked` + `UserProject`), `WindowManager`, `SessionManager` (чистый state-machine сессии + типизированные `ShellHookEvent` / `SessionAction`), `ProjectSnapshotCollector`, `WindowManagerThread`, живой IPC-сервер с изоляцией клиентов.
- [x] `display/backend` — `IPlatformBackend`, `evdev_keymap`, `LibinputSource` и `WaylandVulkanBackend` (`nanovg::vk` + `xdg-shell` + `xkbcommon`).
- [x] `examples/demo_editor` и `examples/filer` — нативные клиенты на `Giraffa::libdisplay`.

### Инфраструктура
- Git: сторонние litehtml / nanovg / harfbuzz / flatbuffers — подмодули (`git clone --recurse-submodules`), остальное в `extern/`.
- Локальный CI: `tools/ci.sh` (сборка + `ctest`), `tools/ci.sh --full` (+ ASan/UBSan в `build-asan/`, нужны `libasan libubsan`). Хук перед коммитом: `git config core.hooksPath tools/git-hooks`.

### Этапы реализации (Roadmap)

- **Этап 1 — Чистка демо и ОС-агностичные конфиги (`shared/config`)**
  - [x] Вычищен временный демо `pixel stream` из [main.cxx](file:///home/sergey/Documents/GiraffaDesktop/display/window_manager/src/main.cxx).
  - [x] Реализован `shared/config` (`ConfigDocument` + `SessionConfig` + 4 `ThemePack`).
  - [ ] Hot-reload `session.conf` / `theme.conf` по изменению файла.

- **Этап 2 — Абстракция VFS, Мусорки, Шредера, Форков и Памяти запусков (`shared/vfs`, `shared/apps`)**
  - [x] `IVfsBackend` (`LocalFsBackend` + `InMemoryVfsBackend`), `ITrashPolicy` (`Suffix` / `Xattr` / `Vault`), `shred_file`, `LaunchMemoryStore`.
  - [x] Плоские именованные форки `file::fork`, `IAppResources` (`ForkAppResources` / `XdgAppResources`), content-based `ImageDecoderRegistry`, `app://` иконки в `WindowChrome` и доке.

- **Этап 3 — Протокол сохранения проектов (`.giraffa-project`), Изоляция клиентов и `SessionManager`**
  - [x] Протокол `StatePersistence` (`RequestStateSnapshot`, `SubmitStateSnapshot`, `RestoreStateSnapshot`), `PresentationModeChanged`, глобально уникальные `SurfaceId` (`client_id << 32`), прямые ответы и изоляция клиентов (`client_isolation_test`).
  - [x] `ProjectSnapshotCollector`, доверенный реестр `.giraffa-app`, `IAppLauncher`, открытие `.giraffa-project` с Полки и через `--open-project`.
  - [x] Выделен тестируемый `wm::SessionManager` (`session_manager_test`), типизированные `ShellHookEvent` заменили строковые `wm-maximize:`/`wm-morph:` хуки, `MergedHeader` использует per-app цвета.
  - [x] Подключены колбэки `StatePersistence` (`giraffa.filer.v1`, `giraffa.notes.v1`, `giraffa.build.v1`) и `PresentationModeChanged` в `giraffa_filer`, `demo_editor` и `giraffa_build`, а также восстановление режимов `maximized` / `widget` при открытии `.giraffa-project`.
  - [x] Большие состояния (> 32 KiB, до 16 MiB) прозрачно передаются через `OsHandle` (`state_handle_index` + `state_size`) в `libdisplay` и `RasterEngine`.
  - [x] Сообщение клиент → сервер `OpenObject` (`Connection::open_object`) с доверенным разрешением через `AppRegistry` (`plan_object_open`) и открытием файлов / `.giraffa-project` двойным кликом из `giraffa_filer`.

- **Этап 4 — Нативная `30px` Material Tonal тема и монолитная `┐`-панель**
  - [x] Нативные `WindowChrome` (`30px` двухцветная шапка, per-app цвета, `⤢`/`✕`, слияние при `⤢`) и `ShellSurfaceContent` (`R = 24px`, сжатие в `32px`, `🔒 System` с карточками сервисов, док в углу `0px`).
  - [x] Настоящий живой морфинг окон в слот `┐`-панели (`SessionActionDockWidget` / `SessionActionUndockWidget`, флаг `Window::morphed_widget`, frameless рендер реальной интерактивной поверхности клиента в `live_body_height` слоте с переключением `.giraffa-mode-widget` / `.giraffa-mode-mini`).
  - [x] Реальные плагины Поток-трансформера (`FlowTransformerRegistry`: `Markdown → HTML`, `Text → Report`, сохранение в `.giraffa_state/flow_exports/`) и интерактивные действия на карточках системной доски `🔒 System` (`Cycle Policy`, `Next Theme`, `Clear Shelf`).

- **Этап 5 — Полноценный `giraffa_filer`, `giraffa_greeter` и Wayland/Bare-metal**
  - [ ] Довести `examples/filer` (`giraffa_filer`): вкладки в `30px` шапке, Drag & Drop в Мусорку и `450мс` Шредер с круговым прогрессом, радиальное жестовое меню, просмотр форков `::`.
  - [ ] Реализовать `giraffa_greeter` (экран входа/блокировки на общей `┐`-раме с живым переключением тем и бесшовным переходом в сессию).
  - [ ] Wayland-сервер (frontend) поверх `CompositorScene` для запуска сторонних Mode 1 приложений + bare-metal `DRM/KMS` бэкенд.
