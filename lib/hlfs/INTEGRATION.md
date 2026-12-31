# HLFS → srv-fs: план интеграции (M1)

Статус: hlfs 0.5.0 перенесена в воркспейс userspace (`lib/hlfs` — ядро,
`tools/hlfs-tools` — CLI; спека — `HLFS-spec-0.2.md`, состояние кода —
M0+M2 + термовый индекс и truncate (2026-12-13): WAL, аллокатор AG,
write-путь create/write/remove/rename/truncate/commit с COW, fsck L0/L2,
термовый индекс §13 (поиск по имени и содержимому, зеркало OID 5),
журнал-лог §4.9 (0.5, 2026-12-23), стенд обрыва `tests/crash.rs`). HLC1-кластеры с TLV и версии `;N` — ещё не реализованы
(честные `Unsupported`). Дата: 2026-12-13.

## 1. Три шва (spec §3.1 → существующий код)

```
клиент ── FS_ABI v3 ──► srv-fs (VFS/namespace/serve)
                           │ трейт FsBackend (libexec/servers/fs/src/backend.rs)
                           ▼
                    HlfsBackend (новый модуль libexec/servers/fs) ──► hlfs::Volume
                           │ трейт BlockDevice (lib/hlfs/src/block.rs)
                           ▼
                    GioDevice ── GIO ──► srv-disk ──► драйвер
```

### 1.1 HlfsBackend: FsBackend ← Volume

Домашний стиль srv-fs — бэкенды как модули крейта (ramfs.rs, constfs.rs),
поэтому адаптер — `libexec/servers/fs/src/hlfs_backend.rs`, деп `hlfs =
{ path = ".", default-features = false }` (для
x86_64-unknown-none ядро собирается как no_std).

| FsBackend | hlfs | Примечание |
|---|---|---|
| `root()` | `sb.root_oid` (1) | |
| `NodeId` | OID | стабильные, не переиспользуются |
| `node_gen`/`validate` | `gen` головы | Fid-дисциплина v3 бесплатно |
| `lookup(dir, name)` | `Volume::lookup` | линейный скан readdir — ок для M1 |
| `stat(node)` | `Volume::stat` → `StatOut` | `ident` → `NodeStat.ident`; `version` = gen |
| `readdir(dir)` | `Volume::readdir` + stat детей | размер ребёнка требует головы; мини-головы амортизируют (15/блок) |
| `read` | `Volume::read` | per-page CRC уже в пути; `E_CORRUPT` локализован до страницы |
| `write` | `Volume::write` | COW внутри hlfs; resident↔extent автоматически |
| `create(dir, name, kind)` | `ops::create` | **нужен рефакторинг сигнатуры path→(dir_oid, name); mkdir отсутствует — добавить `Head::new_dir`** |
| `remove` | `ops::remove` | тот же рефакторинг |
| `truncate(node, size)` | `Volume::truncate` (0.4, §5) | усечение/рост одной транзакцией; граничный кластер — COW, рост — дырой |
| `rename` | `Volume::rename_in` | одна транзакция, gen переносимого не растёт |
| `search(query, names_only, limit)` | `Volume::search` (0.4, §13) | пути от корня тома; ядро srv-fs срезает до поддерева поиска |
| `flush` (FSYNC) | `Volume::sync` | одна транзакция журнала (§4.9) |
| `unmount` | `Volume::commit` | checkpoint и CLEAN: извлечение носителя, выключение |
| `unsynced` | `Volume::unsynced` | без новых операций время в томе не идёт: срок НФТ-3 держит рабочий поток srv-fs (`lanes::Watched`) |
| `statvfs()` | `Volume::df()` | `DfStat` → `StatVfs` |
| время | `set_time()` | now_ms → нс от якоря 1601 (+11644473600000 мс сдвиг, ×10⁶) |

Ошибки (HlfsError → FsError): Noent→NoFile, NotDir→NotDir, IsDir→NotFile,
Range→BadPath, Inval→BadPath, Access→**нужен новый вариант `Perm`
(FS_E_PERM)**, Corrupt/Io→**нужен новый вариант `Io` (FS_E_IO)**,
ReadonlyVersion→ReadOnly, Unsupported→Unsupported, Unresolved→Unsupported
(M5: hlfs-fetch).

### 1.2 GioDevice: BlockDevice ← GIO

Новый модуль `servers/fs/src/gio_device.rs` (или в libdrv рядом с другими
клиентскими адаптерами). Ключевые решения:

- **Один фрейм пула на устройство, постоянный маппинг** — паттерн
  module-windows из main.rs. `SYS_POOL_ALLOC` не имеет free: фрейм на
  каждый блок нельзя. Размер: order под 1 МиБ (ЗД-2 на перспективу).
- `nblocks()` = INFO: `lba_count * block_size / 4096`; трансляция
  512-байтовых секторов — здесь, не в ядре hlfs (ЗД-5).
- `read_block` = GIO READ {lba, 1}; `write_block(fua)` = WRITE (+FLUSH при
  fua — честный FUA-флаг это трек ЗД-1 в srv-disk); `flush()` = GIO FLUSH.
- Мультиблочные транзакции и readahead — M6, не M1.

### 1.3 Композиция srv-fs (main.rs)

- Birthrights: + GIO endpoint (кабинет как у srv-net: DEV_CLAIM/connect из
  конфига Init); диск → `Volume::mount(GioDevice::new(ep))`.
- `backends.push(Box::new(HlfsBackend::new(vol)))`; `Namespace::bind("/vol", "/", idx)`
  — биндинг делает Init (сейчас — конфиг-канал, как dev.manifest.N).
- `set_read_only(false)` безопасен глобально: ConstFs отказывает мутациям
  сам (Unsupported/ReadOnly по конструкции), HlfsBackend решает по
  `poisoned`/возможностям тома.
- Хост-тесты: `FsServer` над `fake::FakeKernel` + `Volume<MemDevice>` —
  полный диспетчер FS_ABI против настоящей ФС без QEMU (дисциплина НФТ-6).

## 2. Дыры hlfs, влияющие на интеграцию

| # | Что | Куда |
|---|---|---|
| 1 | `create`/`remove` принимают path-строку | рефакторинг на `(dir_oid, name)` + тонкие path-обёртки для CLI |
| 2 | Нет mkdir (create рождает только KIND_FILE) | `Head::new_dir` + вставка записи; пустой каталог может жить в мини-слоте (§4.3) |
| 3 | `pack_obj_table` пересобирает всю цепочку HLT1 на каждую транзакцию | O(таблица) на create/remove; приемлемо до тысяч объектов, HLX1/внутренние уровни — следующий срез |
| 4 | `write` материализует весь затронутый диапазон + COW-края в RAM | бюджет памяти srv-fs (квота пула); для M1-M2 ок, ЗВ-7/окно — позже |
| 5 | rename/truncate отсутствуют | дефолтные отказы трейта честны; реализация — с ЗВ-6 |
| 6 | Дубль doc-comment у `remove` (ops.rs) | мелочь, убрать |

## 3. Шаги M1 (по спеке §11, read-only первым срезом)

1. ✅ `hlfs`: рефакторинг create/remove на (dir_oid, name) + mkdir
   (2026-11-11): `create_in(dir_oid, name, kind, data)` / `remove_in → oid`
   / `mkdir(path)`; `Head::new_dir` (KIND_DIR+RESIDENT, пустой
   resident-каталог, форма корня mkfs); path-формы остались обёртками.
   `mkdir`/`rm` в hlfs-shell. 33/33 тестов (+2 каталоговых), e2e fsck «том цел».
2. ✅ `srv-fs`: `hlfs_backend.rs` read-only (2026-11-11, параллельный агент):
   NodeId=OID, `RefCell<Volume>` (трейт `&self`, сервер однопоточный),
   readdir-сортировка по имени (hlfs отдаёт hash-порядок), stat каталога =
   число детей, mtime ns-1601→unix ms, read-кламп за EOF→0,
   `FsError::Io→FS_E_IO`; Access→Unsupported до write-среза (Perm отложен);
   write-plane → ReadOnly. 84/84 тестов srv-fs (+13, вкл. диалоги WALK/STAT/
   READ/READ_WINDOW/READDIR/STATVFS через FakeKernel над Volume<MemDevice>).
3. ✅ `gio-device` — отдельный крейт `lib/gio-device` (2026-11-11, агент):
   шов `GioChannel` (фрейм+CALL) с fake (мини-сервер по ступеням disk/server.rs:
   validate/покрытие/all-or-nothing/эхо-тега; block_size 512 и 4096, media_ro,
   инъекции E_IO и порчи) и real (feature `mimoza`, ring-3, окно
   0x2000_0000_0000_0000); fail-closed трансляция секторов (ЗД-5), fua→
   WRITE+FLUSH (TODO→ЗД-1 готов: WRITE_FUA). 10/10 тестов (золотой roundtrip
   mkfs→512-секторный GIO→mount, порча→E_CORRUPT страницы, bounds).
4. ✅ (переехало из п.6) ЗД-1: write-back кеш srv-disk (2026-11-11, агент):
   flush вниз по возрастанию LBA = барьер журнала; FUA точечный (не сметает
   кеш); жертва-вытеснение с сохранением при отказе устройства; GIO_OP_WRITE_FUA=5
   (аддитивно); `device::BlockDevice::write_fua` с default-телом write+flush
   (никто из реализаторов не сломан). 49/49 gio+disk (+11).
5. Хост-интеграция: ЗАКРЫТА п.2 (диалоговые тесты через serve+FakeKernel).
6. ✅ QEMU-смок (2026-11-15): srv-disk (virtio-blk) ← GioDevice ← hlfs ←
   srv-fs; demo.hfs — сам диск (16 МиБ, суперблок в LBA0); клиент
   crt-demo (FS_ABI: OPEN "/v/pattern.bin" → READ@0 4096 Б → READ-хвост
   1984 Б → CLOSE) — exit 0, контент против эталона тома. Состав:
   `gio` connect-грант (бренд GIO_SERVICE_BRAND в include/abi/gio), монтирование
   в композиции srv-fs main.rs, bind "/v" (проводной лимит inline-пути
   15 байт+NUL не даёт "/vol" для этого таргета), спавн клиента с
   грантом fses. Попутные починки: паник-хендлер srv-fs переведён с
   COM1 `out` (#GP из ring 3 — текст терялся весь) на SYS_LOG; стек
   сервера в лоадере 16 КиБ → 64 КиБ (глубокий hlfs-walk переливал
   хвост стека в .data/.bss — порча глобалов проявлялась как случайные
   OOM/page-fault/#GP). ЗД-1 (write-back кеш) пригодился: READ идут
   через кеш сервера. Осталось: M2-проводка записи (п.7).
7. Включение записи (M2-проводка): write-плоскость бэкенда, FSYNC →
   `Volume::commit()`; время от srv-timer в set_time.

## 4. Билд-заметки

- hlfs: edition 2021 (воркспейс — 2024; на членов воркспейса не влияет),
  default feature `std`; в серверных крейтах — `default-features = false`.
- none-target сборки: исключать `tools/hlfs-tools` (std-бинары) — как
  mimoza-sign в build-скриптах.
- Тесты: `cargo test -p hlfs` (host), `cargo test -p srv-fs` (host, после
  шага 2), target-сборка через build.sh.
