# POSIX.md — libposix, слой совместимости с POSIX (итерация 8)

## 1. Что это и где граница

srv-fs остаётся план9-образным сервером (серверные хендлы, никаких fd,
`.`/`..` отказаны на границе протокола — правило без-TOCTOU итерации
fs-abi v2/v3). **Вся POSIX-половина процесса живёт в `libposix`**
(`mimoza-libposix`, `libposix/`): fd-таблица, errno, лексические пути,
O_\*-флаги, курсор `lseek`, раскладки записей, stdio-слоты, CWD.

```
Программа (Rust: Posix<V>; C: posix_*)
   └─ libposix ── fd-таблица (lowest-free), errno musl, пути (., .., cwd),
        │          O_*, курсор/append, struct stat (144Б), dirent, stdio 0/1/2
        └─ trait Vfs (типизированные операции srv-fs)
             ├─ FakeVfs (тесты) — настоящий FsServer+RamFs in-process
             └─ RealVfs (цель) — ClientSession → srv-fs (скрэтч-фрейм, caps[0])
```

Крейт собран для x86_64-unknown-none (`posix-demo`, boot-фича) и для
хоста (вся батарея — 16 интеграционных + 17 юнит-тестов).

## 2. Эталон — musl 1.2.5 (MIT), числа и семантика, не код

Ни одной строки musl не компилируется; заимствованы и заморожены
тестами (проверки против tarball):

| Что | Откуда в musl | Где |
| --- | --- | --- |
| errno-ряд (EPERM=1 … ELOOP=40, ENODATA=61) | arch/generic/bits/errno.h | errno.rs |
| `struct stat` x86-64, 144 байта | arch/x86_64/bits/stat.h | stat.rs |
| `struct dirent` (d_ino/d_off/d_reclen/d_type/d_name), reclen-формула | arch/generic/bits/dirent.h | stat.rs |
| O_\*-биты (O_CREAT=0o100 … O_CLOEXEC=0o2000000), SEEK_\*, AT_FDCWD | arch/generic/bits/fcntl.h | api.rs |
| PATH_MAX=4096, NAME_MAX=255, SYMLOOP_MAX=40 | include/limits.h | path.rs |
| Правило fd-аллокации **lowest free** | Linux fs/file.c `alloc_fd` (musl — просто syscall) | table.rs |
| dup/dup2 — одно file description на два дескриптора | POSIX/Linux | table.rs (двухуровневая таблица) |

## 3. Разрешение путей — лексическая половина

`.` выбрасывается, `..` выталкивает компоненту из стека (нативная
конкатенация, «до-ядерная» половина musl); относительный путь едет от
CWD, абсолютный — свой. `..` выше корня остаётся в корне (правило
Linux). **Трейлинг-симлинк** сервер не следует (его граница): libposix
следует сам — STAT → kind=симлинк → readlink → цель резолвится от
родителя линка, счётчик прыжков ≤ SYMLOOP_MAX → иначе ELOOP.

**B.1 (2026-12-12): физический `..` закрыт.** Пути без `..` по-прежнему
резолвятся лексически (это точно: промежуточные симлинки сервер следует
внутри одного шага). Путь с `..` идёт через `Posix::resolve_physical` —
покомпонентный walk (`vfs.walk` + readlink, бюджет SYMLOOP_MAX), где
`..` выталкивает ФИЗИЧЕСКИЙ стек; chdir/realpath всегда физические
(CWD — реальное слово). Тело симлинка теперь допускает `.`/`..`
(`fs::valid_symlink_body`, wire-пути OPEN/MOUNT по-прежнему без точек —
`valid_target`); ramfs `resolve_dir` шагает `..` в физического родителя
(корень — свой пол), трейлинг-follow libposix сначала физически
резолвит родителя линка, если цель несёт `..`. Линк в синтетические
деревья/remote-авторитет откатывается на лексическое правило хвоста.

## 4. O_\*-плоскость и права

`O_CREAT` (создание под открытым родителем, гонка `EEXIST` → повторный
open), `O_EXCL` (вердикт только на СУЩЕСТВУЮЩУЮ цель), `O_TRUNC`
(файлы, EINVAL на каталоге), `O_APPEND` (курсор = размер перед каждой
записью), `O_DIRECTORY` (ENOTDIR после follow), `O_NOFOLLOW` (открыть
сам линк — он же readlink-хендл), `O_CLOEXEC` (принят, инертен — exec
нет). Направление доступа (O_RDONLY/O_WRONLY/O_RDWR) — **клиентская
дисциплина** (EBADF на неправильном направлении); серверные права —
сессионные (грант минта). Права на инодах не enforced — сессионная
модель остаётся над битами режима; v4-сервер несёт биты честно
(§4а), v3-сервер докладывал 0777 + S_IF\*, отказ доступа — это EACCES
сессии, никогда не бит режима.

### 4а. Атрибутная плоскость (v4, раунд «ФС через атрибуты»)

FS_ABI v4 (HLFS-spec ЗВ-5) несёт семь глаголов — GETATTR (96-байтный
ряд атрибутов одним ответом), SETATTR (mode/uid/gid одним рекордом с
сентинелами «не трогать»), SETTIME (atime/mtime с посимвольным
`UTIME_OMIT`), XGET/XSET/XLIST/XREMOVE (именованные атрибуты,
значение ≤ одного кадра). libposix поверх них — весь метаданный-ряд
POSIX.1-2017: `chmod`/`fchmod`/`fchmodat`/`lchmod`, `chown`/`lchown`/
`fchown`/`fchownat` (каждое −1 — «не менять»), `umask` (клиентское
слово, применяется при создании: 0666/0777 и `~mask` через SETATTR
после CREATE), `utimensat`/`futimens` (NULL-ряды = текущие часы,
`UTIME_NOW`/`UTIME_OMIT` посимвольно), 12 xattr-функций (`setxattr`/
`l*/f*`, get/list/remove — флаги `XATTR_CREATE`→EEXIST,
`XATTR_REPLACE`→ENODATA, отсутствие имени → ENODATA). `stat`/`fstat`
берут полный ряд одним GETATTR (mode целиком, uid/gid, настоящий
nlink — у каталога 2 + подкаталоги, три времени раздельно); v3-only
сервер отвечает откатом на прежний ряд 0777 — версию согласует сам
stat. Бюджеты xattr: имя — компонент (≤255), значение ≤ 4096,
≤64 имени на узел (свыше — ENOSPC узла).

## 5. stdio 0/1/2 и раскладки

Слоты 0/1/2 заняты с рождения: `write(1/2, …)` едет в **ядрерный лог**
(31-байтовый бюджет строки, полный счёт в ответ), `read(0, …)` — EOF
(/dev/null-подобно: консольного ввода нет), `lseek` — ESPIPE, `fstat` —
EBADF, `close` — успех. `open` никогда не раздаёт 0–2. `struct stat`
— 144 байта musl-раскладки; dirent — упакованные записи по
`d_reclen = (19 + имя + 1 + 7) & !7`, `getdents`-страницы резюмятся по
куке последней упакованной записи.

## 6. C-поверхность

`extern "C"`-ряд с префиксом `posix_*` (голые `open`/`read` принадлежат
llvm-libc —docs/servers.md §15; OSUtil-оверлей раунда llvm-libc
сведёт их с этим рядом): `posix_init(fses, pool, as_cap, ring_va,
scratch_va, window_va)` рождает процесс-синглтон (`Posix<RealVfs,
LogConsole>`, без потоков — один init, один поток), далее
posix_open/close/read/write/lseek/dup/dup2/unlink/mkdir/rmdir/rename/
chdir/readlink/stat/lstat/getcwd/getdents/errno — с POSIX-конвенцией
возврата (-1 + posix_errno()); метаданный-ряд (`posix_chmod/fchmod/
fchmodat/lchmod/chown/lchown/fchown/fchownat/umask/utimensat/futimens`,
xattr-ряд: posix_setxattr/getxattr/listxattr/removexattr) — раунд
атрибутной плоскости. posix-demo (boot-бинарь) гоняет весь
ряд на цели.

### 6а. Чего касаются программы Unix (2026-12-29)

`c/unix.c` — то, без чего не собрать BusyBox и GNU `make`: `getline`, `popen`, `system`, семейство `mkstemp`, `ppoll`, `sigsuspend`, `getrlimit`, `times`, `uname` и подобное. Чего в системе нет, отвечает честным отказом: `mknod` — `ENOSYS`, смена владельца и пользователя — `EPERM`. `vendor/musl` — чистые алгоритмы оттуда без правок: `regex`, `glob`, `fnmatch`, `getopt_long`, `nftw`, `strptime`.

Приёмка — сами программы: порты `busybox` (1.38.0) и `make` (4.4.1). Управления заданиями в `sh` нет: терминал принадлежит одной группе программ. Ссылок на HLFS нет, `tar` говорит об этом и идёт дальше. `make` сам ставит `/system/posix/bin` первым в `PATH`: одноимённые команды Nomad понимают другие аргументы.

## 7. Открытые пункты

- ~~**Физический `..` после симлинка**~~ — закрыто 2026-12-12 (B.1, §3).
- **Энтропия/stdin** — консольного сервера нет; слот 0 читает EOF до
  tty-раунда.
- **llvm-libc OSUtil-оверлей** — сведение голых `open`/`read` C-мира с
  `posix_*` (docs/servers.md §15).
- **FD_CLOEXEC / fork-плоскость** — с появлением exec; O_CLOEXEC принят
  как словарное слово, инертен.
- **fd-бюджет 64 слота** (`FD_MAX`, EMFILE) — статический бюджет
  маленькой машины; раунд fork/exec пересмотрит.

## 8. Изменённые файлы

Новые: `libposix/` (Cargo.toml, src/{lib,errno,vfs,table,path,api,stat,
stdio,real}.rs, tests/posix_battery.rs, demo/main.rs). Изменённые:
`abi/fs/src/lib.rs` (v4: `valid_target`, `decode_name_and_target`,
`FS_TARGET_MAX`), `servers/fs/src/{ramfs,server,serve}.rs` (v4-walk
целей симлинков: абсолютные и многосоставные, без точек), `Cargo.toml`
(участник libposix), `PORT.md`.
