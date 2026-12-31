# Сборка и отладка Nomad

Путь к образу один: `scripts/build.py` читает профиль, составляет граф зависимостей и отдаёт его Ninja. Cargo и Zig работают внутри графа отдельными шагами.

## Что нужно

- Linux x86-64, Python 3.12 или новее с модулем PyYAML, Ninja, `objcopy` из GNU Binutils.
- Rust через [rustup](https://rustup.rs). Версию задаёт `rust-toolchain.toml`, rustup поставит её сам.
- Zig 0.17.1. Если в `PATH` другая версия, сборка скачает нужную в кэш.
- Для профилей с портами (`console`, `full`) — `git`, `make`, `gcc`, `patch`, `tic` и `infocmp` из ncurses, `nroff` из groff. Для ISO — `xorriso`.
- Для запуска — `qemu-system-x86_64` и OVMF, для отладки ядра — GDB.

Нехватку программ `build.py` показывает до начала сборки.

## Команды

```sh
python3 scripts/build.py profiles                # какие есть профили
python3 scripts/build.py image --profile a       # загрузочный образ: out/a/esp.img
python3 scripts/build.py usb --profile full      # образ флешки: out/full/usb.img
python3 scripts/build.py iso                     # спасательный диск: out/rescue/nomad.iso
python3 scripts/build.py test                    # тесты user-servers на машине сборки
python3 scripts/build.py fetch                   # скачать всё заранее, дальше сеть не нужна
python3 scripts/build.py clean                   # удалить out/
```

Части собираются отдельно: `kernel`, `bootloader`, `sdk`, `programs`, `userspace --profile a`, `port lynx`. Ключ `--explain` показывает, почему шаг выполняется, `-v` — команды целиком. `--guest` — прежнее имя ключа `--profile`.

`sdk` собирает [SDK целиком](../tools/sdk/README.md) в `out/sdk`: библиотеки C, C++, POSIX и системные, готовая `std` Rust, окна рабочего стола, инструменты, примеры. Каталог самодостаточен, его можно унести на другую машину. В конце шаг собирает примеры одним этим каталогом.

Повторный запуск проверяет свежесть крейтов и пересобирает только изменившееся.

## Что где лежит

| Путь | Что там |
| --- | --- |
| `release/*.toml` | состав образов |
| `build/components.toml` | из чего сделаны программы, драйверы и команды |
| `build/versions.toml`, `rust-toolchain.toml` | закреплённые версии и контрольные суммы |
| `ports/*/recipe.toml` | [рецепты портов](https://github.com/sergeyvolkovich089-blip/nomad-ports/blob/main/README.md) |
| `build/*.py` | составление графа и его шаги |
| `out/<профиль>/` | образы профиля, `boot.plan`, дерево корневого тома `root/`, журналы QEMU |
| `out/sdk/` | SDK целиком |
| `out/common/` | общее для всех профилей: кэш Cargo, SDK, объекты, порты |
| `~/.cache/nomad/` | скачанные архивы (другое место — `NOMAD_CACHE`) |
| `user-servers/sign/driver.key` | ключ подписи драйверов; создаётся первой сборкой, `clean` его не трогает |

Cargo, запущенный вручную в `kernel/` и `user-servers/`, пишет туда же, в `out/common/cargo/`.

## Профили

Профиль — файл `profiles/<имя>.toml`. С `inherits` он продолжает другой профиль: списки дописываются в конец, таблицы сливаются, остальные значения заменяются. Так `full` добавляет к `console` два драйвера и набор команд.

| Ключ | Что значит |
| --- | --- |
| `boot` | серверы в порядке запуска: имя, роль, приоритет, образ |
| `drivers` | драйверы из `build/components.toml` |
| `commands` | команды в `//system/binaries` |
| `ports` | порты |
| `fs_files` | программы, которые `srv-fs` раздаёт из загрузочного набора |
| `[facts]` | страницы настроек серверов |
| `[root]` | корневой том: размер, пустые каталоги, свои файлы; `in_memory` кладёт его в `boot.pak` |
| `[qemu]` | какие устройства нужны при запуске |

Всё, что профиль кладёт в `system/…`, попадает на корневой том как выпуск `/releases/<номер>`, а система показывает его под именем `/system` только для чтения. Номер задаёт `build/release.toml`. Данные серверов, которые должны пережить обновление, живут в `/state`. [Подробнее](../share/doc/FS-NAMESPACE.md#выпуски-системы-и-защищённые-места)

Имя команды, драйвера или порта, которого нет в каталоге, — ошибка до начала сборки. Чтобы добавить команду, опишите её в `build/components.toml` и впишите имя в профиль.

## Рабочий стол

Профиль `desktop` запускает GiraffaDesktop вместо консоли. Сначала появляется экран входа: на стенде это `sergey` с паролем `s3cret`. Ctrl+Alt+Delete открывает меню, где можно заблокировать экран, сменить пароль, выйти, перезапустить или выключить компьютер. Его исходники лежат в [giraffa/](https://github.com/sergeyvolkovich089-blip/nomad-desktop/blob/main/README.md), правки в них подхватывает следующая сборка.

```sh
python3 scripts/build.py image --profile desktop
python3 scripts/debug.py run --profile desktop --cpus 4 --memory 2048 --window --usb-kbd --qemu "-device usb-mouse,bus=xhci.0"
```

Что уже работает и чего ещё нет — в [DISPLAY.md](../share/doc/DISPLAY.md), §11.

## Флешка с установщиком

Профиль `installer` — это рабочий стол в памяти, который ставит на диск систему из профиля `desktop-disk`. Файл ISO пишут на флешку через `dd` или кладут на флешку Ventoy.

```sh
python3 scripts/build.py iso --profile installer      # out/installer/nomad.iso
```

После загрузки рабочий стол открывается без пароля, а окно «Install Nomad» — само. В нём выбирают место: свободное место на диске, один из разделов или весь диск. Что при этом пропадёт, показывает отдельная страница, до неё на диск ничего не пишется. В конце нужно перезапустить компьютер, не вынимая флешку: она внесёт новую систему в список прошивки и запустит её. Новая система сама попросит завести владельца.

С флешки, записанной через `dd`, система не предложит ставить себя на неё саму. Флешку Ventoy она не узнаёт: та стоит в списке как съёмный диск (`removable`). После перезапуска Ventoy снова покажет своё меню, и в нём нужно ещё раз выбрать этот же ISO.

То же из терминала делает `sysinst`: без ключей он показывает места, `sysinst --yes N` ставит систему на место `N`.

Профиль `installer-console` — тот же установщик без рабочего стола, он ставит `installed`. Это образ для стенда: учётная запись в нём уже есть, `sergey` с паролем `s3cret`.

Как это устроено — в [DISPLAY.md](../share/doc/DISPLAY.md), §11.2.

## Сетевой профиль

Профиль от `netcfg` передаётся через `--net-profile`. Скопируйте файл из гостя на машину сборки или создайте текстовый файл с одной строкой `dhcp` либо `static 10.0.2.20/24 10.0.2.2 10.0.2.3`. Шлюз и DNS можно опустить, указав `-` в соответствующем поле.

```sh
python3 scripts/build.py usb --profile console --net-profile ./net.profile
```

## Переменные окружения

Шаги сборки не видят `RUSTFLAGS`, `CFLAGS` и другие переменные вызывающего. Сборку меняют только эти:

| Переменная | Что делает |
| --- | --- |
| `NOMAD_SYSCALL_TRACE=1` | ядро с трассировкой системных вызовов |
| `NOMAD_ROOT_GUID` | GUID корневого раздела; без неё он вычисляется из содержимого образа |
| `NOMAD_FS_MOUNT_TABLE` | таблица привязок, встроенная в `srv-fs` |
| `NOMAD_NET_DHCP=1` | DHCP вместо адреса профиля |

Действуют они на один запуск `build.py`.

## Спасательный диск и Ventoy

`out/rescue/nomad.iso` — вся система в одном файле. Его можно положить на флешку Ventoy рядом с другими ISO, записать на флешку через `dd` или на CD. Нужна загрузка через UEFI, Secure Boot должен быть выключен.

Ventoy показывает ISO как диск только прошивке. Когда загрузчик передаёт управление ядру, этого диска больше нет. Поэтому корневой том лежит внутри `boot.pak`, и `srv-fs` держит его в памяти. Всё записанное туда исчезает при выключении. Встроенные диски SATA обслуживает `drv-ahci-ro`, в котором нет команды записи. Флешки и карты по USB доступны как обычно, в том числе на запись: на них можно сохранить файлы.

Профиль чинит только Nomad. Файловых систем Linux и Windows он не знает, для них на той же флешке стоит держать ISO с Linux.

Другой профиль с корневым томом тоже можно собрать в ISO, если указать `in_memory = true` в `[root]`. Так сделан `installer`.

## Установка в раздел диска

`scripts/install.py` ставит Nomad в готовый раздел рядом с другими системами. Он пишет только в этот раздел и в два каталога раздела EFI: `EFI/NOMAD` и `nomad`. Таблица разделов, порядок загрузки и чужие файлы остаются как есть. Весь раздел стирается.

```sh
lsblk -o NAME,SIZE,FSTYPE,PARTUUID                                       # найти раздел
python3 scripts/install.py prepare --partition PARTUUID --profile installed-ro
python3 scripts/install.py prepare --partition PARTUUID --profile installed
python3 scripts/install.py write --profile installed-ro --check          # только проверки
sudo python3 scripts/install.py write --profile installed-ro             # раздел и загрузчик
sudo python3 scripts/install.py write --profile installed --boot-only    # разрешить запись
```

1. Сначала загрузитесь со спасательного диска. Он проверит контроллер и клавиатуру, ничего не записывая.
2. `installed-ro` запускает установленную систему без права записи на диск. Файлы в ней не сохраняются.
3. `installed` пишет в свой раздел. Остальные разделы `srv-fs` открывает только для чтения.

Перед записью установщик проверяет, что раздел не смонтирован и пуст, просит ввести его имя, а потом читает всё записанное обратно. Раздел с узнаваемой файловой системой он не тронет без `--overwrite`. Запись «Nomad» в прошивке срабатывает один раз, при следующем включении. Чтобы загрузиться снова, выберите её в меню прошивки или повторите `write --boot-only`. `write --image диск.img` делает то же самое с образом диска.

Чтобы удалить систему, сотрите запись (`sudo efibootmgr -b НОМЕР -B`) и каталоги `EFI/NOMAD` и `nomad` в разделе EFI.

Без загрузки том проверяется из Linux: `sudo out/common/cargo/user/release/hlfs-fsck /dev/disk/by-partuuid/PARTUUID --level 2`.

## QEMU и GDB

Профиль `full` добавляет к консольному окружению утилиты обслуживания и
манифесты VirtIO Block и AHCI. Для загрузки с USB используйте
`python3 scripts/build.py usb --profile full`. Полученный образ
`out/full/usb.img` можно подключить к гостю командой
`python3 scripts/debug.py run --profile full --usb-kbd --usb-disk out/full/usb.img`.
Дополнительный файл-образ для VirtIO Block передаётся через `--virtio-disk`.

В USB-образы профилей `console` и `full` входит текстовый редактор [Jove](https://github.com/sergeyvolkovich089-blip/nomad-ports/blob/main/jove/README.md). Для сборки порта нужен `nroff` из пакета groff. После входа в Nomad запустите `jove имя-файла`.

Команда `part list [VOLUME]` показывает тома носителя через srv-fs.
`mount SOURCE TARGET` и `umount TARGET` в nsh работают с привязками каталогов
в пространстве имён текущей сессии. `free` показывает доступную квоту пула
процесса, а `logread [FILE]` читает конец журнала, записанного srv-log.

В профиль также входят `df`, `uptime`, `netstat`, `stat`, `find`, `du`,
`head`, `tail`, `grep -F`, `wc`, `hexdump`, `sha256sum`, `resolve` и
`tcpcheck`. Для `du` выводятся логические размеры файлов в байтах.
Сетевые команды используют IPv4. `netstat` показывает настройки интерфейса,
`resolve` отвечает первым IPv4-адресом, `tcpcheck HOST PORT` проверяет
установление соединения.

```bash
python3 scripts/debug.py run
```

Для построчной отладки запустите QEMU под GDB в том же терминале.

```bash
python3 scripts/debug.py run --gdb
```

GDB ставит аппаратную точку останова в `nomad_kernel::boot::kmain`. Команда `continue` запускает загрузку до точки останова, `quit` завершает сеанс вместе с QEMU. Сборка заменяет файлы в `out/<профиль>/`. Чтобы вернуться к образу позже, скопируйте `esp.img` и `kernel.elf` в другой каталог и передайте его в `--build-dir`.

При завершении сеанса GDB иногда пишет `Broken pipe` после сообщения `QEMU: Terminated via GDBstub`. К этому моменту QEMU уже остановлен.

QEMU берёт KVM, если `/dev/kvm` доступен пользователю, иначе исполняет код сам (TCG, в десятки раз медленнее). `--tcg` выключает KVM; под GDB он не используется. Если `/dev/kvm` нет, включите виртуализацию в BIOS (`SVM Mode` у AMD, `VT-x` у Intel).

Каждый запуск печатает каталог с `serial.log` (COM1 ядра и загрузчика) и `pci-serial.log` (пользовательские серверы). Сетевую карту и контроллер USB профиль просит в таблице `[qemu]`. Для тестирования USB используйте `run --profile usb --usb-disk путь/к/диску.img`. QEMU пишет во временные снимки дисков и копию OVMF VARS. Если OVMF установлен в другом месте, задайте `OVMF_CODE` и `OVMF_VARS` либо параметры `--ovmf-code` и `--ovmf-vars`.
