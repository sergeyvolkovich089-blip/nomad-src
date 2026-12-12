# Сборка и отладка Nomad

Понадобятся Linux, Python 3.8+, Cargo с таргетом `x86_64-unknown-none`, Zig 0.17.1 и `objcopy` из GNU Binutils. Для запуска нужны `qemu-system-x86_64` и OVMF, для отладки ядра — GDB. Пути в примерах указаны от корня проекта.

## Сборка

```bash
rustup target add x86_64-unknown-none
python3 scripts/build.py image
python3 scripts/build.py image --guest a
```

`image` по умолчанию кладёт в EFI-образ синтетический `init`. `--guest a` собирает `srv-init` и серверы через штатный `build-bundle`. Также доступны `b`, `usb` и `toolchain`. Набор `toolchain` использует дополнительные инструменты, описанные в [STD-PORT.md](../user-servers/STD-PORT.md).

Отдельные команды сборки — `build.py kernel`, `build.py bootloader` и `build.py userspace --guest a`. Ядро собирается в профиле `release` с DWARF. Каждый успешный `image` сохраняет `esp.img` и соответствующий `kernel.elf` в отдельном каталоге под `kernel/target/nomad/` и обновляет ссылку `latest-<guest>`.

## QEMU и GDB

Профиль `full` добавляет к консольному окружению утилиты обслуживания и
манифесты VirtIO Block и AHCI. Для загрузки с USB используйте
`python3 scripts/build.py usb --guest full`. Полученный образ
`kernel/target/nomad/nomad-full-usb.img` можно подключить к гостю командой
`python3 scripts/debug.py run --guest full --usb-kbd --usb-disk kernel/target/nomad/nomad-full-usb.img`.
Дополнительный файл-образ для VirtIO Block передаётся через `--virtio-disk`.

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

GDB ставит аппаратную точку останова в `nomad_kernel::boot::kmain`. Команда `continue` запускает загрузку до точки останова, `quit` завершает сеанс вместе с QEMU. Чтобы открыть более раннюю сборку, передайте её каталог в `--build-dir`.

При завершении сеанса GDB иногда пишет `Broken pipe` после сообщения `QEMU: Terminated via GDBstub`. К этому моменту QEMU уже остановлен.

Каждый запуск печатает каталог с `serial.log` (COM1 ядра и загрузчика) и `pci-serial.log` (пользовательские серверы). Гости `a`, `b` и `toolchain` получают virtio NIC с изолированной сетью QEMU. Для тестирования USB используйте `run --guest usb --usb-disk путь/к/диску.img`. QEMU пишет во временные снимки дисков и копию OVMF VARS. Если OVMF установлен в другом месте, задайте `OVMF_CODE` и `OVMF_VARS` либо параметры `--ovmf-code` и `--ovmf-vars`.
