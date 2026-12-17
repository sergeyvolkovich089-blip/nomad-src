# План работ Nomad

Текущий план и подробный чеклист фаз находятся в [ROADMAP.md](ROADMAP.md#4-технический-чеклист). Начать с раздела [«Что делать дальше»](ROADMAP.md#1-что-делать-дальше).

Отметка 2026-12-13: этап упаковки VirtIO Block в профиль `full` выполнен, сценарий подключения AHCI определён (явный claim, см. [SERVER-IPC](user-servers/SERVER-IPC.md#сценарий-подключения-ahci-s5)). Вторая половина дня: HLFS 0.4 — термовый индекс уровня ФС (поиск по имени и содержимому, HLFS-spec §13) и файловый ввод-вывод (truncate, серверные APPEND/SEARCH — FS v10); статус открытых работ — в [GAPS.md](GAPS.md).

Отметка 2026-12-17: в [ROADMAP.md](ROADMAP.md#серверная-часть-для-видеодрайверов-srv-dev-srv-display-srv-acpi-srv-init-srv-exec) (а также фазы 6.6 и 7.13–7.18) и [AMDGPU.md](user-servers/AMDGPU.md) внесён план доработки серверной части (`srv-dev`, `devabi`, `pcicfg`, `libdrv`, `srv-display`, `srv-init`, `srv-acpi`, `srv-exec`, SDK) под видеодрайверы и порт `amdgpu` (от серии RX 500 и выше).
