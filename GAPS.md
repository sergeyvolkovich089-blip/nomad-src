# Открытые работы Nomad

Статусы реализации, оставшиеся задачи и проверки собраны в разделе [«Прогресс по подсистемам»](ROADMAP.md#2-прогресс-по-подсистемам).

## Хранилище (S5, проход 2026-12-13)

Профиль `full` упаковывает VirtIO Block и AHCI. В QEMU прошли чтение 256 КиБ на VirtIO Block и явное подключение AHCI с чтением через GIO и последующим `RELEASE`. Автоматическая публикация томов AHCI в `srv-fs` остаётся отдельной задачей. [Результаты приёмки](AUDIT-PLAN-2026-12-12.md#2-системные-серверы-и-профиль-full), [сценарий AHCI](user-servers/SERVER-IPC.md#сценарий-подключения-ahci-s5).

## Аудит ядра 2026-12-19: закрытые дефекты

- Кадр под живой DMA-мапой не возвращается в пул: `CAP_DESTROY_OWNED`/`CAP_REVOKE` отказывают `HasReferences`, пока `maps_frame` истинно (`kernel/impl/system_impl/src/mem.rs:1238`, `kernel/impl/system_impl/src/cap.rs:960`); снятие или отзыв капа DMA-отображения рвёт мапу (`cap.rs:875`, `cap.rs:1006`); `DMA_MAP` создаёт мапу под серий-локом кадра, тем же, что и проверка отказа (`dma.rs:668`). Тесты: `dma::tests::audit_destroy_owned_frame_under_live_dma`, `audit_revoke_frame_under_live_dma`, `audit_destroying_a_mapping_cap_unmaps`.
- `DMA_MAP` не даёт устройству больше прав, чем несёт кап кадра: флаги READ/WRITE требуют соответствующих прав капа, иначе `CAP_RIGHTS_MISMATCH` (`kernel/impl/system_impl/src/dma.rs:681`). ABI не менялся. Тест: `dma::tests::audit_dma_write_needs_write_on_the_frame_cap`.
- Смерть загрузчика не разбирает чужой AS под его owned-капом: `dead_as` фильтруется по `spaces.owner_of(oid) == Some(owner)` (`kernel/impl/kernel/src/kill.rs:426`); запись, реестр отображений и ссылки чужого пространства живут с их владельцем. Тесты: `tests_mem_audit` (новый модуль, `kernel/impl/system_impl/src/tests_mem_audit.rs`) — `audit_loader_death_keeps_frames_a_live_child_maps`, плюс портированные `audit_exec_child_cycle_returns_the_parent_pool`, `audit_destroy_owned_ignored_refusal_keeps_the_charge`, `audit_dropping_a_taskless_space_frees_it` (последний — через шов `with_process_teardown`, как `kill::retire_idle_process`).
