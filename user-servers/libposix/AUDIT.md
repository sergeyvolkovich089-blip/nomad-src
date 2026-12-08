# Проверка libposix на x86_64 Linux

Проверены 158 тестов из 10 исполняемых файлов, собранных Cargo с текущим Cargo.lock. Каждый тест запускался в отдельном процессе. Прошли 117, завершились ошибкой проверки или паникой 36, сигналом SIGSEGV — 5. Проверка выполнена хостовой сборкой в профиле test. Число упавших тестов включает повторные проявления одних и тех же ошибок. Результаты относятся к хостовым реализациям и тестовым адаптерам.

## Разбор

- В аллокаторе возвращаемое смещение нарушает выравнивание на 16 байт. В нескольких сценариях размер блока оказывается ниже допустимого для вычисления номера корзины. Вычитание переполняется в fastbin_of или small_slot. Отдельно падают memalign, usable_size, прямое выделение и проверка выделений нулевого размера. В прямом выделении тестовый TestSys::sys_mmap выдаёт числовой адрес из счётчика без выделения памяти, а аллокатор пишет туда заголовок. Это отдельная ошибка стенда. Для остальных падений аллокатора первое место нарушения метаданных требует дополнительной диагностики. [malloc.rs](src/malloc.rs#L239)
- В менеджере памяти расходятся разбиение на блоки, адрес следующего выделения и результат повторного отображения MAP_FIXED. Тест ожидает замену отображения, реализация возвращает AddrInUse. [Тест MAP_FIXED](tests/posix_mem_battery.rs#L408)
- Для мьютекса ERRORCHECK значение владельца свободного мьютекса и идентификатор главного потока равны нулю. Первое взятие ошибочно распознаётся как повторное. Ещё четыре теста потоков падают с SIGSEGV, один возвращает NoMem из pthread_create. В pthread_create код записывает TLS по виртуальному адресу, тогда как FakeMem хранит страницы в отдельном хостовом буфере. Это объясняет риск падения в стенде. Стек каждого из четырёх процессов отдельно не подтверждён. [thread.rs](src/thread.rs#L419)
- В fnmatch разбор скобочного выражения вычисляет признак отрицания, но при закрытии класса всегда возвращает отрицание результата. Это объясняет три сбоя с обычным классом и диапазоном при FNM_CASEFOLD. [fnmatch.rs](src/fnmatch.rs#L160)
- При чтении атрибутов симлинка после изменения тесты получают исходные права и владельца. В проверке llistxattr тест задаёт атрибуты целевого файла и ожидает увидеть их у самой ссылки. Этот результат требует пересмотра ожидания теста. [Атрибуты](tests/posix_fsattr_battery.rs#L464)
- Форматы дескрипторов при старте расходятся. Интеграционный тест передаёт префикс fd=, а парсер ожидает десятичный номер. Парсер также прекращает разбор после третьей секции и пропускает ненулевой хвост, который другой тест ожидает отвергнуть. FakeTask сохраняет пустой запрос в одном из сценариев. [Парсер](src/task.rs#L290) · [Вход теста](tests/posix_process_battery.rs#L251)
- Проверка сигналов для неизвестного PID получает NoSys вместо Srch. В другом тесте управление дошло до обработчика завершения в тестовом адаптере. Проверка маски сигналов ожидает InVal для неизвестной операции при отсутствии новой маски. [Сигналы](tests/posix_signal_battery.rs#L557)
- F_DUPFD вызывает dup2(fd, arg), трактуя нижнюю границу как точный номер нового дескриптора. В тесте с открытым /dev/null это даёт BadF. Тест fstat отдельно ожидает BadF для стандартного вывода, тогда как реализация успешно возвращает сведения о нём. [Файловые дескрипторы](tests/posix_full_battery.rs#L670)
- После получения последней датаграммы и ответа Again тест ожидает готовность пустого сокета. Тест procfs ожидает шесть байтов для строки uptime длиной пять байтов. В тесте терминала стирание слова выдаёт эхо двух удалённых символов, а тест включает в ожидаемое эхо ещё и предшествующий пробел. [Сокеты](src/netsock.rs#L577) · [procfs](src/procfs.rs#L223) · [Терминал](src/tty.rs#L579)

## Все упавшие тесты

| Набор | Тест | Наблюдение |
| --- | --- | --- |
| mimoza_libposix | fnmatch::tests::the_classic_table | assertion failed: m("[abc]", "b") [место](src/fnmatch.rs#L225) |
| mimoza_libposix | fnmatch::tests::the_flag_words | assertion failed: fnmatch("[A-Z]", "m", FNM_CASEFOLD) [место](src/fnmatch.rs#L266) |
| mimoza_libposix | malloc::tests::the_bin_route_word | attempt to subtract with overflow [место](src/malloc.rs#L247) |
| mimoza_libposix | malloc::tests::the_calloc_word | attempt to subtract with overflow [место](src/malloc.rs#L247) |
| mimoza_libposix | malloc::tests::the_coalescing_word | attempt to subtract with overflow [место](src/malloc.rs#L241) |
| mimoza_libposix | malloc::tests::the_direct_word | SIGSEGV |
| mimoza_libposix | malloc::tests::the_exhaustion_word | attempt to subtract with overflow [место](src/malloc.rs#L247) |
| mimoza_libposix | malloc::tests::the_memalign_word | attempt to subtract with overflow [место](src/malloc.rs#L873) |
| mimoza_libposix | malloc::tests::the_realloc_words | attempt to subtract with overflow [место](src/malloc.rs#L247) |
| mimoza_libposix | malloc::tests::the_roundtrip_row | assertion `left == right` failed: the alignment word   left: 8  right: 0 [место](src/malloc.rs#L1061) |
| mimoza_libposix | malloc::tests::the_shadow_stress | attempt to subtract with overflow [место](src/malloc.rs#L247) |
| mimoza_libposix | malloc::tests::the_trim_word | attempt to subtract with overflow [место](src/malloc.rs#L247) |
| mimoza_libposix | malloc::tests::the_usable_word | attempt to subtract with overflow [место](src/malloc.rs#L921) |
| mimoza_libposix | malloc::tests::the_zero_word | assertion failed: a != 0 && b != 0 && a != b [место](src/malloc.rs#L1228) |
| mimoza_libposix | mem::tests::the_arena_words | assertion `left == right` failed   left: 268443648  right: 268439552 [место](src/mem.rs#L1133) |
| mimoza_libposix | mem::tests::the_buddy_row_covers_exactly | assertion `left == right` failed   left: 3  right: 2 [место](src/mem.rs#L1116) |
| mimoza_libposix | netsock::tests::the_lazy_slot_and_the_first_send_word | assertion failed: t.poll(s, &mut net).unwrap() [место](src/netsock.rs#L577) |
| mimoza_libposix | procfs::tests::the_renders_are_the_reads | assertion `left == right` failed   left: 5  right: 6 [место](src/procfs.rs#L223) |
| mimoza_libposix | signal::tests::the_mask_words | assertion `left == right` failed   left: Ok(())  right: Err(InVal) [место](src/signal.rs#L535) |
| mimoza_libposix | task::tests::the_birth_blob_round_trips | assertion failed: parse_birth_blob(&evil).is_err() [место](src/task.rs#L656) |
| mimoza_libposix | task::tests::the_fake_s_own_words | assertion `left == right` failed   left: Some(SpawnRequest { module: "", argv: [], envp: [], actions: [], fd_map: [], fork: None })  right: Some(SpawnRequest { module: "a", argv: ["-v"], envp: ["A=1"], actions: [Dup { fd: 3, new: 1 }, Close { fd: 9 }], fd_map: [], fork: [место](src/task.rs#L578) |
| mimoza_libposix | thread::tests::the_mutex_state_machine | called `Result::unwrap()` on an `Err` value: InVal [место](src/thread.rs#L758) |
| mimoza_libposix | tty::tests::the_line_editor_s_words | assertion `left == right` failed   left: 6  right: 9 [место](src/tty.rs#L579) |
| posix_battery | stat_reports_the_musl_record | called `Result::unwrap_err()` on an `Ok` value: () [место](tests/posix_battery.rs#L637) |
| posix_fsattr_battery | the_chmod_row_and_its_variants | assertion `left == right` failed: the link's own mode word   left: 511  right: 493 [место](tests/posix_fsattr_battery.rs#L470) |
| posix_fsattr_battery | the_chown_row_and_its_variants | assertion `left == right` failed   left: (0, 0)  right: (7, 8) [место](tests/posix_fsattr_battery.rs#L540) |
| posix_fsattr_battery | the_xattr_row_round_trips_every_variant | assertion `left == right` failed   left: []  right: ["user.mime", "user.note"] [место](tests/posix_fsattr_battery.rs#L588) |
| posix_full_battery | the_fcntl_row | called `Result::unwrap()` on an `Err` value: BadF [место](tests/posix_full_battery.rs#L670) |
| posix_mem_battery | the_fixed_word | called `Result::unwrap()` on an `Err` value: AddrInUse [место](tests/posix_mem_battery.rs#L408) |
| posix_mem_battery | the_malloc_row | assertion `left == right` failed: the alignment word   left: 8  right: 0 [место](tests/posix_mem_battery.rs#L511) |
| posix_mem_battery | the_malloc_shadow_stress | attempt to subtract with overflow [место](src/malloc.rs#L247) |
| posix_process_battery | the_birth_blob_adoption | called `Result::unwrap()` on an `Err` value: InVal [место](tests/posix_process_battery.rs#L252) |
| posix_signal_battery | posix_spawn_carries_the_whole_request | assertion `left == right` failed   left: Err(NoSys)  right: Err(Srch) [место](tests/posix_signal_battery.rs#L557) |
| posix_signal_battery | the_conf_row | assertion failed: fnmatch("[A-Z]", "m", FNM_CASEFOLD) [место](tests/posix_signal_battery.rs#L679) |
| posix_signal_battery | the_signal_round_trips_the_broker | internal error: entered unreachable code: the battery never arms a default-terminative delivery [место](tests/posix_signal_battery.rs#L250) |
| posix_thread_battery | the_books_detached_words | SIGSEGV |
| posix_thread_battery | the_create_join_flow | SIGSEGV |
| posix_thread_battery | the_join_split_row | called `Result::unwrap()` on an `Err` value: NoMem [место](tests/posix_thread_battery.rs#L383) |
| posix_thread_battery | the_key_row | SIGSEGV |
| posix_thread_battery | the_self_word_and_the_spec | SIGSEGV |
| posix_thread_battery | the_synchronization_row | called `Result::unwrap()` on an `Err` value: InVal [место](tests/posix_thread_battery.rs#L336) |
