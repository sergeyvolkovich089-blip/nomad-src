HLFS 0.2 (M2) — демонстрационный том, создан hlfs-mkfs.

pattern.bin (600 000 Б) — встроен mkfs: 3 кластера по 256 КиБ,
групповой заголовок HLG1 с per-page CRC32C.

Запись через журнал (hlfs-shell):
  hlfs-shell demo.hfs "create /note.txt текст" "df" "journal" "commit"
  hlfs-fsck  demo.hfs --level 2

M2: WAL (HLJD/HLJC), аллокатор AG (B+tree HLAL/HLAS, best-fit),
create/write/remove одной транзакцией, checkpoint с поворотом копий
суперблока A→C→B, fsck уровня 2.
