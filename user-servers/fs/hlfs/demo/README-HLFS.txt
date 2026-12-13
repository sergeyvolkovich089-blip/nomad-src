HLFS 0.4 (M2 + индекс §13) — демонстрационный том.
Пересоздать: cargo run -p hlfs --example make_demo

pattern.bin (600 000 Б) — встроен mkfs: 3 кластера по 256 КиБ,
групповой заголовок HLG1 с per-page CRC32C.

Запись через журнал (hlfs-shell):
  hlfs-shell demo.hfs "create /note.txt текст" "df" "journal" "commit"
  hlfs-fsck  demo.hfs --level 2

0.4: поиск уровня ФС (термовый индекс, §13) и усечение:
  hlfs-shell demo.hfs "index" "search pattern" "search слово"
  hlfs-shell demo.hfs "trunc /note.txt 4" "commit"
Зеркало индекса — объект OID 5; барьер (commit) догоняет его до
содержимого. Тома 0.2 не монтируются — пересоздать mkfs.

M2: WAL (HLJD/HLJC), аллокатор AG (B+tree HLAL/HLAS, best-fit),
create/write/remove одной транзакцией, checkpoint с поворотом копий
суперблока A→C→B, fsck уровня 2.
