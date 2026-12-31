//! Константы формата HLFS (приложение A спецификации).

use core::mem::size_of;

/// Размер блока: единица адресации и выделения (байт).
pub const BLK: usize = 4096;
/// Версия формата: major << 8 | minor → 0.4. Круг 0.4 — ломающий
/// (термовый индекс, OID 5): тома 0.2 не монтируются, mkfs обязательно
/// пересоздаёт образ (спецификация 0.4, журнал изменений).
pub const FMT: u16 = 0x0004;
/// Структуры с экстентами по страницам (0.6, §4.3): головы и узлы `HLX1`.
/// Голова с [`FMT`] читается и становится такой при первой же записи.
pub const FMT_PAGED: u16 = 0x0006;

/// Магические значения структур (little-endian u32 из 4 ASCII-байт).
pub const MAGIC_HLFS: u32 = magic(b"HLFS"); // суперблок
pub const MAGIC_HLH1: u32 = magic(b"HLH1"); // полная голова
pub const MAGIC_HLP1: u32 = magic(b"HLP1"); // блок мини-голов
pub const MAGIC_HLS1: u32 = magic(b"HLS1"); // слот мини-головы (256 Б)
pub const MAGIC_HLC1: u32 = magic(b"HLC1"); // полный кластер (с TLV)
pub const MAGIC_HLG1: u32 = magic(b"HLG1"); // групповой заголовок кластеров
pub const MAGIC_HLD1: u32 = magic(b"HLD1"); // узел каталога
pub const MAGIC_HLJT: u32 = magic(b"HLJT"); // транзакция журнала-лога (0.5, §4.9)
pub const MAGIC_HLJ1: u32 = magic(b"HLJ1"); // суперблок журнала 0.4
pub const MAGIC_HLJD: u32 = magic(b"HLJD"); // дескриптор транзакции журнала 0.4
pub const MAGIC_HLJC: u32 = magic(b"HLJC"); // коммит-блок транзакции журнала 0.4
pub const MAGIC_HLX1: u32 = magic(b"HLX1"); // узел дерева экстентов (0.6, §4.3)
pub const MAGIC_HLK1: u32 = magic(b"HLK1"); // узел дерева истории (0.6, §4.6)
pub const MAGIC_HLT1: u32 = magic(b"HLT1"); // узел таблицы объектов
pub const MAGIC_HLA1: u32 = magic(b"HLA1"); // заголовок AG
pub const MAGIC_HLAL: u32 = magic(b"HLAL"); // узел B+tree свободного места по LBA (M2, §4.8)
pub const MAGIC_HLAS: u32 = magic(b"HLAS"); // узел B+tree по (размер, LBA) (M2, §4.8)
pub const MAGIC_HLAC: u32 = magic(b"HLAC"); // узел B+tree живых страниц групп (0.6, §4.8)
pub const MAGIC_HLI1: u32 = magic(b"HLI1"); // сериализация термового индекса (0.4, §13)

pub const fn magic(s: &[u8; 4]) -> u32 {
    u32::from_le_bytes([s[0], s[1], s[2], s[3]])
}

// ---- Виды структур ---------------------------------------------------------

pub const KIND_FILE: u16 = 1;
pub const KIND_DIR: u16 = 2;
/// Только в таблице объектов: имени уже нет, блоки освобождаются по частям.
pub const KIND_DYING: u16 = 3;
pub const KIND_SUPER: u16 = 0;
pub const KIND_DATA: u16 = 1; // HLC1 / HLG1
pub const KIND_REMOTE: u16 = 2; // HLC1
pub const KIND_LINKS: u16 = 3; // HLC1
pub const KIND_NODE_LEAF: u16 = 1;
pub const KIND_NODE_INTERNAL: u16 = 2;
/// Узел `HLX1` со списком того, что держат прежние версии (0.6, §4.6).
pub const KIND_NODE_DEAD: u16 = 3;

// ---- Флаги головы ----------------------------------------------------------

/// Виды ключей дерева истории. Версии файла: объект, номер.
pub const KV_VERSION: u8 = b'V';
/// Правило объекта: сохранять ли прежние состояния его и всего под ним.
pub const KV_RULE: u8 = b'H';
/// Корзина: каталог, из которого удалили, и сам объект.
pub const KV_GONE: u8 = b'D';
/// Прежние файлы документа, поверх которых легли новые: линия, номер
/// состояния.
pub const KV_LINE: u8 = b'L';
/// Доля тома, которую живые данные оставляют истории, если она на нём
/// ведётся: одна такая часть, но не больше [`SHARE_MAX_BLOCKS`].
pub const SHARE_PART: u64 = 10;
pub const SHARE_MAX_BLOCKS: u64 = (64 << 30) / BLK as u64;

/// Версию сохранили по просьбе.
pub const VER_PINNED: u32 = 1 << 0;
/// Версию удалили, а место ещё освобождается.
pub const VER_DYING: u32 = 1 << 1;
/// Метка версии, байт UTF-8.
pub const MAX_LABEL: usize = 64;

/// Флаги записи корзины: среди прежних состояний есть закреплённое.
pub const GONE_HELD: u8 = 1 << 0;
/// Дерево удалили целиком, и его блоки ещё не посчитаны.
pub const GONE_UNCOUNTED: u8 = 1 << 1;
/// У самого места истории не было: каталог сохранён ради того, что в нём.
pub const GONE_LOOSE: u8 = 1 << 2;

pub const HEAD_RESIDENT: u32 = 1 << 0;
pub const HEAD_FRAGMENTED: u32 = 1 << 1;
/// Бит 2 (`VERSIONED`) до 0.6 не использовался и больше не нужен: историю
/// включает правило в её дереве.
pub const HEAD_AUTOCOMMIT_CLOSE: u32 = 1 << 3;
pub const HEAD_HOT: u32 = 1 << 4;
pub const HEAD_REMOTE_CHUNKS: u32 = 1 << 5;
/// Домен хешей: 0 — логические байты, 1 — хранимые (CAP-контент, §4.6).
pub const HEAD_IDENT_DOMAIN: u32 = 1 << 6;
/// Среди версий файла есть закреплённая ([`VER_PINNED`]): место, которое
/// держат его версии, под новые данные не обещают (0.6, §4.6).
pub const HEAD_PINNED: u32 = 1 << 7;
/// Закреплённая версия есть или была у одного из прежних файлов линии: такой
/// документ место из корзины не отдаёт.
pub const HEAD_LINE_PINNED: u32 = 1 << 8;

// ---- Флаги экстента ---------------------------------------------------------

pub const EXT_UNWRITTEN: u32 = 1 << 0;
pub const EXT_SHARED: u32 = 1 << 1;
pub const EXT_REMOTE: u32 = 1 << 2;
pub const EXT_CACHED: u32 = 1 << 3;
pub const EXT_HOLE: u32 = 1 << 4;
/// Экстент указывает на групповой заголовок HLG1 (§4.4).
pub const EXT_GROUPED: u32 = 1 << 5;
/// Страницы экстента лежат не за заголовком группы: у записи другая
/// раскладка, с двумя адресами (§4.3, 0.6).
pub const EXT_APART: u32 = 1 << 6;
/// Не страницы, а узел карты: только в списках прежних версий (0.6, §4.6).
pub const EXT_NODE: u32 = 1 << 7;

// ---- Флаги суперблока -------------------------------------------------------

pub const INCOMPAT_COMPRESSION: u32 = 1 << 0;
pub const INCOMPAT_DEDUP: u32 = 1 << 1;
pub const INCOMPAT_ENC: u32 = 1 << 2;
pub const INCOMPAT_COPIES: u32 = 1 << 3;
pub const INCOMPAT_PARITY: u32 = 1 << 4;
/// Журнал — лог (0.5, §4.9): метаданные до checkpoint живут только в нём.
/// Том без флага монтируется и переходит на лог первой записью.
pub const INCOMPAT_LOG: u32 = 1 << 5;
/// Экстенты по страницам, `HLX1`, счётчики групп (0.6, §4.3, §4.8). Ставит
/// первая запись.
pub const INCOMPAT_PAGED: u32 = 1 << 6;
/// На томе есть дерево истории, и файл может держать страницы прежних
/// версий (0.6, §4.6). Ставит включение истории. (Бит 7 значил то же, пока
/// историю включали у каждого файла; таких томов нет.)
pub const INCOMPAT_HISTORY: u32 = 1 << 9;
/// Всё, что этот код понимает.
pub const INCOMPAT_KNOWN: u32 = INCOMPAT_LOG | INCOMPAT_PAGED | INCOMPAT_HISTORY;
/// Известные, но не реализованные incompat-флаги: том с ними не монтируется.
pub const INCOMPAT_KNOWN_UNIMPL: u32 = INCOMPAT_COMPRESSION
    | INCOMPAT_DEDUP
    | INCOMPAT_ENC
    | INCOMPAT_COPIES
    | INCOMPAT_PARITY;

pub const SB_CLEAN: u32 = 0;
pub const SB_DIRTY: u32 = 1;

pub const JOURNAL_EMPTY: u32 = 0;
pub const JOURNAL_ACTIVE: u32 = 1;

// ---- Журнал (WAL, §4.9; M2) -----------------------------------------------

/// Число целей образов в дескрипторе журнала 0.4: (4092 − 24) / 8.
pub const JDESC_MAX_IMAGES: usize = 508;
/// Наименьший журнал нового тома (блоков): операция вместе с checkpoint за
/// ней обязана помещаться в пустое кольцо, даже когда свободное место двух AG
/// раскрошено на отдельные блоки (до 0.6 — 64: тогда в крошках отказывало
/// и удаление).
pub const JOURNAL_MIN_BLOCKS: u64 = 256;
/// Меньше не бывает и у прежних томов.
pub const JOURNAL_FLOOR_BLOCKS: u64 = 64;
/// Образов в открытой транзакции, после которых она уходит в кольцо сама.
pub const OPEN_IMAGES_MAX: usize = 256;
/// Блоков метаданных в памяти, после которых пора делать checkpoint.
pub const CACHE_BLOCKS_MAX: usize = 2048;
/// Сколько правки ждут в памяти (нс): дольше этого обрыв питания не
/// уносит ничего (НФТ-3).
pub const COMMIT_DEADLINE_NS: u64 = 5_000_000_000;

// ---- Деревья свободного места AG (§4.8; M2) --------------------------------

/// Заголовок узла дерева (байт).
pub const AGT_HDR: usize = 48;
/// Запись листа: (lba, len).
pub const AGT_LEAF_REC: usize = 16;
/// Запись внутреннего узла: (key_a, key_b, child_lba).
pub const AGT_INT_REC: usize = 24;
/// Ёмкость листа: (4092 − 48) / 16.
pub const AGT_LEAF_MAX: usize = (BLK - 4 - AGT_HDR) / AGT_LEAF_REC;
/// Ёмкость внутреннего узла: (4092 − 48) / 24.
pub const AGT_INT_MAX: usize = (BLK - 4 - AGT_HDR) / AGT_INT_REC;
/// Предел глубины дерева (§9).
pub const AGT_DEPTH_MAX: u32 = 8;
/// Блоков, которые аллокатор держит в каждой AG под рост своих деревьев и
/// таблицы объектов: checkpoint обязан состояться и на полном томе.
pub const AG_RESERVE_BLOCKS: u64 = 8;
/// Свободных блоков кольца, с которыми открывается группа: внутри неё
/// checkpoint невозможен.
pub const GROUP_ROOM_BLOCKS: u64 = 256;
/// Предохранитель цикла назначения LBA новым узлам.
pub const AGT_ASSIGN_GUARD: usize = 4096;

/// Группе с заголовком и страницами подряд нужен прогон не короче — если
/// страниц у неё не меньше: на 16 страниц заголовок — это 6% места.
pub const RUN_LEAST: u64 = 17;

/// Страниц в одной группе данных: `K` полных кластеров, а если и один не
/// помещается (кластер 4 МиБ) — сколько есть места под их CRC.
pub fn group_pages(cap: u32) -> usize {
    match group_k_max(cap) as usize {
        0 => crate::format::extent::GROUP_PAGES_MAX,
        k => k * (cap as usize / BLK),
    }
}

/// Максимум кластеров K в одной группе HLG1 (§4.4): 42 + 28K + 4·K·pages ≤ 4092.
/// Для cap 256 КиБ → 14, для 64 КиБ → 43, для 16 КиБ → 92 (формула §4.4).
pub fn group_k_max(cap: u32) -> u32 {
    let pages_per_cluster = (cap as u64 / BLK as u64) as u32; // cap — степень 2 ≥ 16 КиБ
    let denom = 28 + 4 * pages_per_cluster;
    ((BLK - 4 - GRP_NEED_MIN) as u32) / denom.max(1)
}
const GRP_NEED_MIN: usize = 42;

// ---- Резервные OID (§4.8) ---------------------------------------------------

pub const OID_ROOT: u64 = 1;
pub const OID_DEFECTS: u64 = 2;
pub const OID_TYPES: u64 = 3;
pub const OID_KEYS: u64 = 4;
/// Зеркало термового индекса — обычный файл-объект (0.4, §13): мини-голова
/// в четвёртом слоте HLP1 тома, содержимое — сериализация HLI1. Служебный:
/// не удаляется, не переименовывается, сам себя не индексирует.
pub const OID_INDEX: u64 = 5;
pub const OID_FIRST_FREE: u64 = 6;

// ---- Пределы (приложение A: валидатор обязан проверять) --------------------

pub const MAX_FILE_BYTES: u64 = 1 << 46; // 64 ТиБ
pub const MAX_VOLUME_BYTES: u64 = 1 << 46;
pub const MAX_OBJECTS: u64 = 64_000_000;
pub const MAX_NAME: usize = 255;
/// Каталог, в котором srv-fs держит форки соседних с ним файлов: у файла
/// `имя` они — файлы каталога `.forks/имя` ([`crate::tree`]).
pub const FORKS: &[u8] = b".forks";
/// Максимальный размер resident-данных в полной голове (байт).
pub const RESIDENT_MAX: usize = 4092 - 256; // 3836
/// Записей в кеше разобранных голов (план №12 от 2026-11-15), LRU.
pub const HEAD_CACHE_MAX: usize = 64;
/// Слотов мини-голов в блоке HLP1.
pub const HLP1_SLOTS: usize = 15;
/// Экстентов в мини-голове.
pub const MINI_EXTS: usize = 6;
/// Экстентов в полной голове: (4092-256)/24.
pub const FULL_EXTS: usize = 159;
/// Записей в листе HLT1: (4092-32)/24.
pub const HLT1_ENTRIES: usize = 168;

// ---- Термовый индекс (0.4, §13) ----------------------------------------------

/// Байт содержимого файла, участвующих в токенизации: индексируются
/// первые байты (как baloo пропускает гигантские файлы целиком — здесь
/// честная граница, остальное ищется по имени).
pub const INDEX_DOC_BYTES: u64 = 256 << 10;
/// Максимальная длина терма (байт): длинные слова обрезаются.
pub const INDEX_TERM_LEN_MAX: usize = 24;
/// Различных термов содержимого на один документ.
pub const INDEX_TERMS_PER_DOC: usize = 512;
/// Всего различных термов содержимого в индексе: новый терм сверх
/// предела не добавляется (индекс «деградирует» — честный флаг).
pub const INDEX_TERMS_MAX: usize = 32_768;
/// Термов в одном запросе.
pub const INDEX_QUERY_TERMS: usize = 8;
/// Ответов на один запрос.
pub const INDEX_LIMIT_MAX: usize = 64;
/// Верхняя граница сериализации зеркала: больше — зеркало пишется
/// без термов содержимого (только имена, флаг деградации).
pub const INDEX_SERIALIZE_MAX: usize = 1 << 20;
/// Глубина цепочки родителей при сборке пути ответа (страховка от
/// повреждённых колец, которых быть не должно).
pub const INDEX_PATH_DEPTH_MAX: usize = 256;

// ---- Время: u64 нс от 1601-01-01 UTC (не Unix; 0 = неизвестно) ---------------

/// Смещение якоря относительно Unix-эпохи в наносекундах.
pub const EPOCH_OFFSET_UNIX_NS: u64 = 11_644_473_600 * 1_000_000_000;

/// Перевод наносекунд Unix-времени в представление HLFS.
pub fn unix_ns_to_hlfs(unix_ns: u128) -> u64 {
    (unix_ns + EPOCH_OFFSET_UNIX_NS as u128) as u64
}

// ---- Геометрия тома по умолчанию --------------------------------------------

pub const JOURNAL_OFF: u64 = 64;
pub const JOURNAL_DEFAULT_BLOCKS: u64 = (64 << 20) / BLK as u64; // 64 МиБ
pub const CLUSTER_CAP_DEFAULT: u32 = 256 << 10; // 256 КиБ
pub const CLUSTER_CAP_MIN: u32 = 16 << 10;
pub const CLUSTER_CAP_MAX: u32 = 4 << 20;

/// Размер AG в блоках (по умолчанию 1 ГиБ), безопасно для no_std-математики.
pub const fn ag_default_blocks() -> u64 {
    (1u64 << 30) / BLK as u64
}

/// Проверка: cluster_cap — степень двойки в допустимом диапазоне (§4.3).
pub fn cluster_cap_valid(cap: u32) -> bool {
    (cap >= CLUSTER_CAP_MIN && cap <= CLUSTER_CAP_MAX) && cap.is_power_of_two()
}

/// ceil(a / b) для u64.
pub const fn div_ceil(a: u64, b: u64) -> u64 {
    (a + b - 1) / b
}

// Смещения внутри полной головы (§4.3) — для тестов золотых байтов.
pub const HEAD_OFF_OID: usize = 8;
pub const HEAD_OFF_GEN: usize = 16;
pub const HEAD_OFF_FLAGS: usize = 20;
pub const HEAD_OFF_SELF_LBA: usize = 24;
pub const HEAD_OFF_SIZE: usize = 32;
pub const HEAD_OFF_CAP: usize = 40;
pub const HEAD_OFF_MTIME: usize = 48;
pub const HEAD_OFF_IDENT: usize = 104;
pub const HEAD_AREA: usize = 256; // начало resident/экстентов

pub const _SIZE_CHECK: () = assert!(size_of::<u64>() == 8);
