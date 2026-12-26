//! Термовый индекс — поиск в стиле baloo на уровне самой ФС
//! (спецификация 0.4, §13). Не демон с inotify, опаздывающий за
//! деревом: индекс живёт **внутри** тома и обновляется самим ядром ФС
//! в хуках мутаций (`create`/`write`/`remove`/`rename`/`truncate`).
//!
//! ## Модель
//!
//! - **Память всегда точна.** [`TermIndex`] держит документы
//!   `(OID → родитель, имя, вид, термы содержимого)`. Запрос
//!   [`Volume::search`] видит состояние «как есть», включая
//!   недосброшенные хвосты дописывания (ленивая токенизация грязных
//!   документов по чтению — и кэш до следующей правки).
//! - **Имена принадлежат каталогам** — тот же принцип, что и в
//!   таблице узлов srv-fs: документ хранит `(родитель, имя)`, путь
//!   ответа собирается подъёмом по цепочке родителей при запросе.
//!   Перенос каталога меняет одну запись — потомки не трогаются.
//! - **Зеркало на носителе** — сериализация HLI1 в служебном объекте
//!   [`OID_INDEX`] (мини-голова, четвёртый слот HLP1 тома). Догоняет
//!   память на барьерах: `commit` (FSYNC), групповая фиксация,
//!   размонтирование — и досрочно, когда грязных документов больше
//!   [`INDEX_DIRTY_DOCS_MAX`].
//!
//! ## Отказоустойчивость
//!
//! Зеркало пишется **после** фиксации пользовательских данных, своей
//! транзакцией журнала. Отсюда два честных свойства (в отличие от
//! демона, который может и опаздывать, и врать):
//!
//! - **Призраков не бывает.** Терм попадает в сериализацию только из
//!   байтов, уже зафиксированных на носителе; документы с живыми
//!   хвостами сериализуются без термов содержимого и остаются
//!   грязными до сброса хвоста.
//! - **Отставание — только назад.** После сбоя зеркало не новее
//!   последнего барьера: документ может не найтись по содержимому
//!   (имена при этом живут — они регистрируются при создании), но
//!   найденное — существует.
//!
//! Порча зеркала — не авария тома: монтирование перестраивает индекс
//! обходом таблицы объектов и каталогов, зеркало перезапишется на
//! следующем барьере.
//!
//! ## Границы (честные, как у baloo с его фильтрами объёма)
//!
//! Индексируются первые [`INDEX_DOC_BYTES`] байт файла; терм — до
//! [`INDEX_TERM_LEN_MAX`] байт; на документ — [`INDEX_TERMS_PER_DOC`]
//! термов, на том — [`INDEX_TERMS_MAX`] (сверх — новые термы
//! содержимого отбрасываются, поднимается флаг деградации; имена
//! индексируются всегда). Сериализация — до [`INDEX_SERIALIZE_MAX`];
//! сверх — зеркало без термов содержимого. Регистр складывается только
//! у ASCII; байты ≥ 0x80 — часть слова (UTF-8-слова ищутся как есть).
//! Веса: попадание в имя — 8, в содержимое — `min(tf, 8)`; запрос —
//! конъюнкция термов, сортировка по весу, при равенстве — по OID.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::volume::Volume;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

/// Вес попадания терма в имя файла.
const NAME_WEIGHT: u32 = 8;
/// Потолок вклада содержимого: `min(tf, CONTENT_CAP)`.
const CONTENT_CAP: u16 = 8;
/// Минимальная длина терма содержимого (имена — от 1 байта).
const CONTENT_MIN_LEN: usize = 2;

/// Один документ индекса: узел дерева, видимый поиском.
#[derive(Debug, Clone, PartialEq)]
pub struct Doc {
    /// OID родителя; у корня документа нет (потомки корня хранят
    /// `OID_ROOT` — цепочка обрывается на нём).
    pub parent: u64,
    /// Имя-компонент (байты на носителе, ≤ `MAX_NAME`).
    pub name: Vec<u8>,
    /// 1 = файл, 2 = каталог (вид головы).
    pub kind: u8,
    /// Поколение головы на момент токенизации содержимого: сверка при
    /// монтировании после сбоя ловит зеркало, отставшее от файла
    /// (перезапись зафиксирована, сериализация — нет; §13).
    pub gen: u32,
    /// Термы содержимого с частотами; `None` — не токенизирован
    /// (грязный: ждёт ленивой токенизации или барьера).
    pub content: Option<BTreeMap<Vec<u8>, u16>>,
}

/// Ответ поиска: OID, вес, вид, размер и путь от корня (`/a/b/c`).
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub oid: u64,
    pub score: u32,
    pub kind: u8,
    pub size: u64,
    pub mtime_ns: u64,
    pub path: Vec<u8>,
}

/// Снимок состояния индекса (утилиты, fsck, диагностика).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexStat {
    pub docs: usize,
    /// Термов содержимого по всем документам.
    pub terms: usize,
    /// Документов с нетокенизированным содержимым.
    pub dirty: usize,
    /// Память разошлась с зеркалом на носителе.
    pub mirror_dirty: bool,
    /// Предел числа термов исчерпан: новое содержимое не индексируется.
    pub degraded: bool,
}

/// Флаги ответа поиска (бит 0 — деградация индекса).
pub const SEARCH_DEGRADED: u32 = 1;

/// Обратный шаг хука индекса (откат группы, план №4 + §13): мутации
/// группы видны чтениям сразу (RAM-состояние), но `group_abort` и
/// отказ операции внутри группы откатывают том — индекс откатывается
/// тем же журналом. Содержимое после отката пересобирается лениво из
/// восстановленных байтов (грязный документ).
#[derive(Debug, Clone)]
pub(crate) enum IndexUndo {
    /// Инверсия `note_create` — документа не стало.
    Remove { oid: u64 },
    /// Инверсия `note_write` — термы снова недействительны (байты
    /// группы откатились к образу на носителе).
    Write { oid: u64 },
    /// Инверсия `note_remove` — документ вернулся (содержимое
    /// пересоберётся чтением).
    Create { oid: u64, parent: u64, name: Vec<u8>, kind: u8 },
    /// Инверсия `note_rename` — запись вернулась к прежним
    /// `(родитель, имя)`.
    Rename { oid: u64, parent: u64, name: Vec<u8> },
}

/// Токенизация: слова из ASCII-букв/цифр и байт ≥ 0x80, ASCII-регистр
/// сложен, длинные обрезаны до [`INDEX_TERM_LEN_MAX`], короче
/// `min_len` — пропущены.
pub fn tokenize(bytes: &[u8], min_len: usize, out: &mut BTreeMap<Vec<u8>, u16>) {
    let mut word: Vec<u8> = Vec::new();
    for &b in bytes {
        if b.is_ascii_alphanumeric() || b >= 0x80 {
            word.push(if b.is_ascii_uppercase() { b + 32 } else { b });
        } else {
            push_term(&mut word, min_len, out);
        }
    }
    push_term(&mut word, min_len, out);
}

fn push_term(word: &mut Vec<u8>, min_len: usize, out: &mut BTreeMap<Vec<u8>, u16>) {
    if word.len() >= min_len {
        word.truncate(INDEX_TERM_LEN_MAX);
        let n = out.entry(core::mem::take(&mut *word)).or_insert(0);
        *n = n.saturating_add(1);
    } else {
        word.clear();
    }
}

/// Термы имени файла (короткие тоже: «r.txt» даёт «r» и «txt»).
pub fn name_tokens(name: &[u8]) -> BTreeSet<Vec<u8>> {
    let mut tf = BTreeMap::new();
    tokenize(name, 1, &mut tf);
    tf.into_keys().collect()
}

/// Индекс тома.
#[derive(Debug, Default)]
pub struct TermIndex {
    pub(crate) docs: BTreeMap<u64, Doc>,
    /// Всего термов содержимого (сумма по документам) — для предела
    /// [`INDEX_TERMS_MAX`] и статистики.
    pub(crate) term_total: usize,
    /// OID с `content == None`, чьё содержимое ещё не токенизировано
    /// после правки (или вообще).
    pub(crate) content_dirty: BTreeSet<u64>,
    /// Память новее зеркала на носителе.
    pub(crate) mirror_dirty: bool,
    /// Предел [`INDEX_TERMS_MAX`] исчерпан.
    pub(crate) degraded: bool,
}

impl TermIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Регистрация документа (создание). Термы имени вычисляются из
    /// имени при запросе; начальное содержимое можно дать сразу
    /// (`data` — байты файла, какие есть: mkfs и create с потоком).
    pub fn note_create(&mut self, oid: u64, parent: u64, name: &[u8], kind: u8, data: &[u8]) {
        if oid <= OID_INDEX {
            return;
        }
        let mut name = name.to_vec();
        name.truncate(MAX_NAME);
        self.docs.insert(
            oid,
            Doc { parent, name, kind, gen: 1, content: None },
        );
        if !data.is_empty() {
            let mut tf = BTreeMap::new();
            tokenize(data, CONTENT_MIN_LEN, &mut tf);
            self.set_content(oid, 1, tf);
        } else if parent != OID_DEFECTS {
            self.content_dirty.insert(oid);
        }
        self.mirror_dirty = true;
    }

    /// Правка содержимого: термы недействительны до следующей
    /// токенизации (лениво — запросом или барьером).
    pub fn note_write(&mut self, oid: u64) {
        if oid <= OID_INDEX {
            return;
        }
        if let Some(doc) = self.docs.get_mut(&oid) {
            if let Some(old) = doc.content.take() {
                self.term_total -= old.len();
            }
            if doc.parent != OID_DEFECTS {
                self.content_dirty.insert(oid);
            }
            self.mirror_dirty = true;
        }
    }

    /// Снятие документа (удаление; каталоги ищутся по имени тоже).
    pub fn note_remove(&mut self, oid: u64) {
        if let Some(doc) = self.docs.remove(&oid) {
            if let Some(tf) = &doc.content {
                self.term_total -= tf.len();
            }
            self.content_dirty.remove(&oid);
            self.mirror_dirty = true;
        }
    }

    /// Перенос записи: `(родитель, имя)` меняются, содержимое и OID —
    /// нет (потомки каталога не трогаются: их пути собираются через
    /// OID переносимого). Объекту без имени (родитель — [`OID_DEFECTS`])
    /// термы не нужны: они занимали бы место тех, что ищутся.
    pub fn note_rename(&mut self, oid: u64, parent: u64, name: &[u8]) {
        if let Some(doc) = self.docs.get_mut(&oid) {
            match (doc.parent == OID_DEFECTS, parent == OID_DEFECTS) {
                (false, true) => {
                    self.term_total -= doc.content.take().map_or(0, |tf| tf.len());
                    self.content_dirty.remove(&oid);
                }
                (true, false) => {
                    self.content_dirty.insert(oid);
                }
                _ => {}
            }
            doc.parent = parent;
            doc.name.clear();
            doc.name.extend_from_slice(name);
            doc.name.truncate(MAX_NAME);
            self.mirror_dirty = true;
        }
    }

    /// Кэш токенизации документа (запрос или барьер): перекрывает
    /// прошлые термы, снимает грязь, запоминает поколение головы
    /// (`gen` — для сверки при монтировании после сбоя). Пределы честны:
    /// на документ — [`INDEX_TERMS_PER_DOC`], на том — [`INDEX_TERMS_MAX`]
    /// (сверх — старшие термы отбрасываются, деградация).
    pub fn set_content(&mut self, oid: u64, gen: u32, tf: BTreeMap<Vec<u8>, u16>) {
        let Some(doc) = self.docs.get_mut(&oid) else { return };
        if let Some(old) = doc.content.take() {
            self.term_total -= old.len();
        }
        let mut tf = tf;
        self.bound_terms(&mut tf);
        self.term_total += tf.len();
        let doc = self.docs.get_mut(&oid).expect("был выше");
        doc.content = Some(tf);
        doc.gen = gen;
        self.content_dirty.remove(&oid);
        self.mirror_dirty = true;
    }

    /// Пределы документа и тома (внутреннее; также разбор зеркала).
    /// Граница документа — штатная (большой файл просто обрезается),
    /// предел тома — деградация: новые термы не добавляются.
    fn bound_terms(&mut self, tf: &mut BTreeMap<Vec<u8>, u16>) {
        while tf.len() > INDEX_TERMS_PER_DOC {
            tf.pop_last();
        }
        if self.term_total + tf.len() > INDEX_TERMS_MAX {
            let keep = INDEX_TERMS_MAX.saturating_sub(self.term_total).min(tf.len());
            while tf.len() > keep {
                tf.pop_last();
            }
            self.degraded = true;
        }
    }

    /// Имени у объекта нет, а содержимое хранит история ([`crate::history`]).
    /// Из поиска такой документ выпадает сам: пути к нему нет.
    /// Ниже по дереву без имени — то же самое.
    pub fn is_gone(&self, oid: u64) -> bool {
        self.above(oid).skip(1).any(|at| at == OID_DEFECTS)
    }

    /// Лежит ли объект под каталогом `top`, или он сам и есть.
    pub fn is_under(&self, oid: u64, top: u64) -> bool {
        self.above(oid).any(|at| at == top)
    }

    /// Объект и каталоги над ним.
    pub(crate) fn above(&self, oid: u64) -> impl Iterator<Item = u64> + '_ {
        core::iter::successors(Some(oid), |at| self.docs.get(at).map(|doc| doc.parent)).take(self.docs.len() + 2)
    }

    /// Снимок состояния.
    pub fn stat(&self) -> IndexStat {
        IndexStat {
            docs: self.docs.len(),
            terms: self.term_total,
            dirty: self.content_dirty.len(),
            mirror_dirty: self.mirror_dirty,
            degraded: self.degraded,
        }
    }

    /// Конъюнктивный запрос: каждый терм обязан попасть в имя или
    /// (не `names_only`) в содержимое. Вес: имя — 8, содержимое —
    /// `min(tf, 8)`. Порядок: вес по убыванию, затем OID по росту.
    pub fn query(&self, terms: &[Vec<u8>], names_only: bool, limit: usize) -> Vec<(u64, u32)> {
        if terms.is_empty() || limit == 0 {
            return Vec::new();
        }
        let mut hits: Vec<(u64, u32)> = Vec::new();
        for (&oid, doc) in &self.docs {
            let name = name_tokens(&doc.name);
            let empty = BTreeMap::new();
            let content = doc.content.as_ref().unwrap_or(&empty);
            let mut score = 0u32;
            let mut all = true;
            for term in terms {
                let mut s = 0u32;
                if name.contains(term) {
                    s += NAME_WEIGHT;
                }
                if !names_only {
                    if let Some(&tf) = content.get(term) {
                        s += u32::from(tf.min(CONTENT_CAP));
                    }
                }
                if s == 0 {
                    all = false;
                    break;
                }
                score += s;
            }
            if all {
                hits.push((oid, score));
            }
        }
        hits.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        hits.truncate(limit);
        hits
    }

    /// Путь от корня: подъём по родителям до [`OID_ROOT`] (документа
    /// у корня нет). `None` — цепочка оборвалась или кольцо (глубина
    /// больше [`INDEX_PATH_DEPTH_MAX`], чего быть не должно).
    pub fn path_of(&self, oid: u64) -> Option<Vec<u8>> {
        let mut parts: Vec<&[u8]> = Vec::new();
        let mut cur = oid;
        for _ in 0..=INDEX_PATH_DEPTH_MAX {
            let doc = self.docs.get(&cur)?;
            parts.push(&doc.name);
            if doc.parent == OID_ROOT || doc.parent == 0 {
                let mut path = Vec::new();
                for p in parts.iter().rev() {
                    path.push(b'/');
                    path.extend_from_slice(p);
                }
                return Some(path);
            }
            cur = doc.parent;
        }
        None
    }

    // ---- Сериализация HLI1 (зеркало) ------------------------------------
    //
    // Заголовок: magic, fmt, version=1, flags, doc_count. Документ:
    // oid, parent, kind, name_len, имя, term_count, термы
    // (len, байты, tf). `skip_content` — OID, чьи термы содержимого
    // не пишутся (живой хвост: байты ещё не на носителе — призраков
    // не бывает). Документы по возрастанию OID (разбор требует
    // строгого порядка, fail-closed).

    pub fn serialize(&self, skip_content: &[u64]) -> Option<Vec<u8>> {
        let build = |with_content: bool, degraded: bool| -> Option<Vec<u8>> {
            let mut out = Vec::new();
            out.extend_from_slice(&MAGIC_HLI1.to_le_bytes());
            out.extend_from_slice(&FMT.to_le_bytes());
            out.extend_from_slice(&1u16.to_le_bytes());
            let flags: u32 = if degraded { u32::from(SEARCH_DEGRADED) } else { 0 };
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&(self.docs.len() as u32).to_le_bytes());
            for (oid, doc) in &self.docs {
                let take_content =
                    with_content && doc.content.is_some() && !skip_content.contains(oid);
                out.extend_from_slice(&oid.to_le_bytes());
                out.extend_from_slice(&doc.parent.to_le_bytes());
                out.push(doc.kind);
                out.push(doc.name.len() as u8);
                out.extend_from_slice(&doc.name);
                out.extend_from_slice(&doc.gen.to_le_bytes());
                let tf = doc.content.as_ref().filter(|_| take_content);
                out.extend_from_slice(&(tf.map_or(0, |t| t.len()) as u32).to_le_bytes());
                if let Some(tf) = tf {
                    for (term, &f) in tf {
                        out.push(term.len() as u8);
                        out.extend_from_slice(term);
                        out.extend_from_slice(&f.to_le_bytes());
                    }
                }
            }
            (out.len() <= INDEX_SERIALIZE_MAX).then_some(out)
        };
        build(true, self.degraded).or_else(|| build(false, true))
    }

    /// Разбор зеркала (fail-closed: магия, версия, границы, порядок
    /// OID, точное исчерпание байтов).
    pub fn parse(bytes: &[u8]) -> HlfsResult<TermIndex> {
        let bad = |what: &'static str| HlfsError::Corrupt(alloc::format!("HLI1: {what}"));
        if bytes.len() < 16 {
            return Err(bad("short header"));
        }
        if crate::format::get_u32(bytes, 0) != MAGIC_HLI1 {
            return Err(bad("magic"));
        }
        if crate::format::get_u16(bytes, 4) != FMT {
            return Err(bad("fmt"));
        }
        if crate::format::get_u16(bytes, 6) != 1 {
            return Err(bad("version"));
        }
        let flags = crate::format::get_u32(bytes, 8);
        if flags & !u32::from(SEARCH_DEGRADED) != 0 {
            return Err(bad("flags"));
        }
        let count = crate::format::get_u32(bytes, 12) as usize;
        if count as u64 > MAX_OBJECTS {
            return Err(bad("doc count"));
        }
        let mut idx = TermIndex::new();
        idx.degraded = flags & u32::from(SEARCH_DEGRADED) != 0;
        let mut at = 16usize;
        let mut prev_oid = 0u64;
        for _ in 0..count {
            if at + 22 > bytes.len() {
                return Err(bad("doc truncated"));
            }
            let oid = crate::format::get_u64(bytes, at);
            let parent = crate::format::get_u64(bytes, at + 8);
            at += 16;
            if oid <= prev_oid || oid > MAX_OBJECTS * 4 || parent > MAX_OBJECTS * 4 {
                return Err(bad("oid row"));
            }
            prev_oid = oid;
            let kind = bytes[at];
            let name_len = bytes[at + 1] as usize;
            at += 2;
            if kind as u16 != KIND_FILE && kind as u16 != KIND_DIR {
                return Err(bad("kind"));
            }
            if name_len == 0 || name_len > MAX_NAME || at + name_len + 8 > bytes.len() {
                return Err(bad("name"));
            }
            let name = bytes[at..at + name_len].to_vec();
            at += name_len;
            let gen = crate::format::get_u32(bytes, at);
            at += 4;
            let term_count = crate::format::get_u32(bytes, at) as usize;
            at += 4;
            if term_count > INDEX_TERMS_PER_DOC {
                return Err(bad("term count"));
            }
            let mut tf = BTreeMap::new();
            for _ in 0..term_count {
                if at + 3 > bytes.len() {
                    return Err(bad("term truncated"));
                }
                let len = bytes[at] as usize;
                if len == 0 || len > INDEX_TERM_LEN_MAX || at + 1 + len + 2 > bytes.len() {
                    return Err(bad("term len"));
                }
                at += 1;
                let term = bytes[at..at + len].to_vec();
                at += len;
                let f = crate::format::get_u16(bytes, at);
                at += 2;
                if f == 0 {
                    return Err(bad("tf"));
                }
                if tf.insert(term, f).is_some() {
                    return Err(bad("duplicate term"));
                }
            }
            let mut doc = Doc { parent, name, kind, gen, content: None };
            if !tf.is_empty() {
                idx.bound_terms(&mut tf);
                idx.term_total += tf.len();
                doc.content = Some(tf);
            } else if parent != OID_DEFECTS {
                // Ноль термов в зеркале — содержимое не токенизировано
                // (сеялись только имена) или пусто: помечаем грязным,
                // первый же запрос по содержимому пересоберёт и решит.
                idx.content_dirty.insert(oid);
            }
            idx.docs.insert(oid, doc);
        }
        if at != bytes.len() {
            return Err(bad("trailing bytes"));
        }
        Ok(idx)
    }

    /// Зеркало зафиксировано: грязь содержимого снимается со всех,
    /// кроме `keep_dirty` (живые хвосты).
    pub fn mirror_synced(&mut self, keep_dirty: &[u64]) {
        self.mirror_dirty = false;
        self.content_dirty.retain(|oid| keep_dirty.contains(oid));
    }
}

impl<D: BlockDevice> Volume<D> {
    /// Загрузка индекса при монтировании: зеркало из [`OID_INDEX`],
    /// при порче или отсутствии — перестройка обходом тома (поиск
    /// живёт в памяти, зеркало догонит на первом барьере).
    /// `replayed` — журнал доиграл правки, которых зеркало не видело.
    pub(crate) fn index_load(&mut self, replayed: bool) -> TermIndex {
        // Зеркало читается? Запись жива, голова разбирается —
        // пробуем сериализацию; сбой объекта (не байтов) — ремонт.
        let mut repair = false;
        if let Ok(oe) = self.entry_of(OID_INDEX) {
            if oe.kind == KIND_FILE as u8 {
                match self.stat_stored(OID_INDEX) {
                    Ok(st) => {
                        if (1..=INDEX_SERIALIZE_MAX as u64).contains(&st.size) {
                            if let Ok(bytes) = self.read_to_vec(OID_INDEX, 0, st.size) {
                                if let Ok(idx) = TermIndex::parse(&bytes) {
                                    // Зеркало могло отстать от тома: сбой
                                    // после последнего барьера (суперблок
                                    // DIRTY) или другой набор объектов.
                                    if replayed || self.sb.state == SB_DIRTY || !self.index_covers(&idx) {
                                        return self.index_reconcile(idx);
                                    }
                                    return idx;
                                }
                            }
                        }
                        // Голова читается, сериализация — нет (или пуста):
                        // перестройка в памяти, запись пойдёт через живую голову.
                    }
                    Err(_) => repair = true,
                }
            } else {
                repair = true;
            }
        } else {
            repair = true;
        }
        self.index_repair = repair;
        // Каталоги и большие файлы — по именам сразу; содержимое
        // токенизируется лениво (запросом или барьером).
        let mut idx = self.index_walk();
        idx.mirror_dirty = true;
        idx
    }

    /// В зеркале ровно те объекты, что живут на томе (оба списка — по
    /// возрастанию OID; чтений нет).
    fn index_covers(&self, idx: &TermIndex) -> bool {
        self.objs.iter().map(|e| e.oid).filter(|&oid| oid > OID_INDEX).eq(idx.docs.keys().copied())
    }

    /// Отставшее зеркало против тома (§13.4): состав, имена и родители —
    /// из каталогов (созданное и переименованное после барьера зеркало
    /// не знает), термы содержимого — из зеркала, если поколение головы
    /// не изменилось. Урезанное по пределу содержимое не переносится:
    /// место могли занимать документы, которых больше нет.
    fn index_reconcile(&mut self, mirror: TermIndex) -> TermIndex {
        let mut idx = self.index_walk();
        let mut same = !mirror.degraded && idx.docs.len() == mirror.docs.len();
        for (oid, old) in mirror.docs {
            let Some(doc) = idx.docs.get(&oid) else {
                same = false;
                continue;
            };
            same &= (doc.parent, &doc.name, doc.kind) == (old.parent, &old.name, old.kind);
            let Some(tf) = old.content else { continue };
            if !mirror.degraded && self.stat_stored(oid).is_ok_and(|st| st.r#gen == old.gen) {
                idx.set_content(oid, old.gen, tf);
            } else {
                same = false;
            }
        }
        idx.mirror_dirty = !same;
        idx
    }

    /// Индекс обходом каталогов: только имена.
    fn index_walk(&mut self) -> TermIndex {
        let mut idx = TermIndex::new();
        let entries: Vec<(u64, u8)> = self.objs.iter().map(|e| (e.oid, e.kind)).collect();
        for (oid, kind) in entries {
            if kind as u16 != KIND_DIR {
                continue;
            }
            // Корень тоже обходится: он — каталог как любой другой
            // (служебные объекты среди ЗАПИСЕЙ каталогов не живут;
            // `note_create` всё равно отфильтрует OID ≤ OID_INDEX).
            if let Ok(children) = self.readdir(oid) {
                for ch in children {
                    idx.note_create(ch.oid, oid, &ch.name, ch.kind, &[]);
                }
            }
        }
        // Испорченная история поиску не помеха.
        for (oid, kind, name) in self.nameless().unwrap_or_default() {
            idx.note_create(oid, OID_DEFECTS, &name, kind, &[]);
        }
        idx
    }

    /// Токенизация одного документа по чтению (до
    /// [`INDEX_DOC_BYTES`]; каталоги и пустые — без термов). Ошибка
    /// чтения оставляет документ грязным: он просто не отвечает по
    /// содержимому, врать нечему.
    fn index_tokenize(&mut self, oid: u64) {
        let Ok(st) = self.stat(oid) else { return };
        if st.kind != KIND_FILE as u8 || st.size == 0 {
            self.index.set_content(oid, st.r#gen, BTreeMap::new());
            return;
        }
        let len = st.size.min(INDEX_DOC_BYTES);
        let Ok(bytes) = self.read_to_vec(oid, 0, len) else { return };
        let mut tf = BTreeMap::new();
        tokenize(&bytes, CONTENT_MIN_LEN, &mut tf);
        self.index.set_content(oid, st.r#gen, tf);
    }

    /// Поиск по индексу (§13): `query` — байты (термы через
    /// разделители, как токенизатор режет), `names_only` — только по
    /// именам, `limit` — потолок ответа ([`INDEX_LIMIT_MAX`]).
    /// Возвращает документы с путями от корня тома и флаги
    /// ([`SEARCH_DEGRADED`]).
    pub fn search(
        &mut self,
        query: &[u8],
        names_only: bool,
        limit: usize,
    ) -> HlfsResult<(alloc::vec::Vec<Hit>, u32)> {
        self.search_from(query, names_only, b"", &mut 0, limit)
    }

    /// [`Volume::search`] постранично и под каталогом `root` (путь от
    /// корня тома без завершающего `/`; пустой — весь том). `cursor` —
    /// место в ранжированном списке, с 0; неполная страница — последняя.
    /// Лимит считает готовые ответы: чужие каталоги и оборванные
    /// документы его не расходуют.
    pub fn search_from(
        &mut self,
        query: &[u8],
        names_only: bool,
        root: &[u8],
        cursor: &mut usize,
        limit: usize,
    ) -> HlfsResult<(alloc::vec::Vec<Hit>, u32)> {
        let limit = limit.clamp(1, INDEX_LIMIT_MAX);
        let mut tf = BTreeMap::new();
        tokenize(query, 1, &mut tf);
        let mut terms: Vec<Vec<u8>> = tf.into_keys().collect();
        terms.truncate(INDEX_QUERY_TERMS);
        if terms.is_empty() {
            return Err(HlfsError::Inval("пустой запрос".into()));
        }
        if !names_only {
            let dirty: Vec<u64> = self.index.content_dirty.iter().copied().collect();
            for oid in dirty {
                self.index_tokenize(oid);
            }
        }
        let mut hits = Vec::new();
        for (oid, score) in self.index.query(&terms, names_only, usize::MAX).into_iter().skip(*cursor) {
            if hits.len() == limit {
                break;
            }
            *cursor += 1;
            let Some(path) = self.index.path_of(oid) else { continue };
            // Граница компонента: «/docs» — не «/docsx».
            if !path.strip_prefix(root).is_some_and(|rest| rest.first() == Some(&b'/')) {
                continue;
            }
            // Оборвавшийся документ (не должно быть) не роняет поиск.
            let Ok(st) = self.stat(oid) else { continue };
            hits.push(Hit {
                oid,
                score,
                kind: st.kind,
                size: st.size,
                mtime_ns: st.mtime,
                path,
            });
        }
        let flags = if self.index.degraded { SEARCH_DEGRADED } else { 0 };
        Ok((hits, flags))
    }

    /// Снимок состояния индекса (утилиты, диагностика).
    pub fn index_stat(&self) -> IndexStat {
        self.index.stat()
    }

    /// Догнать зеркало индекса: размонтирование ([`Volume::commit`]) и, по
    /// желанию владельца тома, простой. Это кеш: отставшее зеркало
    /// монтирование сверяет с каталогами, поэтому обычный барьер его не
    /// ждёт. Грязные документы токенизируются — кроме хвостатых (байты ещё
    /// не на носителе: призраков не бывает), их запись остаётся без термов
    /// содержимого до сброса хвоста.
    pub fn index_flush(&mut self) -> HlfsResult<()> {
        if !self.index.mirror_dirty || self.poisoned || self.grouped {
            return Ok(());
        }
        if self.obj_index(OID_INDEX).is_none() && !self.index_repair {
            // Объекта-зеркала нет (том без индекса) — поиск живёт
            // только в памяти, честный флаг деградации.
            self.index.degraded = true;
            return Ok(());
        }
        if self.index_repair {
            self.index_recreate_mirror()?;
            self.index_repair = false;
        }
        let tailed: Vec<u64> = self.pending.keys().copied().collect();
        let dirty: Vec<u64> = self
            .index
            .content_dirty
            .iter()
            .copied()
            .filter(|oid| !tailed.contains(oid))
            .collect();
        for oid in dirty {
            self.index_tokenize(oid);
        }
        let Some(bytes) = self.index.serialize(&tailed) else {
            self.index.degraded = true;
            return Ok(());
        };
        self.replace_content(OID_INDEX, &bytes)?;
        self.index.mirror_synced(&tailed);
        Ok(())
    }

    /// Проиграть журнал обратных шагов индекса с конца (откат группы
    /// или отказ операции внутри неё — тот же момент, что
    /// `txn_rollback` тома).
    pub(crate) fn index_rollback(&mut self) {
        while let Some(step) = self.index_undo.pop() {
            match step {
                IndexUndo::Remove { oid } => self.index.note_remove(oid),
                IndexUndo::Write { oid } => self.index.note_write(oid),
                IndexUndo::Create { oid, parent, name, kind } => {
                    self.index.note_create(oid, parent, &name, kind, &[])
                }
                IndexUndo::Rename { oid, parent, name } => {
                    self.index.note_rename(oid, parent, &name)
                }
            }
        }
    }
}
