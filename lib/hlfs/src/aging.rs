//! Старение истории (§4.6, 0.6): что из неё остаётся со временем и что
//! уходит, когда нет места.
//!
//! **Прореживание.** Состояние моложе часа остаётся всегда, моложе суток —
//! последнее в своём часе, моложе [`KEEP_DAYS`] дней — последнее в своих
//! сутках, а потом не остаётся ничего. Удалённое лежит в корзине столько же.
//! Закреплённые версии не стареют, пока жив сам документ. Возраст считает
//! том ([`crate::format::ledger`]), а не часы. Проход читает дерево истории
//! по порядку и кусками ([`Volume::tidy`]) и сам ничего не пишет: пишут
//! только удаления.
//!
//! **Вытеснение.** Операция, которой нет места, забирает его у истории:
//! первым уходит самое старое, версии и корзина — одной очередью. Живые
//! данные при этом не занимают её долю ([`Volume::grow`]).

use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::kv::Key;
use crate::format::version::{GoneRec, LineRec, VersionRec};
use crate::history::{gone_key, line_key};
use crate::tree::Count;
use crate::versions::version_key;
use crate::volume::Volume;
use alloc::collections::BinaryHeap;
use alloc::vec::Vec;

const HOUR: u64 = 3600 * 1_000_000_000;
const DAY: u64 = 24 * HOUR;
/// Старше этого история не бывает.
pub const KEEP_DAYS: u64 = 30;

/// Записей дерева за один вызов [`Volume::tidy`] и удалений в нём.
const PIECE: usize = 256;
const DROPS: usize = 16;
/// Объектов удалённого дерева, которые [`Volume::tidy`] считает за раз.
const COUNT: usize = 128;
/// Самых старых состояний, которые помнят между вытеснениями: шестьдесят
/// четвёртая доля всех, чтобы проходов по дереву хватало таких же немногих,
/// сколько бы истории ни было.
const OLDEST: core::ops::RangeInclusive<u64> = 1024..=65_536;
/// Столько состояний, а не больше, уходит ради одной операции за раз.
const ROUND: u64 = 256;
/// Версий, помеченных удалёнными, прежде чем их блоки освободят: у файла с
/// тысячами версий каждый такой раз — чтение всех записей о них.
const BATCH: usize = 16;

/// Что уходит из истории за один раз. Порядок — для ровесников: файл не
/// уходит раньше своих версий.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Item {
    Version { oid: u64, no: u32 },
    /// Прежний файл документа: линия и номер состояния.
    State { line: u64, no: u32 },
    /// Объект в корзине каталога.
    Gone { dir: u64, oid: u64 },
}

/// Чем занято старение истории.
#[derive(Default)]
pub(crate) struct Aging {
    /// Откуда продолжить начатый проход.
    pass: Option<Key>,
    /// Возраст тома в начале прошлого прохода; `None` — с монтирования его не
    /// было.
    last: Option<u64>,
    /// С тех пор история росла.
    pub(crate) grew: bool,
    /// Самые старые состояния, старейшее последним, и до какого из них уже
    /// дошли. Новые всегда моложе: созданные в этот самый миг сюда не
    /// попадают, пока есть кто-то старше.
    oldest: Vec<(u64, Item)>,
    tried: Option<(u64, Item)>,
    /// Внутри удаления: ему места не ищут.
    pub(crate) busy: bool,
    /// Файлы с версиями, помеченными в этой пачке: в `dying` их доделала бы
    /// уже следующая пометка.
    marked: Vec<u64>,
    /// Объект, который как раз возвращают из корзины.
    pub(crate) spared: u64,
    /// [`Volume::bury`] сделал свою часть, но не всё.
    pub(crate) unburied: bool,
    /// Деревья корзины, чьи блоки ещё не посчитаны, и начатый подсчёт
    /// последнего.
    pub(crate) uncounted: Vec<(u64, u64)>,
    count: Option<Count>,
    /// Деревья, оставшиеся с прошлого монтирования, уже искали.
    looked: bool,
}

/// Состояние возраста `age` отжило: `next` — следующее в том же документе.
fn outlived(age: u64, next: Option<u64>, now: u64) -> bool {
    let bucket = match now.saturating_sub(age) {
        0..HOUR => return false,
        HOUR..DAY => HOUR,
        old if old < KEEP_DAYS * DAY => DAY,
        _ => return true,
    };
    next.is_some_and(|next| next / bucket == age / bucket)
}

/// Состояние, о котором говорит запись: возраст, что это и отдаёт ли оно место
/// (закреплено, хранит закреплённое или уже удаляется — нет). `None` — запись
/// не о состоянии.
fn item_of(key: Key, value: &[u8]) -> HlfsResult<Option<(u64, Item, bool)>> {
    let no = || u32::try_from(key.seq).map_err(|_| HlfsError::Range);
    Ok(match key.kind {
        KV_VERSION => {
            let rec = VersionRec::parse(value)?;
            Some((rec.age, Item::Version { oid: key.a, no: no()? }, rec.flags != 0))
        }
        KV_LINE => Some((LineRec::parse(value)?.age, Item::State { line: key.a, no: no()? }, false)),
        KV_GONE => {
            let rec = GoneRec::parse(value)?;
            Some((rec.age, Item::Gone { dir: key.a, oid: key.seq }, rec.pinned() != 0))
        }
        _ => None,
    })
}

impl Item {
    fn key(&self) -> Key {
        match *self {
            Item::Version { oid, no } => version_key(oid, no),
            Item::State { line, no } => line_key(line, no),
            Item::Gone { dir, oid } => gone_key(dir, oid),
        }
    }
}

impl<D: BlockDevice> Volume<D> {
    // ---- Прореживание --------------------------------------------------------------

    /// Через сколько нс пора снова звать [`Self::tidy`]: проход — после
    /// монтирования, затем раз в сутки, а если история растёт — раз в час.
    /// Недоделанное удаление и непосчитанное дерево не ждут. `None` — делать
    /// нечего.
    pub fn tidy_due(&self) -> Option<u64> {
        if self.poisoned || self.grouped {
            return None;
        }
        if self.aging.unburied || !self.aging.uncounted.is_empty() {
            return Some(0);
        }
        if self.ledger.kept == 0 {
            return None;
        }
        let Some(last) = self.aging.last.filter(|_| self.aging.pass.is_none()) else { return Some(0) };
        Some((last + if self.aging.grew { HOUR } else { DAY }).saturating_sub(self.ledger.age))
    }

    /// Кусок прохода, если ему пора: владелец зовёт его, когда на томе тихо.
    /// `true` — проход не закончен. Испорченное дерево истории проход
    /// обрывает до следующего раза.
    pub fn tidy(&mut self) -> HlfsResult<bool> {
        if self.tidy_due() != Some(0) {
            return Ok(false);
        }
        if self.aging.unburied {
            self.bury();
            return Ok(true);
        }
        if let Some(&(dir, oid)) = self.aging.uncounted.last() {
            let r = self.count_tree(dir, oid, COUNT);
            if !matches!(r, Ok(false)) {
                self.aging.uncounted.pop();
                self.aging.count = None;
            }
            // Испорченное не посчитать: оно уйдёт по сроку.
            return match r {
                Err(HlfsError::Corrupt(_) | HlfsError::Noent) | Ok(_) => Ok(true),
                Err(e) => Err(e),
            };
        }
        let from = self.aging.pass.take().unwrap_or_else(|| {
            (self.aging.last, self.aging.grew) = (Some(self.ledger.age), false);
            Key { kind: 0, a: 0, seq: 0 }
        });
        let r = self.tidy_from(from);
        self.bury_marked();
        Ok(r? || self.tidy_due() == Some(0))
    }

    fn tidy_from(&mut self, from: Key) -> HlfsResult<bool> {
        let recs = self.kv_range(from, None, PIECE + 1)?;
        let mut drops = 0;
        for (i, (key, value)) in recs.iter().enumerate() {
            if i == PIECE || drops == DROPS {
                self.aging.pass = Some(*key);
                return Ok(true);
            }
            let Some((age, item, stays)) = item_of(*key, value)? else { continue };
            if let Item::Gone { dir, oid } = item {
                if GoneRec::parse(value)?.uncounted && !self.aging.uncounted.contains(&(dir, oid)) {
                    self.aging.uncounted.push((dir, oid));
                }
            }
            // Срок в корзине один для всех.
            if (!stays || matches!(item, Item::Gone { .. })) && self.is_outlived(age, item, recs.get(i + 1))? {
                drops += 1;
                self.let_go(age, item, stays)?;
            }
        }
        Ok(false)
    }

    /// Ушедшее в корзину из каталога `dir` посчитают в простое, если это
    /// дерево.
    pub(crate) fn count_later(&mut self, dir: u64, oid: u64) {
        if self.dir_entry_count(oid).is_ok_and(|n| n != 0) {
            self.aging.uncounted.push((dir, oid));
        }
    }

    /// Кусок подсчёта дерева в корзине; `true` — его блоки в записи и в книге.
    fn count_tree(&mut self, dir: u64, oid: u64, most: usize) -> HlfsResult<bool> {
        let rec = self.kv_get(gone_key(dir, oid))?.map(|value| GoneRec::parse(&value)).transpose()?;
        // Его вернули или уничтожили.
        let Some(rec) = rec.filter(|rec| rec.uncounted) else { return Ok(true) };
        let mut count = self.aging.count.take().unwrap_or_else(|| Count::of([oid, rec.forks]));
        let whole = self.count_on(&mut count, most)?;
        if whole {
            let new = GoneRec { blocks: count.blocks, held: count.held, uncounted: false, ..rec.clone() };
            self.mutate(|v| {
                v.kv_put(gone_key(dir, oid), &new.pack())?;
                v.book(new.blocks as i64 - rec.blocks as i64, new.pinned() as i64 - rec.pinned() as i64);
                Ok(())
            })?;
        }
        self.aging.count = Some(count);
        Ok(whole)
    }

    /// Операции не хватает места, а в корзине лежат непосчитанные деревья: они
    /// уступают его, как всё остальное, но сперва их надо посчитать. `true` —
    /// такие были.
    pub(crate) fn count_trees(&mut self) -> HlfsResult<bool> {
        if self.grouped || self.settling || self.aging.busy {
            return Ok(false);
        }
        if !core::mem::replace(&mut self.aging.looked, true) {
            let all = self.trash(None).unwrap_or_default();
            self.aging.uncounted = all.into_iter().filter(|gone| gone.blocks.is_none()).map(|gone| (gone.dir, gone.oid)).collect();
            self.aging.count = None;
        }
        let mut any = false;
        let busy = core::mem::replace(&mut self.aging.busy, true);
        while let Some((dir, oid)) = self.aging.uncounted.pop() {
            any |= self.count_tree(dir, oid, usize::MAX).is_ok();
            self.aging.count = None;
        }
        self.aging.busy = busy;
        Ok(any)
    }

    /// Проход целиком и сейчас (утилиты).
    pub fn tidy_whole(&mut self) -> HlfsResult<()> {
        (self.aging.last, self.aging.pass) = (None, None);
        while self.tidy()? {}
        Ok(())
    }

    /// `after` — запись дерева за этой.
    fn is_outlived(&mut self, age: u64, item: Item, after: Option<&(Key, Vec<u8>)>) -> HlfsResult<bool> {
        let now = self.ledger.age;
        if outlived(age, None, now) {
            return Ok(true);
        }
        // Моложе часа не уходит никто, и соседей можно не искать.
        if !outlived(age, Some(age), now) || matches!(item, Item::Gone { .. }) {
            return Ok(false);
        }
        let near = match after.filter(|(key, _)| (key.kind, key.a) == (item.key().kind, item.key().a)) {
            Some((key, value)) => item_of(*key, value)?,
            None => None,
        };
        let gone = |next: u64| outlived(age, Some(next), now);
        match item {
            // За последней версией прежнего файла — он сам.
            Item::Version { oid, .. } => match near {
                Some((next, _, _)) => Ok(gone(next)),
                None => Ok(self.line_rec_of(oid)?.is_some_and(|rec| gone(rec.age))),
            },
            // За прежним файлом — первая версия следующего или, если их нет,
            // он сам. Каков нынешний файл документа, линия не знает: её
            // последнее состояние остаётся.
            Item::State { .. } => {
                let Some((next, _, _)) = near else { return Ok(false) };
                if gone(next) {
                    return Ok(true);
                }
                let oid = LineRec::parse(&after.expect("запись есть").1)?.oid;
                let first = self.kv_range(version_key(oid, 0), Some(version_key(oid + 1, 0)), 1)?.pop();
                Ok(first.map(|(_, value)| VersionRec::parse(&value)).transpose()?.is_some_and(|rec| gone(rec.age)))
            }
            Item::Gone { .. } => Ok(false),
        }
    }

    // ---- Вытеснение ----------------------------------------------------------------

    /// Операция, которой не хватило места на томе, может взять его у истории.
    pub(crate) fn may_evict(&self) -> bool {
        !(self.grouped || self.settling || self.aging.busy || self.ring_short || self.share_short) && self.yielding() > 0
    }

    /// Сколько блоков история отдаёт в `round`-й раз подряд: понемногу, пока
    /// операции не понадобилось больше.
    fn portion(&self, round: u32) -> u64 {
        let total = self.alloc.total_blocks();
        (total / 64).clamp(32, 256).max(total / 1024).saturating_mul(1 << round.min(32))
    }

    /// Освободить место, начиная с самого старого; `false` — отдавать больше
    /// нечего. Свободными блоки станут на checkpoint.
    pub(crate) fn evict(&mut self, round: u32) -> HlfsResult<bool> {
        let (want, most) = (self.portion(round), ROUND << round.min(32));
        if self.aging.unburied {
            // Место уже отдано, осталось его освободить.
            self.bury();
            return Ok(true);
        }
        let was = self.ledger.kept;
        // Освобождено; сколько могут дать помеченные версии, и сколько их.
        let (mut freed, mut items) = (0, 0);
        let (mut may, mut marks) = (0u64, 0);
        // Пропущенное (закреплённый файл) пробуют снова, но один раз.
        let mut again = self.aging.tried.is_some();
        while freed < want && !(items >= most && freed > 0) {
            let Some((age, item)) = self.aging.oldest.pop() else {
                self.bury_marked();
                self.aging.oldest = self.find_oldest()?;
                if self.aging.oldest.is_empty() {
                    self.aging.tried = None;
                    if !core::mem::replace(&mut again, false) {
                        break;
                    }
                }
                continue;
            };
            self.aging.tried = Some((age, item));
            items += 1;
            marks += 1;
            may = may.saturating_add(self.let_go(age, item, false)?);
            if may >= want - freed || marks == BATCH || items >= most {
                self.bury_marked();
                (may, marks) = (0, 0);
            }
            freed = was.saturating_sub(self.ledger.kept);
        }
        self.bury_marked();
        freed = was.saturating_sub(self.ledger.kept);
        if self.aging.tried.is_some_and(|(age, _)| age >= self.ledger.age) {
            // Дошли до нынешнего мгновения: в нём появятся и другие.
            self.aging.tried = None;
            self.aging.oldest.clear();
        }
        Ok(freed > 0)
    }

    /// Самые старые состояния после `tried`, старейшее последним.
    fn find_oldest(&mut self) -> HlfsResult<Vec<(u64, Item)>> {
        // Состояние держит хотя бы блок, так что их не больше, чем блоков.
        let most = (self.ledger.kept / 64).clamp(*OLDEST.start(), *OLDEST.end()) as usize;
        let mut heap = BinaryHeap::new();
        let mut from = Some(Key { kind: 0, a: 0, seq: 0 });
        while let Some(key) = from {
            let recs = match self.kv_range(key, None, PIECE) {
                // Что дальше, не прочесть; найденное — всё-таки старое.
                Err(HlfsError::Corrupt(_)) => break,
                r => r?,
            };
            from = recs.last().filter(|_| recs.len() == PIECE).and_then(|(key, _)| key.next());
            for (key, value) in recs {
                let Ok(Some((age, item, false))) = item_of(key, &value) else { continue };
                if self.aging.tried.is_none_or(|tried| (age, item) > tried) {
                    heap.push((age, item));
                    if heap.len() > most {
                        heap.pop();
                    }
                }
            }
        }
        let mut out = heap.into_sorted_vec();
        let now = self.ledger.age;
        if out.first().is_some_and(|&(age, _)| age < now) {
            out.retain(|&(age, _)| age < now);
        }
        out.reverse();
        Ok(out)
    }

    /// Освободить блоки помеченных версий.
    fn bury_marked(&mut self) {
        self.dying.append(&mut self.aging.marked);
        self.bury();
    }

    /// Удалить состояние, если запись о нём ещё та самая ([`item_of`]). Версия
    /// при этом только помечена, до [`Self::bury_marked`]; возвращает, сколько блоков
    /// он может освободить. Испорченное остаётся: о нём скажет `fsck`.
    fn let_go(&mut self, age: u64, item: Item, stays: bool) -> HlfsResult<u64> {
        let busy = core::mem::replace(&mut self.aging.busy, true);
        let r = self.try_let_go(age, item, stays);
        self.aging.busy = busy;
        match r {
            Err(HlfsError::Corrupt(_) | HlfsError::Noent | HlfsError::NoSpace) => Ok(0),
            r => r,
        }
    }

    fn try_let_go(&mut self, age: u64, item: Item, stays: bool) -> HlfsResult<u64> {
        if !matches!(item, Item::Version { .. }) {
            // Прежний файл документа ждёт, пока уйдут его версии.
            self.bury_marked();
        }
        let value = self.kv_get(item.key())?.ok_or(HlfsError::Noent)?;
        if item_of(item.key(), &value)? != Some((age, item, stays)) {
            return Ok(0);
        }
        match item {
            Item::Version { oid, no } => {
                self.condemn(oid, no)?;
                if !self.aging.marked.contains(&oid) {
                    self.aging.marked.push(oid);
                }
                // Голова версии, узел её списка и страницы, что держит только она.
                return Ok(VersionRec::parse(&value)?.size.div_ceil(BLK as u64) + 2);
            }
            Item::State { line, no } => {
                let left = self.version_recs(LineRec::parse(&value)?.oid)?;
                if !left.is_empty() {
                    // Ждёт своих версий: они уйдут, если не закреплены.
                    self.aging.grew |= left.iter().any(|(_, rec)| rec.flags & VER_PINNED == 0);
                    return Ok(0);
                }
                self.purge_state(line, no)?;
                self.bury_marked();
            }
            Item::Gone { oid, .. } if oid == self.aging.spared => {}
            Item::Gone { dir, oid } => self.purge_one(dir, oid)?,
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_state_of_an_hour_stays_for_a_day_and_of_a_day_for_a_month() {
        const MINUTE: u64 = HOUR / 60;
        let at = |day: u64, hour: u64, minute: u64| day * DAY + hour * HOUR + minute * MINUTE;
        // Раз в 20 минут, 40 дней подряд.
        let ages: Vec<u64> = (0..40 * 72).map(|i| i * 20 * MINUTE).collect();
        let now = at(40, 0, 0) - MINUTE;
        let left: Vec<u64> = ages.iter().enumerate().filter(|(i, &age)| !outlived(age, ages.get(i + 1).copied(), now)).map(|(_, &age)| age).collect();
        // Сутки — это часы: последние 23 полных и три состояния последнего.
        let hourly: Vec<u64> = (0..23).map(|hour| at(39, hour, 40)).chain([at(39, 23, 0), at(39, 23, 20), at(39, 23, 40)]).collect();
        let daily: Vec<u64> = (10..39).map(|day| at(day, 23, 40)).collect();
        assert_eq!(left, [daily, hourly].concat());
        // Прореживать уже прореженное позже — то же, что всё сразу.
        let later = now + 3 * DAY;
        let pick = |from: &[u64]| -> Vec<u64> {
            from.iter().enumerate().filter(|(i, &age)| !outlived(age, from.get(i + 1).copied(), later)).map(|(_, &age)| age).collect()
        };
        assert_eq!(pick(&left), pick(&ages));
    }

    #[test]
    fn versions_go_before_their_file_and_the_file_before_the_trash() {
        let (v, l, d) = (Item::Version { oid: 9, no: 9 }, Item::State { line: 5, no: 1 }, Item::Gone { dir: 1, oid: 1 });
        assert!(v < l && l < d);
    }
}
