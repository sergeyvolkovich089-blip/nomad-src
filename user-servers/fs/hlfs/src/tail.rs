//! Хвосты дописывания — отложенное выделение для записи в конец файла
//! (спецификация 0.3, §4.8; НФТ-12).
//!
//! Запись, начинающаяся ровно в конце файла, не идёт на диск сразу: она
//! копится в хвосте объекта в памяти. На диск уходят целые группы
//! кластеров (`group_k_max` кластеров от границы кластера), остаток ждёт.
//! Без хвоста запись шагом 64 КиБ при кластере 256 КиБ переписывала
//! последний кластер четыре раза, рождала новый экстент на каждый
//! кластер и на ~40 МиБ упиралась в 159 экстентов полной головы; каждая
//! запись была ещё и отдельной транзакцией журнала с барьерами.
//!
//! Видимость: [`Volume::read`] и [`Volume::stat`] видят хвост (размер,
//! байты), так что чтение и листинг ничего не сбрасывают. Хвост уходит на
//! диск целиком при: перезаписи не в конец, удалении объекта (тогда он
//! просто отбрасывается), [`Volume::sync`], [`Volume::commit`], открытии
//! группы, закрытии последнего дескриптора ([`Volume::settle`] — его зовёт
//! бэкенд), бюджете памяти и дедлайне. Это сброс в открытую транзакцию;
//! долговечность — с барьера или по сроку ([`crate::txn`], НФТ-3).
//!
//! Ошибка сброса (место кончилось, том отравлен) отдаётся той операции,
//! что сбрасывала; байты хвоста при этом теряются — как у отложенной
//! записи в любой ФС, ошибка которой приходит на `fsync`/`close`.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::volume::Volume;
use alloc::vec::Vec;

/// Сколько байт хвостов держит том, прежде чем сбросить самый большой.
pub const TAIL_BUDGET: usize = 16 << 20;

/// Дедлайн хвоста (нс): старше — уходит в транзакцию при следующей записи
/// или с барьером. Меньше срока самой транзакции: вместе они
/// укладываются в окно НФТ-3.
pub const TAIL_DEADLINE_NS: u64 = COMMIT_DEADLINE_NS / 2;

/// Отложенный хвост одного файла.
#[derive(Debug)]
pub(crate) struct Tail {
    /// Смещение первого байта хвоста — размер файла на диске.
    pub(crate) off: u64,
    pub(crate) data: Vec<u8>,
    /// Когда хвост родился (`wall_ns`), для дедлайна.
    pub(crate) born_ns: u64,
    /// Дописываний с последнего сброса: видимое изменение версии.
    pub(crate) appends: u32,
}

impl Tail {
    pub(crate) fn end(&self) -> u64 {
        self.off + self.data.len() as u64
    }
}

impl<D: BlockDevice> Volume<D> {
    /// Байт в группе полных кластеров: столько хвост копит до сброса.
    fn tail_group_bytes(&self) -> usize {
        let cap = self.sb.cluster_cap as usize;
        (group_k_max(self.sb.cluster_cap).max(1) as usize) * cap
    }

    /// Логический размер файла с хвостом (`None` — хвоста нет).
    pub(crate) fn tail_end(&self, oid: u64) -> Option<u64> {
        self.tails.get(&oid).map(Tail::end)
    }

    /// Дописываний в хвосте (`stat` добавляет их к версии).
    pub(crate) fn tail_appends(&self, oid: u64) -> u32 {
        self.tails.get(&oid).map_or(0, |t| t.appends)
    }

    /// Запись (§5): дописывание в конец копится в хвосте, остальное —
    /// транзакция сразу (после сброса хвоста объекта).
    pub fn write(&mut self, oid: u64, off: u64, data: &[u8]) -> HlfsResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.settle_due()?;
        if let Some(end) = self.append_end(oid, off, data.len())? {
            let now = self.wall_ns;
            let tail = self.tails.entry(oid).or_insert_with(|| Tail { off: end, data: Vec::new(), born_ns: now, appends: 0 });
            tail.data.extend_from_slice(data);
            tail.appends = tail.appends.wrapping_add(1);
            self.tail_bytes += data.len();
            self.changes += 1;
            if self.tails[&oid].data.len() >= self.tail_group_bytes() {
                self.flush_tail(oid, false)?;
            }
            if self.tail_bytes > TAIL_BUDGET {
                let largest = self.tails.iter().max_by_key(|(_, t)| t.data.len()).map(|(&o, _)| o);
                if let Some(largest) = largest {
                    self.flush_tail(largest, true)?;
                }
            }
            // Индекс (§13): байты хвоста видны чтению — термам быть;
            // в зеркало они не попадут, пока хвост не сядет на диск
            // (призраков не бывает).
            if self.grouped {
                self.index_undo.push(crate::index::IndexUndo::Write { oid });
            }
            self.index.note_write(oid);
            return Ok(());
        }
        self.settle(oid)?;
        self.write_direct(oid, off, data)
    }

    /// `Some(конец файла)`, если запись — дописывание, которое можно
    /// отложить: обычный файл без версий, ровно в конец, вне группы, и
    /// места на диске хватит (иначе `ENOSPC` пришёл бы не той операции).
    fn append_end(&mut self, oid: u64, off: u64, len: usize) -> HlfsResult<Option<u64>> {
        if self.grouped || self.poisoned || oid <= OID_INDEX {
            return Ok(None);
        }
        let end = match self.tail_end(oid) {
            Some(end) => end,
            None => {
                let st = self.stat_stored(oid)?;
                if st.kind != KIND_FILE as u8 || st.ver_cur != 0 {
                    return Ok(None);
                }
                st.size
            }
        };
        if off != end || end.checked_add(len as u64).is_none_or(|e| e > MAX_FILE_BYTES) {
            return Ok(None);
        }
        // Запас: хвосты плюс эта запись, вдвое (заголовки, COW-края).
        let need = ((self.tail_bytes + len) as u64).div_ceil(BLK as u64) * 2 + 64;
        if self.alloc.data_blocks() < need {
            return Ok(None);
        }
        Ok(Some(end))
    }

    /// Сбрасывает хвост `oid`: целиком (`whole`) или только целые
    /// кластеры до последней границы кластера (остаток ждёт).
    fn flush_tail(&mut self, oid: u64, whole: bool) -> HlfsResult<()> {
        let Some(mut tail) = self.tails.remove(&oid) else {
            return Ok(());
        };
        self.tail_bytes -= tail.data.len();
        let cap = self.sb.cluster_cap as u64;
        let upto = if whole { tail.end() } else { tail.end() / cap * cap };
        if upto <= tail.off {
            self.tail_bytes += tail.data.len();
            self.tails.insert(oid, tail);
            return Ok(());
        }
        let n = (upto - tail.off) as usize;
        // Хвост уже вынут: чтения внутри записи видят только диск.
        let r = self.write_direct(oid, tail.off, &tail.data[..n]);
        if r.is_ok() {
            tail.data.drain(..n);
            tail.off = upto;
            tail.appends = 0;
        }
        // Не легло (нет места) — байты остаются: их уже приняли.
        if !tail.data.is_empty() {
            self.tail_bytes += tail.data.len();
            self.tails.insert(oid, tail);
        }
        r
    }

    /// Хвост объекта — на диск целиком (закрытие файла, `fsync`).
    pub fn settle(&mut self, oid: u64) -> HlfsResult<()> {
        self.flush_tail(oid, true)
    }

    /// Все хвосты — на диск (до первой ошибки; остальные остаются).
    pub fn settle_all(&mut self) -> HlfsResult<()> {
        let oids: Vec<u64> = self.tails.keys().copied().collect();
        for oid in oids {
            self.flush_tail(oid, true)?;
        }
        Ok(())
    }

    /// Хвосты старше дедлайна — на диск.
    pub fn settle_due(&mut self) -> HlfsResult<()> {
        let now = self.wall_ns;
        if now == 0 {
            return Ok(());
        }
        let due: Vec<u64> = self
            .tails
            .iter()
            .filter(|(_, t)| t.born_ns != 0 && now.saturating_sub(t.born_ns) >= TAIL_DEADLINE_NS)
            .map(|(&oid, _)| oid)
            .collect();
        for oid in due {
            self.flush_tail(oid, true)?;
        }
        Ok(())
    }

    /// Хвост удалённого объекта больше никому не нужен.
    pub(crate) fn drop_tail(&mut self, oid: u64) {
        if let Some(tail) = self.tails.remove(&oid) {
            self.tail_bytes -= tail.data.len();
        }
    }

    /// Чтение с учётом хвоста: байты до его начала — с диска.
    pub(crate) fn read_with_tail(&mut self, oid: u64, off: u64, out: &mut [u8]) -> HlfsResult<bool> {
        let Some((t_off, t_end)) = self.tails.get(&oid).map(|t| (t.off, t.end())) else {
            return Ok(false);
        };
        let end = off.checked_add(out.len() as u64).ok_or(HlfsError::Range)?;
        if end > t_end {
            return Err(HlfsError::Range);
        }
        let split = t_off.clamp(off, end);
        let disk = (split - off) as usize;
        if disk > 0 {
            self.read_stored(oid, off, &mut out[..disk])?;
        }
        let tail = &self.tails[&oid];
        out[disk..].copy_from_slice(&tail.data[(split - t_off) as usize..(end - t_off) as usize]);
        Ok(true)
    }
}
