//! Рантайм журнала (WAL, §4.9, M2). Кольцевой регион [j_off+1, j_off+j_len):
//! блок 0 региона — суперблок HLJ1; транзакции идут по кольцу:
//! [дескриптор HLJD][образы…][коммит HLJC]. Физическое журналирование —
//! образы суть сами блоки метаданных 4 КиБ.
//!
//! Порядок фиксации (ordered, §4.9, ЗД-1):
//! 1. данные (вызывающий пишет их до коммита);
//! 2. дескрипторы и образы в кольцо;
//! 3. `FLUSH`;
//! 4. коммит-блоки, `FLUSH` после (эквивалент FUA, §4.9);
//! 5. ленивый checkpoint: образы по местам, `FLUSH`, сдвиг tail.
//!
//! Групповой коммит: дескрипторы и образы пачки пишутся подряд, один
//! FLUSH, затем коммит-блоки пачки — барьеры амортизируются (§7.2).
//!
//! Воспроизведение (§8.3): от tail читать, пока дескрипторы и
//! коммит-блоки валидны и номера транзакций идут подряд; образы
//! применяются идемпотентно; после первого невалидного — отброс.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::crc32c::{crc32c_chain, crc32c};
use crate::err::{HlfsError, HlfsResult};
use crate::format::journal::{validate_target, TxnCommit, TxnDesc};
use crate::format::superblock::journal_sb::JournalSb;
use crate::format::superblock::Superblock;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;

/// Состояние журнала в памяти (без устройства: методы принимают `&mut D`).
#[derive(Debug, Clone)]
pub struct Journal {
    pub j_off: u64,
    pub j_len: u64,
    /// Первый свободный блок кольца (конец записанных транзакций).
    pub head: u64,
    /// Первая незафиксированная (не checkpoint-нутая) транзакция.
    pub tail: u64,
    /// Номер следующей транзакции (монотонный, §4.9).
    pub txn_next: u64,
    pub generation: u32,
    pub state: u32,
    /// После ошибки записи том обязан перейти в read-only (§8.6).
    pub poisoned: bool,
    /// The home LBAs that have an image in the live ring [tail, head)
    /// (a superset is fine). Replay — and the lazy checkpoint — write
    /// those images home again, so such a block must not take
    /// unjournaled data (a freed metadata block reused for file bytes)
    /// until a checkpoint retires the images: the revoke problem,
    /// solved by checkpointing first ([`Journal::holds_image`]).
    pub ring_lbas: BTreeSet<u64>,
}

/// Размер полезного кольца (блоков).
#[inline]
fn ring(j: &Journal) -> u64 {
    j.j_len - 1
}

/// Следующая позиция кольца.
#[inline]
fn ring_next(j: &Journal, lba: u64) -> u64 {
    if lba + 1 >= j.j_off + j.j_len {
        j.j_off + 1
    } else {
        lba + 1
    }
}

/// Позиция через n блоков по кольцу.
fn ring_advance(j: &Journal, lba: u64, n: u64) -> u64 {
    let r = ring(j);
    let start = j.j_off + 1;
    ((lba - start + n) % r) + start
}

/// Свободных блоков кольца. Занятая область — [tail, head): транзакции
/// от первого незафиксированного до конца записанного.
fn free_ring(j: &Journal) -> u64 {
    let r = ring(j);
    if j.head == j.tail {
        r
    } else {
        let used = (r + j.head - j.tail) % r; // r вперёд: при завороте head<tail
        r - used
    }
}

impl Journal {
    /// Пустой журнал после mkfs.
    pub fn empty(j_off: u64, j_len: u64, generation: u32) -> Journal {
        Journal {
            j_off,
            j_len,
            head: j_off + 1,
            tail: j_off + 1,
            txn_next: 1,
            generation,
            state: JOURNAL_EMPTY,
            poisoned: false,
            ring_lbas: BTreeSet::new(),
        }
    }

    /// Занято блоков кольца.
    pub fn used_ring(&self) -> u64 {
        ring(self) - free_ring(self)
    }

    /// Whether `lba` has an image in the live ring (see `ring_lbas`).
    pub fn holds_image(&self, lba: u64) -> bool {
        self.ring_lbas.contains(&lba)
    }

    /// Нужен ли checkpoint перед партией из `need` блоков.
    pub fn needs_checkpoint(&self, need: u64) -> bool {
        free_ring(self) < need
            || free_ring(self) < ring(self) / JOURNAL_LOWMARK_FRAC
    }

    // ---- Монтирование: воспроизведение (§8.3) ------------------------------

    /// Прочитать HLJ1 и воспроизвести журнал: применить образы по местам,
    /// сбросить кольцо (head=tail), записать HLJ1 `EMPTY` (FUA).
    /// Возвращает журнал с tail/head на позиции после последней
    /// воспроизведённой транзакции.
    pub fn replay<D: BlockDevice>(dev: &mut D, sb: &Superblock) -> HlfsResult<Journal> {
        let mut buf = [0u8; BLK];
        dev.read_block(sb.journal_off, &mut buf)?;
        let jsb = match JournalSb::parse(&buf) {
            Ok(jsb) => jsb,
            Err(HlfsError::Corrupt(_)) => return Self::replay_without_jsb(dev, sb),
            Err(e) => return Err(e),
        };
        let mut j = Journal {
            j_off: sb.journal_off,
            j_len: sb.journal_len,
            head: jsb.head,
            tail: jsb.tail,
            txn_next: jsb.txn_next,
            generation: jsb.generation,
            state: jsb.state,
            poisoned: false,
            ring_lbas: BTreeSet::new(),
        };
        // Легаси-нули (M0): кольцо начинается с j_off+1. Скан всё равно
        // нужен: HLJ1 не обновляется на каждый коммит (только на checkpoint),
        // поэтому нулевые head/tail при наличии зафиксированных транзакций
        // — нормальная картина; якорь номеров отсекает устаревший цикл.
        if j.head == 0 && j.tail == 0 {
            j.head = j.j_off + 1;
            j.tail = j.j_off + 1;
        }
        if j.txn_next == 0 {
            j.txn_next = 1;
        }
        // Геометрия кольца валидна.
        let in_ring = |l: u64| l >= j.j_off + 1 && l < j.j_off + j.j_len;
        if !in_ring(j.head) || !in_ring(j.tail) {
            return Err(HlfsError::Corrupt(alloc::format!(
                "HLJ1: head/tail вне кольца ({}, {})",
                j.head, j.tail
            )));
        }
        // Скан от tail до первого невалидного. Якорь номеров (отсечка
        // устаревшего цикла) — только здесь: у checkpoint'а txn_next в
        // памяти уже указывает ПАСТ транзакций кольца.
        let (pos, applied, last_txn) = walk(dev, &j, None, sb.vol_blocks, Some(j.txn_next))?;
        if applied > 0 {
            j.txn_next = last_txn + 1;
            j.head = pos;
            j.tail = pos;
            j.state = JOURNAL_EMPTY;
            dev.flush()?;
            write_jsb(dev, &j, JOURNAL_EMPTY)?;
        } else if j.state != JOURNAL_EMPTY || j.head != j.tail {
            // Ничего не воспроизведено: кольцо отброшено до хвоста.
            j.head = pos;
            j.tail = pos;
            j.state = JOURNAL_EMPTY;
            write_jsb(dev, &j, JOURNAL_EMPTY)?;
        }
        Ok(j)
    }

    /// Mount over a damaged HLJ1 (a torn write of the one copy — it is
    /// written at every checkpoint, so a power cut there must not brick
    /// the volume). Without the tail the ring's live range is unknown,
    /// but only the NEWEST committed transaction can matter: every
    /// commit flushes before its commit block, which makes the previous
    /// transaction's home writes durable. Older images are already home,
    /// and re-applying them could overwrite blocks reused since (the
    /// revoke problem), so only the newest is applied.
    fn replay_without_jsb<D: BlockDevice>(dev: &mut D, sb: &Superblock) -> HlfsResult<Journal> {
        let mut j = Journal::empty(sb.journal_off, sb.journal_len, sb.generation);
        let mut newest: Option<(u64, u64, u64)> = None; // (txn, pos, next)
        let mut pos = j.j_off + 1;
        while pos < j.j_off + j.j_len {
            if let Some((txn, next)) = read_txn(dev, &j, pos, sb.vol_blocks)? {
                if newest.is_none_or(|(t, _, _)| txn > t) {
                    newest = Some((txn, pos, next));
                }
            }
            pos += 1;
        }
        if let Some((txn, at, next)) = newest {
            apply_txn(dev, &j, at)?;
            dev.flush()?;
            j.head = next;
            j.tail = next;
            j.txn_next = txn + 1;
        }
        write_jsb(dev, &j, JOURNAL_EMPTY)?;
        Ok(j)
    }

    // ---- Фиксация транзакций (§4.9) ------------------------------------------

    /// Групповой коммит: пачка транзакций (списки образов с целями).
    /// Порядок: образы → FLUSH → коммит-блоки → FLUSH. `sb` — суперблок
    /// тома (для принудительного checkpoint при нехватке кольца).
    pub fn commit_batch<D: BlockDevice>(
        dev: &mut D,
        j: &mut Journal,
        sb: &mut Superblock,
        rot: &mut u8,
        txns: &[Vec<(u64, [u8; BLK])>],
    ) -> HlfsResult<()> {
        if j.poisoned {
            return Err(HlfsError::Io("журнал отравлен: том read-only".into()));
        }
        if txns.is_empty() {
            return Ok(());
        }
        for t in txns {
            if t.is_empty() || t.len() > JDESC_MAX_IMAGES {
                return Err(HlfsError::Inval(alloc::format!(
                    "транзакция из {} образов (лимит {JDESC_MAX_IMAGES})",
                    t.len()
                )));
            }
            for &(target, _) in t {
                validate_target(target, sb.vol_blocks, j.j_off, j.j_len)?;
            }
        }
        let need: u64 = txns.iter().map(|t| t.len() as u64 + 2).sum();
        if j.needs_checkpoint(need) && j.used_ring() > 0 {
            Self::checkpoint(dev, j, sb, rot)?;
        }
        if need > free_ring(j) {
            return Err(HlfsError::Inval(alloc::format!(
                "журнал {} блоков мал для пачки {need}",
                ring(j)
            )));
        }

        // Recorded before the ring is touched: a failed commit leaves a
        // superset, which costs at most an early checkpoint.
        for t in txns {
            j.ring_lbas.extend(t.iter().map(|&(target, _)| target));
        }
        let start_head = j.head;
        let mut pos = j.head;
        let first_txn = j.txn_next;

        // 1–2. Дескрипторы и образы (без FUA).
        let mut desc_buf = [0u8; BLK];
        let mut img_buf = [0u8; BLK];
        let mut commit_positions: Vec<(u64, u64)> = Vec::new(); // (позиция коммита, номер)
        for (ti, txn) in txns.iter().enumerate() {
            let desc_pos = pos;
            let commit_pos = ring_advance(j, desc_pos, txn.len() as u64 + 1);
            let desc = TxnDesc {
                txn: first_txn + ti as u64,
                targets: txn.iter().map(|&(t, _)| t).collect(),
            };
            desc.pack_into(&mut desc_buf);
            write_with_retry(dev, desc_pos, &desc_buf)?;
            let mut cur = desc_pos;
            for &(_, data) in txn {
                cur = ring_next(j, cur);
                img_buf.copy_from_slice(&data);
                write_with_retry(dev, cur, &img_buf)?;
            }
            cur = ring_next(j, cur);
            debug_assert_eq!(cur, commit_pos);
            commit_positions.push((commit_pos, desc.txn));
            pos = ring_next(j, commit_pos);
        }
        // 3. Барьер: образы и данные на носителе (I2).
        flush_with_retry(dev, j)?;

        // 4. Коммит-блоки (visibility = durability коммита; FLUSH после).
        let mut committed = 0u64;
        let mut commit_buf = [0u8; BLK];
        for (i, &(cpos, txn_no)) in commit_positions.iter().enumerate() {
            let images = &txns[i];
            let mut crc = 0u32;
            for &(_, data) in images {
                crc = crc32c_chain(crc, &data);
            }
            let com = TxnCommit {
                txn: txn_no,
                count: images.len() as u32,
                images_crc: crc,
            };
            com.pack_into(&mut commit_buf);
            if write_with_retry(dev, cpos, &commit_buf).is_err() {
                // Зафиксированы только предыдущие; хвост перезапишется.
                j.head = if committed == 0 {
                    start_head
                } else {
                    let done = txns[..committed as usize]
                        .iter()
                        .map(|t| t.len() as u64 + 2)
                        .sum();
                    ring_advance(j, start_head, done)
                };
                j.txn_next = first_txn + committed;
                if j.head != j.tail {
                    j.state = JOURNAL_ACTIVE;
                }
                return Err(HlfsError::Io("запись коммит-блока".into()));
            }
            committed += 1;
        }
        flush_with_retry(dev, j)?;

        j.head = pos;
        j.txn_next = first_txn + committed;
        j.state = JOURNAL_ACTIVE;

        // 5. Ленивый checkpoint при низком заполнении.
        if j.needs_checkpoint(0) && j.used_ring() > 0 {
            Self::checkpoint(dev, j, sb, rot)?;
        }
        Ok(())
    }

    /// Одна транзакция.
    pub fn commit<D: BlockDevice>(
        dev: &mut D,
        j: &mut Journal,
        sb: &mut Superblock,
        rot: &mut u8,
        images: &[(u64, [u8; BLK])],
    ) -> HlfsResult<()> {
        let one = alloc::vec![images.to_vec()];
        Self::commit_batch(dev, j, sb, rot, &one)
    }

    // ---- Checkpoint (§4.9 шаг 5) ----------------------------------------------

    /// Ленивый checkpoint: образы [tail, head) по местам, FLUSH, поворот
    /// копии суперблока A→C→B с новым поколением, HLJ1 `EMPTY`. Состояние
    /// (CLEAN/DIRTY) — вызывающего: вытеснение кольца посреди работы —
    /// не барьер, зеркало индекса за ним ещё не догнало том.
    pub fn checkpoint<D: BlockDevice>(
        dev: &mut D,
        j: &mut Journal,
        sb: &mut Superblock,
        rot: &mut u8,
    ) -> HlfsResult<()> {
        if j.poisoned {
            return Err(HlfsError::Io("журнал отравлен: том read-only".into()));
        }
        if j.head == j.tail && j.state == JOURNAL_EMPTY {
            return Ok(());
        }
        let (pos, applied, last_txn) = walk(dev, j, Some(j.head), sb.vol_blocks, None)?;
        let _ = (applied, last_txn);
        if pos != j.head {
            // The ring on the media is not what this journal committed
            // (a write the device dropped or tore): the committed state
            // cannot be retired honestly — read-only, never a guess
            // (§8.6). Was a debug assertion that more frequent
            // checkpoints (the revoke fix) made reachable.
            j.poisoned = true;
            return Err(HlfsError::Corrupt(alloc::format!(
                "checkpoint: ring stops at {pos}, committed head is {}",
                j.head
            )));
        }
        dev.flush()?;

        // Поворот копии суперблока (§4.2): поколение + 1.
        sb.generation = sb.generation.wrapping_add(1);
        let copies = Superblock::copies(sb.vol_blocks);
        let target = match rot {
            0 => copies.0,
            1 => copies.1,
            _ => copies.2,
        };
        *rot = (*rot + 1) % 3;
        let mut sbuf = [0u8; BLK];
        sb.pack_into(&mut sbuf);
        write_with_retry(dev, target, &sbuf)?;

        j.tail = j.head;
        j.state = JOURNAL_EMPTY;
        j.generation = sb.generation;
        write_jsb(dev, j, JOURNAL_EMPTY)?;
        j.ring_lbas.clear();
        Ok(())
    }
}

/// Запись с тремя повторами (§8.6); при исчерпании — журнал отравлен.
fn write_with_retry<D: BlockDevice>(dev: &mut D, lba: u64, buf: &[u8; BLK]) -> HlfsResult<()> {
    let mut last: Option<HlfsError> = None;
    for _ in 0..3 {
        match dev.write_block(lba, buf, false) {
            Ok(()) => return Ok(()),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| HlfsError::Io("запись блока".into())))
}

fn flush_with_retry<D: BlockDevice>(dev: &mut D, j: &Journal) -> HlfsResult<()> {
    let mut last: Option<HlfsError> = None;
    for _ in 0..3 {
        match dev.flush() {
            Ok(()) => return Ok(()),
            Err(e) => last = Some(e),
        }
    }
    // FLUSH не прошёл: носитель не подтверждает барьер — read-only.
    let _ = j;
    Err(last.unwrap_or_else(|| HlfsError::Io("FLUSH".into())))
}

/// Записать HLJ1 (FUA — сам является барьером).
fn write_jsb<D: BlockDevice>(dev: &mut D, j: &Journal, state: u32) -> HlfsResult<()> {
    let jsb = JournalSb {
        generation: j.generation,
        state,
        head: j.head,
        tail: j.tail,
        txn_next: j.txn_next,
    };
    let mut buf = [0u8; BLK];
    jsb.pack_into(&mut buf);
    dev.write_block(j.j_off, &buf, true)?;
    Ok(())
}

/// The complete transaction whose descriptor sits at `pos`: its number
/// and the ring position after its commit block. `None` — no valid
/// transaction starts there (images, targets and the commit's CRC are
/// all checked); a device refusal to read is `Err`.
fn read_txn<D: BlockDevice>(dev: &mut D, j: &Journal, pos: u64, vol_blocks: u64) -> HlfsResult<Option<(u64, u64)>> {
    let mut buf = [0u8; BLK];
    dev.read_block(pos, &mut buf).map_err(|e| corrupt_stop(e, pos))?;
    let Ok(desc) = TxnDesc::parse(&buf) else { return Ok(None) };
    let mut cur = pos;
    let mut crc = 0u32;
    for &target in &desc.targets {
        cur = ring_next(j, cur);
        if dev.read_block(cur, &mut buf).is_err() || validate_target(target, vol_blocks, j.j_off, j.j_len).is_err() {
            return Ok(None);
        }
        crc = crc32c_chain(crc, &buf);
    }
    cur = ring_next(j, cur);
    if dev.read_block(cur, &mut buf).is_err() {
        return Ok(None);
    }
    match TxnCommit::parse(&buf) {
        Ok(com) if com.txn == desc.txn && com.count as usize == desc.targets.len() && com.images_crc == crc => {
            Ok(Some((desc.txn, ring_next(j, cur))))
        }
        _ => Ok(None),
    }
}

/// Writes the images of the (validated) transaction at `pos` home.
fn apply_txn<D: BlockDevice>(dev: &mut D, j: &Journal, pos: u64) -> HlfsResult<()> {
    let mut buf = [0u8; BLK];
    dev.read_block(pos, &mut buf)?;
    let desc = TxnDesc::parse(&buf)?;
    let mut cur = pos;
    for &target in &desc.targets {
        cur = ring_next(j, cur);
        dev.read_block(cur, &mut buf)?;
        dev.write_block(target, &buf, false)?;
    }
    Ok(())
}

/// Обход кольца от tail: валидные транзакции применяются (образы по
/// местам). Останавливается на первом невалидном блоке/разрыве номеров
/// или по достижении `limit`. `anchor` — отсечка устаревшего цикла
/// (`Some(min_txn)`): только replay, где txn_next из HLJ1 отстаёт от
/// кольца; checkpoint идёт со свежим txn_next и передаёт `None`.
/// Возвращает (позиция после последней применённой, число применённых,
/// номер последней).
fn walk<D: BlockDevice>(
    dev: &mut D,
    j: &Journal,
    limit: Option<u64>,
    vol_blocks: u64,
    anchor: Option<u64>,
) -> HlfsResult<(u64, u64, u64)> {
    let mut pos = j.tail;
    let mut expected: Option<u64> = None;
    let mut applied = 0u64;
    let mut last_txn = 0u64;
    let mut buf = [0u8; BLK];
    let mut img = [0u8; BLK];
    let max_steps = ring(j); // защита от бесконечного обхода
    let mut steps = 0u64;

    while Some(pos) != limit && steps < max_steps {
        steps += 1;
        dev.read_block(pos, &mut buf)
            .map_err(|e| corrupt_stop(e, pos))?;
        let desc = match TxnDesc::parse(&buf) {
            Ok(d) => d,
            Err(_) => {
                // Невалидный блок в конце кольца — переход на начало
                // (кольцо обёрнуто; дальше цепочка номеров не даст
                // принять устаревшую транзакцию).
                if pos + 1 == j.j_off + j.j_len {
                    pos = j.j_off + 1;
                    continue;
                }
                break;
            }
        };
        if let Some(exp) = expected {
            if desc.txn != exp {
                break;
            }
        }
        // Якорь первой транзакции (только replay): номер ≥ txn_next из
        // HLJ1 — номера монотонны и не повторяются, устаревший цикл
        // кольца отсекается.
        if let Some(min_txn) = anchor {
            if desc.txn < min_txn.max(1) {
                break;
            }
        }
        // Образы.
        let mut cur = pos;
        let mut crc = 0u32;
        let mut ok = true;
        for &target in &desc.targets {
            cur = ring_next(j, cur);
            if dev.read_block(cur, &mut img).is_err() {
                ok = false;
                break;
            }
            crc = crc32c_chain(crc, &img);
            if validate_target(target, vol_blocks, j.j_off, j.j_len).is_err() {
                ok = false;
                break;
            }
        }
        if !ok {
            break;
        }
        // Коммит-блок.
        cur = ring_next(j, cur);
        if dev.read_block(cur, &mut buf).is_err() {
            break;
        }
        let com = match TxnCommit::parse(&buf) {
            Ok(c) => c,
            Err(_) => break,
        };
        if com.txn != desc.txn || com.count as usize != desc.targets.len() || com.images_crc != crc {
            break;
        }
        // Применение образов (идемпотентно, §4.9).
        cur = pos;
        for &target in &desc.targets {
            cur = ring_next(j, cur);
            dev.read_block(cur, &mut img)?;
            dev.write_block(target, &img, false)?;
        }
        pos = ring_next(j, ring_next(j, cur));
        expected = Some(desc.txn + 1);
        applied += 1;
        last_txn = desc.txn;
    }
    Ok((pos, applied, last_txn))
}

fn corrupt_stop(e: HlfsError, pos: u64) -> HlfsError {
    HlfsError::Corrupt(alloc::format!("journal walk @{pos}: {e}"))
}

/// Диагностика журнала для утилит.
pub struct JournalInfo {
    pub generation: u32,
    pub state: u32,
    pub head: u64,
    pub tail: u64,
    pub txn_next: u64,
    pub used_blocks: u64,
    pub free_blocks: u64,
}

impl Journal {
    pub fn info(&self) -> JournalInfo {
        JournalInfo {
            generation: self.generation,
            state: self.state,
            head: self.head,
            tail: self.tail,
            txn_next: self.txn_next,
            used_blocks: self.used_ring(),
            free_blocks: free_ring(self),
        }
    }
}

/// Контрольная сумма отдельного блока (утилиты/тесты).
pub fn block_crc(buf: &[u8; BLK]) -> u32 {
    crc32c(buf)
}
