//! Журнал 0.4 — только чтение (§4.9). Том, записанный до журнала-лога,
//! доигрывается так же, как лог: образы ложатся в кеш, устройство не
//! меняется. Переводит том на лог первая запись
//! ([`crate::volume::Volume::upgrade`]).

use crate::block::BlockDevice;
use crate::consts::*;
use crate::crc32c::crc32c_chain;
use crate::err::{HlfsError, HlfsResult};
use crate::format::journal::{TxnCommit, TxnDesc};
use crate::format::superblock::journal_sb::JournalSb;
use crate::format::superblock::Superblock;
use crate::log::{target_ok, Block, Replayed};
use alloc::boxed::Box;
use alloc::vec::Vec;

struct Txn {
    number: u64,
    next: u64,
    images: Vec<(u64, Block)>,
}

/// Доиграть кольцо 0.4. Суперблок журналировался тоже: `sb` становится
/// тем, что записала последняя транзакция.
pub(crate) fn replay<D: BlockDevice>(dev: &mut D, sb: &mut Superblock) -> HlfsResult<Replayed> {
    let mut buf = [0u8; BLK];
    let ring = sb.journal_off + 1..sb.journal_off + sb.journal_len;
    dev.read_block(sb.journal_off, &mut buf)?;
    let mut txns = Vec::new();
    match JournalSb::parse(&buf) {
        Ok(j) => {
            let mut pos = if j.tail == 0 { ring.start } else { j.tail };
            if !ring.contains(&pos) {
                return Err(HlfsError::Corrupt(alloc::format!("HLJ1: tail {pos}")));
            }
            let mut want = None;
            for _ in ring.clone() {
                let Some(txn) = read_txn(dev, sb, pos)? else { break };
                // Номера монотонны: меньше записанного — прошлый круг.
                if txn.number < j.txn_next.max(1) || want.is_some_and(|w| txn.number != w) {
                    break;
                }
                want = Some(txn.number + 1);
                pos = txn.next;
                txns.push(txn);
            }
        }
        // Единственная копия порвана. Нужна только последняя транзакция:
        // каждый коммит начинался с FLUSH, после которого образы всех
        // прежних лежат на местах.
        Err(HlfsError::Corrupt(_)) => {
            let mut newest: Option<Txn> = None;
            for pos in ring {
                if let Some(txn) = read_txn(dev, sb, pos)? {
                    if newest.as_ref().is_none_or(|n| txn.number > n.number) {
                        newest = Some(txn);
                    }
                }
            }
            txns.extend(newest);
        }
        Err(e) => return Err(e),
    }
    let mut out = Replayed::empty(sb);
    out.log.legacy = true;
    for (lba, image) in txns.into_iter().flat_map(|t| t.images) {
        if lba != 0 {
            target_ok(sb, lba, 1)?;
            out.log.cache.insert(lba, image);
            continue;
        }
        let new = Superblock::parse(&image)?;
        if new.generation >= sb.generation {
            *sb = new;
        }
    }
    Ok(out)
}

/// Целая транзакция с дескриптором в `pos`.
fn read_txn<D: BlockDevice>(dev: &mut D, sb: &Superblock, pos: u64) -> HlfsResult<Option<Txn>> {
    let after = |lba: u64| if lba + 1 < sb.journal_off + sb.journal_len { lba + 1 } else { sb.journal_off + 1 };
    let mut buf = [0u8; BLK];
    dev.read_block(pos, &mut buf)?;
    let Ok(desc) = TxnDesc::parse(&buf) else { return Ok(None) };
    let mut at = pos;
    let mut crc = 0;
    let mut images = Vec::with_capacity(desc.targets.len());
    for &target in &desc.targets {
        at = after(at);
        dev.read_block(at, &mut buf)?;
        crc = crc32c_chain(crc, &buf);
        images.push((target, Box::new(buf)));
    }
    at = after(at);
    dev.read_block(at, &mut buf)?;
    Ok(TxnCommit::parse(&buf)
        .ok()
        .filter(|c| c.txn == desc.txn && c.count as usize == images.len() && c.images_crc == crc)
        .map(|_| Txn { number: desc.txn, next: after(at), images }))
}
