//! Прежние форматы — только чтение. Переводит том первая запись
//! ([`crate::volume::Volume::upgrade`]).
//!
//! Журнал 0.4 (§4.9): том, записанный до журнала-лога, доигрывается так же,
//! как лог: образы ложатся в кеш, устройство не меняется.
//!
//! Экстенты до 0.6 (§4.3) меряются кластерами. Разбор головы переводит их в
//! страницы; остаются лишь те, где короткий кластер оказался в середине
//! файла: их оставлял рост файла в коде до 14.12.2026.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::crc32c::crc32c_chain;
use crate::err::{HlfsError, HlfsResult};
use crate::format::cluster::{page_crc_of, Group};
use crate::format::extent::{pages_of, Extent, Place, GROUP_PAGES_MAX};
use crate::format::head::Head;
use crate::format::journal::{TxnCommit, TxnDesc};
use crate::format::superblock::journal_sb::JournalSb;
use crate::format::superblock::Superblock;
use crate::format::{get_u32, get_u64, put_u32, put_u64};
use crate::log::{target_ok, Block, Replayed};
use crate::volume::Volume;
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

// ---- Экстенты в кластерах ----------------------------------------------------

/// Прогон кластеров: все полные, кроме последнего.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OldExtent {
    lba: u64,
    count: u32,
    /// Байт в последнем кластере; 0 — полный.
    last_len: u32,
    flags: u32,
}

impl OldExtent {
    pub fn parse(buf: &[u8], cap: u32) -> HlfsResult<OldExtent> {
        let e = OldExtent { lba: get_u64(buf, 0), count: get_u32(buf, 8), last_len: get_u32(buf, 12), flags: get_u32(buf, 16) };
        let shape = match e.flags {
            EXT_HOLE => e.lba == 0,
            EXT_GROUPED => e.lba != 0 && pages_of(e.bytes(cap)) <= GROUP_PAGES_MAX as u64,
            _ => false,
        };
        if !shape || get_u32(buf, 20) != 0 || e.count == 0 || e.last_len > cap || e.bytes(cap) > MAX_FILE_BYTES {
            return Err(HlfsError::Corrupt(alloc::format!("extent 0.5: {e:?}")));
        }
        Ok(e)
    }

    pub fn pack(&self, buf: &mut [u8]) {
        put_u64(buf, 0, self.lba);
        put_u32(buf, 8, self.count);
        put_u32(buf, 12, self.last_len);
        put_u32(buf, 16, self.flags);
        put_u32(buf, 20, 0);
    }

    fn bytes(&self, cap: u32) -> u64 {
        let short = if self.last_len == 0 { 0 } else { cap - self.last_len };
        u64::from(self.count) * u64::from(cap) - u64::from(short)
    }

    /// Те же блоки — экстентами в страницах.
    pub fn in_pages(&self, cap: u32) -> impl Iterator<Item = Extent> {
        let pages = pages_of(self.bytes(cap));
        let (hole, group) = match self.flags {
            EXT_HOLE => (pages, None),
            _ => (0, Some(Extent { pages: pages as u32, born: 1, place: Place::Group { lba: self.lba, at: self.lba.saturating_add(1), first: 0, total: pages as u16 } })),
        };
        Extent::holes(hole, 1).chain(group)
    }
}

/// Экстенты головы 0.5: в страницах, а если короткий кластер в середине
/// файла сдвинул остальное — какими были.
pub(crate) fn in_pages(old: Vec<OldExtent>, cap: u32) -> (Vec<Extent>, Vec<OldExtent>) {
    let body = &old[..old.len().saturating_sub(1)];
    if body.iter().any(|e| e.last_len as usize % BLK != 0) {
        return (Vec::new(), old);
    }
    (old.iter().flat_map(|e| e.in_pages(cap)).collect(), Vec::new())
}

impl<D: BlockDevice> Volume<D> {
    /// Чтение файла со сдвинутыми экстентами: по байтам, как читал 0.5.
    pub(crate) fn read_crooked(&mut self, head: &Head, off: u64, out: &mut [u8]) -> HlfsResult<()> {
        let broken = |what: &str| HlfsError::Corrupt(alloc::format!("obj {}: {what}", head.oid));
        let cap = u64::from(head.cap);
        let mut buf = [0u8; BLK];
        let (mut start, mut pos, mut left) = (0, off, out);
        for e in &head.crooked {
            let end = start + e.bytes(head.cap);
            let group = match e.flags {
                EXT_GROUPED if pos < end && !left.is_empty() => {
                    self.dev.read_block(e.lba, &mut buf)?;
                    Some(Group::parse(&buf, e.lba, head.oid)?)
                }
                _ => None,
            };
            while pos < end && !left.is_empty() {
                let Some(group) = &group else {
                    let (zeros, rest) = left.split_at_mut(left.len().min((end - pos) as usize));
                    zeros.fill(0);
                    pos += zeros.len() as u64;
                    left = rest;
                    continue;
                };
                let (cluster, at) = (((pos - start) / cap) as usize, (pos - start) % cap);
                let entry = group.entries.get(cluster).ok_or_else(|| broken("cluster missing"))?;
                let len = (end - start - cluster as u64 * cap).min(cap);
                if entry.logical_off != pos - at || u64::from(entry.len) != len {
                    return Err(broken("group entry of another place"));
                }
                let page = group.pages_before(cluster) + at / BLK as u64;
                let skip = at as usize % BLK;
                let have = (len - at + skip as u64).min(BLK as u64) as usize;
                self.dev.read_block(group.payload_lba + page, &mut buf)?;
                if page_crc_of(&buf, have) != group.page_crc(page)? {
                    return Err(broken(&alloc::format!("page @{}: CRC mismatch", group.payload_lba + page)));
                }
                let (part, rest) = left.split_at_mut(left.len().min(have - skip));
                part.copy_from_slice(&buf[skip..skip + part.len()]);
                pos += part.len() as u64;
                left = rest;
            }
            start = end;
        }
        if start != head.size || !left.is_empty() {
            return Err(broken(&alloc::format!("extents cover {start} bytes, size says {}", head.size)));
        }
        Ok(())
    }
}
