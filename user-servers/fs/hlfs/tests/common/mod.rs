//! The power-cut stand (§10.1): a device that records every request, and
//! the media a cut at any of them could leave.
//!
//! The model of the device is the one §8.1 promises to survive: what a
//! barrier covered is on the media; of the writes after it any subset is,
//! in any order, and a block may have only some of its 512-byte sectors.

#![allow(dead_code)]

use hlfs::block::BlockDevice;
use hlfs::consts::BLK;
use hlfs::err::{HlfsError, HlfsResult};
use std::collections::BTreeMap;
use std::rc::Rc;

pub type Block = Rc<[u8; BLK]>;

/// The media: written blocks over zeros. Cloning shares the blocks.
#[derive(Clone, Default)]
pub struct Media {
    pub blocks: BTreeMap<u64, Block>,
    pub len: u64,
}

impl Media {
    pub fn get(&self, lba: u64) -> [u8; BLK] {
        self.blocks.get(&lba).map_or([0; BLK], |b| **b)
    }
}

#[derive(Clone)]
pub enum Event {
    Write(u64, Block),
    /// A FUA write: on the media once answered, and it covers nothing else.
    Forced(u64, Block),
    /// Everything before it is on the media.
    Barrier,
}

/// Passes requests to the media and remembers them.
pub struct Recorder {
    pub media: Media,
    pub events: Vec<Event>,
    /// Requests that change the media are refused once this many are done.
    pub refuse_after: Option<usize>,
    /// Every write is refused twice before it is taken (§8.6: three tries).
    pub flaky: bool,
    refusals: u32,
}

impl Recorder {
    pub fn new(media: Media) -> Self {
        Self { media, events: Vec::new(), refuse_after: None, flaky: false, refusals: 0 }
    }

    pub fn blank(blocks: u64) -> Self {
        Self::new(Media { blocks: BTreeMap::new(), len: blocks })
    }

    fn tired(&mut self) -> HlfsResult<()> {
        self.refusals += 1;
        if self.flaky && self.refusals % 3 != 0 {
            return Err(HlfsError::Io("try again".into()));
        }
        Ok(())
    }

    fn admit(&self) -> HlfsResult<()> {
        match self.refuse_after {
            Some(n) if self.events.len() >= n => Err(HlfsError::Io("the device refuses".into())),
            _ => Ok(()),
        }
    }
}

impl BlockDevice for Recorder {
    fn nblocks(&self) -> u64 {
        self.media.len
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
        self.check_lba(lba)?;
        *buf = self.media.get(lba);
        Ok(())
    }

    fn write_block(&mut self, lba: u64, data: &[u8; BLK], fua: bool) -> HlfsResult<()> {
        self.check_lba(lba)?;
        self.admit()?;
        self.tired()?;
        let block: Block = Rc::new(*data);
        self.media.blocks.insert(lba, block.clone());
        self.events.push(if fua { Event::Forced(lba, block) } else { Event::Write(lba, block) });
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, data: &[u8]) -> HlfsResult<()> {
        self.tired()?;
        for (i, block) in data.chunks_exact(BLK).enumerate() {
            self.check_lba(lba + i as u64)?;
            self.admit()?;
            let block: Block = Rc::new(block.try_into().unwrap());
            self.media.blocks.insert(lba + i as u64, block.clone());
            self.events.push(Event::Write(lba + i as u64, block));
        }
        Ok(())
    }

    fn flush(&mut self) -> HlfsResult<()> {
        self.admit()?;
        self.events.push(Event::Barrier);
        Ok(())
    }
}

pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n.max(1)
    }

    pub fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
}

/// One media a power cut after `cut` events of `events` could leave.
pub fn cut(base: &Media, events: &[Event], cut: usize, rng: &mut Rng) -> Media {
    let done = &events[..cut];
    let barrier = done.iter().rposition(|e| matches!(e, Event::Barrier)).map_or(0, |i| i + 1);
    let mut media = base.clone();
    for e in &done[..barrier] {
        if let Event::Write(lba, b) | Event::Forced(lba, b) = e {
            media.blocks.insert(*lba, b.clone());
        }
    }
    let mut pending: BTreeMap<u64, Vec<Block>> = BTreeMap::new();
    for (i, e) in done.iter().enumerate().skip(barrier) {
        match e {
            Event::Write(lba, b) => pending.entry(*lba).or_default().push(b.clone()),
            // The last request may have been cut before its answer.
            Event::Forced(lba, b) if i + 1 == cut && rng.one_in(2) => pending.entry(*lba).or_default().push(b.clone()),
            Event::Forced(lba, b) => {
                pending.remove(lba);
                media.blocks.insert(*lba, b.clone());
            }
            Event::Barrier => {}
        }
    }
    // All, none, or any mix: the extremes are the likely cuts, and the ones
    // a mix would almost never hit.
    let style = rng.below(4);
    for (lba, versions) in pending {
        let n = versions.len() as u64;
        match style {
            0 => {}
            1 => {
                media.blocks.insert(lba, versions[n as usize - 1].clone());
            }
            _ => {
                let old = media.get(lba);
                let mut block = old;
                let torn = style == 3 && rng.one_in(4);
                let mut pick = rng.below(n + 1);
                for (i, sector) in block.chunks_exact_mut(512).enumerate() {
                    if torn {
                        pick = rng.below(n + 1);
                    }
                    let from = if pick == n { &old } else { &*versions[pick as usize] };
                    sector.copy_from_slice(&from[i * 512..(i + 1) * 512]);
                }
                media.blocks.insert(lba, Rc::new(block));
            }
        }
    }
    media
}
