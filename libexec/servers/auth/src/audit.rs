//! The account log (include/proto/users.nidl, `LogRecord`): who logged on, who
//! was refused, who changed which account. The newest
//! [`USERS_LOG_RECORDS`] records, in memory and in a file beside the
//! store.
//!
//! The file is a ring of 64-byte slots: a record lives in slot
//! `seq % LOG_RECORDS` and ends in a CRC-32, so each append is one
//! write and a torn one costs one record. Records made before the root
//! volume is there wait in memory and get their numbers after the ones
//! of the file.

extern crate alloc;

use alloc::collections::VecDeque;

use authabi::users::{LogRecord, USERS_LOG_RECORDS};

use crate::userdb::{crc32, StoreIo};

const PROVISIONAL: u64 = 1 << 63;
const RETRY_SECONDS: u64 = 5;
const RECORD: usize = LogRecord::LEN;
/// The record's checksum, in the bytes the wire form leaves zero.
const CRC_AT: usize = RECORD - 4;

#[derive(Default)]
pub struct Audit {
    /// Oldest first, including the pending tail.
    records: VecDeque<LogRecord>,
    /// How many at the back are not in the file yet.
    unsaved: usize,
    loaded: bool,
    retry_at: u64,
    pushed: u64,
    loaded_last_seq: u64,
}

fn encode(record: &LogRecord) -> [u8; RECORD] {
    let mut out = [0u8; RECORD];
    let _ = record.encode_into(&mut out);
    let crc = crc32(&out[..CRC_AT]);
    out[CRC_AT..].copy_from_slice(&crc.to_le_bytes());
    out
}

fn decode(slot: &[u8]) -> Option<LogRecord> {
    let sealed = slot.len() == RECORD && crc32(&slot[..CRC_AT]).to_le_bytes() == slot[CRC_AT..];
    LogRecord::decode(slot).filter(|r| sealed && (1..PROVISIONAL).contains(&r.seq))
}

impl Audit {
    pub fn push(&mut self, mut record: LogRecord) {
        self.pushed += 1;
        record.seq = if self.loaded { self.loaded_last_seq + self.pushed } else { PROVISIONAL + self.pushed };
        self.records.push_back(record);
        self.unsaved += 1;
        self.trim();
    }

    fn trim(&mut self) {
        while self.records.len() > USERS_LOG_RECORDS {
            self.records.pop_front();
        }
        self.unsaved = self.unsaved.min(self.records.len());
    }

    /// Writes what is not in the file yet; what fails stays for the
    /// next call.
    pub fn save<I: StoreIo>(&mut self, io: &mut I, now: u64) {
        if now < self.retry_at || (self.unsaved == 0 && self.loaded) {
            return;
        }
        if !self.loaded {
            let Ok(bytes) = io.load_log() else {
                self.retry_at = now.saturating_add(RETRY_SECONDS);
                return;
            };
            let mut old: alloc::vec::Vec<LogRecord> = bytes.chunks(RECORD).filter_map(decode).collect();
            old.sort_unstable_by_key(|r| r.seq);
            self.loaded_last_seq = old.last().map_or(0, |r| r.seq);
            for r in &mut self.records {
                r.seq = self.loaded_last_seq + (r.seq - PROVISIONAL);
            }
            for r in old.into_iter().rev() {
                self.records.push_front(r);
            }
            self.loaded = true;
            self.trim();
        }
        while self.unsaved > 0 {
            let at = self.records.len() - self.unsaved;
            let seq = self.records[at].seq;
            let offset = seq % USERS_LOG_RECORDS as u64 * RECORD as u64;
            if io.write_log(offset, &encode(&self.records[at])).is_err() {
                self.retry_at = now.saturating_add(RETRY_SECONDS);
                return;
            }
            self.unsaved -= 1;
        }
    }

    /// The records older than `before` (0: all) that `wanted`
    /// takes, newest first.
    pub fn read<'a>(&'a self, before: u64, wanted: impl Fn(&LogRecord) -> bool + 'a) -> impl Iterator<Item = &'a LogRecord> {
        let before = if self.loaded && before >= PROVISIONAL {
            self.loaded_last_seq.saturating_add(before - PROVISIONAL)
        } else { before };
        self.records
            .iter()
            .rev()
            .filter(move |r| (before == 0 || r.seq < before) && wanted(r))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec::Vec;

    #[derive(Default)]
    struct File {
        bytes: Vec<u8>,
        ready: bool,
    }
    impl StoreIo for File {
        fn load(&mut self) -> Result<Option<Vec<u8>>, ()> {
            Err(())
        }
        fn write_at(&mut self, _: u64, _: &[u8]) -> Result<(), ()> {
            Err(())
        }
        fn sync(&mut self) -> Result<(), ()> {
            Err(())
        }
        fn load_log(&mut self) -> Result<Vec<u8>, ()> {
            if self.ready { Ok(self.bytes.clone()) } else { Err(()) }
        }
        fn write_log(&mut self, offset: u64, bytes: &[u8]) -> Result<(), ()> {
            if !self.ready { return Err(()); }
            let end = offset as usize + bytes.len();
            if self.bytes.len() < end {
                self.bytes.resize(end, 0);
            }
            self.bytes[offset as usize..end].copy_from_slice(bytes);
            Ok(())
        }
    }

    fn record(uid: u32) -> LogRecord {
        LogRecord { uid, ..LogRecord::ZERO }
    }
    fn uids(a: &Audit, before: u64) -> Vec<(u64, u32)> {
        a.read(before, |_| true).map(|r| (r.seq, r.uid)).collect()
    }

    #[test]
    fn records_wait_for_the_volume_and_follow_the_files_own() {
        let mut file = File { ready: true, ..File::default() };
        let mut a = Audit::default();
        a.push(record(1));
        a.push(record(2));
        a.save(&mut file, 0);
        // The next boot: one record before the volume is there.
        file.ready = false;
        let mut b = Audit::default();
        b.push(record(3));
        b.save(&mut file, 0);
        assert_eq!(uids(&b, 0), [(PROVISIONAL + 1, 3)]);
        file.ready = true;
        b.save(&mut file, 1);
        assert_eq!(uids(&b, 0), [(PROVISIONAL + 1, 3)]);
        b.save(&mut file, RETRY_SECONDS);
        assert_eq!(uids(&b, PROVISIONAL + 1), [(2, 2), (1, 1)]);
        assert_eq!(uids(&b, 0), [(3, 3), (2, 2), (1, 1)]);
        assert_eq!(uids(&b, 2), [(1, 1)]);
        assert_eq!(b.read(0, |r| r.uid == 2).count(), 1);
    }

    #[test]
    fn a_full_pending_ring_preserves_its_cursors_across_a_write_retry() {
        let mut file = File { ready: true, ..File::default() };
        let mut a = Audit::default();
        a.save(&mut file, 0);
        file.ready = false;
        a.push(record(1));
        a.save(&mut file, 1);
        for uid in 2..=(USERS_LOG_RECORDS as u32 + 2) {
            a.push(record(uid));
        }
        let before = uids(&a, 0);
        assert_eq!(before.len(), USERS_LOG_RECORDS);
        assert_eq!(before.last(), Some(&(3, 3)));
        file.ready = true;
        a.save(&mut file, 2);
        assert!(file.bytes.is_empty());
        a.save(&mut file, 1 + RETRY_SECONDS);
        assert_eq!(uids(&a, 0), before);
        let mut restored = Audit::default();
        restored.save(&mut file, 0);
        assert_eq!(uids(&restored, 0), before);
    }

    #[test]
    fn the_ring_keeps_the_newest_and_drops_a_torn_record() {
        let mut file = File { ready: true, ..File::default() };
        let mut a = Audit::default();
        let n = USERS_LOG_RECORDS as u32 + 5;
        for uid in 1..=n {
            a.push(record(uid));
            a.save(&mut file, 0);
        }
        assert_eq!(file.bytes.len(), USERS_LOG_RECORDS * RECORD);
        let torn = (n as usize % USERS_LOG_RECORDS) * RECORD;
        file.bytes[torn + 20] ^= 1;
        let mut b = Audit::default();
        b.save(&mut file, 0);
        let got = uids(&b, 0);
        assert_eq!(got.len(), USERS_LOG_RECORDS - 1);
        assert_eq!((got[0], got.last().copied()), ((n as u64 - 1, n - 1), Some((6, 6))));
    }
}
