//! The client of `srv-pkg` (`include/proto/pkg.nidl`): what the `npkg` command uses, and
//! any store may.
//!
//! The protocol half only, behind [`PkgWire`] (see `fs_client`).


use pkgabi::*;

/// One round trip: `[op, a, b]` → `[status, r0, r1]`; `None` when no reply came.
pub trait PkgWire {
    fn call(&mut self, op: u64, a: u64, b: u64, with_page: bool) -> Option<[u64; 3]>;
    /// The same, giving away the capability `cap` in place of the page.
    fn give(&mut self, op: u64, cap: u64) -> Option<[u64; 3]>;
    fn page(&self) -> &[u8];
    fn page_mut(&mut self) -> &mut [u8];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PkgError {
    /// PKG_E_*.
    Status(u64),
    /// No answer: whether the request was heard is not known.
    Lost,
    /// An answer that is none.
    Broken,
}

impl std::fmt::Display for PkgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::Lost => "no answer from srv-pkg",
            Self::Broken => "srv-pkg answered nonsense",
            Self::Status(status) => match *status {
                PKG_E_DENIED => "only an administrator may do this",
                PKG_E_NOT_FOUND => "not found",
                PKG_E_BAD_ARCHIVE => "damaged",
                PKG_E_BAD_SIG => "the signature is not trusted",
                PKG_E_REVOKED => "the key of its author was revoked",
                PKG_E_MISSING_DEP => "something it needs is not installed",
                PKG_E_TXN_BUSY => "another change is being prepared",
                PKG_E_FULL => "too much at once",
                PKG_E_IO => "a file could not be read or written",
                PKG_E_CONFLICT => "it does not go with what is here already",
                PKG_E_DEV_REQUIRED => "signed for developers only",
                PKG_E_NEEDED => "other packages need it",
                PKG_E_BUSY => "programs are being replaced at this moment",
                PKG_E_CANCELLED => "cancelled",
                PKG_E_NO_STORE => "the disk with the packages is not there yet",
                PKG_E_BAD_STORE => "the database of the packages is damaged",
                other => return write!(f, "srv-pkg: status {other}"),
            },
        };
        f.write_str(text)
    }
}

pub struct PkgClient<W: PkgWire> {
    wire: W,
}

/// What to start and with which libraries (PREPARE_RUN).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch {
    pub store_id: String,
    pub bin_path: String,
    /// Empty for a program without libraries of its own.
    pub lib_dir: String,
}

impl<W: PkgWire> PkgClient<W> {
    pub fn new(wire: W) -> Self {
        Self { wire }
    }

    fn call(&mut self, op: u64, a: u64, b: u64, with_page: bool) -> Result<(u64, u64), PkgError> {
        done(self.wire.call(op, a, b, with_page))
    }

    fn put(&mut self, text: &str) -> Result<(), PkgError> {
        let fits = encode_query_frame(text.as_bytes(), self.wire.page_mut());
        fits.map(|_| ()).ok_or(PkgError::Status(PKG_E_BAD_FRAME))
    }

    /// A whole text, page after page, and from the start if it changed on the way.
    fn text(&mut self, op: u64, a: u64, query: &str) -> Result<String, PkgError> {
        let (mut text, mut at) = (Vec::new(), 0);
        loop {
            self.put(query)?;
            match self.call(op, a, at, true) {
                Ok((bytes, mark)) => {
                    let page = decode_query_frame(self.wire.page()).ok_or(PkgError::Broken)?;
                    let whole = (mark & 0xFFFF_FFFF) as usize;
                    text.extend_from_slice(page);
                    if text.len() >= whole {
                        return String::from_utf8(text).map_err(|_| PkgError::Broken);
                    }
                    if bytes == 0 {
                        return Err(PkgError::Broken);
                    }
                    at = mark >> 32 << 32 | text.len() as u64;
                }
                Err(PkgError::Status(PKG_E_STALE)) => {
                    text.clear();
                    at = 0;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// `PKG_OP_INFO`, `FILES`, `OWNER`, `PROVIDES`, `REQUIRES`, `WHATREQUIRES`,
    /// `RECEIPT` or `GENERATIONS` (without a query): the lines of its answer.
    pub fn ask(&mut self, op: u64, query: &str) -> Result<String, PkgError> {
        self.text(op, 0, query)
    }

    /// What is in use, or all that lies in the store.
    pub fn list(&mut self, store: bool) -> Result<String, PkgError> {
        self.text(PKG_OP_LIST, u64::from(store), "")
    }

    pub fn prepare_run(&mut self, query: &str) -> Result<Launch, PkgError> {
        let text = self.text(PKG_OP_PREPARE_RUN, 0, query)?;
        let mut lines = text.split('\n').map(String::from);
        match (lines.next(), lines.next(), lines.next()) {
            (Some(store_id), Some(bin_path), Some(lib_dir)) => Ok(Launch { store_id, bin_path, lib_dir }),
            _ => Err(PkgError::Broken),
        }
    }

    /// Gives the server the sender `cap` of this program's FS session. It is
    /// gone from here afterwards: a session opened with it before goes on, and
    /// no other can be opened.
    pub fn attach_fs(&mut self, cap: u64) -> Result<(), PkgError> {
        done(self.wire.give(PKG_OP_ATTACH_FS, cap)).map(|_| ())
    }

    /// Events come as words through the sender `cap` from now on (`event_word`).
    pub fn watch(&mut self, cap: u64) -> Result<(), PkgError> {
        done(self.wire.give(PKG_OP_WATCH, cap)).map(|_| ())
    }

    /// Commits one transaction of archives (open file handles) and removals.
    pub fn change(&mut self, flags: u64, install: &[u64], remove: &[&str]) -> Result<u64, PkgError> {
        let (txn, _) = self.call(PKG_OP_TXN_BEGIN, flags, 0, false)?;
        let job = (|| {
            for handle in install {
                self.call(PKG_OP_TXN_ADD, txn, *handle, false)?;
            }
            for name in remove {
                self.put(name)?;
                self.call(PKG_OP_TXN_REMOVE, txn, 0, true)?;
            }
            self.call(PKG_OP_TXN_COMMIT, txn, 0, false)
        })();
        if job.is_err() {
            let _ = self.call(PKG_OP_TXN_ABORT, txn, 0, false);
        }
        job.map(|(job, _)| job)
    }

    /// The lines of SOURCES.
    pub fn sources(&mut self) -> Result<String, PkgError> {
        self.text(PKG_OP_SOURCES, 0, "")
    }

    /// The index of the repository with this key.
    pub fn index(&mut self, key: &str) -> Result<String, PkgError> {
        self.text(PKG_OP_INDEX, 0, key)
    }

    /// Hands over an index found at `url`, an open file, of the repository `key`.
    pub fn set_source(&mut self, handle: u64, url: &str, key: &str) -> Result<u64, PkgError> {
        self.put(&format!("{url}\n{key}"))?;
        self.call(PKG_OP_SOURCE_SET, handle, 0, true).map(|(job, _)| job)
    }

    pub fn remove_source(&mut self, key: &str) -> Result<u64, PkgError> {
        self.put(key)?;
        self.call(PKG_OP_SOURCE_REMOVE, 0, 0, true).map(|(job, _)| job)
    }

    pub fn rollback(&mut self, generation: u64) -> Result<u64, PkgError> {
        self.call(PKG_OP_ROLLBACK, generation, 0, false).map(|(job, _)| job)
    }

    pub fn gc(&mut self, keep_generations: u64) -> Result<u64, PkgError> {
        self.call(PKG_OP_GC, keep_generations, 0, false).map(|(job, _)| job)
    }

    pub fn verify(&mut self, name: Option<&str>) -> Result<u64, PkgError> {
        self.put(name.unwrap_or(""))?;
        self.call(PKG_OP_VERIFY, 0, 0, name.is_some()).map(|(job, _)| job)
    }

    pub fn audit(&mut self) -> Result<u64, PkgError> {
        self.call(PKG_OP_AUDIT, 0, 0, false).map(|(job, _)| job)
    }

    pub fn inspect(&mut self, handle: u64) -> Result<u64, PkgError> {
        self.call(PKG_OP_INSPECT, handle, 0, false).map(|(job, _)| job)
    }

    pub fn job(&mut self, job: u64) -> Result<JobInfo, PkgError> {
        self.call(PKG_OP_JOB_STATUS, job, 0, true)?;
        JobInfo::decode(self.wire.page()).ok_or(PkgError::Broken)
    }

    /// Returns when the job's `seq` is no longer `seen`, or when it is over.
    pub fn wait(&mut self, job: u64, seen: u64) -> Result<JobInfo, PkgError> {
        self.call(PKG_OP_JOB_WAIT, job, seen, false)?;
        self.job(job)
    }

    /// The lines of a job that is over; of one that failed, the reason.
    pub fn job_text(&mut self, job: u64) -> Result<String, PkgError> {
        self.text(PKG_OP_JOB_TEXT, job, "")
    }

    pub fn cancel(&mut self, job: u64) -> Result<(), PkgError> {
        self.call(PKG_OP_JOB_CANCEL, job, 0, false).map(|_| ())
    }

    pub fn jobs(&mut self) -> Result<Vec<JobInfo>, PkgError> {
        let mut out: Vec<JobInfo> = Vec::new();
        loop {
            let after = out.last().map_or(0, |job| job.id);
            let (count, _) = self.call(PKG_OP_JOB_LIST, after, 0, true)?;
            for record in self.wire.page().as_chunks::<{ JobInfo::LEN }>().0.iter().take(count as usize) {
                out.push(JobInfo::decode(record).ok_or(PkgError::Broken)?);
            }
            if (count as usize) < PKG_JOBS_PER_PAGE {
                return Ok(out);
            }
        }
    }
}

fn done(reply: Option<[u64; 3]>) -> Result<(u64, u64), PkgError> {
    match reply {
        Some([PKG_OK, r0, r1]) => Ok((r0, r1)),
        Some([status, ..]) => Err(PkgError::Status(status)),
        None => Err(PkgError::Lost),
    }
}
