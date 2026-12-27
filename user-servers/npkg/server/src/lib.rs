//! `srv-pkg` — IPC server core managing `/apps` under a single authority.
//!
//! Follows the exact same transport-free seam discipline as Nomad OS `servers/keys/src/core.rs`:
//! - Badge rights: `PKG_BADGE_ADMIN` for mutating ops, `PKG_BADGE_LAUNCH | PKG_BADGE_ADMIN`
//!   for `PREPARE_RUN`, any door for queries & `WATCH`.
//! - Zero-trust archive transfer: clients convey `(fs_cap, file_handle)` and the server
//!   reads the `.npk` through `ServerIo::read_client_file` without widening its own FS authority.
//! - Multi-package transactions (`TXN_BEGIN` -> `TXN_ADD_HANDLE` / `TXN_REMOVE` -> `TXN_COMMIT`).
//! - `WATCH` event delivery on install/remove/rollback/GC/revocation (`on_keys_event`).

#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use pkgabi::*;
use npkg_format::hex_encode;
use npkg_store::{PkgFs, StoreEngine, StoreError, TxnAction, TxnOptions};
use npkg_trust::{TrustError, TrustOracle};

pub const MAX_WATCHERS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    Yes,
    Full,
    Dead,
}

/// Server I/O seam (implemented by Nomad OS IPC loop on target, `MockServerIo` in tests).
#[allow(clippy::result_unit_err)]
pub trait ServerIo {
    fn read_frame(&mut self, cap: u64, out: &mut [u8]) -> Result<usize, ()>;
    fn write_frame(&mut self, cap: u64, data: &[u8]) -> Result<(), ()>;
    fn read_client_file(&mut self, fs_cap: u64, handle: u64) -> Result<Vec<u8>, ()>;
    fn drop_cap(&mut self, cap: u64);
    fn send_word(&mut self, cap: u64, word: u64) -> Sent;
    fn now_ns(&self) -> Option<u64>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub data: [u64; 4],
}

impl Answer {
    const fn ok(tag: u64, r0: u64, r1: u64) -> Self {
        Self { data: [tag, PKG_OK, r0, r1] }
    }
    const fn err(tag: u64, status: u64) -> Self {
        Self { data: [tag, status, 0, 0] }
    }
}

struct ActiveTxn {
    id: u64,
    owner_badge: u64,
    flags: u64,
    actions: Vec<TxnAction>,
}

struct Watcher {
    badge: u64,
    cap: u64,
    custom_word: u64,
}

pub struct PkgServer<F: PkgFs, T: TrustOracle, IO: ServerIo> {
    pub engine: StoreEngine<F, T>,
    pub io: IO,
    next_txn_id: u64,
    active_txn: Option<ActiveTxn>,
    watchers: Vec<Watcher>,
    events: Vec<u64>,
}

impl<F: PkgFs, T: TrustOracle, IO: ServerIo> PkgServer<F, T, IO> {
    pub fn new(engine: StoreEngine<F, T>, io: IO) -> Self {
        Self {
            engine,
            io,
            next_txn_id: 1,
            active_txn: None,
            watchers: Vec::new(),
            events: Vec::new(),
        }
    }

    /// Dispatches one IPC request `[op, tag, a, b]` with `caps[0..4]`.
    pub fn serve(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Answer {
        let [op, tag, a, b] = data;
        let mut keep = VOID_CAP;
        let answer = if !known_opcode(op) {
            Answer::err(tag, PKG_E_BAD_OPCODE)
        } else {
            match op {
                PKG_OP_LIST => self.op_list(tag, a != 0, caps[0]),
                PKG_OP_INFO => self.op_info(tag, caps[0]),
                PKG_OP_FILES => self.op_files(tag, caps[0]),
                PKG_OP_OWNER => self.op_owner(tag, caps[0]),
                PKG_OP_PROVIDES => self.op_provides(tag, caps[0]),
                PKG_OP_REQUIRES => self.op_requires(tag, caps[0]),
                PKG_OP_WHATREQUIRES => self.op_whatrequires(tag, caps[0]),
                PKG_OP_RECEIPT => self.op_receipt(tag, caps[0]),
                PKG_OP_VERIFY => self.op_verify(tag, caps[0]),
                PKG_OP_AUDIT => self.op_audit(tag, caps[0]),
                PKG_OP_GENERATIONS => self.op_generations(tag, caps[0]),
                PKG_OP_INSPECT_HANDLE => self.op_inspect_handle(tag, a, caps[0], caps[1]),
                PKG_OP_WATCH => {
                    let ans = self.op_watch(badge, tag, a, caps[0]);
                    if ans.data[1] == PKG_OK {
                        keep = caps[0];
                    }
                    ans
                }
                PKG_OP_PREPARE_RUN => {
                    if !can_launch(badge) {
                        Answer::err(tag, PKG_E_DENIED)
                    } else {
                        self.op_prepare_run(tag, caps[0])
                    }
                }
                PKG_OP_TXN_BEGIN => self.require_admin(badge, tag, |s| s.op_txn_begin(badge, tag, a)),
                PKG_OP_TXN_ADD_HANDLE => {
                    self.require_admin(badge, tag, |s| s.op_txn_add_handle(badge, tag, a, b, caps[0]))
                }
                PKG_OP_TXN_REMOVE => {
                    self.require_admin(badge, tag, |s| s.op_txn_remove(badge, tag, a, caps[0]))
                }
                PKG_OP_TXN_COMMIT => {
                    self.require_admin(badge, tag, |s| s.op_txn_commit(badge, tag, a, caps[0]))
                }
                PKG_OP_TXN_ABORT => {
                    self.require_admin(badge, tag, |s| s.op_txn_abort(badge, tag, a))
                }
                PKG_OP_ROLLBACK => self.require_admin(badge, tag, |s| s.op_rollback(tag, a)),
                PKG_OP_GC => self.require_admin(badge, tag, |s| s.op_gc(tag, a as usize)),
                _ => Answer::err(tag, PKG_E_BAD_OPCODE),
            }
        };

        for cap in caps {
            if cap != VOID_CAP && cap != keep {
                self.io.drop_cap(cap);
            }
        }
        self.flush_events();
        answer
    }

    /// Invoked when `srv-keys` emits a revocation / devmode watch event.
    /// Re-audits installed receipts and broadcasts `PKG_EVENT_REVOKED` to watchers.
    pub fn on_keys_event(&mut self) -> usize {
        let now = self.io.now_ns();
        let Ok(report) = self.engine.audit(now) else {
            return 0;
        };
        let revoked_count = report
            .entries
            .iter()
            .filter(|e| matches!(e.state, npkg_store::AuditState::Revoked))
            .count();
        if revoked_count > 0 {
            self.events
                .push(event_word(PKG_EVENT_REVOKED, revoked_count as u64));
            self.flush_events();
        }
        revoked_count
    }

    /// A client's last session is gone: its transaction and its subscription end
    /// with it (a dead client must not leave the server answering `E_TXN_BUSY`).
    pub fn disconnected(&mut self, badge: u64) {
        if self.active_txn.as_ref().is_some_and(|t| t.owner_badge == badge) {
            self.active_txn = None;
        }
        while let Some(at) = self.watchers.iter().position(|w| w.badge == badge) {
            let w = self.watchers.remove(at);
            self.io.drop_cap(w.cap);
        }
    }

    fn require_admin(
        &mut self,
        badge: u64,
        tag: u64,
        f: impl FnOnce(&mut Self) -> Answer,
    ) -> Answer {
        if badge & PKG_BADGE_ADMIN == 0 {
            return Answer::err(tag, PKG_E_DENIED);
        }
        f(self)
    }

    fn flush_events(&mut self) {
        let queued = core::mem::take(&mut self.events);
        for ev in queued {
            let mut alive = Vec::with_capacity(self.watchers.len());
            for w in self.watchers.drain(..) {
                let word = if w.custom_word != 0 { w.custom_word } else { ev };
                match self.io.send_word(w.cap, word) {
                    Sent::Yes | Sent::Full => alive.push(w),
                    Sent::Dead => self.io.drop_cap(w.cap),
                }
            }
            self.watchers = alive;
        }
    }

    fn read_query_str(&mut self, cap: u64) -> Result<String, u64> {
        if cap == VOID_CAP {
            return Err(PKG_E_BAD_FRAME);
        }
        let mut buf = [0u8; PKG_FRAME_SIZE];
        let n = self.io.read_frame(cap, &mut buf).map_err(|_| PKG_E_BAD_FRAME)?;
        let payload = decode_query_frame(&buf[..n]).ok_or(PKG_E_BAD_FRAME)?;
        core::str::from_utf8(payload)
            .map(String::from)
            .map_err(|_| PKG_E_BAD_FRAME)
    }

    fn write_reply_bytes(&mut self, cap: u64, bytes: &[u8]) -> Result<usize, u64> {
        if cap == VOID_CAP {
            return Err(PKG_E_BAD_FRAME);
        }
        let take = bytes.len().min(PKG_FRAME_MAX_PAYLOAD);
        let mut buf = [0u8; PKG_FRAME_SIZE];
        let total = encode_query_frame(&bytes[..take], &mut buf).ok_or(PKG_E_BAD_FRAME)?;
        self.io
            .write_frame(cap, &buf[..total])
            .map_err(|_| PKG_E_BAD_FRAME)?;
        Ok(take)
    }

    fn op_list(&mut self, tag: u64, store: bool, cap: u64) -> Answer {
        let mut lines = String::new();
        let count = if store {
            let list = self.engine.list_store();
            for r in &list {
                lines.push_str(&format!("{}\t{}\t{}\t{}\n", r.store_id, r.kind.as_str(), r.name, r.version));
            }
            list.len()
        } else {
            let list = self.engine.list_apps();
            for a in &list {
                lines.push_str(&format!("{}\t{}\t{}\tgen={}\n", a.app_name, a.version, a.store_id, a.generation));
            }
            list.len()
        };
        match self.write_reply_bytes(cap, lines.as_bytes()) {
            Ok(n) => Answer::ok(tag, n as u64, count as u64),
            Err(e) => Answer::err(tag, e),
        }
    }

    fn op_info(&mut self, tag: u64, cap: u64) -> Answer {
        let q = match self.read_query_str(cap) {
            Ok(s) => s,
            Err(e) => return Answer::err(tag, e),
        };
        let Some(rec) = self.engine.info(&q) else {
            return Answer::ok(tag, 0, 0);
        };
        let text = format!(
            "store_id={}\nname={}\nversion={}\nkind={}\ndigest={}\n",
            rec.store_id,
            rec.name,
            rec.version,
            rec.kind.as_str(),
            hex_encode(&rec.package_digest)
        );
        match self.write_reply_bytes(cap, text.as_bytes()) {
            Ok(n) => Answer::ok(tag, n as u64, 1),
            Err(e) => Answer::err(tag, e),
        }
    }

    fn op_files(&mut self, tag: u64, cap: u64) -> Answer {
        let q = match self.read_query_str(cap) {
            Ok(s) => s,
            Err(e) => return Answer::err(tag, e),
        };
        let files = match self.engine.query_files(&q) {
            Ok(f) => f,
            Err(e) => return Answer::err(tag, map_store_error(&e)),
        };
        let mut out = String::new();
        for f in &files {
            out.push_str(&format!(
                "{}\t{}\t{}\n",
                f.rel_path,
                hex_encode(&f.sha256[..8]),
                f.forks.join(",")
            ));
        }
        match self.write_reply_bytes(cap, out.as_bytes()) {
            Ok(n) => Answer::ok(tag, n as u64, files.len() as u64),
            Err(e) => Answer::err(tag, e),
        }
    }

    fn op_owner(&mut self, tag: u64, cap: u64) -> Answer {
        let path = match self.read_query_str(cap) {
            Ok(s) => s,
            Err(e) => return Answer::err(tag, e),
        };
        match self.engine.query_owner(&path) {
            Ok(Some(info)) => {
                let text = format!("{}\t{}\t{}\t{}", info.store_id, info.kind.as_str(), info.name, info.version);
                match self.write_reply_bytes(cap, text.as_bytes()) {
                    Ok(n) => Answer::ok(tag, n as u64, 1),
                    Err(e) => Answer::err(tag, e),
                }
            }
            Ok(None) => Answer::ok(tag, 0, 0),
            Err(e) => Answer::err(tag, map_store_error(&e)),
        }
    }

    fn op_provides(&mut self, tag: u64, cap: u64) -> Answer {
        let q = match self.read_query_str(cap) {
            Ok(s) => s,
            Err(e) => return Answer::err(tag, e),
        };
        let hits = self.engine.query_provides(&q);
        let mut out = String::new();
        for h in &hits {
            out.push_str(&format!("{}\t{}\t{}\tactive={}\n", h.store_id, h.name, h.capability, h.active));
        }
        match self.write_reply_bytes(cap, out.as_bytes()) {
            Ok(n) => Answer::ok(tag, n as u64, hits.len() as u64),
            Err(e) => Answer::err(tag, e),
        }
    }

    fn op_requires(&mut self, tag: u64, cap: u64) -> Answer {
        let q = match self.read_query_str(cap) {
            Ok(s) => s,
            Err(e) => return Answer::err(tag, e),
        };
        let reqs = match self.engine.query_requires(&q) {
            Ok(r) => r,
            Err(e) => return Answer::err(tag, map_store_error(&e)),
        };
        let mut out = String::new();
        for r in &reqs {
            out.push_str(&format!("{}\t{}\n", r.soname_or_dep, r.resolved_store_id));
        }
        match self.write_reply_bytes(cap, out.as_bytes()) {
            Ok(n) => Answer::ok(tag, n as u64, reqs.len() as u64),
            Err(e) => Answer::err(tag, e),
        }
    }

    fn op_whatrequires(&mut self, tag: u64, cap: u64) -> Answer {
        let q = match self.read_query_str(cap) {
            Ok(s) => s,
            Err(e) => return Answer::err(tag, e),
        };
        let apps = self.engine.query_whatrequires(&q);
        let out = apps.join("\n");
        match self.write_reply_bytes(cap, out.as_bytes()) {
            Ok(n) => Answer::ok(tag, n as u64, apps.len() as u64),
            Err(e) => Answer::err(tag, e),
        }
    }

    fn op_receipt(&mut self, tag: u64, cap: u64) -> Answer {
        let q = match self.read_query_str(cap) {
            Ok(s) => s,
            Err(e) => return Answer::err(tag, e),
        };
        let r = match self.engine.receipt(&q) {
            Ok(r) => r,
            Err(e) => return Answer::err(tag, map_store_error(&e)),
        };
        let text = format!(
            "store_id={}\nverdict={}\nvia_dev={}\nepoch={}\ninstalled_by={}\nsigner={}\nchain_len={}\n",
            r.store_id,
            r.verdict.as_str(),
            r.via_dev,
            r.verified_epoch,
            r.installed_by,
            hex_encode(&r.signer_key_id),
            r.cert_chain_ids.len()
        );
        match self.write_reply_bytes(cap, text.as_bytes()) {
            Ok(_) => Answer::ok(tag, text.len().min(PKG_FRAME_MAX_PAYLOAD) as u64, r.verified_epoch),
            Err(e) => Answer::err(tag, e),
        }
    }

    fn op_verify(&mut self, tag: u64, cap: u64) -> Answer {
        let filter = self.read_query_str(cap).ok().filter(|s| !s.is_empty());
        match self.engine.verify(filter.as_deref()) {
            Ok(rep) => {
                if cap != VOID_CAP {
                    let body = rep.failures.join("\n");
                    let _ = self.write_reply_bytes(cap, body.as_bytes());
                }
                Answer::ok(tag, rep.checked_files as u64, rep.failures.len() as u64)
            }
            Err(e) => Answer::err(tag, map_store_error(&e)),
        }
    }

    fn op_audit(&mut self, tag: u64, cap: u64) -> Answer {
        let now = self.io.now_ns();
        match self.engine.audit(now) {
            Ok(rep) => {
                let mut body = String::new();
                let mut critical = 0u64;
                for e in &rep.entries {
                    if matches!(
                        e.state,
                        npkg_store::AuditState::Revoked
                            | npkg_store::AuditState::Tampered
                            | npkg_store::AuditState::Expired
                    ) {
                        critical += 1;
                    }
                    body.push_str(&format!("{}\t{}\t{}\n", e.state.as_str(), e.store_id, e.detail));
                }
                if cap != VOID_CAP {
                    let _ = self.write_reply_bytes(cap, body.as_bytes());
                }
                Answer::ok(tag, rep.live_epoch, critical)
            }
            Err(e) => Answer::err(tag, map_store_error(&e)),
        }
    }

    fn op_generations(&mut self, tag: u64, cap: u64) -> Answer {
        match self.engine.generations() {
            Ok(gens) => {
                let mut body = String::new();
                for g in &gens {
                    body.push_str(&format!("gen-{}\tapps={}\t{}\n", g.generation, g.active_apps.len(), g.note));
                }
                match self.write_reply_bytes(cap, body.as_bytes()) {
                    Ok(n) => Answer::ok(tag, n as u64, self.engine.state().current_generation),
                    Err(e) => Answer::err(tag, e),
                }
            }
            Err(e) => Answer::err(tag, map_store_error(&e)),
        }
    }

    fn op_inspect_handle(&mut self, tag: u64, file_handle: u64, fs_cap: u64, out_cap: u64) -> Answer {
        if fs_cap == VOID_CAP {
            return Answer::err(tag, PKG_E_DENIED);
        }
        let Ok(bytes) = self.io.read_client_file(fs_cap, file_handle) else {
            return Answer::err(tag, PKG_E_IO);
        };
        let now = self.io.now_ns();
        match self.engine.inspect(&bytes, now) {
            Ok(rep) => {
                let text = format!(
                    "store_id={}\nname={}\nversion={}\nkind={}\nvia_dev={}\nepoch={}\nmissing_pins={}\n",
                    rep.store_id,
                    rep.name,
                    rep.version,
                    rep.kind.as_str(),
                    rep.via_dev,
                    rep.verified_epoch,
                    rep.missing_pins.len()
                );
                match self.write_reply_bytes(out_cap, text.as_bytes()) {
                    Ok(n) => Answer::ok(tag, n as u64, u64::from(rep.via_dev)),
                    Err(e) => Answer::err(tag, e),
                }
            }
            Err(e) => Answer::err(tag, map_store_error(&e)),
        }
    }

    fn op_watch(&mut self, badge: u64, tag: u64, custom_word: u64, notify: u64) -> Answer {
        if notify == VOID_CAP {
            return Answer::err(tag, PKG_E_BAD_FRAME);
        }
        if let Some(existing) = self.watchers.iter_mut().find(|w| w.badge == badge) {
            let old = existing.cap;
            existing.cap = notify;
            existing.custom_word = custom_word;
            self.io.drop_cap(old);
            return Answer::ok(tag, 0, 0);
        }
        if self.watchers.len() >= MAX_WATCHERS {
            return Answer::err(tag, PKG_E_FULL);
        }
        self.watchers.push(Watcher {
            badge,
            cap: notify,
            custom_word,
        });
        Answer::ok(tag, 0, 0)
    }

    /// The query is `<app>` (its first executable) or `<app>/<exe>`.
    fn op_prepare_run(&mut self, tag: u64, cap: u64) -> Answer {
        let query = match self.read_query_str(cap) {
            Ok(s) => s,
            Err(e) => return Answer::err(tag, e),
        };
        let (app, exe) = match query.split_once('/') {
            Some((app, exe)) => (app, Some(exe)),
            None => (query.as_str(), None),
        };
        let now = self.io.now_ns();
        match self.engine.prepare_launch(app, exe, Vec::new(), Vec::new(), format!("/apps/{app}"), now) {
            Ok(spec) => {
                let text = format!("{}\n{}\n{}", spec.store_id, spec.bin_path, spec.lib_dir);
                match self.write_reply_bytes(cap, text.as_bytes()) {
                    Ok(n) => Answer::ok(tag, n as u64, u64::from(spec.has_pinned_libs)),
                    Err(e) => Answer::err(tag, e),
                }
            }
            Err(e) => Answer::err(tag, map_store_error(&e)),
        }
    }

    fn op_txn_begin(&mut self, badge: u64, tag: u64, flags: u64) -> Answer {
        if self.active_txn.is_some() {
            return Answer::err(tag, PKG_E_TXN_BUSY);
        }
        let id = self.next_txn_id;
        self.next_txn_id = self.next_txn_id.wrapping_add(1);
        self.active_txn = Some(ActiveTxn {
            id,
            owner_badge: badge,
            flags,
            actions: Vec::new(),
        });
        Answer::ok(tag, id, 0)
    }

    fn op_txn_add_handle(
        &mut self,
        badge: u64,
        tag: u64,
        txn_id: u64,
        file_handle: u64,
        fs_cap: u64,
    ) -> Answer {
        let Some(txn) = self.active_txn.as_ref() else {
            return Answer::err(tag, PKG_E_NO_TXN);
        };
        if txn.id != txn_id || txn.owner_badge != badge {
            return Answer::err(tag, PKG_E_DENIED);
        }
        if fs_cap == VOID_CAP {
            return Answer::err(tag, PKG_E_DENIED);
        }
        let Ok(bytes) = self.io.read_client_file(fs_cap, file_handle) else {
            return Answer::err(tag, PKG_E_IO);
        };
        let txn = self.active_txn.as_mut().unwrap();
        txn.actions.push(TxnAction::Install(bytes));
        Answer::ok(tag, txn.actions.len() as u64, 0)
    }

    fn op_txn_remove(&mut self, badge: u64, tag: u64, txn_id: u64, name_cap: u64) -> Answer {
        let name = match self.read_query_str(name_cap) {
            Ok(s) => s,
            Err(e) => return Answer::err(tag, e),
        };
        let Some(txn) = self.active_txn.as_mut() else {
            return Answer::err(tag, PKG_E_NO_TXN);
        };
        if txn.id != txn_id || txn.owner_badge != badge {
            return Answer::err(tag, PKG_E_DENIED);
        }
        txn.actions.push(TxnAction::Remove(name));
        Answer::ok(tag, txn.actions.len() as u64, 0)
    }

    fn op_txn_commit(&mut self, badge: u64, tag: u64, txn_id: u64, out_cap: u64) -> Answer {
        let Some(txn) = self.active_txn.take() else {
            return Answer::err(tag, PKG_E_NO_TXN);
        };
        if txn.id != txn_id || txn.owner_badge != badge {
            self.active_txn = Some(txn);
            return Answer::err(tag, PKG_E_DENIED);
        }
        let opts = TxnOptions {
            dry_run: txn.flags & PKG_TXN_FLAG_TEST != 0,
            install: npkg_store::InstallOptions {
                now_ns: self.io.now_ns(),
                installed_by: format!("badge:{badge:#x}"),
                write_compat_mf: txn.flags & PKG_TXN_FLAG_NO_COMPAT_MF == 0,
                allow_dev_signed: txn.flags & PKG_TXN_FLAG_ALLOW_DEV != 0,
                audit_sign_seed: None,
            },
        };
        match self.engine.execute_txn(&txn.actions, &opts) {
            Ok(rep) => {
                if out_cap != VOID_CAP {
                    let mut text = String::new();
                    for (app, mask) in &rep.planned_capabilities {
                        text.push_str(&format!("{app}\tgrants=0x{mask:x}\n"));
                    }
                    let _ = self.write_reply_bytes(out_cap, text.as_bytes());
                }
                if !rep.dry_run {
                    let generation = rep.generation.unwrap_or(0);
                    if !rep.installed.is_empty() {
                        self.events.push(event_word(PKG_EVENT_INSTALLED, generation));
                    }
                    if !rep.removed.is_empty() {
                        self.events.push(event_word(PKG_EVENT_REMOVED, generation));
                    }
                }
                Answer::ok(tag, rep.generation.unwrap_or(0), rep.installed.len() as u64)
            }
            Err(e) => Answer::err(tag, map_store_error(&e)),
        }
    }

    fn op_txn_abort(&mut self, badge: u64, tag: u64, txn_id: u64) -> Answer {
        let Some(txn) = self.active_txn.as_ref() else {
            return Answer::err(tag, PKG_E_NO_TXN);
        };
        if txn.id != txn_id || txn.owner_badge != badge {
            return Answer::err(tag, PKG_E_DENIED);
        }
        self.active_txn = None;
        Answer::ok(tag, 0, 0)
    }

    fn op_rollback(&mut self, tag: u64, target_gen: u64) -> Answer {
        let now = self.io.now_ns();
        match self.engine.rollback(target_gen, now) {
            Ok(new_gen) => {
                self.events.push(event_word(PKG_EVENT_ROLLED_BACK, new_gen));
                Answer::ok(tag, new_gen, 0)
            }
            Err(e) => Answer::err(tag, map_store_error(&e)),
        }
    }

    fn op_gc(&mut self, tag: u64, keep: usize) -> Answer {
        match self.engine.gc(keep) {
            Ok(rep) => {
                self.events
                    .push(event_word(PKG_EVENT_GC, rep.removed_store_ids.len() as u64));
                Answer::ok(tag, rep.removed_store_ids.len() as u64, rep.kept_store_ids as u64)
            }
            Err(e) => Answer::err(tag, map_store_error(&e)),
        }
    }
}

const fn can_launch(badge: u64) -> bool {
    badge & (PKG_BADGE_ADMIN | PKG_BADGE_LAUNCH) != 0
}

fn map_store_error(err: &StoreError) -> u64 {
    match err {
        StoreError::NotFound(_) | StoreError::GenerationNotFound(_) => PKG_E_NOT_FOUND,
        StoreError::Format(_) => PKG_E_BAD_ARCHIVE,
        StoreError::Trust(TrustError::Revoked) | StoreError::Revoked(_) => PKG_E_REVOKED,
        StoreError::Trust(_) => PKG_E_BAD_SIG,
        StoreError::MissingDependency(_) | StoreError::MissingLibraryPin { .. } | StoreError::UndeclaredNeeded { .. } => {
            PKG_E_MISSING_DEP
        }
        StoreError::ForbiddenPath(_) => PKG_E_FORBIDDEN_PATH,
        StoreError::DevModeRequired => PKG_E_DEV_REQUIRED,
        StoreError::Conflict(_) | StoreError::Needed { .. } | StoreError::Cancelled => PKG_E_CONFLICT,
        StoreError::PinMismatch { .. } | StoreError::CorruptState(_) => PKG_E_BAD_ARCHIVE,
        StoreError::Fs(_) | StoreError::LaunchFailed(_) => PKG_E_IO,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use npkg_format::archive::{ArchiveFile, FileKind, PackageArchive, PackageKind, PackageMeta, PackageSignature};
    use npkg_format::elf::build_test_elf;
    use npkg_format::manifest::{LibPin, Manifest, RIGHT_FS, sign_sidecar};
    use npkg_format::{ALG_ED25519, sha256};
    use npkg_store::MemFs;
    use npkg_trust::{Anchor, Cert, LocalTrustOracle, purpose, pubkey_of_seed};

    const NOW: u64 = 14_000_000_000_000_000_000;
    const DAY: u64 = 86_400 * 1_000_000_000;

    #[derive(Default)]
    struct MockIo {
        frames: BTreeMap<u64, Vec<u8>>,
        client_files: BTreeMap<(u64, u64), Vec<u8>>,
        events: BTreeMap<u64, Vec<u64>>,
    }

    impl ServerIo for MockIo {
        fn read_frame(&mut self, cap: u64, out: &mut [u8]) -> Result<usize, ()> {
            let b = self.frames.get(&cap).ok_or(())?;
            let n = b.len().min(out.len());
            out[..n].copy_from_slice(&b[..n]);
            Ok(n)
        }
        fn write_frame(&mut self, cap: u64, data: &[u8]) -> Result<(), ()> {
            self.frames.insert(cap, data.to_vec());
            Ok(())
        }
        fn read_client_file(&mut self, fs_cap: u64, handle: u64) -> Result<Vec<u8>, ()> {
            self.client_files.get(&(fs_cap, handle)).cloned().ok_or(())
        }
        fn drop_cap(&mut self, _cap: u64) {}
        fn send_word(&mut self, cap: u64, word: u64) -> Sent {
            self.events.entry(cap).or_default().push(word);
            Sent::Yes
        }
        fn now_ns(&self) -> Option<u64> {
            Some(NOW)
        }
    }

    fn put_query(io: &mut MockIo, cap: u64, text: &str) {
        let mut buf = [0u8; PKG_FRAME_SIZE];
        let n = encode_query_frame(text.as_bytes(), &mut buf).unwrap();
        io.frames.insert(cap, buf[..n].to_vec());
    }

    fn read_reply_str(io: &MockIo, cap: u64) -> String {
        let raw = io.frames.get(&cap).unwrap();
        String::from_utf8(decode_query_frame(raw).unwrap().to_vec()).unwrap()
    }

    #[test]
    fn ipc_badge_rights_txn_queries_watch_and_revocation() {
        let root_seed = [1u8; 32];
        let leaf_seed = [2u8; 32];
        let root = Anchor::new(pubkey_of_seed(&root_seed), purpose::APP_SIGN | purpose::CA, 0, 1);
        let mut leaf_cert = Cert::unsigned(
            root.key_id, pubkey_of_seed(&leaf_seed), purpose::APP_SIGN, NOW - DAY, NOW + DAY, 0,
        );
        leaf_cert.sign(&root_seed);
        let cert_id = leaf_cert.subject_id;
        let oracle = LocalTrustOracle::new(alloc::vec![root], false);
        let mut engine = StoreEngine::new(MemFs::new(), oracle);
        engine.init().unwrap();

        let lib_bytes = build_test_elf(Some("libz.so"), &[], b"z-v1");
        let lib_hash = sha256(&lib_bytes);
        let mut lib_pkg = PackageArchive {
            meta: PackageMeta {
                name: String::from("libz"),
                version: String::from("1.0.0"),
                kind: PackageKind::Library,
                description: String::new(),
                deps: Vec::new(),
            },
            files: alloc::vec![ArchiveFile {
                rel_path: String::from("lib/libz.so"),
                kind: FileKind::SharedLib,
                sha256: lib_hash,
                data: lib_bytes,
                manifest_sidecar: None,
                extra_forks: Vec::new(),
            }],
            signature: PackageSignature {
                alg: ALG_ED25519,
                signer_key_id: [0; 32],
                sig: [0; 64],
                certs: Vec::new(),
            },
        };
        lib_pkg.sign(&leaf_seed, alloc::vec![leaf_cert.to_bytes()]).unwrap();

        let exe = build_test_elf(None, &["libz.so"], b"zip");
        let mf = Manifest {
            name: String::from("zip"),
            rights: RIGHT_FS,
            fs_handles: 64,
            posix_root: false,
            libs: alloc::vec![LibPin { name: String::from("libz.so"), pin: lib_hash }],
            plugin_dirs: Vec::new(),
        };
        let sc = sign_sidecar(&exe, &mf.to_xml().unwrap(), &leaf_seed).unwrap();
        let mut app_pkg = PackageArchive {
            meta: PackageMeta {
                name: String::from("zip"),
                version: String::from("1.0.0"),
                kind: PackageKind::App,
                description: String::new(),
                deps: Vec::new(),
            },
            files: alloc::vec![ArchiveFile {
                rel_path: String::from("bin/zip"),
                kind: FileKind::Executable,
                sha256: sha256(&exe),
                data: exe,
                manifest_sidecar: Some(sc),
                extra_forks: Vec::new(),
            }],
            signature: PackageSignature {
                alg: ALG_ED25519,
                signer_key_id: [0; 32],
                sig: [0; 64],
                certs: Vec::new(),
            },
        };
        app_pkg.sign(&leaf_seed, alloc::vec![leaf_cert.to_bytes()]).unwrap();

        let mut io = MockIo::default();
        io.client_files.insert((10, 1), lib_pkg.encode().unwrap());
        io.client_files.insert((10, 2), app_pkg.encode().unwrap());

        let mut srv = PkgServer::new(engine, io);
        let viewer = 42u64;
        let admin = PKG_BADGE_ADMIN | 1;
        let launcher = PKG_BADGE_LAUNCH | 2;

        // Subscribe watcher.
        assert_eq!(srv.serve(viewer, [PKG_OP_WATCH, 1, 0, 0], [99, VOID_CAP, VOID_CAP, VOID_CAP]).data[1], PKG_OK);

        // Non-admin refused on mutating ops.
        assert_eq!(srv.serve(viewer, [PKG_OP_TXN_BEGIN, 2, 0, 0], [VOID_CAP; 4]).data[1], PKG_E_DENIED);
        assert_eq!(srv.serve(viewer, [PKG_OP_ROLLBACK, 3, 1, 0], [VOID_CAP; 4]).data[1], PKG_E_DENIED);

        // Admin zero-trust batch transaction (app + lib).
        let txn_id = srv.serve(admin, [PKG_OP_TXN_BEGIN, 4, 0, 0], [VOID_CAP; 4]).data[2];
        assert_eq!(srv.serve(admin, [PKG_OP_TXN_ADD_HANDLE, 5, txn_id, 2], [10, VOID_CAP, VOID_CAP, VOID_CAP]).data[1], PKG_OK);
        assert_eq!(srv.serve(admin, [PKG_OP_TXN_ADD_HANDLE, 6, txn_id, 1], [10, VOID_CAP, VOID_CAP, VOID_CAP]).data[1], PKG_OK);
        let commit = srv.serve(admin, [PKG_OP_TXN_COMMIT, 7, txn_id, 0], [50, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!((commit.data[1], commit.data[2], commit.data[3]), (PKG_OK, 1, 2));
        assert!(srv.io.events.get(&99).unwrap().contains(&event_word(PKG_EVENT_INSTALLED, 1)));

        // RPM queries over IPC.
        put_query(&mut srv.io, 51, "/apps/zip/bin/zip");
        assert_eq!(srv.serve(viewer, [PKG_OP_OWNER, 8, 0, 0], [51, VOID_CAP, VOID_CAP, VOID_CAP]).data[3], 1);
        assert!(read_reply_str(&srv.io, 51).contains("zip"));

        put_query(&mut srv.io, 52, "libz.so");
        assert_eq!(srv.serve(viewer, [PKG_OP_WHATREQUIRES, 9, 0, 0], [52, VOID_CAP, VOID_CAP, VOID_CAP]).data[3], 1);
        assert_eq!(read_reply_str(&srv.io, 52), "zip");

        // A named executable: the right one runs, a wrong one is not replaced
        // by the first.
        put_query(&mut srv.io, 53, "zip/zip");
        assert_eq!(srv.serve(launcher, [PKG_OP_PREPARE_RUN, 20, 0, 0], [53, VOID_CAP, VOID_CAP, VOID_CAP]).data[1], PKG_OK);
        assert!(read_reply_str(&srv.io, 53).contains("/apps/zip/bin/zip"));
        put_query(&mut srv.io, 53, "zip/other");
        assert_eq!(srv.serve(launcher, [PKG_OP_PREPARE_RUN, 21, 0, 0], [53, VOID_CAP, VOID_CAP, VOID_CAP]).data[1], PKG_E_NOT_FOUND);

        // A client that dies mid-transaction frees it; a stranger's exit does not.
        let other = PKG_BADGE_ADMIN | 7;
        assert_eq!(srv.serve(other, [PKG_OP_TXN_BEGIN, 22, 0, 0], [VOID_CAP; 4]).data[1], PKG_OK);
        assert_eq!(srv.serve(admin, [PKG_OP_TXN_BEGIN, 23, 0, 0], [VOID_CAP; 4]).data[1], PKG_E_TXN_BUSY);
        srv.disconnected(admin);
        assert_eq!(srv.serve(admin, [PKG_OP_TXN_BEGIN, 24, 0, 0], [VOID_CAP; 4]).data[1], PKG_E_TXN_BUSY);
        srv.disconnected(other);
        let again = srv.serve(admin, [PKG_OP_TXN_BEGIN, 25, 0, 0], [VOID_CAP; 4]);
        assert_eq!(again.data[1], PKG_OK);
        assert_eq!(srv.serve(admin, [PKG_OP_TXN_ABORT, 26, again.data[2], 0], [VOID_CAP; 4]).data[1], PKG_OK);

        // Launch allowed before revocation, denied after revocation.
        put_query(&mut srv.io, 53, "zip");
        assert_eq!(srv.serve(launcher, [PKG_OP_PREPARE_RUN, 10, 0, 0], [53, VOID_CAP, VOID_CAP, VOID_CAP]).data[1], PKG_OK);
        assert!(read_reply_str(&srv.io, 53).contains("/apps/zip/lib"));

        srv.engine.trust.revoke(cert_id);
        assert_eq!(srv.on_keys_event(), 2);
        assert!(srv.io.events.get(&99).unwrap().contains(&event_word(PKG_EVENT_REVOKED, 2)));

        put_query(&mut srv.io, 53, "zip");
        assert_eq!(srv.serve(launcher, [PKG_OP_PREPARE_RUN, 11, 0, 0], [53, VOID_CAP, VOID_CAP, VOID_CAP]).data[1], PKG_E_REVOKED);
    }
}
