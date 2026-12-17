//! The stand's Dev registry — BRIEF-6 §3's claim plane (PORT.md §4 №8's
//! "Dev-реестр клейма NIC"): the join-half of DEV_ABI over the drivers
//! the stand's init has already raised.
//!
//! The full SRV.Dev (the ECAM walk, the manifest grammar, the spawn
//! pipeline, the supervision ledger) is the whole machine's own round —
//! its FS chain and manifest loading are not this stand's wiring. What
//! the stand's srv-net demands is the **claim plane**: a registry door
//! under `DEV_BRAND_SERVICE` answering `CLAIM_CLASS(net)` with the
//! running driver's service cap, so the stack finds its NIC by role
//! ("the machine's net interface") instead of by slot. This module is
//! that half, host-tested:
//!
//! * the table — one row per already-raised driver: the device's ECAM
//!   id, the class its service speaks, and the driver's door (the
//!   pre-minted sender the stand's init conveyed under
//!   [`DRIVER_EP_BRAND`]);
//! * [`StandReg::serve`] — the dispatcher: `CLAIM` by slot id,
//!   `CLAIM_CLASS` by role (the join-half: a Running driver's door
//!   conveyed in the reply's cap slot), the word-decided validation
//!   upfront, and the honest refusals — the cold planes
//!   (`ENUM`/`LOAD`/`RELEASE`/`EVENTS`) answer `DEV_E_REFUSED`: this
//!   registry holds no ECAM-walk authority and no FS session, so "the
//!   authority absent" is the exact word, never a guess;
//! * the claim door — one brand: the stand's wiring mints exactly one
//!   claimer (srv-net, the `devs`-branded sender); a claim from any
//!   other brand hears the door's refusal.
//!
//! What the stand's registry does **not** do, honestly: it does not
//! mint the driver's door per claimer (the full Dev's
//! `endpoint_grant` — init grants one sender under [`DRIVER_EP_BRAND`]
//! and devreg transfers it in the first successful claim reply), and it
//! does not spawn, release or supervise — the drivers it tables were
//! raised by init, and their deaths are init's keeper's own round.

use devabi::{
    Reply, Request, DEV_E_BAD_DEVICE, DEV_E_CLASS, DEV_E_REFUSED, DEV_OP_CLAIM,
    DEV_OP_CLAIM_CLASS, DEV_BRAND_SERVICE,
};

/// How many rows the fixed table holds (the stand raises one NIC; the
/// headroom is the wiring's own budget — a second driven device costs
/// a row, not a rewrite).
pub const ROWS_MAX: usize = 4;

/// One table row: an already-raised driver's coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    /// The device's ECAM id — the `CLAIM` key, the tranche door
    /// entry's aux word.
    pub device_id: u64,
    /// The class the driver's service speaks (`DEV_CLASS_*`).
    pub class: u32,
    /// The driver's service door (the pre-minted sender the reply
    /// conveys — the join-half's whole payload).
    pub door: u64,
}

/// The registry: a fixed table, built once at boot (the tranche's
/// `DRIVER_EP_BRAND`-badged doors joined with the config facts' class
/// rows by device id), served forever after.
pub struct StandReg {
    rows: [Row; ROWS_MAX],
    count: usize,
}

impl StandReg {
    /// The empty table (the bin fills it; the tests script it).
    pub const fn new() -> Self {
        Self { rows: [Row { device_id: 0, class: 0, door: 0 }; ROWS_MAX], count: 0 }
    }

    /// Adds one row. Overflow is the wiring's own bug — refused loudly,
    /// never a silent drop.
    pub fn add(&mut self, device_id: u64, class: u32, door: u64) -> bool {
        if self.count == ROWS_MAX || door == 0 {
            return false;
        }
        self.rows[self.count] = Row { device_id, class, door };
        self.count += 1;
        true
    }

    /// Decode a discovered function ID and service class conveyed with its door.
    pub fn add_typed(&mut self, word: u64, door: u64) -> bool {
        let device_id = word & 0xffff;
        let class = (word >> 32) as u32;
        if word & 0xffff_0000 != 0
            || word >> 48 != 0
            || !devabi::dev_class_valid(class as u64)
            || self.find(device_id).is_some()
        {
            return false;
        }
        self.add(device_id, class, door)
    }

    /// The row for `device_id`, if the table holds one.
    pub fn find(&self, device_id: u64) -> Option<Row> {
        self.rows[..self.count].iter().copied().find(|r| r.device_id == device_id)
    }

    /// The first row (table order) whose service speaks `class` — the
    /// role claim's join half.
    pub fn find_class(&self, class: u64) -> Option<Row> {
        self.rows[..self.count].iter().copied().find(|r| r.class as u64 == class)
    }

    /// The DEV_ABI dispatcher (the claim plane's whole body). `badge`
    /// is the arrival's sender badge — the claim door's word: the
    /// stand's wiring mints its one claimer (srv-net) with
    /// [`DEV_BRAND_SERVICE`], and a claim from any other brand hears
    /// the door first (the same rule the full Dev's `claim_brands`
    /// table enforces).
    pub fn serve(&self, req: &Request, badge: u64) -> Reply {
        // The door first — before any table word is read, an
        // unauthorized caller learns the door, never the table's shape.
        if badge != DEV_BRAND_SERVICE {
            return Reply::err(req.tag, DEV_E_REFUSED);
        }
        // The word-decided half upfront (the full Dev's own order).
        if let Err(code) = req.validate() {
            return Reply::err(req.tag, code);
        }
        match req.opcode {
            DEV_OP_CLAIM => match self.find(req.key) {
                Some(row) => Reply::claimed(req.tag, row.door, row.door),
                None => Reply::err(req.tag, DEV_E_BAD_DEVICE),
            },
            DEV_OP_CLAIM_CLASS => match self.find_class(req.key) {
                Some(row) => Reply::claimed(req.tag, row.door, row.door),
                None => Reply::err(req.tag, DEV_E_CLASS),
            },
            // The cold planes: this registry holds no ECAM-walk
            // authority and no FS session — the stand's stand-in for
            // the whole machine's round. The policy refusal's own
            // word ("the authority absent"), never a guess.
            _ => Reply::err(req.tag, DEV_E_REFUSED),
        }
    }
}

impl Default for StandReg {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// The facts rows (the config window's class half)
// ---------------------------------------------------------------------------

/// One facts row: the class half of a table row — the device's ECAM id
/// and the class its raised driver's service speaks (the door half
/// rides the tranche, joined by the id).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassRow {
    pub device_id: u64,
    pub class: u32,
}

/// The facts rows' family name (`dev.<n>.<suffix>`).
const VAR_DEV: &str = "dev";

/// Builds the fact name `dev.<n>.<suffix>` into a stack buffer (the
/// loader's FNV-1a lookup takes `&str` — the names are built, not
/// allocated; `ROWS_MAX < 10` keeps the index one digit).
fn dev_fact<'b>(buf: &'b mut [u8; 20], index: usize, suffix: &[u8]) -> &'b str {
    let mut at = 0;
    for byte in VAR_DEV.as_bytes() {
        buf[at] = *byte;
        at += 1;
    }
    buf[at] = b'.';
    at += 1;
    buf[at] = b'0' + index as u8;
    at += 1;
    buf[at] = b'.';
    at += 1;
    for byte in suffix {
        buf[at] = *byte;
        at += 1;
    }
    // The construction only writes ASCII — the unwrap cannot fire.
    core::str::from_utf8(&buf[..at]).unwrap_or(VAR_DEV)
}

/// Reads the class rows out of the config window: `dev.N.id` and
/// `dev.N.class`, dense from `0` — the manifest-world's stand
/// equivalent (the full Dev reads the class off the driver's manifest;
/// the stand bakes it as a fact). An absent `dev.N.id` ends the table
/// (the loader's own dense ordering, the authrem users' rule); a row
/// with an id but no class, or a table past [`ROWS_MAX`], is a wiring
/// lie — `Err`, never a guessed or silently truncated row.
pub fn class_rows(
    window: &boot_protocol::vars::VarWindow<'_>,
    out: &mut [ClassRow; ROWS_MAX],
) -> Result<usize, ()> {
    let probe = |index: usize| -> Result<bool, ()> {
        let mut buf = [0u8; 20];
        match window.u64_var(boot_protocol::var_id(dev_fact(&mut buf, index, b"id"))) {
            Err(boot_protocol::VarError::NotFound) => Ok(false),
            Err(_) => Err(()),
            Ok(_) => Ok(true),
        }
    };
    for index in 0..ROWS_MAX {
        if !probe(index)? {
            // The table ended here — dense from zero, honestly short.
            return Ok(index);
        }
        let mut buf = [0u8; 20];
        let id = match window.u64_var(boot_protocol::var_id(dev_fact(&mut buf, index, b"id"))) {
            Ok(v) => v,
            Err(_) => return Err(()),
        };
        // The class: required beside the id — a tabled device whose
        // service class is unknown is a wiring lie, never a guess.
        let class = match window.u64_var(boot_protocol::var_id(dev_fact(&mut buf, index, b"class")))
        {
            Ok(v) => v as u32,
            Err(_) => return Err(()),
        };
        out[index] = ClassRow { device_id: id, class };
    }
    // The budget's edge: a row past `ROWS_MAX` is a wiring lie — the
    // stand's table is a fixed budget, never silently truncated.
    if probe(ROWS_MAX)? {
        return Err(());
    }
    Ok(ROWS_MAX)
}

/// The `DEV_E_BAD_OPCODE` row of `serve`'s validation (the one code
/// the tests below reach through a request the wire itself never
/// forms — pinned so the dispatcher's order stays visible).

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use devabi::{
        dev_class_known, ecam_id, Reply, Request, DEV_CLASS_BLOCK, DEV_CLASS_NET,
        DEV_E_BAD_DEVICE, DEV_E_BAD_OPCODE, DEV_E_CLASS, DEV_E_REFUSED, DEV_OP_CLAIM,
        DEV_OP_CLAIM_CLASS, DEV_OP_ENUM, DEV_OP_EVENTS, DEV_OP_LOAD, DEV_OP_RELEASE, DEV_OK,
        VOID_CAP,
    };

    #[test]
    fn typed_driver_door_carries_discovered_id_and_class() {
        let mut reg = StandReg::new();
        let id = ecam_id(3, 7, 0);
        let word = id | ((DEV_CLASS_NET as u64) << 32);
        assert!(reg.add_typed(word, 77));
        assert_eq!(reg.find_class(DEV_CLASS_NET as u64).unwrap().device_id, id);
        assert!(!reg.add_typed(word, 78));
        assert!(!reg.add_typed(word | (1 << 48), 79));
        assert!(!reg.add_typed(id | (99 << 32), 80));
    }

    /// The stand's own table: the NIC at 0:3.0 (ecam id 0x18) serving
    /// the net class, its door cap 0x50.
    fn stand_table() -> StandReg {
        let mut reg = StandReg::new();
        assert!(reg.add(ecam_id(0, 3, 0), DEV_CLASS_NET, 0x50));
        reg
    }

    fn req(opcode: u64, key: u64) -> Request {
        Request { opcode, tag: 7, key, aux: 0, fs_cap: VOID_CAP }
    }

    #[test]
    fn a_claim_class_joins_the_running_driver()
    {
        let reg = stand_table();
        let reply = reg.serve(&req(DEV_OP_CLAIM_CLASS, DEV_CLASS_NET as u64), DEV_BRAND_SERVICE);
        // The join-half's whole payload: the row's door rides both
        // the diagnostics word and the reply's cap slot.
        assert_eq!(
            reply,
            Reply { tag: 7, status: DEV_OK, result0: 0x50, result1: 0, out_cap: 0x50 }
        );
    }

    #[test]
    fn a_claim_by_slot_id_joins_the_same_door()
    {
        let reg = stand_table();
        let reply = reg.serve(&req(DEV_OP_CLAIM, ecam_id(0, 3, 0)), DEV_BRAND_SERVICE);
        assert_eq!(reply.status, DEV_OK);
        assert_eq!(reply.out_cap, 0x50);
        // An id the table never held: the stable refusal.
        assert_eq!(
            reg.serve(&req(DEV_OP_CLAIM, ecam_id(0, 4, 0)), DEV_BRAND_SERVICE).status,
            DEV_E_BAD_DEVICE
        );
    }

    #[test]
    fn a_role_nobody_serves_answers_class()
    {
        let reg = stand_table();
        let reply = reg.serve(&req(DEV_OP_CLAIM_CLASS, DEV_CLASS_BLOCK as u64), DEV_BRAND_SERVICE);
        assert_eq!(reply.status, DEV_E_CLASS);
        assert_eq!(reply.out_cap, VOID_CAP);
        // A word that is not a class at all: the validation's own
        // refusal, the same code (the word-decided half).
        assert_eq!(
            reg.serve(&req(DEV_OP_CLAIM_CLASS, 0x42), DEV_BRAND_SERVICE).status,
            DEV_E_CLASS
        );
    }

    #[test]
    fn the_cold_planes_answer_the_policy_refusal()
    {
        let reg = stand_table();
        for op in [DEV_OP_ENUM, DEV_OP_RELEASE, DEV_OP_EVENTS] {
            let reply = reg.serve(&req(op, 0), DEV_BRAND_SERVICE);
            assert_eq!(reply.status, DEV_E_REFUSED, "op {op} is the whole machine's round");
            assert_eq!(reply.out_cap, VOID_CAP);
        }
        // LOAD's own word is the frozen validation's: a request with
        // no FS session cap refuses with `DEV_E_IO` (the word-decided
        // half runs before the cold planes ever do) — the ABI's own
        // order, pinned here, not the stand's policy.
        assert_eq!(reg.serve(&req(DEV_OP_LOAD, 0), DEV_BRAND_SERVICE).status, devabi::DEV_E_IO);
    }

    #[test]
    fn an_unknown_opcode_answers_through_the_validation()
    {
        let reg = stand_table();
        assert_eq!(reg.serve(&req(99, 0), DEV_BRAND_SERVICE).status, DEV_E_BAD_OPCODE);
    }

    #[test]
    fn a_foreign_brand_hears_the_door_first()
    {
        let reg = stand_table();
        // A claim under any other badge: the door's refusal, before
        // the table's shape is spent (the full Dev's claim_brands
        // rule, the stand's one-word form).
        let reply = reg.serve(&req(DEV_OP_CLAIM_CLASS, DEV_CLASS_NET as u64), 0xDEAD);
        assert_eq!(reply.status, DEV_E_REFUSED);
        assert_eq!(reply.out_cap, VOID_CAP);
    }

    #[test]
    fn the_table_is_a_fixed_budget_with_loud_overflow()
    {
        let mut reg = StandReg::new();
        // A void door is a wiring bug — refused, never tabled.
        assert!(!reg.add(ecam_id(0, 3, 0), DEV_CLASS_NET, 0));
        for n in 0..ROWS_MAX {
            assert!(reg.add(n as u64, DEV_CLASS_NET, 0x40 + n as u64));
        }
        // The budget's edge: the fifth row refuses loudly.
        assert!(!reg.add(ROWS_MAX as u64, DEV_CLASS_NET, 0x99));
        // And the table serves the class by its first row (the
        // deterministic table order the ABI documents).
        let reply = reg.serve(&req(DEV_OP_CLAIM_CLASS, DEV_CLASS_NET as u64), DEV_BRAND_SERVICE);
        assert_eq!((reply.status, reply.out_cap), (DEV_OK, 0x40));
    }

    #[test]
    fn the_claim_plane_pinned_against_the_frozen_vocabulary()
    {
        // The stand's words the wiring mints with (the cross-crate
        // constants agree by construction — pinned here for the
        // wiring's own discipline, the facts module's twin).
        assert_eq!(DEV_BRAND_SERVICE, u32::from_le_bytes(*b"devs") as u64);
        assert_eq!(
            devabi::DRIVER_EP_BRAND,
            u32::from_le_bytes(*b"drvs") as u64,
            "the stand's door entries ride the driver-brand word"
        );
        assert_eq!(DEV_CLASS_NET, 3);
        assert_eq!(ecam_id(0, 3, 0), 0x18, "the stand's NIC row key");
        assert!(dev_class_known(DEV_CLASS_NET as u64));
        assert!(dev_class_known(devabi::DEV_CLASS_RTC as u64));
        assert!(dev_class_known(devabi::DEV_CLASS_POWER as u64));
        assert!(dev_class_known(devabi::DEV_CLASS_INPUT as u64), "the input class, 6");
        assert!(!dev_class_known(devabi::DEV_CLASS_DISPLAY as u64 + 1));
    }

    // -----------------------------------------------------------------
    // The facts rows reader
    // -----------------------------------------------------------------

    /// Builds one module-form VarTable: header (offset-form pointers),
    /// entries and strings (the same frozen entry shape every facts
    /// reader's test builder uses — the facts module's twin).
    fn window_of(vars: &[(u64, u64)]) -> std::vec::Vec<u8> {
        let count = vars.len() as u64;
        let entries_off = 40usize;
        let strings_off = entries_off + vars.len() * 40;
        let mut entries: std::vec::Vec<u8> = std::vec::Vec::new();
        for &(id, v) in vars {
            entries.extend_from_slice(&id.to_le_bytes());
            entries.extend_from_slice(&1u64.to_le_bytes()); // KIND_U64
            entries.extend_from_slice(&v.to_le_bytes());
            entries.extend_from_slice(&0u64.to_le_bytes());
            entries.extend_from_slice(&0u64.to_le_bytes());
        }
        let mut out = std::vec::Vec::new();
        out.extend_from_slice(&boot_protocol::VAR_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&(entries_off as u64).to_le_bytes());
        out.extend_from_slice(&(strings_off as u64).to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&entries);
        out
    }

    /// The fact id of `dev.<n>.<suffix>` (the reader's own name math,
    /// restated for the builder).
    fn dev_id(n: usize, suffix: &str) -> u64 {
        let mut buf = [0u8; 20];
        let name = dev_fact(&mut buf, n, suffix.as_bytes());
        boot_protocol::var_id(name)
    }

    #[test]
    fn the_class_rows_read_dense_and_stop_honestly()
    {
        // The stand's own page: the NIC's row and nothing after.
        let bytes = window_of(&[(dev_id(0, "id"), 0x18), (dev_id(0, "class"), 3)]);
        let window = boot_protocol::vars::VarWindow::open(&bytes).unwrap();
        let mut rows = [ClassRow { device_id: 0, class: 0 }; ROWS_MAX];
        assert_eq!(class_rows(&window, &mut rows), Ok(1));
        assert_eq!(rows[0], ClassRow { device_id: 0x18, class: 3 });

        // An empty window is the honest empty table.
        let bytes = window_of(&[]);
        let window = boot_protocol::vars::VarWindow::open(&bytes).unwrap();
        assert_eq!(class_rows(&window, &mut rows), Ok(0));
    }

    #[test]
    fn a_row_without_its_class_is_a_wiring_lie()
    {
        // The id without the class: refused, never a guessed row.
        let bytes = window_of(&[(dev_id(0, "id"), 0x18)]);
        let window = boot_protocol::vars::VarWindow::open(&bytes).unwrap();
        let mut rows = [ClassRow { device_id: 0, class: 0 }; ROWS_MAX];
        assert_eq!(class_rows(&window, &mut rows), Err(()));
    }

    #[test]
    fn a_table_past_the_budget_refuses_instead_of_truncating()
    {
        // ROWS_MAX rows plus one more past the budget: the whole read
        // refuses (a fixed budget is never silently truncated).
        let mut vars = std::vec::Vec::new();
        for n in 0..=ROWS_MAX {
            vars.push((dev_id(n, "id"), 0x20 + n as u64));
            vars.push((dev_id(n, "class"), 3));
        }
        let bytes = window_of(&vars);
        let window = boot_protocol::vars::VarWindow::open(&bytes).unwrap();
        let mut rows = [ClassRow { device_id: 0, class: 0 }; ROWS_MAX];
        assert_eq!(class_rows(&window, &mut rows), Err(()));
        // ROWS_MAX rows exactly — the full budget, honestly read.
        let short: std::vec::Vec<_> =
            vars[..ROWS_MAX * 2].iter().copied().collect();
        let bytes = window_of(&short);
        let window = boot_protocol::vars::VarWindow::open(&bytes).unwrap();
        assert_eq!(class_rows(&window, &mut rows), Ok(ROWS_MAX));
    }
}
