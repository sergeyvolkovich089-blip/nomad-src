//! Host tests of the spawn executor: a recording mock of the
//! kernel-effect seams (libnomad's `LoaderSys` plus this module's
//! `SupervisorSys`) pins the whole sequence — the doorbell channel,
//! the grants list, the loader pipeline's arguments (the W^X segment
//! conversion, the entry, the stack, the tranche mints), and the
//! supervision binds — plus the refusal shapes.

use srv_init::plan::{SegmentKind, SpawnPlan, PAGE, SERVER_STACK_BYTES};
use srv_init::spawn::{
    doorbell_grant, loader_segments, respawn_on_door, spawn, SpawnAuthority, SpawnError,
    SupervisorSys, DOORBELL_CAPACITY,
};
use srv_init::SPAWNED_SERVICE_BRAND;

use nomad::cap::{CapHandle, Rights};
use nomad::loader::{self, LoaderSys};
use nomad::tranche::{self, Entry};

/// A loader-shaped module (see the plan tests' builder for the shape's
/// rationale — the first `PT_LOAD` at the link base, the last one
/// writable, the module length covering the stack extension).
fn module(segments: &[(u64, SegmentKind)]) -> Vec<u8> {
    // The 56-byte ELF64 phdrs in true layout order: p_type, p_flags,
    // then six u64s.
    let mut phdrs = Vec::new();
    let mut body_end = 0u64;
    for (i, &(memsz, kind)) in segments.iter().enumerate() {
        let vaddr = 0x1000 * i as u64;
        let flags: u32 = match kind {
            SegmentKind::Rx => 0b101,
            SegmentKind::Ro => 0b100,
            SegmentKind::Rw => 0b110,
        };
        phdrs.extend_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
        phdrs.extend_from_slice(&flags.to_le_bytes()); // p_flags
        for word in [vaddr, vaddr, vaddr, memsz, memsz, 0x1000u64] {
            phdrs.extend_from_slice(&word.to_le_bytes());
        }
        body_end = vaddr + memsz;
    }
    let span_pages = (body_end + SERVER_STACK_BYTES).div_ceil(PAGE);
    let module_len = span_pages * PAGE;

    let mut blob = vec![0u8; module_len as usize];
    blob[0..4].copy_from_slice(b"\x7fELF");
    blob[4] = 2;
    blob[5] = 1;
    blob[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (полигон 2026-12-05: 2 — ET_EXEC)
    blob[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
    // e_entry inside the RX segment (the loader's own validation:
    // the entry must fall inside an executable segment).
    let rx = segments.iter().position(|&(_, k)| k == SegmentKind::Rx);
    let entry = match rx {
        Some(i) => 0x1000 * i as u64 + 8,
        None => 0,
    };
    blob[24..32].copy_from_slice(&entry.to_le_bytes());
    blob[32..40].copy_from_slice(&64u64.to_le_bytes());
    blob[54..56].copy_from_slice(&56u16.to_le_bytes());
    blob[56..58].copy_from_slice(&(segments.len() as u16).to_le_bytes());
    blob[64..64 + phdrs.len()].copy_from_slice(&phdrs);
    blob
}

/// The recording seam: every effect appends its shape; the loader's
/// own vocabulary plus the supervisor's (channel, binds), error
/// injection riding along.
struct Mock {
    log: Vec<String>,
    next_id: u64,
    /// Fail the Nth *supervisor* effect (0-based) with this code.
    fail_supervisor_at: Option<(usize, u32)>,
    supervisor_calls: usize,
}

impl Mock {
    fn new() -> Self {
        Self {
            log: Vec::new(),
            next_id: 0x100,
            fail_supervisor_at: None,
            supervisor_calls: 0,
        }
    }

    fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// The supervisor gate: the channel and the binds (the loader
    /// pipeline's refusals ride libnomad's own tests).
    fn gate(&mut self) -> Result<(), u32> {
        self.supervisor_calls += 1;
        match self.fail_supervisor_at {
            Some((at, code)) if at == self.supervisor_calls - 1 => Err(code),
            _ => Ok(()),
        }
    }
}

fn h(v: u64) -> String {
    format!("{v:#x}")
}

impl LoaderSys for Mock {
    fn as_create(&mut self, group: CapHandle) -> Result<CapHandle, u32> {
        let id = self.id();
        self.log.push(format!("as_create(group={}) -> {}", h(group.0 as u64), h(id)));
        Ok(CapHandle(id as usize))
    }

    fn anon_window(&mut self, va: u64, len: u64) -> Result<(), u32> {
        self.log.push(format!("anon_window(va={}, len={})", h(va), h(len)));
        Ok(())
    }

    fn anon_into_child(&mut self, as_cap: CapHandle, va: u64, len: u64, rights: Rights) -> Result<(), u32> {
        self.log.push(format!(
            "anon_into_child(as={}, va={:#x}, len={}, rights={:#x})",
            h(as_cap.0 as u64), va, h(len), rights.0
        ));
        Ok(())
    }

    fn move_into_child(&mut self, win: u64, as_cap: CapHandle, va: u64, len: u64, rights: Rights) -> Result<(), u32> {
        self.log.push(format!(
            "move_into_child(win={}, as={}, va={:#x}, len={}, rights={:#x})",
            h(win), h(as_cap.0 as u64), va, h(len), rights.0
        ));
        Ok(())
    }

    fn unmap_window(&mut self, va: u64, len: u64) -> Result<(), u32> {
        self.log.push(format!("unmap_window(va={}, len={})", h(va), h(len)));
        Ok(())
    }

    fn window_slice(&mut self, va: u64, len: u64) -> &'static mut [u8] {
        self.log.push(format!("window_slice(va={}, len={})", h(va), len));
        // SAFETY-free host path: a leaked zeroed buffer stands in for
        // the mapped window (the loader zeroes it first anyway).
        let mut v = Vec::new();
        v.resize(len as usize, 0);
        Box::leak(v.into_boxed_slice())
    }

    fn mint_into(
        &mut self,
        child_as: CapHandle,
        src: CapHandle,
        _src_kind: nomad::CapKind,
        rights: Rights,
        badge: u64,
    ) -> Result<u64, u32> {
        self.log.push(format!(
            "mint_into(as={}, src={}, rights={:#x}, badge={})",
            h(child_as.0 as u64),
            h(src.0 as u64),
            rights.0,
            h(badge)
        ));
        Ok(src.0 as u64 + 0x10_0000)
    }

    fn task_create(&mut self, as_cap: CapHandle) -> Result<CapHandle, u32> {
        let id = self.id();
        self.log.push(format!(
            "task_create(as={}) -> {}",
            h(as_cap.0 as u64),
            h(id)
        ));
        Ok(CapHandle(id as usize))
    }

    fn task_ctx_create(&mut self, tcb: CapHandle, prio: usize) -> Result<CapHandle, u32> {
        let id = self.id();
        self.log.push(format!(
            "task_ctx_create(tcb={}, prio={prio}) -> {}",
            h(tcb.0 as u64),
            h(id)
        ));
        Ok(CapHandle(id as usize))
    }

    fn task_ctx_regs(
        &mut self,
        ctx: CapHandle,
        entry: u64,
        stack: u64,
        arg0: u64,
        arg1: u64,
    ) -> Result<(), u32> {
        self.log.push(format!(
            "task_ctx_regs(ctx={}, entry={}, stack={}, arg0={}, arg1={})",
            h(ctx.0 as u64),
            h(entry),
            h(stack),
            h(arg0),
            h(arg1)
        ));
        Ok(())
    }

    fn task_tls(&mut self, ctx: CapHandle, tp: u64) -> Result<(), u32> {
        self.log.push(format!("task_tls(ctx={}, tp={})", h(ctx.0 as u64), h(tp)));
        Ok(())
    }

    fn task_start(&mut self, ctx: CapHandle) -> Result<(), u32> {
        self.log.push(format!("task_start(ctx={})", h(ctx.0 as u64)));
        Ok(())
    }
}

impl SupervisorSys for Mock {
    fn channel_create(&mut self, capacity: usize) -> Result<CapHandle, u32> {
        self.gate()?;
        let id = self.id();
        self.log.push(format!("channel_create(cap={capacity}) -> {}", h(id)));
        Ok(CapHandle(id as usize))
    }

    fn task_kill(&mut self, ctx: CapHandle) -> Result<(), u32> {
        self.gate()?;
        self.log.push(format!("task_kill(ctx={})", h(ctx.0 as u64)));
        Ok(())
    }

    fn channel_destroy(&mut self, chan: CapHandle) -> Result<(), u32> {
        self.gate()?;
        self.log.push(format!("channel_destroy(chan={})", h(chan.0 as u64)));
        Ok(())
    }

    fn fault_bind(&mut self, ctx: CapHandle, target: CapHandle, badge: u64) -> Result<(), u32> {
        self.gate()?;
        self.log.push(format!(
            "fault_bind(ctx={}, target={}, badge={})",
            h(ctx.0 as u64),
            h(target.0 as u64),
            h(badge)
        ));
        Ok(())
    }

    fn exit_bind(&mut self, ctx: CapHandle, target: CapHandle, badge: u64) -> Result<(), u32> {
        self.gate()?;
        self.log.push(format!(
            "exit_bind(ctx={}, target={}, badge={})",
            h(ctx.0 as u64),
            h(target.0 as u64),
            h(badge)
        ));
        Ok(())
    }
}

fn auth() -> SpawnAuthority {
    SpawnAuthority {
        group: CapHandle(0x2000_0000_0000_0002),
        pool: CapHandle(0x2000_0000_0000_0007),
        self_as: CapHandle(0x4000_0000_0000_0003),
        supervision: CapHandle(0x7000_0000_0000_0009),
    }
}

/// The plan's entry word for a blob (the tests' expected-value
/// helper).
fn plan_entry_of(blob: &[u8]) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&blob[24..32]);
    nomad::loader::layout::IMAGE_BASE + u64::from_le_bytes(w)
}

/// The birthright a timer-shaped child would receive: the parent lane
/// and an MMIO span (source handles are the root's own seed caps).
fn timer_grants(parent_src: u64, mmio_src: u64) -> Vec<Entry> {
    vec![
        Entry {
            kind: tranche::ROLE_PARENT,
            handle: parent_src,
            badge: 5,
            aux: 0,
        },
        Entry {
            kind: tranche::ROLE_MMIO,
            handle: mmio_src,
            badge: 0xFED0_0000,
            aux: 1,
        },
    ]
}

const CHILD_BADGE: u64 = 5;
const PRIO: usize = 120;

#[test]
fn the_sequence_is_the_nomad_pipeline_with_the_binds_after() {
    // RO (page 0) + RX (page 1) + RW (pages 2..6 — its 1 page of
    // content extended by the 16 KiB stack): 7 module pages; the
    // entry is inside the RX (the loader's validation).
    let blob = module(&[
        (0x800, SegmentKind::Ro),
        (0x1000, SegmentKind::Rx),
        (0x1000, SegmentKind::Rw),
    ]);
    assert_eq!(plan_entry_of(&blob), nomad::loader::layout::IMAGE_BASE + 0x1008);
    // The child is placed by the loader: the plan parses against the
    // loader's arena base.
    let base = nomad::loader::layout::IMAGE_BASE;
    let plan = SpawnPlan::from_module(&blob, base, blob.len() as u64).unwrap();
    assert_eq!(plan.module_len, 7 * PAGE);

    let mut seam = Mock::new();
    let grants = timer_grants(auth().supervision.0 as u64, 0x3000_0000_0000_0011);
    let out = spawn(
        &mut seam,
        &auth(),
        &plan,
        &blob,
        &grants,
        CHILD_BADGE,
        PRIO,
    )
    .expect("the sequence succeeds");

    // The plan's entry: inside the RX segment, at the loader's arena.
    assert_eq!(plan.entry, plan_entry_of(&blob));

    // The spawned child: the doorbell (0x101, the first supervisor
    // effect) then the loader's handles (as 0x102, tcb 0x108, ctx
    // 0x10a by the mock's id order).
    assert_eq!(out.doorbell, CapHandle(0x101));
    assert_eq!(out.as_cap, CapHandle(0x102));
    // Полигон 2026-12-05: сегменты режутся на 2^k-выровненные куски
    // (MEM_MAP отображает весь FrameRange; один order на 5 страниц
    // перекрывал соседа) — сегмент 2 теперь три куска: p2/p4 по 2
    // страницы, p6 одна. Хендлы: c0=0x103, c1=0x104, c2=0x105..0x107,
    // стек=0x108, TLS=0x109, tranche=0x10a, tcb=0x10b, ctx=0x104.
    assert_eq!(out.tcb, CapHandle(0x103));
    assert_eq!(out.ctx, CapHandle(0x104));

    let log = seam.log.join("\n");
    let expected = [
        // 1. The doorbell channel — before anything else.
        format!("channel_create(cap={DOORBELL_CAPACITY}) -> 0x101"),
        // 2. The pipeline: AS in the root's group.
        format!("as_create(group={:#x}) -> 0x102", auth().group.0 as u64),
        // Segment 0 (RO, 1 page): the loader maps non-executable
        // segments R|W; each piece is an anonymous window moved in.
        "anon_window(va=0x300000000, len=0x1000)".to_string(),
        "window_slice(va=0x300000000, len=4096)".to_string(),
        format!(
            "move_into_child(win=0x300000000, as=0x102, va={:#x}, len=0x1000, rights={:#x})",
            base,
            (Rights::READ.union(Rights::WRITE)).0
        ),
        // Segment 1 (RX, 1 page): the child's mapping is R|X.
        "anon_window(va=0x300000000, len=0x1000)".to_string(),
        "window_slice(va=0x300000000, len=4096)".to_string(),
        format!(
            "move_into_child(win=0x300000000, as=0x102, va={:#x}, len=0x1000, rights={:#x})",
            base + PAGE,
            (Rights::READ.union(Rights::EXEC)).0
        ),
        // Segment 2 (RW, 5 pages): one piece (no power-of-two split —
        // anonymous memory takes any page count).
        "anon_window(va=0x300000000, len=0x5000)".to_string(),
        "window_slice(va=0x300000000, len=20480)".to_string(),
        format!(
            "move_into_child(win=0x300000000, as=0x102, va={:#x}, len=0x5000, rights={:#x})",
            base + 2 * PAGE,
            (Rights::READ.union(Rights::WRITE)).0
        ),
        // The stack: zeroed pages straight into the child.
        format!(
            "anon_into_child(as=0x102, va={:#x}, len={}, rights={:#x})",
            nomad::loader::layout::STACK_TOP - nomad::loader::layout::STACK_BYTES,
            h(nomad::loader::layout::STACK_BYTES),
            (Rights::READ.union(Rights::WRITE)).0
        ),
        // The main thread's TLS region (the TCB page alone).
        "anon_window(va=0x300000000, len=0x1000)".to_string(),
        "window_slice(va=0x300000000, len=4096)".to_string(),
        format!(
            "move_into_child(win=0x300000000, as=0x102, va={:#x}, len=0x1000, rights={:#x})",
            nomad::tls::MAIN_REGION_VA,
            (Rights::READ.union(Rights::WRITE)).0
        ),
        // The tranche mints, in grant order then the self-AS: the
        // doorbell (READ, badged with the child's pid), the parent lane (WRITE|TRANSFER,
        // the child's badge), the MMIO span (READ|WRITE|MAP, badge =
        // the phys base), then the child's self-AS (MAP).
        format!(
            "mint_into(as=0x102, src={:#x}, rights={:#x}, badge={CHILD_BADGE:#x})",
            out.doorbell.0 as u64,
            loader::rights_for_role(tranche::ROLE_DOORBELL).0
        ),
        format!(
            "mint_into(as=0x102, src={:#x}, rights={:#x}, badge={CHILD_BADGE:#x})",
            auth().supervision.0 as u64,
            loader::rights_for_role(tranche::ROLE_PARENT).0
        ),
        format!(
            "mint_into(as=0x102, src={}, rights={:#x}, badge={})",
            h(0x3000_0000_0000_0011),
            loader::rights_for_role(tranche::ROLE_MMIO).0,
            h(0xFED0_0000)
        ),
        // The door-mint over the child's own door (every server mints
        // its connections' senders), delegated.
        format!(
            "mint_into(as=0x102, src={:#x}, rights={:#x}, badge=0x0)",
            out.doorbell.0 as u64,
            loader::rights_for_grant(tranche::ROLE_DOOR_MINT | tranche::GRANT_DELEGATE).0
        ),
        format!(
            "mint_into(as=0x102, src=0x102, rights={:#x}, badge=0x0)",
            Rights::MAP.0
        ),
        // The tranche page itself.
        "anon_window(va=0x300000000, len=0x1000)".to_string(),
        "window_slice(va=0x300000000, len=4096)".to_string(),
        format!(
            "move_into_child(win=0x300000000, as=0x102, va={:#x}, len=0x1000, rights={:#x})",
            nomad::loader::layout::TRANCHE_VA,
            (Rights::READ).0
        ),
        // The program and its main thread.
        "task_create(as=0x102) -> 0x103".to_string(),
        format!("task_ctx_create(tcb=0x103, prio={PRIO}) -> 0x104"),
        // The start registers: the plan's entry, the loader's stack
        // top, arg0 = the tranche page, arg1 = the child's self-AS
        // handle (the mint's result).
        // The FS base: the TCB at the region's base.
        format!("task_tls(ctx=0x104, tp={:#x})", nomad::tls::MAIN_REGION_VA),
        format!(
            "task_ctx_regs(ctx=0x104, entry={:#x}, stack={:#x}, arg0={:#x}, arg1={:#x})",
            plan.entry,
            nomad::loader::layout::STACK_TOP,
            nomad::loader::layout::TRANCHE_VA,
            0x102 + 0x10_0000
        ),
        // 3. The supervision binds — while the child is still
        //    suspended: an early fault or exit can no longer escape
        //    the watches. Nothing has started yet.
        format!(
            "fault_bind(ctx=0x104, target={:#x}, badge={CHILD_BADGE:#x})",
            auth().supervision.0 as u64
        ),
        format!(
            "exit_bind(ctx=0x104, target={:#x}, badge={CHILD_BADGE:#x})",
            auth().supervision.0 as u64
        ),
    ]
    .join("\n");
    assert_eq!(log, expected, "the effect order is the contract");
    assert!(!log.contains("task_start"), "the child leaves suspended");
    // 4. The caller starts it once it is registered (main.rs's own
    //    order: assemble -> watch -> register -> run).
    seam.task_start(out.ctx).expect("the suspended child starts");
    assert!(seam.log.last().unwrap().contains("task_start(ctx=0x104)"));
}

#[test]
fn the_grants_carry_the_doorbell_receiver_first() {
    // The doorbell grant: the spawner's owned channel as the source,
    // the ROLE_DOORBELL narrowing (the loader mints READ|WRITE — the
    // child parks, and the demux worker self-sends IRQ words on the
    // same front door; still no TRANSFER — it cannot re-grant).
    let grant = doorbell_grant(CapHandle(0x77), 5);
    assert_eq!(grant.kind, tranche::ROLE_DOORBELL);
    assert_eq!(grant.handle, 0x77);
    assert_eq!(grant.badge, 5, "the supervision id: the boot task's pid");
    assert_eq!(
        loader::rights_for_role(grant.kind),
        Rights::READ.union(Rights::WRITE),
        "the receiver side parks and self-sends"
    );
    assert!(
        !loader::rights_for_role(grant.kind).contains(Rights::TRANSFER),
        "the receiver side cannot re-grant"
    );
    // The old world's marker survives as the tranche's vocabulary.
    assert_ne!(SPAWNED_SERVICE_BRAND, 0);
}

#[test]
fn the_segments_convert_whole_pages_with_wx() {
    let blob = module(&[
        (0x800, SegmentKind::Ro),
        (0x1000, SegmentKind::Rx),
        (0x1000, SegmentKind::Rw),
    ]);
    let base = nomad::loader::layout::IMAGE_BASE;
    let plan = SpawnPlan::from_module(&blob, base, blob.len() as u64).unwrap();
    let segments = loader_segments(&plan);
    // RO at the arena base: a whole page, non-executable.
    assert_eq!(
        segments[0],
        nomad::loader::Segment {
            vaddr: base,
            filesz: PAGE,
            memsz: PAGE,
            executable: false,
        }
    );
    // RX one page up: executable.
    assert_eq!(
        segments[1],
        nomad::loader::Segment {
            vaddr: base + PAGE,
            filesz: PAGE,
            memsz: PAGE,
            executable: true,
        }
    );
    // RW to the module's end (the stack extension's bytes ride the
    // blob; the loader's own stack is the child's real stack).
    assert_eq!(
        segments[2],
        nomad::loader::Segment {
            vaddr: base + 2 * PAGE,
            filesz: 5 * PAGE,
            memsz: 5 * PAGE,
            executable: false,
        }
    );
    // The entry sits inside the executable segment (the loader's own
    // validation relies on it).
    assert!(segments[1].vaddr <= plan.entry);
    assert!(plan.entry < segments[1].vaddr + segments[1].memsz);
}

#[test]
fn a_supervisor_refusal_after_the_pipeline_propagates() {
    // The shape: RX (the entry) + a writable top (the parser's own
    // rule) — the minimal plan the loader accepts.
    let blob = module(&[(0x100, SegmentKind::Rx), (0x100, SegmentKind::Rw)]);
    let base = nomad::loader::layout::IMAGE_BASE;
    let plan = SpawnPlan::from_module(&blob, base, blob.len() as u64).unwrap();

    // Fail the fault bind (supervisor effect #2, 0-based: channel=0,
    // fault=1): the pipeline ran, the child stayed suspended, the bind
    // refused — and the whole spawn rolls back.
    let mut seam = Mock::new();
    seam.fail_supervisor_at = Some((1, 0x131));
    let err = spawn(
        &mut seam,
        &auth(),
        &plan,
        &blob,
        &timer_grants(9, 0x11),
        CHILD_BADGE,
        PRIO,
    )
    .err()
    .expect("the refusal propagates");
    assert_eq!(err, SpawnError::Kernel(0x131));

    let log = seam.log.join("\n");
    // The pipeline ran to the registers, nothing ever started...
    assert!(!log.contains("task_start"));
    // ...the fault bind was gated (never logged), the exit bind never
    // ran...
    assert!(!log.contains("fault_bind"));
    assert!(!log.contains("exit_bind"));
    // ...and the rollback took the suspended child and the doorbell
    // channel with it: a refused bind leaves nothing behind.
    let lines: Vec<&str> = seam.log.iter().map(String::as_str).collect();
    assert_eq!(lines[lines.len() - 2], "task_kill(ctx=0x104)");
    assert_eq!(lines[lines.len() - 1], "channel_destroy(chan=0x101)");
}

#[test]
fn an_exit_bind_refusal_rolls_the_suspended_spawn_back() {
    let blob = module(&[(0x100, SegmentKind::Rx), (0x100, SegmentKind::Rw)]);
    let base = nomad::loader::layout::IMAGE_BASE;
    let plan = SpawnPlan::from_module(&blob, base, blob.len() as u64).unwrap();

    // The fault bind succeeds; the exit bind (supervisor effect #3,
    // 0-based) refuses: the child never ran, and it still goes back.
    let mut seam = Mock::new();
    seam.fail_supervisor_at = Some((2, 0x139));
    let err = spawn(
        &mut seam,
        &auth(),
        &plan,
        &blob,
        &timer_grants(9, 0x11),
        CHILD_BADGE,
        PRIO,
    )
    .err()
    .expect("the refusal propagates");
    assert_eq!(err, SpawnError::Kernel(0x139));
    let log = seam.log.join("\n");
    assert!(log.contains("fault_bind"));
    assert!(!log.contains("exit_bind"));
    assert!(!log.contains("task_start"));
    let lines: Vec<&str> = seam.log.iter().map(String::as_str).collect();
    assert_eq!(lines[lines.len() - 2], "task_kill(ctx=0x104)");
    assert_eq!(lines[lines.len() - 1], "channel_destroy(chan=0x101)");
}

#[test]
fn a_channel_refusal_leaves_no_pipeline_effects() {
    // The shape: RX (the entry) + a writable top.
    let blob = module(&[(0x100, SegmentKind::Rx), (0x100, SegmentKind::Rw)]);
    let base = nomad::loader::layout::IMAGE_BASE;
    let plan = SpawnPlan::from_module(&blob, base, blob.len() as u64).unwrap();

    // Fail the very first supervisor effect (the channel).
    let mut seam = Mock::new();
    seam.fail_supervisor_at = Some((0, 0x131));
    let err = spawn(
        &mut seam,
        &auth(),
        &plan,
        &blob,
        &timer_grants(9, 0x11),
        CHILD_BADGE,
        PRIO,
    )
    .err()
    .expect("the refusal propagates");
    assert_eq!(err, SpawnError::Kernel(0x131));
    // Nothing was drawn and nothing spawned.
    assert!(seam.log.is_empty());
}

/// A restart receives on its predecessor's door (SERVER-IPC P1): no new
/// channel, the old one in the doorbell grant, marked reused.
#[test]
fn a_restart_receives_on_the_old_door() {
    let blob = module(&[(0x100, SegmentKind::Rx), (0x100, SegmentKind::Rw)]);
    let base = nomad::loader::layout::IMAGE_BASE;
    let plan = SpawnPlan::from_module(&blob, base, blob.len() as u64).unwrap();
    let mut seam = Mock::new();
    let door = CapHandle(0x77);
    let out = respawn_on_door(
        &mut seam,
        &auth(),
        &plan,
        &blob,
        &timer_grants(9, 0x11),
        CHILD_BADGE,
        PRIO,
        nomad::loader::Placement::fixed(),
        door,
    )
    .expect("the restart succeeds");
    assert_eq!(out.doorbell, door);
    assert!(out.door_reused);
    let log = seam.log.join("\n");
    assert!(!log.contains("channel_create"), "no new door:\n{log}");
    assert!(log.contains(&format!("handle={}", h(0x77))) || log.contains("0x77"), "{log}");
}

/// A refused restart never releases the old door: the clients still
/// hold senders to it.
#[test]
fn a_refused_restart_keeps_the_old_door() {
    let blob = module(&[(0x100, SegmentKind::Rx), (0x100, SegmentKind::Rw)]);
    let base = nomad::loader::layout::IMAGE_BASE;
    let plan = SpawnPlan::from_module(&blob, base, blob.len() as u64).unwrap();
    let mut seam = Mock::new();
    // No channel effect on a restart: the fault bind is gate 0.
    seam.fail_supervisor_at = Some((0, 0x131));
    let err = respawn_on_door(
        &mut seam,
        &auth(),
        &plan,
        &blob,
        &timer_grants(9, 0x11),
        CHILD_BADGE,
        PRIO,
        nomad::loader::Placement::fixed(),
        CapHandle(0x77),
    )
    .err()
    .expect("the refusal propagates");
    assert_eq!(err, SpawnError::Kernel(0x131));
    let log = seam.log.join("\n");
    assert!(!log.contains("channel_destroy"), "the old door stays:\n{log}");
    assert!(log.contains("task_kill"));
}
