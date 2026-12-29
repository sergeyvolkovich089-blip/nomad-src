//! Аудит памяти 2026-12-19: тесты утверждают ВЕРНОЕ поведение; падение = ошибка.

use system_types::capability::{CapabilityData, KernelObjectIndex, Rights};
use system_types::frames::{Fence, NoDirectMap, MAX_ORDER};
use system_types::kobject::{AddressSpaceKObj, FrameRangeKObj, MemoryPoolKObj};
use system_types::task::{cap_handle_index, CapId, ProcessId};
use system_types::task_group::{TG_QUOTA_MEM, TG_QUOTA_PROCS};
use system_types::traits::vm::{VirtualAddress, VirtualMemory};
use system_types::unmap::{Keep, Orphan};

use crate::abi;
use crate::mock::{call, err, ok, setup, Ctx};
use crate::syserr::code;

const PAGE: usize = 4096;
const VA: usize = 0x4000_0000;
const DST: usize = 0x5000_0000;
const OWN: usize = abi::CAP_KIND_OWNED;
const OO: usize = OWN | (OWN << 8);

fn rw() -> usize {
    Rights::READ.union(Rights::WRITE).bits() as usize
}
fn seed<O: KernelObjectIndex>(c: &Ctx, obj: usize) -> usize {
    c.env.procs.with_process(c.pid, |p| p.insert_owned::<O>(CapabilityData::new(obj)).unwrap().handle()).unwrap()
}
fn pool(c: &Ctx, pages: usize) -> (usize, usize) {
    let obj = c.env.seed_pool(pages, MAX_ORDER);
    (obj, seed::<MemoryPoolKObj>(c, obj))
}
fn obj_of<O: KernelObjectIndex>(c: &Ctx, h: usize) -> usize {
    let id = CapId::<O>::new(cap_handle_index(h));
    c.env.procs.with_process_ref(c.pid, |p| p.owned_cap(id).unwrap().object_id()).unwrap()
}
/// (хендл AS, object id, процесс)
fn child(c: &Ctx) -> (usize, usize, ProcessId) {
    let h = ok(c, abi::SYS_AS_CREATE, [c.group, OWN, 0, 0, 0, 0]);
    let o = obj_of::<AddressSpaceKObj>(c, h);
    (h, o, c.env.spaces.owner_of(o).unwrap())
}
fn left(c: &Ctx, pool: usize) -> usize {
    c.env.pools.available(pool).unwrap()
}
fn usage(c: &Ctx, kind: usize) -> u64 {
    c.env.groups.record_of(c.env.root_group).unwrap().usage[kind]
}

/// Память процесса по порядку kill.rs::finish_process_teardown (с правкой
/// 2026-12-19): чужой AS под owned-капом умершего не разбирается — запись,
/// реестр и ссылки живут с их владельцем.
fn kill_process(c: &Ctx, pid: ProcessId) {
    let e = &c.env;
    let mut gone = e.procs.destroy(pid).unwrap();
    if let Some(g) = gone.group() {
        e.groups.refund(g, TG_QUOTA_PROCS, 1);
    }
    gone.drain_anon(|phys, o| {
        assert_eq!(e.frames.release_pages_after(&e.pools, &e.pages, &NoDirectMap, &[(phys, o.pool)], Fence::Done), 0);
        if let Some(g) = o.group {
            e.groups.refund(g, TG_QUOTA_MEM, 1);
        }
    });
    gone.teardown_vm();
    let release = |o: Orphan| {
        crate::mem::release_orphan::<crate::mock::MockArch>(&e.frames, &e.pools, &e.pages, Some(e.groups), &o, Fence::Done);
    };
    for oid in e.spaces.drain_owned_by(pid) {
        e.unmap.forget_space_with(oid, release);
        crate::cap::revoke_refs_of_dead_owner(&e.procs, AddressSpaceKObj::OBJID, oid);
    }
    for oid in gone.owned_object_ids::<FrameRangeKObj>() {
        crate::cap::revoke_refs_of_dead_owner(&e.procs, FrameRangeKObj::OBJID, oid);
        let pages = e.frames.range_info(oid).map(|(_, p, _)| p as u64);
        let o = Orphan { frame: oid, group: gone.group(), pages };
        if !e.unmap.sweep(oid, Keep::All, o).orphaned {
            release(o);
        }
    }
}

/// Зацепка srv-exec: полный цикл ребёнка не оставляет ни заряда, ни кадра.
#[test]
fn audit_exec_child_cycle_returns_the_parent_pool() {
    let c = setup();
    let (parent, ph) = pool(&c, 2048);
    let (mem0, procs0) = (usage(&c, TG_QUOTA_MEM), usage(&c, TG_QUOTA_PROCS));
    for round in 0..20 {
        let (ah, _, pid) = child(&c);
        for (i, r) in [Rights::READ.union(Rights::EXEC), Rights::READ, Rights::READ.union(Rights::WRITE)].into_iter().enumerate() {
            ok(&c, abi::SYS_MEM_ANON, [ph, OO, c.aspace, VA, (i + 1) * PAGE, rw()]);
            ok(&c, abi::SYS_MEM_MOVE, [c.aspace, OO | ((r.bits() as usize) << 16), ah, VA, DST + i * 16 * PAGE, (i + 1) * PAGE]);
        }
        ok(&c, abi::SYS_MEM_ANON, [ph, OO, ah, DST + 64 * PAGE, 4 * PAGE, rw()]);
        // Отрезанный субпул и потолок шире самого пула.
        let split = if round % 4 < 2 { [ph, OWN, 512, usize::MAX, 0, 0] } else { [ph, OWN | abi::POOL_CEILING, 1 << 20, usize::MAX, 100, 0] };
        let before = left(&c, parent);
        let sub = ok(&c, abi::SYS_POOL_SPLIT, split);
        assert_eq!((left(&c, parent), ok(&c, abi::SYS_POOL_QUERY, [sub, OWN, 0, 0, 0, 0])),
            if round % 4 < 2 { (before - 512, 512) } else { (before, before - 100) });
        ok(&c, abi::SYS_MEM_RESERVE, [sub, OO, ah, DST + 128 * PAGE, 64 * PAGE, rw()]);
        for i in 0..5 {
            assert!(c.env.syscall().commit_reserved(pid, DST + (128 + i) * PAGE, true, false));
        }
        // Порядки снятия, возможные у менеджера: пул до и после смерти.
        if round % 2 == 0 {
            kill_process(&c, pid);
        }
        ok(&c, abi::SYS_CAP_REVOKE, [ah, 0, 0, 0, 0, 0]);
        ok(&c, abi::SYS_CAP_DESTROY_OWNED, [sub, 0, 0, 0, 0, 0]);
        if round % 2 == 1 {
            kill_process(&c, pid);
        }
        assert_eq!(left(&c, parent), 2048, "раунд {round}");
        assert_eq!((usage(&c, TG_QUOTA_MEM), usage(&c, TG_QUOTA_PROCS)), (mem0, procs0));
        assert!(c.env.pages_state.lock().live.is_empty());
    }
}

/// Зацепка, сторона юзерспейса: ссылка сервера ещё жива, CAP_DESTROY_OWNED
/// отказан (ошибку srv-exec/libnomad глотают) - страницы остаются списанными.
#[test]
fn audit_destroy_owned_ignored_refusal_keeps_the_charge() {
    let c = setup();
    let (p, ph) = pool(&c, 64);
    let f = ok(&c, abi::SYS_MEM_ALLOC, [ph, OWN, 1, 0, 0, 0]);
    let server_ref = ok(&c, abi::SYS_CAP_MINT, [f, OWN, (rw() | Rights::MAP.bits() as usize), 0, 0, 0]);
    assert_eq!(err(&c, abi::SYS_CAP_DESTROY_OWNED, [f, 0, 0, 0, 0, 0]), code::CAP_HAS_REFERENCES);
    ok(&c, abi::SYS_CAP_DESTROY, [server_ref, 0, 0, 0, 0, 0]);
    assert_eq!(left(&c, p), 62, "сервер отпустил ссылку, две страницы всё равно заняты");
    ok(&c, abi::SYS_CAP_REVOKE, [f, 0, 0, 0, 0, 0]);
    assert_eq!(left(&c, p), 64);
}

/// Загрузчик умер, его ребёнок жив: кадр, отображённый в ребёнке, не
/// должен вернуться в аллокатор.
#[test]
fn audit_loader_death_keeps_frames_a_live_child_maps() {
    let c = setup();
    let (_, ph) = pool(&c, 64);
    let (ah, _, pid) = child(&c);
    let f = ok(&c, abi::SYS_MEM_ALLOC, [ph, OWN, 0, 0, 0, 0]);
    ok(&c, abi::SYS_MEM_MAP, [f, OWN, ah, OWN, VA, rw()]);
    kill_process(&c, c.pid);
    let (phys, flags) = c.env.procs.with_process_ref(pid, |p| p.vm().translate(VirtualAddress::new(VA))).unwrap().expect("ребёнок жив и отображает кадр");
    assert!(flags.allows_write());
    assert!(
        c.env.pages_state.lock().live.iter().any(|(p, _)| *p == phys.as_usize()),
        "кадр {:#x} свободен в аллокаторе, а живой процесс отображает его на запись", phys.as_usize()
    );
}

/// AS без единой задачи: снятие последнего капа возвращает память и квоты.
/// Шов платформы — как kill::retire_idle_process: процесс уже уничтожен
/// таблицей (destroy_unstarted), хук повторяет память finish_process_teardown.
#[test]
fn audit_dropping_a_taskless_space_frees_it() {
    let c = setup();
    let sc = c.env.syscall().with_process_teardown(|sc, pid, mut gone, _| {
        gone.drain_anon(|phys, o| {
            assert_eq!(sc.frames.release_pages_after(sc.pools, sc.pages, &NoDirectMap, &[(phys, o.pool)], Fence::Done), 0);
            if let Some(g) = o.group {
                sc.groups.unwrap().refund(g, TG_QUOTA_MEM, 1);
            }
        });
        gone.teardown_vm();
        let release = |o: Orphan| {
            crate::mem::release_orphan::<crate::mock::MockArch>(sc.frames, sc.pools, sc.pages, sc.groups, &o, Fence::Done);
        };
        for oid in sc.spaces.drain_owned_by(pid) {
            sc.unmap.forget_space_with(oid, release);
            crate::cap::revoke_refs_of_dead_owner(sc.procs, AddressSpaceKObj::OBJID, oid);
        }
        for oid in gone.owned_object_ids::<FrameRangeKObj>() {
            crate::cap::revoke_refs_of_dead_owner(sc.procs, FrameRangeKObj::OBJID, oid);
            let pages = sc.frames.range_info(oid).map(|(_, p, _)| p as u64);
            let o = Orphan { frame: oid, group: gone.group(), pages };
            if !sc.unmap.sweep(oid, Keep::All, o).orphaned {
                release(o);
            }
        }
        if let Some(g) = gone.group() {
            sc.groups.unwrap().refund(g, TG_QUOTA_PROCS, 1);
        }
    });
    let (p, ph) = pool(&c, 64);
    let procs0 = usage(&c, TG_QUOTA_PROCS);
    let (ah, _, pid) = child(&c);
    ok(&c, abi::SYS_MEM_ANON, [ph, OO, ah, VA, 8 * PAGE, rw()]);
    let ctx = c.env.ctx(c.task, c.pid);
    let mut queue = c.env.queue.lock();
    sc.cap_revoke(&ctx, &[ah, 0, 0, 0, 0, 0], &mut *queue).unwrap();
    drop(queue);
    let (alive, left, procs) = (c.env.procs.alive(pid), left(&c, p), usage(&c, TG_QUOTA_PROCS));
    assert!(!alive && left == 64 && procs == procs0, "alive={alive} left={left} procs={procs} (было {procs0})");
}

/// MEM_MOVE из резерва, отказ приёмника: "отказ возвращает всё на место".
#[test]
fn audit_refused_move_out_of_a_reserve_returns_the_pages() {
    let c = setup();
    let (p, ph) = pool(&c, 16);
    let (ah, _, _) = child(&c);
    ok(&c, abi::SYS_MEM_RESERVE, [ph, OO, c.aspace, VA, 4 * PAGE, rw()]);
    assert!(c.env.syscall().commit_reserved(c.pid, VA, true, false));
    ok(&c, abi::SYS_MEM_RESERVE, [ph, OO, ah, DST, 4 * PAGE, rw()]);
    err(&c, abi::SYS_MEM_MOVE, [c.aspace, OO | (rw() << 16), ah, VA, DST, PAGE]);
    let mapped = c.env.procs.with_process_ref(c.pid, |p| p.range_mapped(VA, PAGE)).unwrap();
    ok(&c, abi::SYS_MEM_UNRESERVE, [c.aspace, OWN, VA, 4 * PAGE, 0, 0]);
    let live = c.env.pages_state.lock().live.len();
    assert!(mapped && live == 0 && left(&c, p) == 16, "mapped={mapped} live={live} left={}", left(&c, p));
}

/// Гонка MEM_MOVE с заменой страницы кадровым отображением: запись реестра
/// не должна пережить своё отображение (иначе MEM_PROTECT верит её правам).
#[test]
fn audit_move_racing_a_map_leaves_no_stale_record() {
    let c = setup();
    let (_, ph) = pool(&c, 2048);
    let (ah, _, _) = child(&c);
    let f = ok(&c, abi::SYS_MEM_ALLOC, [ph, OWN, 0, 0, 0, 0]);
    let fobj = obj_of::<FrameRangeKObj>(&c, f);
    // Чужая память "только чтение": две страницы, ссылка READ|MAP.
    let g = ok(&c, abi::SYS_MEM_ALLOC, [ph, OWN, 1, 0, 0, 0]);
    let ro = Rights::READ.union(Rights::MAP).bits() as usize;
    let g_ro = ok(&c, abi::SYS_CAP_MINT, [g, OWN, ro, 0, 0, 0]);
    let mut gate_passed = 0;
    let mut stale = 0;
    // Мок аллокатора не переиспользует кадры (4096 на тест): раунды ограничены.
    for _ in 0..2000 {
        if call(&c, abi::SYS_MEM_ANON, [ph, OO, c.aspace, VA, 2 * PAGE, rw()]) != 0 {
            break;
        }
        std::thread::scope(|s| {
            s.spawn(|| {
                let (sc, ctx) = (c.env.syscall(), c.env.ctx(c.task, c.pid));
                let _ = sc.mem_move(&ctx, &[c.aspace, OO | (rw() << 16), ah, VA, DST, 2 * PAGE]);
            });
            s.spawn(|| {
                let (sc, ctx) = (c.env.syscall(), c.env.ctx(c.task, c.pid));
                if sc.mem_unmap(&ctx, &[c.aspace, OWN, VA, PAGE, 0, 0], &mut crate::mock::NoQueue).is_ok() {
                    let _ = sc.mem_map(&ctx, &[f, OWN, c.aspace, OWN, VA, rw()]);
                }
            });
        });
        let fphys = c.env.frames.range_info(fobj).unwrap().0;
        let backed = c.env.procs.with_process_ref(c.pid, |p| p.vm().translate(VirtualAddress::new(VA))).unwrap().is_some_and(|(p, _)| p == fphys);
        if c.env.unmap.site_count(fobj) != 0 && !backed {
            stale += 1;
            // Освободить VA, не трогая запись: MEM_MOVE реестр не чистит.
            // Только сисколлы, состояние реестра руками не подделывается.
            ok(&c, abi::SYS_MEM_MOVE, [c.aspace, OO | (rw() << 16), ah, VA, DST + 64 * PAGE, PAGE]);
            ok(&c, abi::SYS_MEM_UNMAP, [ah, OWN, DST + 64 * PAGE, PAGE, 0, 0]);
            assert_ne!(c.env.unmap.site_count(fobj), 0, "запись пережила и второй перенос");
            ok(&c, abi::SYS_MEM_MAP, [g_ro, abi::CAP_KIND_REF, c.aspace, OWN, VA - PAGE, Rights::READ.bits() as usize]);
            // Верный ответ - CAP_RIGHTS_MISMATCH; иной код значит, что проверка
            // прав пройдена (мок не умеет менять права части отображения).
            if err(&c, abi::SYS_MEM_PROTECT, [c.aspace, OWN, VA, PAGE, rw(), 0]) != code::CAP_RIGHTS_MISMATCH {
                gate_passed += 1;
            }
            ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, OWN, VA - PAGE, 2 * PAGE, 0, 0]);
        }
        for (a, v) in [(c.aspace, VA), (c.aspace, VA + PAGE), (ah, DST), (ah, DST + PAGE)] {
            let _ = call(&c, abi::SYS_MEM_UNMAP, [a, OWN, v, PAGE, 0, 0]);
        }
        c.env.unmap.forget(c.as_obj, VA, 2 * PAGE);
    }
    assert_eq!((stale, gate_passed), (0, 0), "(записей без отображения, MEM_PROTECT RW поверх READ пропущен)");
}


// A protection change must affect both present and future pages, without
// charging any new pages or changing the ownership of the reservation.
#[test]
fn protect_reservation_updates_present_and_future_pages() {
    let c = setup();
    let (p, ph) = pool(&c, 16);
    let read = Rights::READ.bits() as usize;
    ok(&c, abi::SYS_MEM_RESERVE, [ph, OO, c.aspace, VA, 6 * PAGE, rw()]);
    assert!(c.env.syscall().commit_reserved(c.pid, VA + PAGE, true, false));
    assert!(c.env.syscall().commit_reserved(c.pid, VA + 3 * PAGE, true, false));
    let phys_before = c.env.procs.with_process_ref(c.pid, |p|
        p.vm().translate(VirtualAddress::new(VA + PAGE)).unwrap().0
    ).unwrap();
    let usage_before = usage(&c, TG_QUOTA_MEM);
    ok(&c, abi::SYS_MEM_PROTECT, [c.aspace, OWN, VA + PAGE, 4 * PAGE, read, 0]);
    assert_eq!(left(&c, p), 14);
    assert_eq!(usage(&c, TG_QUOTA_MEM), usage_before);
    c.env.procs.with_process_ref(c.pid, |p| {
        assert_eq!(p.reserves().len(), 3);
        assert_eq!(p.reserve_at(VA).unwrap().reserve.rights.bits() as usize, rw());
        assert_eq!(p.reserve_at(VA + 2 * PAGE).unwrap().reserve.rights, Rights::READ);
        assert_eq!(p.reserve_at(VA + 5 * PAGE).unwrap().reserve.rights.bits() as usize, rw());
        let (phys, flags) = p.vm().translate(VirtualAddress::new(VA + PAGE)).unwrap();
        assert_eq!(phys, phys_before);
        assert!(!flags.allows_write());
        assert!(!p.vm().translate(VirtualAddress::new(VA + 3 * PAGE)).unwrap().1.allows_write());
        assert!(p.vm().translate(VirtualAddress::new(VA + 2 * PAGE)).is_none());
    }).unwrap();
    assert!(!c.env.syscall().commit_reserved(c.pid, VA + 2 * PAGE, true, false));
    assert!(c.env.syscall().commit_reserved(c.pid, VA + 2 * PAGE, false, false));
    assert!(c.env.syscall().commit_reserved(c.pid, VA + 5 * PAGE, true, false));
    // Unmap leaves the new reservation rights intact for the next touch.
    ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, OWN, VA + PAGE, PAGE, 0, 0]);
    assert!(!c.env.syscall().commit_reserved(c.pid, VA + PAGE, true, false));
    assert!(c.env.syscall().commit_reserved(c.pid, VA + PAGE, false, false));
    ok(&c, abi::SYS_MEM_PROTECT, [c.aspace, OWN, VA + PAGE, 4 * PAGE, rw(), 0]);
    c.env.procs.with_process_ref(c.pid, |p| assert_eq!(p.reserves().len(), 1)).unwrap();
    ok(&c, abi::SYS_MEM_UNRESERVE, [c.aspace, OWN, VA, 6 * PAGE, 0, 0]);
    assert_eq!(left(&c, p), 16);
}

#[test]
fn protect_reservation_denies_holes_wx_and_retiring_ranges() {
    let c = setup();
    let (_, ph) = pool(&c, 16);
    let read = Rights::READ.bits() as usize;
    let wx = Rights::WRITE.union(Rights::EXEC).bits() as usize;
    ok(&c, abi::SYS_MEM_RESERVE, [ph, OO, c.aspace, VA, 2 * PAGE, rw()]);
    assert!(c.env.syscall().commit_reserved(c.pid, VA, true, false));
    assert_eq!(err(&c, abi::SYS_MEM_PROTECT, [c.aspace, OWN, VA, 3 * PAGE, read, 0]), code::MAP_NOT_MAPPED);
    assert_eq!(err(&c, abi::SYS_MEM_PROTECT, [c.aspace, OWN, VA, PAGE, wx, 0]), code::MAP_PERMISSION_DENIED);
    assert_eq!(err(&c, abi::SYS_MEM_PROTECT, [c.aspace, OWN, VA, PAGE, 0, 0]), code::MAP_PERMISSION_DENIED);
    assert_eq!(err(&c, abi::SYS_MEM_PROTECT, [c.aspace, OWN, VA + 1, PAGE, read, 0]), code::MAP_NOT_ALIGNED);
    assert_eq!(err(&c, abi::SYS_MEM_PROTECT, [c.aspace, OWN, VA, 0, read, 0]), code::MAP_INVALID_LENGTH);
    c.env.procs.with_process(c.pid, |p| {
        assert_eq!(p.reserve_at(VA).unwrap().reserve.rights.bits() as usize, rw());
        assert!(p.vm().translate(VirtualAddress::new(VA)).unwrap().1.allows_write());
    }).unwrap();
    let retiring = c.env.procs.with_process(c.pid, |p| p.begin_unreserve(VA, PAGE).unwrap().unwrap()).unwrap();
    assert_eq!(err(&c, abi::SYS_MEM_PROTECT, [c.aspace, OWN, VA, PAGE, read, 0]), code::MAP_NOT_MAPPED);
    c.env.procs.with_process(c.pid, |p| p.finish_unreserve(&retiring, true)).unwrap();
    assert!(c.env.syscall().commit_reserved(c.pid, VA, true, false));
    // A mixed range, with normal anonymous memory immediately after the
    // reservation, is valid; the untouched reservation page stays absent.
    ok(&c, abi::SYS_MEM_ANON, [ph, OO, c.aspace, VA + 2 * PAGE, PAGE, rw()]);
    ok(&c, abi::SYS_MEM_PROTECT, [c.aspace, OWN, VA, 3 * PAGE, read, 0]);
    c.env.procs.with_process_ref(c.pid, |p| {
        assert!(!p.vm().translate(VirtualAddress::new(VA)).unwrap().1.allows_write());
        assert!(p.vm().translate(VirtualAddress::new(VA + PAGE)).is_none());
        assert!(!p.vm().translate(VirtualAddress::new(VA + 2 * PAGE)).unwrap().1.allows_write());
    }).unwrap();
}

#[test]
fn protect_mixed_range_never_widens_a_frame_cap() {
    let c = setup();
    let (p, ph) = pool(&c, 16);
    let read = Rights::READ.bits() as usize;
    ok(&c, abi::SYS_MEM_RESERVE, [ph, OO, c.aspace, VA, 2 * PAGE, read]);
    let f = ok(&c, abi::SYS_MEM_ALLOC, [ph, OWN, 0, 0, 0, 0]);
    let ro = Rights::READ.union(Rights::MAP).bits() as usize;
    let f_ro = ok(&c, abi::SYS_CAP_MINT, [f, OWN, ro, 0, 0, 0]);
    ok(&c, abi::SYS_MEM_MAP, [f_ro, abi::CAP_KIND_REF, c.aspace, OWN, VA + 2 * PAGE, read]);
    assert_eq!(err(&c, abi::SYS_MEM_PROTECT, [c.aspace, OWN, VA, 3 * PAGE, rw(), 0]), code::CAP_RIGHTS_MISMATCH);
    assert!(!c.env.syscall().commit_reserved(c.pid, VA, true, false));
    assert_eq!(left(&c, p), 15);
    // A completely cold reservation changes rights without committing pages.
    ok(&c, abi::SYS_MEM_PROTECT, [c.aspace, OWN, VA, 2 * PAGE, rw(), 0]);
    assert_eq!(left(&c, p), 15);
    assert!(c.env.syscall().commit_reserved(c.pid, VA, true, false));
    assert_eq!(left(&c, p), 14);
    c.env.procs.with_process_ref(c.pid, |p| {
        assert!(!p.vm().translate(VirtualAddress::new(VA + 2 * PAGE)).unwrap().1.allows_write());
    }).unwrap();
}
