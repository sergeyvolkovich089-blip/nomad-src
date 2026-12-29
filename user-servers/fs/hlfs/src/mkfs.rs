//! mkfs (ФТ-10): создать том HLFS на блочном устройстве.
//! mkfs — генератор образа: пишет структуры напрямую (не через журнал),
//! данные раньше метаданных, суперблокы последними, в конце FLUSH (§4.9).
//! Деревья аллокатора строятся начальными: всё свободное место AG,
//! минус острова суперблоков и минус выделенное mkfs (M2).

use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::cluster::{page_crc_of, Group, GroupEntry};
use crate::format::dir::{pack_resident, DirEntryRec};
use crate::format::extent::{Extent, Place as At};
use crate::format::head::{Head, Hlp1Block, MiniHead};
use crate::format::objects::{Hlt1Leaf, ObjEntry};
use crate::format::superblock::Superblock;
use crate::allocator::{Allocator, Place};
use crate::index::TermIndex;
use alloc::string::String;
use alloc::vec::Vec;

/// Параметры создания тома.
pub struct MkfsOpts {
    pub vol_blocks: u64,
    /// 0 = по умолчанию (min(64 МиБ, том/8), но не меньше
    /// [`JOURNAL_MIN_BLOCKS`]); меньше просят только тесты.
    pub journal_len_blocks: u64,
    /// 0 = по умолчанию (1 ГиБ, но не больше половины данных).
    pub ag_size_blocks: u64,
    pub cluster_cap: u32,
    pub uuid: [u8; 16],
    pub time_ns: u64,
    /// Файлы, помещаемые в корень (name, data).
    pub embed: Vec<(String, Vec<u8>)>,
}

pub struct MkfsInfo {
    pub vol_blocks: u64,
    pub ag_size: u64,
    pub ag_count: u32,
    pub journal_len: u64,
    pub cluster_cap: u32,
    pub obj_root: u64,
    pub root_oid: u64,
    pub embedded: Vec<(String, u64, u64)>, // имя, oid, размер
}

pub fn mkfs<D: BlockDevice>(dev: &mut D, opts: &MkfsOpts) -> HlfsResult<MkfsInfo> {
    make(dev, opts, false)
}

/// То же для UUID, которого ещё не носил ни один том (только что взят у
/// генератора случайных чисел): прежний журнал ему чужой, и кольцо не
/// перечитывается. Десятки мегабайт чтения — секунды на медленном носителе.
pub fn mkfs_fresh<D: BlockDevice>(dev: &mut D, opts: &MkfsOpts) -> HlfsResult<MkfsInfo> {
    make(dev, opts, true)
}

/// Самый длинный прогон кольца за раз: 1 МиБ.
const RING_RUN: u64 = 256;

/// В кольце `ring` не остаётся транзакции, которая могла бы стать первой у
/// нового тома (§4.9). У нового UUID чужие они все, хватает начала кольца.
/// Иначе — нули до конца, если там не они: после первого ненулевого прогона
/// уже не читаем, чередование чтения и записи стоит диску оборота на каждый
/// прогон.
fn clear_ring<D: BlockDevice>(dev: &mut D, ring: core::ops::Range<u64>, fresh: bool) -> HlfsResult<()> {
    let zero = alloc::vec![0u8; RING_RUN as usize * BLK];
    let ring = if fresh { ring.start..ring.end.min(ring.start + 2) } else { ring };
    let (mut at, mut dirty) = (ring.start, fresh);
    let mut old = if fresh { Vec::new() } else { zero.clone() };
    while at < ring.end {
        let n = (ring.end - at).min(RING_RUN);
        let bytes = n as usize * BLK;
        if !dirty {
            dev.read_blocks(at, &mut old[..bytes])?;
            dirty = old[..bytes] != zero[..bytes];
        }
        if dirty {
            dev.write_blocks(at, &zero[..bytes])?;
        }
        at += n;
    }
    dev.flush()
}

fn make<D: BlockDevice>(dev: &mut D, opts: &MkfsOpts, fresh: bool) -> HlfsResult<MkfsInfo> {
    // ---- геометрия ---------------------------------------------------------
    let vol = opts.vol_blocks;
    let jl = if opts.journal_len_blocks != 0 {
        opts.journal_len_blocks.max(JOURNAL_FLOOR_BLOCKS)
    } else {
        (vol / 8).min(JOURNAL_DEFAULT_BLOCKS).max(JOURNAL_MIN_BLOCKS)
    };
    // Журнал кратен 16: AG начинается с ровной границы.
    let journal_len = (jl + 15) / 16 * 16;
    if vol <= JOURNAL_OFF + journal_len + 1024 {
        return Err(HlfsError::Inval(alloc::format!(
            "том слишком мал: {vol} блоков"
        )));
    }
    let ag0 = JOURNAL_OFF + journal_len;
    let usable = vol - ag0;
    let ag_size = if opts.ag_size_blocks != 0 {
        opts.ag_size_blocks
    } else {
        ag_default_blocks().min(usable)
    };
    if ag_size < 1024 {
        return Err(HlfsError::Inval("ag_size слишком мал".into()));
    }
    let ag_count = div_ceil(usable, ag_size) as u32;
    let cap = if opts.cluster_cap != 0 {
        opts.cluster_cap
    } else {
        CLUSTER_CAP_DEFAULT
    };
    if !cluster_cap_valid(cap) {
        return Err(HlfsError::Inval(alloc::format!("cluster_cap {cap}")));
    }
    if dev.nblocks() < vol {
        return Err(HlfsError::Inval(alloc::format!(
            "устройство {} блоков < том {vol}",
            dev.nblocks()
        )));
    }
    let (a_lba, c_lba, b_lba) = Superblock::copies(vol);

    // ---- начальный аллокатор: AG с полным свободным местом -----------------
    // Острова суперблоков C и B изымаются из выделения (§4.8).
    let mut alloc = Allocator::empty();
    for i in 0..ag_count as u64 {
        let base = ag0 + i * ag_size;
        if base >= vol {
            break;
        }
        let end = (base + ag_size).min(vol);
        // [base+1, end) минус C/B.
        let mut segs: Vec<(u64, u64)> = Vec::new();
        let mut lo = base + 1;
        for &isl in &[c_lba, b_lba] {
            if isl > lo && isl < end {
                segs.push((lo, isl - lo));
                lo = isl + 1;
            }
        }
        if lo < end {
            segs.push((lo, end - lo));
        }
        let ag = crate::allocator::AgAlloc::new_with_free(i as u32, base, end, segs);
        alloc.ags.push(ag);
    }
    let root_hint = ag0; // всё метаданные тома — в AG корня (AG0)

    // ---- размещение метаданных ----------------------------------------------
    let place = Place::Near(root_hint);
    let hlt1_lba = alloc.alloc_run(&place, 1, 0)?;
    let root_head_lba = alloc.alloc_run(&place, 1, 0)?;
    let hlp1_lba = alloc.alloc_run(&place, 1, 0)?;

    // ---- план встраиваемых файлов -------------------------------------------
    struct Planned {
        name: String,
        oid: u64,
        size: u64,
        head_lba: u64,
        groups: Vec<PlannedGroup>,
    }
    struct PlannedGroup {
        group_lba: u64,
        payload_lba: u64,
        pages: u64,
        clusters: u32,
        last_len: u32,
        data_off: usize, // смещение в данных файла
        data_len: usize,
    }
    let mut planned: Vec<Planned> = Vec::new();
    let mut next_oid = OID_FIRST_FREE;
    let kmax = group_k_max(cap);
    for (name, data) in &opts.embed {
        DirEntryRec::validate_name(name.as_bytes())?;
        if planned.iter().any(|p| p.name == *name) {
            return Err(HlfsError::Inval(alloc::format!("дубликат имени: {name}")));
        }
        if data.len() as u64 > MAX_FILE_BYTES {
            return Err(HlfsError::Inval("embed: файл больше предела".into()));
        }
        let oid = next_oid;
        next_oid += 1;
        let len = data.len() as u64;
        if len <= RESIDENT_MAX as u64 {
            let head_lba = alloc.alloc_run(&place, 1, 0)?;
            planned.push(Planned {
                name: name.clone(),
                oid,
                size: len,
                head_lba,
                groups: Vec::new(),
            });
        } else {
            // Разбивка на группы HLG1 по K кластеров (§4.4).
            let clusters_total = div_ceil(len, cap as u64) as u64;
            let mut groups: Vec<PlannedGroup> = Vec::new();
            let mut coff = 0u64; // смещение в кластерах
            let mut doff = 0usize; // смещение в байтах
            while coff < clusters_total {
                let k = (clusters_total - coff).min(kmax as u64) as u32;
                let clen_last = if len % cap as u64 != 0
                    && coff + k as u64 == clusters_total
                {
                    (len % cap as u64) as u32
                } else {
                    0
                };
                // страниц payload группы
                let mut pages = 0u64;
                for i in 0..k as u64 {
                    let clen = if clen_last != 0 && i + 1 == k as u64 {
                        clen_last as u64
                    } else {
                        cap as u64
                    };
                    pages += div_ceil(clen, BLK as u64);
                }
                let need = 1 + pages; // заголовок + payload подряд
                let run = alloc.alloc_run(&place, need, 0)?;
                let group_lba = run;
                let payload_lba = run + 1;
                let dlen = (k as u64 * cap as u64).min(len - doff as u64) as usize;
                groups.push(PlannedGroup {
                    group_lba,
                    payload_lba,
                    pages,
                    clusters: k,
                    last_len: clen_last,
                    data_off: doff,
                    data_len: dlen,
                });
                doff += dlen;
                coff += k as u64;
            }
            let head_lba = alloc.alloc_run(&place, 1, 0)?;
            planned.push(Planned {
                name: name.clone(),
                oid,
                size: len,
                head_lba,
                groups,
            });
        }
    }

    // ---- записи каталога корня (сортировка по hash, §4.7) -------------------
    let mut dir_entries: Vec<DirEntryRec> = Vec::new();
    for p in &planned {
        dir_entries.push(DirEntryRec::new(
            p.oid,
            KIND_FILE as u8,
            p.name.as_bytes(),
            &opts.uuid,
        )?);
    }
    dir_entries.sort_by(|a, b| (a.hash, &a.name).cmp(&(b.hash, &b.name)));

    // ---- индекс (0.4, §13): сеяние имён встроенных файлов ----------------
    // Зеркало — объект OID 5. Сеются имена (содержимое — лениво: первый
    // барьер токенизирует и перепишет зеркало). Сериализация ≤ RESIDENT_MAX
    // — полная голова с resident-данными; больше (не бывает с именами
    // ≤ HLT1_ENTRIES файлов) — мини-голова с пустым зеркалом, первое
    // монтирование перестроит.
    let mut seed_index = TermIndex::new();
    for p in &planned {
        seed_index.note_create(p.oid, OID_ROOT, p.name.as_bytes(), KIND_FILE as u8, &[]);
    }
    let seed = seed_index.serialize(&[]).unwrap_or_default();
    let index_resident = seed.len() <= RESIDENT_MAX;
    let index_head_lba = if index_resident {
        Some(alloc.alloc_run(&place, 1, 0)?)
    } else {
        None
    };

    // ---- объекты 2..4 (+ 5 при пустом зеркале): мини-головы в одном HLP1 --
    let sys_head = |oid: u64| Head::new_file(oid, 1);
    let mut mini_slots: Vec<MiniHead> = Vec::new();
    let sys_oids = [OID_DEFECTS, OID_TYPES, OID_KEYS];
    for (i, oid) in sys_oids.iter().enumerate() {
        let h = sys_head(*oid);
        let mut m = MiniHead::from_head(&h, i as u8)?;
        m.self_block_lba = hlp1_lba;
        mini_slots.push(m);
    }
    if !index_resident {
        let mut h = sys_head(OID_INDEX);
        h.size = 0;
        let mut m = MiniHead::from_head(&h, 3)?;
        m.self_block_lba = hlp1_lba;
        mini_slots.push(m);
    }
    let bitmap = if index_resident { 0b0111u32 } else { 0b1111u32 };
    let hlp1 = Hlp1Block {
        self_lba: hlp1_lba,
        bitmap,
        slots: mini_slots,
    };

    // ---- записи таблицы объектов --------------------------------------------
    let mut entries: Vec<ObjEntry> = Vec::new();
    entries.push(ObjEntry {
        oid: OID_ROOT,
        lba: root_head_lba,
        slot: 0,
        gen: 1,
        kind: KIND_DIR as u8,
        dropping: false,
    });
    for (i, oid) in sys_oids.iter().enumerate() {
        entries.push(ObjEntry {
            oid: *oid,
            lba: hlp1_lba,
            slot: i as u8,
            gen: 1,
            kind: KIND_FILE as u8,
            dropping: false,
        });
    }
    // Зеркало индекса (OID 5): полная голова с сеяной сериализацией
    // или мини-голова (слот 3) с пустым зеркалом.
    entries.push(ObjEntry {
        oid: OID_INDEX,
        lba: index_head_lba.unwrap_or(hlp1_lba),
        slot: if index_resident { 0 } else { 3 },
        gen: 1,
        kind: KIND_FILE as u8,
        dropping: false,
    });
    for p in &planned {
        entries.push(ObjEntry {
            oid: p.oid,
            lba: p.head_lba,
            slot: 0,
            gen: 1,
            kind: KIND_FILE as u8,
            dropping: false,
        });
    }
    entries.sort_by_key(|e| e.oid);
    if entries.len() > HLT1_ENTRIES {
        return Err(HlfsError::Inval(
            "слишком много объектов для одного листа HLT1".into(),
        ));
    }

    // ---- ЗАПИСЬ: данные → метаданные → суперблоки (§4.9) --------------------

    // 1. Payload групп (данные раньше метаданных).
    for (idx, p) in planned.iter().enumerate() {
        if p.groups.is_empty() {
            continue;
        }
        let data = &opts.embed[idx].1;
        for g in &p.groups {
            let mut gbuf = [0u8; BLK];
            let mut gents: Vec<GroupEntry> = Vec::new();
            for i in 0..g.clusters as u64 {
                let clen = if g.last_len != 0 && i + 1 == g.clusters as u64 {
                    g.last_len as u64
                } else {
                    cap as u64
                };
                gents.push(GroupEntry {
                    logical_off: (g.data_off as u64) + i * cap as u64,
                    len: clen as u32,
                    lba: 0,
                    prev_ver: 0,
                    flags: 0,
                });
            }
            Group::build(&mut gbuf, p.oid, 1, g.payload_lba, &gents, 0, 0)?;
            let mut page = 0u64;
            let mut off = g.data_off;
            let end = g.data_off + g.data_len;
            while off < end {
                let mut pbuf = [0u8; BLK];
                let n = (end - off).min(BLK);
                pbuf[..n].copy_from_slice(&data[off..off + n]);
                dev.write_block(g.payload_lba + page, &pbuf, false)?;
                Group::set_page_crc_in_buf(
                    &mut gbuf,
                    gents.len(),
                    page,
                    page_crc_of(&pbuf, n),
                );
                page += 1;
                off += n;
            }
            if page != g.pages {
                return Err(HlfsError::Corrupt("mkfs: подсчёт страниц".into()));
            }
            Group::seal(&mut gbuf);
            dev.write_block(g.group_lba, &gbuf, false)?;
        }
    }
    dev.flush()?;

    // 2. Головы объектов.
    for (idx, p) in planned.iter().enumerate() {
        let data = &opts.embed[idx].1;
        let mut head = Head::new_file(p.oid, 1);
        head.self_lba = p.head_lba;
        head.size = p.size;
        head.cap = cap;
        head.mtime = opts.time_ns;
        head.ctime = opts.time_ns;
        if p.groups.is_empty() {
            head.flags = HEAD_RESIDENT;
            let mut area = [0u8; RESIDENT_MAX];
            area[..data.len()].copy_from_slice(data);
            head.resident = area;
        } else {
            for g in &p.groups {
                let place = At::Group { lba: g.group_lba, at: g.payload_lba, first: 0, total: g.pages as u16 };
                head.extents.push(Extent { pages: g.pages as u32, born: 1, place });
            }
            if head.extents.len() > FULL_EXTS {
                return Err(HlfsError::Inval(alloc::format!("embed: {} больше, чем кладёт mkfs", p.name)));
            }
        }
        let mut hbuf = [0u8; BLK];
        head.pack_into(&mut hbuf);
        dev.write_block(p.head_lba, &hbuf, false)?;
    }
    // Голова корня: каталог resident.
    let mut root = Head::new_file(OID_ROOT, 1);
    root.kind = KIND_DIR;
    root.flags = HEAD_RESIDENT;
    root.self_lba = root_head_lba;
    root.mtime = opts.time_ns;
    root.ctime = opts.time_ns;
    root.cap = cap;
    pack_resident(&dir_entries, &mut root.resident)?;
    let mut rbuf = [0u8; BLK];
    root.pack_into(&mut rbuf);
    dev.write_block(root_head_lba, &rbuf, false)?;

    // Зеркало индекса: полная голова с сеяной сериализацией (§13).
    if let Some(lba) = index_head_lba {
        let mut ih = Head::new_file(OID_INDEX, 1);
        ih.self_lba = lba;
        ih.flags = HEAD_RESIDENT;
        ih.size = seed.len() as u64;
        ih.cap = cap;
        ih.mtime = opts.time_ns;
        ih.ctime = opts.time_ns;
        ih.resident[..seed.len()].copy_from_slice(&seed);
        let mut ibuf = [0u8; BLK];
        ih.pack_into(&mut ibuf);
        dev.write_block(lba, &ibuf, false)?;
    }

    // Блок мини-голов.
    let mut mbuf = [0u8; BLK];
    hlp1.pack_into(&mut mbuf);
    dev.write_block(hlp1_lba, &mbuf, false)?;

    // 3. Таблица объектов.
    let hlt = Hlt1Leaf {
        self_lba: hlt1_lba,
        next_lba: 0,
        entries,
    };
    let mut tbuf = [0u8; BLK];
    hlt.pack_into(&mut tbuf);
    dev.write_block(hlt1_lba, &tbuf, false)?;

    // 4. Деревья аллокатора и заголовки AG (все выделения уже учтены).
    let ag_images = alloc.take_images()?;
    for &(lba, ref buf) in &ag_images {
        let mut b = [0u8; BLK];
        b.copy_from_slice(buf);
        dev.write_block(lba, &b, false)?;
    }
    dev.flush()?;

    // 5. Кольцо журнала.
    clear_ring(dev, JOURNAL_OFF..ag0, fresh)?;

    // 6. Суперблоки A → C → B.
    let sb = Superblock {
        incompat: INCOMPAT_LOG | INCOMPAT_PAGED,
        ro_compat: 0,
        compat: 0,
        uuid: opts.uuid,
        vol_blocks: vol,
        ag_size,
        journal_off: JOURNAL_OFF,
        journal_len,
        obj_root: hlt1_lba,
        root_oid: OID_ROOT,
        generation: 1,
        mount_count: 0,
        state: SB_CLEAN,
        oid_next: next_oid,
        cluster_cap: cap,
        ag_count,
        sb_c_lba: c_lba,
        log_tail: JOURNAL_OFF + 1,
        log_txn: 1,
        log_prev: 0,
        ledger: Default::default(),
    };
    let mut sbuf = [0u8; BLK];
    sb.pack_into(&mut sbuf);
    dev.write_block(a_lba, &sbuf, true)?;
    dev.write_block(c_lba, &sbuf, true)?;
    dev.write_block(b_lba, &sbuf, true)?;
    dev.flush()?;

    let _ = a_lba;
    Ok(MkfsInfo {
        vol_blocks: vol,
        ag_size,
        ag_count,
        journal_len,
        cluster_cap: cap,
        obj_root: hlt1_lba,
        root_oid: OID_ROOT,
        embedded: planned
            .iter()
            .map(|p| (p.name.clone(), p.oid, p.size))
            .collect(),
    })
}
