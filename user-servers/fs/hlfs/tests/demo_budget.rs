//! The mount's allocation budget — the FS-smoke's pool sizing
//! witness: peak live bytes while mounting the shipped demo volume
//! (srv-fs's pool grant is `pool_pages` × 4 KiB — the config's 1024
//! pages = 4 MiB; the mount must fit inside it with the ConstFs world
//! still living).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

struct Counting;

// SAFETY: the counting wrapper delegates to `System`, the std
// allocator's own contract (null on failure, the layout's own
// bookkeeping).
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() {
            let live = LIVE.fetch_add(l.size(), Ordering::Relaxed) + l.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), Ordering::Relaxed);
        System.dealloc(p, l)
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

use hlfs::block::file::FileDevice;
use hlfs::volume::Volume;

#[test]
fn mount_peak_budget() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("demo/demo.hfs");
    let dev = FileDevice::open(&path, true).expect("open demo.hfs");
    let mut vol = Volume::mount(dev).expect("mount demo.hfs (после смены формата: cargo run -p hlfs --example make_demo)");
    let root = vol.root_oid();
    let obj = vol.lookup(root, b"pattern.bin").expect("lookup");
    let mut page = vec![0u8; 4096];
    vol.read(obj.oid, 0, &mut page).expect("read@0");

    let peak = PEAK.load(Ordering::Relaxed);
    let live = LIVE.load(Ordering::Relaxed);
    println!("mount peak: {peak} bytes ({} KiB), live after: {live}", peak / 1024);
    // The smoke's pool grant: 1024 pages = 4 MiB (config.json's
    // srv-fs.pool_pages) — the mount must fit, the ConstFs world and
    // the server's own tables share the same purse.
    assert!(peak < 4 * 1024 * 1024, "mount peak {peak} over the 4 MiB purse");
}
