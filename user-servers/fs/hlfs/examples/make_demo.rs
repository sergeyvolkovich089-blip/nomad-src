//! Демонстрационный том `demo/demo.hfs`: 16 МиБ, один файл `pattern.bin`.
//! UUID, время и содержимое постоянны — образ воспроизводим. Пересоздать
//! после смены формата на носителе:
//!
//!   cargo run -p hlfs --example make_demo

use hlfs::block::file::FileDevice;
use hlfs::consts::BLK;
use hlfs::mkfs::{mkfs, MkfsOpts};

const SIZE: u64 = 16 << 20;
const PATTERN_LEN: usize = 600_000;

fn main() {
    // Период 251 взаимно прост со страницей; нулей нет — дыру или
    // непрочитанную страницу с содержимым не спутать.
    let pattern: Vec<u8> = (0..PATTERN_LEN)
        .map(|i| match (31 * i + 8) % 251 {
            0 => 251,
            v => v as u8,
        })
        .collect();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("demo/demo.hfs");
    let mut dev = FileDevice::create(&path, SIZE).expect("create demo.hfs");
    mkfs(
        &mut dev,
        &MkfsOpts {
            vol_blocks: SIZE / BLK as u64,
            journal_len_blocks: 0,
            ag_size_blocks: 0,
            cluster_cap: 0,
            uuid: *b"HLFS demo volume",
            time_ns: 1_500_000_000_000_000_000,
            embed: vec![("pattern.bin".into(), pattern)],
        },
    )
    .expect("mkfs");
    println!("{}", path.display());
}
