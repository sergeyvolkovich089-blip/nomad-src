//! hlfs-mkfs: создание тома HLFS в файле-образе.
//!
//! Использование:
//!   hlfs-mkfs <image> [--size-mib N] [--cluster-cap-kib N] [--embed FILE]...

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use hlfs::block::file::FileDevice;
use hlfs::consts::{unix_ns_to_hlfs, BLK, CLUSTER_CAP_DEFAULT};
use hlfs::mkfs::{mkfs, MkfsOpts, MkfsInfo};

fn parse_kb(s: &str) -> Option<u32> {
    s.parse::<u32>().ok()
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut image: Option<String> = None;
    let mut size_mib: u64 = 64;
    let mut cap_kib: u32 = CLUSTER_CAP_DEFAULT / 1024;
    let mut embeds: Vec<(String, Vec<u8>)> = Vec::new();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--size-mib" => {
                if let Some(v) = args.next().and_then(|s| s.parse::<u64>().ok()) {
                    size_mib = v;
                } else {
                    eprintln!("--size-mib: ожидается число");
                    return ExitCode::from(2);
                }
            }
            "--cluster-cap-kib" => match args.next().as_deref().and_then(parse_kb) {
                Some(v) => cap_kib = v,
                None => {
                    eprintln!("--cluster-cap-kib: ожидается число (16..4096, степень 2)");
                    return ExitCode::from(2);
                }
            },
            "--embed" => {
                let path = match args.next() {
                    Some(p) => p,
                    None => {
                        eprintln!("--embed: ожидается путь к файлу");
                        return ExitCode::from(2);
                    }
                };
                match std::fs::read(&path) {
                    Ok(data) => {
                        let name = std::path::Path::new(&path)
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| path.clone());
                        embeds.push((name, data));
                    }
                    Err(e) => {
                        eprintln!("не читается {path}: {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            other if image.is_none() => image = Some(other.to_string()),
            other => {
                eprintln!("неизвестный аргумент: {other}");
                return ExitCode::from(2);
            }
        }
    }
    let image = match image {
        Some(p) => p,
        None => {
            eprintln!("использование: hlfs-mkfs <image> [--size-mib N] [--cluster-cap-kib N] [--embed FILE]...");
            return ExitCode::from(2);
        }
    };

    let size_bytes = size_mib * (1 << 20);
    let vol_blocks = size_bytes / BLK as u64;

    // UUID из системной энтропии времени (M0: без внешних зависимостей).
    let mut uuid = [0u8; 16];
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let pid = std::process::id() as u64;
    let mut st = now.as_nanos() as u64 ^ (pid << 32) ^ 0x9E37_79B9_7F4A_7C15;
    for chunk in uuid.chunks_mut(8) {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        let bytes = (st as u64).to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }

    let time_ns = unix_ns_to_hlfs(now.as_nanos());

    let opts = MkfsOpts {
        vol_blocks,
        journal_len_blocks: 0,
        ag_size_blocks: 0,
        cluster_cap: cap_kib * 1024,
        uuid,
        time_ns,
        embed: embeds,
    };

    let mut dev = match FileDevice::create(std::path::Path::new(&image), size_bytes) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("не удалось создать {image}: {e}");
            return ExitCode::from(1);
        }
    };

    match mkfs(&mut dev, &opts) {
        Ok(info) => {
            print_info(&info, &image, size_mib, cap_kib);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("mkfs: {e}");
            ExitCode::FAILURE
        }
    }
}

fn print_info(info: &MkfsInfo, image: &str, size_mib: u64, cap_kib: u32) {
    println!("HLFS {image}: том создан");
    println!(
        "  блоков: {} ({size_mib} МиБ), AG: {} x {} блоков",
        info.vol_blocks, info.ag_count, info.ag_size
    );
    println!(
        "  журнал: {} блоков, cluster_cap: {} КиБ",
        info.journal_len, cap_kib
    );
    println!(
        "  корень: OID {}, таблица объектов: @{}",
        info.root_oid, info.obj_root
    );
    if !info.embedded.is_empty() {
        println!("  файлы:");
        for (name, oid, size) in &info.embedded {
            println!("    {name}  oid={oid}  {size} Б");
        }
    }
}
