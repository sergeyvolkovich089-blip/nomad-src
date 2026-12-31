//! hlfs-mktree: a fresh HLFS volume holding a copy of a host directory
//! tree (the system partition of a boot medium).
//!
//! Usage:
//!   hlfs-mktree <image> <dir> [--size-mib N]
//!
//! Directories are created before their contents, entries in name order
//! (the image is reproducible for the same tree). Every file is its own
//! transaction, checkpointed at once, so a large tree never outgrows the
//! journal. Symlinks and special files are refused: a system tree holds
//! directories and regular files only.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use hlfs::block::file::FileDevice;
use hlfs::consts::{unix_ns_to_hlfs, BLK, CLUSTER_CAP_DEFAULT};
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut positional = Vec::new();
    let mut size_mib: u64 = 64;
    while let Some(a) = args.next() {
        if a == "--size-mib" {
            match args.next().and_then(|s| s.parse::<u64>().ok()) {
                Some(v) => size_mib = v,
                None => {
                    eprintln!("--size-mib: expected a number");
                    return ExitCode::from(2);
                }
            }
        } else {
            positional.push(a);
        }
    }
    let [image, dir] = positional.as_slice() else {
        eprintln!("usage: hlfs-mktree <image> <dir> [--size-mib N]");
        return ExitCode::from(2);
    };
    match run(Path::new(image), Path::new(dir), size_mib) {
        Ok(files) => {
            println!("HLFS {image}: {files} files from {dir} ({size_mib} MiB)");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("hlfs-mktree: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(image: &Path, dir: &Path, size_mib: u64) -> Result<usize, String> {
    let size_bytes = size_mib << 20;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let time_ns = unix_ns_to_hlfs(now.as_nanos());
    // The volume id: derived from the time, like hlfs-mkfs.
    let mut uuid = [0u8; 16];
    let mut st = now.as_nanos() as u64 ^ 0x9E37_79B9_7F4A_7C15;
    for chunk in uuid.chunks_mut(8) {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        chunk.copy_from_slice(&st.to_le_bytes()[..chunk.len()]);
    }
    let opts = MkfsOpts {
        vol_blocks: size_bytes / BLK as u64,
        journal_len_blocks: 0,
        ag_size_blocks: 0,
        cluster_cap: CLUSTER_CAP_DEFAULT,
        uuid,
        time_ns,
        embed: Vec::new(),
    };
    {
        let dev = FileDevice::create(image, size_bytes).map_err(|e| format!("create {}: {e}", image.display()))?;
        // Nobody reads the image before it is done: one sync, at the end.
        let mut dev = dev.without_barriers();
        mkfs(&mut dev, &opts).map_err(|e| format!("mkfs: {e}"))?;
    }
    let dev = FileDevice::open(image, false).map_err(|e| format!("open {}: {e}", image.display()))?;
    let mut vol = Volume::mount(dev.without_barriers()).map_err(|e| format!("mount: {e}"))?;
    vol.set_time(time_ns);
    let mut files = 0;
    copy_dir(&mut vol, dir, "", &mut files)?;
    vol.commit().map_err(|e| format!("commit: {e}"))?;
    vol.dev.finish().map_err(|e| format!("sync {}: {e}", image.display()))?;
    Ok(files)
}

fn copy_dir(vol: &mut Volume<FileDevice>, host: &Path, at: &str, files: &mut usize) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(host)
        .map_err(|e| format!("{}: {e}", host.display()))?
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", host.display()))?;
    entries.sort();
    for path in entries {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("{}: the name is not UTF-8", path.display()))?;
        let target = format!("{at}/{name}");
        let meta = std::fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.is_dir() {
            vol.mkdir(&target).map_err(|e| format!("mkdir {target}: {e}"))?;
            vol.commit().map_err(|e| format!("commit: {e}"))?;
            copy_dir(vol, &path, &target, files)?;
        } else if meta.is_file() {
            let data = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            vol.create(&target, &data).map_err(|e| format!("create {target}: {e}"))?;
            vol.commit().map_err(|e| format!("commit: {e}"))?;
            *files += 1;
        } else {
            return Err(format!("{}: only directories and regular files", path.display()));
        }
    }
    Ok(())
}
