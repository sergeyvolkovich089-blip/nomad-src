//! hlfs-fsck: проверка тома. Уровни (§8.5): 0 — метаданные (+`--deep`:
//! все страницы payload), 1 — воспроизведение журнала при монтировании
//! (выполняется всегда), 2 — сверка аллокатора и учёт блоков.
//!
//! Использование: hlfs-fsck <image> [--deep] [--level 2]

use std::process::ExitCode;

use hlfs::block::file::FileDevice;
use hlfs::fsck::{fsck_level0, fsck_level2};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut image: Option<&str> = None;
    let mut deep = false;
    let mut level = 0u8;
    for a in &args {
        match a.as_str() {
            "--deep" => deep = true,
            "--level" | "-l" => level = 2,
            other if image.is_none() => image = Some(other),
            _ => {}
        }
    }
    let image = match image {
        Some(p) => p,
        None => {
            eprintln!("использование: hlfs-fsck <image> [--deep] [--level 2]");
            return ExitCode::from(2);
        }
    };

    // Монтирование с воспроизведением журнала (§8.3) требует записи
    // образов по местам — открываем на запись; при отказе падаем явно.
    let dev = match FileDevice::open(std::path::Path::new(image), false) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("не удалось открыть {image} на запись: {e}");
            eprintln!("(воспроизведение журнала требует записи; образ без");
            eprintln!(" незафиксированных транзакций можно проверить на чтение)");
            return ExitCode::from(1);
        }
    };

    let rep = if level >= 2 {
        fsck_level2(dev)
    } else {
        fsck_level0(dev, deep)
    };
    if level >= 2 {
        println!("fsck уровень 2: суперблоки, журнал (replay), AG-деревья, учёт блоков, I7");
    }
    print!("{}", rep.summary());
    if rep.healthy() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
