use std::env;
use std::fs;
use std::process::ExitCode;

use srv_fs::mounts::{self, Mount};

const USAGE: &str = "usage: fs-mount-table OUTPUT [POINT PROVIDER ROOT]...";

fn main() -> ExitCode {
    if let Err(error) = run() {
        eprintln!("fs-mount-table: {error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let output = args.next().ok_or(USAGE)?;
    if output == "--help" || output == "-h" {
        println!("{USAGE}");
        return Ok(());
    }
    let args: Vec<_> = args.collect();
    let triples = args.chunks_exact(3);
    if !triples.remainder().is_empty() {
        return Err("each entry requires POINT PROVIDER ROOT".into());
    }
    let points: Vec<_> = triples
        .clone()
        .map(|fields| {
            fields[0]
                .strip_prefix("//")
                .map_or_else(|| fields[0].clone(), |suffix| format!("/{suffix}"))
        })
        .collect();
    let rows: Vec<_> = points
        .iter()
        .zip(triples)
        .map(|(point, fields)| Mount {
            point,
            provider: &fields[1],
            root: &fields[2],
        })
        .collect();
    let data = mounts::encode(&rows)?;
    fs::write(&output, data).map_err(|error| format!("{output}: {error}"))
}
