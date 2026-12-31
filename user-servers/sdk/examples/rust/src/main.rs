//! std on Nomad: files, processes and the network as anywhere else, and
//! the shell's window: `println!` writes lines there, nomad-pad the rest.
use nomad_pad::{Answer, Pad, Style};

fn main() -> std::io::Result<()> {
    let Some(pad) = Pad::open() else {
        println!("hello-rust: started without a window");
        return Ok(());
    };
    pad.text(Style::Strong, "Hello from Rust");

    let mut rows = Vec::new();
    for entry in std::fs::read_dir("/system")? {
        let entry = entry?;
        rows.push(vec![entry.file_name().display().to_string(), entry.metadata()?.len().to_string()]);
    }
    pad.table(&["name", "bytes"], &[1], &rows);

    if let Answer::Line(host) = pad.ask("a host to look up (Escape: none): ", false) {
        // Needs the service `net` in the manifest.
        match std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), 443)) {
            Ok(found) => {
                for address in found {
                    pad.text(Style::Ok, &address.ip().to_string());
                }
            }
            Err(e) => {
                pad.text(Style::Error, &e.to_string());
            }
        }
    }
    Ok(())
}
