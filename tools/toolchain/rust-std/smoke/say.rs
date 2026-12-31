//! say.c in Rust (lib/libc/tests/say.c).
use std::io::{Write, stdin, stdout};
use std::process::Command;
use std::thread;
use std::time::Duration;

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    match words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["many"] => {
            // Two threads: the lines stay whole.
            thread::scope(|s| {
                for name in ["a", "b"] {
                    s.spawn(move || (1..=1500).for_each(|i| println!("say-rust {name} {i:4} {}", ".".repeat(40))));
                }
            });
            println!("say-rust: 3000 lines");
        }
        ["dies"] => {
            println!("say-rust: the last words");
            panic!("as asked");
        }
        // Two threads: one prints while the other waits for the user.
        ["asks"] => {
            thread::spawn(|| {
                for i in 1.. {
                    thread::sleep(Duration::from_secs(2));
                    println!("say-rust: second {}", 2 * i);
                }
            });
            loop {
                print!("say-rust: a line? ");
                let _ = stdout().flush();
                let mut line = String::new();
                match stdin().read_line(&mut line) {
                    Ok(0) => break,
                    read => println!("say-rust: {read:?} {:?}", line.trim_end()),
                }
            }
            println!("say-rust: the end of the input");
        }
        ["starts", program, ref arguments @ ..] => {
            println!("say-rust: before");
            let ended = Command::new(program).args(arguments).status();
            println!("say-rust: after, {ended:?}");
        }
        // Gone before the program it started.
        ["leaves", program, ref arguments @ ..] => {
            let started = Command::new(program).args(arguments).spawn();
            println!("say-rust: leaves, started: {}", started.is_ok());
        }
        // The first one ends while the others still write.
        ["crowd", program] => {
            let all: Vec<_> = (0..4).map(|_| Command::new(program).spawn()).collect();
            let ended = all.into_iter().filter(|c| c.as_ref().is_ok()).map(|c| c.unwrap().wait()).filter(|e| e.is_ok());
            println!("say-rust: {} of 4 ended", ended.count());
        }
        _ => {
            println!("say-rust: stdout");
            eprintln!("say-rust: stderr");
            print!("say-rust: no end");
        }
    }
}
