//! `agent`: Claude in the system. It talks to the Messages API over its
//! own connection, works with files and programs through the tools of
//! tools.rs, and asks the user before anything that changes the system.
//!
//! The same program runs on a Linux host with a plain terminal, which is
//! how the conversation is tested without the system.
#![cfg_attr(target_os = "nomad", feature(nomad_ext, rustc_private))]

mod agent;
mod block;
mod http1;
#[cfg_attr(target_os = "nomad", path = "nomad.rs")]
#[cfg_attr(not(target_os = "nomad"), path = "host.rs")]
mod platform;
#[cfg(test)]
mod scenes;
mod tools;
mod transport;
mod ui;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anthropic::Client;
use anthropic::types::beta::messages::BetaEffortLevel;

use agent::{Agent, End, User};
use block::{Timer, block_on};
use transport::Transport;
use ui::{Input, Style, Ui};

const MODEL: &str = "claude-opus-5-6";
const PROBE: &str = "https://api.anthropic.com/v1/models";
const HELP: &str = "\
agent [--model ID] [--effort low|medium|high|xhigh|max] [--url URL] [MESSAGE...]
agent --probe [URL]   check the network, the connection and the certificate

While Claude works you can go on typing: it reads your line at its next
step. Escape stops it. A line that ends with \\ goes on in the next one.
/new    start a new conversation; what you allowed is forgotten
/help   this text
/exit   leave";

struct Options {
    model: String,
    effort: BetaEffortLevel,
    url: Option<String>,
    first: String,
}

enum Order {
    Talk(Options),
    Probe(String),
    Help,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Order, String> {
    let mut o =
        Options { model: MODEL.into(), effort: BetaEffortLevel::Medium, url: None, first: String::new() };
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--model" => o.model = value()?,
            "--url" => o.url = Some(value()?),
            "--effort" => {
                o.effort = match value()?.as_str() {
                    "low" => BetaEffortLevel::Low,
                    "medium" => BetaEffortLevel::Medium,
                    "high" => BetaEffortLevel::High,
                    "xhigh" => BetaEffortLevel::XHigh,
                    "max" => BetaEffortLevel::Max,
                    other => return Err(format!("no effort {other:?}")),
                }
            }
            "--probe" => return Ok(Order::Probe(args.next().unwrap_or_else(|| PROBE.into()))),
            "--help" | "-h" => return Ok(Order::Help),
            _ if arg.starts_with("--") => return Err(format!("no option {arg}")),
            _ => {
                o.first = std::iter::once(arg).chain(args).collect::<Vec<_>>().join(" ");
                break;
            }
        }
    }
    Ok(Order::Talk(o))
}

fn main() -> ExitCode {
    let Some(screen) = platform::screen() else {
        eprintln!("agent: start it from the shell, it needs a window to talk in");
        return ExitCode::FAILURE;
    };
    let order = match parse(std::env::args().skip(1)) {
        Ok(order) => order,
        Err(why) => {
            screen.text(Style::Error, &format!("agent: {why}"));
            screen.text(Style::Normal, HELP);
            return ExitCode::from(2);
        }
    };
    match order {
        Order::Help => {
            screen.text(Style::Normal, HELP);
            ExitCode::SUCCESS
        }
        Order::Probe(url) => {
            screen.text(Style::Dim, &format!("asking {url} without a key"));
            match transport::probe(&url) {
                Ok((status, size)) => {
                    screen.text(Style::Ok, &format!("connected: HTTP {status}, {size} bytes"));
                    ExitCode::SUCCESS
                }
                Err(why) => {
                    screen.text(Style::Error, &format!("no connection: {why}"));
                    ExitCode::FAILURE
                }
            }
        }
        Order::Talk(options) => {
            let (ui, answers) = Ui::new(screen);
            let code = block_on(talk(options, User::new(ui, answers)));
            if let Some(dir) = platform::scratch() {
                // It is in memory: what stays goes at the restart.
                let _ = std::fs::remove_dir_all(dir);
            }
            code
        }
    }
}

fn client(key: String, url: Option<&str>) -> anthropic::Result<Client> {
    let mut builder = Client::builder()
        .api_key(key)
        .http_client(Transport::new())
        .async_sleep(Timer)
        // Emulators and slow links take their time over the certificates.
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(180));
    if let Some(url) = url {
        builder = builder.base_url(url);
    }
    Ok(builder.build()?)
}

/// The key lives in this program's memory and nowhere else. It is tried
/// at once: later a line of the conversation would stand on the screen,
/// where a new key would be typed in the open.
async fn sign_in(user: &mut User, options: &Options) -> Option<Client> {
    loop {
        let key = match user.secret("API key: ").await {
            Input::Line(key) if !key.trim().is_empty() => key.trim().to_owned(),
            Input::Line(_) => continue,
            Input::Escape | Input::Gone => return None,
        };
        let client = match client(key, options.url.as_deref()) {
            Ok(client) => client,
            Err(e) => {
                user.ui.text(Style::Error, &format!("agent: {e}"));
                continue;
            }
        };
        user.ui.text(Style::Dim, "(connecting)");
        let why = match client.models().retrieve(options.model.as_str()).await {
            Ok(_) => return Some(client),
            Err(e) => match e.status().map(|s| s.as_u16()) {
                Some(401 | 403) => "The API does not accept this key.".to_owned(),
                Some(404) if options.url.is_none() => {
                    format!("This key has no model {}: see --model.", options.model)
                }
                // Another server need not know this question.
                Some(_) if options.url.is_some() => return Some(client),
                _ => agent::described(&e),
            },
        };
        user.ui.text(Style::Error, &why);
    }
}

/// Where the shell stands, without links. A directory that holds the
/// system or the home with others' would give programs all of that: the
/// home itself instead.
fn working_directory() -> Result<PathBuf, String> {
    let here = std::env::current_dir().and_then(std::fs::canonicalize).map_err(|e| format!("no working directory: {e}"))?;
    let home = std::env::var_os("HOME").and_then(|home| std::fs::canonicalize(home).ok());
    let above_home = home.as_ref().is_some_and(|home| *home != here && home.starts_with(&here));
    if !above_home && !tools::holds_system(&here) {
        return Ok(here);
    }
    let home = home.filter(|home| home.is_dir() && !tools::holds_system(home));
    let home = home.ok_or_else(|| format!("start it in a directory of yours: {} holds the system", here.display()))?;
    std::env::set_current_dir(&home).map_err(|e| format!("{}: {e}", home.display()))?;
    Ok(home)
}

async fn talk(options: Options, mut user: User) -> ExitCode {
    let ui = user.ui.clone();
    let cwd = match working_directory() {
        Ok(cwd) => cwd,
        Err(why) => {
            ui.text(Style::Error, &format!("agent: {why}"));
            return ExitCode::FAILURE;
        }
    };
    // Before anything can be started, and before a key is asked for.
    if let Err(why) = platform::fence(&cwd) {
        ui.text(Style::Error, &format!("agent: the system does not hold programs to this directory: {why}"));
        return ExitCode::FAILURE;
    }
    let url = options.url.as_deref();
    ui.text(Style::Strong, &format!("{} in {}", options.model, cwd.display()));
    ui.text(
        Style::Dim,
        "What you write, and the files and output Claude looks at, go to the API. \
         Claude asks before it writes, runs a program or reads outside this directory.",
    );
    if cfg!(target_os = "nomad") {
        ui.text(
            Style::Dim,
            "The programs it runs see this directory and the installed programs, none of your other files, and have no network.",
        );
    }
    if url.is_some_and(|u| !u.starts_with("https://")) {
        ui.text(Style::Error, "This address is not encrypted: the key and the conversation can be read on the way.");
    }
    ui.text(Style::Dim, "The key is kept in memory until you leave. /help tells more.");
    let Some(client) = sign_in(&mut user, &options).await else { return ExitCode::SUCCESS };
    let rules = tools::Rules { cwd, grants: Vec::new() };
    let mut agent = Agent::new(client, options.model.clone(), options.effort.clone(), user, rules);
    let mut first = Some(options.first.clone()).filter(|m| !m.is_empty());
    loop {
        let text = match first.take() {
            Some(text) => text,
            None => match agent.user.message().await {
                Some(text) => text,
                None => return ExitCode::SUCCESS,
            },
        };
        let mut end = match text.trim() {
            "/exit" => return ExitCode::SUCCESS,
            "/help" => {
                ui.text(Style::Normal, HELP);
                continue;
            }
            "/new" => {
                agent.forget();
                ui.text(Style::Strong, "A new conversation.");
                continue;
            }
            _ => agent.turn(text).await,
        };
        while end == End::Key {
            let Some(client) = sign_in(&mut agent.user, &options).await else { return ExitCode::SUCCESS };
            agent.client = client;
            end = agent.resume().await;
        }
        if end == End::Gone {
            return ExitCode::SUCCESS;
        }
    }
}
