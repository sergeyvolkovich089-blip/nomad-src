//! Whole conversations against a small API on this machine: real
//! sockets, the real SDK, a user who acts on what the screen shows.
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use crate::agent::{Agent, End, User};
use crate::block::block_on;
use crate::tools::Rules;
use crate::ui::{Input, Screen, Style, Ui};

#[derive(Default)]
struct Stage {
    state: Mutex<(String, VecDeque<(&'static str, Input)>)>,
    changed: Condvar,
}

impl Screen for Stage {
    fn text(&self, _: Style, text: &str) {
        self.state.lock().unwrap().0.push_str(&format!("{text}\n"));
        self.changed.notify_all();
    }
    /// The next words of the user, once the screen shows what they wait for.
    fn ask(&self, _: &str, _: bool) -> Input {
        let ready = |s: &mut (String, VecDeque<(&str, Input)>)| s.1.front().is_none_or(|(cue, _)| !s.0.contains(cue));
        let mut state = self.changed.wait_while(self.state.lock().unwrap(), ready).unwrap();
        state.1.pop_front().unwrap().1
    }
}

enum Reply {
    Events(Vec<Value>),
    /// The events, and then the connection is cut.
    Cut(Vec<Value>),
    /// The events, and then nothing until the other side leaves.
    Hang(Vec<Value>),
    Status(u16, Value),
}

fn start(index: usize, block: Value) -> Value {
    json!({"type": "content_block_start", "index": index, "content_block": block})
}
fn delta(index: usize, delta: Value) -> Value {
    json!({"type": "content_block_delta", "index": index, "delta": delta})
}

/// The events of one answer. A tool's input is given as text, in the
/// pieces it is streamed in.
fn answer(blocks: &[Value], stop: &str) -> Vec<Value> {
    let mut out = vec![json!({"type": "message_start", "message": {
        "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6", "content": [],
        "stop_reason": null, "stop_sequence": null, "stop_details": null,
        "usage": {"input_tokens": 10, "output_tokens": 1, "cache_read_input_tokens": 90},
    }})];
    for (i, block) in blocks.iter().enumerate() {
        match block["type"].as_str().unwrap() {
            "text" => {
                out.push(start(i, json!({"type": "text", "text": "", "citations": null})));
                out.push(delta(i, json!({"type": "text_delta", "text": block["text"]})));
            }
            "thinking" => {
                out.push(start(i, json!({"type": "thinking", "thinking": "", "signature": ""})));
                out.push(delta(i, json!({"type": "thinking_delta", "thinking": block["thinking"]})));
                out.push(delta(i, json!({"type": "signature_delta", "signature": "sig"})));
            }
            "tool_use" => {
                let (id, name) = (&block["id"], &block["name"]);
                out.push(start(i, json!({"type": "tool_use", "id": id, "name": name, "input": {}})));
                let text = block["input"].as_str().unwrap();
                let (a, b) = text.split_at(text.floor_char_boundary(text.len() / 2));
                for piece in [a, b] {
                    out.push(delta(i, json!({"type": "input_json_delta", "partial_json": piece})));
                }
            }
            _ => out.push(start(i, block.clone())),
        }
        out.push(json!({"type": "content_block_stop", "index": i}));
    }
    out.push(json!({"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": null,
        "stop_details": (stop == "refusal").then(|| json!({"type": "refusal", "category": "cyber", "explanation": "not this"}))},
        "usage": {"output_tokens": 5}}));
    out.push(json!({"type": "message_stop"}));
    out
}

fn text(text: &str) -> Value {
    json!({"type": "text", "text": text})
}
fn call(id: &str, name: &str, input: Value) -> Value {
    json!({"type": "tool_use", "id": id, "name": name, "input": input.to_string()})
}

/// The API keeps a thinking block valid only behind the conversation it
/// was made in: what stood before an answer never changes.
fn only_grows(requests: &[Value]) {
    for (n, now) in requests.iter().enumerate() {
        assert_eq!((&now["system"], &now["tools"]), (&requests[0]["system"], &requests[0]["tools"]));
        let messages = now["messages"].as_array().unwrap();
        for (at, _) in messages.iter().enumerate().filter(|(_, m)| m["role"] == "assistant") {
            let made = |r: &Value| r["messages"].as_array().unwrap()[..] == messages[..at];
            assert!(requests[..n].iter().any(made), "request {n}: the words before message {at} are new");
        }
    }
}

fn serve(mut to: TcpStream, reply: Reply, requests: &std::sync::mpsc::Sender<Value>, all: &Mutex<Vec<Value>>) {
    let mut from = BufReader::new(to.try_clone().unwrap());
    let (mut line, mut length) = (String::new(), 0);
    while from.read_line(&mut line).unwrap() > 2 {
        if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = n.trim().parse().unwrap();
        }
        line.clear();
    }
    let mut body = vec![0; length];
    from.read_exact(&mut body).unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    all.lock().unwrap().push(body.clone());
    requests.send(body).unwrap();
    let chunk = |to: &mut TcpStream, event: &Value| {
        let text = format!("event: {}\ndata: {event}\n\n", event["type"].as_str().unwrap());
        write!(to, "{:x}\r\n{text}\r\n", text.len()).unwrap();
    };
    let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";
    match reply {
        Reply::Status(code, json) => {
            let json = json.to_string();
            write!(to, "HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{json}", json.len()).unwrap();
        }
        Reply::Events(events) => {
            to.write_all(head.as_bytes()).unwrap();
            events.iter().for_each(|e| chunk(&mut to, e));
            to.write_all(b"0\r\n\r\n").unwrap();
        }
        Reply::Cut(events) => {
            to.write_all(head.as_bytes()).unwrap();
            events.iter().for_each(|e| chunk(&mut to, e));
        }
        Reply::Hang(events) => {
            to.write_all(head.as_bytes()).unwrap();
            events.iter().for_each(|e| chunk(&mut to, e));
            // The end of the stream proves that the agent hung up.
            to.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            assert!(matches!(from.read(&mut [0; 1]), Ok(0) | Err(_)));
            requests.send(json!("hung up")).unwrap();
        }
    }
}

struct Scene {
    agent: Agent,
    stage: Arc<Stage>,
    requests: Receiver<Value>,
    all: Arc<Mutex<Vec<Value>>>,
    dir: PathBuf,
}

impl Scene {
    fn new(name: &str, replies: Vec<Reply>, user: Vec<(&'static str, Input)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (tx, requests) = channel();
        let all = Arc::new(Mutex::new(Vec::new()));
        let kept = all.clone();
        thread::spawn(move || {
            for reply in replies {
                serve(listener.accept().unwrap().0, reply, &tx, &kept);
            }
        });
        let stage = Arc::new(Stage::default());
        stage.state.lock().unwrap().1.extend(user);
        let (ui, answers) = Ui::new(stage.clone());
        let dir = std::env::temp_dir().join(format!("nomad-agent-scene-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(dir).unwrap();
        let client = crate::client("test".into(), Some(&url)).unwrap();
        let rules = Rules { cwd: dir.clone(), grants: Vec::new() };
        let effort = anthropic::types::beta::messages::BetaEffortLevel::Low;
        let agent = Agent::new(client, crate::MODEL.into(), effort, User::new(ui, answers), rules);
        Self { agent, stage, requests, all, dir }
    }
    fn say(&mut self, words: &str) -> End {
        block_on(self.agent.turn(words.into()))
    }
    fn request(&self) -> Value {
        self.requests.recv_timeout(Duration::from_secs(10)).unwrap()
    }
    fn shows(&self, text: &str) -> bool {
        self.stage.state.lock().unwrap().0.contains(text)
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).unwrap();
        if !thread::panicking() {
            only_grows(&self.all.lock().unwrap());
        }
    }
}

fn line(s: &str) -> Input {
    Input::Line(s.into())
}

#[test]
fn a_file_is_written_after_a_yes() {
    let write = call("t1", "write_file", json!({"path": "hi.txt", "content": "привіт\n"}));
    let first = [json!({"type": "thinking", "thinking": "I will write it."}), text(""), write];
    let replies = vec![Reply::Events(answer(&first, "tool_use")), Reply::Events(answer(&[text("Done.\nBye.")], "end_turn"))];
    let mut s = Scene::new("yes", replies, vec![("anything else = no", line("y"))]);
    assert_eq!(s.say("write hi"), End::Done);
    assert_eq!(std::fs::read_to_string(s.dir.join("hi.txt")).unwrap(), "привіт\n");
    for shown in ["I will write it.", "+ привіт", "Done.\nBye.\n", "- 200 tokens in (180 of them cached), 10 out"] {
        assert!(s.shows(shown), "{shown}: {}", s.stage.state.lock().unwrap().0);
    }
    let one = s.request();
    assert_eq!(one["model"], "claude-opus-5-6");
    assert_eq!((&one["stream"], &one["fallbacks"]), (&json!(true), &json!("default")));
    assert_eq!(one["thinking"], json!({"type": "adaptive", "display": "updates"}));
    assert_eq!(one["output_config"]["effort"], "low");
    assert_eq!(one["cache_control"]["type"], "ephemeral");
    assert!(one["system"][0]["text"].as_str().unwrap().contains(s.dir.to_str().unwrap()));
    let two = s.request();
    let messages = two["messages"].as_array().unwrap();
    // The history only grows: the thinking is bound to what came before.
    assert_eq!(messages[0], one["messages"][0]);
    assert_eq!(messages[1]["content"], json!([
        {"type": "thinking", "thinking": "I will write it.", "signature": "sig"},
        {"type": "tool_use", "id": "t1", "name": "write_file", "input": {"path": "hi.txt", "content": "привіт\n"}},
    ]));
    assert_eq!(messages[2]["content"][0]["tool_use_id"], "t1");
    assert_ne!(messages[2]["content"][0]["is_error"], true);
}

#[test]
fn a_no_reaches_claude_with_its_reason() {
    let write = call("t1", "write_file", json!({"path": "hi.txt", "content": "x"}));
    let replies = vec![Reply::Events(answer(&[write], "tool_use")), Reply::Events(answer(&[text("Fine.")], "end_turn"))];
    let mut s = Scene::new("no", replies, vec![("anything else = no", line("yes, but as hello.txt"))]);
    assert_eq!(s.say("write hi"), End::Done);
    assert!(!s.dir.join("hi.txt").exists());
    s.request();
    let result = &s.request()["messages"][2]["content"][0];
    assert_eq!(result["is_error"], true);
    assert!(result["content"].to_string().contains("yes, but as hello.txt"), "{result}");
}

#[test]
fn broken_input_is_reported_back() {
    let broken = json!({"type": "tool_use", "id": "t1", "name": "write_file", "input": "{\"path\": \"hi.txt\", \"content\": \"a"});
    let unknown = call("t2", "format_disk", json!({}));
    let replies = vec![Reply::Events(answer(&[broken, unknown], "tool_use")), Reply::Events(answer(&[text("Hm.")], "end_turn"))];
    let mut s = Scene::new("broken", replies, vec![]);
    assert_eq!(s.say("write hi"), End::Done);
    assert!(!s.dir.join("hi.txt").exists());
    s.request();
    let results = s.request()["messages"][2]["content"].clone();
    assert_eq!((&results[0]["is_error"], &results[1]["is_error"]), (&json!(true), &json!(true)), "{results}");
    assert_eq!((&results[0]["tool_use_id"], &results[1]["tool_use_id"]), (&json!("t1"), &json!("t2")));
}

#[test]
fn a_lost_connection_is_tried_again() {
    let mut half = answer(&[text("Half of")], "end_turn");
    half.truncate(3);
    let replies = vec![
        Reply::Cut(half),
        Reply::Status(529, json!({"type": "error", "error": {"type": "overloaded_error", "message": "busy"}})),
        Reply::Events(answer(&[text("The whole.")], "end_turn")),
    ];
    let mut s = Scene::new("lost", replies, vec![]);
    assert_eq!(s.say("hello"), End::Done);
    assert!(s.shows("asking again") && s.shows("The whole."));
    // What was cut off is not in the conversation.
    let [_, _, last] = [s.request(), s.request(), s.request()];
    assert_eq!(last["messages"].as_array().unwrap().len(), 1);
}

#[test]
fn escape_hangs_up_and_the_talk_goes_on() {
    let mut half = answer(&[text("Once upon\na time")], "end_turn");
    half.truncate(3);
    let replies = vec![Reply::Hang(half), Reply::Events(answer(&[text("Short.")], "end_turn"))];
    let mut s = Scene::new("escape", replies, vec![("Once upon", Input::Escape)]);
    assert_eq!(s.say("a long story"), End::Done);
    s.request();
    assert_eq!(s.request(), "hung up");
    assert!(s.shows("(stopped)"));
    assert_eq!(s.say("shorter"), End::Done);
    assert!(s.shows("Short."));
    assert_eq!(s.request()["messages"].as_array().unwrap().len(), 2);
}

#[test]
fn escape_stops_a_program_and_every_call_has_a_result() {
    let calls = [
        call("t1", "run", json!({"argv": ["sleep", "30"]})),
        call("t2", "write_file", json!({"path": "late", "content": ""})),
    ];
    let replies = vec![Reply::Events(answer(&calls, "tool_use")), Reply::Events(answer(&[text("Ok.")], "end_turn"))];
    let user = vec![("anything else = no", line("y")), ("* run", line("hurry")), ("at its next step", Input::Escape)];
    let mut s = Scene::new("stop", replies, user);
    let start = std::time::Instant::now();
    assert_eq!(s.say("sleep"), End::Done);
    assert!(start.elapsed() < Duration::from_secs(10));
    s.request();
    assert_eq!(s.say("go on"), End::Done);
    let messages = s.request()["messages"].clone();
    let results = messages[2]["content"].as_array().unwrap();
    assert_eq!(results.len(), 3, "{messages}");
    assert_eq!((&results[0]["tool_use_id"], &results[1]["tool_use_id"]), (&json!("t1"), &json!("t2")));
    assert!(results[2]["text"].as_str().unwrap().contains("hurry"));
    assert_eq!(messages[3]["content"], "go on");
    assert!(!s.dir.join("late").exists());
}

#[test]
fn thinking_goes_back_as_it_came() {
    let thought = json!({"type": "thinking", "thinking": "hm", "signature": "sig"});
    let blocks = [thought.clone(), call("t1", "list_dir", json!({"path": "."}))];
    let replies = vec![
        Reply::Events(answer(&blocks, "tool_use")),
        Reply::Events(answer(&[thought.clone(), text("Empty.")], "end_turn")),
        Reply::Events(answer(&[text("Yes.")], "end_turn")),
    ];
    let mut s = Scene::new("thought", replies, vec![]);
    assert_eq!(s.say("look"), End::Done);
    assert_eq!(s.say("sure?"), End::Done);
    let [_, _, last] = [s.request(), s.request(), s.request()];
    assert_eq!(last["messages"][1]["content"][0], thought);
    assert_eq!(last["messages"][3]["content"][0], thought);
}

#[test]
fn a_wrong_key_is_asked_for_again() {
    let denied = json!({"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}});
    let replies = vec![Reply::Status(401, denied), Reply::Events(answer(&[text("Hello.")], "end_turn"))];
    let mut s = Scene::new("key", replies, vec![]);
    assert_eq!(s.say("hello"), End::Key);
    assert_eq!(block_on(s.agent.resume()), End::Done);
    assert_eq!(s.request()["messages"], s.request()["messages"]);
}

#[test]
fn a_refused_request_leaves_the_conversation() {
    let replies = vec![
        Reply::Events(answer(&[text("Hi.")], "end_turn")),
        Reply::Events(answer(&[], "refusal")),
        Reply::Events(answer(&[text("Yes.")], "end_turn")),
    ];
    let mut s = Scene::new("refused", replies, vec![]);
    for words in ["hello", "something bad", "something good"] {
        assert_eq!(s.say(words), End::Done);
    }
    assert!(s.shows("Claude declined: not this"));
    let [_, _, last] = [s.request(), s.request(), s.request()];
    assert_eq!(last["messages"].as_array().unwrap().len(), 3);
    assert_eq!(last["messages"][2]["content"], "something good");
}

#[test]
fn another_model_goes_on_without_the_first_ones_calls() {
    let hop = json!({"type": "fallback", "from": {"model": "claude-opus-5-6"}, "to": {"model": "claude-opus-4-8"}, "trigger": {"type": "refusal", "category": "cyber"}});
    let blocks = [
        json!({"type": "thinking", "thinking": "hm"}),
        text("Let me see."),
        call("t1", "write_file", json!({"path": "no", "content": ""})),
        hop.clone(),
        call("t2", "list_dir", json!({"path": "."})),
    ];
    let replies = vec![Reply::Events(answer(&blocks, "tool_use")), Reply::Events(answer(&[text("Empty.")], "end_turn"))];
    let mut s = Scene::new("hop", replies, vec![]);
    assert_eq!(s.say("look"), End::Done);
    assert!(s.shows("(claude-opus-5-6 declined; claude-opus-4-8 goes on)"), "{}", s.stage.state.lock().unwrap().0);
    s.request();
    let messages = s.request()["messages"].clone();
    let kinds: Vec<_> = messages[1]["content"].as_array().unwrap().iter().map(|b| b["type"].clone()).collect();
    assert_eq!(kinds, ["text", "fallback", "tool_use"]);
    assert_eq!(messages[2]["content"].as_array().unwrap().len(), 1);
    assert_eq!(messages[2]["content"][0]["tool_use_id"], "t2");
}

#[test]
fn words_said_at_the_end_are_answered() {
    let mut slow = answer(&[text("Almost")], "end_turn");
    let tail = slow.split_off(3);
    let first = [slow, vec![delta(0, json!({"type": "text_delta", "text": "\ndone.\n"}))], tail].concat();
    let replies = vec![Reply::Events(first), Reply::Events(answer(&[text("Sure.")], "end_turn"))];
    // The line may come before or after the last event: both ways it
    // must not be lost, and the answer to a finished turn is a new one.
    let mut s = Scene::new("said", replies, vec![("Almost", line("and one more"))]);
    assert_eq!(s.say("work"), End::Done);
    if !s.shows("Sure.") {
        let more = block_on(s.agent.user.message()).unwrap();
        assert_eq!(more, "and one more");
        assert_eq!(s.say(&more), End::Done);
    }
    s.request();
    assert_eq!(s.request()["messages"][2]["content"], "and one more");
}
