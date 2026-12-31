//! The conversation: requests to the Messages API, the calls Claude
//! makes in between, and the user, who can speak or stop it at any time.
//!
//! The history only grows at its end: thinking blocks are bound to what
//! came before them, and the prompt cache is too. The one step back is
//! to the start of a turn that a model refused.
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use anthropic::Client;
use anthropic::types::beta::messages::{
    BetaCacheControlEphemeral, BetaContentBlock, BetaContentBlockDelta, BetaContentBlockParam,
    BetaContentBlockStartEventContentBlock, BetaEffortLevel,
    BetaFallbacksParam, BetaMessage, BetaMessageParam, BetaMessageStreamEvent, BetaOutputConfig, BetaStopReason,
    BetaTextBlockParam, BetaThinkingConfigAdaptive, BetaThinkingDisplayMode, BetaToolResultBlockParam,
    BetaToolUnion, BetaToolUseBlock, MessageCreateParams,
};
use futures_channel::{mpsc, oneshot};
use futures_util::StreamExt;
use futures_util::future::{Either, select};
use http::StatusCode;

use crate::tools::{self, Ask, Outcome, Rules};
use crate::ui::{Input, Lines, Style, Ui};

const MAX_TOKENS: i64 = 64_000;
/// How often a broken answer is asked for again.
const TRIES: u32 = 3;
const PROMPT: &str = "> ";

/// Why a turn did not go to its end.
#[derive(Debug, PartialEq, Eq)]
pub enum Halt {
    /// The user pressed Escape.
    Stop,
    /// The user left, or the console did.
    Gone,
}

enum Failure {
    Halt(Halt),
    /// The API does not take the key.
    Key,
    Other(String),
}

impl From<Halt> for Failure {
    fn from(halt: Halt) -> Self {
        Self::Halt(halt)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum End {
    /// The user speaks next.
    Done,
    /// A key that works is needed first.
    Key,
    Gone,
}

/// The person at the other side. While a question stands on the screen,
/// they can write or press Escape whatever Claude is doing.
pub struct User {
    pub ui: Ui,
    answers: mpsc::UnboundedReceiver<Input>,
    asked: bool,
    /// Said while Claude worked, not yet passed on.
    queued: Vec<String>,
}

impl User {
    pub fn new(ui: Ui, answers: mpsc::UnboundedReceiver<Input>) -> Self {
        Self { ui, answers, asked: false, queued: Vec::new() }
    }

    fn listen(&mut self) {
        if !self.asked {
            self.ui.ask(PROMPT, false);
            self.asked = true;
        }
    }

    pub async fn answer(&mut self) -> Input {
        self.listen();
        let input = self.answers.next().await.unwrap_or(Input::Gone);
        self.asked = false;
        input
    }

    pub async fn secret(&mut self, prompt: &str) -> Input {
        // A question that stands cannot be taken back, and its line is
        // shown as it is typed.
        if self.asked {
            self.ui.text(Style::Strong, "Press Enter first: the key gets a line that is not shown.");
            self.answer().await;
        }
        self.ui.ask(prompt, true);
        self.answers.next().await.unwrap_or(Input::Gone)
    }

    /// A message: lines that end with a backslash go on.
    pub async fn message(&mut self) -> Option<String> {
        let mut text = String::new();
        loop {
            match self.answer().await {
                Input::Gone => return None,
                Input::Escape if text.is_empty() => self.ui.text(Style::Dim, "(/exit leaves)"),
                Input::Escape => {
                    text.clear();
                    self.ui.text(Style::Dim, "(dropped)");
                }
                Input::Line(line) => match line.strip_suffix('\\') {
                    Some(part) => {
                        text.push_str(part);
                        text.push('\n');
                    }
                    None => {
                        text.push_str(&line);
                        if !text.trim().is_empty() {
                            return Some(text);
                        }
                        text.clear();
                    }
                },
            }
        }
    }

    fn queue(&mut self, line: String) {
        if !line.trim().is_empty() {
            self.queued.push(line);
            self.ui.text(Style::Dim, "(Claude gets this at its next step)");
        }
    }

    /// Does `work` while the user may speak.
    async fn during<T>(&mut self, work: impl Future<Output = T>) -> Result<T, Halt> {
        let mut work = pin!(work);
        loop {
            self.listen();
            match select(work.as_mut(), self.answers.next()).await {
                Either::Left((out, _)) => return Ok(out),
                Either::Right((input, _)) => {
                    self.asked = false;
                    match input.unwrap_or(Input::Gone) {
                        Input::Escape => return Err(Halt::Stop),
                        Input::Gone => return Err(Halt::Gone),
                        Input::Line(line) if line.trim() == "/exit" => return Err(Halt::Gone),
                        Input::Line(line) => self.queue(line),
                    }
                }
            }
        }
    }

    /// `Ok(Err(words))`: declined, with what the user said to it.
    async fn allow(&mut self, ask: &Ask) -> Result<Result<bool, String>, Halt> {
        // Only what is typed after the question is an answer to it.
        while let Ok(input) = self.answers.try_recv() {
            self.asked = false;
            match input {
                Input::Line(line) => self.queue(line),
                Input::Escape => return Err(Halt::Stop),
                Input::Gone => return Err(Halt::Gone),
            }
        }
        self.ui.text(Style::Strong, &format!("Claude wants to {}", ask.title));
        for (style, line) in &ask.detail {
            self.ui.text(*style, line);
        }
        let always = match &ask.always {
            Some((_, says)) => format!("a = always {says}, "),
            None => String::new(),
        };
        self.ui.text(Style::Strong, &format!("y = yes, {always}anything else = no (Claude reads it)"));
        loop {
            match self.answer().await {
                Input::Gone => return Err(Halt::Gone),
                Input::Escape => return Err(Halt::Stop),
                Input::Line(line) => match line.trim() {
                    "" => {}
                    "/exit" => return Err(Halt::Gone),
                    "y" => return Ok(Ok(false)),
                    "a" if ask.always.is_some() => return Ok(Ok(true)),
                    words => return Ok(Err(words.to_owned())),
                },
            }
        }
    }
}

#[derive(Default)]
struct Spent {
    input: i64,
    cached: i64,
    output: i64,
}

pub struct Agent {
    pub client: Client,
    pub model: String,
    pub effort: BetaEffortLevel,
    pub user: User,
    pub rules: Rules,
    system: String,
    history: Vec<BetaMessageParam>,
}

impl Agent {
    pub fn new(client: Client, model: String, effort: BetaEffortLevel, user: User, rules: Rules) -> Self {
        let system = format!(
            "{}\nThe working directory is {}.\n",
            include_str!("guide.md"),
            rules.cwd.display()
        );
        Self { client, model, effort, user, rules, system, history: Vec::new() }
    }

    /// A new conversation: nothing said or allowed before holds.
    pub fn forget(&mut self) {
        self.history.clear();
        self.rules.grants.clear();
    }

    fn params(&self) -> MessageCreateParams {
        MessageCreateParams::new(self.model.as_str(), self.history.clone(), MAX_TOKENS)
            .system([BetaTextBlockParam::new(&self.system)])
            .tools(tools::definitions().into_iter().map(BetaToolUnion::from).collect::<Vec<_>>())
            // Between calls Claude says what it found; the rest of its
            // thinking stays hidden.
            .thinking(BetaThinkingConfigAdaptive::new().display(BetaThinkingDisplayMode::Updates))
            .add_beta("thinking-display-updates-2026-08-18")
            .output_config(BetaOutputConfig::new().effort(self.effort.clone()))
            .cache_control(BetaCacheControlEphemeral::new())
            // A model that declines hands over to another one.
            .fallbacks(BetaFallbacksParam::Default)
            .add_beta("server-side-fallback-2026-07-01")
    }

    /// Takes the user's words through to Claude's last answer to them.
    pub async fn turn(&mut self, text: String) -> End {
        let start = self.history.len();
        self.history.push(BetaMessageParam::user(text));
        self.go_on(start).await
    }

    /// Asks again after the key was changed.
    pub async fn resume(&mut self) -> End {
        let start = self.history.len().saturating_sub(1);
        self.go_on(start).await
    }

    async fn go_on(&mut self, start: usize) -> End {
        let mut spent = Spent::default();
        let end = loop {
            let message = match self.request().await {
                Ok(message) => message,
                Err(Failure::Halt(Halt::Gone)) => return End::Gone,
                Err(Failure::Halt(Halt::Stop)) => {
                    self.user.ui.text(Style::Strong, "(stopped)");
                    break End::Done;
                }
                Err(Failure::Key) => {
                    self.user.ui.text(Style::Error, "The API does not accept this key.");
                    break End::Key;
                }
                Err(Failure::Other(why)) => {
                    self.user.ui.text(Style::Error, &why);
                    self.user.ui.text(Style::Dim, "(say anything to try again, /new starts over)");
                    break End::Done;
                }
            };
            spent.input += message.usage.input_tokens
                + message.usage.cache_creation_input_tokens.unwrap_or(0)
                + message.usage.cache_read_input_tokens.unwrap_or(0);
            spent.cached += message.usage.cache_read_input_tokens.unwrap_or(0);
            spent.output += message.usage.output_tokens;

            match self.take(message, start).await {
                Ok(true) => {}
                Ok(false) => break End::Done,
                Err(Halt::Gone) => return End::Gone,
                Err(Halt::Stop) => {
                    self.user.ui.text(Style::Strong, "(stopped)");
                    break End::Done;
                }
            }
        };
        if spent.input > 0 {
            let Spent { input, cached, output } = spent;
            let line = format!("- {input} tokens in ({cached} of them cached), {output} out");
            self.user.ui.text(Style::Dim, &line);
        }
        end
    }

    /// Takes in one answer; whether Claude goes on.
    async fn take(&mut self, message: BetaMessage, start: usize) -> Result<bool, Halt> {
        let ui = self.user.ui.clone();
        let reason = message.stop_reason.clone();
        if let Some(BetaStopReason::Refusal) = reason {
            let why = message.stop_details.as_ref().and_then(|d| serde_json::to_value(d).ok());
            let why = why.as_ref().and_then(|d| d["explanation"].as_str()).unwrap_or("no reason given");
            ui.text(Style::Error, &format!("Claude declined: {why}"));
            ui.text(Style::Dim, "(this request is taken out of the conversation)");
            self.history.truncate(start);
            return Ok(false);
        }
        let calls: Vec<BetaToolUseBlock> = match reason {
            Some(BetaStopReason::ToolUse) => message.tool_uses().cloned().collect(),
            _ => Vec::new(),
        };
        let content = kept(message.content, !calls.is_empty());
        if !content.is_empty() {
            self.history.push(BetaMessageParam::assistant(content));
        }
        if !calls.is_empty() {
            return self.calls(calls).await;
        }
        match reason {
            Some(BetaStopReason::PauseTurn) => return Ok(true),
            Some(BetaStopReason::MaxTokens) => ui.text(Style::Error, "(the answer was cut off: it is too long)"),
            Some(BetaStopReason::ModelContextWindowExceeded) => {
                ui.text(Style::Error, "(the conversation is too long to go on; /new starts over)");
            }
            Some(BetaStopReason::EndTurn | BetaStopReason::StopSequence) => {}
            Some(other) => ui.text(Style::Error, &format!("(the answer ended early: {})", other.as_str())),
            None => ui.text(Style::Error, "(the answer ended without a reason)"),
        }
        // Said while Claude wrote its last words.
        let said = std::mem::take(&mut self.user.queued);
        if said.is_empty() {
            return Ok(false);
        }
        self.history.push(BetaMessageParam::user(said.join("\n")));
        Ok(true)
    }

    /// One answer of the model, shown as it comes.
    async fn request(&mut self) -> Result<BetaMessage, Failure> {
        let mut tries = 1;
        loop {
            match self.stream().await {
                Err(Failure::Other(why)) if tries < TRIES && why.starts_with(BROKEN) => {
                    tries += 1;
                    self.user.ui.text(Style::Dim, &format!("({why}; asking again)"));
                }
                done => return done,
            }
        }
    }

    async fn stream(&mut self) -> Result<BetaMessage, Failure> {
        let client = self.client.clone();
        let params = self.params();
        let call = async { client.beta().messages().create_stream(params).accumulate().await };
        let mut stream = self.user.during(call).await?.map_err(|e| match e.status() {
            Some(StatusCode::UNAUTHORIZED) => Failure::Key,
            _ => Failure::Other(described(&e)),
        })?;
        let mut text = Lines::new(&self.user.ui, Style::Normal);
        let mut notes = Lines::new(&self.user.ui, Style::Dim);
        loop {
            let event = match self.user.during(stream.try_next()).await {
                Ok(Ok(Some(event))) => event,
                Ok(Ok(None)) => break,
                Ok(Err(e)) => {
                    text.finish();
                    let retry = e.is_retryable();
                    let e = described(&e);
                    return Err(Failure::Other(if retry { format!("{BROKEN}: {e}") } else { e }));
                }
                Err(halt) => {
                    text.finish();
                    return Err(halt.into());
                }
            };
            match &event {
                BetaMessageStreamEvent::ContentBlockDelta(delta) => match &delta.delta {
                    BetaContentBlockDelta::Text(d) => text.push(&d.text),
                    BetaContentBlockDelta::Thinking(d) => notes.push(&d.thinking),
                    _ => {}
                },
                BetaMessageStreamEvent::ContentBlockStart(block) => {
                    if let BetaContentBlockStartEventContentBlock::Fallback(hop) = &block.content_block {
                        let line = format!("({} declined; {} goes on)", hop.from.model, hop.to.model);
                        self.user.ui.text(Style::Dim, &line);
                    }
                }
                BetaMessageStreamEvent::ContentBlockStop(_) => {
                    text.finish();
                    notes.finish();
                }
                _ => {}
            }
        }
        // An answer without its end is no answer.
        self.user.during(stream.final_message()).await?.map_err(|e| Failure::Other(format!("{BROKEN}: {e}")))
    }

    /// Runs the calls of one answer. Every call gets its result, also
    /// when the user stops in the middle.
    async fn calls(&mut self, calls: Vec<BetaToolUseBlock>) -> Result<bool, Halt> {
        let mut results: Vec<BetaContentBlockParam> = Vec::new();
        let mut halt = None;
        for call in calls {
            let result = match halt {
                Some(_) => call.error_result("not done: the user stopped the work"),
                None => match self.call(&call).await {
                    Ok(result) => result,
                    Err(why) => {
                        halt = Some(why);
                        call.error_result("stopped by the user before it was done")
                    }
                },
            };
            results.push(result.into());
        }
        for said in std::mem::take(&mut self.user.queued) {
            results.push(format!("[The user said while you worked:] {said}").into());
        }
        self.history.push(BetaMessageParam::user(results));
        halt.map_or(Ok(true), Err)
    }

    async fn call(&mut self, call: &BetaToolUseBlock) -> Result<BetaToolResultBlockParam, Halt> {
        let ui = self.user.ui.clone();
        // An input that is not an object did not parse as it streamed.
        if !call.input.is_object() {
            let raw = call.input.as_str().map_or_else(|| call.input.to_string(), str::to_owned);
            let told = serde_json::json!({ "INVALID_JSON": raw }).to_string();
            return Ok(call.error_result(told));
        }
        let plan = match tools::plan(&self.rules, &call.name, &call.input) {
            Ok(plan) => plan,
            Err(why) => {
                ui.text(Style::Dim, &format!("* {}: {why}", call.name));
                return Ok(call.error_result(why));
            }
        };
        if let Some(ask) = &plan.ask {
            match self.user.allow(ask).await? {
                Ok(always) => {
                    if always && let Some((grant, _)) = &ask.always {
                        self.rules.grants.push(grant.clone());
                    }
                }
                Err(words) => {
                    ui.text(Style::Dim, "(declined)");
                    return Ok(call.error_result(format!("The user declined this and said: {words}")));
                }
            }
        }
        ui.text(Style::Dim, &format!("* {}", plan.line));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = oneshot::channel();
        let seen = stop.clone();
        let worker = thread::Builder::new().name("tool".into()).stack_size(256 * 1024).spawn(move || {
            let _ = tx.send(plan.run(&seen));
        });
        if let Err(e) = worker {
            return Ok(call.error_result(format!("no thread for the tool: {e}")));
        }
        let mut rx = pin!(rx);
        let (outcome, halt) = match self.user.during(rx.as_mut()).await {
            Ok(outcome) => (outcome, None),
            Err(halt) => {
                // It ends soon, and what it did belongs to the result.
                stop.store(true, Ordering::Relaxed);
                (rx.await, Some(halt))
            }
        };
        let outcome = outcome.unwrap_or_else(|_| Outcome::error("the tool failed"));
        for line in &outcome.tail {
            ui.text(Style::Dim, &format!("  {line}"));
        }
        if !outcome.brief.is_empty() {
            let style = if outcome.error { Style::Error } else { Style::Dim };
            ui.text(style, &format!("  {}", outcome.brief));
        }
        if let Some(halt) = halt {
            return Err(halt);
        }
        let text = if outcome.text.is_empty() { "[nothing]".to_owned() } else { outcome.text };
        Ok(if outcome.error { call.error_result(text) } else { call.result(text) })
    }
}

/// How a failure that may pass begins.
const BROKEN: &str = "the connection broke";

/// An error with what caused it: the SDK's own words do not repeat it.
pub fn described(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut cause = e.source();
    while let Some(e) = cause {
        let text = e.to_string();
        if !out.contains(&text) {
            out.push_str(&format!(": {text}"));
        }
        cause = e.source();
    }
    out
}

/// The blocks of an answer that go back to the API. Before the last
/// fallback stand the thinking and the calls of a model that declined:
/// the API takes neither. Calls that nobody answers go too.
fn kept(content: Vec<BetaContentBlock>, calls: bool) -> Vec<BetaContentBlockParam> {
    let last = content.iter().rposition(|b| b.kind() == "fallback").unwrap_or(0);
    let keep = |(at, block): (usize, BetaContentBlock)| {
        let gone = match &block {
            BetaContentBlock::Text(t) => t.text.is_empty(),
            BetaContentBlock::ToolUse(_) => !calls || at < last,
            BetaContentBlock::Thinking(_) | BetaContentBlock::RedactedThinking(_) => at < last,
            _ => false,
        };
        (!gone).then(|| block.into())
    };
    content.into_iter().enumerate().filter_map(keep).collect()
}
