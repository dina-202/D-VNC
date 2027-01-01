//! Lets agents work on the Pis you switched on: who may connect, what needs
//! your yes, what was done, and stopping it all.
//!
//! Requests come from the `--mcp` helper over a named pipe that only this
//! Windows account can open. Each has its own task, and ending the task ends
//! everything it was doing, on the Pi too.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use base64::Engine as _;
use chrono::Local;
use dvnc::agents::{self as line, Deed, Request, plain};
use dvnc::engine::{self, CloseReason, Events, Frame, IdentityKind, Login, Session};
use dvnc::mcp::words;
use dvnc::policy::{self, Risk};
use dvnc::ssh::Ssh;
use dvnc::store::{Agent, Device, PictureMode};
use dvnc::vault::{self, Slot};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::{oneshot, watch};
use zeroize::Zeroizing;

use super::control::{About, Ask, Control, Then, control, model, on_ui};
use super::screen::Screen;
use super::session::{PLAIN, copy, dial, hang_up, keysyms};
use super::{AgentPi, AgentRow, App, DeedRow, win};

/// How long "Allow for an hour" lasts.
const ALLOWED: Duration = Duration::from_secs(3600);
/// How long a question waits for you.
const PATIENCE: Duration = Duration::from_secs(300);
/// Lines to a Pi that no agent has used for this long are closed.
const IDLE: Duration = Duration::from_secs(300);

const REFUSED: &str =
    "The person said no to this in D-VNC. Don't try to do it another way. Ask them how they want to go on.";

/// The interface's side.
#[derive(Default)]
pub struct Agents {
    server: Option<tokio::task::JoinHandle<()>>,
    pis: Pis,
    /// Counts starts, so an answer given to an earlier one is ignored.
    turn: u64,
    /// Devices where changes need no question until then.
    allowed: HashMap<String, Instant>,
    /// Agents, by code and name, being asked about or turned away.
    pending: HashSet<(String, String)>,
    denied: HashSet<(String, String)>,
    /// The code in the prompt on show.
    code: String,
    /// When an agent was last at work.
    last: Option<Instant>,
    working: u32,
}

/// Open lines to Pis, by device.
type Pis = Arc<Mutex<HashMap<String, Arc<Pi>>>>;

struct Pi {
    device: Device,
    ssh: tokio::sync::Mutex<Option<Arc<Ssh>>>,
    desk: tokio::sync::Mutex<Option<Desk>>,
    used: Mutex<Instant>,
}

/// An agent's own view of a Pi's desktop, apart from yours.
struct Desk {
    engine: Option<Arc<Session>>,
    screen: Arc<Screen>,
    state: watch::Receiver<State>,
    /// Width of the last screenshot, width and height of the screen it showed.
    shown: Option<(u32, u32, u32)>,
    /// What has been typed since the last Enter.
    typed: String,
}

impl Drop for Desk {
    fn drop(&mut self) {
        hang_up(self.engine.take());
    }
}

#[derive(Clone, PartialEq)]
enum State {
    Opening,
    Up,
    Down(String),
}

/// Asks the interface's thread for something.
async fn ui<T: Send + 'static>(work: impl FnOnce(&Rc<Control>) -> T + Send + 'static) -> Result<T> {
    let (tx, rx) = oneshot::channel();
    on_ui(move |c| drop(tx.send(work(c))));
    rx.await.map_err(|_| anyhow!("D-VNC is closing"))
}

enum Standing {
    Known,
    Waiting,
    Denied,
    Stranger,
}

impl Control {
    pub fn wire_agents(&self, app: &App<'_>) {
        macro_rules! on {
            ($($event:ident => |$c:ident $(, $arg:ident)*| $body:expr;)*) => {$(
                app.$event(move |$($arg),*| {
                    if let Some($c) = control() { $body; }
                });
            )*};
        }
        self.agents.borrow_mut().code = line::new_code();
        on! {
            on_switch_agents => |c, on| if on { c.switch_agents(true) } else { c.stop_agents() };
            on_switch_agent_pi => |c, id, on| c.switch_agent_pi(&id, on);
            on_switch_agent_free => |c, id, on| c.switch_agent_free(&id, on);
            on_copy_agent_prompt => |c| c.copy_prompt();
            on_remove_agent => |c, code, name| {
                c.saved(c.store.borrow_mut().remove_agent(&code, &name));
                c.restart_agents();
                c.show_agents()
            };
            on_clear_deeds => |c| {
                c.saved(line::clear_log(c.store.borrow().folder()));
                c.show_deeds()
            };
            on_stop_agents => |c| {
                c.stop_agents();
                c.toast("Agents stopped. You can let them in again under Agents.")
            };
        }
    }

    pub fn show_agents(&self) {
        let store = self.store.borrow();
        let pis = store
            .sorted()
            .into_iter()
            .map(|d| AgentPi { name: d.title().into(), on: d.agents, free: d.agents_free, id: d.id.into() })
            .collect();
        let agents = store
            .agents()
            .iter()
            .map(|a| AgentRow {
                code: a.code.as_str().into(),
                name: a.name.as_str().into(),
                since: format!("Let in on {}", a.since.format("%-d %B %Y")).into(),
            })
            .collect();
        let exe = std::env::current_exe().unwrap_or_default();
        let prompt = line::prompt(&exe, &self.agents.borrow().code);
        self.app(|a| {
            a.set_agents_on(store.settings().agents);
            a.set_agent_pis(model(pis));
            a.set_agents(model(agents));
            a.set_agent_prompt(prompt.into());
        });
    }

    pub fn show_deeds(&self) {
        let rows = line::read_log(self.store.borrow().folder(), 100)
            .into_iter()
            .map(|d| DeedRow {
                what: plain(&d.what, 400).into(),
                who: [d.agent.as_str(), d.pi.as_str(), &d.at.format("%-d %b %H:%M:%S").to_string()]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("  ·  ")
                    .into(),
                bad: d.result != "Done",
                result: d.result.into(),
            })
            .collect();
        self.app(|a| a.set_deeds(model(rows)));
    }

    fn copy_prompt(&self) {
        let (code, text) = (self.agents.borrow().code.clone(), self.app(|a| a.get_agent_prompt()));
        if !self.saved(self.store.borrow_mut().offer_code(line::digest(&code))) {
            return;
        }
        if win::set_private_text(self.hwnd.get(), &text) {
            self.toast("Copied. Paste it to your agent, then come back here to let it in.");
        } else {
            self.problem("Another program is holding the clipboard. Try again.");
        }
    }

    fn switch_agents(&self, on: bool) {
        self.saved(self.store.borrow_mut().change_settings(|s| s.agents = on));
        self.start_agents();
        self.show_agents();
    }

    /// Ends everything agents are doing and keeps them out until you say so.
    fn stop_agents(&self) {
        self.end_agents();
        self.switch_agents(false);
    }

    fn switch_agent_pi(&self, id: &str, on: bool) {
        self.saved(self.store.borrow_mut().update(id, |d| (d.agents, d.agents_free) = (on, false)));
        self.show_agents();
        if !on {
            self.restart_agents();
            return;
        }
        // Sign in over SSH now, while you are here to answer its questions
        let Some(device) = self.store.borrow().device(id).cloned() else { return };
        let (pis, turn) = {
            let agents = self.agents.borrow();
            (agents.pis.clone(), agents.turn)
        };
        self.tasks.spawn(async move {
            let pi = pi_for(&pis, device);
            if let Err(e) = pi.ssh().await {
                let text = format!("Agents can't run commands on {} yet: {e:#}", pi.device.title());
                on_ui(move |c| {
                    if c.agents.borrow().turn == turn {
                        c.problem(&text);
                    }
                });
            }
        });
    }

    fn switch_agent_free(&self, id: &str, on: bool) {
        let Some(name) = self.store.borrow().device(id).map(|d| d.title().to_string()) else { return };
        if !on {
            // Also takes back an hour that was given before
            self.agents.borrow_mut().allowed.remove(id);
            self.saved(self.store.borrow_mut().update(id, |d| d.agents_free = false));
            return self.show_agents();
        }
        // Stays off on the page until you say yes
        self.show_agents();
        let id = id.to_string();
        self.ask(
            Ask {
                title: format!("Trust agents fully on {name}?"),
                text:
                    "Every agent you let in can then change, delete or stop anything there without asking you, also as \
                       root. Some of it can't be undone. The list of what they did and the Stop button stay."
                        .into(),
                action: "Trust fully".into(),
                danger: true,
                alarm: true,
                ..Ask::default()
            },
            About::App,
            Then::Confirm(Box::new(move |c| {
                c.saved(c.store.borrow_mut().update(&id, |d| d.agents_free = d.agents));
                c.show_agents();
            })),
        );
    }

    /// Opens the pipe if agents are allowed in.
    pub fn start_agents(&self) {
        if !self.store.borrow().settings().agents || self.agents.borrow().server.is_some() {
            return;
        }
        let folder = self.store.borrow().folder().to_path_buf();
        let mut agents = self.agents.borrow_mut();
        agents.turn += 1;
        agents.pis = Pis::default();
        let pis = agents.pis.clone();
        agents.server = Some(self.tasks.spawn(async move {
            if let Err(e) = listen(folder, pis).await {
                let text = format!("Agents can't connect: {e:#}");
                on_ui(move |c| c.problem(&text));
            }
        }));
    }

    /// Cuts every agent off, at once.
    pub fn end_agents(&self) {
        {
            let mut agents = self.agents.borrow_mut();
            if let Some(server) = agents.server.take() {
                server.abort();
            }
            agents.turn += 1;
            agents.pis.lock().unwrap().clear();
            agents.pis = Pis::default();
            agents.allowed.clear();
            agents.pending.clear();
            agents.denied.clear();
        }
        self.drop_questions(About::Pairing);
        self.app(|a| a.set_agent_doing("".into()));
    }

    pub fn restart_agents(&self) {
        self.end_agents();
        self.start_agents();
    }

    pub fn agents_second(&self) {
        let (quiet, idle) = {
            let agents = self.agents.borrow();
            let quiet = agents.working == 0 && agents.last.is_none_or(|t| t.elapsed() > Duration::from_secs(15));
            let mut pis = agents.pis.lock().unwrap();
            let idle: Vec<_> = if agents.working == 0 {
                pis.extract_if(|_, pi| pi.used.lock().unwrap().elapsed() > IDLE).collect()
            } else {
                vec![]
            };
            (quiet, idle)
        };
        drop(idle);
        if quiet && !self.app(|a| a.get_agent_doing()).is_empty() {
            self.app(|a| a.set_agent_doing("".into()));
        }
    }

    /// Whether this agent was let in. Asks you the first time.
    fn standing(self: &Rc<Self>, code: &str, name: &str) -> Standing {
        let key = (code.to_string(), name.to_string());
        if self.store.borrow().agents().iter().any(|a| a.code == code && a.name == name) {
            return Standing::Known;
        }
        if self.agents.borrow().denied.contains(&key) {
            return Standing::Denied;
        }
        if self.agents.borrow().pending.contains(&key) {
            return Standing::Waiting;
        }
        if !self.store.borrow().code_is_ours(code) {
            return Standing::Stranger;
        }
        self.agents.borrow_mut().pending.insert(key.clone());
        let turn = self.agents.borrow().turn;
        let on: Vec<String> =
            self.store.borrow().devices().iter().filter(|d| d.agents).map(|d| d.title().to_string()).collect();
        let reach = if on.is_empty() {
            "No Pi is switched on for agents yet. You choose which ones under Agents.".to_string()
        } else {
            format!("It can then look around on {}, and asks you before it changes something.", on.join(", "))
        };
        let free: Vec<String> = self
            .store
            .borrow()
            .devices()
            .iter()
            .filter(|d| d.agents && d.agents_free)
            .map(|d| d.title().to_string())
            .collect();
        let reach = if free.is_empty() {
            reach
        } else {
            format!("{reach} You gave agents full trust on {}, so there it never asks.", free.join(", "))
        };
        let answer = Pairing { key, turn, yes: false };
        self.ask(
            Ask {
                title: format!("Let {name} in?"),
                text: format!("It was given the prompt you copied from D-VNC and wants to connect. {reach}"),
                action: "Let it in".into(),
                ..Ask::default()
            },
            About::Pairing,
            Then::Confirm(Box::new(move |_| {
                let mut answer = answer;
                answer.yes = true;
            })),
        );
        win::call_attention(self.hwnd.get());
        Standing::Waiting
    }

    fn paired(&self, key: (String, String), yes: bool) {
        self.agents.borrow_mut().pending.remove(&key);
        if yes {
            let agent = Agent { code: key.0, name: key.1, since: Local::now() };
            // The next agent gets a prompt of its own
            if line::digest(&self.agents.borrow().code) == agent.code {
                self.agents.borrow_mut().code = line::new_code();
            }
            self.saved(self.store.borrow_mut().add_agent(agent));
        } else {
            self.saved(self.store.borrow_mut().withdraw_code(&key.0));
            if line::digest(&self.agents.borrow().code) == key.0 {
                self.agents.borrow_mut().code = line::new_code();
            }
            self.agents.borrow_mut().denied.insert(key);
        }
        self.show_agents();
    }
}

/// The answer about a new agent. Dropped without a yes, it is a no.
struct Pairing {
    key: (String, String),
    turn: u64,
    yes: bool,
}

impl Drop for Pairing {
    fn drop(&mut self) {
        let (key, turn, yes) = (std::mem::take(&mut self.key), self.turn, self.yes);
        on_ui(move |c| {
            if c.agents.borrow().turn == turn {
                c.paired(key, yes);
            }
        });
    }
}

// ---------------------------------------------------------------- the pipe

/// A pipe end that only this Windows account, on this computer, can open.
fn open_pipe(name: &str, first: bool) -> Result<NamedPipeServer> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        // Full access for the owner, nothing for anyone else
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            windows::core::w!("D:P(A;;GA;;;OW)"),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )?;
        let mut security = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: false.into(),
        };
        let pipe = ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, &mut security as *mut _ as *mut c_void);
        LocalFree(Some(HLOCAL(descriptor.0)));
        Ok(pipe?)
    }
}

async fn listen(folder: PathBuf, pis: Pis) -> Result<()> {
    let name = line::pipe_name(&folder);
    // One that was just closed needs a moment to go away
    let mut tries = 0;
    let mut next = loop {
        match open_pipe(&name, true) {
            Ok(pipe) => break pipe,
            Err(_) if tries < 40 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e),
        }
    };
    // Aborting this function drops the set, which aborts every request in it
    let mut requests = tokio::task::JoinSet::new();
    loop {
        next.connect().await?;
        let pipe = std::mem::replace(&mut next, open_pipe(&name, false)?);
        requests.spawn(serve(pipe, folder.clone(), pis.clone()));
        while requests.try_join_next().is_some() {}
    }
}

async fn serve(pipe: NamedPipeServer, folder: PathBuf, pis: Pis) {
    const MOST: u64 = 1 << 20;
    let (from, mut to) = tokio::io::split(pipe);
    let mut from = BufReader::new(from.take(MOST));
    let mut text = String::new();
    let read = tokio::time::timeout(Duration::from_secs(10), from.read_line(&mut text)).await;
    let Some(request) = read.ok().and_then(|_| serde_json::from_str::<Request>(&text).ok()) else { return };
    let mut rest = [0u8; 1];
    let answer = tokio::select! {
        answer = handle(request, folder, pis) => answer.unwrap_or_else(|e| words(&format!("{e:#}"), true)),
        // The agent hung up, so it no longer wants this
        _ = from.read(&mut rest) => return,
    };
    let mut bytes = answer.to_string().into_bytes();
    bytes.push(b'\n');
    if to.write_all(&bytes).await.is_ok() {
        // Closing now would throw away what the helper hasn't read yet
        tokio::time::timeout(Duration::from_secs(10), from.read(&mut rest)).await.ok();
    }
}

// ------------------------------------------------------------ one request

/// Writes the log line when a request ends, however it ends.
struct Entry {
    folder: PathBuf,
    deed: Deed,
}

impl Drop for Entry {
    fn drop(&mut self) {
        line::log(&self.folder, &self.deed).ok();
        on_ui(|c| {
            {
                let mut agents = c.agents.borrow_mut();
                agents.working = agents.working.saturating_sub(1);
                agents.last = Some(Instant::now());
            }
            c.show_deeds();
        });
    }
}

/// Takes a question off the screen when nobody waits for its answer.
struct Question(u64);
impl Drop for Question {
    fn drop(&mut self) {
        let about = About::Agent(self.0);
        on_ui(move |c| c.drop_questions(about));
    }
}

async fn let_in(code: &str, name: &str) -> Result<()> {
    let end = Instant::now() + PATIENCE;
    while Instant::now() < end {
        let (code, name) = (code.to_string(), name.to_string());
        match ui(move |c| c.standing(&code, &name)).await? {
            Standing::Known => return Ok(()),
            Standing::Waiting => tokio::time::sleep(Duration::from_millis(250)).await,
            Standing::Denied => bail!("The person didn't let you into D-VNC. Ask them before you try again."),
            Standing::Stranger => bail!(
                "D-VNC doesn't know this connection code. Ask the person to copy a new prompt from D-VNC, under Agents."
            ),
        }
    }
    bail!("The person hasn't answered D-VNC's question about letting you in yet. Ask them to look at D-VNC.")
}

async fn handle(request: Request, folder: PathBuf, pis: Pis) -> Result<Value> {
    let Request { code, agent, tool, args } = request;
    let (code, agent) = (line::digest(&code), line::agent_name(&agent));
    let_in(&code, &agent).await?;
    let open = ui(|c| c.store.borrow().devices().iter().filter(|d| d.agents).cloned().collect::<Vec<_>>()).await?;
    match tool.as_str() {
        "" => return Ok(Value::Null),
        "list_pis" => return Ok(list(&open).await),
        _ => {}
    }
    let device = pick(&open, args["pi"].as_str().unwrap_or(""))?;
    let pi = pi_for(&pis, device.clone());
    let mut entry = Entry {
        folder,
        deed: Deed {
            at: Local::now(),
            agent: agent.clone(),
            pi: pi.device.title().into(),
            what: describe(&tool, &args),
            result: "Stopped".into(),
        },
    };
    let doing = format!("{agent} is using {}", pi.device.title());
    on_ui(move |c| {
        c.agents.borrow_mut().working += 1;
        c.app(|a| a.set_agent_doing(doing.into()));
    });
    let job = Job { agent, device, pi, what: entry.deed.what.clone() };
    let result = match tool.as_str() {
        "run_command" => job.command(&args).await,
        "screenshot" => job.screenshot().await,
        "mouse" => job.mouse(&args).await,
        "keyboard" => job.keyboard(&args).await,
        _ => Err(anyhow!("There is no tool called {tool}")),
    };
    *job.pi.used.lock().unwrap() = Instant::now();
    entry.deed.result = match &result {
        Ok(_) => "Done".into(),
        Err(e) if e.to_string() == REFUSED => "You said no".into(),
        Err(_) => "Failed".into(),
    };
    result
}

/// How a request reads in the log and in questions.
fn describe(tool: &str, args: &Value) -> String {
    let text = |k: &str| args[k].as_str().unwrap_or("").to_string();
    let number = |k: &str| args[k].as_i64().map_or("?".into(), |n| n.to_string());
    match tool {
        "run_command" => {
            let root = if args["as_root"].as_bool() == Some(true) { "As root: " } else { "" };
            let input = text("stdin");
            let input = if input.is_empty() { String::new() } else { format!("\n\nWith this input:\n{input}") };
            format!("{root}{}{input}", text("command"))
        }
        "screenshot" => "Looked at the screen".into(),
        "mouse" => {
            let to = match text("action").as_str() {
                "drag" => format!(" to {}, {}", number("to_x"), number("to_y")),
                "scroll" => format!(" by {}", number("amount")),
                _ => String::new(),
            };
            format!("Mouse: {} at {}, {}{to}", text("action").replace('_', " "), number("x"), number("y"))
        }
        "keyboard" => {
            let mut parts = vec![];
            if !text("text").is_empty() {
                parts.push(format!("Typed: {}", text("text")));
            }
            if !text("keys").is_empty() {
                parts.push(format!("Pressed: {}", text("keys")));
            }
            parts.join("\n")
        }
        other => other.into(),
    }
}

async fn list(open: &[Device]) -> Value {
    if open.is_empty() {
        return words(
            "The person hasn't switched on any Pi for agents. Ask them to do that in D-VNC, under Agents.",
            false,
        );
    }
    let pis = futures::future::join_all(open.iter().map(|d| async move {
        json!({
            "name": d.title(),
            "id": d.id,
            "address": d.host,
            "online": dvnc::discover::awake(&d.host, d.ssh_port).await,
            "looking_only": d.view_only,
            "asks_before_changes": !d.agents_free,
        })
    }))
    .await;
    words(&serde_json::to_string_pretty(&pis).unwrap_or_default(), false)
}

fn pick(open: &[Device], name: &str) -> Result<Device> {
    let names = || open.iter().map(|d| format!("{} ({})", d.title(), d.id)).collect::<Vec<_>>().join(", ");
    if open.is_empty() {
        bail!("The person hasn't switched on any Pi for agents. Ask them to do that in D-VNC, under Agents.");
    }
    let found: Vec<&Device> = if name.is_empty() {
        open.iter().collect()
    } else {
        open.iter().filter(|d| d.id == name || d.title().eq_ignore_ascii_case(name.trim())).collect()
    };
    match found[..] {
        [one] => Ok(one.clone()),
        [] => bail!("No Pi called \"{name}\" is switched on for agents. There is: {}", names()),
        _ => bail!("Say which Pi, by id: {}", names()),
    }
}

fn pi_for(pis: &Pis, device: Device) -> Arc<Pi> {
    let mut pis = pis.lock().unwrap();
    let pi = pis.entry(device.id.clone()).or_insert_with(|| {
        Arc::new(Pi { device, ssh: Default::default(), desk: Default::default(), used: Mutex::new(Instant::now()) })
    });
    *pi.used.lock().unwrap() = Instant::now();
    pi.clone()
}

/// A place in a screenshot.
type Place = (f64, f64);

struct Job {
    agent: String,
    /// As it is set up now; the open line may be older.
    device: Device,
    pi: Arc<Pi>,
    what: String,
}

impl Job {
    /// Returns once you agree, straight away if there is nothing to ask.
    async fn agree(&self, risk: Risk) -> Result<()> {
        if risk == Risk::Look {
            return Ok(());
        }
        let id = self.device.id.clone();
        let free = id.clone();
        if ui(move |c| c.store.borrow().device(&free).is_some_and(|d| d.agents && d.agents_free)).await? {
            return Ok(());
        }
        if risk == Risk::Change {
            let id = id.clone();
            if ui(move |c| c.agents.borrow().allowed.get(&id).is_some_and(|t| t.elapsed() < ALLOWED)).await? {
                return Ok(());
            }
        }
        static NUMBER: AtomicU64 = AtomicU64::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let name = self.device.title();
        let danger = risk == Risk::Danger;
        let ask = Ask {
            title: format!("Let {} do this on {name}?", self.agent),
            text: if danger {
                "This could delete something, stop something, or show a password. D-VNC always asks about these.".into()
            } else {
                "This can change something on the Pi.".to_string()
            },
            detail: plain(&self.what, 40_000),
            action: if danger { "Yes, do it" } else { "Just this once" }.into(),
            more: if danger { String::new() } else { "Allow changes for an hour".into() },
            danger,
            alarm: danger,
            ..Ask::default()
        };
        let (tx, rx) = oneshot::channel();
        let _question = Question(number);
        on_ui(move |c| {
            let then = Then::Choice(Box::new(move |c: &Rc<Control>, more| {
                if more {
                    c.agents.borrow_mut().allowed.insert(id, Instant::now());
                }
                tx.send(()).ok();
            }));
            c.ask(ask, About::Agent(number), then);
            win::call_attention(c.hwnd.get());
        });
        match tokio::time::timeout(PATIENCE, rx).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => bail!(REFUSED),
            Err(_) => bail!("The person didn't answer D-VNC's question in time, so nothing was done. Ask them."),
        }
    }

    async fn command(&self, args: &Value) -> Result<Value> {
        let command = args["command"].as_str().unwrap_or("");
        let input = args["stdin"].as_str().filter(|s| !s.is_empty());
        let root = args["as_root"].as_bool().unwrap_or(false);
        let limit = Duration::from_secs(args["timeout_seconds"].as_u64().unwrap_or(120).clamp(1, 1800));
        if command.trim().is_empty() || command.contains('\0') {
            bail!("Give a command to run");
        }
        if command.len() > 30_000 || input.is_some_and(|i| i.len() > 200_000) {
            bail!("That is too long. Send it in smaller parts");
        }
        if root && input.is_some() {
            bail!("stdin can't be used with as_root. Write a file first, then move it as root");
        }
        // The question shows everything, so it must fit in one
        if self.what.chars().count() > 40_000 {
            bail!("That is too long for the person to read. Send it in parts of at most 40,000 characters");
        }
        let risk = match input {
            _ if root => Risk::Danger,
            Some(input) => policy::command(command).max(policy::command(input)).max(Risk::Change),
            None => policy::command(command),
        };
        self.agree(risk).await?;
        let ssh = self.pi.ssh().await?;
        let root = if root { Some(self.pi.root_password().await?) } else { None };
        let out = ssh.exec(command, input, root, limit).await?;
        let end = match (out.timed_out, out.code) {
            (true, _) => format!("Ended after {} seconds, before it was finished.", limit.as_secs()),
            (_, Some(code)) => format!("Exit code {code}"),
            (_, None) => "The Pi ended the command early.".into(),
        };
        let failed = out.timed_out || out.code.is_none();
        Ok(words(&if out.text.is_empty() { end } else { format!("{}\n\n{end}", out.text) }, failed))
    }

    async fn screenshot(&self) -> Result<Value> {
        let mut desk = self.pi.desk().await?;
        let desk = desk.as_mut().ok_or_else(|| anyhow!("The screen closed"))?;
        // Wait for a picture, then for it to stop changing
        let start = Instant::now();
        let mut seen = (desk.screen.frames.load(Ordering::Relaxed), Instant::now());
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let frames = desk.screen.frames.load(Ordering::Relaxed);
            if frames != seen.0 {
                seen = (frames, Instant::now());
            }
            if frames > 0 && (seen.1.elapsed() > Duration::from_millis(350) || start.elapsed() > Duration::from_secs(3))
            {
                break;
            }
            if let State::Down(why) = &*desk.state.borrow() {
                bail!("The screen closed: {why}");
            }
            if start.elapsed() > Duration::from_secs(12) {
                bail!("The Pi connected but sent no picture");
            }
        }
        let screen = desk.screen.clone();
        let (width, size, data, kind) = tokio::task::spawn_blocking(move || {
            let picture = screen.picture().ok_or_else(|| anyhow!("The Pi sent no picture"))?;
            small_picture(picture.width, picture.height, picture.rgba)
        })
        .await??;
        desk.shown = Some((width, size.0, size.1));
        let height = (size.1 as u64 * width as u64 / size.0 as u64).max(1);
        Ok(json!({ "isError": false, "content": [
            { "type": "image", "data": data, "mimeType": kind },
            { "type": "text", "text": format!("{width}x{height} pixels. Use these for x and y.") }
        ] }))
    }

    fn may_touch(&self) -> Result<()> {
        if self.device.view_only {
            bail!("The person set this Pi to \"Look, don't touch\", so the mouse and keyboard are off. Ask them.");
        }
        Ok(())
    }

    /// Where two places in the last screenshot are on the real screen.
    async fn places(&self, from: Place, to: Place) -> Result<(Arc<Session>, (i32, i32), (i32, i32))> {
        let desk = self.pi.desk().await?;
        let desk = desk.as_ref().ok_or_else(|| anyhow!("The screen closed"))?;
        let Some((shown, width, height)) = desk.shown else { bail!("Take a screenshot of this Pi first") };
        let real = |(x, y): Place| {
            let scale = width as f64 / shown as f64;
            let at = |v: f64| ((v + 0.5) * scale).floor() as i32;
            let (x, y) = (at(x), at(y));
            if x < 0 || y < 0 || x >= width as i32 || y >= height as i32 {
                bail!("That is outside the screen");
            }
            Ok((x, y))
        };
        Ok((desk.engine()?, real(from)?, real(to)?))
    }

    async fn mouse(&self, args: &Value) -> Result<Value> {
        self.may_touch()?;
        let action = args["action"].as_str().unwrap_or("").to_string();
        let point = |x: &str, y: &str| match (args[x].as_f64(), args[y].as_f64()) {
            (Some(x), Some(y)) => Ok((x, y)),
            _ => Err(anyhow!("{x} and {y} are needed")),
        };
        let button = match action.as_str() {
            "click" | "double_click" | "drag" => 1,
            "middle_click" => 2,
            "right_click" => 4,
            "move" | "scroll" => 0,
            _ => bail!("There is no mouse action called \"{action}\""),
        };
        let from = point("x", "y")?;
        let to = if action == "drag" { point("to_x", "to_y")? } else { from };
        let amount = args["amount"].as_i64().unwrap_or(3).clamp(-50, 50);
        // Checked before you are asked, and again after, as the screen may have changed
        self.places(from, to).await?;
        self.agree(Risk::Change).await?;
        let (engine, from, to) = self.places(from, to).await?;
        // Never left halfway, or a button would stay down
        tokio::task::spawn_blocking(move || {
            let wait = |ms| std::thread::sleep(Duration::from_millis(ms));
            let press = |bit: u32, at: (i32, i32)| {
                engine.pointer(at.0, at.1, bit);
                wait(40);
                engine.pointer(at.0, at.1, 0);
                wait(40);
            };
            engine.pointer(from.0, from.1, 0);
            wait(60);
            match action.as_str() {
                "drag" => {
                    engine.pointer(from.0, from.1, 1);
                    for step in 1..=20 {
                        wait(15);
                        let part = |a: i32, b: i32| a + (b - a) * step / 20;
                        engine.pointer(part(from.0, to.0), part(from.1, to.1), 1);
                    }
                    wait(60);
                    engine.pointer(to.0, to.1, 0);
                }
                "scroll" => (0..amount.abs()).for_each(|_| press(if amount < 0 { 8 } else { 16 }, from)),
                "double_click" => (0..2).for_each(|_| press(1, from)),
                "move" => {}
                _ => press(button, from),
            }
        })
        .await?;
        Ok(words("Done. Take a screenshot to see the effect.", false))
    }

    async fn keyboard(&self, args: &Value) -> Result<Value> {
        self.may_touch()?;
        let text = args["text"].as_str().unwrap_or("").to_string();
        let keys = args["keys"].as_str().unwrap_or("").trim().to_lowercase();
        if text.is_empty() && keys.is_empty() {
            bail!("Give text to type or keys to press");
        }
        if text.chars().count() > 4000 {
            bail!("That is too long to type. Write a file with run_command instead");
        }
        let syms = key_names(&keys)?;
        // Typing into a terminal is running a command, also when it is done in pieces
        let line = {
            let desk = self.pi.desk().await?;
            format!("{}{text}", desk.as_ref().map(|d| d.typed.as_str()).unwrap_or(""))
        };
        let risky = policy::command(&line) == Risk::Danger || keys.contains("ctrl+alt+del");
        self.agree(if risky { Risk::Danger } else { Risk::Change }).await?;
        let mut desk = self.pi.desk().await?;
        let desk = desk.as_mut().ok_or_else(|| anyhow!("The screen closed"))?;
        let engine = desk.engine()?;
        if !text.is_empty() {
            engine.type_text(&text);
        }
        if !syms.is_empty() {
            engine.chord(&syms);
        }
        let sent = matches!(keys.as_str(), "enter" | "return" | "ctrl+c" | "escape" | "esc");
        desk.typed = if sent { String::new() } else { line.rsplit('\n').next().unwrap_or("").to_string() };
        Ok(words("Done. Take a screenshot to see the effect.", false))
    }
}

fn key_names(keys: &str) -> Result<Vec<u32>> {
    if keys.is_empty() {
        return Ok(vec![]);
    }
    // "ctrl++" means Ctrl and the plus key
    let (keys, plus) = match keys.strip_suffix("++") {
        Some(rest) => (rest, true),
        None if keys == "+" => ("", true),
        None => (keys, false),
    };
    let mut out = vec![];
    for key in keys.split('+').map(str::trim).filter(|k| !k.is_empty()) {
        let one = |sym: u32| vec![sym];
        out.extend(match key {
            "enter" | "return" => one(0xff0d),
            "esc" => keysyms("escape"),
            "del" => keysyms("delete"),
            "win" | "cmd" | "meta" => keysyms("super"),
            "control" => keysyms("ctrl"),
            "backspace" => one(0xff08),
            "space" => one(0x20),
            "insert" => one(0xff63),
            "home" => one(0xff50),
            "left" => one(0xff51),
            "up" => one(0xff52),
            "right" => one(0xff53),
            "down" => one(0xff54),
            "pageup" | "page_up" => one(0xff55),
            "pagedown" | "page_down" => one(0xff56),
            "end" => one(0xff57),
            "menu" => one(0xff67),
            "ctrl" | "alt" | "shift" | "super" | "delete" | "escape" | "tab" | "print" => keysyms(key),
            f if f.strip_prefix('f').and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| (1..=12).contains(&n)) => {
                one(0xffbd + f[1..].parse::<u32>()?)
            }
            c if c.chars().count() == 1 => keysyms(c),
            other => bail!("There is no key called \"{other}\""),
        });
    }
    if plus {
        out.push(engine::keysym('+'));
    }
    Ok(out)
}

/// A picture small enough for an agent: its width, the real size, the data
/// and what kind it is.
fn small_picture(w: u32, h: u32, rgba: Vec<u8>) -> Result<(u32, (u32, u32), String, &'static str)> {
    use image::{DynamicImage, ExtendedColorType, ImageEncoder, codecs::jpeg::JpegEncoder, codecs::png::PngEncoder};
    const EDGE: u32 = 1568;
    let whole = image::RgbaImage::from_raw(w, h, rgba).ok_or_else(|| anyhow!("The picture is damaged"))?;
    let mut picture = DynamicImage::ImageRgba8(whole).into_rgb8();
    if w.max(h) > EDGE {
        let scale = |v: u32| (v as u64 * EDGE as u64 / w.max(h) as u64).max(1) as u32;
        picture = image::imageops::resize(&picture, scale(w), scale(h), image::imageops::FilterType::Triangle);
    }
    let (nw, nh) = picture.dimensions();
    let mut out = vec![];
    PngEncoder::new(&mut out).write_image(&picture, nw, nh, ExtendedColorType::Rgb8)?;
    let mut kind = "image/png";
    if out.len() > 600_000 {
        out.clear();
        JpegEncoder::new_with_quality(&mut out, 85).write_image(&picture, nw, nh, ExtendedColorType::Rgb8)?;
        kind = "image/jpeg";
    }
    Ok((nw, (w, h), base64::engine::general_purpose::STANDARD.encode(out), kind))
}

// --------------------------------------------------------- lines to the Pi

impl Pi {
    async fn ssh(&self) -> Result<Arc<Ssh>> {
        let mut ssh = self.ssh.lock().await;
        if let Some(open) = ssh.as_ref().filter(|s| !s.is_closed()) {
            return Ok(open.clone());
        }
        // You may have confirmed its identity since
        let device = self.fresh().await?;
        let new = super::remote::open_ssh(&device).await?;
        *ssh = Some(new.clone());
        Ok(new)
    }

    async fn fresh(&self) -> Result<Device> {
        let id = self.device.id.clone();
        let found = ui(move |c| c.store.borrow().device(&id).filter(|d| d.agents).cloned()).await?;
        found.ok_or_else(|| anyhow!("The person switched this Pi off for agents"))
    }

    /// The saved password that fits the SSH user.
    async fn root_password(&self) -> Result<Option<Zeroizing<String>>> {
        let device = self.fresh().await?;
        let user = device.ssh_login().to_string();
        let own = vault::read(&device, Slot::Ssh)?;
        let shared = vault::read(&device, Slot::Vnc)?.filter(|l| !l.username.is_empty());
        let found = [own, shared].into_iter().flatten().find(|l| user.is_empty() || l.username == user);
        if found.is_some() {
            super::remote::unlock(&device).await?;
        }
        Ok(found.map(|l| l.password))
    }

    async fn desk(&self) -> Result<tokio::sync::MutexGuard<'_, Option<Desk>>> {
        let mut desk = self.desk.lock().await;
        if desk.as_ref().is_some_and(|d| *d.state.borrow() == State::Up) {
            return Ok(desk);
        }
        *desk = None;
        let device = self.fresh().await?;
        let id = device.id.clone();
        let mut login = ui(move |c| c.live_login(&id)).await?;
        if login.is_none() {
            login = vault::read(&device, Slot::Vnc)?;
            if login.is_none() && device.tunnel {
                login = vault::read(&device, Slot::Ssh)?;
            }
            if login.is_some() {
                super::remote::unlock(&device).await?;
            }
        }
        let socket = if device.tunnel {
            self.ssh().await?.tunnel(device.port).await?
        } else {
            let device = device.clone();
            tokio::task::spawn_blocking(move || dial(&device)).await?.map_err(|f| anyhow!("{}. {}", f.title, f.hint))?
        };
        let types = if device.require_encryption && !device.tunnel { engine::ENCRYPTED_ONLY } else { engine::ANY };
        let server = format!("{}:{}", device.host, device.port);
        let screen = Arc::<Screen>::default();
        let (tx, state) = watch::channel(State::Opening);
        let eyes = Eyes { device, login, screen: screen.clone(), state: tx, problem: Mutex::default() };
        let picture = PictureMode::Balanced.engine();
        let engine = tokio::task::spawn_blocking(move || Session::open(socket, &server, types, false, picture, eyes));
        let mut new = Desk { engine: Some(Arc::new(engine.await??)), screen, state, shown: None, typed: String::new() };
        let up = tokio::time::timeout(Duration::from_secs(20), new.state.wait_for(|s| *s != State::Opening)).await;
        match up.map(|s| s.map(|s| s.clone())) {
            Ok(Ok(State::Up)) => {}
            Ok(Ok(State::Down(why))) => bail!("The Pi's screen didn't open: {why}"),
            _ => bail!("The Pi's screen took too long to open"),
        }
        *desk = Some(new);
        Ok(desk)
    }
}

impl Desk {
    fn engine(&self) -> Result<Arc<Session>> {
        self.engine.clone().ok_or_else(|| anyhow!("The screen closed"))
    }
}

/// The engine's side of an agent's view. It never asks you anything: what you
/// haven't accepted in a session of your own is refused here.
struct Eyes {
    device: Device,
    login: Option<Login>,
    screen: Arc<Screen>,
    state: watch::Sender<State>,
    problem: Mutex<String>,
}

impl Eyes {
    fn refuse(&self, why: &str) {
        *self.problem.lock().unwrap() = why.into();
    }
}

impl Events for Eyes {
    fn connected(&self, _: &str, _: &str, _: bool) {
        self.state.send_replace(State::Up);
    }
    fn closed(&self, reason: CloseReason, message: &str) {
        let mut why = std::mem::take(&mut *self.problem.lock().unwrap());
        if why.is_empty() {
            why = match reason {
                CloseReason::Auth => {
                    "it didn't accept the saved password. Ask the person to connect to it once in D-VNC.".into()
                }
                _ if message.is_empty() => "the connection ended".into(),
                _ => message.into(),
            };
        }
        self.state.send_replace(State::Down(why));
    }
    fn credentials(&self, need_user: bool, secure: bool) -> Option<Login> {
        if !secure && !self.device.tunnel && !self.device.trusted.contains_key(PLAIN) {
            self.refuse("its connection isn't private. Ask the person to connect to it once in D-VNC and accept that.");
            return None;
        }
        let login = self.login.as_ref().filter(|l| !need_user || !l.username.is_empty());
        if login.is_none() {
            self.refuse(
                "D-VNC has no saved password for it. Ask the person to connect to it once in D-VNC with \"Remember on \
                 this computer\" switched on.",
            );
        }
        login.map(copy)
    }
    fn identity(&self, _: IdentityKind, sha256: &str, _: &str) -> bool {
        let known = self.device.trusted.get("vnc");
        // Inside the tunnel SSH has already proved which machine this is
        let fine = known.map_or(self.device.tunnel, |k| k == sha256);
        if !fine {
            self.refuse(if known.is_some() {
                "it shows a different identity from before. Tell the person, and ask them to connect to it in D-VNC."
            } else {
                "the person hasn't confirmed its identity yet. Ask them to connect to it once in D-VNC."
            });
        }
        fine
    }
    fn resized(&self, _: i32, _: i32) {}
    fn frame(&self, frame: Frame<'_>) {
        self.screen.take(frame);
    }
    fn cursor(&self, _: i32, _: i32, _: (i32, i32), _: &[u8]) {}
    fn clipboard(&self, _: &str) {}
}

/// Gives commands that were just stopped a moment to end before the app goes.
pub fn finish_ending() {
    let start = Instant::now();
    std::thread::sleep(Duration::from_millis(50));
    while dvnc::ssh::ENDING.load(Ordering::SeqCst) > 0 && start.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(20));
    }
}
