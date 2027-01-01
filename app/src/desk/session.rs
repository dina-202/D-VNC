//! One visit to the Pi: connecting, the picture, keys, mouse and clipboard.

use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use dvnc::engine::{self, CloseReason, Events, Frame, IdentityKind, Login, Session};
use dvnc::record::Recorder;
use dvnc::store::{Device, PictureMode, Visit};
use dvnc::vault::{self, Slot};
use slint::ComponentHandle;
use windows::Win32::UI::Input::KeyboardAndMouse::{VK_CONTROL, VK_F8, VK_MENU, VK_RETURN};
use windows::Win32::UI::WindowsAndMessaging::{WM_KEYDOWN, WM_SYSKEYDOWN};

use super::control::{About, Ask, Control, Then, control, model, on_ui};
use super::screen::{Painter, Screen};
use super::win::{self, Pointer};
use super::{App, CommandRow, Page, Panel, Phase};

/// Counts connection attempts, so late news from an old one is ignored.
static ATTEMPT: AtomicU64 = AtomicU64::new(0);

/// Trust entry for a device whose unencrypted line was accepted.
pub const PLAIN: &str = "unencrypted";

type Kept = Arc<Mutex<Option<Login>>>;

pub struct Live {
    pub device: Device,
    attempt: u64,
    engine: Option<Arc<Session>>,
    screen: Arc<Screen>,
    /// The login that works, for reconnecting without asking again.
    login: Kept,
    remember: Kept,
    connected: bool,
    started: Option<(DateTime<Local>, Instant)>,
    tries: u32,
    retry_at: Option<Instant>,
    sign_in_error: String,
    problem: String,
    buttons: u32,
    at: (i32, i32),
    wheel: (f32, f32),
    pointer: Option<Pointer>,
    clipboard_serial: u32,
    recording: Option<Recording>,
    counted: (Instant, u64, u64),
}

struct Recording {
    stop: Arc<AtomicBool>,
    since: Instant,
    worker: JoinHandle<()>,
}

pub fn copy(login: &Login) -> Login {
    Login { username: login.username.clone(), password: login.password.clone() }
}

/// Hangs up without making the interface wait for the engine's thread.
pub fn hang_up(engine: Option<Arc<Session>>) {
    if let Some(engine) = engine {
        std::thread::spawn(move || drop(engine));
    }
}

/// Puts a question on screen from another thread and waits for the answer.
fn ask_and_wait<T: Send + 'static>(
    attempt: u64,
    ask: Ask,
    then: impl FnOnce(mpsc::Sender<T>) -> Then + Send + 'static,
) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    on_ui(move |c| {
        if c.is_current(attempt) {
            c.ask(ask, About::Session, then(tx));
        }
    });
    rx.recv().ok()
}

pub fn fingerprint(hex: &str) -> String {
    let pairs: Vec<&str> = (0..hex.len() / 2).map(|i| &hex[i * 2..i * 2 + 2]).collect();
    pairs.chunks(8).map(|c| c.join(" ")).collect::<Vec<_>>().join("\n")
}

pub fn identity_question(name: &str, sha256: &str, details: &str, changed: bool) -> Ask {
    let detail = if details.is_empty() { fingerprint(sha256) } else { format!("{details}\n\n{}", fingerprint(sha256)) };
    if changed {
        Ask {
            title: "This doesn't look like the same Pi".into(),
            text: format!(
                "{name} is showing a different identity from last time. That's normal if you reinstalled its system or \
                 changed its VNC server. If you didn't, someone may be pretending to be it, so cancel."
            ),
            detail,
            action: "I changed it, continue".into(),
            danger: true,
            alarm: true,
            ..Ask::default()
        }
    } else {
        Ask {
            title: "Is this your Pi?".into(),
            text: format!(
                "You haven't connected to {name} from this computer before. This identity will be remembered, and \
                 you'll be warned if it ever changes."
            ),
            detail,
            action: "Yes, connect".into(),
            ..Ask::default()
        }
    }
}

/// The engine's side of a session. Runs on the session's thread.
struct Line {
    attempt: u64,
    device: Device,
    screen: Arc<Screen>,
    login: Kept,
    /// What to save once the Pi has accepted it. Outlives an attempt that
    /// drops halfway, because the next one signs in without asking again.
    remember: Kept,
    ask_again: Option<String>,
}

impl Events for Line {
    fn connected(&self, _name: &str, security: &str, secure: bool) {
        if let Some(login) = self.remember.lock().unwrap().take() {
            let saved = vault::save(&self.device, Slot::Vnc, &login);
            if saved.is_err() {
                on_ui(|c| c.problem("You're signed in, but Windows could not save the password"));
            }
        }
        let (attempt, security, tunnel) = (self.attempt, security.to_string(), self.device.tunnel);
        on_ui(move |c| c.connected(attempt, &security, secure, tunnel));
    }

    fn closed(&self, reason: CloseReason, message: &str) {
        let (attempt, message) = (self.attempt, message.to_string());
        on_ui(move |c| c.closed(attempt, reason, &message));
    }

    fn credentials(&self, need_user: bool, secure: bool) -> Option<Login> {
        let private = secure || self.device.tunnel;
        if !private && !self.device.trusted.contains_key(PLAIN) {
            let ask = Ask {
                title: "This connection isn't private".into(),
                text: format!(
                    "{} can't encrypt its screen. Anyone on the same network could see what you see and type. On your \
                     own home network that may be fine. To fix it, edit the device and turn on \"Send the screen through SSH\".",
                    self.device.title()
                ),
                action: "Connect anyway".into(),
                danger: true,
                alarm: true,
                ..Ask::default()
            };
            ask_and_wait::<()>(self.attempt, ask, |tx| {
                Then::Confirm(Box::new(move |_| {
                    tx.send(()).ok();
                }))
            })?;
            let id = self.device.id.clone();
            on_ui(move |c| {
                c.saved(c.store.borrow_mut().update(&id, |d| drop(d.trusted.insert(PLAIN.into(), "accepted".into()))));
            });
        }
        if self.ask_again.is_none() {
            if let Some(login) = self.login.lock().unwrap().as_ref() {
                return Some(copy(login));
            }
            if let Ok(Some(login)) = vault::read(&self.device, Slot::Vnc)
                && (!need_user || !login.username.is_empty())
            {
                *self.login.lock().unwrap() = Some(copy(&login));
                return Some(login);
            }
            // The tunnel has just been opened with this, and it is usually the same
            if self.device.tunnel
                && need_user
                && let Ok(Some(login)) = vault::read(&self.device, Slot::Ssh)
            {
                *self.login.lock().unwrap() = Some(copy(&login));
                return Some(login);
            }
        }
        let ask = Ask {
            title: format!("Sign in to {}", self.device.title()),
            text: match (private, need_user) {
                (false, _) => "This connection isn't encrypted.",
                (true, true) => "Use the name and password you have on the Pi. The connection is encrypted.",
                (true, false) => "Use the Pi's VNC password. The connection is encrypted.",
            }
            .into(),
            value: self.device.username.clone(),
            error: self.ask_again.clone().unwrap_or_default(),
            need_user,
            secure: private,
            ..Ask::default()
        };
        let (login, remember) = ask_and_wait(self.attempt, ask, |tx| {
            Then::Login(Box::new(move |login, remember| {
                tx.send((login, remember)).ok();
            }))
        })?;
        *self.remember.lock().unwrap() = remember.then(|| copy(&login));
        *self.login.lock().unwrap() = Some(copy(&login));
        if need_user && self.device.username != login.username {
            let (id, name) = (self.device.id.clone(), login.username.clone());
            on_ui(move |c| {
                c.saved(c.store.borrow_mut().update(&id, |d| d.username = name));
            });
        }
        let attempt = self.attempt;
        on_ui(move |c| c.step(attempt, "Signing in…"));
        Some(login)
    }

    fn identity(&self, kind: IdentityKind, sha256: &str, details: &str) -> bool {
        let known = self.device.trusted.get("vnc");
        if known.is_some_and(|k| k == sha256) {
            return true;
        }
        // Inside the tunnel SSH has already proved which machine this is
        if known.is_some() || !self.device.tunnel {
            let details = if kind == IdentityKind::HostKey { format!("Signature  {details}") } else { String::new() };
            let ask = identity_question(self.device.title(), sha256, &details, known.is_some());
            if ask_and_wait::<()>(self.attempt, ask, |tx| {
                Then::Identity(Box::new(move |_| {
                    tx.send(()).ok();
                }))
            })
            .is_none()
            {
                return false;
            }
        }
        let (id, sha256) = (self.device.id.clone(), sha256.to_string());
        on_ui(move |c| {
            c.saved(c.store.borrow_mut().update(&id, |d| drop(d.trusted.insert("vnc".into(), sha256))));
        });
        true
    }

    fn resized(&self, width: i32, height: i32) {
        let attempt = self.attempt;
        on_ui(move |c| {
            if c.is_current(attempt) {
                c.app(|a| {
                    a.set_screen_width(width as f32);
                    a.set_screen_height(height as f32);
                });
            }
        });
    }

    fn frame(&self, frame: Frame<'_>) {
        if self.screen.take(frame) {
            on_ui(|c| c.repaint());
        }
    }

    fn cursor(&self, width: i32, height: i32, hot: (i32, i32), rgba: &[u8]) {
        let (attempt, rgba) = (self.attempt, rgba.to_vec());
        on_ui(move |c| {
            if let Some(live) = c.live.borrow_mut().as_mut().filter(|l| l.attempt == attempt) {
                live.pointer = Pointer::new(width, height, hot, &rgba);
            }
            if c.hovering.get() {
                c.show_pointer();
            }
        });
    }

    fn clipboard(&self, text: &str) {
        let (attempt, text) = (self.attempt, text.to_string());
        on_ui(move |c| {
            if !c.is_current(attempt) || !c.store.borrow().settings().share_clipboard {
                return;
            }
            if win::set_clipboard_text(c.hwnd.get(), &text)
                && let Some(live) = c.live.borrow_mut().as_mut()
            {
                live.clipboard_serial = win::clipboard_serial();
            }
        });
    }

    fn leds(&self, state: u32) {
        on_ui(move |c| {
            if c.capturing.get() {
                engine::keyboard_set_leds(state);
            }
        });
    }
}

/// Why a connection failed, in words, and what might fix it.
pub struct Failure {
    pub title: String,
    pub hint: String,
    fix: &'static str,
}

const TURN_ON_VNC: &str = "Turn on VNC";

pub fn dial(device: &Device) -> Result<TcpStream, Failure> {
    let host = device.host.as_str();
    let addresses: Vec<_> = (host, device.port).to_socket_addrs().map(Iterator::collect).unwrap_or_default();
    if addresses.is_empty() {
        return Err(Failure {
            title: format!("Can't find {host}"),
            hint: "Check the spelling, and that the Pi is on and on the same network. Its numeric address often works when its name doesn't.".into(),
            fix: "",
        });
    }
    let mut refused = false;
    for address in addresses {
        match TcpStream::connect_timeout(&address, Duration::from_secs(6)) {
            Ok(stream) => return Ok(stream),
            Err(e) => refused |= e.kind() == std::io::ErrorKind::ConnectionRefused,
        }
    }
    Err(if refused {
        Failure {
            title: "The Pi is on, but VNC isn't".into(),
            hint: "D-VNC can turn it on for you over SSH. Or on the Pi, open Raspberry Pi Configuration, then Interfaces, and switch on VNC.".into(),
            fix: TURN_ON_VNC,
        }
    } else {
        Failure {
            title: format!("{} isn't answering", device.title()),
            hint: "Check that the Pi is on and on the same network as this computer.".into(),
            fix: "",
        }
    })
}

const COMMANDS: &[(&str, &str, &str)] = &[
    ("fullscreen", "Full screen on or off", "Ctrl Alt Enter"),
    ("home", "Back to devices, stay connected", ""),
    ("cad", "Send Ctrl Alt Del", ""),
    ("terminal-keys", "Open a terminal on the Pi", "Ctrl Alt T"),
    ("type", "Type out the clipboard", ""),
    ("screenshot", "Take a screenshot", ""),
    ("record", "Start or stop recording", ""),
    ("files", "Files", ""),
    ("health", "Pi health and power", ""),
    ("view", "Picture and zoom", ""),
    ("fit", "Fit the screen to the window", ""),
    ("actual", "Show at actual size", ""),
    ("look", "Look, don't touch: on or off", ""),
    ("stats", "Connection speed on or off", ""),
    ("refresh", "Draw the whole screen again", ""),
    ("ssh", "Open an SSH terminal window", ""),
    ("f8", "Send F8 to the Pi", "F8"),
    ("disconnect", "Disconnect", ""),
];

pub fn keysyms(keys: &str) -> Vec<u32> {
    keys.split('+')
        .filter_map(|k| {
            Some(match k {
                "ctrl" => 0xffe3,
                "alt" => 0xffe9,
                "shift" => 0xffe1,
                "super" => 0xffeb,
                "delete" => 0xffff,
                "escape" => 0xff1b,
                "tab" => 0xff09,
                "print" => 0xff61,
                "f4" => 0xffc1,
                "f8" => 0xffc5,
                k => engine::keysym(k.chars().next()?),
            })
        })
        .collect()
}

pub extern "C" fn key_sink(_: *mut std::ffi::c_void, system: i32, code: u32, keysym: u32, down: i32) {
    if let Some(engine) = control().and_then(|c| c.engine()) {
        engine.key(system, code, keysym, down != 0);
    }
}

impl Control {
    pub fn wire_session(&self, app: &App<'_>) {
        macro_rules! on {
            ($($event:ident => |$c:ident $(, $arg:ident)*| $body:expr;)*) => {$(
                app.$event(move |$($arg),*| {
                    if let Some($c) = control() { $body; }
                });
            )*};
        }
        on! {
            on_capture => |c, on| c.set_capture(on);
            on_pointer => |c, x, y, what| c.pointer(x, y, what);
            on_wheel => |c, x, y, dx, dy| c.turn_wheel(x, y, dx, dy);
            on_screen_hover => |c, on| c.hovering.set(on);
            on_disconnect => |c| c.leave();
            on_retry => |c| c.retry();
            on_fix_failure => |c| c.turn_on_vnc();
            on_set_picture => |c, mode| c.set_picture(mode);
            on_set_view_only => |c, on| c.remember_view_only(on);
            on_fit_remote => |c, w, h| c.fit_remote(w, h);
            on_toggle_fullscreen => |c| c.toggle_fullscreen();
            on_screenshot => |c| c.screenshot();
            on_toggle_recording => |c| c.toggle_recording();
            on_send_keys => |c, keys| c.send_keys(&keys);
            on_type_clipboard => |c| c.type_clipboard();
            on_filter_commands => |c, text| c.filter_commands(&text);
            on_run_command => |c, id| c.run_command(&id);
        }
    }

    pub fn is_current(&self, attempt: u64) -> bool {
        self.live.borrow().as_ref().is_some_and(|l| l.attempt == attempt)
    }
    pub fn connected_device(&self) -> Option<String> {
        self.live.borrow().as_ref().filter(|l| l.connected).map(|l| l.device.id.clone())
    }
    /// The login of the open session, if it is with this device.
    pub fn live_login(&self, id: &str) -> Option<Login> {
        let live = self.live.borrow();
        let live = live.as_ref().filter(|l| l.connected && l.device.id == id)?;
        live.login.lock().unwrap().as_ref().map(copy)
    }
    pub fn engine(&self) -> Option<Arc<Session>> {
        self.live.try_borrow().ok()?.as_ref().filter(|l| l.connected)?.engine.clone()
    }

    // ---- Connecting ----

    pub fn connect(self: &Rc<Self>, id: &str) {
        let running = self.live.borrow().as_ref().map(|l| l.device.id.clone());
        if let Some(running) = running {
            if running == id && self.app(|a| a.get_phase()) != Phase::Failed {
                self.show_session();
                return;
            }
            self.leave();
        }
        let Some(device) = self.store.borrow().device(id).cloned() else { return };
        self.app(|a| {
            a.set_session_name(device.title().into());
            a.set_picture(device.picture.index() as i32);
            a.set_view_only(device.view_only);
            a.set_zoom_mode(0);
            a.set_can_resize(false);
            a.set_has_screen(false);
            a.set_stats("".into());
        });
        *self.live.borrow_mut() = Some(Live {
            device,
            attempt: 0,
            engine: None,
            screen: Arc::default(),
            login: Kept::default(),
            remember: Kept::default(),
            connected: false,
            started: None,
            tries: 0,
            retry_at: None,
            sign_in_error: String::new(),
            problem: String::new(),
            buttons: 0,
            at: (0, 0),
            wheel: (0.0, 0.0),
            pointer: None,
            clipboard_serial: 0,
            recording: None,
            counted: (Instant::now(), 0, 0),
        });
        self.show_session();
        self.attempt(true);
    }

    fn show_session(&self) {
        self.app(|a| {
            a.set_panel(Panel::None);
            a.set_page(Page::Session);
            a.set_frame(a.get_frame().wrapping_add(1) & 0xffff);
        });
    }

    /// Starts one connection attempt. `fresh` is false when reconnecting.
    fn attempt(self: &Rc<Self>, fresh: bool) {
        let attempt = ATTEMPT.fetch_add(1, Ordering::Relaxed) + 1;
        let (id, login, remember, ask_again, screen) = {
            let mut live = self.live.borrow_mut();
            let Some(live) = live.as_mut() else { return };
            hang_up(live.engine.take());
            live.attempt = attempt;
            live.connected = false;
            live.retry_at = None;
            live.screen = Arc::default();
            let error = std::mem::take(&mut live.sign_in_error);
            (
                live.device.id.clone(),
                live.login.clone(),
                live.remember.clone(),
                (!error.is_empty()).then_some(error),
                live.screen.clone(),
            )
        };
        // Identities and names may have been saved since the last attempt
        let Some(device) = self.store.borrow().device(&id).cloned() else { return };
        if let Some(live) = self.live.borrow_mut().as_mut() {
            live.device = device.clone();
        }
        self.app(|a| {
            if fresh || a.get_phase() == Phase::Failed {
                a.set_phase(Phase::Connecting);
            }
            a.set_step("Looking for it on the network…".into());
            a.set_countdown(0);
        });
        let hello = fresh && ask_again.is_none() && self.store.borrow().settings().hello;
        let (hwnd, tasks) = (self.hwnd.get(), self.tasks.clone());
        std::thread::spawn(move || {
            let fail = |title: String, hint: String, fix: &'static str| {
                on_ui(move |c| c.failed(attempt, Failure { title, hint, fix }, !fresh));
            };
            if hello && login.lock().unwrap().is_none() && vault::read(&device, Slot::Vnc).ok().flatten().is_some() {
                on_ui(move |c| c.step(attempt, "Waiting for Windows Hello…"));
                if let Err(e) = dvnc::hello::ask(hwnd, &format!("Connect to {}", device.title())) {
                    return fail("Windows Hello didn't confirm it's you".into(), format!("{e:#}."), "");
                }
            }
            let socket = if device.tunnel {
                on_ui(move |c| c.step(attempt, "Opening an encrypted tunnel…"));
                let (device, port) = (device.clone(), device.port);
                let tunnel = tasks.block_on(async move { super::remote::open_ssh(&device).await?.tunnel(port).await });
                match tunnel {
                    Ok(socket) => socket,
                    Err(e) => return fail("Couldn't open the tunnel".into(), format!("{e:#}."), ""),
                }
            } else {
                match dial(&device) {
                    Ok(socket) => socket,
                    Err(f) => return fail(f.title, f.hint, f.fix),
                }
            };
            on_ui(move |c| c.step(attempt, "Starting a session…"));
            let types = if device.require_encryption && !device.tunnel { engine::ENCRYPTED_ONLY } else { engine::ANY };
            let server = format!("{}:{}", device.host, device.port);
            let (audio, picture) = (device.audio, device.picture.engine());
            let line = Line { attempt, device, screen, login, remember, ask_again };
            match Session::open(socket, &server, types, audio, picture, line) {
                Ok(engine) => {
                    let engine = Arc::new(engine);
                    on_ui(move |c| match c.live.borrow_mut().as_mut() {
                        Some(live) if live.attempt == attempt => live.engine = Some(engine),
                        _ => hang_up(Some(engine)),
                    });
                }
                Err(e) => fail("The session didn't start".into(), format!("{e:#}."), ""),
            }
        });
    }

    fn step(&self, attempt: u64, text: &str) {
        if self.is_current(attempt) {
            self.app(|a| a.set_step(text.into()));
        }
    }

    fn connected(self: &Rc<Self>, attempt: u64, security: &str, secure: bool, tunnel: bool) {
        let id = {
            let mut live = self.live.borrow_mut();
            let Some(live) = live.as_mut().filter(|l| l.attempt == attempt) else { return };
            live.connected = true;
            live.tries = 0;
            live.problem.clear();
            live.started.get_or_insert_with(|| (Local::now(), Instant::now()));
            live.counted = (Instant::now(), 0, 0);
            live.device.id.clone()
        };
        self.saved(self.store.borrow_mut().update(&id, |d| d.last_used = Some(Local::now())));
        self.app(|a| {
            a.set_phase(Phase::Live);
            a.set_secure(secure || tunnel);
            a.set_security(
                match (tunnel, secure) {
                    (true, _) => "Encrypted through SSH, identity checked".to_string(),
                    (_, true) => format!("Encrypted, identity checked ({})", plain_type(security)),
                    _ => format!("Not private on this network ({})", plain_type(security)),
                }
                .into(),
            );
        });
        self.offer_clipboard();
    }

    fn closed(self: &Rc<Self>, attempt: u64, reason: CloseReason, message: &str) {
        if !self.is_current(attempt) {
            return;
        }
        let was_live = self.live.borrow().as_ref().is_some_and(|l| l.connected);
        self.stop_recording();
        match reason {
            CloseReason::Local | CloseReason::Cancelled => self.leave(),
            CloseReason::Auth => {
                if let Some(live) = self.live.borrow_mut().as_mut() {
                    live.login.lock().unwrap().take();
                    live.remember.lock().unwrap().take();
                    live.sign_in_error = "The Pi didn't accept that. Try again.".into();
                }
                self.attempt(false);
            }
            CloseReason::Remote | CloseReason::Error => {
                let failure = if was_live {
                    Failure { title: "The connection was lost".into(), hint: sentence(message), fix: "" }
                } else if message.contains("security type") || message.contains("No matching") {
                    Failure {
                        title: "No secure way to connect".into(),
                        hint:
                            "The Pi's VNC server offers nothing that this device's settings allow. Edit the device and \
                               turn on \"Send the screen through SSH\", or allow less secure connections."
                                .into(),
                        fix: "",
                    }
                } else {
                    Failure { title: "The Pi ended the connection".into(), hint: sentence(message), fix: "" }
                };
                let again = was_live || self.live.borrow().as_ref().is_some_and(|l| l.tries > 0);
                self.failed(attempt, failure, again);
            }
        }
    }

    /// Ends an attempt. `again` is true when the session had been up before.
    fn failed(self: &Rc<Self>, attempt: u64, failure: Failure, again: bool) {
        if !self.is_current(attempt) {
            return;
        }
        self.keep_preview();
        let again = again && self.store.borrow().settings().reconnect;
        let mut wait = None;
        if let Some(live) = self.live.borrow_mut().as_mut() {
            hang_up(live.engine.take());
            live.connected = false;
            live.attempt = 0;
            live.buttons = 0;
            live.problem = failure.title.clone();
            if again && live.started.is_some() {
                live.tries += 1;
                let seconds = [1, 2, 4, 8, 15][(live.tries as usize - 1).min(4)];
                live.retry_at = Some(Instant::now() + Duration::from_secs(seconds));
                wait = Some(seconds);
            }
        }
        self.drop_questions(About::Session);
        self.app(|a| match wait {
            Some(seconds) => {
                a.set_countdown(seconds as i32);
                a.set_phase(Phase::Waiting);
            }
            None => {
                a.set_failure(failure.title.into());
                a.set_failure_hint(failure.hint.into());
                a.set_failure_fix(failure.fix.into());
                a.set_phase(Phase::Failed);
            }
        });
    }

    fn retry(self: &Rc<Self>) {
        let fresh = self.live.borrow().as_ref().is_some_and(|l| l.started.is_none());
        self.attempt(fresh);
    }

    fn turn_on_vnc(self: &Rc<Self>) {
        let Some(device) = self.live.borrow().as_ref().map(|l| l.device.clone()) else { return };
        self.app(|a| {
            a.set_phase(Phase::Connecting);
            a.set_step("Turning on VNC over SSH…".into());
        });
        let attempt = ATTEMPT.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(live) = self.live.borrow_mut().as_mut() {
            live.attempt = attempt;
        }
        self.tasks.spawn(async move {
            let work = async {
                super::remote::open_ssh(&device).await?.enable_vnc().await?;
                // Its server needs a moment before it listens
                for _ in 0..10 {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if dvnc::discover::ping(&device.host, device.port).await.is_some() {
                        break;
                    }
                }
                anyhow::Ok(())
            };
            let result = work.await;
            on_ui(move |c| match result {
                _ if !c.is_current(attempt) => {}
                Ok(()) => c.attempt(true),
                Err(e) => c.failed(
                    attempt,
                    Failure { title: "Couldn't turn on VNC".into(), hint: format!("{e:#}."), fix: TURN_ON_VNC },
                    false,
                ),
            });
        });
    }

    /// Ends the session and goes back to the devices.
    pub fn leave(&self) {
        self.stop_recording();
        self.keep_preview();
        let live = self.live.borrow_mut().take();
        if let Some(mut live) = live {
            hang_up(live.engine.take());
            if live.started.is_some() || !live.problem.is_empty() {
                let (start, seconds) =
                    live.started.map_or((Local::now(), 0), |(at, since)| (at, since.elapsed().as_secs()));
                self.saved(self.store.borrow_mut().add_visit(Visit {
                    device: live.device.id.clone(),
                    name: live.device.title().into(),
                    start,
                    seconds,
                    problem: live.problem.clone(),
                }));
            }
        }
        self.drop_questions(About::Session);
        self.close_remote();
        self.hovering.set(false);
        if self.app(|a| a.get_fullscreen()) {
            self.toggle_fullscreen();
        }
        self.app(|a| {
            a.set_phase(Phase::Idle);
            a.set_panel(Panel::None);
            a.set_has_screen(false);
            a.set_screen(Default::default());
            a.set_page(Page::Devices);
        });
        self.show_devices();
        self.show_visits();
    }

    /// Before the app closes: finish the video and hang up politely.
    pub fn shut(&self) {
        self.end_agents();
        let recording = self.live.borrow_mut().as_mut().and_then(|l| l.recording.take());
        if let Some(r) = recording {
            r.stop.store(true, Ordering::Relaxed);
            r.worker.join().ok();
        }
        let picture = self
            .live
            .borrow()
            .as_ref()
            .filter(|l| l.connected)
            .and_then(|l| l.screen.picture().map(|p| (l.device.id.clone(), p)));
        if let Some((id, picture)) = picture
            && self.store.borrow().settings().previews
        {
            picture.save_preview(&self.store.borrow().preview_path(&id)).ok();
        }
        if self.live.borrow().is_some() {
            self.leave();
        }
    }

    // ---- The picture ----

    pub fn paint(&self, painter: &mut Painter) {
        let Some(screen) = self.live.try_borrow().ok().and_then(|l| l.as_ref().map(|l| l.screen.clone())) else {
            return;
        };
        if let Some(image) = painter.paint(&screen, !self.app(|a| a.get_has_screen())) {
            self.app(|a| {
                a.set_screen(image);
                a.set_has_screen(true);
            });
        }
    }

    fn repaint(&self) {
        self.app(|a| {
            // On other pages the request waits until the session is shown again
            if a.get_page() == Page::Session {
                a.set_frame((a.get_frame() + 1) & 0xffff);
            }
        });
    }

    pub fn show_pointer(&self) -> bool {
        let Ok(live) = self.live.try_borrow() else { return false };
        match live.as_ref() {
            Some(Live { connected: true, pointer: Some(p), .. }) if !self.app(|a| a.get_view_only()) => {
                p.show();
                true
            }
            _ => false,
        }
    }

    /// Saves a small picture of the screen for the device's card.
    pub fn keep_preview(&self) {
        if !self.store.borrow().settings().previews {
            return;
        }
        let found =
            self.live.borrow().as_ref().filter(|l| l.connected).map(|l| (l.device.id.clone(), l.screen.clone()));
        if let Some((id, screen)) = found {
            let path = self.store.borrow().preview_path(&id);
            std::thread::spawn(move || {
                if let Some(picture) = screen.picture()
                    && picture.save_preview(&path).is_ok()
                {
                    on_ui(|c| c.show_devices());
                }
            });
        }
    }

    fn set_picture(&self, mode: i32) {
        let mode = PictureMode::ALL[(mode.max(0) as usize).min(3)];
        if let Some(engine) = self.engine() {
            engine.set_picture(mode.engine());
        }
        self.remember(|d| d.picture = mode);
    }

    fn remember_view_only(&self, on: bool) {
        if on && let Some(engine) = self.engine() {
            engine.release_keys();
        }
        self.remember(|d| d.view_only = on);
    }

    fn remember(&self, change: impl FnOnce(&mut Device)) {
        let id = self.live.borrow().as_ref().map(|l| l.device.id.clone());
        if let Some(id) = id {
            self.saved(self.store.borrow_mut().update(&id, change));
        }
    }

    fn fit_remote(&self, width: f32, height: f32) {
        let scale = self.window().window().scale_factor();
        if let Some(engine) = self.engine() {
            engine.resize_remote((width * scale) as i32, (height * scale) as i32);
            self.app(|a| a.set_zoom_mode(0));
        }
    }

    pub fn toggle_fullscreen(&self) {
        let on = !self.app(|a| a.get_fullscreen());
        self.app(|a| {
            a.set_fullscreen(on);
            a.set_panel(Panel::None);
        });
        self.window().window().set_fullscreen(on);
    }

    // ---- Keys, mouse and clipboard ----

    fn set_capture(&self, on: bool) {
        self.capturing.set(on);
        self.arm_keys(on && win::has_focus(self.hwnd.get()));
    }

    pub fn focus_changed(&self, focused: bool) {
        self.arm_keys(focused && self.capturing.get());
        if focused {
            self.offer_clipboard();
        }
    }

    fn arm_keys(&self, on: bool) {
        let hwnd = self.hwnd.get() as *mut std::ffi::c_void;
        engine::keyboard_reset();
        if on {
            let all = self.store.try_borrow().is_ok_and(|s| s.settings().grab_keys);
            engine::keyboard_grab(hwnd, all);
        } else {
            engine::keyboard_grab(hwnd, false);
            if let Some(engine) = self.engine() {
                engine.release_keys();
            }
            if let Some(live) = self.live.try_borrow_mut().ok().as_mut().and_then(|l| l.as_mut())
                && live.buttons != 0
            {
                live.buttons = 0;
                if let Some(engine) = &live.engine {
                    engine.pointer(live.at.0, live.at.1, 0);
                }
            }
        }
    }

    pub fn key_message(self: &Rc<Self>, hwnd: isize, msg: u32, w: usize, l: isize) -> Option<isize> {
        if !self.capturing.get() {
            return None;
        }
        let down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
        if w == VK_F8.0 as usize {
            if down {
                self.app(|a| a.set_panel(Panel::Commands));
            }
            return Some(0);
        }
        if w == VK_RETURN.0 as usize && win::key_down(VK_CONTROL) && win::key_down(VK_MENU) {
            if down && l & (1 << 30) == 0 {
                if let Some(engine) = self.engine() {
                    engine.release_keys();
                }
                slint::Timer::single_shot(Duration::ZERO, || {
                    if let Some(c) = control() {
                        c.toggle_fullscreen();
                    }
                });
            }
            return Some(0);
        }
        engine::keyboard_message(hwnd as _, msg, w, l, win::message_time());
        Some(0)
    }

    /// `what` is 0 for a move, 1-5 for a press and 11-15 for a release of the
    /// left, right, middle, back and forward buttons.
    fn pointer(&self, x: f32, y: f32, what: i32) {
        if self.app(|a| a.get_view_only()) {
            return;
        }
        let Some(engine) = self.engine() else { return };
        let (w, h) = self.app(|a| (a.get_screen_width(), a.get_screen_height()));
        let at = (x.clamp(0.0, (w - 1.0).max(0.0)) as i32, y.clamp(0.0, (h - 1.0).max(0.0)) as i32);
        let bit = match what % 10 {
            1 => 1,
            2 => 4,
            3 => 2,
            4 => 128,
            5 => 256,
            _ => 0,
        };
        let mut live = self.live.borrow_mut();
        let Some(live) = live.as_mut() else { return };
        match what {
            1..=5 => live.buttons |= bit,
            11..=15 => live.buttons &= !bit,
            0 if live.at == at => return,
            _ => {}
        }
        live.at = at;
        engine.pointer(at.0, at.1, live.buttons);
    }

    fn turn_wheel(&self, x: f32, y: f32, dx: f32, dy: f32) {
        self.pointer(x, y, 0);
        if self.app(|a| a.get_view_only()) {
            return;
        }
        let Some(engine) = self.engine() else { return };
        let mut live = self.live.borrow_mut();
        let Some(live) = live.as_mut() else { return };
        live.wheel.0 += dx;
        live.wheel.1 += dy;
        // One notch of a wheel is 60 units; touchpads send many small ones
        const NOTCH: f32 = 60.0;
        let click = |bit: u32| {
            engine.pointer(live.at.0, live.at.1, live.buttons | bit);
            engine.pointer(live.at.0, live.at.1, live.buttons);
        };
        while live.wheel.1.abs() >= NOTCH {
            click(if live.wheel.1 > 0.0 { 8 } else { 16 });
            live.wheel.1 -= NOTCH.copysign(live.wheel.1);
        }
        while live.wheel.0.abs() >= NOTCH {
            click(if live.wheel.0 > 0.0 { 32 } else { 64 });
            live.wheel.0 -= NOTCH.copysign(live.wheel.0);
        }
    }

    /// Lets the Pi paste what was copied here, if it changed.
    pub fn offer_clipboard(&self) {
        let allowed = self.store.try_borrow().is_ok_and(|s| s.settings().share_clipboard);
        if !allowed || self.app(|a| a.get_view_only()) {
            return;
        }
        let Some(engine) = self.engine() else { return };
        let serial = win::clipboard_serial();
        let Ok(mut live) = self.live.try_borrow_mut() else { return };
        let Some(live) = live.as_mut().filter(|l| l.clipboard_serial != serial) else { return };
        live.clipboard_serial = serial;
        if let Some(text) = win::clipboard_text(self.hwnd.get()) {
            engine.offer_clipboard(&text);
        }
    }

    fn send_keys(&self, keys: &str) {
        if let Some(engine) = self.engine() {
            engine.chord(&keysyms(keys));
        }
    }

    fn type_clipboard(&self) {
        let Some(engine) = self.engine() else { return };
        match win::clipboard_text(self.hwnd.get()) {
            Some(text) if text.chars().count() > 2000 => {
                self.problem("That's too long to type out. Paste it on the Pi instead.")
            }
            Some(text) => {
                self.app(|a| a.set_panel(Panel::None));
                engine.type_text(&text);
            }
            None => self.toast("There's no text on the clipboard"),
        }
    }

    // ---- Pictures and video ----

    fn capture_path(&self, ending: &str) -> PathBuf {
        let name = self.live.borrow().as_ref().map(|l| l.device.title().to_string()).unwrap_or_default();
        let name = dvnc::ssh::safe_name(&format!("{name} {}.{ending}", Local::now().format("%Y-%m-%d %H.%M.%S")));
        dvnc::ssh::free_local(&self.store.borrow().captures(), &name)
    }

    fn screenshot(&self) {
        let Some(screen) = self.live.borrow().as_ref().map(|l| l.screen.clone()) else { return };
        let path = self.capture_path("png");
        std::thread::spawn(move || {
            let result = screen.picture().map_or(Err(anyhow::anyhow!("No picture yet")), |p| p.save_png(&path));
            on_ui(move |c| match result {
                Ok(()) => c.toast_file("Screenshot saved", path),
                Err(e) => c.problem(&format!("The screenshot could not be saved: {e:#}")),
            });
        });
    }

    fn toggle_recording(&self) {
        if self.app(|a| a.get_recording()) {
            self.stop_recording();
            return;
        }
        let path = self.capture_path("mp4");
        let mut live = self.live.borrow_mut();
        let Some(live) = live.as_mut().filter(|l| l.connected) else { return };
        let (screen, stop) = (live.screen.clone(), Arc::new(AtomicBool::new(false)));
        let halt = stop.clone();
        let worker = std::thread::spawn(move || {
            let result = record(&screen, path, &halt);
            on_ui(move |c| {
                c.app(|a| a.set_recording(false));
                match result {
                    Ok(path) => c.toast_file("Recording saved", path),
                    Err(e) => c.problem(&format!("The recording stopped: {e:#}")),
                }
            });
        });
        live.recording = Some(Recording { stop, since: Instant::now(), worker });
        self.app(|a| {
            a.set_recording(true);
            a.set_recording_time("0:00".into());
        });
    }

    fn stop_recording(&self) {
        if let Some(r) = self.live.borrow_mut().as_mut().and_then(|l| l.recording.take()) {
            r.stop.store(true, Ordering::Relaxed);
            self.app(|a| a.set_recording(false));
        }
    }

    // ---- Commands ----

    pub fn filter_commands(&self, text: &str) {
        let words: Vec<String> = text.to_lowercase().split_whitespace().map(String::from).collect();
        let rows = COMMANDS
            .iter()
            .filter(|(_, title, _)| words.iter().all(|w| title.to_lowercase().contains(w.as_str())))
            .take(if words.is_empty() { 9 } else { 12 })
            .map(|(id, title, keys)| CommandRow { id: (*id).into(), title: (*title).into(), keys: (*keys).into() })
            .collect();
        self.app(|a| a.set_commands(model(rows)));
    }

    fn run_command(self: &Rc<Self>, id: &str) {
        self.app(|a| a.set_panel(Panel::None));
        let flip_stats = |a: App<'_>| {
            a.set_show_stats(!a.get_show_stats());
            a.invoke_settings_changed();
        };
        match id {
            "fullscreen" => self.toggle_fullscreen(),
            "home" => self.app(|a| a.invoke_go_home()),
            "cad" => self.send_keys("ctrl+alt+delete"),
            "terminal-keys" => self.send_keys("ctrl+alt+t"),
            "f8" => self.send_keys("f8"),
            "type" => self.type_clipboard(),
            "screenshot" => self.screenshot(),
            "record" => self.toggle_recording(),
            "files" => self.app(|a| a.set_panel(Panel::Files)),
            "health" => self.app(|a| a.set_panel(Panel::Health)),
            "view" => self.app(|a| a.set_panel(Panel::View)),
            "fit" => self.app(|a| a.set_zoom_mode(0)),
            "actual" => self.app(|a| a.set_zoom_mode(1)),
            "look" => {
                let on = !self.app(|a| a.get_view_only());
                self.app(|a| a.set_view_only(on));
                self.remember_view_only(on);
            }
            "stats" => self.app(flip_stats),
            "refresh" => {
                if let Some(engine) = self.engine() {
                    engine.refresh();
                }
            }
            "ssh" => {
                let id = self.live.borrow().as_ref().map(|l| l.device.id.clone());
                if let Some(id) = id {
                    self.open_terminal(&id);
                }
            }
            "disconnect" => self.leave(),
            _ => {}
        }
    }

    // ---- Once a second ----

    pub fn session_second(self: &Rc<Self>) {
        if self.live.borrow().as_ref().is_some_and(|l| l.screen.overdue()) {
            self.repaint();
        }
        let now = Instant::now();
        if self
            .live
            .borrow()
            .as_ref()
            .is_some_and(|l| l.started.is_some_and(|(_, at)| matches!(at.elapsed().as_secs() % 120, 5)))
        {
            self.keep_preview();
        }
        let (mut retry, mut countdown, mut recorded, mut stats) = (false, None, None, None);
        if let Some(live) = self.live.borrow_mut().as_mut() {
            if let Some(at) = live.retry_at {
                let left = at.saturating_duration_since(now);
                countdown = Some(left.as_millis().div_ceil(1000) as i32);
                retry = left < Duration::from_millis(300);
            }
            recorded = live.recording.as_ref().map(|r| r.since.elapsed().as_secs());
            if let Some(engine) = live.engine.as_ref().filter(|_| live.connected) {
                let s = engine.stats();
                let (then, bytes, updates) = live.counted;
                let seconds = (now - then).as_secs_f64().max(0.001);
                live.counted = (now, s.bytes_in, s.updates);
                let per_second = |new: u64, old: u64| new.saturating_sub(old) as f64 / seconds;
                let bits = per_second(s.bytes_in, bytes) * 8.0;
                let speed =
                    if bits >= 1e6 { format!("{:.1} Mb/s", bits / 1e6) } else { format!("{:.0} kb/s", bits / 1e3) };
                stats = Some((
                    s.can_resize != 0,
                    format!(
                        "{:.0} fps   {speed}   {}×{}   {}",
                        per_second(s.updates, updates),
                        s.width,
                        s.height,
                        s.encoding()
                    ),
                ));
            }
        }
        if let Some(seconds) = recorded {
            self.app(|a| a.set_recording_time(format!("{}:{:02}", seconds / 60, seconds % 60).into()));
        }
        if let Some((can_resize, text)) = stats {
            self.app(|a| {
                a.set_can_resize(can_resize);
                // Unseen numbers would only cost repaints
                if a.get_show_stats() {
                    a.set_stats(text.into());
                }
            });
        }
        if let Some(left) = countdown {
            self.app(|a| a.set_countdown(left));
        }
        if retry {
            self.attempt(false);
        }
    }
}

fn record(screen: &Screen, path: PathBuf, stop: &AtomicBool) -> anyhow::Result<PathBuf> {
    let first = screen.picture().ok_or_else(|| anyhow::anyhow!("No picture yet"))?;
    let recorder = Recorder::start(path, first.width, first.height)?;
    recorder.push(first);
    let mut seen = screen.frames.load(Ordering::Relaxed);
    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(1000 / dvnc::record::FPS as u64));
        let frames = screen.frames.load(Ordering::Relaxed);
        if frames != seen
            && let Some(picture) = screen.picture()
        {
            seen = frames;
            if !recorder.push(picture) {
                break;
            }
        }
    }
    recorder.finish()
}

fn plain_type(security: &str) -> &str {
    match security {
        s if s.contains("RA2") && s.contains("256") => "AES-256",
        s if s.contains("RA2") => "AES-128",
        s if s.contains("X509") => "TLS certificate",
        s if s.contains("TLS") => "TLS without a certificate",
        "VncAuth" => "old VNC password",
        "None" => "no password",
        s => s,
    }
}

fn sentence(message: &str) -> String {
    let message = message.trim().trim_end_matches('.');
    if message.is_empty() { "It closed without saying why.".into() } else { format!("{message}.") }
}
