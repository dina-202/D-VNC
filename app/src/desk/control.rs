//! Holds the app together: pages, dialogs, settings and saved devices.
//! Everything here runs on the interface's thread.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

use chrono::{DateTime, Local};
use dvnc::engine::Login;
use dvnc::store::{self, Device, Store};
use dvnc::vault::{self, Slot};
use dvnc::{discover, hello};
use slint::{ComponentHandle, Image, Model, ModelRc, SharedString, Timer, TimerMode, VecModel};
use zeroize::Zeroizing;

use super::agents::Agents;
use super::remote::Remote;
use super::session::Live;
use super::{App, AppWindow, DeviceCard, DeviceForm, Dialog, FoundRow, Page, Panel, Phase, Theme, VisitRow, win};

/// What a dialog shows.
#[derive(Clone, Default)]
pub struct Ask {
    pub title: String,
    pub text: String,
    pub detail: String,
    pub action: String,
    pub danger: bool,
    pub alarm: bool,
    pub value: String,
    pub error: String,
    /// A third answer, for `Then::Choice`.
    pub more: String,
    /// For sign-in.
    pub need_user: bool,
    pub secure: bool,
}

/// What happens with the answer. Dropping it unanswered counts as "no".
pub enum Then {
    Confirm(Box<dyn FnOnce(&Rc<Control>)>),
    Identity(Box<dyn FnOnce(&Rc<Control>)>),
    /// True when the third answer was picked.
    Choice(Box<dyn FnOnce(&Rc<Control>, bool)>),
    Text(Box<dyn FnOnce(&Rc<Control>, String)>),
    Login(Box<dyn FnOnce(Login, bool)>),
}

/// Questions belonging to a session disappear with it.
#[derive(Clone, Copy, PartialEq)]
pub enum About {
    Session,
    App,
    /// Whether an agent may connect.
    Pairing,
    /// One request from an agent, by number.
    Agent(u64),
}

pub struct Control {
    window: slint::Weak<AppWindow>,
    pub store: RefCell<Store>,
    pub tasks: tokio::runtime::Handle,
    pub hwnd: Cell<isize>,
    pub live: RefCell<Option<Live>>,
    pub remote: RefCell<Remote>,
    asked: RefCell<Option<(Ask, Then, About)>>,
    asked_at: Cell<Instant>,
    queue: RefCell<VecDeque<(Ask, Then, About)>>,
    found: Rc<VecModel<FoundRow>>,
    status: RefCell<HashMap<String, (i32, String)>>,
    previews: RefCell<HashMap<String, (SystemTime, Image)>>,
    toast_timer: Timer,
    toast_action: RefCell<Option<Box<dyn Fn()>>>,
    tick: Timer,
    ticks: Cell<u32>,
    pub agents: RefCell<Agents>,
    pub capturing: Cell<bool>,
    pub hovering: Cell<bool>,
}

thread_local! {
    static CONTROL: RefCell<Option<Rc<Control>>> = const { RefCell::new(None) };
}

pub fn control() -> Option<Rc<Control>> {
    CONTROL.with(|c| c.try_borrow().ok()?.clone())
}

/// Runs something on the interface's thread, from any other.
pub fn on_ui(work: impl FnOnce(&Rc<Control>) + Send + 'static) {
    slint::invoke_from_event_loop(move || {
        if let Some(control) = control() {
            work(&control);
        }
    })
    .ok();
}

pub fn model<T: Clone + 'static>(rows: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(rows))
}

impl Control {
    pub fn start(window: &AppWindow, store: Store, tasks: tokio::runtime::Handle) -> Rc<Control> {
        let control = Rc::new(Control {
            window: window.as_weak(),
            store: RefCell::new(store),
            tasks,
            hwnd: Cell::new(0),
            live: RefCell::default(),
            remote: RefCell::default(),
            asked: RefCell::default(),
            asked_at: Cell::new(Instant::now()),
            queue: RefCell::default(),
            found: Rc::new(VecModel::default()),
            status: RefCell::default(),
            previews: RefCell::default(),
            toast_timer: Timer::default(),
            toast_action: RefCell::default(),
            tick: Timer::default(),
            ticks: Cell::new(0),
            agents: RefCell::default(),
            capturing: Cell::new(false),
            hovering: Cell::new(false),
        });
        CONTROL.with(|c| *c.borrow_mut() = Some(control.clone()));
        control.wire();
        control.show_settings();
        control.show_devices();
        control.show_visits();
        control.check_devices();
        control.show_agents();
        control.show_deeds();
        control.start_agents();
        control.tick.start(TimerMode::Repeated, Duration::from_secs(1), || {
            if let Some(c) = self::control() {
                c.every_second();
            }
        });
        std::thread::spawn(|| {
            let available = hello::available();
            on_ui(move |c| c.app(|a| a.set_hello_available(available)));
        });
        control
    }

    pub fn window(&self) -> AppWindow {
        self.window.upgrade().expect("the window outlives its control")
    }
    pub fn app<T>(&self, work: impl FnOnce(App<'_>) -> T) -> T {
        work(self.window().global::<App>())
    }

    fn wire(&self) {
        let window = self.window();
        let app = window.global::<App>();
        macro_rules! on {
            ($($event:ident => |$c:ident $(, $arg:ident)*| $body:expr;)*) => {$(
                app.$event(move |$($arg),*| {
                    if let Some($c) = control() { $body; }
                });
            )*};
        }
        app.set_version(env!("CARGO_PKG_VERSION").into());
        app.set_found(ModelRc::from(self.found.clone()));
        on! {
            on_connect => |c, id| c.connect(&id);
            on_connect_address => |c, text| c.connect_address(&text);
            on_add_device => |c, name, address| c.edit_new(&name, &address);
            on_edit_device => |c, id| c.edit(&id);
            on_save_device => |c| c.save_form();
            on_forget_login => |c, id| c.forget_login(&id);
            on_ask_remove_device => |c, id| c.ask_remove(&id);
            on_scan => |c| c.scan();
            on_refresh_devices => |c| { c.show_devices(); c.check_devices() };
            on_open_files => |c, id| c.open_files_page(&id);
            on_open_terminal => |c, id| c.open_terminal(&id);
            on_clear_visits => |c| { c.saved(c.store.borrow_mut().clear_visits()); c.show_visits() };
            on_settings_changed => |c| c.keep_settings();
            on_choose_captures => |c| c.choose_captures();
            on_open_captures => |c| {
                let folder = c.store.borrow().captures();
                std::fs::create_dir_all(&folder).ok();
                win::reveal(&folder)
            };
            on_clear_previews => |c| {
                c.store.borrow().clear_previews();
                c.previews.borrow_mut().clear();
                c.show_devices()
            };
            on_answer => |c, yes| c.answer(yes, false);
            on_answer_more => |c| c.answer(true, true);
            on_sign_in => |c, user, password, remember| c.sign_in(&user, &password, remember);
            on_toast_clicked => |c| {
                if let Some(action) = c.toast_action.borrow_mut().take() { action() }
                c.hide_toast()
            };
            on_toast_closed => |c| c.hide_toast();
            on_go_home => |c| c.go_home();
            on_panel_opened => |c, panel| c.panel_opened(panel);
        }
        self.wire_session(&app);
        self.wire_remote(&app);
        self.wire_agents(&app);
    }

    fn every_second(self: &Rc<Self>) {
        let tick = self.ticks.get().wrapping_add(1);
        self.ticks.set(tick);
        self.session_second();
        self.agents_second();
        if tick.is_multiple_of(2) {
            self.read_health();
        }
        let (home, minimized) = (self.app(|a| a.get_page()) == Page::Devices, self.window().window().is_minimized());
        if tick.is_multiple_of(30) && home && !minimized {
            self.check_devices();
        }
    }

    // ---- Devices ----

    pub fn show_devices(&self) {
        let connected = self.connected_device();
        let keep = self.store.borrow().settings().previews;
        let cards: Vec<DeviceCard> = self
            .store
            .borrow()
            .sorted()
            .into_iter()
            .map(|d| {
                let preview = if keep { self.preview(&d.id) } else { None };
                let on = connected.as_deref() == Some(d.id.as_str());
                let (state, status) = self.status.borrow().get(&d.id).cloned().unwrap_or((0, "Checking…".into()));
                DeviceCard {
                    name: d.title().into(),
                    address: d.address().into(),
                    username: d.username.as_str().into(),
                    has_preview: preview.is_some(),
                    preview: preview.unwrap_or_default(),
                    state: if on { 1 } else { state },
                    status: if on { "Connected".into() } else { status.into() },
                    last_used: match d.last_used {
                        Some(t) => format!("Last used {}", when(t)).into(),
                        None => "Not used yet".into(),
                    },
                    connected: on,
                    tunnel: d.tunnel,
                    id: d.id.into(),
                }
            })
            .collect();
        self.app(|a| a.set_devices(model(cards)));
        self.show_agents();
    }

    fn preview(&self, id: &str) -> Option<Image> {
        let path = self.store.borrow().preview_path(id);
        let changed = path.metadata().ok()?.modified().ok()?;
        if let Some((at, image)) = self.previews.borrow().get(id)
            && *at == changed
        {
            return Some(image.clone());
        }
        let picture = image::open(&path).ok()?.into_rgba8();
        let image =
            Image::from_rgba8(slint::SharedPixelBuffer::clone_from_slice(&picture, picture.width(), picture.height()));
        self.previews.borrow_mut().insert(id.into(), (changed, image.clone()));
        Some(image)
    }

    /// Asks each saved device whether it is there.
    fn check_devices(&self) {
        for d in self.store.borrow().devices().to_vec() {
            self.tasks.spawn(async move {
                let awake = discover::awake(&d.host, d.ssh_port).await;
                let result = if awake { (1, "Online".to_string()) } else { (2, "Not answering".into()) };
                on_ui(move |c| {
                    let old = c.status.borrow_mut().insert(d.id, result.clone());
                    if old.as_ref() != Some(&result) {
                        c.show_devices();
                    }
                });
            });
        }
    }

    fn scan(&self) {
        self.found.set_vec(vec![]);
        self.app(|a| {
            a.set_scanning(true);
            a.set_scanned(true);
        });
        self.tasks.spawn(async {
            discover::scan(|f| {
                on_ui(move |c| {
                    let address = f.ip.to_string();
                    let saved = c.store.borrow().devices().iter().any(|d| {
                        d.host == address || (!f.name.is_empty() && short(&d.host).eq_ignore_ascii_case(short(&f.name)))
                    });
                    let row = FoundRow {
                        address: address.as_str().into(),
                        name: short(&f.name).into(),
                        vnc: f.vnc,
                        ssh: f.ssh,
                        raspberry: f.raspberry,
                        saved,
                    };
                    let old = c.found.iter().position(|r| r.address == row.address);
                    if let Some(old) = old {
                        c.found.remove(old);
                    }
                    // Raspberry Pis first, then machines with VNC on
                    let rank = |r: &FoundRow| (!r.raspberry, !r.vnc);
                    let at = c.found.iter().position(|r| rank(&r) > rank(&row)).unwrap_or(c.found.row_count());
                    c.found.insert(at, row);
                });
            })
            .await;
            on_ui(|c| c.app(|a| a.set_scanning(false)));
        });
    }

    fn connect_address(self: &Rc<Self>, text: &str) {
        let Some((host, port)) = store::parse_address(text) else {
            self.app(|a| a.set_address_error("That doesn't look like an address".into()));
            return;
        };
        let known = self
            .store
            .borrow()
            .devices()
            .iter()
            .find(|d| d.host.eq_ignore_ascii_case(&host) && d.port == port)
            .map(|d| d.id.clone());
        let id = known.unwrap_or_else(|| {
            let device = Device { host, port, ..Device::default() };
            let id = device.id.clone();
            self.saved(self.store.borrow_mut().put(device));
            id
        });
        self.connect(&id);
    }

    fn edit_new(&self, name: &str, address: &str) {
        self.show_form(DeviceForm {
            name: name.into(),
            address: address.into(),
            ssh_port: "22".into(),
            audio: true,
            ..Default::default()
        });
    }

    fn edit(&self, id: &str) {
        let Some(d) = self.store.borrow().device(id).cloned() else { return };
        let has = |slot| vault::read(&d, slot).ok().flatten().is_some();
        let has_login = has(Slot::Vnc) || has(Slot::Ssh);
        self.show_form(DeviceForm {
            id: id.into(),
            name: d.name.as_str().into(),
            address: d.address().into(),
            username: d.username.as_str().into(),
            ssh_user: d.ssh_user.as_str().into(),
            ssh_port: d.ssh_port.to_string().into(),
            tunnel: d.tunnel,
            require_encryption: d.require_encryption,
            audio: d.audio,
            has_login,
            error: SharedString::new(),
        });
    }

    fn show_form(&self, form: DeviceForm) {
        self.app(|a| {
            a.set_form(form);
            a.set_dialog(Dialog::Device);
        });
    }

    fn save_form(&self) {
        let form = self.app(|a| a.get_form());
        let fail = |text: &str| {
            let mut form = form.clone();
            form.error = text.into();
            self.app(|a| a.set_form(form));
        };
        let Some((host, port)) = store::parse_address(&form.address) else {
            return fail("Enter a name like raspberrypi.local, or numbers like 192.168.1.20");
        };
        let Some(ssh_port) = form.ssh_port.trim().parse().ok().filter(|p| *p > 0) else {
            return fail("The SSH port should be a number, normally 22");
        };
        let old = self.store.borrow().device(&form.id).cloned();
        let old_address = old.as_ref().map(|d| (d.host.clone(), d.port, d.ssh_port));
        if let Some(old) = &old
            && old_address != Some((host.clone(), port, ssh_port))
        {
            // Passwords are kept per address, so don't leave the old ones behind
            vault::forget(old, Slot::Vnc).ok();
            vault::forget(old, Slot::Ssh).ok();
        }
        let device = Device {
            name: form.name.trim().into(),
            host,
            port,
            username: form.username.trim().into(),
            ssh_user: form.ssh_user.trim().into(),
            ssh_port,
            tunnel: form.tunnel,
            require_encryption: form.require_encryption,
            audio: form.audio,
            ..old.unwrap_or_default()
        };
        self.status.borrow_mut().remove(&device.id);
        for i in 0..self.found.row_count() {
            let mut row = self.found.row_data(i).unwrap();
            if row.address == device.host {
                row.saved = true;
                self.found.set_row_data(i, row);
            }
        }
        if self.saved(self.store.borrow_mut().put(device)) {
            // Agents may hold a line to the old address
            self.restart_agents();
            self.app(|a| a.set_dialog(Dialog::None));
            self.show_devices();
            self.check_devices();
        }
    }

    fn forget_login(&self, id: &str) {
        let Some(d) = self.store.borrow().device(id).cloned() else { return };
        if vault::forget(&d, Slot::Vnc).and(vault::forget(&d, Slot::Ssh)).is_ok() {
            let mut form = self.app(|a| a.get_form());
            form.has_login = false;
            self.app(|a| a.set_form(form));
            self.toast("Password forgotten");
        } else {
            self.problem("Windows could not remove the password");
        }
    }

    fn ask_remove(&self, id: &str) {
        let Some(d) = self.store.borrow().device(id).cloned() else { return };
        self.app(|a| a.set_dialog(Dialog::None));
        self.ask(
            Ask {
                title: format!("Remove {}?", d.title()),
                text: "Its settings, saved password and picture are deleted from this computer. Nothing changes on the Pi.".into(),
                action: "Remove".into(),
                danger: true,
                ..Ask::default()
            },
            About::App,
            Then::Confirm(Box::new(move |c| {
                if c.connected_device().as_deref() == Some(d.id.as_str()) {
                    c.leave();
                }
                vault::forget(&d, Slot::Vnc).ok();
                vault::forget(&d, Slot::Ssh).ok();
                c.saved(c.store.borrow_mut().remove(&d.id));
                c.restart_agents();
                c.show_devices();
            })),
        );
    }

    // ---- Activity and settings ----

    pub fn show_visits(&self) {
        let rows = self
            .store
            .borrow()
            .visits()
            .iter()
            .map(|v| VisitRow {
                name: v.name.as_str().into(),
                when: when(v.start).into(),
                length: length(v.seconds).into(),
                problem: v.problem.as_str().into(),
            })
            .collect();
        self.app(|a| a.set_visits(model(rows)));
    }

    fn show_settings(&self) {
        let store = self.store.borrow();
        let s = store.settings();
        self.app(|a| {
            a.set_theme(s.theme as i32);
            a.set_grab_keys(s.grab_keys);
            a.set_share_clipboard(s.share_clipboard);
            a.set_reconnect(s.reconnect);
            a.set_hello(s.hello);
            a.set_previews(s.previews);
            a.set_show_stats(s.stats);
            a.set_captures(store.captures().display().to_string().into());
        });
        drop(store);
        self.apply_theme();
    }

    fn keep_settings(&self) {
        let window = self.window();
        let a = window.global::<App>();
        self.saved(self.store.borrow_mut().change_settings(|s| {
            s.theme = match a.get_theme() {
                1 => store::Theme::Light,
                2 => store::Theme::Dark,
                _ => store::Theme::System,
            };
            s.grab_keys = a.get_grab_keys();
            s.share_clipboard = a.get_share_clipboard();
            s.reconnect = a.get_reconnect();
            s.hello = a.get_hello();
            s.previews = a.get_previews();
            s.stats = a.get_show_stats();
        }));
        self.apply_theme();
    }

    pub fn apply_theme(&self) {
        let dark = match self.store.borrow().settings().theme {
            store::Theme::Light => false,
            store::Theme::Dark => true,
            store::Theme::System => win::windows_is_dark(),
        };
        let window = self.window();
        window.invoke_use_dark(dark);
        let theme = window.global::<Theme>();
        theme.set_motion(win::animations());
        if self.hwnd.get() != 0 {
            let number = |c: slint::Color| (c.red() as u32) << 16 | (c.green() as u32) << 8 | c.blue() as u32;
            win::paint_title_bar(self.hwnd.get(), dark, number(theme.get_rail()), number(theme.get_text()));
        }
    }

    fn choose_captures(&self) {
        let start = self.store.borrow().captures();
        let parent = self.window().window().window_handle();
        slint::spawn_local(async move {
            let picked = rfd::AsyncFileDialog::new().set_parent(&parent).set_directory(start).pick_folder().await;
            if let (Some(folder), Some(c)) = (picked, control()) {
                let folder: PathBuf = folder.path().into();
                c.saved(c.store.borrow_mut().change_settings(|s| s.captures = Some(folder.clone())));
                c.app(|a| a.set_captures(folder.display().to_string().into()));
            }
        })
        .ok();
    }

    /// Reports a failed save. True when it worked.
    pub fn saved(&self, result: anyhow::Result<()>) -> bool {
        if let Err(e) = &result {
            self.problem(&format!("{e:#}"));
        }
        result.is_ok()
    }

    // ---- Messages ----

    pub fn toast(&self, text: &str) {
        self.show_toast(text, "", None);
    }
    pub fn problem(&self, text: &str) {
        self.show_toast(text, "", None);
        self.toast_timer.start(TimerMode::SingleShot, Duration::from_secs(12), || {
            if let Some(c) = control() {
                c.hide_toast();
            }
        });
    }
    /// Says something was saved, with a button that shows where.
    pub fn toast_file(&self, text: &str, path: PathBuf) {
        self.show_toast(text, "Show", Some(Box::new(move || win::reveal(&path))));
    }
    fn show_toast(&self, text: &str, action: &str, then: Option<Box<dyn Fn()>>) {
        *self.toast_action.borrow_mut() = then;
        self.app(|a| {
            a.set_toast(text.into());
            a.set_toast_action(action.into());
        });
        self.toast_timer.start(TimerMode::SingleShot, Duration::from_secs(6), || {
            if let Some(c) = control() {
                c.hide_toast();
            }
        });
    }
    fn hide_toast(&self) {
        self.toast_timer.stop();
        self.app(|a| {
            a.set_toast("".into());
            a.set_toast_action("".into());
        });
    }

    // ---- Questions ----

    pub fn ask(&self, ask: Ask, about: About, then: Then) {
        if self.asked.borrow().is_some() || self.app(|a| a.get_dialog()) != Dialog::None {
            self.queue.borrow_mut().push_back((ask, then, about));
            return;
        }
        self.app(|a| {
            a.set_ask_title(ask.title.as_str().into());
            a.set_ask_text(ask.text.as_str().into());
            a.set_ask_detail(ask.detail.as_str().into());
            a.set_ask_action(ask.action.as_str().into());
            a.set_ask_more(ask.more.as_str().into());
            a.set_ask_danger(ask.danger);
            a.set_ask_alarm(ask.alarm);
            a.set_ask_value(ask.value.as_str().into());
            a.set_ask_error(ask.error.as_str().into());
            a.set_sign_in_user(ask.need_user);
            a.set_sign_in_secure(ask.secure);
            a.set_sign_in_name(ask.value.as_str().into());
            a.set_sign_in_error(ask.error.as_str().into());
            a.set_dialog(match then {
                Then::Confirm(_) | Then::Choice(_) => Dialog::Confirm,
                Then::Identity(_) => Dialog::Identity,
                Then::Text(_) => Dialog::Prompt,
                Then::Login(_) => Dialog::SignIn,
            });
        });
        self.asked_at.set(Instant::now());
        *self.asked.borrow_mut() = Some((ask, then, about));
    }

    fn close_question(&self) -> Option<(Ask, Then, About)> {
        let asked = self.asked.borrow_mut().take();
        self.app(|a| a.set_dialog(Dialog::None));
        asked
    }

    fn next_question(&self) {
        if self.asked.borrow().is_some() {
            return;
        }
        let next = self.queue.borrow_mut().pop_front();
        if let Some((ask, then, about)) = next {
            self.ask(ask, about, then);
        }
    }

    fn answer(self: &Rc<Self>, yes: bool, more: bool) {
        // An agent's question can appear under a click or key meant for something else
        let agents = matches!(self.asked.borrow().as_ref().map(|q| q.2), Some(About::Agent(_) | About::Pairing));
        if agents && self.asked_at.get().elapsed() < Duration::from_millis(900) {
            return;
        }
        let value = self.app(|a| a.get_ask_value()).to_string();
        let Some((_, then, _)) = self.close_question() else { return };
        if yes {
            match then {
                Then::Confirm(then) | Then::Identity(then) => then(self),
                Then::Choice(then) => then(self, more),
                Then::Text(then) => then(self, value),
                Then::Login(_) => {}
            }
        } else {
            drop(then);
        }
        self.next_question();
    }

    fn sign_in(&self, user: &str, password: &str, remember: bool) {
        if let Some((_, Then::Login(then), _)) = self.close_question() {
            then(Login { username: user.trim().into(), password: Zeroizing::new(password.into()) }, remember);
        }
        self.next_question();
    }

    /// Drops the questions that whoever asked no longer needs answered.
    pub fn drop_questions(&self, about: About) {
        let kept = std::mem::take(&mut *self.queue.borrow_mut()).into_iter().filter(|q| q.2 != about).collect();
        *self.queue.borrow_mut() = kept;
        if self.asked.borrow().as_ref().is_some_and(|q| q.2 == about) {
            self.close_question();
        }
        self.next_question();
    }

    // ---- Windows messages ----

    pub fn message(hwnd: isize, msg: u32, w: usize, l: isize) -> Option<isize> {
        use windows::Win32::UI::WindowsAndMessaging::*;
        let c = control()?;
        match msg {
            WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP => c.key_message(hwnd, msg, w, l),
            WM_CHAR | WM_SYSCHAR | WM_DEADCHAR | WM_SYSDEADCHAR if c.capturing.get() => Some(0),
            WM_SYSCOMMAND if c.capturing.get() && w & 0xfff0 == SC_KEYMENU as usize => Some(0),
            WM_SETCURSOR if c.hovering.get() && (l & 0xffff) as u32 == HTCLIENT => c.show_pointer().then_some(1),
            // Tests move a pretend mouse; the real one being elsewhere must not end its hover
            #[cfg(debug_assertions)]
            0x02a3 if std::env::var_os("DVNC_SHOT").is_some() => Some(0),
            WM_CLIPBOARDUPDATE => {
                if win::has_focus(hwnd) {
                    c.offer_clipboard();
                }
                None
            }
            WM_SETFOCUS => {
                c.focus_changed(true);
                None
            }
            WM_KILLFOCUS => {
                c.focus_changed(false);
                None
            }
            WM_SETTINGCHANGE => {
                // The new value is readable only after this message is done
                Timer::single_shot(Duration::from_millis(50), || {
                    if let Some(c) = control() {
                        c.apply_theme();
                    }
                });
                None
            }
            _ if msg >= 0xc000 && win::is_show_request(msg) => {
                win::bring_forward(hwnd);
                Some(0)
            }
            _ => None,
        }
    }

    pub fn panel_opened(self: &Rc<Self>, panel: Panel) {
        match panel {
            Panel::Files => self.open_files(),
            Panel::Health => self.open_health(),
            Panel::Commands => self.filter_commands(""),
            _ => {}
        }
    }

    fn go_home(&self) {
        if self.app(|a| a.get_page()) == Page::Session {
            if self.app(|a| a.get_fullscreen()) {
                self.toggle_fullscreen();
            }
            if self.app(|a| a.get_phase()) == Phase::Live {
                self.keep_preview();
            } else {
                // Nothing to come back to
                self.leave();
                return;
            }
        }
        self.app(|a| {
            a.set_panel(Panel::None);
            a.set_page(Page::Devices);
        });
        self.show_devices();
    }
}

/// "raspberrypi.local" without its ending; numbers stay whole.
pub fn short(name: &str) -> &str {
    if name.parse::<std::net::IpAddr>().is_ok() {
        return name;
    }
    name.split('.').next().unwrap_or(name)
}

fn when(t: DateTime<Local>) -> String {
    let (day, today) = (t.date_naive(), Local::now().date_naive());
    let clock = t.format("%H:%M");
    match (today - day).num_days() {
        0 => format!("today at {clock}"),
        1 => format!("yesterday at {clock}"),
        2..=6 => format!("{} at {clock}", t.format("%A")),
        _ => t.format("%-d %B %Y").to_string(),
    }
}

pub fn length(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds} s"),
        60..3600 => format!("{} min", seconds / 60),
        _ => format!("{} h {} min", seconds / 3600, seconds / 60 % 60),
    }
}
