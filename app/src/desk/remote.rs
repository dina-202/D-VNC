//! Files, health and power over SSH, separate from the screen.

use std::cell::Cell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use dvnc::engine::Login;
use dvnc::ssh::{self, Entry, Files, Health, Ssh, SshError};
use dvnc::store::Device;
use dvnc::vault::{self, Slot};
use slint::{ComponentHandle, Model, Timer, TimerMode, VecModel};
use tokio::sync::oneshot;

use super::control::{About, Ask, Control, Then, control, on_ui};
use super::session::identity_question;
use super::{App, FileRow, Page, Panel, Phase, Vitals, win};

#[derive(Default)]
pub struct Remote {
    device: Option<Device>,
    /// Counts openings, so an answer for a device left behind is dropped.
    turn: u64,
    ssh: Option<Arc<Ssh>>,
    files: Option<Arc<Files>>,
    path: String,
    entries: Vec<Entry>,
    rows: Rc<VecModel<FileRow>>,
    anchor: usize,
    health: Option<Health>,
    asking: Cell<bool>,
    cancel: Option<Arc<AtomicBool>>,
    dropped: Vec<PathBuf>,
    drop_timer: Timer,
    /// Files to send once the folder is open.
    waiting: Vec<PathBuf>,
}

/// The device whose saved passwords Windows Hello has just unlocked.
static UNLOCKED: Mutex<Option<(String, Instant)>> = Mutex::new(None);

async fn ask<T: Send + 'static>(ask: Ask, then: impl FnOnce(oneshot::Sender<T>) -> Then + Send + 'static) -> Option<T> {
    let (tx, rx) = oneshot::channel();
    on_ui(move |c| c.ask(ask, About::App, then(tx)));
    rx.await.ok()
}

/// Confirms it's you before a saved password is used, if you asked for that.
pub async fn unlock(device: &Device) -> Result<()> {
    let fresh = |u: &Option<(String, Instant)>| {
        u.as_ref().is_some_and(|(id, at)| *id == device.id && at.elapsed() < Duration::from_secs(300))
    };
    if fresh(&UNLOCKED.lock().unwrap()) {
        return Ok(());
    }
    let (tx, rx) = oneshot::channel();
    let id = device.id.clone();
    on_ui(move |c| {
        let wanted = c.store.borrow().settings().hello && c.connected_device().as_deref() != Some(id.as_str());
        tx.send(wanted.then(|| c.hwnd.get())).ok();
    });
    if let Some(hwnd) = rx.await? {
        let text = format!("Connect to {}", device.title());
        tokio::task::spawn_blocking(move || dvnc::hello::ask(hwnd, &text)).await??;
        *UNLOCKED.lock().unwrap() = Some((device.id.clone(), Instant::now()));
    }
    Ok(())
}

/// Opens SSH, trying what is already known before asking.
pub async fn open_ssh(device: &Device) -> Result<Arc<Ssh>> {
    let trust = {
        let (id, name) = (device.id.clone(), device.title().to_string());
        let known = Mutex::new(device.trusted.get("ssh").cloned());
        Arc::new(move |sha256: &str| {
            let mut known = known.lock().unwrap();
            if known.as_deref() == Some(sha256) {
                return true;
            }
            let question = identity_question(&name, sha256, "SSH identity (SHA-256)", known.is_some());
            let (tx, rx) = std::sync::mpsc::channel();
            on_ui(move |c| {
                c.ask(
                    question,
                    About::App,
                    Then::Identity(Box::new(move |_| {
                        tx.send(()).ok();
                    })),
                )
            });
            if rx.recv().is_err() {
                return false;
            }
            *known = Some(sha256.to_string());
            let (id, sha256) = (id.clone(), sha256.to_string());
            on_ui(move |c| {
                c.saved(c.store.borrow_mut().update(&id, |d| drop(d.trusted.insert("ssh".into(), sha256))));
            });
            true
        }) as ssh::Trust
    };
    let try_with =
        async |user: &str, password| match Ssh::connect(&device.host, device.ssh_port, user, password, trust.clone())
            .await
        {
            Ok(ssh) => Ok(Some(Arc::new(ssh))),
            Err(e) if matches!(e.downcast_ref(), Some(SshError::SignIn)) => Ok(None),
            Err(e) => Err(e),
        };

    let user = device.ssh_login();
    if !user.is_empty()
        && let Some(ssh) = try_with(user, None).await?
    {
        return Ok(ssh);
    }
    let saved = vault::read(device, Slot::Ssh)?;
    // Raspberry Pi OS uses one password for both, so the screen's often works
    let shared =
        vault::read(device, Slot::Vnc)?.filter(|l| !l.username.is_empty() && (user.is_empty() || l.username == user));
    if saved.is_some() || shared.is_some() {
        unlock(device).await?;
    }
    for login in [saved, shared].into_iter().flatten() {
        if let Some(ssh) = try_with(&login.username, Some(login.password)).await? {
            return Ok(ssh);
        }
    }
    let mut error = String::new();
    loop {
        let question = Ask {
            title: format!("Sign in to {} over SSH", device.title()),
            text: "Use the name and password you have on the Pi. The connection is encrypted.".into(),
            value: if user.is_empty() { "pi".into() } else { user.into() },
            error: std::mem::take(&mut error),
            need_user: true,
            secure: true,
            ..Ask::default()
        };
        let answer = ask(question, |tx| {
            Then::Login(Box::new(move |login, remember| {
                tx.send((login, remember)).ok();
            }))
        })
        .await;
        let Some((login, remember)) = answer else { bail!("Sign-in was cancelled") };
        if let Some(ssh) = try_with(&login.username, Some(login.password.clone())).await? {
            keep_login(device, login, remember);
            return Ok(ssh);
        }
        error = "The Pi didn't accept that. Try again.".into();
    }
}

fn keep_login(device: &Device, login: Login, remember: bool) {
    if remember && vault::save(device, Slot::Ssh, &login).is_err() {
        on_ui(|c| c.problem("You're signed in, but Windows could not save the password"));
    }
    if login.username != device.ssh_login() {
        let id = device.id.clone();
        on_ui(move |c| {
            c.saved(c.store.borrow_mut().update(&id, |d| d.ssh_user = login.username));
        });
    }
}

impl Control {
    pub fn wire_remote(&self, app: &App<'_>) {
        macro_rules! on {
            ($($event:ident => |$c:ident $(, $arg:ident)*| $body:expr;)*) => {$(
                app.$event(move |$($arg),*| {
                    if let Some($c) = control() { $body; }
                });
            )*};
        }
        app.set_files(slint::ModelRc::from(self.remote.borrow().rows.clone()));
        on! {
            on_ssh_connect => |c| c.reopen();
            on_ask_power => |c, what| c.ask_power(what == "off");
            on_files_open => |c, name| { let to = ssh::join(&c.remote.borrow().path, &name); c.list(to) };
            on_files_up => |c| { let to = ssh::parent(&c.remote.borrow().path); c.list(to) };
            on_files_refresh => |c| c.list_again();
            on_files_select => |c, i, many| c.select(i as usize, many);
            on_files_upload => |c| c.pick_upload();
            on_files_download => |c| c.download();
            on_files_new_folder => |c| c.new_folder();
            on_files_rename => |c| c.rename();
            on_files_delete => |c| c.delete();
            on_files_cancel => |c| if let Some(cancel) = &c.remote.borrow().cancel { cancel.store(true, Ordering::Relaxed) };
        }
    }

    // ---- Connection ----

    /// Uses the open SSH connection for this device, or makes one.
    fn with_ssh<F, T>(
        self: &Rc<Self>,
        work: impl FnOnce(Arc<Ssh>) -> F + Send + 'static,
        done: impl FnOnce(&Rc<Control>, T) + Send + 'static,
    ) where
        F: Future<Output = Result<T>> + Send,
        T: Send + 'static,
    {
        let (device, ssh, turn) = {
            let mut r = self.remote.borrow_mut();
            let Some(device) = r.device.clone() else { return };
            if r.ssh.as_ref().is_some_and(|s| s.is_closed()) {
                (r.ssh, r.files) = (None, None);
            }
            (device, r.ssh.clone(), r.turn)
        };
        if ssh.is_none() {
            self.app(|a| {
                a.set_ssh_busy(true);
                a.set_ssh_error("".into());
            });
        }
        self.tasks.spawn(async move {
            let result = async {
                let ssh = match ssh {
                    Some(ssh) => ssh,
                    None => {
                        let ssh = open_ssh(&device).await?;
                        let keep = ssh.clone();
                        on_ui(move |c| {
                            let mut r = c.remote.borrow_mut();
                            if r.turn == turn {
                                r.ssh = Some(keep);
                            }
                        });
                        ssh
                    }
                };
                work(ssh).await
            }
            .await;
            on_ui(move |c| {
                if c.remote.borrow().turn != turn {
                    return;
                }
                c.app(|a| a.set_ssh_busy(false));
                match result {
                    Ok(value) => done(c, value),
                    Err(e) => {
                        c.app(|a| a.set_ssh_error(format!("{e:#}").into()));
                        // The panel has no room for it while it shows readings
                        if c.app(|a| a.get_vitals().ready) {
                            c.problem(&format!("{e:#}"));
                        }
                    }
                }
            });
        });
    }

    /// Points files and health at a device.
    fn aim(&self, device: Device) {
        if self.remote.borrow().device.as_ref().is_some_and(|d| d.id == device.id) {
            return;
        }
        self.close_remote();
        self.remote.borrow_mut().device = Some(device);
    }

    fn aim_at_session(&self) -> bool {
        let id = self.live.borrow().as_ref().map(|l| l.device.id.clone());
        let device = id.and_then(|id| self.store.borrow().device(&id).cloned());
        device.map(|d| self.aim(d)).is_some()
    }

    pub fn close_remote(&self) {
        let mut r = self.remote.borrow_mut();
        if let Some(cancel) = r.cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        r.rows.set_vec(vec![]);
        *r = Remote { turn: r.turn + 1, rows: r.rows.clone(), ..Remote::default() };
        drop(r);
        self.app(|a| {
            a.set_files_path("".into());
            a.set_files_selected(0);
            a.set_transfer("".into());
            a.set_ssh_busy(false);
            a.set_ssh_error("".into());
            a.set_vitals(Vitals::default());
        });
    }

    fn reopen(self: &Rc<Self>) {
        if self.app(|a| a.get_page() == Page::Files || a.get_panel() == Panel::Files) {
            self.open_files();
        } else {
            self.open_health();
        }
    }

    // ---- Health and power ----

    pub fn open_health(self: &Rc<Self>) {
        if self.aim_at_session() && !self.app(|a| a.get_ssh_busy()) {
            self.with_ssh(async |ssh| ssh.health().await, |c, health| c.show_health(health));
        }
    }

    pub fn read_health(self: &Rc<Self>) {
        let showing =
            self.app(|a| a.get_panel() == Panel::Health && a.get_page() == Page::Session && a.get_vitals().ready);
        if showing && !self.window().window().is_minimized() && !self.remote.borrow().asking.replace(true) {
            let ssh = self.remote.borrow().ssh.clone();
            self.tasks.spawn(async move {
                let health = match ssh {
                    Some(ssh) => ssh.health().await,
                    None => Err(anyhow::anyhow!("The SSH connection closed")),
                };
                on_ui(move |c| {
                    c.remote.borrow().asking.set(false);
                    match health {
                        Ok(health) => c.show_health(health),
                        Err(e) => c.app(|a| {
                            a.set_vitals(Vitals::default());
                            a.set_ssh_error(format!("{e:#}").into());
                        }),
                    }
                });
            });
        }
    }

    fn show_health(&self, health: Health) {
        let mut r = self.remote.borrow_mut();
        let cpu = r.health.as_ref().and_then(|old| health.cpu_since(old));
        let network = health.network.clone().unwrap_or_default();
        let busy = r.health.as_ref().and_then(|old| network.use_since(old.network.as_ref()?));
        let share = |v: Option<(u64, u64)>| v.map_or(0.0, |(used, all)| used as f32 / all.max(1) as f32);
        let of = |v: Option<(u64, u64)>| {
            v.map_or("Unknown".into(), |(used, all)| format!("{} of {}", size(used * 1024), size(all * 1024)))
        };
        let vitals = Vitals {
            ready: true,
            model: if health.model.is_empty() { "Raspberry Pi".into() } else { health.model.as_str().into() },
            os: health.os.as_str().into(),
            temperature: health.celsius.map_or("Unknown".into(), |t| format!("{t:.0} °C")).into(),
            heat: health.celsius.map_or(0.0, |t| (t - 20.0) / 65.0),
            hot: health.celsius.is_some_and(|t| t >= 75.0),
            cpu: cpu.unwrap_or(0.0) / 100.0,
            cpu_text: cpu.map_or("Measuring…".into(), |c| format!("{c:.0}%")).into(),
            memory: share(health.memory_kb),
            memory_text: health
                .memory_kb
                .map_or("Unknown".into(), |(used, all)| {
                    format!("{:.1} of {:.0} GB", used as f64 / 1048576.0, (all as f64 / 1048576.0).ceil())
                })
                .into(),
            disk: share(health.disk_kb),
            disk_text: of(health.disk_kb).into(),
            uptime: health.uptime.map_or(String::new(), |s| format!("On for {}", lasting(s))).into(),
            warning: health.warning.unwrap_or_default().into(),
            network: health.network.is_some(),
            wifi: network.wifi,
            // -90 is where WiFi stops working, -50 is as good as it gets
            signal: network.signal_dbm.map_or(0.0, |s| ((s + 90) as f32 / 40.0).clamp(0.0, 1.0)),
            signal_text: network.signal_dbm.map_or("Unknown".into(), |s| format!("{}, {s} dBm", signal_word(s))).into(),
            signal_weak: network.signal_dbm.is_some_and(|s| s < -75),
            link: match (network.link_mbps, network.band) {
                (Some(l), Some(band)) => format!("{} on {band}", megabits(l)),
                (Some(l), None) => megabits(l),
                (None, _) => "Unknown".into(),
            }
            .into(),
            received: busy.map_or("Measuring…".into(), |(r, _)| megabits(r)).into(),
            sent: busy.map_or("Measuring…".into(), |(_, s)| megabits(s)).into(),
        };
        r.health = Some(health);
        drop(r);
        self.app(|a| a.set_vitals(vitals));
    }

    fn ask_power(&self, off: bool) {
        let Some(name) = self.remote.borrow().device.as_ref().map(|d| d.title().to_string()) else { return };
        let ask = if off {
            Ask {
                title: format!("Shut down {name}?"),
                text:
                    "Anything unsaved on it is lost. To start it again, press its power button or reconnect its power."
                        .into(),
                action: "Shut down".into(),
                danger: true,
                ..Ask::default()
            }
        } else {
            Ask {
                title: format!("Restart {name}?"),
                text: "Anything unsaved on it is lost. D-VNC reconnects when it's back, usually within a minute."
                    .into(),
                action: "Restart".into(),
                danger: true,
                ..Ask::default()
            }
        };
        self.ask(
            ask,
            About::App,
            Then::Confirm(Box::new(move |c| {
                c.with_ssh(
                    move |ssh| async move { if off { ssh.shut_down().await } else { ssh.restart().await } },
                    move |c, ()| {
                        if off {
                            c.leave();
                            c.toast("Shutting down. Wait for its green light to stop blinking before you unplug it.");
                        } else {
                            c.app(|a| a.set_panel(Panel::None));
                            c.toast("Restarting");
                            let mut r = c.remote.borrow_mut();
                            (r.ssh, r.files, r.health) = (None, None, None);
                            drop(r);
                            c.app(|a| {
                                a.set_vitals(Vitals::default());
                                a.set_files_path("".into());
                            });
                        }
                    },
                );
            })),
        );
    }

    // ---- Files ----

    /// The Files button on a device's card.
    pub fn open_files_page(self: &Rc<Self>, id: &str) {
        let Some(device) = self.store.borrow().device(id).cloned() else { return };
        // A session with another Pi keeps its own files and health
        let other = self.live.borrow().as_ref().is_some_and(|l| l.device.id != id);
        if other {
            self.leave();
        }
        self.app(|a| {
            a.set_session_name(device.title().into());
            a.set_page(Page::Files);
        });
        self.aim(device);
        self.open_files();
    }

    pub fn open_files(self: &Rc<Self>) {
        if self.app(|a| a.get_page()) == Page::Session && !self.aim_at_session() {
            return;
        }
        if self.app(|a| a.get_ssh_busy())
            || self.remote.borrow().files.is_some() && self.remote.borrow().ssh.as_ref().is_some_and(|s| !s.is_closed())
        {
            return;
        }
        self.with_ssh(
            async |ssh| {
                let files = Arc::new(ssh.files().await.context("The Pi doesn't offer file transfer")?);
                let home = files.home().await?;
                let entries = files.list(&home).await?;
                Ok((files, home, entries))
            },
            |c, (files, home, entries)| {
                c.remote.borrow_mut().files = Some(files);
                c.show_files(home, entries);
                let waiting = std::mem::take(&mut c.remote.borrow_mut().waiting);
                if !waiting.is_empty() {
                    c.upload(waiting);
                }
            },
        );
    }

    /// Does something with files, then reports a problem or carries on.
    fn with_files<F, T>(
        &self,
        work: impl FnOnce(Arc<Files>) -> F + Send + 'static,
        done: impl FnOnce(&Rc<Control>, T) + Send + 'static,
    ) where
        F: Future<Output = Result<T>> + Send,
        T: Send + 'static,
    {
        let (files, turn) = {
            let r = self.remote.borrow();
            (r.files.clone(), r.turn)
        };
        let Some(files) = files else { return };
        self.app(|a| a.set_files_busy(true));
        self.tasks.spawn(async move {
            let result = work(files).await;
            on_ui(move |c| {
                if c.remote.borrow().turn != turn {
                    return;
                }
                c.app(|a| a.set_files_busy(false));
                match result {
                    Ok(value) => done(c, value),
                    Err(e) => {
                        let gone = c.remote.borrow().ssh.as_ref().is_none_or(|s| s.is_closed());
                        if gone {
                            c.remote.borrow_mut().files = None;
                            c.app(|a| {
                                a.set_files_path("".into());
                                a.set_ssh_error("The connection for files was lost.".into());
                            });
                        } else {
                            c.problem(&format!("{e:#}"));
                        }
                    }
                }
            });
        });
    }

    fn list(&self, path: String) {
        self.with_files(
            move |files| async move {
                let entries = files.list(&path).await?;
                Ok((path, entries))
            },
            |c, (path, entries)| c.show_files(path, entries),
        );
    }
    fn list_again(&self) {
        let path = self.remote.borrow().path.clone();
        self.list(path);
    }

    fn show_files(&self, path: String, entries: Vec<Entry>) {
        let mut r = self.remote.borrow_mut();
        let rows = entries
            .iter()
            .map(|e| FileRow {
                name: e.name.as_str().into(),
                folder: e.folder,
                size: if e.folder { "".into() } else { size(e.size).into() },
                modified: "".into(),
                selected: false,
            })
            .collect::<Vec<_>>();
        r.rows = Rc::new(VecModel::from(rows));
        r.path = path.clone();
        r.entries = entries;
        r.anchor = 0;
        let rows = r.rows.clone();
        drop(r);
        self.app(|a| {
            // A new list starts again from the top
            a.set_files(rows.into());
            a.set_files_path(path.into());
            a.set_files_selected(0);
        });
    }

    fn select(&self, index: usize, many: bool) {
        let rows = self.remote.borrow().rows.clone();
        let alone = self.selected().len() == 1;
        for (i, mut row) in rows.iter().enumerate() {
            let on = match (i == index, many) {
                (true, true) => !row.selected,
                (true, false) => !(row.selected && alone),
                (false, true) => row.selected,
                (false, false) => false,
            };
            if on != row.selected {
                row.selected = on;
                rows.set_row_data(i, row);
            }
        }
        self.app(|a| a.set_files_selected(self.selected().len() as i32));
    }

    /// Full paths of what is selected.
    fn selected(&self) -> Vec<String> {
        let r = self.remote.borrow();
        r.rows.iter().filter(|row| row.selected).map(|row| ssh::join(&r.path, &row.name)).collect()
    }

    fn pick_upload(&self) {
        let parent = self.window().window().window_handle();
        slint::spawn_local(async move {
            let picked = rfd::AsyncFileDialog::new().set_parent(&parent).set_title("Send to the Pi").pick_files().await;
            if let (Some(files), Some(c)) = (picked, control()) {
                c.upload(files.iter().map(|f| f.path().to_path_buf()).collect());
            }
        })
        .ok();
    }

    /// Files dropped on the window arrive one at a time.
    pub fn dropped(&self, path: PathBuf) {
        self.remote.borrow_mut().dropped.push(path);
        self.remote.borrow().drop_timer.start(TimerMode::SingleShot, Duration::from_millis(150), || {
            let Some(c) = control() else { return };
            let paths = std::mem::take(&mut c.remote.borrow_mut().dropped);
            let (page, phase) = c.app(|a| (a.get_page(), a.get_phase()));
            if c.remote.borrow().files.is_some() && matches!(page, Page::Files | Page::Session) {
                if page == Page::Session {
                    c.app(|a| a.set_panel(Panel::Files));
                }
                c.upload(paths);
            } else if page == Page::Files || (page == Page::Session && phase == Phase::Live) {
                if page == Page::Session {
                    c.aim_at_session();
                    c.app(|a| a.set_panel(Panel::Files));
                }
                c.remote.borrow_mut().waiting = paths;
                if page == Page::Files {
                    c.open_files();
                }
            } else {
                c.toast("Open a Pi's files first, then drop them there");
            }
        });
    }

    fn start_transfer(
        &self,
        verb: &'static str,
    ) -> Option<(Arc<AtomicBool>, impl Fn(u64, u64) -> bool + Send + Sync + 'static)> {
        let mut r = self.remote.borrow_mut();
        if r.cancel.is_some() {
            drop(r);
            self.toast("Wait for the current copy to finish, or cancel it");
            return None;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        r.cancel = Some(cancel.clone());
        let turn = r.turn;
        drop(r);
        self.app(|a| {
            a.set_transfer(format!("{verb}…").into());
            a.set_transfer_progress(0.0);
        });
        let (stop, started, shown) = (cancel.clone(), Instant::now(), Mutex::new(Instant::now()));
        let progress = move |done: u64, total: u64| {
            let mut shown = shown.lock().unwrap();
            if shown.elapsed() > Duration::from_millis(100) {
                *shown = Instant::now();
                let speed = done as f64 / started.elapsed().as_secs_f64().max(0.1);
                let text = format!("{verb} {} of {}, {}/s", size(done), size(total), size(speed as u64));
                on_ui(move |c| {
                    if c.remote.borrow().turn == turn && c.remote.borrow().cancel.is_some() {
                        c.app(|a| {
                            a.set_transfer(text.into());
                            a.set_transfer_progress(done as f32 / total.max(1) as f32);
                        });
                    }
                });
            }
            !stop.load(Ordering::Relaxed)
        };
        Some((cancel, progress))
    }

    fn end_transfer(&self) {
        self.remote.borrow_mut().cancel = None;
        self.app(|a| a.set_transfer("".into()));
    }

    fn upload(&self, sources: Vec<PathBuf>) {
        let Some((cancel, progress)) = self.start_transfer("Sending") else { return };
        let (folder, count) = (self.remote.borrow().path.clone(), sources.len());
        self.with_files(
            move |files| async move {
                let result = files.upload(&sources, &folder, &progress).await;
                Ok((result.map(drop), cancel.load(Ordering::Relaxed)))
            },
            move |c, (result, cancelled)| {
                c.end_transfer();
                c.list_again();
                match result {
                    Ok(()) => c.toast(&if count == 1 {
                        "Sent to the Pi".into()
                    } else {
                        format!("{count} items sent to the Pi")
                    }),
                    Err(_) if cancelled => c.toast("Cancelled"),
                    Err(e) => c.problem(&format!("Sending stopped: {e:#}")),
                }
            },
        );
    }

    fn download(&self) {
        let sources = self.selected();
        if sources.is_empty() {
            return;
        }
        let Some((cancel, progress)) = self.start_transfer("Getting") else { return };
        self.with_files(
            move |files| async move {
                let result = files.download(&sources, &win::downloads(), &progress).await;
                Ok((result, cancel.load(Ordering::Relaxed)))
            },
            |c, (result, cancelled)| {
                c.end_transfer();
                match result {
                    Ok(path) => c.toast_file("Saved in Downloads", path),
                    Err(_) if cancelled => c.toast("Cancelled"),
                    Err(e) => c.problem(&format!("The copy stopped: {e:#}")),
                }
            },
        );
    }

    fn new_folder(&self) {
        let ask = Ask { title: "New folder".into(), text: "Name".into(), action: "Create".into(), ..Ask::default() };
        self.ask(
            ask,
            About::App,
            Then::Text(Box::new(|c, name| {
                let Some(path) = c.named(&name) else { return };
                c.with_files(move |files| async move { files.create_folder(&path).await }, |c, ()| c.list_again());
            })),
        );
    }

    fn rename(&self) {
        let [from] = &self.selected()[..] else { return };
        let (from, old) = (from.clone(), from.rsplit('/').next().unwrap_or_default().to_string());
        let ask = Ask {
            title: format!("Rename {old}"),
            text: "New name".into(),
            value: old,
            action: "Rename".into(),
            ..Ask::default()
        };
        self.ask(
            ask,
            About::App,
            Then::Text(Box::new(move |c, name| {
                let Some(to) = c.named(&name) else { return };
                if to != from {
                    c.with_files(move |files| async move { files.rename(&from, &to).await }, |c, ()| c.list_again());
                }
            })),
        );
    }

    /// A full path for a typed name, which must stay inside this folder.
    fn named(&self, name: &str) -> Option<String> {
        let name = name.trim();
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
            self.problem("A name can't be empty or contain a slash");
            return None;
        }
        Some(ssh::join(&self.remote.borrow().path, name))
    }

    fn delete(&self) {
        let paths = self.selected();
        let Some(first) = paths.first() else { return };
        let what = if paths.len() == 1 {
            first.rsplit('/').next().unwrap_or_default().to_string()
        } else {
            format!("{} items", paths.len())
        };
        let ask = Ask {
            title: format!("Delete {what}?"),
            text: "This removes it from the Pi for good. Folders go with everything inside them.".into(),
            detail: if paths.len() == 1 { first.clone() } else { String::new() },
            action: "Delete".into(),
            danger: true,
            ..Ask::default()
        };
        self.ask(
            ask,
            About::App,
            Then::Confirm(Box::new(move |c| {
                c.with_files(
                    move |files| async move {
                        for path in &paths {
                            files.delete(path).await?;
                        }
                        Ok(())
                    },
                    |c, ()| {
                        c.list_again();
                        c.toast("Deleted");
                    },
                );
            })),
        );
    }

    // ---- Terminal ----

    /// Opens Windows' own SSH in a new terminal window.
    pub fn open_terminal(self: &Rc<Self>, id: &str) {
        let Some(device) = self.store.borrow().device(id).cloned() else { return };
        if device.ssh_login().is_empty() {
            let (ask, id) = (
                Ask {
                    title: format!("Terminal on {}", device.title()),
                    text: "Your user name on the Pi".into(),
                    value: "pi".into(),
                    action: "Open".into(),
                    ..Ask::default()
                },
                device.id.clone(),
            );
            let then = Then::Text(Box::new(move |c: &Rc<Control>, name: String| {
                if c.saved(c.store.borrow_mut().update(&id, |d| d.ssh_user = name.trim().into()))
                    && !name.trim().is_empty()
                {
                    c.open_terminal(&id);
                }
            }));
            self.ask(ask, About::App, then);
            return;
        }
        let plain = |s: &str| !s.starts_with('-') && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-:".contains(c));
        let (user, host) = (device.ssh_login(), device.host.as_str());
        if !plain(user) || !plain(host) {
            self.problem("The terminal needs a user name and address made of plain letters and numbers");
            return;
        }
        use std::os::windows::process::CommandExt;
        const NEW_CONSOLE: u32 = 0x10;
        let system =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into())).join("System32");
        // cmd keeps the window open, so a message from SSH can be read
        let result = std::process::Command::new(system.join("cmd.exe"))
            .raw_arg(format!(
                "/k title {host} & \"{}\" -p {} {user}@{host}",
                system.join("OpenSSH\\ssh.exe").display(),
                device.ssh_port
            ))
            .creation_flags(NEW_CONSOLE)
            .spawn();
        if let Err(e) = result {
            self.problem(&format!("The terminal could not open: {e}"));
        }
    }
}

pub fn size(bytes: u64) -> String {
    match bytes {
        0..1000 => format!("{bytes} B"),
        1000..1_000_000 => format!("{:.0} KB", bytes as f64 / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1} MB", bytes as f64 / 1e6),
        _ => format!("{:.1} GB", bytes as f64 / 1e9),
    }
}

fn signal_word(dbm: i32) -> &'static str {
    match dbm {
        -55.. => "Excellent",
        -67..-55 => "Good",
        -75..-67 => "Fair",
        _ => "Weak",
    }
}

fn megabits(per_second: f32) -> String {
    if per_second < 9.95 { format!("{per_second:.1} Mb/s") } else { format!("{per_second:.0} Mb/s") }
}

fn lasting(seconds: u64) -> String {
    let count = |n: u64, one: &str| if n == 1 { format!("1 {one}") } else { format!("{n} {one}s") };
    match seconds {
        0..3600 => count(seconds / 60, "minute"),
        3600..86400 => count(seconds / 3600, "hour"),
        _ => count(seconds / 86400, "day"),
    }
}
