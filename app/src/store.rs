//! Saved devices, settings and history. Plain JSON, never any secrets.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PictureMode {
    #[default]
    Auto,
    Lossless,
    Balanced,
    Saver,
}

impl PictureMode {
    pub const ALL: [PictureMode; 4] = [Self::Auto, Self::Lossless, Self::Balanced, Self::Saver];
    pub fn index(self) -> usize {
        Self::ALL.iter().position(|m| *m == self).unwrap_or(0)
    }
    pub fn engine(self) -> crate::engine::Picture {
        let (quality, compress, colour) = match self {
            Self::Auto => (-2, 2, 0),
            Self::Lossless => (-1, 1, 0),
            Self::Balanced => (6, 2, 0),
            Self::Saver => (2, 9, 0),
        };
        crate::engine::Picture { quality, compress, colour }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub ssh_port: u16,
    pub ssh_user: String,
    /// Send the screen through SSH, so the VNC port can stay closed.
    pub tunnel: bool,
    pub require_encryption: bool,
    pub picture: PictureMode,
    pub view_only: bool,
    pub audio: bool,
    /// Connected agents may use this device.
    pub agents: bool,
    /// They may do anything there without asking.
    pub agents_free: bool,
    pub last_used: Option<DateTime<Local>>,
    /// Identities accepted for this device: "vnc", "ssh" -> SHA-256 in hex.
    pub trusted: BTreeMap<String, String>,
}

impl Default for Device {
    fn default() -> Self {
        Device {
            id: new_id(),
            name: String::new(),
            host: String::new(),
            port: 5900,
            username: String::new(),
            ssh_port: 22,
            ssh_user: String::new(),
            tunnel: false,
            require_encryption: false,
            picture: PictureMode::Auto,
            view_only: false,
            audio: true,
            agents: false,
            agents_free: false,
            last_used: None,
            trusted: BTreeMap::new(),
        }
    }
}

impl Device {
    pub fn title(&self) -> &str {
        if self.name.trim().is_empty() { &self.host } else { &self.name }
    }
    pub fn address(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == 5900 { host } else { format!("{host}:{}", self.port) }
    }
    pub fn ssh_login(&self) -> &str {
        if self.ssh_user.is_empty() { &self.username } else { &self.ssh_user }
    }
}

/// Reads "host", "host:5901", "host:1" (display number) or "[v6]:port".
pub fn parse_address(text: &str) -> Option<(String, u16)> {
    let text = text.trim().trim_start_matches("vnc://").trim_end_matches('/');
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        (host, tail.strip_prefix(':').unwrap_or(""))
    } else if let Some((host, port)) = text.split_once("::") {
        // "host::port" is TigerVNC's spelling; a bare IPv6 address also has "::"
        if port.chars().all(|c| c.is_ascii_digit())
            && !host.contains(':')
            && !host.is_empty()
            && !port.is_empty()
            && host.contains(|c: char| !c.is_ascii_hexdigit())
        {
            (host, port)
        } else {
            (text, "")
        }
    } else if text.matches(':').count() == 1 {
        text.split_once(':')?
    } else {
        (text, "")
    };
    let valid =
        !host.is_empty() && host.chars().all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '%'));
    if !valid {
        return None;
    }
    let port = match port {
        "" => 5900,
        p => match p.parse::<u16>().ok()? {
            0 => return None,
            display @ 1..100 => 5900 + display,
            port => port,
        },
    };
    Some((host.to_string(), port))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: Theme,
    /// Send Win, Alt+Tab and similar to the Pi while its screen has focus.
    pub grab_keys: bool,
    pub share_clipboard: bool,
    pub reconnect: bool,
    /// Ask Windows Hello before opening a device with a saved password.
    pub hello: bool,
    pub previews: bool,
    pub stats: bool,
    pub captures: Option<PathBuf>,
    /// Where the window was: x, y, width, height.
    pub window: Option<[i32; 4]>,
    pub maximized: bool,
    /// Agents can reach D-VNC at all.
    pub agents: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            theme: Theme::System,
            grab_keys: true,
            share_clipboard: true,
            reconnect: true,
            hello: false,
            previews: true,
            stats: false,
            captures: None,
            window: None,
            maximized: false,
            agents: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Visit {
    pub device: String,
    pub name: String,
    pub start: DateTime<Local>,
    pub seconds: u64,
    /// Empty when it ended normally.
    #[serde(default)]
    pub problem: String,
}

/// An agent you let in. The code it was given is kept only as a digest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Agent {
    pub code: String,
    pub name: String,
    pub since: DateTime<Local>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Data {
    version: u32,
    devices: Vec<Device>,
    settings: Settings,
    visits: Vec<Visit>,
    agents: Vec<Agent>,
    /// Digests of codes in copied prompts that no agent has used yet.
    offers: Vec<String>,
}

pub struct Store {
    folder: PathBuf,
    data: Data,
}

const MAX_VISITS: usize = 200;
const MAX_OFFERS: usize = 10;

impl Store {
    pub fn default_folder() -> PathBuf {
        std::env::var_os("DVNC_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(std::env::var_os("APPDATA").unwrap_or_default()).join("D-VNC"))
    }

    /// Opens the store. An unreadable file is set aside, never overwritten.
    pub fn open(folder: PathBuf) -> Result<(Store, Option<String>)> {
        std::fs::create_dir_all(&folder).with_context(|| format!("Could not create {}", folder.display()))?;
        let file = folder.join("d-vnc.json");
        let mut warning = None;
        let data = match std::fs::read(&file) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(data) => data,
                Err(e) => {
                    let kept = folder.join(format!("d-vnc.damaged-{}.json", Local::now().format("%Y%m%d-%H%M%S")));
                    std::fs::rename(&file, &kept).context("Could not set the damaged settings aside")?;
                    warning = Some(format!(
                        "Your saved devices could not be read ({e}). The old file is kept at {}",
                        kept.display()
                    ));
                    Data::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Data::default(),
            Err(e) => return Err(e).with_context(|| format!("Could not read {}", file.display())),
        };
        Ok((Store { folder, data }, warning))
    }

    fn save(&mut self) -> Result<()> {
        self.data.version = 1;
        let bytes = serde_json::to_vec_pretty(&self.data)?;
        write_atomic(&self.folder.join("d-vnc.json"), &bytes).context("Could not save your devices")
    }

    pub fn devices(&self) -> &[Device] {
        &self.data.devices
    }
    /// Most recently used first.
    pub fn sorted(&self) -> Vec<Device> {
        let mut list = self.data.devices.clone();
        list.sort_by(|a, b| b.last_used.cmp(&a.last_used).then_with(|| a.title().cmp(b.title())));
        list
    }
    pub fn device(&self, id: &str) -> Option<&Device> {
        self.data.devices.iter().find(|d| d.id == id)
    }
    pub fn put(&mut self, mut device: Device) -> Result<()> {
        match self.data.devices.iter_mut().find(|d| d.id == device.id) {
            Some(old) => {
                // A new address is a new machine until its identity is checked again
                if old.host != device.host || old.port != device.port || old.ssh_port != device.ssh_port {
                    device.agents = false;
                    device.agents_free = false;
                }
                if old.host != device.host || old.port != device.port || old.tunnel != device.tunnel {
                    device.trusted.remove("vnc");
                }
                if old.host != device.host || old.ssh_port != device.ssh_port {
                    device.trusted.remove("ssh");
                }
                *old = device;
            }
            None => self.data.devices.push(device),
        }
        self.save()
    }
    pub fn update(&mut self, id: &str, change: impl FnOnce(&mut Device)) -> Result<()> {
        if let Some(device) = self.data.devices.iter_mut().find(|d| d.id == id) {
            change(device);
            self.save()?;
        }
        Ok(())
    }
    pub fn remove(&mut self, id: &str) -> Result<()> {
        self.data.devices.retain(|d| d.id != id);
        std::fs::remove_file(self.preview_path(id)).ok();
        self.save()
    }

    pub fn settings(&self) -> &Settings {
        &self.data.settings
    }
    pub fn change_settings(&mut self, change: impl FnOnce(&mut Settings)) -> Result<()> {
        change(&mut self.data.settings);
        self.save()
    }

    pub fn visits(&self) -> &[Visit] {
        &self.data.visits
    }
    pub fn add_visit(&mut self, visit: Visit) -> Result<()> {
        self.data.visits.insert(0, visit);
        self.data.visits.truncate(MAX_VISITS);
        self.save()
    }
    pub fn clear_visits(&mut self) -> Result<()> {
        self.data.visits.clear();
        self.save()
    }

    pub fn agents(&self) -> &[Agent] {
        &self.data.agents
    }
    /// True when the code came from a prompt that was copied here.
    pub fn code_is_ours(&self, code: &str) -> bool {
        self.data.offers.iter().any(|c| c == code) || self.data.agents.iter().any(|a| a.code == code)
    }
    pub fn offer_code(&mut self, code: String) -> Result<()> {
        if !self.code_is_ours(&code) {
            self.data.offers.insert(0, code);
            self.data.offers.truncate(MAX_OFFERS);
        }
        self.save()
    }
    pub fn withdraw_code(&mut self, code: &str) -> Result<()> {
        self.data.offers.retain(|c| c != code);
        self.save()
    }
    pub fn add_agent(&mut self, agent: Agent) -> Result<()> {
        self.data.offers.retain(|c| *c != agent.code);
        self.data.agents.push(agent);
        self.save()
    }
    pub fn remove_agent(&mut self, code: &str, name: &str) -> Result<()> {
        self.data.agents.retain(|a| a.code != code || a.name != name);
        self.save()
    }

    pub fn folder(&self) -> &Path {
        &self.folder
    }
    pub fn preview_path(&self, id: &str) -> PathBuf {
        self.folder.join("previews").join(format!("{id}.jpg"))
    }
    pub fn clear_previews(&self) {
        std::fs::remove_dir_all(self.folder.join("previews")).ok();
    }
    pub fn captures(&self) -> PathBuf {
        self.data.settings.captures.clone().unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_default()).join("Pictures").join("D-VNC")
        })
    }
}

/// Writes beside the target and swaps, so a crash never leaves half a file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension("tmp");
    let mut file = std::fs::File::create(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temp, path)?;
    Ok(())
}

fn new_id() -> String {
    use std::hash::{BuildHasher, Hasher, RandomState};
    let a = RandomState::new().build_hasher().finish();
    format!("{a:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> PathBuf {
        let f = std::env::temp_dir().join(format!("dvnc-{name}-{}", new_id()));
        std::fs::create_dir_all(&f).unwrap();
        f
    }

    #[test]
    fn addresses() {
        let ok = |t: &str, h: &str, p| assert_eq!(parse_address(t), Some((h.to_string(), p)), "{t}");
        ok("raspberrypi.local", "raspberrypi.local", 5900);
        ok(" 192.168.1.20:5901 ", "192.168.1.20", 5901);
        ok("pi:1", "pi", 5901);
        ok("pi::5902", "pi", 5902);
        ok("fe80::1", "fe80::1", 5900);
        ok("[fe80::1]:5901", "fe80::1", 5901);
        ok("vnc://pi/", "pi", 5900);
        for bad in ["", ":5900", "pi:0", "pi:70000", "pi:x", "a b", "pi;rm", "[fe80::1"] {
            assert_eq!(parse_address(bad), None, "{bad}");
        }
    }

    #[test]
    fn saves_and_reloads() {
        let f = folder("save");
        let (mut s, _) = Store::open(f.clone()).unwrap();
        let mut d = Device { name: "Pi".into(), host: "10.0.0.2".into(), ..Default::default() };
        d.trusted.insert("vnc".into(), "aa".into());
        d.trusted.insert("ssh".into(), "bb".into());
        s.put(d.clone()).unwrap();
        s.change_settings(|x| x.hello = true).unwrap();
        let (mut s, warning) = Store::open(f.clone()).unwrap();
        assert!(warning.is_none() && s.settings().hello);
        assert_eq!(s.device(&d.id), Some(&d));
        // Renaming keeps trust; moving to another address drops it
        d.name = "Other".into();
        s.put(d.clone()).unwrap();
        assert_eq!(s.device(&d.id).unwrap().trusted.len(), 2);
        s.update(&d.id, |d| (d.agents, d.agents_free) = (true, true)).unwrap();
        d = s.device(&d.id).unwrap().clone();
        d.host = "10.0.0.3".into();
        s.put(d.clone()).unwrap();
        let d = s.device(&d.id).unwrap();
        assert!(d.trusted.is_empty() && !d.agents && !d.agents_free);
        std::fs::remove_dir_all(f).unwrap();
    }

    #[test]
    fn damaged_file_is_kept() {
        let f = folder("damaged");
        std::fs::write(f.join("d-vnc.json"), b"{ nope").unwrap();
        let (s, warning) = Store::open(f.clone()).unwrap();
        assert!(s.devices().is_empty() && warning.is_some());
        let kept = std::fs::read_dir(&f).unwrap().filter_map(|e| e.ok()).any(|e| {
            e.file_name().to_string_lossy().contains("damaged") && std::fs::read(e.path()).unwrap() == b"{ nope"
        });
        assert!(kept);
        std::fs::remove_dir_all(f).unwrap();
    }
}
