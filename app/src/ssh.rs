//! Everything that goes over SSH: the encrypted tunnel, files, the Pi's
//! health, and power.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use russh::client::{self, Handle};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};
use russh_sftp::client::SftpSession;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

/// Decides whether a server's SHA-256 fingerprint (hex) is acceptable. May block.
pub type Trust = Arc<dyn Fn(&str) -> bool + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("The Pi did not accept that user name and password")]
    SignIn,
    #[error("The Pi's identity was not accepted")]
    Identity,
}

struct Gate {
    trust: Trust,
    refused: Arc<AtomicBool>,
}

impl client::Handler for Gate {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let key = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(c) => russh::keys::PublicKey::from(c.public_key().clone()),
        };
        let hex: String = key.fingerprint(HashAlg::Sha256).as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        let trust = self.trust.clone();
        let ok = tokio::task::spawn_blocking(move || trust(&hex)).await.unwrap_or(false);
        self.refused.store(!ok, Ordering::SeqCst);
        Ok(ok)
    }
}

pub struct Ssh {
    handle: Handle<Gate>,
    password: Option<Zeroizing<String>>,
}

/// Private keys that open without a passphrase.
fn own_keys() -> Vec<Arc<russh::keys::PrivateKey>> {
    let folder = PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_default()).join(".ssh");
    ["id_ed25519", "id_ecdsa", "id_rsa"]
        .iter()
        .filter_map(|n| russh::keys::load_secret_key(folder.join(n), None).ok())
        .map(Arc::new)
        .collect()
}

impl Ssh {
    pub async fn connect(
        host: &str,
        port: u16,
        user: &str,
        password: Option<Zeroizing<String>>,
        trust: Trust,
    ) -> Result<Ssh> {
        let refused = Arc::new(AtomicBool::new(false));
        let mut config = client::Config::default();
        config.keepalive_interval = Some(Duration::from_secs(15));
        let config = Arc::new(config);
        let stream = tokio::time::timeout(Duration::from_secs(8), tokio::net::TcpStream::connect((host, port)))
            .await
            .map_err(|_| anyhow!("No answer from SSH on {host}"))?
            .with_context(|| format!("SSH is not reachable on {host}"))?;
        stream.set_nodelay(true).ok();
        let gate = Gate { trust, refused: refused.clone() };
        let mut handle = match client::connect_stream(config, stream, gate).await {
            Ok(h) => h,
            Err(_) if refused.load(Ordering::SeqCst) => return Err(SshError::Identity.into()),
            Err(e) => return Err(e).context("SSH could not start"),
        };

        let mut signed_in = false;
        // With a password in hand, use it: offering several keys first can
        // use up the server's allowed attempts.
        if let Some(password) = &password {
            signed_in = handle.authenticate_password(user, password.as_str()).await?.success();
            if !signed_in {
                signed_in = keyboard_interactive(&mut handle, user, password).await.unwrap_or(false);
            }
        } else {
            for key in own_keys() {
                let hash = if key.algorithm().is_rsa() {
                    handle.best_supported_rsa_hash().await.ok().flatten().flatten().or(Some(HashAlg::Sha256))
                } else {
                    None
                };
                if handle.authenticate_publickey(user, PrivateKeyWithHashAlg::new(key, hash)).await?.success() {
                    signed_in = true;
                    break;
                }
            }
        }
        if !signed_in {
            handle.disconnect(Disconnect::ByApplication, "", "").await.ok();
            return Err(SshError::SignIn.into());
        }
        Ok(Ssh { handle, password })
    }

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Runs a command, returning its exit code and output.
    pub async fn run(&self, command: &str, input: Option<&[u8]>) -> Result<(u32, String)> {
        let work = async {
            let mut channel = self.handle.channel_open_session().await?;
            channel.exec(true, command).await?;
            if let Some(input) = input {
                channel.data(input).await?;
            }
            channel.eof().await?;
            let (mut out, mut code) = (vec![], None);
            while let Some(message) = channel.wait().await {
                match message {
                    ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } if out.len() < 1 << 20 => {
                        out.extend_from_slice(&data);
                    }
                    ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                    _ => {}
                }
            }
            let code = code.ok_or_else(|| anyhow!("The Pi ended the command early"))?;
            anyhow::Ok((code, String::from_utf8_lossy(&out).trim().to_string()))
        };
        tokio::time::timeout(Duration::from_secs(60), work)
            .await
            .map_err(|_| anyhow!("The Pi took too long to answer"))?
    }

    /// Runs a command for an agent, in a session of its own so that it can be
    /// ended with everything it started. That also happens when the future is
    /// dropped. `root` holds the password in case the Pi asks for one.
    pub async fn exec(
        self: &Arc<Self>,
        command: &str,
        input: Option<&str>,
        root: Option<Option<Zeroizing<String>>>,
        limit: Duration,
    ) -> Result<Output> {
        let tag = crate::agents::new_code();
        let (mut prefix, mut secret, mut file) = (String::new(), None, format!("/tmp/.dvnc-{tag}"));
        let mut command = command.to_string();
        if let Some(password) = root {
            file = format!("/run/dvnc-{tag}");
            prefix = "sudo -n ".into();
            if self.run("sudo -k -n sh -c :", None).await?.0 != 0 {
                let Some(password) = password.or_else(|| self.password.clone()) else {
                    bail!("The Pi wants a password for root, and D-VNC has none saved for it")
                };
                prefix = "sudo -k -S -p '' ".into();
                secret = Some(password);
            }
            // Whatever is left of the input must never reach the command: it could be the password
            command = format!("exec </dev/null\n{command}");
        }
        let script = r#"echo $$ >"$0"; bash -c "$1"; code=$?; rm -f "$0"; exit $code"#;
        let line = format!("{prefix}setsid -w sh -c {} {file} {}", quote(script), quote(&command));
        let mut end = End {
            ssh: self.clone(),
            line: format!("{prefix}sh -c {}", quote(&format!("kill -KILL -- -$(cat {file}); rm -f {file}"))),
            secret: secret.clone(),
            armed: true,
        };

        let mut channel = self.handle.channel_open_session().await?;
        channel.exec(true, line).await?;
        if let Some(secret) = &secret {
            channel.data(Zeroizing::new(format!("{}\n", secret.as_str())).as_bytes()).await?;
        } else if let Some(input) = input {
            channel.data(input.as_bytes()).await?;
        }
        channel.eof().await?;
        let until = tokio::time::Instant::now() + limit;
        let (mut out, mut code, mut timed_out) = (Ends::default(), None, false);
        loop {
            match tokio::time::timeout_at(until, channel.wait()).await {
                Ok(Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. })) => out.push(&data),
                Ok(Some(ChannelMsg::ExitStatus { exit_status })) => code = Some(exit_status),
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => {
                    timed_out = true;
                    break;
                }
            }
        }
        end.armed = timed_out;
        let mut text = out.text();
        if let Some(secret) = secret.filter(|s| !s.is_empty()) {
            text = text.replace(secret.as_str(), "[password]");
        }
        Ok(Output { code, text, timed_out })
    }

    /// Runs a command as root. `command` must be a fixed string, never user input.
    pub async fn sudo(&self, command: &'static str) -> Result<String> {
        let (code, out) = self.run(&format!("sudo -n {command}"), None).await?;
        if code == 0 {
            return Ok(out);
        }
        if let Some(password) = &self.password {
            let line = Zeroizing::new(format!("{}\n", password.as_str()));
            let (code, out) = self.run(&format!("sudo -S -p '' {command}"), Some(line.as_bytes())).await?;
            if code == 0 {
                return Ok(out);
            }
            bail!("The Pi refused: {out}");
        }
        bail!("The Pi needs your password for this. Sign in with a password and try again")
    }

    pub async fn restart(&self) -> Result<()> {
        self.power("systemctl reboot").await
    }
    pub async fn shut_down(&self) -> Result<()> {
        self.power("systemctl poweroff").await
    }
    async fn power(&self, command: &'static str) -> Result<()> {
        match self.sudo(command).await {
            // The Pi often drops the line before it reports success
            Err(_) if self.is_closed() => Ok(()),
            other => other.map(drop),
        }
    }
    /// Turns on Raspberry Pi OS's own VNC server, now and at every start.
    pub async fn enable_vnc(&self) -> Result<()> {
        match self.sudo("raspi-config nonint do_vnc 0").await {
            Err(e) if e.to_string().contains("not found") => {
                bail!(
                    "This Pi doesn't have Raspberry Pi OS's settings tool, so its VNC server has to be set up by hand"
                )
            }
            other => other.map(drop),
        }
    }

    pub async fn health(&self) -> Result<Health> {
        let (_, text) = self.run(HEALTH, None).await?;
        Ok(Health::read(&text))
    }

    /// A connected socket whose other end comes out at `port` on the Pi itself.
    pub async fn tunnel(self: &Arc<Self>, port: u16) -> Result<std::net::TcpStream> {
        let channel = self
            .handle
            .channel_open_direct_tcpip("127.0.0.1", port as u32, "127.0.0.1", 0)
            .await
            .context("SSH works, but nothing answers VNC on the Pi")?;
        // The engine needs a real socket, so make a private pair
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let near = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let own: SocketAddr = near.local_addr()?;
        let mut far = loop {
            let (stream, from) = listener.accept().await?;
            if from == own {
                break stream;
            }
        };
        drop(listener);
        far.set_nodelay(true).ok();
        let keep = self.clone();
        tokio::spawn(async move {
            let mut channel = channel.into_stream();
            tokio::io::copy_bidirectional_with_sizes(&mut far, &mut channel, 1 << 18, 1 << 18).await.ok();
            drop(keep);
        });
        let near = near.into_std()?;
        near.set_nonblocking(false)?;
        Ok(near)
    }

    pub async fn files(&self) -> Result<Files> {
        let channel = self.handle.channel_open_session().await?;
        channel.request_subsystem(true, "sftp").await?;
        let sftp = SftpSession::new(channel.into_stream()).await.context("The Pi does not offer file transfer")?;
        sftp.set_timeout(30);
        Ok(Files { sftp })
    }
}

/// How a command for an agent ended.
#[derive(Debug)]
pub struct Output {
    pub code: Option<u32>,
    pub text: String,
    pub timed_out: bool,
}

/// Ends a command that is still going when this is dropped.
struct End {
    ssh: Arc<Ssh>,
    line: String,
    secret: Option<Zeroizing<String>>,
    armed: bool,
}

/// Commands being ended right now, so that closing the app can wait for them.
pub static ENDING: AtomicUsize = AtomicUsize::new(0);

impl Drop for End {
    fn drop(&mut self) {
        let Ok(tasks) = tokio::runtime::Handle::try_current() else { return };
        if !self.armed {
            return;
        }
        let (ssh, line, secret) = (self.ssh.clone(), std::mem::take(&mut self.line), self.secret.take());
        ENDING.fetch_add(1, Ordering::SeqCst);
        tasks.spawn(async move {
            let secret = secret.map(|s| Zeroizing::new(format!("{}\n", s.as_str())));
            ssh.run(&line, secret.as_ref().map(|s| s.as_bytes())).await.ok();
            ENDING.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// The beginning and the end of a long output.
#[derive(Default)]
struct Ends {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    lost: usize,
}

impl Ends {
    const HEAD: usize = 16_000;
    const TAIL: usize = 32_000;
    fn push(&mut self, data: &[u8]) {
        let (head, tail) = data.split_at(data.len().min(Self::HEAD - self.head.len()));
        self.head.extend_from_slice(head);
        self.tail.extend(tail);
        let extra = self.tail.len().saturating_sub(Self::TAIL);
        self.tail.drain(..extra);
        self.lost += extra;
    }
    fn text(mut self) -> String {
        if self.lost > 0 {
            self.head.extend_from_slice(format!("\n[… {} bytes left out …]\n", self.lost).as_bytes());
        }
        self.head.extend(self.tail);
        String::from_utf8_lossy(&self.head).trim_end().to_string()
    }
}

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

async fn keyboard_interactive(h: &mut Handle<Gate>, user: &str, password: &str) -> Result<bool> {
    use russh::client::KeyboardInteractiveAuthResponse as R;
    let mut reply = h.authenticate_keyboard_interactive_start(user, None).await?;
    for _ in 0..4 {
        match reply {
            R::Success => return Ok(true),
            R::Failure { .. } => return Ok(false),
            R::InfoRequest { prompts, .. } => {
                let answers = prompts.iter().map(|_| password.to_string()).collect();
                reply = h.authenticate_keyboard_interactive_respond(answers).await?;
            }
        }
    }
    Ok(false)
}

// ---------------------------------------------------------------- health

const HEALTH: &str = r#"export LC_ALL=C
echo "model=$(tr -d '\0' </proc/device-tree/model 2>/dev/null)"
echo "os=$(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")"
echo "temp=$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null)"
echo "cpu=$(head -n1 /proc/stat)"
echo "mem=$(awk '/^MemTotal|^MemAvailable/{printf "%s ",$2}' /proc/meminfo)"
echo "disk=$(df -kP / | awk 'NR==2{print $2,$3}')"
echo "up=$(cut -d' ' -f1 /proc/uptime)"
echo "throttled=$(vcgencmd get_throttled 2>/dev/null | cut -d= -f2)"
PATH=$PATH:/usr/sbin:/sbin
# The way to this computer, or to the internet when that runs through a VPN
net=$(ip -o route get "${SSH_CONNECTION%% *}" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p')
[ -e "/sys/class/net/$net/device" ] || net=$(ip -o route show default 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
if [ -n "$net" ]; then
n=/sys/class/net/$net
echo "moved=$(cat $n/statistics/rx_bytes $n/statistics/tx_bytes 2>/dev/null | tr '\n' ' ')"
echo "moved_at=$(cut -d' ' -f1 /proc/uptime)"
if [ -e $n/wireless ] || [ -e $n/phy80211 ]; then
echo "wifi=yes"
iw dev "$net" link 2>/dev/null | sed -n 's/^[[:space:]]*signal: *\([-0-9]*\).*/signal=\1/p; s/^[[:space:]]*tx bitrate: *\([0-9.]*\).*/rate=\1/p; s/^[[:space:]]*freq: *\([0-9]*\).*/freq=\1/p'
echo "level=$(awk -v d="$net:" '$1==d{print int($4)}' /proc/net/wireless 2>/dev/null)"
else
echo "rate=$(cat $n/speed 2>/dev/null)"
fi
fi
"#;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Health {
    pub model: String,
    pub os: String,
    pub celsius: Option<f32>,
    /// Running totals since start: (busy, all). Two readings make a percentage.
    pub cpu: Option<(u64, u64)>,
    pub memory_kb: Option<(u64, u64)>,
    pub disk_kb: Option<(u64, u64)>,
    pub uptime: Option<u64>,
    pub warning: Option<&'static str>,
    pub network: Option<Network>,
}

/// How the Pi is connected on the way to this computer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Network {
    /// WiFi, or else a cable.
    pub wifi: bool,
    pub signal_dbm: Option<i32>,
    /// 2.4, 5 or 6 GHz.
    pub band: Option<&'static str>,
    /// What the link could carry right now, in megabits a second. This is
    /// between the Pi and the router, not a measured transfer.
    pub link_mbps: Option<f32>,
    /// Bytes received and sent since start, and the Pi's clock at that moment.
    moved: Option<(u64, u64, f64)>,
}

impl Network {
    /// Megabits a second received and sent since an earlier reading.
    pub fn use_since(&self, earlier: &Network) -> Option<(f32, f32)> {
        let ((r1, s1, t1), (r0, s0, t0)) = (self.moved?, earlier.moved?);
        // Counters start over when the network does
        let (received, sent) = (r1.checked_sub(r0)?, s1.checked_sub(s0)?);
        let per_second = |bytes: u64| (bytes as f64 * 8.0 / 1e6 / (t1 - t0)) as f32;
        (t1 - t0 > 0.2).then(|| (per_second(received), per_second(sent)))
    }
}

impl Health {
    fn read(text: &str) -> Health {
        let map: HashMap<&str, &str> = text.lines().filter_map(|l| l.split_once('=')).collect();
        let get = |k: &str| map.get(k).copied().unwrap_or("").trim();
        let numbers = |k: &str| get(k).split_whitespace().filter_map(|n| n.parse::<u64>().ok()).collect::<Vec<_>>();
        let cpu = numbers("cpu");
        let pair = |v: Vec<u64>| (v.len() == 2 && v[0] > 0).then(|| (v[0], v[1]));
        let flags = u32::from_str_radix(get("throttled").trim_start_matches("0x"), 16).unwrap_or(0);
        Health {
            model: get("model").into(),
            os: get("os").into(),
            celsius: get("temp").parse::<f32>().ok().map(|t| t / 1000.0),
            cpu: (cpu.len() >= 5).then(|| {
                // user nice system idle iowait irq softirq steal
                let all: u64 = cpu.iter().take(8).sum();
                (all - cpu[3] - cpu[4], all)
            }),
            memory_kb: pair(numbers("mem")).map(|(total, free)| (total.saturating_sub(free), total)),
            disk_kb: pair(numbers("disk")).map(|(total, used)| (used, total)),
            uptime: get("up").parse::<f64>().ok().map(|s| s as u64),
            warning: if flags & 1 != 0 {
                Some("Low voltage. Use a stronger power supply")
            } else if flags & 4 != 0 {
                Some("Running slower to cool down")
            } else if flags & 2 != 0 {
                Some("Processor speed is capped")
            } else if flags & (1 << 16) != 0 {
                Some("Low voltage has happened since the last start")
            } else {
                None
            },
            network: Self::network(&get),
        }
    }

    fn network<'a>(get: &impl Fn(&str) -> &'a str) -> Option<Network> {
        let moved: Vec<u64> = get("moved").split_whitespace().filter_map(|n| n.parse().ok()).collect();
        let wifi = get("wifi") == "yes";
        let network = Network {
            wifi,
            signal_dbm: [get("signal"), get("level")].iter().find_map(|s| s.parse().ok()).filter(|s| wifi && *s < 0),
            band: get("freq").parse::<u32>().ok().and_then(|mhz| match mhz {
                2000..3000 => Some("2.4 GHz"),
                4900..5925 => Some("5 GHz"),
                5925..7200 => Some("6 GHz"),
                _ => None,
            }),
            // A port with nothing plugged in says -1
            link_mbps: get("rate").parse().ok().filter(|r| *r > 0.0),
            moved: match (<[u64; 2]>::try_from(moved), get("moved_at").parse()) {
                (Ok([received, sent]), Ok(at)) => Some((received, sent, at)),
                _ => None,
            },
        };
        (network != Network::default()).then_some(network)
    }

    /// Processor use in percent since an earlier reading.
    pub fn cpu_since(&self, earlier: &Health) -> Option<f32> {
        let ((b1, a1), (b0, a0)) = (self.cpu?, earlier.cpu?);
        (a1 > a0).then(|| b1.saturating_sub(b0) as f32 * 100.0 / (a1 - a0) as f32)
    }
}

// ----------------------------------------------------------------- files

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub name: String,
    pub folder: bool,
    pub size: u64,
    /// Seconds since 1970, 0 when unknown.
    pub modified: i64,
}

pub struct Files {
    sftp: SftpSession,
}

/// Called with bytes done and total. Returning false cancels.
pub type Progress<'a> = dyn Fn(u64, u64) -> bool + Send + Sync + 'a;

fn show(path: &russh_sftp::protocol::SftpString) -> String {
    String::from_utf8_lossy(path.as_bytes()).into_owned()
}

pub fn join(folder: &str, name: &str) -> String {
    if folder.ends_with('/') { format!("{folder}{name}") } else { format!("{folder}/{name}") }
}

pub fn parent(path: &str) -> String {
    match path.trim_end_matches('/').rsplit_once('/') {
        Some(("", _)) | None => "/".into(),
        Some((up, _)) => up.into(),
    }
}

/// Makes a name from the Pi safe to create on Windows.
pub fn safe_name(name: &str) -> String {
    let mut out: String =
        name.chars().map(|c| if c.is_control() || r#"\/:*?"<>|"#.contains(c) { '_' } else { c }).collect();
    out.truncate(out.trim_end_matches(['.', ' ']).len());
    let stem = out.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit());
    if out.is_empty() || reserved { format!("_{out}") } else { out }
}

/// "photo.jpg" -> "photo (2).jpg"
fn numbered(name: &str, n: u32) -> String {
    if n < 2 {
        return name.into();
    }
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({n}).{ext}"),
        _ => format!("{name} ({n})"),
    }
}

pub fn free_local(folder: &Path, name: &str) -> PathBuf {
    (1..).map(|n| folder.join(numbered(name, n))).find(|p| !p.exists()).unwrap()
}

pub const CANCELLED: &str = "Cancelled";

impl Files {
    pub async fn home(&self) -> Result<String> {
        Ok(show(&self.sftp.canonicalize(".").await?))
    }

    /// Folders first, then by name.
    pub async fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let mut out = vec![];
        for e in self.sftp.read_dir(path).await.with_context(|| format!("Could not open {path}"))? {
            let name = show(&e.file_name());
            let mut meta = e.metadata();
            if meta.is_symlink()
                && let Ok(real) = self.sftp.metadata(join(path, &name)).await
            {
                meta = real;
            }
            out.push(Entry {
                folder: meta.is_dir(),
                size: meta.size.unwrap_or(0),
                modified: meta.mtime.unwrap_or(0) as i64,
                name,
            });
        }
        out.sort_by_key(|e| (!e.folder, e.name.to_lowercase()));
        Ok(out)
    }

    pub async fn create_folder(&self, path: &str) -> Result<()> {
        self.sftp.create_dir(path).await.context("Could not create the folder")
    }
    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        if self.sftp.try_exists(to).await? {
            bail!("Something with that name is already there");
        }
        self.sftp.rename(from, to).await.context("Could not rename it")
    }
    /// Deletes a file, a link, or a folder with everything in it.
    pub async fn delete(&self, path: &str) -> Result<()> {
        let meta = self.sftp.symlink_metadata(path).await?;
        if !meta.is_dir() {
            return self.sftp.remove_file(path).await.context("Could not delete the file");
        }
        for e in self.sftp.read_dir(path).await? {
            Box::pin(self.delete(&join(path, &show(&e.file_name())))).await?;
        }
        self.sftp.remove_dir(path).await.context("Could not delete the folder")
    }

    async fn free_remote(&self, folder: &str, name: &str) -> Result<String> {
        let mut n = 1;
        loop {
            let path = join(folder, &numbered(name, n));
            if !self.sftp.try_exists(path.as_str()).await? {
                return Ok(path);
            }
            n += 1;
        }
    }

    /// Sends files and folders. Nothing on the Pi is ever overwritten.
    /// Returns where the first item ended up.
    pub async fn upload(&self, sources: &[PathBuf], folder: &str, progress: &Progress<'_>) -> Result<String> {
        let mut plan = vec![];
        let mut first = None;
        for source in sources {
            let name = source.file_name().context("That cannot be copied")?.to_string_lossy().into_owned();
            let target = self.free_remote(folder, &name).await?;
            first.get_or_insert(target.clone());
            collect_local(source, &target, &mut plan)?;
        }
        let total: u64 = plan.iter().map(|p| p.size).sum();
        let mut done = 0;
        for item in plan {
            if item.folder {
                self.sftp.create_dir(item.remote.as_str()).await.context("Could not create a folder on the Pi")?;
                continue;
            }
            let part = format!("{}.part", item.remote);
            let copied = async {
                let mut from = tokio::fs::File::open(&item.local)
                    .await
                    .with_context(|| format!("Could not read {}", item.local.display()))?;
                let mut to =
                    self.sftp.create(part.as_str()).await.context("Could not write to that folder on the Pi")?;
                pump(&mut from, &mut to, &mut done, total, progress).await?;
                to.shutdown().await?;
                self.sftp.rename(part.as_str(), item.remote.as_str()).await.context("Could not finish the file")
            };
            if let Err(e) = copied.await {
                self.sftp.remove_file(part.as_str()).await.ok();
                return Err(e);
            }
        }
        Ok(first.unwrap_or_default())
    }

    /// Fetches files and folders. Nothing on this computer is overwritten.
    pub async fn download(&self, sources: &[String], folder: &Path, progress: &Progress<'_>) -> Result<PathBuf> {
        let mut plan = vec![];
        let mut first = None;
        for source in sources {
            let name = safe_name(source.trim_end_matches('/').rsplit('/').next().unwrap_or("file"));
            let target = free_local(folder, &name);
            first.get_or_insert(target.clone());
            self.collect_remote(source, &target, &mut plan).await?;
        }
        let total: u64 = plan.iter().map(|p| p.size).sum();
        let mut done = 0;
        for item in plan {
            if item.folder {
                tokio::fs::create_dir_all(&item.local).await?;
                continue;
            }
            let mut part = item.local.clone().into_os_string();
            part.push(".part");
            let part = PathBuf::from(part);
            let copied = async {
                let mut from = self
                    .sftp
                    .open(item.remote.as_str())
                    .await
                    .with_context(|| format!("Could not read {}", item.remote))?;
                let mut to = tokio::fs::File::create(&part).await.context("Could not write to that folder")?;
                pump(&mut from, &mut to, &mut done, total, progress).await?;
                to.sync_all().await?;
                drop(to);
                tokio::fs::rename(&part, &item.local).await.context("Could not finish the file")
            };
            if let Err(e) = copied.await {
                tokio::fs::remove_file(&part).await.ok();
                return Err(e);
            }
        }
        Ok(first.unwrap_or_default())
    }

    async fn collect_remote(&self, remote: &str, local: &Path, plan: &mut Vec<Item>) -> Result<()> {
        let meta = self.sftp.metadata(remote).await.with_context(|| format!("Could not read {remote}"))?;
        plan.push(Item {
            local: local.into(),
            remote: remote.into(),
            folder: meta.is_dir(),
            size: if meta.is_dir() { 0 } else { meta.size.unwrap_or(0) },
        });
        if meta.is_dir() {
            let mut used = std::collections::HashSet::new();
            for e in self.sftp.read_dir(remote).await? {
                // Following links inside a folder could loop forever
                if e.file_type().is_symlink() || e.file_type().is_other() {
                    continue;
                }
                let name = show(&e.file_name());
                let safe =
                    (1..).map(|n| numbered(&safe_name(&name), n)).find(|n| used.insert(n.to_lowercase())).unwrap();
                Box::pin(self.collect_remote(&join(remote, &name), &local.join(safe), plan)).await?;
            }
        }
        Ok(())
    }
}

struct Item {
    local: PathBuf,
    remote: String,
    folder: bool,
    size: u64,
}

fn collect_local(local: &Path, remote: &str, plan: &mut Vec<Item>) -> Result<()> {
    let meta = std::fs::symlink_metadata(local).with_context(|| format!("Could not read {}", local.display()))?;
    let meta = if meta.is_symlink() { std::fs::metadata(local)? } else { meta };
    plan.push(Item {
        local: local.into(),
        remote: remote.into(),
        folder: meta.is_dir(),
        size: if meta.is_dir() { 0 } else { meta.len() },
    });
    if meta.is_dir() {
        for e in std::fs::read_dir(local)? {
            let e = e?;
            if e.file_type()?.is_symlink() {
                continue;
            }
            collect_local(&e.path(), &join(remote, &e.file_name().to_string_lossy()), plan)?;
        }
    }
    Ok(())
}

async fn pump<R, W>(from: &mut R, to: &mut W, done: &mut u64, total: u64, progress: &Progress<'_>) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buffer = vec![0; 1 << 18];
    loop {
        if !progress(*done, total) {
            bail!(CANCELLED);
        }
        let n = from.read(&mut buffer).await?;
        if n == 0 {
            to.flush().await?;
            return Ok(());
        }
        to.write_all(&buffer[..n]).await?;
        *done += n as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_health() {
        let text = "model=Raspberry Pi 5 Model B\nos=Debian GNU/Linux 13 (trixie)\ntemp=48312\n\
            cpu=cpu  100 0 50 800 50 0 0 0 0 0\nmem=8000000 6000000 \ndisk=1000 250\nup=3725.55\nthrottled=0x50000";
        let a = Health::read(text);
        assert_eq!(a.model, "Raspberry Pi 5 Model B");
        assert_eq!(a.celsius, Some(48.312));
        assert_eq!(a.cpu, Some((150, 1000)));
        assert_eq!(a.memory_kb, Some((2000000, 8000000)));
        assert_eq!(a.disk_kb, Some((250, 1000)));
        assert_eq!(a.uptime, Some(3725));
        assert!(a.warning.unwrap().contains("since the last start"));
        let b = Health { cpu: Some((200, 1100)), ..a.clone() };
        assert_eq!(b.cpu_since(&a), Some(50.0));
        assert_eq!(a.network, None);
        // Not a Pi, or nothing readable
        let none = Health::read("temp=\ncpu=\nmem=\nthrottled=");
        assert_eq!(none, Health::default());
    }

    #[test]
    fn reads_network() {
        let read = |text: &str| Health::read(text).network.unwrap();
        // As a Pi 4 on 5 GHz reports it
        let a =
            read("moved=7362027 322131773 \nmoved_at=100.50\nwifi=yes\nfreq=5220\nsignal=-45\nrate=433.3\nlevel=-46");
        assert_eq!((a.wifi, a.signal_dbm, a.band, a.link_mbps), (true, Some(-45), Some("5 GHz"), Some(433.3)));
        let b = read("moved=7612027 324631773 \nmoved_at=102.50\nwifi=yes");
        assert_eq!(b.use_since(&a), Some((1.0, 10.0)));
        assert_eq!(a.use_since(&b), None, "the Pi restarted");
        // Without iw the signal still comes from the kernel
        let c = read("moved=1 1\nmoved_at=1\nwifi=yes\nlevel=-71");
        assert_eq!((c.signal_dbm, c.link_mbps), (Some(-71), None));
        let cable = read("moved=1 1\nmoved_at=1\nrate=1000");
        assert_eq!((cable.wifi, cable.signal_dbm, cable.link_mbps), (false, None, Some(1000.0)));
        assert_eq!(read("moved=1 1\nmoved_at=1\nrate=-1").link_mbps, None);
    }

    #[test]
    fn names() {
        for (given, safe) in [
            ("photo.jpg", "photo.jpg"),
            ("a:b?.txt", "a_b_.txt"),
            (r"..\..\evil", ".._.._evil"),
            ("..", "_"),
            ("con.txt", "_con.txt"),
            ("LPT1", "_LPT1"),
            ("trail. ", "trail"),
            ("ünï", "ünï"),
        ] {
            assert_eq!(safe_name(given), safe);
        }
        assert_eq!(numbered("a.tar", 2), "a (2).tar");
        assert_eq!(numbered(".bashrc", 2), ".bashrc (2)");
        assert_eq!(parent("/home/pi/"), "/home");
        assert_eq!(parent("/home"), "/");
        assert_eq!(join("/", "x"), "/x");
    }
}
