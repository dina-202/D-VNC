//! A pretend Pi's SSH side, for tests and for trying the app: sign-in,
//! health, sudo, port forwarding, and files through OpenSSH's sftp-server.
//! Run: cargo run --example fakepi -- PORT FOLDER    (pi / raspberry)

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelId};

#[path = "tools/msys2.rs"]
mod tools;

pub const SFTP_SERVER: &str = r"C:\Program Files\Git\usr\lib\ssh\sftp-server.exe";

#[derive(Clone)]
pub struct FakePi {
    pub folder: PathBuf,
    /// Every command that ran as root.
    pub root: Arc<Mutex<Vec<String>>>,
}

struct Client {
    pi: FakePi,
    channels: HashMap<ChannelId, Channel<Msg>>,
    /// Commands waiting for a sudo password.
    waiting: HashMap<ChannelId, String>,
    /// Input for running commands.
    input: HashMap<ChannelId, tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
}

impl russh::server::Handler for Client {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if user == "pi" && password == "raspberry" { Auth::Accept } else { Auth::reject() })
    }

    async fn channel_open_session(
        &mut self,
        c: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(c.id(), c);
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        // Dropping the handle refuses the channel
        if let Ok(mut to) = tokio::net::TcpStream::connect((host, port as u16)).await {
            reply.accept().await;
            tokio::spawn(async move {
                tokio::io::copy_bidirectional(&mut channel.into_stream(), &mut to).await.ok();
            });
        }
        Ok(())
    }

    async fn exec_request(&mut self, id: ChannelId, data: &[u8], s: &mut Session) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        s.channel_success(id)?;
        let (code, text) = if command.contains("/proc/device-tree/model") {
            use std::time::{SystemTime, UNIX_EPOCH};
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs_f64();
            let t = now as u64;
            (
                0,
                format!(
                    "model=Raspberry Pi 5 Model B Rev 1.0\nos=Debian GNU/Linux 13 (trixie)\ntemp={}\n\
                 cpu=cpu  {} 0 0 {} 0 0 0 0\nmem=8245312 5832104 \ndisk=121456789 34567890\nup=187234.5\nthrottled=0x0\n\
                 moved={} {} \nmoved_at={:.2}\nwifi=yes\nfreq=5220\nsignal=-58\nrate=433.3\nlevel=-59\n",
                    51_000 + (t % 7) * 400,
                    t * 23,
                    t * 77,
                    (now * 25e3) as u64,
                    (now * 1.6e6) as u64,
                    now
                ),
            )
        } else if let Some(c) = command.strip_prefix("sudo -S -p '' ") {
            self.waiting.insert(id, c.to_string());
            return Ok(());
        } else if command.starts_with("sudo -n ") {
            (1, "sudo: a password is required".to_string())
        } else if command.starts_with("sudo -k -n ") {
            (1, "sudo: a password is required".to_string())
        } else if let Some(c) = command.strip_prefix("sudo -k -S -p '' ") {
            self.waiting.insert(id, format!("shell {c}"));
            return Ok(());
        } else {
            self.shell(id, &command, s);
            return Ok(());
        };
        finish(s, id, code, text)
    }

    async fn data(&mut self, id: ChannelId, data: &[u8], s: &mut Session) -> Result<(), Self::Error> {
        if let Some(command) = self.waiting.remove(&id) {
            if data == b"raspberry\n" {
                println!("root: {command}");
                if let Some(command) = command.strip_prefix("shell ") {
                    self.pi.root.lock().unwrap().push(command.to_string());
                    self.shell(id, &command.replace("/run/", "/tmp/"), s);
                    return Ok(());
                }
                self.pi.root.lock().unwrap().push(command);
                return finish(s, id, 0, String::new());
            }
            return finish(s, id, 1, "Sorry, try again.".into());
        }
        if let Some(to) = self.input.get(&id) {
            to.send(data.to_vec()).ok();
        }
        Ok(())
    }

    async fn channel_eof(&mut self, id: ChannelId, _: &mut Session) -> Result<(), Self::Error> {
        self.input.remove(&id);
        Ok(())
    }

    async fn subsystem_request(&mut self, id: ChannelId, name: &str, s: &mut Session) -> Result<(), Self::Error> {
        let child = tokio::process::Command::new(SFTP_SERVER)
            .arg("-d")
            .arg(&self.pi.folder)
            .current_dir(&self.pi.folder)
            .env("PATH", r"C:\Program Files\Git\usr\bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn();
        let (Some(channel), Ok(mut child), "sftp") = (self.channels.remove(&id), child, name) else {
            s.channel_failure(id)?;
            return Ok(());
        };
        s.channel_success(id)?;
        tokio::spawn(async move {
            let mut pipe = tokio::io::join(child.stdout.take().unwrap(), child.stdin.take().unwrap());
            let r = tokio::io::copy_bidirectional(&mut channel.into_stream(), &mut pipe).await;
            println!("sftp ended {r:?} {:?}", child.try_wait());
        });
        Ok(())
    }
}

impl Client {
    fn shell(&mut self, id: ChannelId, command: &str, s: &mut Session) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (to, mut input) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        self.input.insert(id, to);
        // A real shell, so that commands for agents do what they would on a Pi
        let bin = tools::msys2().join(r"usr\bin");
        let mut child = tokio::process::Command::new(bin.join("sh.exe"))
            .args(["-c", &format!("exec 2>&1; {command}")])
            .current_dir(&self.pi.folder)
            .env("PATH", &bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (mut stdin, mut out, handle) = (child.stdin.take().unwrap(), child.stdout.take().unwrap(), s.handle());
        tokio::spawn(async move {
            while let Some(data) = input.recv().await {
                stdin.write_all(&data).await.ok();
            }
        });
        tokio::spawn(async move {
            let mut buffer = vec![0; 1 << 15];
            while let Ok(n @ 1..) = out.read(&mut buffer).await {
                handle.data(id, buffer[..n].to_vec()).await.ok();
            }
            let code = child.wait().await.ok().and_then(|c| c.code()).unwrap_or(137) as u32;
            handle.exit_status_request(id, code).await.ok();
            handle.eof(id).await.ok();
            handle.close(id).await.ok();
        });
    }
}

fn finish(s: &mut Session, id: ChannelId, code: u32, text: String) -> anyhow::Result<()> {
    s.data(id, text.into_bytes())?;
    s.exit_status_request(id, code)?;
    s.eof(id)?;
    s.close(id)?;
    Ok(())
}

pub async fn serve(listener: tokio::net::TcpListener, pi: FakePi) {
    let mut config = russh::server::Config::default();
    config.keys = vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()];
    config.auth_rejection_time = std::time::Duration::from_millis(100);
    let config = Arc::new(config);
    while let Ok((stream, _)) = listener.accept().await {
        let client =
            Client { pi: pi.clone(), channels: HashMap::new(), waiting: HashMap::new(), input: HashMap::new() };
        let config = config.clone();
        tokio::spawn(async move {
            if let Ok(running) = russh::server::run_stream(config, stream, client).await {
                running.await.ok();
            }
        });
    }
}

#[tokio::main]
#[allow(dead_code)]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", args[1].parse().unwrap())).await.unwrap();
    serve(listener, FakePi { folder: PathBuf::from(&args[2]), root: Default::default() }).await;
}
