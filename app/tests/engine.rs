//! Runs the real engine against the pretend Pi, over real encryption.

#[path = "../examples/tools/msys2.rs"]
mod tools;

use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use dvnc::engine::*;

#[derive(Debug, PartialEq)]
enum Event {
    Connected(String, String, bool),
    Closed(CloseReason, String),
    Asked(bool, bool),
    Identity(IdentityKind, usize),
    Resized(i32, i32),
    Frame([u8; 3], [u8; 3]),
    Clipboard(String),
    Bell,
}

struct Probe {
    out: Sender<Event>,
    password: &'static str,
    trust: bool,
}

impl Events for Probe {
    fn connected(&self, name: &str, security: &str, secure: bool) {
        self.out.send(Event::Connected(name.into(), security.into(), secure)).ok();
    }
    fn closed(&self, reason: CloseReason, message: &str) {
        self.out.send(Event::Closed(reason, message.into())).ok();
    }
    fn credentials(&self, need_user: bool, secure: bool) -> Option<Login> {
        self.out.send(Event::Asked(need_user, secure)).ok();
        Some(Login { username: "pi".into(), password: self.password.to_string().into() })
    }
    fn identity(&self, kind: IdentityKind, sha256: &str, _: &str) -> bool {
        self.out.send(Event::Identity(kind, sha256.len())).ok();
        self.trust
    }
    fn resized(&self, w: i32, h: i32) {
        self.out.send(Event::Resized(w, h)).ok();
    }
    fn frame(&self, f: Frame<'_>) {
        let at = |x: usize, y: usize| {
            let i = y * f.stride + x * 4;
            [f.pixels[i], f.pixels[i + 1], f.pixels[i + 2]]
        };
        let (w, h) = (f.width as usize, f.height as usize);
        self.out.send(Event::Frame(at(3, h - 3), at(w - 3, h - 3))).ok();
    }
    fn cursor(&self, _: i32, _: i32, _: (i32, i32), _: &[u8]) {}
    fn clipboard(&self, text: &str) {
        self.out.send(Event::Clipboard(text.into())).ok();
    }
    fn bell(&self) {
        self.out.send(Event::Bell).ok();
    }
}

struct Pi {
    child: Child,
    port: u16,
    lines: Receiver<String>,
}

impl Drop for Pi {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// The pretend Pi's own keys, made the first time.
fn keys() -> PathBuf {
    let folder = root().join(".build/testkeys");
    std::fs::create_dir_all(&folder).unwrap();
    let openssl = |args: &str| {
        let bin = tools::msys2().join("usr/bin/openssl.exe");
        let done = Command::new(bin).args(args.split(' ')).current_dir(&folder).output().unwrap();
        assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
    };
    if !folder.join("rsa.pem").exists() {
        openssl("genrsa -traditional -out rsa.pem 2048");
    }
    if !folder.join("cert.pem").exists() {
        openssl("req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=raspberrypi -keyout key.pem -out cert.pem");
    }
    folder
}

fn pi(types: &str) -> Pi {
    let build = root().join(".build/engine/engine");
    let tools = tools::msys2().join("ucrt64/bin");
    // libloading needs the engine's own DLLs beside it
    load(&root().join(".build/dist")).unwrap();
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let path = format!("{};{}", tools.display(), std::env::var("PATH").unwrap());
    let mut child = Command::new(build.join("dvnc_testserver.exe"))
        .args([&port.to_string(), types])
        .arg(keys())
        .env("PATH", path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, lines) = channel();
    let out = BufReader::new(child.stdout.take().unwrap());
    std::thread::spawn(move || {
        for line in out.lines().map_while(Result::ok) {
            tx.send(line).ok();
        }
    });
    let pi = Pi { child, port, lines };
    pi.wait("listening");
    pi
}

impl Pi {
    fn wait(&self, want: &str) {
        let end = Instant::now() + Duration::from_secs(8);
        let mut seen = vec![];
        while let Ok(line) = self.lines.recv_timeout(end.saturating_duration_since(Instant::now())) {
            if line.contains(want) {
                return;
            }
            seen.push(line);
        }
        panic!("server never said {want:?}, only {seen:?}");
    }
    fn open(&self, allowed: &str, password: &'static str, trust: bool) -> (Session, Receiver<Event>) {
        let (out, events) = channel();
        let socket = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        let picture = Picture { quality: -1, compress: -1, colour: 0 };
        let s = Session::open(socket, "test", allowed, false, picture, Probe { out, password, trust });
        (s.unwrap(), events)
    }
}

fn until(events: &Receiver<Event>, mut want: impl FnMut(&Event) -> bool) -> Event {
    let end = Instant::now() + Duration::from_secs(8);
    let mut seen = vec![];
    while let Ok(e) = events.recv_timeout(end.saturating_duration_since(Instant::now())) {
        if want(&e) {
            return e;
        }
        // One line for a run of identical frames
        if seen.last() != Some(&e) {
            seen.push(e);
        }
    }
    panic!("never happened; saw {seen:?}");
}

const RED: [u8; 3] = [255, 0, 0];
const BLUE: [u8; 3] = [0, 0, 255];

// The engine holds one process-wide security list, so this is one test.
#[test]
fn engine_end_to_end() {
    // Every kind of security a Pi offers
    for (types, secure, asks_user) in [
        ("RA2_256", true, true),
        ("X509Plain", true, true),
        // Encrypted, but anyone could be at the other end, so it is not called secure
        ("TLSVnc", false, false),
        ("VncAuth", false, false),
    ] {
        let pi = pi(types);
        let password = if asks_user { "raspberry" } else { "raspberr" };
        let (session, events) = pi.open(ANY, password, true);
        if types == "RA2_256" || types == "X509Plain" {
            let Event::Identity(_, digits) = until(&events, |e| matches!(e, Event::Identity(..))) else {
                unreachable!()
            };
            assert_eq!(digits, 64, "{types}");
        }
        let asked = until(&events, |e| matches!(e, Event::Asked(..)));
        assert_eq!(asked, Event::Asked(asks_user, secure), "{types}");
        let up = until(&events, |e| matches!(e, Event::Connected(..)));
        assert_eq!(up, Event::Connected("raspberrypi".into(), types.into(), secure));
        // Lossless picture: corner marks arrive in the right place and colour
        until(&events, |e| *e == Event::Frame(RED, BLUE));
        drop(session);
        pi.wait("client left");
    }

    let secure = pi("RA2_256");
    // Wrong password
    let (_s, events) = secure.open(ANY, "nope", true);
    let Event::Closed(reason, message) = until(&events, |e| matches!(e, Event::Closed(..))) else { unreachable!() };
    assert_eq!(reason, CloseReason::Auth, "{message}");
    // Refusing the identity must stop before the password is asked for
    let (_s, events) = secure.open(ANY, "raspberry", false);
    until(&events, |e| {
        assert!(!matches!(e, Event::Asked(..)), "password asked after identity was refused");
        matches!(e, Event::Closed(..))
    });

    // An unencrypted server is refused when encryption is required
    let plain = pi("VncAuth");
    let (_s, events) = plain.open(ENCRYPTED_ONLY, "raspberr", true);
    until(&events, |e| {
        assert!(!matches!(e, Event::Asked(..)), "password asked on an open line");
        matches!(e, Event::Closed(CloseReason::Error, _))
    });

    // Input, clipboard and resizing
    let (s, events) = secure.open(ENCRYPTED_ONLY, "raspberry", true);
    until(&events, |e| *e == Event::Frame(RED, BLUE));
    s.pointer(100, 200, 1);
    secure.wait("pointer 100 200 1");
    s.pointer(100, 200, 0);
    s.type_text("é\n");
    secure.wait("key 0xe9 0x0 1");
    secure.wait("key 0xff0d 0x0 1");
    s.chord(&[0xff1b]);
    until(&events, |e| *e == Event::Bell);
    s.offer_clipboard("héllo → π");
    until(&events, |e| *e == Event::Clipboard("pi:héllo → π".into()));
    assert!(s.stats().can_resize != 0);
    s.resize_remote(1000, 600);
    until(&events, |e| *e == Event::Resized(1000, 600));
    until(&events, |e| *e == Event::Frame(RED, BLUE));
    s.set_picture(Picture { quality: 5, compress: 2, colour: 1 });
    until(&events, |e| matches!(e, Event::Frame(..)));
    drop(secure);
    until(&events, |e| matches!(e, Event::Closed(CloseReason::Remote, _)));
}
