//! Files, health, power and the tunnel against a real SSH handshake.

#[path = "../examples/fakepi.rs"]
mod fakepi;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use dvnc::ssh::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn scratch(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("dvnc-{name}-{}", std::process::id()));
    std::fs::remove_dir_all(&p).ok();
    std::fs::create_dir_all(&p).unwrap();
    p
}

async fn pi(name: &str) -> (u16, fakepi::FakePi) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let pi = fakepi::FakePi { folder: scratch(name), root: Default::default() };
    tokio::spawn(fakepi::serve(listener, pi.clone()));
    (port, pi)
}

async fn open(port: u16, password: &str, trust: bool) -> anyhow::Result<Ssh> {
    Ssh::connect("127.0.0.1", port, "pi", Some(password.to_string().into()), Arc::new(move |_| trust)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn signing_in() {
    let (port, _pi) = pi("auth").await;
    let wrong = open(port, "nope", true).await.err().unwrap();
    assert!(matches!(wrong.downcast_ref(), Some(SshError::SignIn)), "{wrong:#}");
    let stranger = open(port, "raspberry", false).await.err().unwrap();
    assert!(matches!(stranger.downcast_ref(), Some(SshError::Identity)), "{stranger:#}");
    // The same server shows the same fingerprint each time
    let seen = Arc::new(Mutex::new(vec![]));
    for _ in 0..2 {
        let s = seen.clone();
        let trust: Trust = Arc::new(move |f: &str| {
            s.lock().unwrap().push(f.to_string());
            true
        });
        Ssh::connect("127.0.0.1", port, "pi", Some("raspberry".to_string().into()), trust).await.unwrap();
    }
    let seen = seen.lock().unwrap();
    assert!(seen.len() == 2 && seen[0] == seen[1] && seen[0].len() == 64);
}

#[tokio::test(flavor = "multi_thread")]
async fn health_and_power() {
    let (port, pi) = pi("health").await;
    let ssh = open(port, "raspberry", true).await.unwrap();
    let h = ssh.health().await.unwrap();
    assert!(h.model.starts_with("Raspberry Pi 5") && h.celsius.unwrap() > 50.0 && h.warning.is_none());
    let network = h.network.unwrap();
    assert!(network.wifi && network.signal_dbm == Some(-58) && network.link_mbps == Some(433.3));
    ssh.restart().await.unwrap();
    ssh.enable_vnc().await.unwrap();
    assert_eq!(*pi.root.lock().unwrap(), ["systemctl reboot", "raspi-config nonint do_vnc 0"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn tunnel_carries_data() {
    let (port, _pi) = pi("tunnel").await;
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let (mut r, mut w) = s.split();
        tokio::io::copy(&mut r, &mut w).await.ok();
    });
    let ssh = Arc::new(open(port, "raspberry", true).await.unwrap());
    let socket = ssh.tunnel(echo_port).await.unwrap();
    drop(ssh); // the tunnel keeps the connection alive by itself
    socket.set_nonblocking(true).unwrap();
    let mut socket = tokio::net::TcpStream::from_std(socket).unwrap();
    let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
    let (mut r, mut w) = socket.split();
    let mut back = vec![0; data.len()];
    let (a, b) = tokio::join!(w.write_all(&data), r.read_exact(&mut back));
    a.unwrap();
    b.unwrap();
    assert!(back == data);
}

#[tokio::test(flavor = "multi_thread")]
async fn files() {
    let (port, _pi) = pi("files").await;
    let here = scratch("local");
    let ssh = open(port, "raspberry", true).await.unwrap();
    let files = ssh.files().await.unwrap();
    let home = files.home().await.unwrap();
    let yes = |_: u64, _: u64| true;

    // A folder with a big file, an empty one, and a name with an accent
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i / 3) as u8).collect();
    std::fs::create_dir_all(here.join("trip/inner")).unwrap();
    std::fs::write(here.join("trip/big.bin"), &big).unwrap();
    std::fs::write(here.join("trip/inner/é.txt"), b"hi").unwrap();
    std::fs::write(here.join("trip/empty"), b"").unwrap();
    let last = AtomicU64::new(0);
    let at = files
        .upload(&[here.join("trip")], &home, &|d, t| {
            assert!(d <= t);
            last.store(d, Ordering::Relaxed);
            true
        })
        .await
        .unwrap();
    assert_eq!(last.load(Ordering::Relaxed), 3_000_002);
    let names: Vec<_> = files.list(&at).await.unwrap().into_iter().map(|e| (e.name, e.folder, e.size)).collect();
    assert_eq!(
        names,
        [("inner".into(), true, names[0].2), ("big.bin".into(), false, 3_000_000), ("empty".into(), false, 0)]
    );

    // Sending it again keeps both
    let again = files.upload(&[here.join("trip")], &home, &yes).await.unwrap();
    assert!(again.ends_with("trip (2)"), "{again}");

    // And back, unchanged, without replacing what is there
    let back = files.download(&[at.clone()], &here, &yes).await.unwrap();
    assert_eq!(back, here.join("trip (2)"));
    assert!(std::fs::read(back.join("big.bin")).unwrap() == big);
    assert_eq!(std::fs::read(back.join("inner/é.txt")).unwrap(), b"hi");
    assert_eq!(std::fs::read(back.join("empty")).unwrap(), b"");

    // Cancelling leaves nothing half-written
    let stop = files.download(&[join(&at, "big.bin")], &here, &|d, _| d == 0).await.unwrap_err();
    assert_eq!(stop.to_string(), CANCELLED);
    assert!(!here.join("big.bin").exists() && !here.join("big.bin.part").exists());

    // Rename refuses to replace, delete takes the whole folder
    files.create_folder(&join(&home, "new")).await.unwrap();
    assert!(files.rename(&join(&home, "new"), &at).await.is_err());
    files.rename(&join(&home, "new"), &join(&home, "newer")).await.unwrap();
    files.delete(&at).await.unwrap();
    let left: Vec<_> = files.list(&home).await.unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(left, ["newer", "trip (2)"]);
    std::fs::remove_dir_all(here).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn commands_for_agents() {
    use std::time::{Duration, Instant};
    let (port, pi) = pi("exec").await;
    let ssh = Arc::new(open(port, "raspberry", true).await.unwrap());
    let long = Duration::from_secs(20);
    let r = ssh.exec("echo \"it's $((6*7))\"; echo oops >&2; exit 3", None, None, long).await.unwrap();
    assert_eq!((r.code, r.text.as_str(), r.timed_out), (Some(3), "it's 42\noops", false));
    let r = ssh.exec("cat > note; wc -c < note", Some("héllo\n"), None, long).await.unwrap();
    assert_eq!((r.code, r.text.trim()), (Some(0), "7"));
    let r = ssh.exec("seq 1 40000", None, None, long).await.unwrap();
    assert!(r.text.starts_with("1\n2\n") && r.text.ends_with("\n40000") && r.text.contains("bytes left out"));

    // Root: the password opens the door and never reaches the command or the answer
    let r = ssh.exec("cat; echo raspberry; echo done", None, Some(None), long).await.unwrap();
    assert_eq!((r.code, r.text.as_str()), (Some(0), "[password]\ndone"));
    assert!(pi.root.lock().unwrap().iter().all(|c| !c.contains("raspberry\n\n")));

    // Running out of time, and being dropped halfway, both end the command and its children
    let beat = |name: &str| format!("(while :; do date +%N > {name}; sleep 0.1; done) & wait");
    let start = Instant::now();
    let r = ssh.exec(&beat("one"), None, None, Duration::from_secs(2)).await.unwrap();
    assert!(r.timed_out && start.elapsed() < Duration::from_secs(5));
    let dropped = tokio::time::timeout(Duration::from_secs(2), async {
        ssh.exec(&beat("two"), None, None, long).await.map(drop)
    });
    assert!(dropped.await.is_err());
    tokio::time::sleep(Duration::from_secs(3)).await;
    for name in ["one", "two"] {
        let read = || std::fs::read_to_string(pi.folder.join(name)).unwrap();
        let before = read();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(before, read(), "{name} is still running");
    }
}
