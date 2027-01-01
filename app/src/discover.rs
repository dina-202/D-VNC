//! Finds Raspberry Pis and VNC servers on the local network.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::*;

#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    pub ip: Ipv4Addr,
    pub name: String,
    pub vnc: bool,
    pub ssh: bool,
    /// The network card belongs to Raspberry Pi.
    pub raspberry: bool,
}

/// Address blocks registered to Raspberry Pi.
const PI_MACS: [[u8; 3]; 7] = [
    [0xb8, 0x27, 0xeb],
    [0xdc, 0xa6, 0x32],
    [0xe4, 0x5f, 0x01],
    [0xd8, 0x3a, 0xdd],
    [0x2c, 0xcf, 0x67],
    [0x28, 0xcd, 0xc1],
    [0x88, 0xa2, 0x9e],
];

/// This computer's private IPv4 addresses on adapters that are up.
fn own_addresses() -> Vec<(Ipv4Addr, u8)> {
    let mut size = 32 * 1024u32;
    let mut out = vec![];
    for _ in 0..3 {
        let mut buffer = vec![0u64; size as usize / 8 + 1];
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let status = unsafe { GetAdaptersAddresses(AF_INET.0 as u32, flags, None, Some(first), &mut size) };
        if status == 111 {
            continue; // the buffer was too small; size now says how much
        }
        if status != 0 {
            break;
        }
        let mut next = first;
        while !next.is_null() {
            let adapter = unsafe { &*next };
            next = adapter.Next;
            if adapter.OperStatus != IfOperStatusUp {
                continue;
            }
            let mut unicast = adapter.FirstUnicastAddress;
            while !unicast.is_null() {
                let u = unsafe { &*unicast };
                unicast = u.Next;
                let sa = unsafe { &*u.Address.lpSockaddr.cast::<SOCKADDR_IN>() };
                if sa.sin_family == AF_INET {
                    let ip = Ipv4Addr::from(u32::from_be(unsafe { sa.sin_addr.S_un.S_addr }));
                    if ip.is_private() {
                        out.push((ip, u.OnLinkPrefixLength));
                    }
                }
            }
        }
        break;
    }
    out
}

/// Every neighbour to try. Large networks are cut to the 256 around us.
fn neighbours(own: &[(Ipv4Addr, u8)]) -> Vec<Ipv4Addr> {
    let mut out = vec![];
    for &(ip, prefix) in own {
        let prefix = prefix.clamp(24, 30);
        let mask = u32::MAX << (32 - prefix);
        let net = u32::from(ip) & mask;
        for host in net + 1..net | !mask {
            let a = Ipv4Addr::from(host);
            if a != ip && !out.contains(&a) {
                out.push(a);
            }
        }
    }
    out
}

/// Hardware addresses Windows already knows.
fn arp() -> HashMap<Ipv4Addr, [u8; 6]> {
    let mut out = HashMap::new();
    let mut table = std::ptr::null_mut();
    unsafe {
        if GetIpNetTable2(AF_INET, &mut table).is_ok() && !table.is_null() {
            let t = &*table;
            let rows = std::slice::from_raw_parts(t.Table.as_ptr(), t.NumEntries as usize);
            for row in rows.iter().filter(|r| r.PhysicalAddressLength == 6) {
                let ip = Ipv4Addr::from(u32::from_be(row.Address.Ipv4.sin_addr.S_un.S_addr));
                let mut mac = [0; 6];
                mac.copy_from_slice(&row.PhysicalAddress[..6]);
                out.insert(ip, mac);
            }
            FreeMibTable(table.cast());
        }
    }
    out
}

pub fn is_pi(mac: &[u8; 6]) -> bool {
    PI_MACS.iter().any(|p| mac.starts_with(p))
}

async fn greets(addr: SocketAddr, prefix: &[u8]) -> bool {
    let probe = async {
        let mut s = TcpStream::connect(addr).await.ok()?;
        let mut got = vec![0; prefix.len()];
        s.read_exact(&mut got).await.ok()?;
        Some(got == prefix)
    };
    matches!(tokio::time::timeout(Duration::from_millis(1200), probe).await, Ok(Some(true)))
}

fn host_name(ip: Ipv4Addr) -> String {
    let sa = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from(ip).to_be() } },
        sin_zero: [0; 8],
    };
    let bytes = unsafe { std::slice::from_raw_parts((&raw const sa).cast::<u8>(), size_of::<SOCKADDR_IN>()) };
    let _ = bytes;
    let mut host = [0u16; 256];
    let status = unsafe {
        GetNameInfoW(
            (&raw const sa).cast(),
            socklen_t(size_of::<SOCKADDR_IN>() as i32),
            Some(&mut host),
            None,
            NI_NAMEREQD as i32,
        )
    };
    if status != 0 {
        return String::new();
    }
    let end = host.iter().position(|c| *c == 0).unwrap_or(0);
    String::from_utf16_lossy(&host[..end])
}

pub async fn scan(found: impl Fn(Found) + Send + Sync + 'static) -> usize {
    let limit = Arc::new(Semaphore::new(96));
    let found = Arc::new(found);
    let mut tasks = vec![];
    for ip in neighbours(&own_addresses()) {
        let (limit, found) = (limit.clone(), found.clone());
        tasks.push(tokio::spawn(async move {
            let _slot = limit.acquire().await;
            let at = |port| SocketAddr::new(IpAddr::V4(ip), port);
            let (vnc, ssh) = tokio::join!(greets(at(5900), b"RFB "), greets(at(22), b"SSH-"));
            let raspberry = arp().get(&ip).is_some_and(is_pi);
            if !vnc && !raspberry {
                return false;
            }
            let name = tokio::task::spawn_blocking(move || host_name(ip)).await.unwrap_or_default();
            found(Found { ip, name, vnc, ssh, raspberry });
            true
        }));
    }
    let mut count = 0;
    for t in tasks {
        count += t.await.unwrap_or(false) as usize;
    }
    count
}

/// Round trip to a port in milliseconds, or None when nothing answers.
pub async fn ping(host: &str, port: u16) -> Option<u32> {
    let start = Instant::now();
    tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect((host, port))).await.ok()?.ok()?;
    Some((start.elapsed().as_secs_f64() * 1000.0).round().max(1.0) as u32)
}

/// Whether a machine is on, without knocking on its VNC port: servers count
/// visitors who don't sign in, and after a few they lock the address out.
pub async fn awake(host: &str, ssh_port: u16) -> bool {
    let name = host.to_string();
    let echoed = tokio::task::spawn_blocking(move || {
        use std::net::ToSocketAddrs;
        let addresses = (name.as_str(), 0).to_socket_addrs().ok()?;
        addresses.filter_map(|a| if let IpAddr::V4(ip) = a.ip() { Some(ip) } else { None }).find(|ip| echo(*ip))
    });
    echoed.await.ok().flatten().is_some() || ping(host, ssh_port).await.is_some()
}

/// One ICMP echo, like the ping command.
fn echo(ip: Ipv4Addr) -> bool {
    use windows::Win32::NetworkManagement::IpHelper::{IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho};
    let mut reply = [0u8; 256];
    unsafe {
        let Ok(handle) = IcmpCreateFile() else { return false };
        let count = IcmpSendEcho(
            handle,
            u32::from_ne_bytes(ip.octets()),
            b"d-vnc".as_ptr().cast(),
            5,
            None,
            reply.as_mut_ptr().cast(),
            reply.len() as u32,
            1500,
        );
        IcmpCloseHandle(handle).ok();
        // The reply starts with its address, then a status where 0 is success
        count > 0 && reply[4..8] == [0; 4]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_neighbours() {
        let list = neighbours(&[("192.168.1.7".parse().unwrap(), 24), ("192.168.1.9".parse().unwrap(), 16)]);
        assert_eq!(list.len(), 254); // .1 to .254 without .7, plus .7 seen from .9
        assert!(!list.contains(&"192.168.1.255".parse().unwrap()));
        assert_eq!(neighbours(&[("10.0.0.1".parse().unwrap(), 30)]), ["10.0.0.2".parse::<Ipv4Addr>().unwrap()]);
    }

    #[test]
    fn knows_pi_cards() {
        assert!(is_pi(&[0xdc, 0xa6, 0x32, 1, 2, 3]));
        assert!(!is_pi(&[0, 1, 2, 3, 4, 5]));
    }

    #[tokio::test]
    async fn recognises_a_server() {
        use tokio::io::AsyncWriteExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                s.write_all(b"RFB 003.008\n").await.ok();
            }
        });
        assert!(greets(addr, b"RFB ").await);
        assert!(!greets(addr, b"SSH-").await);
        assert!(ping("127.0.0.1", addr.port()).await.is_some());
    }
}
