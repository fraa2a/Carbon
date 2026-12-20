//! Reads Windows' tables of TCP connections and UDP ports, with the process
//! that owns each.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use std::sync::Once;

use anyhow::bail;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN, MIB_TCP6ROW_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An open connection to `remote`.
    Connected { remote: IpAddr },
    /// Waits for connections from other computers.
    Listening,
    /// An open UDP port. Windows does not say who it talks to.
    Udp { port: u16 },
}

#[derive(Debug, Clone, Copy)]
pub struct Socket {
    pub pid: u32,
    pub kind: Kind,
}

/// Every TCP and UDP socket that reaches beyond this PC. Loopback ones
/// (programs talking to each other, such as browsers to Carbon's DNS) are left
/// out. Failing to read UDP only loses the UDP ports.
pub fn sockets() -> anyhow::Result<Vec<Socket>> {
    let mut found = Vec::new();

    let v4 = read_tcp(AF_INET.0 as u32)?;
    for row in rows::<MIB_TCPROW_OWNER_PID>(&v4) {
        let local = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
        let remote = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
        if let Some(kind) = classify(row.dwState, IpAddr::V4(local), IpAddr::V4(remote)) {
            found.push(Socket { pid: row.dwOwningPid, kind });
        }
    }

    let v6 = read_tcp(AF_INET6.0 as u32)?;
    for row in rows::<MIB_TCP6ROW_OWNER_PID>(&v6) {
        let local = Ipv6Addr::from(row.ucLocalAddr);
        let remote = Ipv6Addr::from(row.ucRemoteAddr);
        let remote = remote.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(remote));
        if let Some(kind) = classify(row.dwState, IpAddr::V6(local), remote) {
            found.push(Socket { pid: row.dwOwningPid, kind });
        }
    }

    match udp_sockets() {
        Ok(udp) => found.extend(udp),
        Err(e) => {
            static WARNED: Once = Once::new();
            WARNED.call_once(|| tracing::warn!("UDP ports are not shown: {e:#}"));
        }
    }
    Ok(found)
}

fn udp_sockets() -> anyhow::Result<Vec<Socket>> {
    let mut found = Vec::new();
    for row in rows::<MIB_UDPROW_OWNER_PID>(&read_udp(AF_INET.0 as u32)?) {
        let local = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
        found.extend(udp_socket(row.dwOwningPid, IpAddr::V4(local), row.dwLocalPort));
    }
    for row in rows::<MIB_UDP6ROW_OWNER_PID>(&read_udp(AF_INET6.0 as u32)?) {
        let local = Ipv6Addr::from(row.ucLocalAddr);
        found.extend(udp_socket(row.dwOwningPid, IpAddr::V6(local), row.dwLocalPort));
    }
    Ok(found)
}

/// `port` is in network byte order, in the low half.
fn udp_socket(pid: u32, local: IpAddr, port: u32) -> Option<Socket> {
    (!local.to_canonical().is_loopback()).then(|| Socket { pid, kind: Kind::Udp { port: u16::from_be(port as u16) } })
}

fn classify(state: u32, local: IpAddr, remote: IpAddr) -> Option<Kind> {
    if state == MIB_TCP_STATE_ESTAB.0 as u32 && !remote.is_loopback() && !remote.is_unspecified() {
        Some(Kind::Connected { remote })
    } else if state == MIB_TCP_STATE_LISTEN.0 as u32 && !local.is_loopback() {
        Some(Kind::Listening)
    } else {
        None
    }
}

fn read_tcp(family: u32) -> anyhow::Result<Vec<u8>> {
    // SAFETY: `read` passes a buffer of at least `size` bytes, or none.
    read(|buffer, size| unsafe { GetExtendedTcpTable(buffer, size, false, family, TCP_TABLE_OWNER_PID_ALL, 0) })
}

fn read_udp(family: u32) -> anyhow::Result<Vec<u8>> {
    // SAFETY: `read` passes a buffer of at least `size` bytes, or none.
    read(|buffer, size| unsafe { GetExtendedUdpTable(buffer, size, false, family, UDP_TABLE_OWNER_PID, 0) })
}

/// One raw table. It can grow between the size query and the read, so the
/// read is retried a few times.
fn read(table: impl Fn(Option<*mut core::ffi::c_void>, &mut u32) -> u32) -> anyhow::Result<Vec<u8>> {
    let mut size = 0u32;
    for _ in 0..4 {
        let mut buffer = vec![0u8; size as usize];
        let pointer = if buffer.is_empty() { None } else { Some(buffer.as_mut_ptr().cast()) };
        match table(pointer, &mut size) {
            c if c == NO_ERROR.0 && !buffer.is_empty() => return Ok(buffer),
            c if c == ERROR_INSUFFICIENT_BUFFER.0 || c == NO_ERROR.0 => size += 4096,
            c => bail!("Windows would not list the connections (error {c})"),
        }
    }
    bail!("the connection list kept changing size")
}

/// The rows after the table's leading count, copied out so the buffer's
/// alignment does not matter.
fn rows<T: Copy>(buffer: &[u8]) -> Vec<T> {
    if buffer.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_ne_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;
    // Rows start after the u32 count, padded to the row's alignment.
    let start = std::mem::align_of::<T>().max(4);
    let size = std::mem::size_of::<T>();
    let available = buffer.len().saturating_sub(start) / size;
    (0..count.min(available))
        .map(|i| {
            // SAFETY: the offset plus one row lies inside the buffer (checked
            // through `available`), and the rows are plain integer structs.
            unsafe { std::ptr::read_unaligned(buffer.as_ptr().add(start + i * size).cast::<T>()) }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_rows_after_the_count_and_ignores_a_short_tail() {
        let mut buffer = 2u32.to_ne_bytes().to_vec();
        for (state, pid) in [(5u32, 10u32), (2, 20)] {
            for value in [state, 0x0100_007F, 80, 0x0808_0808, 443, pid] {
                buffer.extend_from_slice(&value.to_ne_bytes());
            }
        }
        buffer.extend_from_slice(&[0; 7]);
        let parsed = rows::<MIB_TCPROW_OWNER_PID>(&buffer);
        assert_eq!(parsed.len(), 2);
        assert_eq!((parsed[0].dwState, parsed[0].dwOwningPid), (5, 10));
        assert_eq!(Ipv4Addr::from(u32::from_be(parsed[0].dwRemoteAddr)), Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(parsed[1].dwOwningPid, 20);

        // A count larger than the buffer holds stops at what is there.
        buffer[0] = 9;
        assert_eq!(rows::<MIB_TCPROW_OWNER_PID>(&buffer).len(), 2);
    }

    #[test]
    fn lists_real_udp_ports_but_not_loopback_ones() {
        let open = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let local = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let listed = |socket: &std::net::UdpSocket| {
            let port = socket.local_addr().unwrap().port();
            let own = Kind::Udp { port };
            udp_sockets().unwrap().iter().any(|s| s.pid == std::process::id() && s.kind == own)
        };
        assert!(listed(&open));
        assert!(!listed(&local));
    }

    #[test]
    fn keeps_only_connections_beyond_this_pc() {
        let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let lan = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5));
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert_eq!(classify(5, lan, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), Some(Kind::Connected { remote: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)) }));
        assert_eq!(classify(5, loopback, loopback), None);
        assert_eq!(classify(2, any, any), Some(Kind::Listening));
        assert_eq!(classify(2, loopback, any), None);
    }
}
