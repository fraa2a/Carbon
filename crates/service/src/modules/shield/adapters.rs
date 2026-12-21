//! Points each network adapter's DNS at Carbon, and puts it back.
//!
//! Before an adapter is changed, its own setting is written to
//! `dns-backup.json`, so it can be restored even after a crash, by the next
//! start of the service or by `carbon-svc shield restore`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use windows::Win32::NetworkManagement::IpHelper::{
    DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER,
    FreeInterfaceDnsSettings, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST,
    GetAdaptersAddresses, GetInterfaceDnsSettings, IP_ADAPTER_ADDRESSES_LH, SetInterfaceDnsSettings,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6};
use windows::core::{GUID, PSTR, PWSTR};
use winreg::RegKey;
use winreg::enums::HKEY_LOCAL_MACHINE;

use crate::logging;

pub const OURS_V4: &str = "127.0.0.1";
pub const OURS_V6: &str = "::1";

const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_TUNNEL: u32 = 131;

/// A connected network adapter, as far as DNS goes.
pub struct Adapter {
    /// `{4D36E972-...}`, the key Windows files its settings under.
    pub id: String,
    guid: GUID,
    /// The domain this network calls its own, e.g. `corp.example.com`.
    pub suffix: String,
    /// The DNS servers Windows uses for it right now.
    pub servers: Vec<IpAddr>,
}

/// Every adapter that is up, except loopback and system tunnels.
pub fn connected() -> anyhow::Result<Vec<Adapter>> {
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 16 * 1024u32;
    let mut buffer: Vec<u64> = Vec::new();
    for _ in 0..3 {
        // u64 elements keep the buffer aligned for the structures inside it.
        buffer.resize((size as usize).div_ceil(8), 0);
        // SAFETY: the buffer is `size` bytes long and suitably aligned.
        let status = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut size,
            )
        };
        match status {
            0 => return Ok(read_adapters(buffer.as_ptr().cast())),
            111 => continue,              // ERROR_BUFFER_OVERFLOW: `size` now holds what is needed.
            232 => return Ok(Vec::new()), // ERROR_NO_DATA: no adapters at all.
            other => bail!("cannot list network adapters (error {other})"),
        }
    }
    bail!("cannot list network adapters: the list kept growing")
}

fn read_adapters(mut next: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<Adapter> {
    let mut adapters = Vec::new();
    // SAFETY: Windows filled the buffer with a linked list of valid entries,
    // and the buffer outlives this loop.
    while let Some(entry) = unsafe { next.as_ref() } {
        next = entry.Next;
        if entry.OperStatus != IfOperStatusUp || matches!(entry.IfType, IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL) {
            continue;
        }
        // SAFETY: AdapterName is null or a NUL-terminated ANSI string,
        // DnsSuffix null or a NUL-terminated wide string, both owned by the buffer.
        let id = unsafe { ansi_text(entry.AdapterName) };
        let Ok(guid) = GUID::try_from(id.trim_matches(['{', '}'])) else {
            continue;
        };
        let suffix = unsafe { wide_text(entry.DnsSuffix) }.to_ascii_lowercase();

        let mut servers = Vec::new();
        let mut server = entry.FirstDnsServerAddress;
        // SAFETY: same linked list rules as above.
        while let Some(address) = unsafe { server.as_ref() } {
            server = address.Next;
            if let Some(ip) = unsafe { socket_ip(address.Address.lpSockaddr.cast_const().cast()) } {
                servers.push(ip);
            }
        }
        adapters.push(Adapter {
            id,
            guid,
            suffix,
            servers,
        });
    }
    adapters
}

/// # Safety
/// `sockaddr` must be null or point at a SOCKADDR_IN or SOCKADDR_IN6.
unsafe fn socket_ip(sockaddr: *const SOCKADDR_IN) -> Option<IpAddr> {
    let v4 = unsafe { sockaddr.as_ref() }?;
    if v4.sin_family == AF_INET {
        Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(unsafe {
            v4.sin_addr.S_un.S_addr
        }))))
    } else if v4.sin_family == AF_INET6 {
        let v6 = unsafe { &*sockaddr.cast::<SOCKADDR_IN6>() };
        Some(IpAddr::V6(Ipv6Addr::from(unsafe { v6.sin6_addr.u.Byte })))
    } else {
        None
    }
}

/// An adapter's own DNS setting, as typed in its properties: empty means
/// "get it from the router".
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Saved {
    v4: String,
    v6: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Backup {
    adapters: BTreeMap<String, Saved>,
}

fn backup_path() -> PathBuf {
    logging::data_dir().join("dns-backup.json")
}

impl Backup {
    fn load() -> anyhow::Result<Backup> {
        match std::fs::read_to_string(backup_path()) {
            Ok(text) => serde_json::from_str(&text).context("dns-backup.json is damaged"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Backup::default()),
            Err(e) => Err(e).context("cannot read dns-backup.json"),
        }
    }

    fn save(&self) -> anyhow::Result<()> {
        let path = backup_path();
        if self.adapters.is_empty() {
            return match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                _ => Ok(()),
            };
        }
        std::fs::create_dir_all(path.parent().context("no data folder")?)?;
        let partial = path.with_extension("part");
        let file = std::fs::File::create(&partial)?;
        serde_json::to_writer(&file, self)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&partial, &path)?;
        Ok(())
    }
}

/// Points every connected adapter at Carbon. Adapters already pointed there
/// are left alone, so this can run again whenever the network changes.
/// Returns how many adapters it changed.
pub fn take_over(with_v6: bool) -> anyhow::Result<usize> {
    let mut backup = Backup::load()?;
    let mut changed = 0;
    let adapters = connected()?;
    anyhow::ensure!(!adapters.is_empty(), "No active network adapter");
    for adapter in adapters {
        let current = Saved {
            v4: read(adapter.guid, false)?,
            v6: read(adapter.guid, true)?,
        };
        let wanted_v6 = if with_v6 { OURS_V6 } else { current.v6.as_str() };
        if current.v4 == OURS_V4 && current.v6 == wanted_v6 {
            continue;
        }
        // Write down the adapter's own setting before touching it, unless an
        // earlier run already did (then `current` would be Carbon's).
        if !backup.adapters.contains_key(&adapter.id) {
            backup.adapters.insert(adapter.id.clone(), current.clone());
            backup.save()?;
        }
        write(adapter.guid, false, OURS_V4).with_context(|| format!("cannot change adapter {}", adapter.id))?;
        if with_v6 {
            write(adapter.guid, true, OURS_V6).with_context(|| format!("cannot change adapter {}", adapter.id))?;
        }
        anyhow::ensure!(
            read(adapter.guid, false)? == OURS_V4 && (!with_v6 || read(adapter.guid, true)? == OURS_V6),
            "Windows did not confirm the requested DNS settings"
        );
        tracing::info!(adapter = adapter.id, "DNS now points at Carbon");
        changed += 1;
    }
    if changed > 0 {
        forget_cached_answers();
    }
    Ok(changed)
}

/// Puts every adapter Carbon changed back as it was. Adapters that are gone
/// stay in the backup until they come back.
pub fn give_back() -> anyhow::Result<usize> {
    let mut backup = Backup::load()?;
    let mut restored = 0;
    let mut failures = Vec::new();
    for (id, saved) in std::mem::take(&mut backup.adapters) {
        let result = GUID::try_from(id.trim_matches(['{', '}']))
            .map_err(|_| anyhow::anyhow!("not an adapter id"))
            .and_then(|guid| write(guid, false, &saved.v4).and_then(|()| write(guid, true, &saved.v6)));
        match result {
            Ok(()) => {
                tracing::info!(adapter = id, "DNS given back");
                restored += 1;
            }
            Err(e) => {
                tracing::warn!(adapter = id, "cannot give the DNS back yet: {e:#}");
                // An unplugged adapter gets its setting back when it returns.
                failures.push(format!("{id}: {e:#}"));
                backup.adapters.insert(id, saved);
            }
        }
    }
    backup.save()?;
    if !failures.is_empty() {
        bail!("cannot give the DNS back to {}", failures.join("; "));
    }
    if restored > 0 {
        forget_cached_answers();
    }
    Ok(restored)
}

/// The DNS servers the networks themselves offer, for names only the local
/// network knows and for when the encrypted servers cannot be reached.
pub fn network_servers() -> Vec<IpAddr> {
    let backup = Backup::load().unwrap_or_default();
    let mut servers = Vec::new();
    for adapter in connected().unwrap_or_default() {
        match backup.adapters.get(&adapter.id) {
            Some(saved) if !saved.v4.is_empty() => servers.extend(parse_list(&saved.v4)),
            Some(_) => servers.extend(dhcp_servers(&adapter.id)),
            None => servers.extend(adapter.servers.iter().copied()),
        }
    }
    servers.retain(|ip| !ip.is_loopback() && !ip.is_unspecified());
    servers.dedup();
    servers
}

/// The servers the router handed out, which Windows keeps even while an
/// adapter has its own setting.
fn dhcp_servers(adapter_id: &str) -> Vec<IpAddr> {
    let key = format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{adapter_id}");
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(key)
        .and_then(|key| key.get_value::<String, _>("DhcpNameServer"))
        .map(|text| parse_list(&text))
        .unwrap_or_default()
}

fn parse_list(text: &str) -> Vec<IpAddr> {
    text.split([' ', ',', ';'])
        .filter_map(|part| part.trim().parse().ok())
        .collect()
}

fn read(guid: GUID, v6: bool) -> anyhow::Result<String> {
    let mut settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: if v6 { DNS_SETTING_IPV6 as u64 } else { 0 },
        ..Default::default()
    };
    // SAFETY: `settings` is a valid version 1 block; Windows allocates the
    // strings, which FreeInterfaceDnsSettings releases.
    let status = unsafe { GetInterfaceDnsSettings(guid, &mut settings) };
    if status.0 != 0 {
        bail!("cannot read the DNS setting (error {})", status.0);
    }
    // NameServer is null when the adapter has no servers of its own, which
    // means "from the router", the same as an empty list.
    let servers = unsafe { wide_text(settings.NameServer) };
    unsafe { FreeInterfaceDnsSettings(&mut settings) };
    Ok(servers)
}

/// Copies a Windows wide string, reading null as empty. `PWSTR::to_string`
/// calls `wcslen` on the pointer without checking it.
///
/// # Safety
/// `text` must be null or point at a NUL-terminated wide string.
unsafe fn wide_text(text: PWSTR) -> String {
    if text.is_null() {
        return String::new();
    }
    String::from_utf16_lossy(unsafe { text.as_wide() })
}

/// Copies a Windows ANSI string, reading null as empty.
///
/// # Safety
/// `text` must be null or point at a NUL-terminated string.
unsafe fn ansi_text(text: PSTR) -> String {
    if text.is_null() {
        return String::new();
    }
    String::from_utf8_lossy(unsafe { text.as_bytes() }).into_owned()
}

fn write(guid: GUID, v6: bool, servers: &str) -> anyhow::Result<()> {
    let mut wide: Vec<u16> = servers.encode_utf16().chain(std::iter::once(0)).collect();
    let mut flags = DNS_SETTING_NAMESERVER as u64;
    if v6 {
        flags |= DNS_SETTING_IPV6 as u64;
    }
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: flags,
        NameServer: PWSTR(wide.as_mut_ptr()),
        ..Default::default()
    };
    // SAFETY: `settings` points at `wide`, which lives until the call returns.
    let status = unsafe { SetInterfaceDnsSettings(guid, &settings) };
    if status.0 != 0 {
        bail!("Windows refused the DNS change (error {})", status.0);
    }
    Ok(())
}

#[link(name = "dnsapi", kind = "raw-dylib")]
unsafe extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

/// Makes Windows forget the answers it remembers, so a change to the lists
/// or to the adapters takes effect at once.
pub fn forget_cached_answers() {
    // SAFETY: takes no arguments and only clears the DNS Client cache.
    if unsafe { DnsFlushResolverCache() } == 0 {
        tracing::debug!("could not clear the Windows DNS cache");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_lists_in_any_spelling() {
        assert_eq!(parse_list("192.168.1.1 8.8.8.8"), parse_list("192.168.1.1,8.8.8.8"));
        assert_eq!(parse_list("").len(), 0);
        assert_eq!(parse_list("fe80::1;bad").len(), 1);
    }

    #[test]
    fn null_windows_strings_read_as_empty() {
        unsafe {
            assert_eq!(wide_text(PWSTR::null()), "");
            assert_eq!(ansi_text(PSTR::null()), "");
            let mut empty = [0u16];
            assert_eq!(wide_text(PWSTR(empty.as_mut_ptr())), "");
            let mut servers: Vec<u16> = "192.168.1.1,8.8.8.8\0".encode_utf16().collect();
            assert_eq!(wide_text(PWSTR(servers.as_mut_ptr())), "192.168.1.1,8.8.8.8");
            let mut id = *b"{4D36E972-E325-11CE-BFC1-08002BE10318}\0";
            assert_eq!(ansi_text(PSTR(id.as_mut_ptr())), "{4D36E972-E325-11CE-BFC1-08002BE10318}");
        }
    }

    /// Reads, never writes, the DNS setting of every connected adapter, the
    /// path that crashed on adapters with no servers of their own.
    #[test]
    fn reads_every_connected_adapter() {
        for adapter in connected().unwrap() {
            read(adapter.guid, false).unwrap();
            read(adapter.guid, true).unwrap();
        }
    }
}
