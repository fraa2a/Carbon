use serde::{Deserialize, Serialize};

/// A program that used the network since the service started, or one the
/// user cut off the internet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppInfo {
    /// Full path of the program file; the id for [`crate::Request::SetAppBlocked`].
    /// Empty for Windows' own kernel connections, which have no file.
    pub path: String,
    /// File name without the folder, e.g. `chrome.exe`.
    pub name: String,
    /// Open connections to other computers right now.
    pub connections: u32,
    /// Sites or addresses it talked to lately, newest first.
    pub hosts: Vec<String>,
    /// Waits for connections from other computers.
    pub listening: bool,
    /// Ships with Windows (under the Windows folder).
    pub windows: bool,
    /// The user cut it off the internet.
    pub blocked: bool,
    /// Can be cut off: it has a file and is not Carbon itself.
    pub can_block: bool,
    /// Seconds since the Unix epoch it last had a connection.
    pub last_seen: u64,
    /// Set when its rule could not be applied.
    #[serde(default)]
    pub note: Option<String>,
    /// UDP ports it has open.
    #[serde(default)]
    pub udp_ports: u32,
}
