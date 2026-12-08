//! The contract between the Carbon service and any user interface.
//!
//! Every front end (the Slint app today, a webview or a CLI tomorrow) talks to
//! the service only through these types, sent as one JSON object per line over
//! the named pipe [`PIPE_NAME`]. Nothing here depends on a UI toolkit or on
//! tokio, so a front end written in another language only needs to speak the
//! same JSON.
//!
//! Wire format:
//! - client to service: [`ClientMessage`], e.g. `{"id":1,"request":{"type":"get_status"}}`
//! - service to client: [`ServerMessage`], either a reply to a request id or an event.

mod framing;
#[cfg(feature = "io")]
pub mod io;
mod status;

pub use framing::{FrameError, MAX_FRAME_BYTES, decode_frame, encode_frame};
pub use status::{ModuleHealth, ModuleState, Protection, ServiceStatus};

use serde::{Deserialize, Serialize};

/// The pipe every front end connects to.
pub const PIPE_NAME: &str = r"\\.\pipe\carbon";

/// Bumped whenever a change would break an older front end.
pub const PROTOCOL_VERSION: u32 = 1;

/// A request from a front end, tagged with an id the reply will carry back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientMessage {
    pub id: u64,
    pub request: Request,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// First message on every connection.
    Hello { client: String, protocol_version: u32 },
    GetStatus,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServerMessage {
    Reply { id: u64, outcome: Outcome },
    Event { event: Event },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", content = "value", rename_all = "snake_case")]
pub enum Outcome {
    Ok(Response),
    Error(ProtoError),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Hello { service_version: String, protocol_version: u32 },
    Status { status: ServiceStatus },
}

/// Pushed by the service without being asked, to every connected front end.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    StatusChanged { status: ServiceStatus },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "code", content = "message", rename_all = "snake_case")]
pub enum ProtoError {
    /// The front end speaks an older or newer protocol.
    VersionMismatch(String),
    /// The request was sent before `hello`.
    NotIntroduced(String),
    Internal(String),
}

impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtoError::VersionMismatch(m) => write!(f, "protocol version mismatch: {m}"),
            ProtoError::NotIntroduced(m) => write!(f, "hello expected first: {m}"),
            ProtoError::Internal(m) => write!(f, "service error: {m}"),
        }
    }
}

impl std::error::Error for ProtoError {}
