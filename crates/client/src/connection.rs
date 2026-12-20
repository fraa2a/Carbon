//! The connection loop: connect, introduce, follow status, reconnect.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use carbon_proto::io::{FrameReader, IoError, write_frame};
use carbon_proto::{
    ClientMessage, Event, Outcome, PIPE_NAME, PROTOCOL_VERSION, Request, Response, STATUS_PIPE, ServerMessage,
};
use tokio::io::BufReader;
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tokio::sync::{mpsc, oneshot};

use crate::{AppState, ClientError, Command, Connection};

const RETRY_DELAY: Duration = Duration::from_secs(1);
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_PIPE_BUSY: i32 = 231;

type OnChange = Arc<dyn Fn(&AppState) + Send + Sync>;
type Pending = HashMap<u64, oneshot::Sender<Result<Response, ClientError>>>;

struct StateCell {
    state: AppState,
    on_change: OnChange,
}

impl StateCell {
    fn update(&mut self, change: impl FnOnce(&mut AppState)) {
        let before = self.state.clone();
        change(&mut self.state);
        if self.state != before {
            (self.on_change)(&self.state);
        }
    }
}

/// Why a session ended.
enum Ended {
    /// Every handle was dropped: stop for good.
    ShutDown,
    Lost(String),
}

pub(crate) async fn run(client_name: String, mut inbox: mpsc::UnboundedReceiver<Command>, on_change: OnChange) {
    let mut cell = StateCell {
        state: AppState {
            read_only: true,
            connection: Connection::Connecting,
            status: None,
            baits: None,
            baits_checked_at: None,
            catches: None,
            shield: None,
            apps: None,
            trusted: None,
            agents: None,
        },
        on_change,
    };
    (cell.on_change)(&cell.state);

    loop {
        let reason = match open_pipe().await {
            Ok((pipe, read_only)) => match session(pipe, read_only, &client_name, &mut inbox, &mut cell).await {
                Ended::ShutDown => return,
                Ended::Lost(reason) => reason,
            },
            Err(reason) => reason,
        };
        tracing::debug!(%reason, "not connected to the service");
        cell.update(|s| {
            s.read_only = true;
            s.connection = Connection::Unavailable { reason };
            s.status = None;
            s.baits = None;
            s.baits_checked_at = None;
            s.catches = None;
            s.shield = None;
            s.apps = None;
            s.trusted = None;
            s.agents = None;
        });
        if !wait_before_retry(&mut inbox).await {
            return;
        }
    }
}

async fn open_pipe() -> Result<(NamedPipeClient, bool), String> {
    loop {
        match ClientOptions::new().open(PIPE_NAME) {
            Ok(pipe) => return Ok((pipe, false)),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return ClientOptions::new()
                    .open(STATUS_PIPE)
                    .map(|pipe| (pipe, true))
                    .map_err(|e| format!("cannot open the service status pipe: {e}"));
            }
            // Every server instance is taken: another one appears in a moment.
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => {
                return Err("the Carbon service is not running".into());
            }
            Err(e) => return Err(format!("cannot open the service pipe: {e}")),
        }
    }
}

/// Waits out the retry delay, refusing any request sent meanwhile.
/// Returns false when every handle was dropped.
async fn wait_before_retry(inbox: &mut mpsc::UnboundedReceiver<Command>) -> bool {
    let delay = tokio::time::sleep(RETRY_DELAY);
    tokio::pin!(delay);
    loop {
        tokio::select! {
            _ = &mut delay => return true,
            command = inbox.recv() => match command {
                Some(command) => { let _ = command.reply.send(Err(ClientError::Disconnected)); }
                None => return false,
            },
        }
    }
}

async fn session(
    pipe: NamedPipeClient,
    read_only: bool,
    client_name: &str,
    inbox: &mut mpsc::UnboundedReceiver<Command>,
    cell: &mut StateCell,
) -> Ended {
    let (read_half, mut writer) = tokio::io::split(pipe);
    let mut reader = BufReader::new(read_half);
    let mut frames = FrameReader::default();
    let mut pending = Pending::new();
    let mut next_id: u64 = 1;

    // Neither opening request has a waiter: handle_message turns their
    // replies into state, as it does for every hello and status reply.
    let opening = [
        Request::Hello {
            client: client_name.to_owned(),
            protocol_version: PROTOCOL_VERSION,
        },
        Request::GetStatus,
        Request::ListBaits,
        Request::ListCatches,
        Request::GetShield,
        Request::ListApps,
        Request::ListTrusted,
        Request::GetAgents,
    ];
    cell.state.read_only = read_only;
    let count = if read_only { 2 } else { opening.len() };
    for request in opening.into_iter().take(count) {
        let id = next_id;
        next_id += 1;
        if let Err(e) = write_frame(&mut writer, &ClientMessage { id, request }).await {
            return Ended::Lost(describe(e));
        }
    }

    let ended = loop {
        tokio::select! {
            command = inbox.recv() => {
                let Some(Command { request, reply }) = command else { break Ended::ShutDown };
                if reply.is_closed() { continue; }
                if read_only && !matches!(request, Request::GetStatus) {
                    let _ = reply.send(Err(ClientError::Service(carbon_proto::ProtoError::Invalid("Administrator access required.".into()))));
                    continue;
                }
                let id = next_id;
                next_id += 1;
                if let Err(e) = write_frame(&mut writer, &ClientMessage { id, request }).await {
                    let _ = reply.send(Err(ClientError::Disconnected));
                    break Ended::Lost(describe(e));
                }
                pending.insert(id, reply);
            }
            frame = frames.read::<ServerMessage>(&mut reader) => match frame {
                Ok(Some(message)) => {
                    if let Err(reason) = handle_message(message, &mut pending, cell) {
                        break Ended::Lost(reason);
                    }
                }
                Ok(None) => break Ended::Lost("the service closed the connection".into()),
                Err(e) => break Ended::Lost(describe(e)),
            },
        }
    };

    for (_, reply) in pending.drain() {
        let _ = reply.send(Err(ClientError::Disconnected));
    }
    ended
}

fn handle_message(message: ServerMessage, pending: &mut Pending, cell: &mut StateCell) -> Result<(), String> {
    match message {
        ServerMessage::Reply { id, outcome } => {
            let result = match outcome {
                Outcome::Ok(response) => Ok(response),
                Outcome::Error(error) => Err(error),
            };
            match &result {
                // The hello reply (id 1) has no waiter: it only confirms the session.
                Ok(Response::Hello { .. }) => {
                    cell.update(|s| s.connection = Connection::Connected);
                }
                Ok(Response::Status { status }) => {
                    let status = status.clone();
                    cell.update(|s| s.status = Some(status));
                }
                Ok(Response::Baits { baits, checked_at }) => {
                    let (baits, checked_at) = (baits.clone(), *checked_at);
                    cell.update(|s| {
                        s.baits = Some(baits);
                        s.baits_checked_at = checked_at;
                    });
                }
                Ok(Response::Catches { catches }) => {
                    let catches = catches.clone();
                    cell.update(|s| s.catches = Some(catches));
                }
                Ok(Response::Shield { shield }) => {
                    let shield = shield.clone();
                    cell.update(|s| s.shield = Some(shield));
                }
                Ok(Response::Apps { apps }) => {
                    let apps = apps.clone();
                    cell.update(|s| s.apps = Some(apps));
                }
                Ok(Response::Trusted { trusted }) => {
                    let trusted = trusted.clone();
                    cell.update(|s| s.trusted = Some(trusted));
                }
                Ok(Response::Agents { agents }) => {
                    let agents = agents.clone();
                    cell.update(|s| s.agents = Some(agents));
                }
                // Only its waiter wants the result.
                Ok(Response::SafeTest { .. }) => {}
                Err(error) if id == 1 => return Err(error.to_string()),
                Err(_) => {}
            }
            if let Some(reply) = pending.remove(&id) {
                let _ = reply.send(result.map_err(ClientError::from));
            }
        }
        ServerMessage::Event {
            event: Event::StatusChanged { status },
        } => {
            cell.update(|s| s.status = Some(status));
        }
        ServerMessage::Event {
            event: Event::CatchesChanged { catches },
        } => {
            cell.update(|s| s.catches = Some(catches));
        }
        ServerMessage::Event {
            event: Event::ShieldChanged { shield },
        } => {
            cell.update(|s| s.shield = Some(shield));
        }
        ServerMessage::Event {
            event: Event::AppsChanged { apps },
        } => {
            cell.update(|s| s.apps = Some(apps));
        }
        ServerMessage::Event {
            event: Event::TrustedChanged { trusted },
        } => {
            cell.update(|s| s.trusted = Some(trusted));
        }
        ServerMessage::Event {
            event: Event::AgentsChanged { agents },
        } => {
            cell.update(|s| s.agents = Some(agents));
        }
        ServerMessage::Event {
            event: Event::BaitsChanged { baits, checked_at },
        } => {
            cell.update(|s| {
                s.baits = Some(baits);
                s.baits_checked_at = checked_at;
            });
        }
    }
    Ok(())
}

fn describe(error: IoError) -> String {
    format!("lost the service connection: {error}")
}
