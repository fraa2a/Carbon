//! Connects a front end to the Carbon service and keeps an [`AppState`] current.
//!
//! The crate knows nothing about any UI toolkit. A front end calls [`start`]
//! with a callback, draws whatever [`AppState`] it receives, and sends actions
//! through the returned [`ClientHandle`]. Swapping the webview for another toolkit means
//! writing a new callback, not touching this crate or the service.

mod connection;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub use carbon_proto::{
    AgentBypassEvent, AgentInfo, AgentMode, AgentsInfo, AppInfo, AvStatus, BaitCategory, BaitCoverage, BaitInfo,
    BlockedSite, CatchAction, CatchInfo, CatchState, CheckOutcome, DnsMode, IncidentExplanation, IsolationState,
    LatencyBreakdown, LatencySummary, ModuleHealth, ModuleState, Placement, PlacementState, Protection, ProtoError,
    Request, Response, RiskLevel, ServiceStatus, ShieldInfo, ShieldList, ShieldResolver, ShieldState, TestCheck,
    TestReport, TrustScope, TrustedInfo,
};
use tokio::sync::{mpsc, oneshot};

/// Everything a front end needs to draw itself.
#[derive(Debug, Clone, PartialEq)]
pub struct AppState {
    pub connection: Connection,
    /// The service only shares redacted health with this front end.
    pub read_only: bool,
    /// The last status the service sent. `None` until the first one arrives
    /// and again after the connection is lost, so a UI never shows stale data
    /// as if it were live.
    pub status: Option<ServiceStatus>,
    /// The bait catalog with where each one is planted. Same rule as `status`.
    pub baits: Option<Vec<BaitInfo>>,
    /// When the service last finished checking the baits, in seconds since
    /// the Unix epoch.
    pub baits_checked_at: Option<u64>,
    /// Programs Carbon caught, newest first. Same rule as `status`.
    pub catches: Option<Vec<CatchInfo>>,
    /// The site blocker. Same rule as `status`.
    pub shield: Option<ShieldInfo>,
    /// Programs using the network; `None` until the service answered.
    pub apps: Option<Vec<AppInfo>>,
    /// Programs the user trusts. Same rule as `status`.
    pub trusted: Option<Vec<TrustedInfo>>,
    /// Coding agent settings; `None` until the service answered.
    pub agents: Option<AgentsInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Connection {
    Connecting,
    Connected,
    /// The service is not reachable. The client keeps retrying on its own.
    Unavailable { reason: String },
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum ClientError {
    #[error("not connected to the Carbon service")]
    Disconnected,
    #[error(transparent)]
    Service(#[from] ProtoError),
    #[error("the client has shut down")]
    ShutDown,
}

pub(crate) struct Command {
    request: Request,
    reply: oneshot::Sender<Result<Response, ClientError>>,
}

/// Sends requests to the service. Cheap to clone; the connection stops when
/// the last handle is dropped.
#[derive(Clone)]
pub struct ClientHandle {
    commands: mpsc::UnboundedSender<Command>,
    runtime: tokio::runtime::Handle,
    /// Whether a window is open, for the next connection.
    live: Arc<AtomicBool>,
}

/// What a window shows beyond the status, asked for whenever one opens.
pub(crate) const DETAILS: [Request; 6] = [
    Request::ListBaits,
    Request::ListCatches,
    Request::GetShield,
    Request::ListApps,
    Request::ListTrusted,
    Request::GetAgents,
];

impl ClientHandle {
    /// Says whether this front end has a window open. Without one the service
    /// only reports what a tray icon needs; the rest is caught up on when a
    /// window opens again.
    pub fn set_live(&self, live: bool) {
        if self.live.swap(live, Ordering::AcqRel) == live {
            return;
        }
        let this = self.clone();
        self.runtime.spawn(async move {
            // Not connected is fine: the next connection starts out right.
            if this.request(Request::Watch { live }).await.is_ok() && live {
                for request in DETAILS {
                    let _ = this.request(request).await;
                }
            }
        });
    }

    pub async fn request(&self, request: Request) -> Result<Response, ClientError> {
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(Command { request, reply })
            .map_err(|_| ClientError::ShutDown)?;
        answer.await.map_err(|_| ClientError::ShutDown)?
    }

    /// For front ends without an async runtime: runs the request on the
    /// client's own thread and calls `done` there with the result.
    pub fn request_with<F>(&self, request: Request, done: F)
    where
        F: FnOnce(Result<Response, ClientError>) + Send + 'static,
    {
        let this = self.clone();
        self.runtime.spawn(async move { done(this.request(request).await) });
    }
}

/// Starts the connection on a background thread. `on_change` runs on that
/// thread every time the state changes; a UI should hand the state over to
/// its own UI thread from there.
pub fn start<F>(client_name: &str, on_change: F) -> std::io::Result<ClientHandle>
where
    F: Fn(&AppState) + Send + Sync + 'static,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let handle = runtime.handle().clone();
    let (commands, inbox) = mpsc::unbounded_channel();
    let client_name = client_name.to_owned();
    let live = Arc::new(AtomicBool::new(true));
    let on_change: Arc<dyn Fn(&AppState) + Send + Sync> = Arc::new(on_change);

    std::thread::Builder::new()
        .name("carbon-client".into())
        .spawn({
            let live = live.clone();
            move || runtime.block_on(connection::run(client_name, inbox, on_change, live))
        })?;

    Ok(ClientHandle { commands, runtime: handle, live })
}
