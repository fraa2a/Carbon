//! The named pipe server. Each connected front end gets its own task that
//! answers requests and forwards status changes.

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use anyhow::Context;
use carbon_proto::io::{FrameReader, write_frame};
use carbon_proto::{
    AgentMode, CatchAction, ClientMessage, Event, Outcome, PIPE_NAME, PROTOCOL_VERSION, ProtoError, Request, Response, STATUS_PIPE,
    ServerMessage,
};
use tokio::io::BufReader;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::broadcast::error::RecvError;
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows::core::w;

use crate::modules::ModuleContext;
use crate::system::process;

// The role follows the endpoint Windows let the caller open and the program
// that opened it, never a field from a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    /// The installed Carbon app without administrator rights: sees everything,
    /// and changes whatever does not weaken protection.
    App,
    /// Any other program: redacted health only.
    Health,
}

impl Role {
    fn endpoint(self) -> (&'static str, windows::core::PCWSTR) {
        match self {
            Self::Admin => (PIPE_NAME, w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)")),
            Self::App | Self::Health => (STATUS_PIPE, w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)")),
        }
    }

    fn accepts(self, request: &Request) -> bool {
        match self {
            Self::Admin => true,
            Self::App => !weakens_protection(request),
            Self::Health => matches!(request, Request::Hello { .. } | Request::GetStatus | Request::Watch { .. }),
        }
    }

    fn visible(self, mut status: carbon_proto::ServiceStatus) -> carbon_proto::ServiceStatus {
        use carbon_proto::ModuleState;
        if self == Self::Health {
            for module in &mut status.modules {
                module.summary = None;
                if let ModuleState::Failed { reason } | ModuleState::Degraded { reason } = &mut module.state {
                    *reason = "Administrator review needed".into();
                }
            }
        }
        status
    }
}

pub struct Listener {
    role: Role,
    next: NamedPipeServer,
    security: PipeSecurity,
}

impl Listener {
    /// Creates the first pipe instance. Failing when the name is already
    /// taken stops another program from posing as the service.
    pub fn bind(role: Role) -> anyhow::Result<Self> {
        let security = PipeSecurity::new(role)?;
        let next = create_instance(role, &security, true)
            .with_context(|| format!("cannot create {PIPE_NAME}; is another Carbon running?"))?;
        Ok(Listener { role, next, security })
    }

    pub async fn serve(mut self, context: ModuleContext) -> anyhow::Result<()> {
        loop {
            self.next.connect().await.context("waiting for a front end")?;
            let fresh = create_instance(self.role, &self.security, false).context("adding a pipe instance")?;
            let connected = std::mem::replace(&mut self.next, fresh);
            tokio::spawn(serve_client(self.role, connected, context.clone()));
        }
    }
}

fn create_instance(role: Role, security: &PipeSecurity, first: bool) -> std::io::Result<NamedPipeServer> {
    let mut attributes = security.attributes();
    // SAFETY: `attributes` points at a security descriptor owned by
    // `security`, which outlives this call; the OS copies what it needs.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                role.endpoint().0,
                &mut attributes as *mut SECURITY_ATTRIBUTES as *mut c_void,
            )
    }
}

/// The program at the other end of a pipe, read as soon as it connects, so a
/// process id reused later cannot lend it another program's rights.
#[derive(Debug)]
struct Caller {
    pid: u32,
    path: Option<PathBuf>,
}

impl Caller {
    fn of(pipe: &NamedPipeServer) -> Self {
        let mut pid = 0;
        // SAFETY: the handle is a connected pipe server owned by `pipe`.
        if let Err(e) = unsafe { GetNamedPipeClientProcessId(HANDLE(pipe.as_raw_handle()), &mut pid) } {
            tracing::warn!("cannot tell which program connected: {e}");
            return Caller { pid: 0, path: None };
        }
        Caller { pid, path: process::image_path(pid) }
    }

    /// Whether this program is installed next to the service, as the Carbon
    /// app is.
    fn is_app(&self, service_dir: Option<&Path>) -> bool {
        self.path
            .as_deref()
            .and_then(Path::parent)
            .zip(service_dir)
            .is_some_and(|(caller, service)| same_dir(caller, service))
    }

    fn role_on(&self, endpoint: Role, service_dir: Option<&Path>) -> Role {
        if endpoint == Role::Health && self.is_app(service_dir) { Role::App } else { endpoint }
    }
}

/// Compares what two paths really point at, so short names and letter case
/// do not matter.
fn same_dir(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a.as_os_str().eq_ignore_ascii_case(b.as_os_str()),
        _ => false,
    }
}

/// Requests that weaken protection or widen who is let through.
fn weakens_protection(request: &Request) -> bool {
    matches!(
        request,
        Request::SetShieldEnabled { enabled: false }
            | Request::SetBaitEnabled { enabled: false, .. }
            | Request::SetAllBaitsEnabled { enabled: false }
            | Request::ResolveCatch { action: CatchAction::Allow | CatchAction::UnfreezeOnce, .. }
            | Request::TrustWithScope { .. }
            | Request::SetShieldDnsMode { mode: carbon_proto::DnsMode::Compatible }
            | Request::SetAgentsEnabled { enabled: true }
            | Request::SetAgentEnabled { enabled: true, .. }
            | Request::SetAgentMode { mode: AgentMode::Permissive }
            | Request::SetShieldList { enabled: false, .. }
            | Request::SetSiteAllowed { allowed: true, .. }
            | Request::SetSiteBlocked { blocked: false, .. }
            | Request::SetAppBlocked { blocked: false, .. }
    )
}

/// One open window, counted for as long as this lives.
struct Viewer(std::sync::Arc<tokio::sync::watch::Sender<usize>>);

impl Viewer {
    fn new(context: &ModuleContext) -> Self {
        context.viewers.send_modify(|count| *count += 1);
        Viewer(context.viewers.clone())
    }
}

impl Drop for Viewer {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

/// Whether a front end without a window needs this event. `last` is the
/// status it knows, without the summaries, which change all the time.
fn matters_in_tray(event: &Event, last: &mut Option<carbon_proto::ServiceStatus>) -> bool {
    match event {
        Event::StatusChanged { status } => {
            let mut status = status.clone();
            status.modules.iter_mut().for_each(|module| module.summary = None);
            let changed = last.as_ref() != Some(&status);
            *last = Some(status);
            changed
        }
        Event::CatchesChanged { .. } | Event::BaitsChanged { .. } => true,
        _ => false,
    }
}

async fn serve_client(endpoint: Role, pipe: NamedPipeServer, context: ModuleContext) {
    let caller = Caller::of(&pipe);
    let service = std::env::current_exe().ok();
    let role = caller.role_on(endpoint, service.as_deref().and_then(Path::parent));
    let (read_half, mut writer) = tokio::io::split(pipe);
    let mut reader = BufReader::new(read_half);
    let mut frames = FrameReader::default();
    let mut events = context.events.subscribe();
    let mut introduced = false;
    let mut viewer = None;
    let mut last_status = None;

    loop {
        let outgoing = tokio::select! {
            frame = frames.read::<ClientMessage>(&mut reader) => match frame {
                Ok(Some(ClientMessage { id, request })) => {
                    let live = match request {
                        Request::Hello { .. } => Some(true),
                        Request::Watch { live } => Some(live),
                        _ => None,
                    };
                    let outcome = answer(role, request, &mut introduced, &caller, &context).await;
                    if let Some(live) = live && introduced && role != Role::Health {
                        viewer = live.then(|| viewer.take().unwrap_or_else(|| Viewer::new(&context)));
                    }
                    ServerMessage::Reply { id, outcome }
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::debug!("front end dropped: {e}");
                    break;
                }
            },
            event = events.recv(), if introduced => match event {
                Ok(event) if role != Role::Health && viewer.is_none() && !matters_in_tray(&event, &mut last_status) => continue,
                Ok(Event::StatusChanged { status }) => ServerMessage::Event {
                    event: Event::StatusChanged { status: role.visible(status) }
                },
                Ok(event) if role != Role::Health => ServerMessage::Event { event },
                Ok(_) => continue,
                // Reconnect through the opening handshake: the status alone
                // cannot restore missed history, apps, baits or DNS changes.
                Err(RecvError::Lagged(_)) => break,
                Err(RecvError::Closed) => break,
            },
        };
        if let Err(e) = write_frame(&mut writer, &outgoing).await {
            tracing::debug!("front end dropped: {e}");
            break;
        }
    }
}

async fn answer(
    role: Role,
    request: Request,
    introduced: &mut bool,
    caller: &Caller,
    context: &ModuleContext,
) -> Outcome {
    if context.stopping.load(std::sync::atomic::Ordering::Acquire) {
        return Outcome::Error(ProtoError::Internal("The service is stopping".into()));
    }
    if !role.accepts(&request) {
        tracing::info!(pid = caller.pid, path = ?caller.path, ?role, "not allowed without an administrator: {request:?}");
        return Outcome::Error(ProtoError::NeedsAdmin("Administrator access required.".into()));
    }
    match request {
        Request::Hello {
            client,
            protocol_version,
        } => {
            if protocol_version != PROTOCOL_VERSION {
                return Outcome::Error(ProtoError::VersionMismatch(format!(
                    "{client} speaks protocol {protocol_version}, the service speaks {PROTOCOL_VERSION}"
                )));
            }
            tracing::info!(%client, "front end connected");
            *introduced = true;
            Outcome::Ok(Response::Hello {
                service_version: env!("CARGO_PKG_VERSION").into(),
                protocol_version: PROTOCOL_VERSION,
                full_view: role != Role::Health,
            })
        }
        _ if !*introduced => Outcome::Error(ProtoError::NotIntroduced("send hello before anything else".into())),
        Request::GetStatus | Request::Watch { .. } => Outcome::Ok(Response::Status {
            status: role.visible(context.status.snapshot()),
        }),
        other => match context.modules.iter().find_map(|module| module.handle(&other)) {
            Some(reply) => reply.await,
            None => Outcome::Error(ProtoError::Internal(format!("not yet implemented: {other:?}"))),
        },
    }
}

/// An endpoint security descriptor, freed on drop.
struct PipeSecurity {
    descriptor: PSECURITY_DESCRIPTOR,
}

// SAFETY: the descriptor is immutable after creation and only read by the OS.
unsafe impl Send for PipeSecurity {}
unsafe impl Sync for PipeSecurity {}

impl PipeSecurity {
    fn new(role: Role) -> anyhow::Result<Self> {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: valid constant SDDL string and an out pointer we own.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                role.endpoint().1,
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }
        .context("building the pipe's access rules")?;
        Ok(PipeSecurity { descriptor })
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descriptor.0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.descriptor.0)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::windows::named_pipe::ClientOptions;

    #[test]
    fn the_app_needs_an_administrator_only_to_weaken_protection() {
        let path = || "x".to_owned();
        for request in [
            Request::SetShieldEnabled { enabled: false },
            Request::SetBaitEnabled { id: path(), enabled: false },
            Request::SetAllBaitsEnabled { enabled: false },
            Request::SetAgentsEnabled { enabled: true },
            Request::SetAppBlocked { path: path(), blocked: false },
            Request::SetSiteAllowed { domain: path(), allowed: true },
            Request::ResolveCatch { id: 1, action: CatchAction::Allow },
            Request::ResolveCatch { id: 1, action: CatchAction::UnfreezeOnce },
        ] {
            assert!(!Role::App.accepts(&request), "{request:?}");
            assert!(Role::Admin.accepts(&request));
        }
        for request in [
            Request::ListCatches,
            Request::SetShieldEnabled { enabled: true },
            Request::SetAgentsEnabled { enabled: false },
            Request::RevokeTrust { path: path(), sha256: None },
            Request::ResolveCatch { id: 1, action: CatchAction::Remove },
        ] {
            assert!(Role::App.accepts(&request), "{request:?}");
            assert!(!Role::Health.accepts(&request));
        }
    }

    #[test]
    fn only_a_program_in_the_service_folder_is_the_app() {
        let dir = std::env::temp_dir();
        let service = Some(dir.as_path());
        let role = |path: Option<PathBuf>, endpoint| Caller { pid: 9, path }.role_on(endpoint, service);
        assert_eq!(role(Some(dir.join("carbon.exe")), Role::Health), Role::App);
        assert_eq!(role(Some(dir.join("sub").join("carbon.exe")), Role::Health), Role::Health);
        assert_eq!(role(None, Role::Health), Role::Health);
        assert_eq!(role(None, Role::Admin), Role::Admin);
    }

    #[tokio::test]
    async fn the_caller_is_the_program_that_connected() {
        let name = format!(r"\\.\pipe\carbon-test-{}", std::process::id());
        let server = ServerOptions::new().create(&name).unwrap();
        let _client = ClientOptions::new().open(&name).unwrap();
        server.connect().await.unwrap();

        let caller = Caller::of(&server);
        assert_eq!(caller.pid, std::process::id());
        let exe = std::env::current_exe().unwrap();
        assert!(caller.is_app(exe.parent()));
    }

    #[test]
    fn interactive_sessions_receive_only_redacted_health() {
        assert!(Role::Health.accepts(&Request::GetStatus));
        for request in [
            Request::ListApps,
            Request::ListCatches,
            Request::CheckBaits,
            Request::GetShield,
        ] {
            assert!(!Role::Health.accepts(&request));
            assert!(Role::Admin.accepts(&request));
        }
        use carbon_proto::{ModuleHealth, ModuleState, Protection, ServiceStatus};
        let status = ServiceStatus {
            service_version: "test".into(),
            started_at: 1,
            review_needed: false,
            protection: Protection::AtRisk,
            modules: vec![ModuleHealth {
                id: "guard".into(),
                name: "Guard".into(),
                state: ModuleState::Failed {
                    reason: "private details".into(),
                },
                summary: Some("private detail".into()),
            }],
            av_status: None,
        };
        let public = Role::Health.visible(status);
        assert!(public.modules[0].summary.is_none());
        assert!(!format!("{public:?}").contains("private"));
    }
}
