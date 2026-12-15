//! The named pipe server. Each connected front end gets its own task that
//! answers requests and forwards status changes.

use std::ffi::c_void;

use anyhow::Context;
use carbon_proto::io::{FrameReader, write_frame};
use carbon_proto::{
    ClientMessage, Event, Outcome, PIPE_NAME, PROTOCOL_VERSION, ProtoError, Request, Response, STATUS_PIPE,
    ServerMessage,
};
use tokio::io::BufReader;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::broadcast::error::RecvError;
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::core::w;

use crate::modules::ModuleContext;

// The role follows the kernel-checked endpoint, never a field from a client.
// Private snapshots, actions and history stay on the admin-only pipe.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Health,
}

impl Role {
    fn endpoint(self) -> (&'static str, windows::core::PCWSTR) {
        match self {
            Self::Admin => (PIPE_NAME, w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)")),
            Self::Health => (STATUS_PIPE, w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)")),
        }
    }

    fn accepts(self, request: &Request) -> bool {
        self == Self::Admin || matches!(request, Request::Hello { .. } | Request::GetStatus)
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

async fn serve_client(role: Role, pipe: NamedPipeServer, context: ModuleContext) {
    let (read_half, mut writer) = tokio::io::split(pipe);
    let mut reader = BufReader::new(read_half);
    let mut frames = FrameReader::default();
    let mut events = context.events.subscribe();
    let mut introduced = false;

    loop {
        let outgoing = tokio::select! {
            frame = frames.read::<ClientMessage>(&mut reader) => match frame {
                Ok(Some(ClientMessage { id, request })) => ServerMessage::Reply {
                    id,
                    outcome: answer(role, request, &mut introduced, &context).await,
                },
                Ok(None) => break,
                Err(e) => {
                    tracing::debug!("front end dropped: {e}");
                    break;
                }
            },
            event = events.recv(), if introduced => match event {
                Ok(Event::StatusChanged { status }) => ServerMessage::Event {
                    event: Event::StatusChanged { status: role.visible(status) }
                },
                Ok(event) if role == Role::Admin => ServerMessage::Event { event },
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

async fn answer(role: Role, request: Request, introduced: &mut bool, context: &ModuleContext) -> Outcome {
    if context.stopping.load(std::sync::atomic::Ordering::Acquire) {
        return Outcome::Error(ProtoError::Internal("The service is stopping".into()));
    }
    if !role.accepts(&request) {
        return Outcome::Error(ProtoError::Invalid("Administrator access required.".into()));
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
            })
        }
        _ if !*introduced => Outcome::Error(ProtoError::NotIntroduced("send hello before anything else".into())),
        Request::GetStatus => Outcome::Ok(Response::Status {
            status: role.visible(context.status.snapshot()),
        }),
        other => match context.modules.iter().find_map(|module| module.handle(&other)) {
            Some(reply) => reply.await,
            None => Outcome::Error(ProtoError::Internal(format!("nothing handles {other:?}"))),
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
        };
        let public = Role::Health.visible(status);
        assert!(public.modules[0].summary.is_none());
        assert!(!format!("{public:?}").contains("private"));
    }
}
