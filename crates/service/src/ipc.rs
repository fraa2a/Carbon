//! The named pipe server. Each connected front end gets its own task that
//! answers requests and forwards status changes.

use std::ffi::c_void;

use anyhow::Context;
use carbon_proto::io::{FrameReader, write_frame};
use carbon_proto::{
    ClientMessage, Event, Outcome, PIPE_NAME, PROTOCOL_VERSION, ProtoError, Request, Response,
    ServerMessage,
};
use tokio::io::BufReader;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::broadcast::error::RecvError;
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::core::w;

use crate::modules::ModuleContext;

/// Who may open the pipe: SYSTEM, administrators, the pipe's owner (so the
/// server can add instances), and the user signed in at the screen. Nobody
/// over the network.
const PIPE_SDDL: windows::core::PCWSTR = w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;GRGW;;;IU)");

pub struct Listener {
    next: NamedPipeServer,
    security: PipeSecurity,
}

impl Listener {
    /// Creates the first pipe instance. Failing when the name is already
    /// taken stops another program from posing as the service.
    pub fn bind() -> anyhow::Result<Self> {
        let security = PipeSecurity::new()?;
        let next = create_instance(&security, true)
            .with_context(|| format!("cannot create {PIPE_NAME}; is another Carbon running?"))?;
        Ok(Listener { next, security })
    }

    pub async fn serve(mut self, context: ModuleContext) -> anyhow::Result<()> {
        loop {
            self.next.connect().await.context("waiting for a front end")?;
            let fresh = create_instance(&self.security, false).context("adding a pipe instance")?;
            let connected = std::mem::replace(&mut self.next, fresh);
            tokio::spawn(serve_client(connected, context.clone()));
        }
    }
}

fn create_instance(security: &PipeSecurity, first: bool) -> std::io::Result<NamedPipeServer> {
    let mut attributes = security.attributes();
    // SAFETY: `attributes` points at a security descriptor owned by
    // `security`, which outlives this call; the OS copies what it needs.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                PIPE_NAME,
                &mut attributes as *mut SECURITY_ATTRIBUTES as *mut c_void,
            )
    }
}

async fn serve_client(pipe: NamedPipeServer, context: ModuleContext) {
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
                    outcome: answer(request, &mut introduced, &context).await,
                },
                Ok(None) => break,
                Err(e) => {
                    tracing::debug!("front end dropped: {e}");
                    break;
                }
            },
            event = events.recv(), if introduced => match event {
                Ok(event) => ServerMessage::Event { event },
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

async fn answer(request: Request, introduced: &mut bool, context: &ModuleContext) -> Outcome {
    match request {
        Request::Hello { client, protocol_version } => {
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
        _ if !*introduced => {
            Outcome::Error(ProtoError::NotIntroduced("send hello before anything else".into()))
        }
        Request::GetStatus => Outcome::Ok(Response::Status { status: context.status.snapshot() }),
        other => match context.modules.iter().find_map(|module| module.handle(&other)) {
            Some(reply) => reply.await,
            None => Outcome::Error(ProtoError::Internal(format!("nothing handles {other:?}"))),
        },
    }
}

/// A security descriptor built from [`PIPE_SDDL`], freed on drop.
struct PipeSecurity {
    descriptor: PSECURITY_DESCRIPTOR,
}

// SAFETY: the descriptor is immutable after creation and only read by the OS.
unsafe impl Send for PipeSecurity {}
unsafe impl Sync for PipeSecurity {}

impl PipeSecurity {
    fn new() -> anyhow::Result<Self> {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: valid constant SDDL string and an out pointer we own.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PIPE_SDDL,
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
