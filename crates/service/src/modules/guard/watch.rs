//! Listens to every file open on the PC through Event Tracing for Windows and
//! reports the ones that hit a bait.
//!
//! The Microsoft-Windows-Kernel-File provider reports each open with the
//! kernel's path and the process that asked. Needs administrator rights,
//! which the service has.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ferrisetw::parser::Parser;
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::trace::UserTrace;
use ferrisetw::{EventRecord, SchemaLocator};
use tokio::sync::mpsc::UnboundedSender;
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES,
};
use windows::core::HSTRING;

use crate::modules::baits::index::{BaitHit, BaitIndex};

const KERNEL_FILE: &str = "edd08927-9cc4-4e65-b970-c2560fb5c289";
/// KERNEL_FILE_KEYWORD_CREATE: file opens and creations.
const KEYWORD_CREATE: u64 = 0x80;
/// The Create event, which carries `FileName`.
const EVENT_CREATE: u16 = 12;
const SESSION: &str = "Carbon Bait Guard";

/// A process opened a bait file.
#[derive(Debug)]
pub struct Touch {
    pub pid: u32,
    pub hit: Arc<BaitHit>,
}

/// Every event the session delivered, for `carbon-svc baits watch`.
pub static EVENTS_SEEN: AtomicU64 = AtomicU64::new(0);
/// Events whose file name could not be read.
pub static EVENTS_UNREADABLE: AtomicU64 = AtomicU64::new(0);

/// Starts the session. Dropping the returned trace stops it.
///
/// `show`: development aid. Prints every file event whose path contains
/// this text, of any event id, to see what Windows actually reports.
pub fn start(index: Arc<BaitIndex>, sink: UnboundedSender<Touch>, show: Option<String>) -> anyhow::Result<UserTrace> {
    let own_pid = std::process::id();
    let mut provider = Provider::by_guid(KERNEL_FILE).any(KEYWORD_CREATE);
    if show.is_none() {
        provider = provider.add_filter(EventFilter::ByEventIds(vec![EVENT_CREATE]));
    }
    let provider = provider
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            EVENTS_SEEN.fetch_add(1, Ordering::Relaxed);
            let pid = record.process_id();
            let Ok(schema) = locator.event_schema(record) else {
                EVENTS_UNREADABLE.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let parser = Parser::create(record, &schema);
            let Ok(name) = parser.try_parse::<String>("FileName") else {
                EVENTS_UNREADABLE.fetch_add(1, Ordering::Relaxed);
                return;
            };
            if let Some(text) = &show
                && name.to_lowercase().contains(text.as_str())
            {
                println!("event {} pid {pid}: {name}", record.event_id());
            }
            if pid == own_pid || record.event_id() != EVENT_CREATE {
                return;
            }
            if let Some(hit) = index.lookup(&name.to_lowercase()) {
                let _ = sink.send(Touch { pid, hit });
            }
        })
        .build();

    stop_leftover_session();
    UserTrace::new()
        .named(SESSION.to_owned())
        .enable(provider)
        .start_and_process()
        .map_err(|e| anyhow::anyhow!("cannot start watching file opens: {e:?}"))
}

/// ETW sessions outlive the process that started them. If Carbon was closed
/// abruptly, its session is still there and a new one with the same name
/// cannot start, so stop the old one first.
fn stop_leftover_session() {
    // The properties block must have room for the session name after it.
    #[repr(C)]
    struct Block {
        properties: EVENT_TRACE_PROPERTIES,
        names: [u16; 1024],
    }
    let mut block = Block { properties: EVENT_TRACE_PROPERTIES::default(), names: [0; 1024] };
    block.properties.Wnode.BufferSize = size_of::<Block>() as u32;
    block.properties.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    // SAFETY: `block` is a properly sized, zeroed EVENT_TRACE_PROPERTIES
    // followed by room for the name, as ControlTraceW requires.
    let status = unsafe {
        ControlTraceW(CONTROLTRACE_HANDLE { Value: 0 }, &HSTRING::from(SESSION), &mut block.properties, EVENT_TRACE_CONTROL_STOP)
    };
    if status.0 == 0 {
        tracing::info!("stopped a file watch session left over from an earlier run");
    }
}
