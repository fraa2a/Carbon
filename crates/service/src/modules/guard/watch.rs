//! Listens to every file open on the PC through Event Tracing for Windows and
//! reports the ones that hit a bait.
//!
//! The Microsoft-Windows-Kernel-File provider reports each open with the
//! kernel's path and the process that asked. Later writes, deletes and
//! renames name only the open file object, so the bait opens are remembered
//! by it. Needs administrator rights, which the service has.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};

use ferrisetw::parser::{Parser, Pointer};
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::trace::UserTrace;
use ferrisetw::{EventRecord, SchemaLocator};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES,
};
use windows::core::HSTRING;

use crate::modules::baits::index::{BaitHit, BaitIndex};
use crate::modules::guard::correlation::{self, SignalCategory};

const KERNEL_FILE: &str = "edd08927-9cc4-4e65-b970-c2560fb5c289";
/// KERNEL_FILE_KEYWORD_CREATE: file opens and creations.
const KEYWORD_CREATE: u64 = 0x80;
/// KERNEL_FILE_KEYWORD_FILEIO: operations on open files.
const KEYWORD_FILEIO: u64 = 0x20;
/// KERNEL_FILE_KEYWORD_WRITE.
const KEYWORD_WRITE: u64 = 0x200;
/// The Create event, which carries `FileName`.
const EVENT_CREATE: u16 = 12;
const EVENT_WRITE: u16 = 16;
const EVENT_SET_INFORMATION: u16 = 17;
const EVENT_SET_DELETE: u16 = 18;
const EVENT_RENAME: u16 = 19;
const SESSION: &str = "Carbon Bait Guard";

/// A process opened or changed a bait file.
#[derive(Debug)]
pub struct Touch {
    pub pid: u32,
    pub hit: Arc<BaitHit>,
    /// It wrote, truncated, deleted or renamed the file, or opened it to.
    pub is_write_or_delete: bool,
    /// Monotonic timestamp when the ETW callback received the event.
    pub received_at: std::time::Instant,
}

/// A process accessed a sensitive non-bait path (browser sessions, wallets,
/// password managers, developer secrets, staging archives, persistence).
#[derive(Debug)]
pub struct BehaviorTouch {
    pub pid: u32,
    pub category: SignalCategory,
    pub path: String,
    pub is_write_or_delete: bool,
    pub received_at: std::time::Instant,
}

/// Bait files that are open, by file object.
#[derive(Default)]
struct OpenBaits(HashMap<usize, OpenBait>);

struct OpenBait {
    hit: Arc<BaitHit>,
    /// One change per open is enough to report.
    change_reported: bool,
}

impl OpenBaits {
    /// Every open goes through here: Windows reuses file objects, and one
    /// that now is another file must be forgotten.
    fn opened(&mut self, object: usize, hit: Option<Arc<BaitHit>>, changes: bool) {
        match hit {
            Some(hit) => {
                self.0.insert(object, OpenBait { hit, change_reported: changes });
            }
            None => {
                self.0.remove(&object);
            }
        }
    }

    /// The bait behind `object`, the first time it is changed.
    fn changed(&mut self, object: usize) -> Option<Arc<BaitHit>> {
        let open = self.0.get_mut(&object)?;
        (!std::mem::replace(&mut open.change_reported, true)).then(|| open.hit.clone())
    }
}

/// Whether an open replaces the file's content or deletes it on close. The
/// top byte of `options` is the create disposition.
fn create_changes(options: u32) -> bool {
    const SUPERSEDE: u32 = 0;
    const OVERWRITE: u32 = 4;
    const OVERWRITE_IF: u32 = 5;
    const DELETE_ON_CLOSE: u32 = 0x1000;
    matches!(options >> 24, SUPERSEDE | OVERWRITE | OVERWRITE_IF) || options & DELETE_ON_CLOSE != 0
}

/// Whether a `SetInformation` class renames, links, deletes or resizes.
fn information_changes(class: u32) -> bool {
    // Rename, Link, Disposition, Allocation, EndOfFile and the Ex forms.
    matches!(class, 10 | 11 | 13 | 19 | 20 | 64 | 65 | 72)
}

/// Every event the session delivered, for `carbon-svc baits watch`.
pub static EVENTS_SEEN: AtomicU64 = AtomicU64::new(0);
/// Events whose file name could not be read.
pub static EVENTS_UNREADABLE: AtomicU64 = AtomicU64::new(0);

/// Snapshot of Windows ETW kernel session counters from `EVENT_TRACE_PROPERTIES`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EtwSessionStats {
    pub active: bool,
    pub events_lost: u32,
    pub real_time_buffers_lost: u32,
    pub log_buffers_lost: u32,
    pub buffers_written: u32,
}

/// Queries live ETW session health directly from Windows via `ControlTraceW`.
pub fn query_session_stats() -> EtwSessionStats {
    #[repr(C)]
    struct Block {
        properties: EVENT_TRACE_PROPERTIES,
        names: [u16; 1024],
    }
    let mut block = Block { properties: EVENT_TRACE_PROPERTIES::default(), names: [0; 1024] };
    block.properties.Wnode.BufferSize = size_of::<Block>() as u32;
    block.properties.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    // SAFETY: `block` is a properly sized, zeroed EVENT_TRACE_PROPERTIES
    // followed by room for the session name, as ControlTraceW requires.
    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            &HSTRING::from(SESSION),
            &mut block.properties,
            EVENT_TRACE_CONTROL_QUERY,
        )
    };
    if status.0 != 0 {
        return EtwSessionStats { active: false, ..Default::default() };
    }
    EtwSessionStats {
        active: true,
        events_lost: block.properties.EventsLost,
        real_time_buffers_lost: block.properties.RealTimeBuffersLost,
        log_buffers_lost: block.properties.LogBuffersLost,
        buffers_written: block.properties.BuffersWritten,
    }
}

/// Starts the session. Dropping the returned trace stops it.
///
/// `show`: development aid. Prints every file event whose path contains
/// this text, of any event id, to see what Windows actually reports.
pub fn start(
    index: Arc<BaitIndex>,
    sink: impl Fn(Touch) + Send + Sync + 'static,
    behavior_sink: Option<Arc<dyn Fn(BehaviorTouch) + Send + Sync>>,
    show: Option<String>,
) -> anyhow::Result<UserTrace> {
    let own_pid = std::process::id();
    let mut provider = Provider::by_guid(KERNEL_FILE).any(KEYWORD_CREATE | KEYWORD_FILEIO | KEYWORD_WRITE);
    if show.is_none() {
        let ids = vec![EVENT_CREATE, EVENT_WRITE, EVENT_SET_INFORMATION, EVENT_SET_DELETE, EVENT_RENAME];
        provider = provider.add_filter(EventFilter::ByEventIds(ids));
    }
    let open_baits = Mutex::new(OpenBaits::default());
    let provider = provider
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            EVENTS_SEEN.fetch_add(1, Ordering::Relaxed);
            let pid = record.process_id();
            let id = record.event_id();
            let mut open_baits = open_baits.lock().expect("open baits lock");
            // Writes are frequent: skip them while no bait is open.
            if show.is_none() && id != EVENT_CREATE && open_baits.0.is_empty() {
                return;
            }
            let Ok(schema) = locator.event_schema(record) else {
                EVENTS_UNREADABLE.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let parser = Parser::create(record, &schema);
            let object = parser.try_parse::<Pointer>("FileObject").map(|p| *p);
            if id == EVENT_CREATE {
                let Ok(name) = parser.try_parse::<String>("FileName") else {
                    EVENTS_UNREADABLE.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                let lower = name.to_lowercase();
                if let Some(text) = &show
                    && lower.contains(text.as_str())
                {
                    println!("event {id} pid {pid}: {name}");
                }
                let hit = index.lookup(&lower).filter(|_| pid != own_pid);
                let changes = parser.try_parse::<u32>("CreateOptions").is_ok_and(create_changes);
                if let Ok(object) = object {
                    open_baits.opened(object, hit.clone(), changes);
                }
                if let Some(hit) = hit {
                    sink(Touch {
                        pid,
                        hit,
                        is_write_or_delete: changes,
                        received_at: std::time::Instant::now(),
                    });
                } else if pid != own_pid
                    && let Some(bsink) = &behavior_sink
                    && let Some(category) = correlation::classify_sensitive_path(&lower, changes)
                {
                    bsink(BehaviorTouch {
                        pid,
                        category,
                        path: name,
                        is_write_or_delete: changes,
                        received_at: std::time::Instant::now(),
                    });
                }
                return;
            }
            let changes = match id {
                EVENT_WRITE | EVENT_SET_DELETE | EVENT_RENAME => true,
                EVENT_SET_INFORMATION => parser.try_parse::<u32>("InfoClass").is_ok_and(information_changes),
                _ => false,
            };
            if !changes || pid == own_pid {
                return;
            }
            if let Ok(object) = object
                && let Some(hit) = open_baits.changed(object)
            {
                if show.is_some() {
                    println!("event {id} pid {pid}: changed {}", hit.path.display());
                }
                sink(Touch {
                    pid,
                    hit,
                    is_write_or_delete: true,
                    received_at: std::time::Instant::now(),
                });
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_that_replace_or_delete_count_as_changes() {
        let open = |disposition: u32, options: u32| create_changes(disposition << 24 | options);
        // FILE_OPEN and FILE_OPEN_IF keep the content.
        assert!(!open(1, 0x60) && !open(3, 0x60));
        assert!(open(0, 0) && open(4, 0) && open(5, 0) && open(1, 0x1000));
    }

    #[test]
    fn a_change_is_reported_once_and_reused_objects_are_forgotten() {
        let hit = Arc::new(BaitHit { bait_id: "x".into(), title: "x".into(), path: "x".into() });
        let mut open = OpenBaits::default();
        open.opened(7, Some(hit.clone()), false);
        assert!(open.changed(7).is_some());
        assert!(open.changed(7).is_none());
        open.opened(7, Some(hit), false);
        open.opened(7, None, false);
        assert!(open.changed(7).is_none());
    }
}
