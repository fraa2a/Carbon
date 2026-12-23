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
use ferrisetw::trace::{TraceProperties, UserTrace};
use ferrisetw::{EventRecord, SchemaLocator};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, ControlTraceW, EVENT_RECORD, EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_FLUSH,
    EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES,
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
/// How often [`flush`] should be called. On its own Windows hands over events
/// when a buffer fills or after a whole second. A shorter wait catches a thief
/// sooner but wakes the service more often.
pub const FLUSH_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

/// Room for bursts of file events: 2 MB at rest, up to 8 MB. Windows drops
/// events when every buffer is full.
const BUFFER_KB: u32 = 64;
const MIN_BUFFERS: u32 = 32;
const MAX_BUFFERS: u32 = 128;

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

/// A Create event read in place.
struct Create<'a> {
    object: usize,
    options: u32,
    /// UTF-16, little endian.
    name: &'a [u8],
}

/// Reads a Create event without the schema, as the provider's manifest lays
/// it out on 64-bit Windows. `None` for a version this does not know.
fn read_create(version: u8, data: &[u8]) -> Option<Create<'_>> {
    // Version 0: Irp, ThreadId, FileObject, then three u32. Version 1: Irp,
    // FileObject, a u32 ThreadId, then three u32. The name comes last.
    let (object, options, name) = match version {
        0 => (16, 24, 36),
        1 => (8, 20, 32),
        _ => return None,
    };
    let name = data.get(name..)?;
    let end = name.as_chunks::<2>().0.iter().position(|unit| *unit == [0, 0])? * 2;
    Some(Create {
        object: u64::from_le_bytes(data.get(object..object + 8)?.try_into().ok()?) as usize,
        options: u32::from_le_bytes(data.get(options..options + 4)?.try_into().ok()?),
        name: &name[..end],
    })
}

/// The same through the schema Windows provides, for layouts
/// [`read_create`] does not know: file object, options and name.
fn parse_create(record: &EventRecord, locator: &SchemaLocator) -> Option<(usize, u32, Vec<u8>)> {
    let schema = locator.event_schema(record).ok()?;
    let parser = Parser::create(record, &schema);
    let name = parser.try_parse::<String>("FileName").ok()?;
    let object = parser.try_parse::<Pointer>("FileObject").map_or(0, |p| *p);
    let options = parser.try_parse::<u32>("CreateOptions").unwrap_or(1 << 24);
    Some((object, options, name.encode_utf16().flat_map(u16::to_le_bytes).collect()))
}

/// The bytes that follow an event's header.
fn event_data(record: &EventRecord) -> &[u8] {
    const HEADER_32_BIT: u16 = 0x20;
    if cfg!(not(target_pointer_width = "64")) || record.event_flags() & HEADER_32_BIT != 0 {
        return &[];
    }
    // SAFETY: EventRecord is a transparent wrapper over Windows' EVENT_RECORD,
    // which is valid with its data for as long as the callback runs.
    unsafe {
        let raw = &*std::ptr::from_ref(record).cast::<EVENT_RECORD>();
        if raw.UserData.is_null() {
            return &[];
        }
        std::slice::from_raw_parts(raw.UserData.cast(), usize::from(raw.UserDataLength))
    }
}

fn utf16(name: &[u8]) -> String {
    let units: Vec<u16> = name.as_chunks::<2>().0.iter().map(|unit| u16::from_le_bytes(*unit)).collect();
    String::from_utf16_lossy(&units)
}

/// Writes `name` in lowercase into `lower`, which is reused between events.
fn lowercase(name: &[u8], lower: &mut String) {
    lower.clear();
    let units = name.as_chunks::<2>().0;
    if units.iter().all(|unit| unit[1] == 0 && unit[0] < 0x80) {
        lower.extend(units.iter().map(|unit| unit[0].to_ascii_lowercase() as char));
    } else {
        lower.push_str(&utf16(name).to_lowercase());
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

/// Asks Windows to do `operation` with the session. Returns the session as it
/// is, or `None` when it is not running.
fn control(operation: EVENT_TRACE_CONTROL) -> Option<EVENT_TRACE_PROPERTIES> {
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
    // followed by room for the session name, as ControlTraceW requires.
    let status =
        unsafe { ControlTraceW(CONTROLTRACE_HANDLE { Value: 0 }, &HSTRING::from(SESSION), &mut block.properties, operation) };
    (status.0 == 0).then_some(block.properties)
}

/// Queries live ETW session health directly from Windows via `ControlTraceW`.
pub fn query_session_stats() -> EtwSessionStats {
    let Some(session) = control(EVENT_TRACE_CONTROL_QUERY) else { return EtwSessionStats::default() };
    EtwSessionStats {
        active: true,
        events_lost: session.EventsLost,
        real_time_buffers_lost: session.RealTimeBuffersLost,
        log_buffers_lost: session.LogBuffersLost,
        buffers_written: session.BuffersWritten,
    }
}

/// Has Windows hand over the events it is still holding.
pub fn flush() {
    control(EVENT_TRACE_CONTROL_FLUSH);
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
    let state = Mutex::new((OpenBaits::default(), String::new()));
    let provider = provider
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            EVENTS_SEEN.fetch_add(1, Ordering::Relaxed);
            let pid = record.process_id();
            let id = record.event_id();
            let mut state = state.lock().expect("open baits lock");
            let (open_baits, lower) = &mut *state;
            // Writes are frequent: skip them while no bait is open.
            if show.is_none() && id != EVENT_CREATE && open_baits.0.is_empty() {
                return;
            }
            if id == EVENT_CREATE {
                let parsed;
                let create = match read_create(record.version(), event_data(record)) {
                    Some(create) => create,
                    None => {
                        parsed = parse_create(record, locator);
                        let Some((object, options, name)) = &parsed else {
                            EVENTS_UNREADABLE.fetch_add(1, Ordering::Relaxed);
                            return;
                        };
                        Create { object: *object, options: *options, name }
                    }
                };
                lowercase(create.name, lower);
                if let Some(text) = &show
                    && lower.contains(text.as_str())
                {
                    println!("event {id} pid {pid}: {}", utf16(create.name));
                }
                let hit = index.lookup(lower).filter(|_| pid != own_pid);
                let changes = create_changes(create.options);
                open_baits.opened(create.object, hit.clone(), changes);
                if let Some(hit) = hit {
                    sink(Touch {
                        pid,
                        hit,
                        is_write_or_delete: changes,
                        received_at: std::time::Instant::now(),
                    });
                } else if pid != own_pid
                    && let Some(bsink) = &behavior_sink
                    && let Some(category) = correlation::classify_sensitive_path(lower, changes)
                {
                    bsink(BehaviorTouch {
                        pid,
                        category,
                        path: utf16(create.name),
                        is_write_or_delete: changes,
                        received_at: std::time::Instant::now(),
                    });
                }
                return;
            }
            let Ok(schema) = locator.event_schema(record) else {
                EVENTS_UNREADABLE.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let parser = Parser::create(record, &schema);
            let object = parser.try_parse::<Pointer>("FileObject").map(|p| *p);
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
        .set_trace_properties(TraceProperties {
            buffer_size: BUFFER_KB,
            min_buffer: MIN_BUFFERS,
            max_buffer: MAX_BUFFERS,
            ..TraceProperties::default()
        })
        .enable(provider)
        .start_and_process()
        .map_err(|e| anyhow::anyhow!("cannot start watching file opens: {e:?}"))
}

/// ETW sessions outlive the process that started them. If Carbon was closed
/// abruptly, its session is still there and a new one with the same name
/// cannot start, so stop the old one first.
fn stop_leftover_session() {
    if control(EVENT_TRACE_CONTROL_STOP).is_some() {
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

    /// Needs administrator, and takes over the session of a running Carbon, so
    /// only the checks on GitHub run it.
    #[test]
    #[ignore = "watches this PC"]
    fn live_opens_and_changes_arrive() {
        let bait = std::env::temp_dir().join(format!("Carbon-Live-Bait-{}.txt", std::process::id()));
        std::fs::write(&bait, "bait").unwrap();
        let index = Arc::new(BaitIndex::default());
        index.replace(vec![(bait.clone(), "live".into(), "Live".into())]);
        let (sender, touches) = std::sync::mpsc::channel();
        let trace = start(index, move |touch| drop(sender.send(touch)), None, None).unwrap();
        std::thread::spawn(|| {
            loop {
                std::thread::sleep(FLUSH_INTERVAL);
                flush();
            }
        });
        std::thread::sleep(std::time::Duration::from_secs(2));

        for (command, changes) in [("type", false), ("del", true)] {
            let started = std::time::Instant::now();
            let mut child = std::process::Command::new("cmd").args(["/c", command]).arg(&bait).spawn().unwrap();
            let pid = child.id();
            let touch = std::iter::from_fn(|| touches.recv_timeout(std::time::Duration::from_secs(5)).ok())
                .find(|touch| touch.pid == pid && touch.is_write_or_delete == changes)
                .expect(command);
            println!("{command}: reported {:?} after the program was started", touch.received_at - started);
            child.wait().unwrap();
        }
        assert_eq!(EVENTS_UNREADABLE.load(Ordering::Relaxed), 0);
        drop(trace);
        assert!(!query_session_stats().active);
    }

    #[test]
    fn reads_create_events_of_both_versions() {
        let name: Vec<u8> = "\\Device\\Città\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let new = [&1u64.to_le_bytes()[..], &7u64.to_le_bytes(), &[9; 4], &0x1000u32.to_le_bytes(), &[0; 8], &name].concat();
        let old = [&[1; 16][..], &7u64.to_le_bytes(), &0x1000u32.to_le_bytes(), &[0; 8], &name].concat();
        for (version, data) in [(1, new), (0, old)] {
            let create = read_create(version, &data).unwrap();
            assert_eq!((create.object, create.options), (7, 0x1000));
            let mut lower = String::from("left over");
            lowercase(create.name, &mut lower);
            assert_eq!(lower, r"\device\città");
            assert!((0..data.len()).all(|n| read_create(version, &data[..n]).is_none()));
        }
        assert!(read_create(2, &[0; 64]).is_none());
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
