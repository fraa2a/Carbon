//! Bounded, priority-aware, coalescing event queue for Guard touches.
//!
//! Prevents unbounded memory growth under ETW event bursts, prioritizes
//! destructive/write events over reads, deduplicates pending `(pid, bait_id)`
//! pairs in O(1), and exposes explicit drop/depth metrics for health checks.

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

use super::watch::Touch;

const HIGH_CAPACITY: usize = 1024;
const NORMAL_CAPACITY: usize = 2048;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueStats {
    pub high_depth: usize,
    pub normal_depth: usize,
    pub total_depth: usize,
    pub enqueued: u64,
    pub coalesced: u64,
    pub dropped: u64,
}

#[derive(Default)]
struct Inner {
    high: VecDeque<Touch>,
    normal: VecDeque<Touch>,
    /// Coalesces duplicate `(pid, bait_id, is_write_or_delete)` while queued.
    pending_keys: HashSet<(u32, String, bool)>,
    closed: bool,
}

#[derive(Clone)]
pub struct TouchQueue {
    inner: Arc<Mutex<Inner>>,
    notify: Arc<Notify>,
    enqueued: Arc<AtomicU64>,
    coalesced: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    high_cap: usize,
    normal_cap: usize,
}

impl Default for TouchQueue {
    fn default() -> Self {
        Self::with_capacity(HIGH_CAPACITY, NORMAL_CAPACITY)
    }
}

impl TouchQueue {
    pub fn with_capacity(high_cap: usize, normal_cap: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner::default())),
            notify: Arc::new(Notify::new()),
            enqueued: Arc::new(AtomicU64::new(0)),
            coalesced: Arc::new(AtomicU64::new(0)),
            dropped: Arc::new(AtomicU64::new(0)),
            high_cap: high_cap.max(1),
            normal_cap: normal_cap.max(1),
        }
    }

    /// Pushes a touch into the bounded queue. Returns `true` if accepted or
    /// coalesced with an identical pending touch, `false` if dropped due to saturation.
    pub fn push(&self, touch: Touch) -> bool {
        let key = (touch.pid, touch.hit.bait_id.clone(), touch.is_write_or_delete);
        let mut inner = self.inner.lock().expect("touch queue lock");
        if inner.closed {
            return false;
        }
        if inner.pending_keys.contains(&key) {
            self.coalesced.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let accepted = if touch.is_write_or_delete {
            if inner.high.len() >= self.high_cap {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                false
            } else {
                inner.high.push_back(touch);
                true
            }
        } else if inner.normal.len() >= self.normal_cap {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            false
        } else {
            inner.normal.push_back(touch);
            true
        };
        if accepted {
            inner.pending_keys.insert(key);
            self.enqueued.fetch_add(1, Ordering::Relaxed);
            drop(inner);
            self.notify.notify_one();
        }
        accepted
    }

    /// Pops the next highest-priority touch, waiting asynchronously when empty.
    /// Returns `None` when closed and drained.
    pub async fn pop(&self) -> Option<Touch> {
        loop {
            let notified = self.notify.notified();
            {
                let mut inner = self.inner.lock().expect("touch queue lock");
                if let Some(touch) = inner.high.pop_front().or_else(|| inner.normal.pop_front()) {
                    let key = (touch.pid, touch.hit.bait_id.clone(), touch.is_write_or_delete);
                    inner.pending_keys.remove(&key);
                    return Some(touch);
                }
                if inner.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    pub fn close(&self) {
        let mut inner = self.inner.lock().expect("touch queue lock");
        inner.closed = true;
        drop(inner);
        self.notify.notify_waiters();
    }

    pub fn stats(&self) -> QueueStats {
        let inner = self.inner.lock().expect("touch queue lock");
        let high_depth = inner.high.len();
        let normal_depth = inner.normal.len();
        QueueStats {
            high_depth,
            normal_depth,
            total_depth: high_depth + normal_depth,
            enqueued: self.enqueued.load(Ordering::Relaxed),
            coalesced: self.coalesced.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Instant;

    use super::*;
    use crate::modules::baits::index::BaitHit;

    fn touch(pid: u32, bait: &str, write: bool) -> Touch {
        Touch {
            pid,
            hit: Arc::new(BaitHit {
                bait_id: bait.into(),
                title: bait.into(),
                path: PathBuf::from(bait),
            }),
            is_write_or_delete: write,
            received_at: Instant::now(),
        }
    }

    #[tokio::test]
    async fn prioritizes_writes_coalesces_duplicates_and_accounts_drops() {
        let q = TouchQueue::with_capacity(2, 2);
        assert!(q.push(touch(10, "a", false)));
        // Duplicate pending read is coalesced, not dropped or double-queued.
        assert!(q.push(touch(10, "a", false)));
        assert!(q.push(touch(11, "b", false)));
        // Normal queue is full (cap 2), so a 3rd distinct read is dropped.
        assert!(!q.push(touch(12, "c", false)));
        // High-priority write still succeeds and is popped first.
        assert!(q.push(touch(20, "w", true)));

        let stats = q.stats();
        assert_eq!(stats.coalesced, 1);
        assert_eq!(stats.dropped, 1);
        assert_eq!(stats.high_depth, 1);
        assert_eq!(stats.normal_depth, 2);

        let first = q.pop().await.unwrap();
        assert_eq!(first.pid, 20);
        assert!(first.is_write_or_delete);

        let second = q.pop().await.unwrap();
        assert_eq!(second.pid, 10);
        let third = q.pop().await.unwrap();
        assert_eq!(third.pid, 11);

        q.close();
        assert!(q.pop().await.is_none());
    }
}
