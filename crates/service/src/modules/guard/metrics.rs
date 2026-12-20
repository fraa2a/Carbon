//! Containment latency instrumentation and rolling percentile summaries.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use carbon_proto::{LatencyBreakdown, LatencySummary};

const MAX_SAMPLES: usize = 256;

/// Tracks monotonic timestamps for a single Guard containment event.
#[derive(Debug, Clone)]
pub struct LatencyTracker {
    received_at: Instant,
    identified_at: Option<Instant>,
    decided_at: Option<Instant>,
    frozen_at: Option<Instant>,
    isolated_at: Option<Instant>,
    forensics_at: Option<Instant>,
}

impl LatencyTracker {
    pub fn from_received(received_at: Instant) -> Self {
        Self {
            received_at,
            identified_at: None,
            decided_at: None,
            frozen_at: None,
            isolated_at: None,
            forensics_at: None,
        }
    }

    pub fn mark_identified(&mut self) {
        self.identified_at.get_or_insert_with(Instant::now);
    }

    pub fn mark_decided(&mut self) {
        self.decided_at.get_or_insert_with(Instant::now);
    }

    pub fn mark_frozen(&mut self) {
        self.frozen_at.get_or_insert_with(Instant::now);
    }

    pub fn mark_isolated(&mut self) {
        self.isolated_at.get_or_insert_with(Instant::now);
    }

    pub fn mark_forensics(&mut self) {
        self.forensics_at.get_or_insert_with(Instant::now);
    }

    pub fn breakdown(&self) -> LatencyBreakdown {
        let elapsed_ms = |mark: Option<Instant>| {
            mark.map(|t| t.saturating_duration_since(self.received_at).as_millis() as u64)
        };
        LatencyBreakdown {
            event_to_identify_ms: elapsed_ms(self.identified_at),
            event_to_decision_ms: elapsed_ms(self.decided_at),
            event_to_freeze_ms: elapsed_ms(self.frozen_at),
            event_to_isolate_ms: elapsed_ms(self.isolated_at),
            event_to_forensics_ms: elapsed_ms(self.forensics_at),
        }
    }
}

/// Fixed-memory ring buffer of recent latency samples and lost-event counters.
#[derive(Default)]
pub struct MetricsBook {
    samples: Mutex<VecDeque<LatencyBreakdown>>,
    total_samples: AtomicU64,
    events_lost: AtomicU64,
}

impl MetricsBook {
    pub fn record(&self, breakdown: LatencyBreakdown) {
        let mut guard = self.samples.lock().expect("metrics lock");
        if guard.len() >= MAX_SAMPLES {
            guard.pop_front();
        }
        guard.push_back(breakdown);
        self.total_samples.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_events_lost(&self, count: u64) {
        if count > 0 {
            self.events_lost.fetch_add(count, Ordering::Relaxed);
        }
    }

    pub fn events_lost(&self) -> u64 {
        self.events_lost.load(Ordering::Relaxed)
    }

    pub fn summary(&self) -> LatencySummary {
        let guard = self.samples.lock().expect("metrics lock");
        let collect = |f: fn(&LatencyBreakdown) -> Option<u64>| -> Vec<u64> {
            let mut vals: Vec<u64> = guard.iter().filter_map(f).collect();
            vals.sort_unstable();
            vals
        };
        let decision = collect(|b| b.event_to_decision_ms);
        let freeze = collect(|b| b.event_to_freeze_ms);
        let isolate = collect(|b| b.event_to_isolate_ms);
        let forensics = collect(|b| b.event_to_forensics_ms);
        LatencySummary {
            samples: self.total_samples.load(Ordering::Relaxed),
            decision_p50_ms: percentile(&decision, 50),
            freeze_p50_ms: percentile(&freeze, 50),
            freeze_p95_ms: percentile(&freeze, 95),
            freeze_p99_ms: percentile(&freeze, 99),
            isolate_p95_ms: percentile(&isolate, 95),
            forensics_p95_ms: percentile(&forensics, 95),
            events_lost: self.events_lost(),
        }
    }
}

fn percentile(sorted: &[u64], pct: usize) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = ((sorted.len() * pct).div_ceil(100)).saturating_sub(1);
    sorted.get(rank.min(sorted.len() - 1)).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_percentiles_and_bounds_ring_buffer() {
        let book = MetricsBook::default();
        for i in 1..=300u64 {
            book.record(LatencyBreakdown {
                event_to_identify_ms: Some(1),
                event_to_decision_ms: Some(i),
                event_to_freeze_ms: Some(i * 2),
                event_to_isolate_ms: Some(i * 3),
                event_to_forensics_ms: Some(i * 4),
            });
        }
        book.add_events_lost(3);
        let s = book.summary();
        assert_eq!(s.samples, 300);
        assert_eq!(s.events_lost, 3);
        // Ring holds 45..=300 (256 items).
        assert_eq!(s.decision_p50_ms, Some(172));
        assert_eq!(s.freeze_p95_ms, Some(576));
        assert_eq!(s.freeze_p99_ms, Some(596));
    }

    #[test]
    fn tracker_records_monotonic_milestones() {
        let mut tracker = LatencyTracker::from_received(Instant::now());
        tracker.mark_identified();
        tracker.mark_decided();
        tracker.mark_frozen();
        tracker.mark_isolated();
        tracker.mark_forensics();
        let b = tracker.breakdown();
        assert!(b.event_to_identify_ms.is_some());
        assert!(b.event_to_decision_ms.is_some());
        assert!(b.event_to_freeze_ms.is_some());
        assert!(b.event_to_isolate_ms.is_some());
        assert!(b.event_to_forensics_ms.is_some());
    }
}
