//! Tells when file events are being lost and when that is over.

use std::time::{Duration, Instant};

/// How long without a loss before it counts as over.
const QUIET: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct Loss(Option<Episode>);

struct Episode {
    missed: u64,
    last: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Started,
    Grew,
    Ended { missed: u64 },
}

impl Loss {
    /// Takes in the events lost since the last call.
    pub fn update(&mut self, lost: u64, now: Instant) -> Option<Change> {
        match &mut self.0 {
            None if lost > 0 => {
                self.0 = Some(Episode { missed: lost, last: now });
                Some(Change::Started)
            }
            Some(episode) if lost > 0 => {
                episode.missed += lost;
                episode.last = now;
                Some(Change::Grew)
            }
            Some(episode) if now.duration_since(episode.last) >= QUIET => {
                let missed = episode.missed;
                self.0 = None;
                Some(Change::Ended { missed })
            }
            _ => None,
        }
    }

    pub fn reason(&self) -> Option<String> {
        let missed = self.0.as_ref()?.missed;
        Some(format!("Your baits are being watched, but Carbon missed some file activity while the PC was busy ({missed} events)."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loss_ends_after_a_quiet_minute() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut loss = Loss::default();
        assert_eq!(loss.update(0, at(0)), None);
        assert_eq!(loss.update(5, at(5)), Some(Change::Started));
        assert_eq!(loss.update(2, at(50)), Some(Change::Grew));
        assert_eq!(loss.update(0, at(105)), None);
        assert!(loss.reason().is_some());
        assert_eq!(loss.update(0, at(110)), Some(Change::Ended { missed: 7 }));
        assert!(loss.reason().is_none());
    }
}
