//! Own the adapter journal until the native operation finishes, even if its
//! Tokio caller is dropped. Shutdown closes admission before waiting.
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Default)]
pub(super) struct AdapterGate {
    writer: Mutex<()>,
    closing: AtomicBool,
}

impl AdapterGate {
    pub(super) fn run<T>(&self, f: impl FnOnce() -> T) -> Option<T> {
        let _writer = self.writer.lock().expect("adapter gate");
        (!self.closing.load(Ordering::Acquire)).then(f)
    }

    pub(super) fn close(&self, restore: impl FnOnce()) {
        self.closing.store(true, Ordering::Release);
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn slow_apply_drains_before_final_restore() {
        let gate = AdapterGate::default();
        let log = Mutex::new(vec![]);
        let started = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                gate.run(|| {
                    started.wait();
                    while !gate.closing.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                    log.lock().unwrap().push("apply");
                })
            });
            started.wait();
            gate.close(|| log.lock().unwrap().push("restore"));
        });
        assert!(gate.run(|| panic!("late worker")).is_none());
        assert_eq!(*log.lock().unwrap(), ["apply", "restore"]);
    }
}
