//! Only a confirmed native tray action can request an orderly service stop.
//! This policy is independent of Tauri, the service protocol and Windows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Readiness {
    Ready,
    NotConnected,
    ReviewRequired,
}

pub(crate) fn confirmed_exit(
    readiness: impl Fn() -> Readiness,
    confirm: impl FnOnce() -> bool,
    stop_and_verify: impl FnOnce() -> Result<(), String>,
) -> Result<bool, String> {
    let check = || -> Result<(), String> {
        match readiness() {
            Readiness::Ready => Ok(()),
            Readiness::NotConnected => Err(
                "Carbon is not connected to its service, so it cannot stop it. Closing the app alone leaves protection running.".into(),
            ),
            Readiness::ReviewRequired => Err("Resolve pending detections before stopping the service.".into()),
        }
    };
    check()?;
    if !confirm() {
        return Ok(false);
    }
    // A detection or session change can arrive while the dialog is open.
    check()?;
    stop_and_verify()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn only_a_confirmed_verified_stop_can_exit() {
        let ready = || Readiness::Ready;
        assert_eq!(confirmed_exit(ready, || false, || panic!("cancelled")), Ok(false));
        assert_eq!(confirmed_exit(ready, || true, || Err("timeout".into())), Err("timeout".into()));
        assert_eq!(confirmed_exit(ready, || true, || Ok(())), Ok(true));
    }

    #[test]
    fn a_lost_connection_or_a_new_detection_prevents_stop() {
        for reason in [Readiness::NotConnected, Readiness::ReviewRequired] {
            assert!(confirmed_exit(|| reason, || panic!("not available"), || panic!("not allowed")).is_err());
            let current = Cell::new(Readiness::Ready);
            assert!(confirmed_exit(
                || current.get(),
                || {
                    current.set(reason);
                    true
                },
                || panic!("state changed"),
            ).is_err());
        }
    }
}
