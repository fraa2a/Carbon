//! The Carbon desktop app.
//!
//! This crate only draws. All state comes from `carbon-client`; `view.rs`
//! turns it into texts and tones, and this file hands them to Slint and sends
//! button presses back as requests. A different front end would replace this
//! crate and keep everything else.

#![windows_subsystem = "windows"]

mod view;

use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use carbon_client::{AppState, CatchAction, ClientHandle, Request};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

slint::include_modules!();

/// How often "Checked 3 minutes ago" and the round bar are redrawn when
/// nothing else changes.
const CLOCK_TICK: Duration = Duration::from_secs(15);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let window = AppWindow::new()?;

    // The latest state, shared with the clock so it can redraw relative times.
    let latest: Arc<Mutex<Option<AppState>>> = Arc::default();

    let weak = window.as_weak();
    let store = latest.clone();
    // Kept alive for the whole run: dropping the last handle stops the client.
    let client = carbon_client::start("carbon-ui-slint", move |state| {
        *store.lock().expect("state lock") = Some(state.clone());
        let screen = view::Screen::from_state(state, unix_now());
        let _ = weak.upgrade_in_event_loop(move |window| show(&window, screen));
    })?;

    let clock = slint::Timer::default();
    let weak = window.as_weak();
    clock.start(slint::TimerMode::Repeated, CLOCK_TICK, move || {
        let (Some(window), Some(state)) = (weak.upgrade(), latest.lock().expect("state lock").clone()) else {
            return;
        };
        show(&window, view::Screen::from_state(&state, unix_now()));
    });

    let actions = client.clone();
    window.on_set_bait_enabled(move |id, enabled| {
        send(&actions, Request::SetBaitEnabled { id: id.into(), enabled });
    });
    let actions = client.clone();
    window.on_replant_bait(move |id| send(&actions, Request::ReplantBait { id: id.into() }));
    let actions = client.clone();
    window.on_check_now(move || send(&actions, Request::CheckBaits));
    let actions = client.clone();
    window.on_resolve_catch(move |id, remove| {
        let action = if remove { CatchAction::Remove } else { CatchAction::Allow };
        send(&actions, Request::ResolveCatch { id: id as u64, action });
    });
    let actions = client.clone();
    window.on_set_shield(move |enabled| send(&actions, Request::SetShieldEnabled { enabled }));
    let actions = client.clone();
    window.on_set_shield_list(move |id, enabled| {
        send(&actions, Request::SetShieldList { id: id.into(), enabled });
    });
    let actions = client.clone();
    window.on_allow_site(move |domain, allowed| {
        send(&actions, Request::SetSiteAllowed { domain: domain.into(), allowed });
    });
    let actions = client.clone();
    window.on_set_resolver(move |id| send(&actions, Request::SetShieldResolver { id: id.into() }));

    window.run()?;
    Ok(())
}

/// Fire and forget: the new state arrives as an event, so only failures
/// matter here.
fn send(client: &ClientHandle, request: Request) {
    client.request_with(request, |result| {
        if let Err(e) = result {
            eprintln!("request failed: {e}");
        }
    });
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn model<T: Clone + 'static>(rows: Vec<T>) -> ModelRc<T> {
    ModelRc::from(Rc::new(VecModel::from(rows)))
}

fn show(window: &AppWindow, screen: view::Screen) {
    window.set_headline(screen.headline.into());
    window.set_detail(screen.detail.into());
    window.set_tone(screen.tone as i32);
    window.set_service(screen.service.into());
    window.set_service_tone(screen.service_tone as i32);
    window.set_armed(screen.armed as i32);

    window.set_modules(model(
        screen
            .modules
            .into_iter()
            .map(|m| ModuleRow { name: m.name.into(), state: m.state.into(), tone: m.tone as i32 })
            .collect(),
    ));

    match screen.round {
        Some(round) => {
            window.set_has_round(true);
            window.set_round_when(round.when.into());
            window.set_round_elapsed(round.elapsed);
            window.set_stations(model(
                round
                    .stations
                    .into_iter()
                    .map(|g| StationGroup {
                        label: g.label.into(),
                        count: g.count.into(),
                        marks: model(g.marks.into_iter().map(|m| m as i32).collect()),
                    })
                    .collect(),
            ));
        }
        None => window.set_has_round(false),
    }

    match screen.alert {
        Some(alert) => {
            window.set_alert_bait(alert.bait_id.into());
            window.set_alert_title(alert.title.into());
            window.set_alert_detail(alert.detail.into());
        }
        None => window.set_alert_bait(SharedString::new()),
    }

    match screen.catch_alert {
        Some(alert) => {
            window.set_catch_title(alert.title.into());
            window.set_catch_detail(alert.detail.into());
            window.set_catch_id(alert.id as i32);
        }
        None => window.set_catch_id(-1),
    }
    window.set_waiting(screen.waiting as i32);
    window.set_has_history(screen.history.is_some());
    window.set_history(model(
        screen
            .history
            .unwrap_or_default()
            .into_iter()
            .map(|c| CatchRow {
                id: c.id as i32,
                process: c.process.into(),
                what: c.what.into(),
                path: c.path.into(),
                state: c.state.into(),
                tone: c.tone as i32,
                waiting: c.waiting,
                removed: c.removed,
                note: c.note.into(),
            })
            .collect(),
    ));

    show_shield(window, screen.shield);

    window.set_has_baits(screen.baits.is_some());
    window.set_baits(model(
        screen
            .baits
            .unwrap_or_default()
            .into_iter()
            .map(|b| BaitRow {
                id: b.id.into(),
                section: b.section.into(),
                title: b.title.into(),
                blurb: b.blurb.into(),
                location: b.location.into(),
                state: b.state.into(),
                mark: b.mark as i32,
                tone: b.tone as i32,
                enabled: b.enabled,
                changed: b.changed,
                warning: b.warning.into(),
            })
            .collect(),
    ));
}

fn show_shield(window: &AppWindow, shield: Option<view::ShieldView>) {
    window.set_has_shield(shield.is_some());
    let Some(shield) = shield else {
        window.set_shield_lists(model(Vec::new()));
        window.set_shield_recent(model(Vec::new()));
        window.set_shield_allowed(model(Vec::new()));
        window.set_shield_resolvers(model(Vec::new()));
        return;
    };
    window.set_shield_on(shield.on);
    window.set_shield_state(shield.state.into());
    window.set_shield_tone(shield.tone as i32);
    window.set_shield_blocked(shield.blocked.into());
    window.set_shield_lookups(shield.lookups.into());
    window.set_shield_share(shield.share);
    window.set_shield_lists(model(
        shield
            .lists
            .into_iter()
            .map(|l| ShieldListRow {
                id: l.id.into(),
                title: l.title.into(),
                blurb: l.blurb.into(),
                meta: l.meta.into(),
                enabled: l.enabled,
            })
            .collect(),
    ));
    window.set_shield_recent(model(
        shield.recent.into_iter().map(|b| BlockedRow { domain: b.domain.into(), detail: b.detail.into() }).collect(),
    ));
    window.set_shield_allowed(model(shield.allowed.into_iter().map(SharedString::from).collect()));
    window.set_shield_resolvers(model(
        shield
            .resolvers
            .into_iter()
            .map(|r| ResolverRow { id: r.id.into(), title: r.title.into(), blurb: r.blurb.into(), chosen: r.chosen })
            .collect(),
    ));
}
