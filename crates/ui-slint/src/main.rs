//! The Carbon desktop app.
//!
//! This crate only draws. All state comes from `carbon-client`; `view.rs`
//! turns it into texts and tones, and this file hands them to Slint and sends
//! button presses back as requests. A different front end would replace this
//! crate and keep everything else.

#![windows_subsystem = "windows"]

mod shell;
mod view;

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use carbon_client::{AgentMode, AppState, CatchAction, ClientHandle, Request, Response};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel, Weak};

slint::include_modules!();

/// How often "Checked 3 minutes ago" and the round bar are redrawn when
/// nothing else changes.
const CLOCK_TICK: Duration = Duration::from_secs(15);

/// The newest catch already shown, so the window comes up once per catch.
static LAST_CATCH: AtomicI64 = AtomicI64::new(-1);

/// The tray icon is up, so closing the window only hides it.
static TRAY_READY: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// What the user typed in the apps page's search box, lowercased.
    static SEARCH: RefCell<String> = const { RefCell::new(String::new()) };
    /// The apps page's filter: 0 all, 1 online, 2 cut off.
    static FILTER: Cell<i32> = const { Cell::new(0) };
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let window = AppWindow::new()?;

    // A second launch only asks this one to show its window.
    let weak = window.as_weak();
    if !shell::claim_single_instance(move || {
        let _ = weak.upgrade_in_event_loop(|window| bring_up(&window));
    }) {
        return Ok(());
    }
    let start_in_tray = std::env::args().any(|arg| arg == shell::TRAY_FLAG);
    window.set_app_version(env!("CARGO_PKG_VERSION").into());
    window.set_start_with_windows(shell::starts_with_windows());

    // The latest state, shared with the clock so it can redraw relative times.
    let latest: Arc<Mutex<Option<AppState>>> = Arc::default();

    let weak = window.as_weak();
    let store = latest.clone();
    // Kept alive for the whole run: dropping the last handle stops the client.
    let client = carbon_client::start("carbon-ui-slint", move |state| {
        *store.lock().expect("state lock") = Some(state.clone());
        let screen = view::Screen::from_state(state, unix_now());
        let catch = screen.catch_alert.as_ref().map_or(-1, |alert| alert.line.id as i64);
        let _ = weak.upgrade_in_event_loop(move |window| {
            show(&window, screen);
            // A new program waiting for a decision brings the window up,
            // even from the tray.
            if catch >= 0 && LAST_CATCH.swap(catch, Ordering::Relaxed) != catch {
                window.set_page(0);
                bring_up(&window);
            }
        });
    })?;

    let clock = slint::Timer::default();
    let weak = window.as_weak();
    let clock_state = latest.clone();
    clock.start(slint::TimerMode::Repeated, CLOCK_TICK, move || {
        let (Some(window), Some(state)) = (weak.upgrade(), clock_state.lock().expect("state lock").clone()) else {
            return;
        };
        show(&window, view::Screen::from_state(&state, unix_now()));
    });

    // Every button press is a request; the new state arrives as an event, so
    // only a failure needs saying.
    let sender = || {
        let client = client.clone();
        let weak = window.as_weak();
        move |request| send(&client, weak.clone(), request)
    };
    let send_it = sender();
    window.on_set_bait_enabled(move |id, enabled| send_it(Request::SetBaitEnabled { id: id.into(), enabled }));
    let send_it = sender();
    window.on_replant_bait(move |id| send_it(Request::ReplantBait { id: id.into() }));
    let send_it = sender();
    window.on_check_now(move || send_it(Request::CheckBaits));
    let send_it = sender();
    window.on_resolve_catch(move |id, action| {
        // The numbers `CatchActions` in app.slint sends. Anything else must
        // not turn into trust.
        let action = match action {
            0 => CatchAction::Remove,
            1 => CatchAction::Kill,
            2 => CatchAction::UnfreezeOnce,
            3 => CatchAction::Allow,
            _ => return,
        };
        send_it(Request::ResolveCatch { id: id as u64, action });
    });
    let send_it = sender();
    window.on_set_shield(move |enabled| send_it(Request::SetShieldEnabled { enabled }));
    let send_it = sender();
    window.on_set_shield_list(move |id, enabled| send_it(Request::SetShieldList { id: id.into(), enabled }));
    let send_it = sender();
    window.on_allow_site(move |domain, allowed| send_it(Request::SetSiteAllowed { domain: domain.into(), allowed }));
    let send_it = sender();
    window.on_set_resolver(move |id| send_it(Request::SetShieldResolver { id: id.into() }));
    let send_it = sender();
    window.on_set_app_blocked(move |path, blocked| send_it(Request::SetAppBlocked { path: path.into(), blocked }));
    let send_it = sender();
    window.on_set_agents_enabled(move |enabled| send_it(Request::SetAgentsEnabled { enabled }));
    let send_it = sender();
    window.on_set_agent_enabled(move |id, enabled| send_it(Request::SetAgentEnabled { id: id.into(), enabled }));
    let send_it = sender();
    window.on_set_agent_mode(move |strict| {
        let mode = if strict { AgentMode::Strict } else { AgentMode::Permissive };
        send_it(Request::SetAgentMode { mode });
    });
    let send_it = sender();
    window.on_revoke_trust(move |path, sha256| {
        let sha256 = (!sha256.is_empty()).then(|| sha256.into());
        send_it(Request::RevokeTrust { path: path.into(), sha256 });
    });

    let actions = client.clone();
    let weak = window.as_weak();
    window.on_run_safe_test(move || {
        let Some(window) = weak.upgrade() else { return };
        window.set_testing(true);
        window.set_notice(SharedString::new());
        let weak = weak.clone();
        actions.request_with(Request::RunSafeTest, move |result| {
            let (tone, text) = match result {
                Ok(Response::SafeTest { triggered: true, detail }) => (view::Tone::Good, format!("Safe test passed. {detail}")),
                Ok(Response::SafeTest { triggered: false, detail }) => {
                    (view::Tone::Bad, format!("Safe test was not detected. {detail}"))
                }
                Ok(_) => (view::Tone::Bad, "Safe test got an unexpected answer.".to_owned()),
                Err(e) => (view::Tone::Bad, format!("Safe test could not run: {e}")),
            };
            let _ = weak.upgrade_in_event_loop(move |window| {
                window.set_testing(false);
                tell(&window, tone, text);
            });
        });
    });

    let weak = window.as_weak();
    let filter_state = latest.clone();
    window.on_filter_apps(move |filter| {
        FILTER.set(filter);
        if let (Some(window), Some(state)) = (weak.upgrade(), filter_state.lock().expect("state lock").clone()) {
            show(&window, view::Screen::from_state(&state, unix_now()));
        }
    });

    let weak = window.as_weak();
    window.on_search_apps(move |text| {
        SEARCH.with(|search| *search.borrow_mut() = text.to_lowercase());
        if let (Some(window), Some(state)) = (weak.upgrade(), latest.lock().expect("state lock").clone()) {
            show(&window, view::Screen::from_state(&state, unix_now()));
        }
    });
    let weak = window.as_weak();
    window.on_set_start_with_windows(move |on| {
        if let Err(e) = shell::set_starts_with_windows(on) {
            eprintln!("cannot change the sign-in entry: {e}");
        }
        if let Some(window) = weak.upgrade() {
            window.set_start_with_windows(shell::starts_with_windows());
        }
    });
    window.on_open_logs(shell::open_logs);
    wire_window_controls(&window);

    let weak = window.as_weak();
    let tray = shell::start_tray(move |action| {
        let weak = weak.clone();
        let _ = slint::invoke_from_event_loop(move || match action {
            shell::TrayAction::Open => {
                if let Some(window) = weak.upgrade() {
                    bring_up(&window);
                }
            }
            shell::TrayAction::Exit => {
                let _ = slint::quit_event_loop();
            }
        });
    });
    match tray {
        Ok(()) => {
            TRAY_READY.store(true, Ordering::Relaxed);
            // Closing the window keeps the app in the tray.
            window.window().on_close_requested(|| slint::CloseRequestResponse::HideWindow);
            if !start_in_tray {
                window.show()?;
                shell::style_frame(window.window());
            }
            slint::run_event_loop_until_quit()?;
        }
        Err(e) => {
            eprintln!("no tray icon, closing the window will close the app: {e}");
            window.show()?;
            shell::style_frame(window.window());
            slint::run_event_loop()?;
        }
    }
    Ok(())
}

/// The window has no Windows frame: its own top bar moves, sizes and closes it.
fn wire_window_controls(window: &AppWindow) {
    use slint::winit_030::WinitWindowAccessor;
    use slint::winit_030::winit::window::ResizeDirection;

    let weak = window.as_weak();
    window.on_start_drag(move || {
        if let Some(window) = weak.upgrade() {
            window.window().with_winit_window(|w| w.drag_window().ok());
        }
    });
    let weak = window.as_weak();
    window.on_resize(move |edge| {
        let direction = match edge {
            0 => ResizeDirection::North,
            1 => ResizeDirection::South,
            2 => ResizeDirection::West,
            3 => ResizeDirection::East,
            4 => ResizeDirection::NorthWest,
            5 => ResizeDirection::NorthEast,
            6 => ResizeDirection::SouthWest,
            _ => ResizeDirection::SouthEast,
        };
        if let Some(window) = weak.upgrade() {
            window.window().with_winit_window(|w| w.drag_resize_window(direction).ok());
        }
    });
    let weak = window.as_weak();
    window.on_minimize(move || {
        if let Some(window) = weak.upgrade() {
            window.window().set_minimized(true);
        }
    });
    let weak = window.as_weak();
    window.on_toggle_maximize(move || {
        if let Some(window) = weak.upgrade() {
            let maximized = !window.window().is_maximized();
            window.window().set_maximized(maximized);
            window.set_is_maximized(maximized);
        }
    });
    let weak = window.as_weak();
    window.on_close_window(move || {
        if TRAY_READY.load(Ordering::Relaxed) {
            if let Some(window) = weak.upgrade() {
                let _ = window.hide();
            }
        } else {
            let _ = slint::quit_event_loop();
        }
    });
}

/// Shows the window and puts it in front.
fn bring_up(window: &AppWindow) {
    let _ = window.show();
    shell::style_frame(window.window());
    window.window().set_minimized(false);
}

/// Fire and forget: the new state arrives as an event, so only failures
/// matter here.
fn send(client: &ClientHandle, window: Weak<AppWindow>, request: Request) {
    client.request_with(request, move |result| {
        if let Err(e) = result {
            eprintln!("request failed: {e}");
            let text = format!("That did not work: {e}");
            let _ = window.upgrade_in_event_loop(move |window| tell(&window, view::Tone::Bad, text));
        }
    });
}

/// Puts a message in the floating notice.
fn tell(window: &AppWindow, tone: view::Tone, text: String) {
    window.set_notice_tone(tone as i32);
    window.set_notice(text.into());
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn model<T: Clone + 'static>(rows: Vec<T>) -> ModelRc<T> {
    ModelRc::from(Rc::new(VecModel::from(rows)))
}

/// Updates rows in place while they stand for the same things in the same
/// order, so keyboard focus and scrolling survive the refresh. Otherwise the
/// list is rebuilt, so focus never lands on a button for something else.
fn sync<T, K>(current: ModelRc<T>, rows: Vec<T>, key: impl Fn(&T) -> K, replace: impl FnOnce(ModelRc<T>))
where
    T: Clone + PartialEq + 'static,
    K: PartialEq,
{
    if let Some(shown) = current.as_any().downcast_ref::<VecModel<T>>()
        && shown.row_count() == rows.len()
        && shown.iter().zip(&rows).all(|(old, new)| key(&old) == key(new))
    {
        for (index, row) in rows.into_iter().enumerate() {
            if shown.row_data(index).as_ref() != Some(&row) {
                shown.set_row_data(index, row);
            }
        }
        return;
    }
    replace(model(rows));
}

fn catch_row(c: view::CatchLine) -> CatchRow {
    CatchRow {
        id: c.id as i32,
        process: c.process.into(),
        what: c.what.into(),
        path: c.path.into(),
        state: c.state.into(),
        tone: c.tone as i32,
        waiting: c.waiting,
        removed: c.removed,
        note: c.note.into(),
        parent: c.parent.into(),
        cmdline: c.cmdline.into(),
        hash: c.hash.into(),
        signed: c.signed.map_or(-1, i32::from),
        downloaded: c.downloaded,
        shared: c.shared,
    }
}

fn show(window: &AppWindow, screen: view::Screen) {
    shell::show_state(screen.tone, &screen.headline);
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

    sync(
        window.get_pillars(),
        screen
            .pillars
            .into_iter()
            .map(|p| PillarRow {
                name: p.name.into(),
                status: p.status.into(),
                metric: p.metric.into(),
                tone: p.tone as i32,
                page: p.page,
            })
            .collect(),
        |p| p.name.clone(),
        |rows| window.set_pillars(rows),
    );
    window.set_av_warning(screen.av_warning.into());
    window.set_av_line(screen.av_line.into());
    show_agents(window, screen.agents);
    show_trusted(window, screen.trusted);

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
            window.set_caught(catch_row(alert.line));
        }
        None => window.set_caught(CatchRow { id: -1, ..Default::default() }),
    }
    window.set_waiting(screen.waiting as i32);
    window.set_has_history(screen.history.is_some());
    sync(
        window.get_history(),
        screen.history.unwrap_or_default().into_iter().map(catch_row).collect(),
        |c| c.id,
        |rows| window.set_history(rows),
    );

    show_shield(window, screen.shield);
    show_apps(window, screen.apps);

    window.set_has_baits(screen.baits.is_some());
    sync(
        window.get_baits(),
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
                planted: b.planted,
                warning: b.warning.into(),
            })
            .collect(),
        |b| b.id.clone(),
        |rows| window.set_baits(rows),
    );
}

fn show_agents(window: &AppWindow, agents: Option<view::AgentsView>) {
    window.set_has_agents(agents.is_some());
    let agents = agents.unwrap_or(view::AgentsView { on: false, strict: true, agents: vec![], bypasses: vec![] });
    window.set_agents_on(agents.on);
    window.set_agents_strict(agents.strict);
    sync(
        window.get_agents(),
        agents
            .agents
            .into_iter()
            .map(|a| AgentRow {
                id: a.id.into(),
                name: a.name.into(),
                status: a.status.into(),
                path: a.path.into(),
                tone: a.tone as i32,
                enabled: a.enabled,
            })
            .collect(),
        |a| a.id.clone(),
        |rows| window.set_agents(rows),
    );
    window.set_bypasses(model(
        agents.bypasses.into_iter().map(|b| BypassRow { title: b.title.into(), detail: b.detail.into() }).collect(),
    ));
}

fn show_trusted(window: &AppWindow, trusted: Option<Vec<view::TrustedLine>>) {
    window.set_has_trusted(trusted.is_some());
    sync(
        window.get_trusted(),
        trusted
            .unwrap_or_default()
            .into_iter()
            .map(|t| TrustedRow { path: t.path.into(), sha256: t.sha256.into(), detail: t.detail.into() })
            .collect(),
        |t| (t.path.clone(), t.sha256.clone()),
        |rows| window.set_trusted(rows),
    );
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

fn show_apps(window: &AppWindow, apps: Option<Vec<view::AppLine>>) {
    window.set_has_apps(apps.is_some());
    let apps = apps.unwrap_or_default();
    window.set_apps_online(apps.iter().filter(|a| a.online).count() as i32);
    window.set_apps_blocked(apps.iter().filter(|a| a.blocked).count() as i32);
    let search = SEARCH.with(|search| search.borrow().clone());
    let filter = FILTER.get();
    sync(
        window.get_apps(),
        apps.into_iter()
            .filter(|a| match filter {
                1 => a.online,
                2 => a.blocked,
                _ => true,
            })
            .filter(|a| search.is_empty() || a.name.to_lowercase().contains(&search) || a.path.to_lowercase().contains(&search))
            .map(|a| AppRow {
                path: a.path.into(),
                name: a.name.into(),
                detail: a.detail.into(),
                hosts: a.hosts.into(),
                ports: a.ports.into(),
                online: a.online,
                blocked: a.blocked,
                can_block: a.can_block,
                note: a.note.into(),
            })
            .collect(),
        |a| a.path.clone(),
        |rows| window.set_apps(rows),
    );
}
