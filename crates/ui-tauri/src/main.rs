//! The Carbon desktop app.
//!
//! This crate only draws. All state comes from `carbon-client`; `view.rs`
//! turns it into texts and tones, this file sends them to the web page in
//! `web/` as the `screen` event, and the page sends button presses back
//! through the `send` command. A different front end would replace this
//! crate and keep everything else.

#![windows_subsystem = "windows"]

mod shell;
mod tray_exit;
mod view;

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use carbon_client::{AppState, ClientHandle, Request};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

/// How often "Checked 3 minutes ago" and the like are redrawn when nothing
/// else changes.
const CLOCK_TICK: Duration = Duration::from_secs(15);

/// The newest catch already shown, so the window comes up once per catch.
static LAST_CATCH: AtomicI64 = AtomicI64::new(-1);
static REVIEW_NOTICE: AtomicBool = AtomicBool::new(false);

/// The tray icon is up, so closing the window only hides it.
static TRAY_READY: AtomicBool = AtomicBool::new(false);

/// Set once the app runs, for the second-launch signal that arrives on a
/// thread of its own.
static APP: OnceLock<AppHandle> = OnceLock::new();

/// What the commands share with the client callback.
struct Shared {
    client: ClientHandle,
    /// The latest state, kept so the clock can redraw relative times and a
    /// freshly loaded page can draw at once.
    latest: Arc<Mutex<Latest>>,
}

#[derive(Default)]
struct Latest {
    state: Option<AppState>,
    revision: u64,
}

impl Latest {
    fn snapshot(&mut self, state: Option<&AppState>) -> Option<view::Screen> {
        if let Some(state) = state {
            self.state = Some(state.clone());
        }
        let state = self.state.as_ref()?;
        self.revision += 1;
        let mut screen = view::Screen::from_state(state, unix_now());
        screen.revision = self.revision;
        Some(screen)
    }
}

#[derive(Serialize)]
struct Settings {
    version: &'static str,
    start_with_windows: bool,
}

fn main() {
    // A second launch only asks this one to show its window.
    if !shell::claim_single_instance(|| {
        if let Some(app) = APP.get() {
            let handle = app.clone();
            let _ = app.run_on_main_thread(move || shell::bring_up(&handle));
        }
    }) {
        return;
    }
    let start_in_tray = std::env::args().any(|arg| arg == shell::TRAY_FLAG);

    let result = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![screen, send, settings, set_start_with_windows, open_logs])
        .setup(move |app| {
            let handle = app.handle().clone();
            let _ = APP.set(handle.clone());

            let latest = Arc::new(Mutex::new(Latest::default()));
            let client = carbon_client::start("carbon-ui-tauri", {
                let handle = handle.clone();
                let latest = latest.clone();
                move |state| on_state(&handle, &latest, state)
            })?;
            app.manage(Shared { client, latest });
            start_clock(handle.clone());

            match shell::start_tray(&handle) {
                Ok(_) => TRAY_READY.store(true, Ordering::Relaxed),
                Err(e) => eprintln!("no tray icon, closing the window will close the app: {e}"),
            }

            let window = app.get_webview_window("main").ok_or("the main window is missing from tauri.conf.json")?;
            shell::style_frame(&window);
            // Without a tray there would be no way back to a hidden window.
            if !start_in_tray || !TRAY_READY.load(Ordering::Relaxed) {
                window.show()?;
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window keeps the app in the tray.
            if let WindowEvent::CloseRequested { api, .. } = event
                && TRAY_READY.load(Ordering::Relaxed)
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("Carbon could not start: {e}");
    }
}

/// Runs on the client's thread every time the state changes.
fn on_state(app: &AppHandle, latest: &Mutex<Latest>, state: &AppState) {
    let screen = latest.lock().expect("state lock").snapshot(Some(state)).expect("state supplied");
    shell::show_state(app, screen.tone, &screen.headline);
    let catch = screen.catch_alert.as_ref().map_or(-1, |alert| alert.id as i64);
    let _ = app.emit("screen", &screen);
    // A new program waiting for a decision brings the window up, even from
    // the tray. The page switches to Home on its own.
    let review = screen.read_only && screen.review_needed;
    let new_review = !REVIEW_NOTICE.swap(review, Ordering::Relaxed) && review;
    if new_review || (catch >= 0 && LAST_CATCH.swap(catch, Ordering::Relaxed) != catch) {
        let handle = app.clone();
        let _ = app.run_on_main_thread(move || shell::bring_up(&handle));
    }
}

/// Redraws relative times ("3 minutes ago") while nothing else changes.
fn start_clock(app: AppHandle) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(CLOCK_TICK);
            let snapshot = app.state::<Shared>().latest.lock().expect("state lock").snapshot(None);
            if let Some(screen) = snapshot {
                let _ = app.emit("screen", screen);
            }
        }
    });
}

/// The screen as it stands, for a page that just loaded. `None` until the
/// client has reported anything.
#[tauri::command]
fn screen(shared: State<'_, Shared>) -> Option<view::Screen> {
    shared.latest.lock().expect("state lock").snapshot(None)
}

/// Sends one request to the service. The new state arrives as a `screen`
/// event, so only a failure is worth an answer.
#[tauri::command]
async fn send(shared: State<'_, Shared>, request: Request) -> Result<(), String> {
    if matches!(request, Request::Hello { .. }) {
        return Err("the app introduces itself on its own".into());
    }
    shared.client.request(request).await.map(|_| ()).map_err(|e| e.to_string())
}

#[tauri::command]
fn settings() -> Settings {
    Settings { version: env!("CARGO_PKG_VERSION"), start_with_windows: shell::starts_with_windows() }
}

/// Returns whether Carbon now opens at sign-in, read back from Windows.
#[tauri::command]
fn set_start_with_windows(on: bool) -> Result<bool, String> {
    shell::set_starts_with_windows(on).map_err(|e| format!("Windows did not accept the change: {e}"))?;
    Ok(shell::starts_with_windows())
}

#[tauri::command]
fn open_logs() -> Result<(), String> {
    shell::open_logs().map_err(|e| format!("Cannot open the log folder: {e}"))
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
