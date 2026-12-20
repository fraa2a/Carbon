//! The Carbon desktop app.
//!
//! This crate only draws. All state comes from `carbon-client`; `view.rs`
//! turns it into texts and tones, this file sends them to the web page in
//! `web/` as the `screen` event, and the page sends button presses back
//! through the `send` command. A different front end would replace this
//! crate and keep everything else.

#![windows_subsystem = "windows"]

mod programs;
mod service;
mod shell;
mod tray_exit;
mod update;
mod view;

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use carbon_client::{AppState, ClientHandle, Connection, Request, Response, TestReport};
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

/// The window is on its way, maybe behind a permission prompt.
static OPENING: AtomicBool = AtomicBool::new(false);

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
    let show = || {
        if let Some(app) = APP.get() {
            open_window(app, false);
        }
    };
    // An elevated relaunch waits for the copy it replaces to close.
    let tries = if is_replacement() { 50 } else { 1 };
    if !(0..tries).any(|attempt| {
        std::thread::sleep(Duration::from_millis(if attempt == 0 { 0 } else { 100 }));
        shell::claim_single_instance(show)
    }) {
        return;
    }
    let start_in_tray = std::env::args().any(|arg| arg == shell::TRAY_FLAG);

    let result = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            screen,
            send,
            run_test,
            settings,
            set_start_with_windows,
            open_logs,
            program_details,
            show_in_folder,
            restart_as_admin,
            start_service,
            check_update,
            install_update
        ])
        .setup(move |app| {
            let handle = app.handle().clone();

            let latest = Arc::new(Mutex::new(Latest::default()));
            let client = carbon_client::start("carbon-ui-tauri", {
                let handle = handle.clone();
                let latest = latest.clone();
                move |state| on_state(&handle, &latest, state)
            })?;
            app.manage(Shared { client, latest });
            let _ = APP.set(handle.clone());
            start_clock(handle.clone());

            match shell::start_tray(&handle) {
                Ok(_) => TRAY_READY.store(true, Ordering::Relaxed),
                Err(e) => eprintln!("no tray icon, closing the window will close the app: {e}"),
            }

            let window = app.get_webview_window("main").ok_or("the main window is missing from tauri.conf.json")?;
            shell::style_frame(&window);
            // Without a tray there would be no way back to a hidden window.
            if !start_in_tray || !TRAY_READY.load(Ordering::Relaxed) {
                open_window(&handle, true);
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

fn is_replacement() -> bool {
    std::env::args().any(|arg| arg == shell::REPLACE_FLAG)
}

/// Shows the window once the service answers, starting the service first when
/// it is off. When that fails, a `first` launch closes and a copy already in
/// the tray stays there.
fn open_window(app: &AppHandle, first: bool) {
    if OPENING.swap(true, Ordering::AcqRel) {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        loop {
            match reach_service(&app) {
                Ok(Reached::Connected) => shell::bring_up(&app),
                Ok(Reached::Replaced) => app.exit(0),
                Err(reason) if shell::ask_to_retry(&reason) => continue,
                Err(_) if first => app.exit(0),
                Err(_) => {}
            }
            break;
        }
        OPENING.store(false, Ordering::Release);
    });
}

enum Reached {
    Connected,
    /// An elevated Carbon is taking over, so this one should close.
    Replaced,
}

/// Returns once the app is connected. Without the rights to start the service,
/// Windows asks the user and an elevated Carbon takes this one's place: one
/// prompt covers both the service and managing it.
fn reach_service(app: &AppHandle) -> Result<Reached, String> {
    let wait = |limit: u64, done: fn(&Connection) -> bool| {
        let deadline = Instant::now() + Duration::from_secs(limit);
        loop {
            let connection = {
                let latest = app.state::<Shared>().latest.clone();
                let latest = latest.lock().expect("state lock");
                latest.state.as_ref().map_or(Connection::Connecting, |state| state.connection.clone())
            };
            if done(&connection) || Instant::now() >= deadline {
                return connection;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    if wait(3, |now| *now != Connection::Connecting) == Connection::Connected {
        return Ok(Reached::Connected);
    }
    match service::start() {
        Ok(()) => {}
        Err(service::StartError::NeedsAdmin) if !is_replacement() => {
            shell::relaunch_elevated().map_err(|_| "Windows needs your permission to start the Carbon service.")?;
            return Ok(Reached::Replaced);
        }
        Err(service::StartError::NeedsAdmin) => return Err("Windows refused to start the Carbon service.".into()),
        Err(service::StartError::Failed(reason)) => return Err(reason),
    }
    match wait(10, |now| *now == Connection::Connected) {
        Connection::Connected => Ok(Reached::Connected),
        Connection::Unavailable { reason } => Err(format!("The Carbon service is on, but Carbon cannot use it: {reason}.")),
        Connection::Connecting => Err("The Carbon service is on, but it does not answer.".into()),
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

/// Starts the harmless test program and waits for what Carbon did to it.
#[tauri::command]
async fn run_test(shared: State<'_, Shared>) -> Result<TestReport, String> {
    match shared.client.request(Request::RunSafeTest).await {
        Ok(Response::SafeTest { report }) => Ok(report),
        Ok(_) => Err("the service gave an unexpected answer".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// The name and icon a program file carries, read off the UI thread.
#[tauri::command]
async fn program_details(path: String) -> programs::Details {
    tauri::async_runtime::spawn_blocking(move || programs::details(path.as_ref())).await.unwrap_or_default()
}

#[tauri::command]
fn show_in_folder(path: String) -> Result<(), String> {
    programs::show_in_folder(path.as_ref()).map_err(|e| format!("Cannot open the folder: {e}"))
}

/// Opens a second, elevated Carbon and closes this one once Windows agreed.
#[tauri::command]
async fn restart_as_admin(app: AppHandle) -> Result<(), String> {
    run_blocking(shell::relaunch_elevated)
        .await?
        .map_err(|e| format!("Carbon was not opened as administrator: {}", e.message()))?;
    app.exit(0);
    Ok(())
}

/// For a service that stopped while the window was open.
#[tauri::command]
async fn start_service(app: AppHandle) -> Result<(), String> {
    let handle = app.clone();
    if let Reached::Replaced = run_blocking(move || reach_service(&handle)).await?? {
        app.exit(0);
    }
    Ok(())
}

/// The newer version there is to install, if any.
#[tauri::command]
async fn check_update() -> Result<Option<String>, String> {
    update::newer_version().await
}

#[tauri::command]
async fn install_update() -> Result<(), String> {
    update::install().await
}

async fn run_blocking<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(job).await.map_err(|e| e.to_string())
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
