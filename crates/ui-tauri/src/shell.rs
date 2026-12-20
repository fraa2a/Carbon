//! What ties the window to Windows: the tray icon, one window per user,
//! opening in the tray at sign-in, and the window frame.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WebviewWindow};
use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, WAIT_OBJECT_0};
use windows::Win32::Graphics::Dwm::{
    DWMWA_BORDER_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
    DwmSetWindowAttribute,
};
use windows::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForSingleObject};
use windows::Win32::UI::WindowsAndMessaging::{
    IDRETRY, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_OK, MB_RETRYCANCEL, MB_SETFOREGROUND, MB_YESNO, MessageBoxW, SW_SHOWNORMAL,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::core::{HSTRING, w};
use windows_service::service::{ServiceAccess, ServiceExitCode, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use crate::tray_exit::{Readiness, confirmed_exit};
use winreg::RegKey;
use winreg::enums::HKEY_CURRENT_USER;

use crate::view::Tone;

/// Command-line flag the sign-in entry uses: start hidden in the tray.
pub const TRAY_FLAG: &str = "--tray";
/// Passed to the elevated copy that takes this one's place.
pub const REPLACE_FLAG: &str = "--replace";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "Carbon";
const TRAY_ID: &str = "carbon";

static EXIT_PENDING: AtomicBool = AtomicBool::new(false);

/// Ordinary exit never touches the service. Stopping protection is a separate
/// native-only action, not an IPC command available to the webview.
pub fn start_tray(app: &AppHandle) -> tauri::Result<TrayIcon> {
    let open = MenuItem::with_id(app, "open", "Open Carbon", true, None::<&str>)?;
    let exit = MenuItem::with_id(app, "exit", "Close the app (protection keeps running)", true, None::<&str>)?;
    let stop = MenuItem::with_id(app, "stop-and-exit", "Stop service and exit…", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &exit, &stop])?;
    TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("Carbon")
        .icon(icon(Tone::Neutral))
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => crate::open_window(app, false),
            "exit" if !EXIT_PENDING.load(Ordering::Acquire) => app.exit(0),
            "stop-and-exit" => request_service_exit(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                crate::open_window(tray.app_handle(), false);
            }
        })
        .build(app)
}

fn exit_readiness(app: &AppHandle) -> Readiness {
    use carbon_client::{CatchState, Connection};
    let shared = app.state::<crate::Shared>();
    let Ok(latest) = shared.latest.lock() else { return Readiness::ManagementRequired };
    let Some(state) = latest.state.as_ref() else { return Readiness::ManagementRequired };
    let (Some(status), Some(catches)) = (&state.status, &state.catches) else {
        return Readiness::ManagementRequired;
    };
    if state.read_only || state.connection != Connection::Connected {
        Readiness::ManagementRequired
    } else if status.review_needed || catches.iter().any(|entry| entry.state == CatchState::Waiting) {
        Readiness::ReviewRequired
    } else {
        Readiness::Ready
    }
}

fn request_service_exit(app: &AppHandle) {
    if EXIT_PENDING.swap(true, Ordering::AcqRel) {
        return;
    }
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let result = confirmed_exit(
            || exit_readiness(&handle),
            || {
                // SAFETY: native modal confirmation, static strings, no borrowed window.
                // No is the default. Dismissal or failure is never confirmation.
                unsafe {
                    MessageBoxW(
                        None,
                        w!("Stop the Carbon service and exit the app?\n\nLive monitoring and DNS filtering will stop for everyone on this PC. Protection will stay off until the service starts again."),
                        w!("Carbon: stop protection?"),
                        MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING | MB_SETFOREGROUND,
                    ) == IDYES
                }
            },
            stop_carbon_service,
        );
        match result {
            Ok(true) => handle.exit(0),
            Ok(false) => {}
            Err(message) => {
                // SAFETY: the string stays alive until the dialog returns.
                unsafe {
                    MessageBoxW(None, &HSTRING::from(message), w!("Carbon: app kept open"), MB_OK | MB_ICONWARNING | MB_SETFOREGROUND);
                }
            }
        }
        EXIT_PENDING.store(false, Ordering::Release);
    });
}

/// Only our installed service, with the caller's existing Windows rights.
/// Never change startup policy, elevate, force-terminate or uninstall it.
fn stop_carbon_service() -> Result<(), &'static str> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|_| "Cannot connect to the Windows service manager.")?;
    let service = manager.open_service("Carbon", ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)
        .map_err(|_| "Cannot manage the Carbon service. Check the installation and administrator permissions.")?;
    let status = || service.query_status().map_err(|_| "Windows could not verify the Carbon service state.");
    let mut current = status()?;
    if current.current_state == ServiceState::Running {
        service.stop().map_err(|_| "Windows rejected the request to stop Carbon. Check the service status.")?;
    } else if !matches!(current.current_state, ServiceState::Stopped | ServiceState::StopPending) {
        return Err("The Carbon service is changing state. Try again when it is running.");
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        current = status()?;
        if current.current_state == ServiceState::Stopped {
            return if current.exit_code == ServiceExitCode::NO_ERROR {
                Ok(())
            } else {
                Err("Carbon reported a shutdown error. Check the service logs before continuing.")
            };
        }
        if Instant::now() >= deadline {
            return Err("Windows has not confirmed that Carbon stopped. Check the service status.");
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Shows the main window, restored and in front.
pub fn bring_up(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Recolours the tray crystal and its tooltip after the home screen's tone.
pub fn show_state(app: &AppHandle, tone: Tone, headline: &str) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else { return };
    let _ = tray.set_icon(Some(icon(tone)));
    let _ = tray.set_tooltip(Some(format!("Carbon: {headline}")));
}

/// Carbon's crystal, recoloured after its state. The pixels are the 64 px
/// tray mark as raw RGBA (assets/tray.png, converted at design time).
fn icon(tone: Tone) -> Image<'static> {
    const SIZE: u32 = 64;
    const MARK: &[u8] = include_bytes!("../assets/tray.rgba");
    let [r, g, b] = match tone {
        Tone::Good => [0x5B, 0xD3, 0x8A],
        Tone::Warn => [0xE8, 0xB0, 0x4B],
        Tone::Bad => [0xF2, 0x68, 0x5F],
        Tone::Neutral => [0xFA, 0xFA, 0xFA],
    };
    let rgba = MARK.as_chunks::<4>().0.iter().flat_map(|pixel| [r, g, b, pixel[3]]).collect();
    Image::new_owned(rgba, SIZE, SIZE)
}

/// One window per user. Returns `false` when Carbon is already open: that
/// copy is asked to show its window, and this one should exit. Otherwise
/// `on_show` runs, on a background thread, whenever a later launch asks.
pub fn claim_single_instance(on_show: impl Fn() + Send + 'static) -> bool {
    // SAFETY: plain named-event calls; the handle is closed by this function
    // or kept for the life of the process.
    unsafe {
        let Ok(event) = CreateEventW(None, false, false, w!("Local\\CarbonWindowShow")) else {
            return true; // Cannot coordinate: better two windows than none.
        };
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = SetEvent(event);
            let _ = CloseHandle(event);
            return false;
        }
        let raw = event.0 as isize;
        std::thread::spawn(move || {
            let event = HANDLE(raw as *mut core::ffi::c_void);
            while WaitForSingleObject(event, INFINITE) == WAIT_OBJECT_0 {
                on_show();
            }
        });
    }
    true
}

pub fn starts_with_windows() -> bool {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(RUN_KEY)
        .and_then(|key| key.get_value::<String, _>(RUN_VALUE))
        .is_ok()
}

pub fn set_starts_with_windows(on: bool) -> std::io::Result<()> {
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(RUN_KEY)?;
    if on {
        let exe = std::env::current_exe()?;
        key.set_value(RUN_VALUE, &format!("\"{}\" {TRAY_FLAG}", exe.display()))
    } else {
        match key.delete_value(RUN_VALUE) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

/// The service's log folder, in Explorer.
pub fn open_logs() -> std::io::Result<()> {
    let data = std::env::var_os("CARBON_DATA_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into())).join("Carbon"));
    let logs = data.join("logs");
    std::fs::read_dir(&logs)?;
    std::process::Command::new("explorer.exe").arg(logs).spawn()?;
    Ok(())
}

/// Opens an elevated copy of Carbon. Windows asks the user first; refusing is
/// an error.
pub fn relaunch_elevated() -> windows::core::Result<()> {
    let exe = std::env::current_exe().map_err(|_| windows::core::Error::from_thread())?;
    run_elevated(&exe, REPLACE_FLAG)
}

/// Blocks while the Windows permission prompt is open, so never call it on the
/// main thread.
pub fn run_elevated(program: &Path, arguments: &str) -> windows::core::Result<()> {
    // SAFETY: every string outlives the call.
    let result = unsafe {
        ShellExecuteW(None, w!("runas"), &HSTRING::from(program.as_os_str()), &HSTRING::from(arguments), None, SW_SHOWNORMAL)
    };
    // Above 32 means started, for historical reasons.
    if result.0 as isize > 32 { Ok(()) } else { Err(windows::core::Error::from_thread()) }
}

/// Says why Carbon cannot open. Returns whether to try again.
pub fn ask_to_retry(reason: &str) -> bool {
    let text = format!("{reason}\n\nCarbon cannot open without its service.");
    // SAFETY: the string stays alive until the dialog returns.
    unsafe {
        MessageBoxW(None, &HSTRING::from(text), w!("Carbon"), MB_RETRYCANCEL | MB_ICONWARNING | MB_SETFOREGROUND) == IDRETRY
    }
}

/// The frame Windows draws around Carbon's own top bar: round corners, a
/// thin jet border and dark system parts, so the window still reads as a
/// window. Older Windows ignores the parts it does not know.
pub fn style_frame(window: &WebviewWindow) {
    let Ok(handle) = window.hwnd() else { return };
    let hwnd = HWND(handle.0);
    let corners = DWMWCP_ROUND;
    // COLORREF is 0x00BBGGRR: jet border, #3C3C3C.
    let border: u32 = 0x003C_3C3C;
    let dark: i32 = 1;
    // SAFETY: each value lives across its call and its size is passed.
    unsafe {
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &corners as *const _ as _, size_of_val(&corners) as u32);
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, &border as *const _ as _, size_of_val(&border) as u32);
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark as *const _ as _, size_of_val(&dark) as u32);
    }
}
