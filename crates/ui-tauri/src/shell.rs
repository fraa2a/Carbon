//! What ties the window to Windows: the tray icon, one window per user,
//! opening in the tray at sign-in, and the window frame.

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
use windows::core::w;
use winreg::RegKey;
use winreg::enums::HKEY_CURRENT_USER;

use crate::view::Tone;

/// Command-line flag the sign-in entry uses: start hidden in the tray.
pub const TRAY_FLAG: &str = "--tray";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "Carbon";
const TRAY_ID: &str = "carbon";

/// Puts Carbon in the tray: a left click opens the window, the menu also
/// closes the app (the service keeps protecting).
pub fn start_tray(app: &AppHandle) -> tauri::Result<TrayIcon> {
    let open = MenuItem::with_id(app, "open", "Open Carbon", true, None::<&str>)?;
    let exit = MenuItem::with_id(app, "exit", "Close the app (protection keeps running)", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &exit])?;
    TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("Carbon")
        .icon(icon(Tone::Neutral))
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => bring_up(app),
            "exit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                bring_up(tray.app_handle());
            }
        })
        .build(app)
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
pub fn open_logs() {
    let data = std::env::var_os("CARBON_DATA_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into())).join("Carbon"));
    let logs = data.join("logs");
    let target = if logs.is_dir() { logs } else { data };
    if let Err(e) = std::process::Command::new("explorer.exe").arg(target).spawn() {
        eprintln!("cannot open the logs: {e}");
    }
}

/// The frame Windows draws around Carbon's own top bar: rounded corners, a
/// thin jet border and dark system parts, so the window still reads as a
/// window. Older Windows ignores the parts it does not know.
pub fn style_frame(window: &WebviewWindow) {
    let Ok(handle) = window.hwnd() else { return };
    let hwnd = HWND(handle.0);
    let corners = DWMWCP_ROUND;
    // COLORREF is 0x00BBGGRR: jet-700, #2A2A2A.
    let border: u32 = 0x002A_2A2A;
    let dark: i32 = 1;
    // SAFETY: each value lives across its call and its size is passed.
    unsafe {
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &corners as *const _ as _, size_of_val(&corners) as u32);
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, &border as *const _ as _, size_of_val(&border) as u32);
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark as *const _ as _, size_of_val(&dark) as u32);
    }
}
