//! What ties the window to Windows: the tray icon, one window per user, and
//! opening in the tray at sign-in.

use std::cell::RefCell;

use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForSingleObject};
use windows::core::w;
use winreg::RegKey;
use winreg::enums::HKEY_CURRENT_USER;

use crate::view::Tone;

/// Command-line flag the sign-in entry uses: start hidden in the tray.
pub const TRAY_FLAG: &str = "--tray";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "Carbon";

thread_local! {
    /// Lives on the UI thread, like the window.
    static TRAY: RefCell<Option<(TrayIcon, Tone)>> = const { RefCell::new(None) };
}

/// What the tray asks the app to do.
pub enum TrayAction {
    Open,
    Exit,
}

/// Puts Carbon in the tray. `on_action` runs on a tray thread; it must hand
/// the work to the UI thread.
pub fn start_tray(on_action: impl Fn(TrayAction) + Send + Sync + Clone + 'static) -> Result<(), Box<dyn std::error::Error>> {
    let open = MenuItem::new("Open Carbon", true, None);
    let exit = MenuItem::new("Close the app (protection keeps running)", true, None);
    let menu = Menu::new();
    menu.append(&open)?;
    menu.append(&exit)?;
    let tray = TrayIconBuilder::new()
        .with_tooltip("Carbon")
        .with_icon(icon(Tone::Neutral))
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()?;
    TRAY.with(|slot| *slot.borrow_mut() = Some((tray, Tone::Neutral)));

    let (open_id, exit_id) = (open.id().clone(), exit.id().clone());
    let act = on_action.clone();
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event: MenuEvent| {
        if event.id == open_id {
            act(TrayAction::Open);
        } else if event.id == exit_id {
            act(TrayAction::Exit);
        }
    })));
    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
        if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
            on_action(TrayAction::Open);
        }
    }));
    Ok(())
}

/// Recolours the tray square and its tooltip after the home screen's tone.
pub fn show_state(tone: Tone, headline: &str) {
    TRAY.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some((tray, shown)) = slot.as_mut() else { return };
        if *shown != tone {
            let _ = tray.set_icon(Some(icon(tone)));
            *shown = tone;
        }
        let _ = tray.set_tooltip(Some(format!("Carbon: {headline}")));
    });
}

/// Carbon's mark, a filled square, in the colour of its state. Drawn here so
/// the app ships no image files.
fn icon(tone: Tone) -> Icon {
    const SIZE: u32 = 32;
    let [r, g, b] = match tone {
        Tone::Good => [0x5B, 0xD3, 0x8A],
        Tone::Warn => [0xE8, 0xB0, 0x4B],
        Tone::Bad => [0xF2, 0x68, 0x5F],
        Tone::Neutral => [0xFA, 0xFA, 0xFA],
    };
    let mut rgba = Vec::with_capacity((SIZE * SIZE * 4) as usize);
    for y in 0..SIZE {
        for x in 0..SIZE {
            let inside = (5..27).contains(&x) && (5..27).contains(&y);
            rgba.extend_from_slice(&if inside { [r, g, b, 0xFF] } else { [0, 0, 0, 0] });
        }
    }
    Icon::from_rgba(rgba, SIZE, SIZE).expect("a square icon is valid")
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
/// thin jet border and the usual shadow, so the window still reads as a
/// window. Older Windows ignores the parts it does not know.
pub fn style_frame(window: &slint::Window) {
    use slint::winit_030::WinitWindowAccessor;
    use slint::winit_030::winit::platform::windows::WindowExtWindows;
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Graphics::Dwm::{
        DWMWA_BORDER_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
        DwmSetWindowAttribute,
    };

    window.with_winit_window(|w| {
        w.set_undecorated_shadow(true);
        let Ok(handle) = w.window_handle() else { return };
        let RawWindowHandle::Win32(win32) = handle.as_raw() else { return };
        let hwnd = HWND(win32.hwnd.get() as *mut core::ffi::c_void);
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
    });
}
