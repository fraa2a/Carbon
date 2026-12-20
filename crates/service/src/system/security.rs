//! Which antivirus protects this PC, asked of Windows Security Center and,
//! where there is none (Windows Server), of Defender itself.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use carbon_proto::AvStatus;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize};
use windows::Win32::System::SecurityCenter::{
    IWSCProductList, WSC_SECURITY_PRODUCT_STATE_ON, WSC_SECURITY_PROVIDER_ANTIVIRUS, WSCProductList,
};
use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use winreg::RegKey;
use winreg::enums::HKEY_LOCAL_MACHINE;

const REFRESH: Duration = Duration::from_secs(300);
const DEFENDER: &str = "Windows Defender";

struct Cache {
    value: Option<AvStatus>,
    checked: Option<Instant>,
}

static CACHE: Mutex<Cache> = Mutex::new(Cache { value: None, checked: None });

/// The last answer, without waiting: `None` until the first look finishes.
/// A missing or old answer is refreshed on another thread, which calls
/// `on_change` if it differs.
pub fn av_status(on_change: impl FnOnce() + Send + 'static) -> Option<AvStatus> {
    let mut cache = CACHE.lock().expect("av lock");
    if cache.checked.is_none_or(|at| at.elapsed() >= REFRESH) {
        cache.checked = Some(Instant::now());
        std::thread::spawn(move || {
            let found = detect_av();
            let mut cache = CACHE.lock().expect("av lock");
            let changed = cache.value.as_ref() != Some(&found);
            cache.value = Some(found);
            drop(cache);
            if changed {
                on_change();
            }
        });
    }
    cache.value.clone()
}

/// May take a moment; call it off the runtime.
fn detect_av() -> AvStatus {
    match security_center() {
        Ok(products) => interpret(Some(&products), false),
        Err(e) => {
            tracing::debug!("Windows Security Center did not answer: {e}");
            interpret(None, defender_running())
        }
    }
}

/// Every registered antivirus: its name and whether it is on.
fn security_center() -> windows::core::Result<Vec<(String, bool)>> {
    // SAFETY: called on a thread of our own, which leaves COM before it ends.
    unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok()? };
    let products = (|| {
        // SAFETY: COM is initialised; the interfaces are dropped in this closure.
        unsafe {
            let list: IWSCProductList = CoCreateInstance(&WSCProductList, None, CLSCTX_INPROC_SERVER)?;
            list.Initialize(WSC_SECURITY_PROVIDER_ANTIVIRUS)?;
            (0..list.Count()?.max(0) as u32)
                .map(|i| {
                    let product = list.get_Item(i)?;
                    Ok((String::from_utf16_lossy(&product.ProductName()?), product.ProductState()? == WSC_SECURITY_PRODUCT_STATE_ON))
                })
                .collect()
        }
    })();
    // SAFETY: pairs with the successful CoInitializeEx above.
    unsafe { CoUninitialize() };
    products
}

fn defender_running() -> bool {
    let running = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|manager| manager.open_service("WinDefend", ServiceAccess::QUERY_STATUS))
        .and_then(|service| service.query_status())
        .is_ok_and(|status| status.current_state == ServiceState::Running);
    let realtime_off = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection")
        .and_then(|key| key.get_value::<u32, _>("DisableRealtimeMonitoring"))
        .is_ok_and(|off| off == 1);
    running && !realtime_off
}

/// `products` is Security Center's list, `None` when it cannot be asked; only
/// then does `defender_on` count.
fn interpret(products: Option<&[(String, bool)]>, defender_on: bool) -> AvStatus {
    let names: Vec<&str> = match products {
        Some(products) => products.iter().filter(|(_, on)| *on).map(|(name, _)| name.as_str()).collect(),
        None if defender_on => vec![DEFENDER],
        None => Vec::new(),
    };
    if names.is_empty() {
        return AvStatus {
            present: false,
            name: "None detected".into(),
            note: Some("Carbon catches infostealers and filters DNS, but does not replace a full signature antivirus.".into()),
        };
    }
    AvStatus { present: true, name: names.join(", "), note: None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_antiviruses_that_are_on_count() {
        let list = [(DEFENDER.to_owned(), false), ("Other AV".to_owned(), true)];
        let status = interpret(Some(&list), false);
        assert_eq!((status.present, status.name.as_str()), (true, "Other AV"));

        let off = interpret(Some(&list[..1]), true);
        assert!(!off.present && off.note.is_some());

        assert_eq!(interpret(None, true).name, DEFENDER);
        assert!(!interpret(None, false).present);
    }

    #[test]
    fn asks_this_pc() {
        println!("security center: {:?}", security_center());
        println!("status: {:?}, defender running: {}", detect_av(), defender_running());
    }
}
