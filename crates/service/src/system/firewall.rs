//! Cuts a program off the internet with Windows Filtering Platform filters.
//!
//! Filters are persistent: they survive a reboot until the user decides, and
//! live in Carbon's own provider and sublayer so they are easy to find and
//! remove. Removing Carbon removes them through [`unblock`].

use std::path::Path;
use std::ptr::null_mut;

use anyhow::{anyhow, bail};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_EMPTY,
    FWP_MATCH_EQUAL, FWPM_CONDITION_ALE_APP_ID, FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_PROVIDER0, FWPM_SUBLAYER_FLAG_PERSISTENT,
    FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFilterGetById0,
    FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmSubLayerAdd0, FwpmTransactionAbort0,
    FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{GUID, HSTRING, PCWSTR, PWSTR};

const PROVIDER: GUID = GUID::from_u128(0x6d0b_5a4e_2c1f_4b8a_9e3d_7a51_c0f2_e811);
const SUBLAYER: GUID = GUID::from_u128(0x3f8e_91c2_57ad_4e60_b1a4_d92c_6e07_f354);

/// Outgoing connections and incoming ones, for IPv4 and IPv6.
const LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

const ALREADY_EXISTS: u32 = 0x8032_0009;
const FILTER_NOT_FOUND: u32 = 0x8032_0003;

struct Engine(HANDLE);

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the handle came from FwpmEngineOpen0 and is closed once.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

fn check(code: u32, what: &str) -> anyhow::Result<()> {
    match code {
        0 => Ok(()),
        code => Err(anyhow!("{what} failed (0x{code:08X})")),
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn open() -> anyhow::Result<Engine> {
    let mut handle = HANDLE::default();
    // SAFETY: local engine, default session; the handle is owned by Engine.
    check(unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut handle) }, "Opening the firewall")?;
    let engine = Engine(handle);

    let mut name = wide("Carbon");
    let mut description = wide("Programs Carbon or its user cut off the internet.");
    let mut provider = FWPM_PROVIDER0 { providerKey: PROVIDER, flags: FWPM_PROVIDER_FLAG_PERSISTENT, ..Default::default() };
    provider.displayData.name = PWSTR(name.as_mut_ptr());
    provider.displayData.description = PWSTR(description.as_mut_ptr());
    // SAFETY: every pointer in `provider` outlives the call.
    match unsafe { FwpmProviderAdd0(engine.0, &provider, None) } {
        0 | ALREADY_EXISTS => {}
        code => check(code, "Registering Carbon with the firewall")?,
    }

    let mut provider_key = PROVIDER;
    let mut sublayer = FWPM_SUBLAYER0 {
        subLayerKey: SUBLAYER,
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        providerKey: &mut provider_key,
        weight: 0xFFFF,
        ..Default::default()
    };
    sublayer.displayData.name = PWSTR(name.as_mut_ptr());
    sublayer.displayData.description = PWSTR(description.as_mut_ptr());
    // SAFETY: as above.
    match unsafe { FwpmSubLayerAdd0(engine.0, &sublayer, None) } {
        0 | ALREADY_EXISTS => {}
        code => check(code, "Adding Carbon's firewall layer")?,
    }
    Ok(engine)
}

/// Blocks every connection made or accepted by the program at `path`.
/// `label` is the name the filters show in Windows tools.
/// Returns the filter ids to give to [`unblock`] later.
pub fn block(path: &Path, label: &str) -> anyhow::Result<Vec<u64>> {
    let engine = open()?;

    let mut app_id: *mut FWP_BYTE_BLOB = null_mut();
    // SAFETY: on success Windows allocates the blob, freed below.
    check(unsafe { FwpmGetAppIdFromFileName0(&HSTRING::from(path.as_os_str()), &mut app_id) }, "Reading the program's identity")?;

    // SAFETY: plain transaction calls on an open engine.
    check(unsafe { FwpmTransactionBegin0(engine.0, 0) }, "Starting a firewall change")?;
    let result = add_filters(&engine, app_id, label);
    // SAFETY: as above; the blob is no longer used after the filters are added.
    unsafe {
        match &result {
            Ok(_) => check(FwpmTransactionCommit0(engine.0), "Saving the firewall change")?,
            Err(_) => {
                FwpmTransactionAbort0(engine.0);
            }
        }
        FwpmFreeMemory0(&mut app_id as *mut *mut FWP_BYTE_BLOB as *mut *mut core::ffi::c_void);
    }
    result
}

fn add_filters(engine: &Engine, app_id: *mut FWP_BYTE_BLOB, label: &str) -> anyhow::Result<Vec<u64>> {
    let mut name = wide(label);
    let mut provider_key = PROVIDER;
    let mut condition = FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_APP_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 { r#type: FWP_BYTE_BLOB_TYPE, Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id } },
    };
    let mut ids = Vec::with_capacity(LAYERS.len());
    for layer in LAYERS {
        let mut filter = FWPM_FILTER0 {
            flags: FWPM_FILTER_FLAG_PERSISTENT,
            providerKey: &mut provider_key,
            layerKey: layer,
            subLayerKey: SUBLAYER,
            numFilterConditions: 1,
            filterCondition: &mut condition,
            ..Default::default()
        };
        filter.displayData.name = PWSTR(name.as_mut_ptr());
        filter.weight.r#type = FWP_EMPTY;
        filter.action.r#type = FWP_ACTION_BLOCK;
        let mut id = 0u64;
        // SAFETY: every pointer in `filter` outlives the call.
        check(unsafe { FwpmFilterAdd0(engine.0, &filter, None, Some(&mut id)) }, "Adding a firewall block")?;
        ids.push(id);
    }
    Ok(ids)
}

/// Result of independently querying WFP to confirm filter installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterVerification {
    pub expected: usize,
    pub present: usize,
    pub missing: Vec<u64>,
}

impl FilterVerification {
    pub fn state(&self) -> carbon_proto::IsolationState {
        if self.expected == 0 || self.present == 0 {
            carbon_proto::IsolationState::Failed
        } else if self.present == self.expected && self.expected >= LAYERS.len() {
            carbon_proto::IsolationState::Verified
        } else {
            carbon_proto::IsolationState::Partial
        }
    }
}

/// Independently queries the Windows Filtering Platform engine to confirm
/// that every expected filter id is actually present.
pub fn verify_filters(ids: &[u64]) -> anyhow::Result<FilterVerification> {
    if ids.is_empty() {
        return Ok(FilterVerification { expected: 0, present: 0, missing: Vec::new() });
    }
    let engine = open()?;
    let mut present = 0usize;
    let mut missing = Vec::new();
    for &id in ids {
        let mut ptr: *mut FWPM_FILTER0 = null_mut();
        // SAFETY: `ptr` is populated by WFP on success and freed immediately below.
        let code = unsafe { FwpmFilterGetById0(engine.0, id, &mut ptr) };
        if code == 0 && !ptr.is_null() {
            present += 1;
            // SAFETY: allocated by FwpmFilterGetById0.
            unsafe { FwpmFreeMemory0(&mut ptr as *mut *mut FWPM_FILTER0 as *mut *mut core::ffi::c_void) };
        } else {
            missing.push(id);
        }
    }
    Ok(FilterVerification { expected: ids.len(), present, missing })
}

/// Removes filters added by [`block`]. Ones already gone are fine.
pub fn unblock(ids: &[u64]) -> anyhow::Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let engine = open()?;
    for &id in ids {
        // SAFETY: plain call on an open engine.
        match unsafe { FwpmFilterDeleteById0(engine.0, id) } {
            0 | FILTER_NOT_FOUND => {}
            code => bail!("Removing a firewall block failed (0x{code:08X})"),
        }
    }
    Ok(())
}
