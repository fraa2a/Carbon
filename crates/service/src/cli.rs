//! `carbon-svc baits ...` and `carbon-svc shield ...`: look at and manage baits,
//! and repair the network settings, from a terminal, without
//! the service running. Meant for development, support and uninstalling.

use anyhow::{Result, bail};
use carbon_proto::PlacementState;

use crate::modules::baits::{self, Engine, catalog, system};


pub fn baits(action: Option<&str>) -> Result<()> {
    match action {
        Some("plan") => plan(),
        Some("check") => { let _writer = crate::logging::claim_writer()?; check() },
        Some("remove-all") => { let _writer = crate::logging::claim_writer()?; remove_all() },
        Some("watch") => watch(),
        _ => bail!("use `baits plan`, `baits check`, `baits watch` or `baits remove-all`"),
    }
}

/// Shows where each bait would go, writing nothing.
fn plan() -> Result<()> {
    for user in system::users()? {
        println!("{} ({})", user.name, user.home.display());
        for spec in catalog::all() {
            let verdict = match spec.fits(&user) {
                Ok(()) if spec.default_on => "plant".to_owned(),
                Ok(()) => "fits, off until turned on".to_owned(),
                Err(reason) => format!("skip: {reason}"),
            };
            println!("  {:<22} {verdict}", spec.id);
        }
    }
    Ok(())
}

/// Plants and checks for real, as the service would.
fn check() -> Result<()> {
    let users = system::users()?;
    let mut engine = Engine::load(baits::store_path())?;
    let result = engine.check(&users, None);
    for bait in &result.baits {
        for p in &bait.placements {
            let state = match &p.state {
                PlacementState::Armed => "armed".to_owned(),
                PlacementState::Changed => "changed".to_owned(),
                PlacementState::Disabled => "off".to_owned(),
                PlacementState::Skipped { reason } => format!("skipped: {reason}"),
            };
            println!("{:<22} {:<10} {state}  {}", bait.id, p.user, p.location);
        }
    }
    if let Some(e) = result.save_error {
        bail!("baits are planted but the store could not be saved: {e}");
    }
    Ok(())
}

/// Prints every program that opens a planted bait, acting on none of them.
/// Needs administrator rights.
fn watch() -> Result<()> {
    let engine = Engine::load(baits::store_path())?;
    let index = std::sync::Arc::new(baits::index::BaitIndex::default());
    index.replace(engine.planted_files());
    println!("{} bait files planted.", index.len());
    // Development aids: `baits watch <path text> <seconds>`.
    let show = std::env::args().nth(3).filter(|s| !s.is_empty());
    let seconds = std::env::args().nth(4).and_then(|s| s.parse().ok()).unwrap_or(0);
    crate::modules::guard::watch_only(index, show, seconds)
}

pub fn remove_all() -> Result<()> {
    let mut engine = Engine::load(baits::store_path())?;
    let (removed, kept) = engine.remove_all()?;
    println!("Removed {removed} bait files.");
    for path in kept {
        println!("Left in place because something changed it: {}", path.display());
    }
    Ok(())
}

pub fn shield(action: Option<&str>) -> Result<()> {
    match action {
        Some("restore") => { let _writer = crate::logging::claim_writer()?; restore_dns() },
        _ => bail!("use `shield restore`"),
    }
}

/// Gives every adapter the DNS setting it had before Carbon, e.g. after the
/// service was killed while the site blocker was on.
pub fn restore_dns() -> Result<()> {
    let restored = crate::modules::shield::restore_dns()?;
    println!("Gave the DNS back to {restored} network adapters.");
    Ok(())
}
