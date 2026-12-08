//! `carbon-svc baits ...`: look at and manage baits from a terminal, without
//! the service running. Meant for development, support and uninstalling.

use anyhow::{Result, bail};
use carbon_proto::PlacementState;

use crate::modules::baits::{self, Engine, catalog, system};

pub fn baits(action: Option<&str>) -> Result<()> {
    match action {
        Some("plan") => plan(),
        Some("check") => check(),
        Some("remove-all") => remove_all(),
        _ => bail!("use `baits plan`, `baits check` or `baits remove-all`"),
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

pub fn remove_all() -> Result<()> {
    let mut engine = Engine::load(baits::store_path())?;
    let (removed, kept) = engine.remove_all();
    println!("Removed {removed} bait files.");
    for path in kept {
        println!("Left in place because something changed it: {}", path.display());
    }
    Ok(())
}
