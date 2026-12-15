use std::fs::{self, OpenOptions};
use std::path::PathBuf;
use std::sync::Mutex;

use tracing_subscriber::EnvFilter;

fn filter() -> EnvFilter {
    EnvFilter::try_from_env("CARBON_LOG").unwrap_or_else(|_| EnvFilter::new("info"))
}

pub fn to_console() {
    tracing_subscriber::fmt().with_env_filter(filter()).init();
}

/// The service has no console, so it writes to
/// `%ProgramData%\Carbon\logs\service.log`.
pub fn to_file() -> std::io::Result<PathBuf> {
    let dir = data_dir().join("logs");
    fs::create_dir_all(&dir)?;
    let path = dir.join("service.log");
    let file = OpenOptions::new().create(true).append(true).open(&path)?;
    tracing_subscriber::fmt()
        .with_env_filter(filter())
        .with_ansi(false)
        .with_writer(Mutex::new(file))
        .init();
    Ok(path)
}

/// Where the service keeps its state. `CARBON_DATA_DIR` overrides it for
/// development, so a console run does not touch the installed service's data.
pub fn data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CARBON_DATA_DIR") {
        return PathBuf::from(dir);
    }
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(base).join("Carbon")
}


/// Keep maintenance CLI writers out of a running service's recovery journal.
pub fn claim_writer() -> anyhow::Result<fs::File> {
    let dir = data_dir();
    fs::create_dir_all(&dir)?;
    let lease = OpenOptions::new().create(true).truncate(false).read(true).write(true)
        .open(dir.join("writer.lock"))?;
    lease.try_lock().map_err(|e| anyhow::anyhow!("Cannot acquire Carbon state. Stop the service and retry: {e}"))?;
    Ok(lease)
}
