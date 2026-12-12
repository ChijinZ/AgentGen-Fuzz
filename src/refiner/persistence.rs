use super::state::{atomic_write, Checkpoint};
use crate::{
    dynamic_analysis_helper::{BottleneckAndDriver, MyInstrumentationMonitor},
    feedback::observer::Observer,
    Deopt,
};
use eyre::Result;
use std::path::Path;

pub(super) fn persist_new_drivers(
    new_drivers_path: &str,
    new_drivers: &[BottleneckAndDriver],
    deopt: &Deopt,
    misc_path: &Path,
) -> Result<()> {
    let new_drivers_dir = misc_path.join(new_drivers_path);
    std::fs::create_dir_all(&new_drivers_dir)?;
    for driver in new_drivers {
        let source = deopt.get_succ_seed_path_by_id(driver.driver_id)?;
        let ext = source.extension().and_then(|s| s.to_str()).unwrap_or("cc");
        let dest = new_drivers_dir.join(format!("id_{:06}.{}", driver.driver_id, ext));
        atomic_write(&dest, &std::fs::read(&source)?)?;
    }
    Ok(())
}

pub(super) fn save_deopt_monitor_observer(
    deopt: &Deopt,
    monitor: &MyInstrumentationMonitor,
    observer: &Observer,
) -> Result<()> {
    monitor.try_save_to_file(&monitor.get_monitor_file_path())?;
    atomic_write(
        &deopt.get_deopt_serialize_path()?,
        serde_yaml::to_string(deopt)?.as_bytes(),
    )?;
    observer.save_to_path(&observer.get_observer_path()?)?;
    Ok(())
}

pub(super) fn commit_checkpoint(
    stage: &str,
    run_id: &str,
    config: &serde_json::Value,
    deopt: &Deopt,
    monitor: &MyInstrumentationMonitor,
    observer: &Observer,
) -> Result<()> {
    Checkpoint::publish(
        &deopt.get_library_misc_dir()?,
        run_id,
        stage,
        config,
        deopt,
        monitor,
        observer,
    )?;
    // These paths are compatibility copies. A committed manifest is authoritative.
    if let Err(e) = save_deopt_monitor_observer(deopt, monitor, observer) {
        log::warn!("failed to refresh compatibility snapshots: {e:#}");
    }
    Ok(())
}
