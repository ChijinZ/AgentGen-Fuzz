//! Refiner state ownership, persistence, task outcomes and reporting.
pub mod budget;
mod checks;
pub mod coverage;
mod drivers;
pub mod error;
mod files;
pub mod generation;
mod persistence;
pub mod pipeline;
mod providers;
pub mod reporting;
pub mod state;
pub mod storage;

/// All synchronous entry points share the same bounded Tokio runtime.
pub(crate) fn runtime() -> std::io::Result<&'static tokio::runtime::Runtime> {
    static RUNTIME: once_cell::sync::OnceCell<tokio::runtime::Runtime> =
        once_cell::sync::OnceCell::new();
    RUNTIME.get_or_try_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(
                crate::dynamic_analysis_helper::MAX_LLM_REQUEST_PAR_N
                    .min(num_cpus::get())
                    .max(1),
            )
            .enable_all()
            .build()
    })
}
mod checkpoint;
