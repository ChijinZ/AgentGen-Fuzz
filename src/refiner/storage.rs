use crate::config;
use std::path::PathBuf;
// A small helper to unify reading/writing intermediate files under the misc directory.
#[derive(Clone, Debug)]
pub struct MiscStorage {
    pub base: PathBuf,
}

impl MiscStorage {
    pub fn new(base: PathBuf) -> Self {
        Self { base }
    }

    pub fn bottleneck_path(&self) -> PathBuf {
        self.base
            .join(format!("{}.json", config::BOTTLENECK_FUNCTIONS))
    }

    pub fn api_based_driver_vec_path(&self) -> PathBuf {
        self.base
            .join(format!("{}.json", config::API_BASED_NEW_DRIVERS_VEC))
    }

    pub fn driver_vec_path(&self) -> PathBuf {
        self.base.join(format!("{}.json", config::NEW_DRIVERS_VEC))
    }

    pub fn api_coverage_path(&self) -> PathBuf {
        self.base
            .join(format!("{}.json", config::API_COVERAGE_PATH))
    }

    pub fn llm_record_path(&self) -> PathBuf {
        self.base.join("llm_record.txt")
    }

    pub fn open_llm_record_append(&self) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.llm_record_path())
    }
}
