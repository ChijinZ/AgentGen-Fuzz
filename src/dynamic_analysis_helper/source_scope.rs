use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    path::{Component, Path, PathBuf},
};

/// A positive allowlist of target library sources. Graph nodes outside it remain
/// available for traversal but cannot consume a synthesis slot or inflate gain.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TargetSourceScope {
    pub source_roots: Vec<PathBuf>,
    pub allowed_files: HashSet<PathBuf>,
    pub excluded_roots: Vec<PathBuf>,
}

fn normalized(path: &Path) -> PathBuf {
    if let Ok(path) = path.canonicalize() {
        return path;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    let mut result = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::ParentDir => {
                result.pop();
            }
            Component::CurDir => {}
            other => {
                result.push(other.as_os_str());
                // Resolve existing ancestors too: a missing child of a symlink
                // must not be mistaken for a file inside the source root.
                if let Ok(real) = result.canonicalize() {
                    result = real;
                }
            }
        }
    }
    result
}

impl TargetSourceScope {
    pub fn from_build_dir(build: &Path) -> Self {
        let mut scope = Self {
            source_roots: ["src", "include"]
                .iter()
                .map(|p| normalized(&build.join(p)))
                .collect(),
            allowed_files: HashSet::new(),
            excluded_roots: ["work", "misc", "examples", "out"]
                .iter()
                .map(|p| normalized(&build.join(p)))
                .chain(
                    [
                        "/tmp",
                        "/usr/include",
                        "/usr/local/include",
                        "/usr/lib",
                        "/lib",
                    ]
                    .iter()
                    .map(|p| normalized(Path::new(p))),
                )
                .collect(),
        };
        // Build manifests, when available, provide an explicit source-file list.
        // Keep source roots for the library's inline headers and older builds.
        for manifest in [
            build.join("compile_commands.json"),
            build.join("src/compile_commands.json"),
            build.join("work/compile_commands.json"),
        ] {
            let Some(entries) = std::fs::read(manifest)
                .ok()
                .and_then(|data| serde_json::from_slice::<Vec<serde_json::Value>>(&data).ok())
            else {
                continue;
            };
            for entry in entries {
                let Some(file) = entry["file"].as_str() else {
                    continue;
                };
                let directory = entry["directory"].as_str().map(Path::new).unwrap_or(build);
                let file = normalized(&directory.join(file));
                if scope.contains(&file) {
                    scope.allowed_files.insert(file);
                }
            }
        }
        scope
    }

    pub fn contains(&self, path: impl AsRef<Path>) -> bool {
        let input = path.as_ref();
        if input.as_os_str().is_empty() {
            return false;
        }
        let path = normalized(input);
        if self
            .excluded_roots
            .iter()
            .any(|root| path.starts_with(normalized(root)))
        {
            return false;
        }
        let root = self
            .source_roots
            .iter()
            .map(|r| normalized(r))
            .filter(|root| path.starts_with(root))
            .max_by_key(|r| r.components().count());
        let explicitly_allowed = self.allowed_files.iter().any(|p| path == normalized(p));
        if root.is_none() && !explicitly_allowed {
            return false;
        }
        let relative = root
            .as_ref()
            .and_then(|r| path.strip_prefix(r).ok())
            .unwrap_or(&path);
        let excluded_component = relative.components().any(|c| {
            let name = c.as_os_str().to_string_lossy().to_ascii_lowercase();
            matches!(
                name.as_str(),
                "work"
                    | "misc"
                    | "tmp"
                    | "example"
                    | "examples"
                    | "test"
                    | "tests"
                    | "testing"
                    | "testsuites"
                    | "testutils"
                    | "tool"
                    | "tools"
                    | "fuzz"
                    | "fuzzing"
                    | "fuzzers"
                    | "bench"
                    | "benchmark"
                    | "benchmarks"
                    | "third_party"
                    | "third-party"
                    | "thirdparty"
                    | "external"
                    | "vendor"
                    | "deps"
                    | "contrib"
                    | "samples"
                    | "demos"
                    | "instrument_runtime"
                    | "fdsan.h"
                    | "fuzzeddataprovider.h"
            )
        });
        !excluded_component
    }
}
