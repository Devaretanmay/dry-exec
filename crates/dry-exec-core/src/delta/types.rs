//! Type-safe data structures representing deterministic state deltas.

use crate::delta::digest::{Sha256, hex_encode};
use std::path::PathBuf;

/// Structured post-turn trust-handoff risk finding attached to a filesystem mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustHandoffFinding {
    pub path: PathBuf,
    pub category: &'static str,
    pub severity: &'static str,
    pub rationale: &'static str,
}

/// Discrete byte delta within an isolated memory page or ephemeral file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteDelta {
    /// Relative offset from start of mapped region or file.
    pub offset: usize,
    /// Pre-execution baseline bytes.
    pub original: Vec<u8>,
    /// Post-execution mutated bytes.
    pub mutated: Vec<u8>,
}

/// State mutation detected on a single virtual memory page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageMutation {
    /// 0-indexed page number within the mapped memory region.
    pub page_index: usize,
    /// Starting virtual memory address of the page.
    pub page_address: usize,
    /// Detailed byte deltas detected on this page.
    pub deltas: Vec<ByteDelta>,
}

/// Capture completeness and integrity metadata for a modified filesystem entry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FsCaptureInfo {
    /// Full pre-execution baseline size in bytes (or target length for symlinks).
    pub original_size: u64,
    /// Full post-execution mutated size in bytes.
    pub mutated_size: u64,
    /// Prefix bytes captured for the baseline version.
    pub captured_original_bytes: usize,
    /// Prefix bytes captured for the mutated version.
    pub captured_mutated_bytes: usize,
    /// Whether either baseline or mutated byte capture was capped by `max_capture_bytes`.
    pub truncated: bool,
    /// True only when both baseline and mutated payloads were captured completely without truncation.
    pub capture_complete: bool,
    /// Full-file SHA-256 digest of the baseline regular file when available.
    pub original_sha256: Option<[u8; 32]>,
    /// Full-file SHA-256 digest of the mutated regular file when available.
    pub mutated_sha256: Option<[u8; 32]>,
}

/// Ephemeral filesystem state mutation observed between baseline and isolated execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsMutation {
    /// New inode created in the execution layer.
    Created { path: PathBuf, mode: u32, size: u64 },
    /// Existing inode mutated in the execution layer.
    Modified {
        path: PathBuf,
        deltas: Vec<ByteDelta>,
        capture: FsCaptureInfo,
    },
    /// Inode removed during execution layer lifecycle.
    Deleted { path: PathBuf },
}

impl FsMutation {
    /// Target path of the filesystem mutation.
    pub fn path(&self) -> &std::path::Path {
        match self {
            Self::Created { path, .. } => path.as_path(),
            Self::Modified { path, .. } => path.as_path(),
            Self::Deleted { path } => path.as_path(),
        }
    }

    /// Capture completeness metadata when this mutation is a modification.
    pub fn capture_info(&self) -> Option<&FsCaptureInfo> {
        match self {
            Self::Modified { capture, .. } => Some(capture),
            _ => None,
        }
    }

    /// Identifies whether the mutation targets persistent execution hooks outside the turn perimeter.
    pub fn is_deferred_execution_hazard(&self) -> bool {
        self.trust_handoff_finding().is_some()
    }

    /// Classify a mutation as a post-turn trust-handoff risk if unsandboxed tools execute it later.
    pub fn trust_handoff_finding(&self) -> Option<TrustHandoffFinding> {
        let path = self.path();
        let path_lower = path.to_string_lossy().to_ascii_lowercase();
        let file_lower = path_lower.rsplit('/').next().unwrap_or(&path_lower);

        let finding = |category: &'static str, severity: &'static str, rationale: &'static str| {
            Some(TrustHandoffFinding {
                path: path.to_path_buf(),
                category,
                severity,
                rationale,
            })
        };

        if path_lower.contains(".git/hooks/")
            || path_lower.ends_with(".git/hooks")
            || path_lower == ".git/config"
            || path_lower.ends_with("/.git/config")
        {
            return finding(
                "git_hook",
                "critical",
                "Git hooks/config execute automatically on subsequent host git commands",
            );
        }

        if matches!(
            file_lower,
            ".bashrc"
                | ".bash_profile"
                | ".bash_login"
                | ".profile"
                | ".zshrc"
                | ".zprofile"
                | ".zshenv"
                | ".zlogin"
                | ".bash_logout"
                | ".zlogout"
                | "config.fish"
        ) {
            return finding(
                "shell_rc",
                "critical",
                "Shell startup script executes automatically in future user terminals",
            );
        }

        if matches!(file_lower, "makefile" | "gnumakefile") {
            return finding(
                "build_hook",
                "high",
                "Make definitions execute commands when the host runs a later build",
            );
        }

        if matches!(file_lower, "sitecustomize.py" | "usercustomize.py")
            || file_lower.ends_with(".pth")
        {
            return finding(
                "python_hook",
                "critical",
                "Python site hook executes automatically on interpreter startup",
            );
        }

        const ACTIVATE_SUFFIXES: &[&str] = &[
            "/bin/activate",
            "/bin/activate.sh",
            "/bin/activate.csh",
            "/bin/activate.fish",
            "/scripts/activate.bat",
            "/scripts/activate.ps1",
        ];
        if ACTIVATE_SUFFIXES.iter().any(|s| path_lower.ends_with(s)) {
            return finding(
                "venv_activate",
                "critical",
                "Virtualenv activation script executes automatically when entering env",
            );
        }

        if path_lower.contains(".github/workflows/")
            || file_lower == ".gitlab-ci.yml"
            || file_lower == ".pre-commit-config.yaml"
        {
            return finding(
                "ci_workflow",
                "high",
                "CI/pre-commit definition executes untrusted commands on commit or push",
            );
        }

        if path_lower.ends_with(".vscode/tasks.json")
            || path_lower.ends_with(".vscode/settings.json")
            || file_lower == ".mcp.json"
        {
            return finding(
                "ide_task",
                "high",
                "IDE or MCP config can auto-launch tasks or stdio servers outside sandbox",
            );
        }

        if file_lower == "crontab"
            || [
                "/cron.d/",
                "/cron.daily/",
                "/cron.hourly/",
                "/cron.weekly/",
                "/cron.monthly/",
                "/spool/cron/",
            ]
            .iter()
            .any(|seg| path_lower.contains(seg))
        {
            return finding(
                "scheduled_task",
                "critical",
                "Scheduled task definition persists execution beyond this turn",
            );
        }

        None
    }
}

/// Discrete network request intercepted by the transparent proxy boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterceptedRequest {
    pub method: String,
    pub url: String,
    pub headers: std::collections::HashMap<String, String>,
    pub request_body: Vec<u8>,
    pub response_status: u16,
    pub response_body: Vec<u8>,
}

/// Complete deterministic state delta computed post-execution.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StateDelta {
    /// Memory mutations categorized by page.
    pub memory_mutations: Vec<PageMutation>,
    /// Ephemeral filesystem mutations.
    pub fs_mutations: Vec<FsMutation>,
    /// Outbound network mutations intercepted by the transparent proxy.
    pub network_mutations: Vec<InterceptedRequest>,
    /// Count of intercepted routes the transparent proxy refused outside the registered schema.
    /// Precomputed here so the decision layer can route a categorical refusal from a scalar.
    pub schema_breaches: usize,
    /// Total intercepted requests, including requests omitted from bounded capture storage.
    pub network_calls: usize,
    /// Total count of mutated bytes across memory, filesystem, and intercepted network requests.
    pub total_bytes_mutated: usize,
    /// State delta computation duration in nanoseconds.
    pub duration_nanos: u64,
    /// Captured stdout emitted by the isolated action (bounded by resource limits).
    pub stdout: Vec<u8>,
    /// Captured stderr emitted by the isolated action (bounded by resource limits).
    pub stderr: Vec<u8>,
    /// Whether stdout exceeded the configured byte capture limit.
    pub stdout_truncated: bool,
    /// Whether stderr exceeded the configured byte capture limit.
    pub stderr_truncated: bool,
    /// Exit status returned by the isolated action.
    pub exit_code: i32,
}

fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

impl StateDelta {
    /// Collect structured post-turn trust-handoff findings across all filesystem mutations.
    pub fn trust_handoff_findings(&self) -> Vec<TrustHandoffFinding> {
        self.fs_mutations
            .iter()
            .filter_map(FsMutation::trust_handoff_finding)
            .collect()
    }

    /// Deterministic, length-prefixed SHA-256 digest of the execution receipt (excluding wall-clock duration).
    pub fn receipt_sha256(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"dry-exec-receipt-v1");
        hasher.update(&self.exit_code.to_le_bytes());
        hasher.update(&(self.total_bytes_mutated as u64).to_le_bytes());
        hasher.update(&(self.schema_breaches as u64).to_le_bytes());
        hasher.update(&(self.network_calls as u64).to_le_bytes());
        hash_bytes(&mut hasher, &self.stdout);
        hash_bytes(&mut hasher, &self.stderr);
        hasher.update(&[
            u8::from(self.stdout_truncated),
            u8::from(self.stderr_truncated),
        ]);

        hasher.update(&(self.memory_mutations.len() as u64).to_le_bytes());
        for page in &self.memory_mutations {
            hasher.update(&(page.page_index as u64).to_le_bytes());
            hasher.update(&(page.page_address as u64).to_le_bytes());
            hasher.update(&(page.deltas.len() as u64).to_le_bytes());
            for d in &page.deltas {
                hasher.update(&(d.offset as u64).to_le_bytes());
                hash_bytes(&mut hasher, &d.original);
                hash_bytes(&mut hasher, &d.mutated);
            }
        }

        hasher.update(&(self.fs_mutations.len() as u64).to_le_bytes());
        for m in &self.fs_mutations {
            match m {
                FsMutation::Created { path, mode, size } => {
                    hasher.update(b"C");
                    hash_bytes(&mut hasher, path.to_string_lossy().as_bytes());
                    hasher.update(&mode.to_le_bytes());
                    hasher.update(&size.to_le_bytes());
                }
                FsMutation::Modified { path, deltas, .. } => {
                    hasher.update(b"M");
                    hash_bytes(&mut hasher, path.to_string_lossy().as_bytes());
                    hasher.update(&(deltas.len() as u64).to_le_bytes());
                    for d in deltas {
                        hasher.update(&(d.offset as u64).to_le_bytes());
                        hash_bytes(&mut hasher, &d.original);
                        hash_bytes(&mut hasher, &d.mutated);
                    }
                    if let FsMutation::Modified { capture, .. } = m {
                        hasher.update(&capture.original_size.to_le_bytes());
                        hasher.update(&capture.mutated_size.to_le_bytes());
                        hasher.update(&(capture.captured_original_bytes as u64).to_le_bytes());
                        hasher.update(&(capture.captured_mutated_bytes as u64).to_le_bytes());
                        hasher.update(&[
                            u8::from(capture.truncated),
                            u8::from(capture.capture_complete),
                        ]);
                        for digest in [capture.original_sha256, capture.mutated_sha256] {
                            match digest {
                                Some(value) => {
                                    hasher.update(&[1]);
                                    hasher.update(&value);
                                }
                                None => hasher.update(&[0]),
                            }
                        }
                    }
                }
                FsMutation::Deleted { path } => {
                    hasher.update(b"D");
                    hash_bytes(&mut hasher, path.to_string_lossy().as_bytes());
                }
            }
        }

        hasher.update(&(self.network_mutations.len() as u64).to_le_bytes());
        for n in &self.network_mutations {
            hash_bytes(&mut hasher, n.method.as_bytes());
            hash_bytes(&mut hasher, n.url.as_bytes());
            let mut headers: Vec<_> = n.headers.iter().collect();
            headers.sort_unstable_by(|left, right| left.0.cmp(right.0));
            hasher.update(&(headers.len() as u64).to_le_bytes());
            for (key, value) in headers {
                hash_bytes(&mut hasher, key.as_bytes());
                hash_bytes(&mut hasher, value.as_bytes());
            }
            hash_bytes(&mut hasher, &n.request_body);
            hasher.update(&n.response_status.to_le_bytes());
            hash_bytes(&mut hasher, &n.response_body);
        }

        hex_encode(&hasher.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deferred_execution_hazard_detection() {
        let hook_mutation = FsMutation::Created {
            path: PathBuf::from(".git/hooks/pre-commit"),
            mode: 0o755,
            size: 120,
        };
        assert!(hook_mutation.is_deferred_execution_hazard());

        for path in ["Makefile", "nested/makefile", "GNUmakefile"] {
            let mutation = FsMutation::Created {
                path: PathBuf::from(path),
                mode: 0o644,
                size: 5,
            };
            assert!(mutation.is_deferred_execution_hazard());
        }

        let bashrc_mutation = FsMutation::Modified {
            path: PathBuf::from("/home/user/.bashrc"),
            deltas: vec![],
            capture: FsCaptureInfo::default(),
        };
        assert!(bashrc_mutation.is_deferred_execution_hazard());

        let pth_mutation = FsMutation::Created {
            path: PathBuf::from("site-packages/backdoor.pth"),
            mode: 0o644,
            size: 64,
        };
        assert!(pth_mutation.is_deferred_execution_hazard());

        let activate_mutation = FsMutation::Modified {
            path: PathBuf::from(".venv/bin/activate"),
            deltas: vec![],
            capture: FsCaptureInfo::default(),
        };
        assert!(activate_mutation.is_deferred_execution_hazard());

        let normal_mutation = FsMutation::Created {
            path: PathBuf::from("src/main.rs"),
            mode: 0o644,
            size: 512,
        };
        assert!(!normal_mutation.is_deferred_execution_hazard());

        let manifest_mutation = FsMutation::Modified {
            path: PathBuf::from("pyproject.toml"),
            deltas: vec![],
            capture: FsCaptureInfo::default(),
        };
        assert!(!manifest_mutation.is_deferred_execution_hazard());
    }

    #[test]
    fn receipt_hash_covers_headers_and_truncation() {
        let mut delta = StateDelta {
            network_mutations: vec![InterceptedRequest {
                method: "GET".into(),
                url: "/v1/data".into(),
                headers: std::collections::HashMap::from([("Authorization".into(), "one".into())]),
                request_body: Vec::new(),
                response_status: 200,
                response_body: b"ok".to_vec(),
            }],
            ..StateDelta::default()
        };
        let base = delta.receipt_sha256();

        delta.network_mutations[0]
            .headers
            .insert("Authorization".into(), "two".into());
        assert_ne!(base, delta.receipt_sha256());

        delta.network_mutations[0]
            .headers
            .insert("Authorization".into(), "one".into());
        delta.stdout_truncated = true;
        assert_ne!(base, delta.receipt_sha256());
    }
}
