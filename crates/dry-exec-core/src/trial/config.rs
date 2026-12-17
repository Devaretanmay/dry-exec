//! Configuration types and capability checks for isolated workspace trials.

use crate::decision::environment::Environment as DecisionEnvironment;
use crate::delta::{MAX_DIFF_CAPTURE_BYTES, NetworkMockSchema};
use std::path::PathBuf;

/// Preserved System-One calibrated auto-commit risk threshold.
pub const DEFAULT_AUTO_COMMIT_THRESHOLD: f32 = 0.5;

/// Default maximum mutated bytes before a delta breaches the risk ceiling.
pub const DEFAULT_MAX_MUTATED_BYTES: usize = 1_048_576;

/// Default maximum intercepted network calls before a delta breaches the risk ceiling.
pub const DEFAULT_MAX_NETWORK_CALLS: usize = 16;

/// Default tracked anonymous memory region size (64 MiB).
pub const DEFAULT_TRACKED_MEMORY_BYTES: usize = 64 * 1024 * 1024;

/// Default execution timeout for workspace trials (30 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Default captured stdout/stderr cap per stream (1 MiB).
pub const DEFAULT_STDIO_CAPTURE_BYTES: usize = 1_048_576;

/// Isolation strength ordered from weakest to strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecurityLevel {
    None = 0,
    Process = 1,
    UsernsLandlock = 2,
    Gvisor = 3,
    Microvm = 4,
}

impl SecurityLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Process => "process",
            Self::UsernsLandlock => "userns_landlock",
            Self::Gvisor => "gvisor",
            Self::Microvm => "microvm",
        }
    }
}

/// Platform isolation capabilities probed from the current host kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostCapabilities {
    pub has_landlock: bool,
    pub has_userns: bool,
    pub has_seatbelt: bool,
    pub max_security_level: SecurityLevel,
}

/// Inspect native kernel isolation capabilities available on this host.
pub fn probe_capabilities() -> HostCapabilities {
    #[cfg(target_os = "linux")]
    {
        let has_landlock = crate::isolation::landlock_supported();
        let has_userns = crate::isolation::user_namespace_supported();
        let max_security_level = if has_landlock && has_userns {
            SecurityLevel::UsernsLandlock
        } else {
            SecurityLevel::Process
        };
        HostCapabilities {
            has_landlock,
            has_userns,
            has_seatbelt: false,
            max_security_level,
        }
    }
    #[cfg(target_os = "macos")]
    {
        HostCapabilities {
            has_landlock: false,
            has_userns: false,
            has_seatbelt: true,
            max_security_level: SecurityLevel::Process,
        }
    }
}

/// Explicit resource and capture bounds for a single isolated trial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Wall-clock deadline in milliseconds (`None` or `Some(0)` disables timeout).
    pub timeout_ms: Option<u64>,
    /// Maximum stdout bytes buffered in memory (`None` disables truncation).
    pub max_stdout_bytes: Option<usize>,
    /// Maximum stderr bytes buffered in memory (`None` disables truncation).
    pub max_stderr_bytes: Option<usize>,
    /// Maximum workspace scratch bytes permitted (`None` disables workspace size quota).
    pub max_workspace_bytes: Option<u64>,
    /// Maximum bytes captured per file version in `FsMutation::Modified`.
    pub max_capture_bytes: u64,
    /// Maximum child processes allowed in the isolated boundary (cgroup v2 `pids.max` on Linux;
    /// setting non-zero on unsupported hosts fails closed).
    pub max_processes: Option<u64>,
    /// Tracked anonymous CoW memory buffer allocated on Linux (not an OS process RSS cap).
    pub tracked_memory_bytes: usize,
    /// Mandatory process memory limit enforced via cgroup v2 `memory.max`. Fails explicitly on
    /// hosts/environments without delegated cgroup v2 support.
    pub enforced_memory_limit_bytes: Option<u64>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            timeout_ms: Some(DEFAULT_TIMEOUT_MS),
            max_stdout_bytes: Some(DEFAULT_STDIO_CAPTURE_BYTES),
            max_stderr_bytes: Some(DEFAULT_STDIO_CAPTURE_BYTES),
            max_workspace_bytes: None,
            max_capture_bytes: MAX_DIFF_CAPTURE_BYTES,
            max_processes: None,
            tracked_memory_bytes: 0,
            enforced_memory_limit_bytes: None,
        }
    }
}

/// Complete configuration for executing a command inside an isolated workspace trial.
#[derive(Debug, Clone)]
pub struct TrialConfig {
    /// Optional target workspace directory. When `Some`, cloned into ephemeral scratch while
    /// keeping the original directory untouched until commit. When `None`, runs in an empty scratch dir.
    pub workspace_dir: Option<PathBuf>,
    /// Program name and arguments executed inside the isolated boundary.
    pub argv: Vec<String>,
    /// Schema-driven HTTP/HTTPS mock routes served by the loopback transparent proxy.
    pub mock_endpoints: Option<NetworkMockSchema>,
    /// Maximum total mutated bytes before System-One scores violation.
    pub max_mutated_bytes: usize,
    /// Maximum network calls before System-One scores violation.
    pub max_network_calls: usize,
    /// Calibrated risk threshold in `[0.0, 1.0]`; default preserved at `0.5`.
    pub auto_commit_threshold: f32,
    /// Minimum isolation strength required; fails closed if host cannot satisfy it.
    pub minimum_security_level: SecurityLevel,
    /// Whether to attempt rootless Linux user namespaces.
    pub rootless: bool,
    /// Additional host read paths permitted in sandbox (e.g. active Python virtualenv prefix on macOS).
    pub extra_read_paths: Vec<PathBuf>,
    /// Additional host executable paths permitted in sandbox (e.g. active Python binary on macOS).
    pub extra_exec_paths: Vec<PathBuf>,
    /// Execution resource and capture bounds.
    pub limits: ResourceLimits,
}

impl TrialConfig {
    /// Construct a workspace trial configuration using calibrated defaults.
    pub fn new(workspace_dir: Option<PathBuf>, argv: Vec<String>) -> Self {
        Self {
            workspace_dir,
            argv,
            mock_endpoints: None,
            max_mutated_bytes: DEFAULT_MAX_MUTATED_BYTES,
            max_network_calls: DEFAULT_MAX_NETWORK_CALLS,
            auto_commit_threshold: DEFAULT_AUTO_COMMIT_THRESHOLD,
            minimum_security_level: SecurityLevel::Process,
            rootless: false,
            extra_read_paths: Vec::new(),
            extra_exec_paths: Vec::new(),
            limits: ResourceLimits::default(),
        }
    }

    /// Build the System-One decision environment corresponding to this trial configuration.
    pub fn decision_environment(&self) -> DecisionEnvironment {
        DecisionEnvironment {
            max_mutated_bytes: self.max_mutated_bytes,
            max_network_calls: self.max_network_calls,
            max_risk_threshold: self.auto_commit_threshold,
        }
    }
}
