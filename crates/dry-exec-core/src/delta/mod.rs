//! Deterministic state delta engine module.

pub mod clone;
pub mod digest;
pub mod fs;
pub mod ledger;
pub mod memory;
pub mod network;
pub mod types;

#[cfg(target_os = "linux")]
pub mod pagemap;

#[cfg(target_os = "macos")]
pub mod macos_fs;

pub use clone::clone_directory;
pub use fs::{FsSnapshot, InodeRecord, MAX_DIFF_CAPTURE_BYTES};
pub use ledger::{append_ledger, json_escape, verify_ledger};
pub use memory::{AnonymousMemoryRegion, PAGE_SIZE};
#[cfg(target_os = "linux")]
pub use memory::{clear_soft_dirty_bits, read_process_memory};
pub use network::{
    MockResponse, NetworkBoundary, NetworkMockSchema, TransparentProxy, bind_loopback_listener,
};
#[cfg(target_os = "linux")]
pub use pagemap::scan_dirty_pages;
pub use types::{
    ByteDelta, FsCaptureInfo, FsMutation, InterceptedRequest, PageMutation, StateDelta,
    TrustHandoffFinding,
};

#[cfg(target_os = "macos")]
pub use macos_fs::apfs_clone_directory;

use crate::error::DeltaError;
use std::path::Path;
use std::time::Instant;

/// Coordinator responsible for tracking and computing state deltas across boundaries.
#[derive(Default)]
pub struct DeltaCoordinator {
    fs_snapshot: Option<FsSnapshot>,
    network_proxy: Option<TransparentProxy>,
}

impl DeltaCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot baseline state prior to isolated process execution.
    pub fn snapshot_baseline(&mut self, fs_root: &Path) -> Result<(), DeltaError> {
        self.fs_snapshot = Some(FsSnapshot::capture(fs_root)?);
        Ok(())
    }

    /// Record an empty baseline for an ephemeral root whose durable contents are not visible
    /// inside the boundary. A fresh tmpfs starts empty even when its host mountpoint is not.
    pub fn snapshot_empty(&mut self, fs_root: &Path) {
        self.fs_snapshot = Some(FsSnapshot::empty(fs_root));
    }

    /// Initialize transparent network proxy on loopback interface with schema mock routes.
    ///
    /// The listener is bound in the control plane's network namespace, so it intercepts requests
    /// originating there. Interception inside an isolated network namespace requires the listener
    /// to be bound there instead, forwarded through the boundary, and adopted with
    /// [`DeltaCoordinator::set_network_proxy`].
    pub fn start_network_proxy(&mut self, schema: NetworkMockSchema) -> Result<u16, DeltaError> {
        let proxy = TransparentProxy::start(schema)?;
        let port = proxy.port();
        self.network_proxy = Some(proxy);
        Ok(port)
    }

    pub fn start_network_proxy_with_limit(
        &mut self,
        schema: NetworkMockSchema,
        max_captured_requests: usize,
    ) -> Result<u16, DeltaError> {
        let proxy = TransparentProxy::from_listener_with_limit(
            bind_loopback_listener(0)?,
            schema,
            max_captured_requests,
        )?;
        let port = proxy.port();
        self.network_proxy = Some(proxy);
        Ok(port)
    }

    /// Adopt the transparent proxy serving the isolated network namespace's mock listener.
    ///
    /// The isolated execution layer binds the listener in its own namespace and the boundary
    /// forwards the descriptor, so intercepted requests are recorded on the control plane while
    /// the network boundary itself stays isolated.
    pub fn set_network_proxy(&mut self, proxy: TransparentProxy) {
        self.network_proxy = Some(proxy);
    }

    /// Compute full state delta post-execution.
    pub fn compute_full_delta(
        &self,
        child_pid: i32,
        memory_region: Option<(&AnonymousMemoryRegion, usize)>,
    ) -> Result<StateDelta, DeltaError> {
        self.compute_full_delta_at(child_pid, memory_region, None)
    }

    /// Compute full state delta post-execution against an explicit post-execution filesystem root.
    ///
    /// `current_fs_root` is used when the writable workspace is a host-backed directory that the
    /// boundary bind-mounted read-write, rather than the child's private tmpfs view.
    pub fn compute_full_delta_at(
        &self,
        child_pid: i32,
        memory_region: Option<(&AnonymousMemoryRegion, usize)>,
        current_fs_root: Option<&Path>,
    ) -> Result<StateDelta, DeltaError> {
        self.compute_full_delta_with_limit(
            child_pid,
            memory_region,
            current_fs_root,
            MAX_DIFF_CAPTURE_BYTES,
        )
    }

    /// Compute full state delta with an explicit per-file capture cap (`max_capture_bytes`).
    pub fn compute_full_delta_with_limit(
        &self,
        child_pid: i32,
        memory_region: Option<(&AnonymousMemoryRegion, usize)>,
        current_fs_root: Option<&Path>,
        max_capture_bytes: u64,
    ) -> Result<StateDelta, DeltaError> {
        let start = Instant::now();

        #[cfg(target_os = "linux")]
        let memory_mutations = if let Some((region, len)) = memory_region {
            let base_addr = region.as_ptr() as usize;
            scan_dirty_pages(child_pid, base_addr, len, region.as_slice())?
        } else {
            Vec::new()
        };

        #[cfg(target_os = "macos")]
        let memory_mutations: Vec<PageMutation> = {
            let _ = (child_pid, memory_region);
            Vec::new()
        };

        let fs_mutations = if let Some(ref snapshot) = self.fs_snapshot {
            if let Some(root) = current_fs_root {
                snapshot.compute_delta_at_with_limit(root, max_capture_bytes)?
            } else {
                let child_root = Path::new("/proc")
                    .join(child_pid.to_string())
                    .join("root")
                    .join(snapshot.root.strip_prefix("/").unwrap_or(&snapshot.root));
                if !child_root.exists() {
                    return Err(DeltaError::FsDiffError(format!(
                        "Isolated child root {} is unavailable for post-execution inspection",
                        child_root.display()
                    )));
                }
                snapshot.compute_delta_at_with_limit(&child_root, max_capture_bytes)?
            }
        } else {
            Vec::new()
        };

        Ok(self.finalize_delta(memory_mutations, fs_mutations, start))
    }

    /// Compute state delta on macOS using APFS snapshot diffing and network proxy captures.
    #[cfg(target_os = "macos")]
    pub fn compute_macos_delta(
        &self,
        baseline_root: Option<&Path>,
        ephemeral_root: Option<&Path>,
    ) -> Result<StateDelta, DeltaError> {
        self.compute_macos_delta_with_limit(baseline_root, ephemeral_root, MAX_DIFF_CAPTURE_BYTES)
    }

    /// Compute state delta on macOS with explicit per-file capture cap (`max_capture_bytes`).
    #[cfg(target_os = "macos")]
    pub fn compute_macos_delta_with_limit(
        &self,
        baseline_root: Option<&Path>,
        ephemeral_root: Option<&Path>,
        max_capture_bytes: u64,
    ) -> Result<StateDelta, DeltaError> {
        let start = Instant::now();
        let fs_mutations = match (baseline_root, ephemeral_root) {
            (Some(base), Some(ephem)) => {
                FsSnapshot::capture(base)?.compute_delta_at_with_limit(ephem, max_capture_bytes)?
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(DeltaError::FsDiffError(
                    "compute_macos_delta_with_limit requires both baseline_root and ephemeral_root"
                        .to_string(),
                ));
            }
            (None, None) => {
                if let Some(ref snapshot) = self.fs_snapshot {
                    snapshot.compute_delta_at_with_limit(&snapshot.root, max_capture_bytes)?
                } else {
                    Vec::new()
                }
            }
        };

        Ok(self.finalize_delta(Vec::new(), fs_mutations, start))
    }

    fn finalize_delta(
        &self,
        memory_mutations: Vec<PageMutation>,
        fs_mutations: Vec<FsMutation>,
        start: Instant,
    ) -> StateDelta {
        let (network_mutations, schema_breaches, network_calls) = match self.network_proxy {
            Some(ref proxy) => (
                proxy.drain_intercepted(),
                proxy.schema_breaches(),
                proxy.network_calls(),
            ),
            None => (Vec::new(), 0, 0),
        };

        let mut total_bytes = 0usize;
        for page in &memory_mutations {
            for delta in &page.deltas {
                total_bytes = total_bytes.saturating_add(delta.mutated.len());
            }
        }
        for fs_mut in &fs_mutations {
            match fs_mut {
                FsMutation::Created { size, .. } => {
                    total_bytes =
                        total_bytes.saturating_add(usize::try_from(*size).unwrap_or(usize::MAX));
                }
                FsMutation::Modified {
                    deltas, capture, ..
                } => {
                    if capture.mutated_size > 0 {
                        total_bytes = total_bytes.saturating_add(
                            usize::try_from(capture.mutated_size).unwrap_or(usize::MAX),
                        );
                    } else {
                        for d in deltas {
                            total_bytes = total_bytes.saturating_add(d.mutated.len());
                        }
                    }
                }
                FsMutation::Deleted { .. } => {}
            }
        }
        for net_mut in &network_mutations {
            total_bytes = total_bytes.saturating_add(net_mut.request_body.len());
        }

        StateDelta {
            memory_mutations,
            fs_mutations,
            network_mutations,
            schema_breaches,
            network_calls,
            total_bytes_mutated: total_bytes,
            duration_nanos: start.elapsed().as_nanos() as u64,
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            exit_code: 0,
        }
    }
}
