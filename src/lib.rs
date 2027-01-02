pub(crate) mod allocate;
pub(crate) mod automerge;
pub(crate) mod boost;
pub(crate) mod bug_check;
pub(crate) mod checklist;
mod child_env;
pub(crate) mod classifier;
mod cli;
pub(crate) mod config;
pub(crate) mod contracts;
pub(crate) mod dataset;
pub(crate) mod deletion_watch;
pub(crate) mod fs_util;
pub(crate) mod hooks;
#[cfg(unix)]
pub(crate) mod ipc;
pub(crate) mod ledger;
pub(crate) mod modes;
pub(crate) mod paths;
pub(crate) mod pipeline;
pub(crate) mod policy;
pub(crate) mod quota;
pub(crate) mod receipt;
pub(crate) mod report;
pub(crate) mod sandbox;
pub(crate) mod shell_parser;
pub(crate) mod static_audit;
pub(crate) mod status;
pub(crate) mod tx;

pub(crate) mod init;
#[cfg(test)]
mod property_tests;
pub(crate) mod runner;
pub(crate) mod selftest;
#[cfg(test)]
mod test_support;
pub(crate) mod ui;
pub(crate) mod verify;
pub(crate) mod watchdog;

pub use cli::run_cli;

#[doc(hidden)]
pub mod testing {
    pub use crate::deletion_watch::DeletionAuditEntry;
    pub use crate::ledger::{
        append_event, issue_leaf_token_for, now, process_alive, read_active_runs,
        sign_worker_summary_with_key_path, LedgerEvent, WorkerRunSummary,
    };
    pub use crate::paths::resolve_path;
    pub use crate::pipeline::sanitize_gate_filename;
    pub use crate::quota::AGY_CACHE_TTL_SEC;
    pub use crate::receipt::ensure_or_load_key;
    pub use crate::runner::attestation::{
        capture_tree_fingerprint, check_attestation_freshness_with_policy, repo_hash,
        save_signed_attestation, AttestationFreshness, GateSource, VerificationAttestation,
        VerifyExecutionMode,
    };
    pub use crate::sandbox::detect_sandbox_support;
}
