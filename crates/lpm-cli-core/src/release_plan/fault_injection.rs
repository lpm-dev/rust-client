//! Process aborts at fixed release-transaction points, used by hermetic
//! workflow tests to prove crash recovery. Only builds where the `lpm-cli`
//! binary registers hooks under its `internal-test-sigstore-mock` feature
//! honour them.

use std::sync::OnceLock;

use lpm_common::LpmError;

const ABORT_AFTER_MANIFEST_WRITES_ENV: &str =
    "LPM_INTERNAL_TEST_RELEASE_ABORT_AFTER_MANIFEST_WRITES";
const ABORT_AFTER_CHANGE_FILES_ENV: &str = "LPM_INTERNAL_TEST_RELEASE_ABORT_AFTER_CHANGE_FILES";
const ABORT_AFTER_COMMIT_ENV: &str = "LPM_INTERNAL_TEST_RELEASE_ABORT_AFTER_COMMIT";
const ABORT_AFTER_GIT_STAGE_ENV: &str = "LPM_INTERNAL_TEST_VERSION_ABORT_AFTER_GIT_STAGE";

/// Callbacks registered by `lpm-cli` only when built with
/// `internal-test-sigstore-mock`.
pub struct ReleaseFaultInjectionHooks {
    pub abort_after_manifest_write: fn(usize),
    pub abort_after_change_files: fn(),
    pub abort_after_release_commit: fn(),
    pub abort_after_git_stage: fn(&str),
}

static HOOKS: OnceLock<&'static ReleaseFaultInjectionHooks> = OnceLock::new();

pub fn register_hooks(hooks: &'static ReleaseFaultInjectionHooks) {
    let _ = HOOKS.set(hooks);
}

/// Refuses to run when a fault-injection variable is set but this build
/// cannot honour it, so a crash-recovery test never silently runs a release
/// to completion instead of aborting.
pub fn ensure_fault_injection_supported() -> Result<(), LpmError> {
    if HOOKS.get().is_some() {
        return Ok(());
    }
    match [
        ABORT_AFTER_MANIFEST_WRITES_ENV,
        ABORT_AFTER_CHANGE_FILES_ENV,
        ABORT_AFTER_COMMIT_ENV,
        ABORT_AFTER_GIT_STAGE_ENV,
    ]
    .into_iter()
    .find(|name| std::env::var_os(name).is_some())
    {
        Some(name) => Err(LpmError::Config(format!(
            "{name} is reserved for hermetic workflow tests; this lpm-rs binary was built \
             without the internal-test-sigstore-mock feature (run workflow tests through \
             scripts/ci/with-hermetic-workflow-cli.sh)"
        ))),
        None => Ok(()),
    }
}

pub(super) fn abort_after_manifest_write(write_count: usize) {
    if let Some(hooks) = HOOKS.get() {
        (hooks.abort_after_manifest_write)(write_count);
    }
}

pub(super) fn abort_after_change_files() {
    if let Some(hooks) = HOOKS.get() {
        (hooks.abort_after_change_files)();
    }
}

pub(super) fn abort_after_release_commit() {
    if let Some(hooks) = HOOKS.get() {
        (hooks.abort_after_release_commit)();
    }
}

pub(super) fn abort_after_git_stage(stage: &str) {
    if let Some(hooks) = HOOKS.get() {
        (hooks.abort_after_git_stage)(stage);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fault_injection_variables_are_refused_when_hooks_are_unregistered() {
        let _env = crate::test_env::ScopedEnv::set([(ABORT_AFTER_COMMIT_ENV, "1".into())]);
        let message = ensure_fault_injection_supported()
            .expect_err("unregistered builds must refuse")
            .to_string();
        assert!(message.contains(ABORT_AFTER_COMMIT_ENV), "{message}");
        assert!(
            message.contains("with-hermetic-workflow-cli.sh"),
            "{message}"
        );
    }

    #[test]
    fn plain_runs_are_unaffected() {
        let _env = crate::test_env::ScopedEnv::update([
            (ABORT_AFTER_MANIFEST_WRITES_ENV, None),
            (ABORT_AFTER_COMMIT_ENV, None),
            (ABORT_AFTER_GIT_STAGE_ENV, None),
        ]);
        ensure_fault_injection_supported().expect("no fault injection requested");
    }
}
