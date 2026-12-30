use lpm_cli_config::npm_firewall_config::NpmFirewallMode;
use lpm_cli_config::release_age_config::{DEFAULT_MIN_RELEASE_AGE_SECS, ReleaseAgePolicy};
use lpm_cli_config::sandbox_config::{ResolvedSandboxMode, SandboxModeKey};
use lpm_cli_config::script_policy_config::ScriptPolicy;
use lpm_cli_config::typosquat_config::TyposquatGuardSelection;
use lpm_common::EnforceMode;

/// Ordering contract for security controls governed by the monotonic authority
/// hierarchy: `ManagedPolicy > ApprovedStore / User Config > Project / CLI`.
pub trait MonotonicControl: Copy + Eq {
    fn builtin_default() -> Self;
    fn loosens(self, floor: Self) -> bool;

    fn stricter(self, other: Self) -> Self {
        if other.loosens(self) { self } else { other }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReleaseAgeSecs(pub u64);

impl MonotonicControl for ReleaseAgeSecs {
    fn builtin_default() -> Self {
        Self(DEFAULT_MIN_RELEASE_AGE_SECS)
    }

    fn loosens(self, floor: Self) -> bool {
        self.0 < floor.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SandboxAllowDegraded(pub bool);

impl MonotonicControl for SandboxAllowDegraded {
    fn builtin_default() -> Self {
        Self(false)
    }

    fn loosens(self, floor: Self) -> bool {
        self.0 && !floor.0
    }
}

impl MonotonicControl for ResolvedSandboxMode {
    fn builtin_default() -> Self {
        Self::Default
    }

    fn loosens(self, floor: Self) -> bool {
        Self::loosens(self, floor)
    }
}

impl MonotonicControl for SandboxModeKey {
    fn builtin_default() -> Self {
        Self::Default
    }

    fn loosens(self, floor: Self) -> bool {
        Self::loosens(self, floor)
    }
}

impl MonotonicControl for ReleaseAgePolicy {
    fn builtin_default() -> Self {
        Self::Direct
    }

    fn loosens(self, floor: Self) -> bool {
        Self::loosens(self, floor)
    }
}

impl MonotonicControl for ScriptPolicy {
    fn builtin_default() -> Self {
        Self::Deny
    }

    fn loosens(self, floor: Self) -> bool {
        lpm_cli_config::precedence::PurePolicyKnob::loosens(self, floor)
    }
}

impl MonotonicControl for EnforceMode {
    fn builtin_default() -> Self {
        Self::Deny
    }

    fn loosens(self, floor: Self) -> bool {
        crate::security_floor::sigstore_loosens(self, floor)
    }
}

impl MonotonicControl for TyposquatGuardSelection {
    fn builtin_default() -> Self {
        Self::Default
    }

    fn loosens(self, floor: Self) -> bool {
        Self::loosens(self, floor)
    }
}

impl MonotonicControl for NpmFirewallMode {
    fn builtin_default() -> Self {
        Self::Off
    }

    fn loosens(self, floor: Self) -> bool {
        Self::loosens(self, floor)
    }
}

impl MonotonicControl for lpm_common::PackageImportMethod {
    fn builtin_default() -> Self {
        Self::Auto
    }

    fn loosens(self, floor: Self) -> bool {
        Self::loosens(self, floor)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorityDecision<T> {
    Allow(T),
    ManagedDenied { enforced: T, requested: T },
    NeedsUserApproval { user_floor: T, requested: T },
}

/// Separate managed and user floors so a request between a looser managed floor
/// and a stricter user floor triggers user approval instead of managed denial,
/// and unset layers always join to at least the effective floor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityFloors<T> {
    pub managed: Option<T>,
    pub user: T,
}

impl<T: MonotonicControl> AuthorityFloors<T> {
    pub fn new(managed: Option<T>, approved_store: T, user_config: Option<T>) -> Self {
        let user = user_config.map_or(approved_store, |cfg| approved_store.stricter(cfg));
        Self { managed, user }
    }

    pub fn with_explicit_floors(managed: Option<T>, user: T) -> Self {
        Self { managed, user }
    }

    pub fn effective_floor(&self) -> T {
        self.managed
            .map_or(self.user, |managed| managed.stricter(self.user))
    }

    pub fn evaluate(&self, requested: Option<T>) -> AuthorityDecision<T> {
        let effective_floor = self.effective_floor();
        let Some(requested) = requested else {
            return AuthorityDecision::Allow(effective_floor.stricter(T::builtin_default()));
        };
        if let Some(managed) = self.managed
            && requested.loosens(managed)
        {
            return AuthorityDecision::ManagedDenied {
                enforced: managed,
                requested,
            };
        }
        if requested.loosens(self.user) {
            return AuthorityDecision::NeedsUserApproval {
                user_floor: self.user,
                requested,
            };
        }
        AuthorityDecision::Allow(effective_floor.stricter(requested))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_request_joins_to_managed_and_user_floors_never_falling_back() {
        let floors = AuthorityFloors::new(
            Some(ResolvedSandboxMode::Strict),
            ResolvedSandboxMode::Default,
            None,
        );
        assert_eq!(
            floors.evaluate(None),
            AuthorityDecision::Allow(ResolvedSandboxMode::Strict)
        );

        let user_only = AuthorityFloors::new(
            None,
            ResolvedSandboxMode::Default,
            Some(ResolvedSandboxMode::Strict),
        );
        assert_eq!(
            user_only.evaluate(None),
            AuthorityDecision::Allow(ResolvedSandboxMode::Strict)
        );
    }

    #[test]
    fn unset_request_never_weakens_builtin_default_toward_looser_approved_floor() {
        let mode_floors = AuthorityFloors::new(None, SandboxModeKey::None, None);
        assert_eq!(
            mode_floors.evaluate(None),
            AuthorityDecision::Allow(SandboxModeKey::Default)
        );

        let degraded_floors = AuthorityFloors::new(None, SandboxAllowDegraded(true), None);
        assert_eq!(
            degraded_floors.evaluate(None),
            AuthorityDecision::Allow(SandboxAllowDegraded(false))
        );
    }

    #[test]
    fn intermediate_request_between_managed_and_user_floor_requires_user_approval() {
        let floors = AuthorityFloors::new(
            Some(ReleaseAgeSecs(86_400)),
            ReleaseAgeSecs(7 * 86_400),
            None,
        );

        assert_eq!(
            floors.evaluate(Some(ReleaseAgeSecs(2 * 86_400))),
            AuthorityDecision::NeedsUserApproval {
                user_floor: ReleaseAgeSecs(7 * 86_400),
                requested: ReleaseAgeSecs(2 * 86_400),
            }
        );
        assert_eq!(
            floors.evaluate(Some(ReleaseAgeSecs(43_200))),
            AuthorityDecision::ManagedDenied {
                enforced: ReleaseAgeSecs(86_400),
                requested: ReleaseAgeSecs(43_200),
            }
        );
        assert_eq!(
            floors.evaluate(Some(ReleaseAgeSecs(10 * 86_400))),
            AuthorityDecision::Allow(ReleaseAgeSecs(10 * 86_400))
        );
    }

    #[test]
    fn allow_degraded_false_is_stricter_than_true() {
        let floors = AuthorityFloors::new(
            Some(SandboxAllowDegraded(false)),
            SandboxAllowDegraded(true),
            Some(SandboxAllowDegraded(true)),
        );
        assert_eq!(floors.effective_floor(), SandboxAllowDegraded(false));
        assert_eq!(
            floors.evaluate(None),
            AuthorityDecision::Allow(SandboxAllowDegraded(false))
        );
        assert_eq!(
            floors.evaluate(Some(SandboxAllowDegraded(true))),
            AuthorityDecision::ManagedDenied {
                enforced: SandboxAllowDegraded(false),
                requested: SandboxAllowDegraded(true),
            }
        );
    }
}
