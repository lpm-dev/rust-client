use thiserror::Error;

/// Errors returned by the cron scheduling engine and registry.
#[derive(Debug, Error)]
pub enum CronError {
    #[error("invalid cron schedule `{expr}`: {reason}")]
    ScheduleInvalid { expr: String, reason: String },

    #[error("invalid timezone `{tz}`: {reason}")]
    TimezoneInvalid { tz: String, reason: String },

    #[error("invalid job name `{name}`: {reason}")]
    InvalidName { name: String, reason: String },

    #[error("cron job `{name}` not found")]
    JobNotFound { name: String },

    #[error("cron job `{name}` already exists in this scope")]
    JobExists { name: String },

    #[error(
        "cron job name `{name}` matches multiple jobs ({matches}); pass --project, --global, or the job id"
    )]
    NameAmbiguous { name: String, matches: String },

    #[error("cron registry is corrupt: {0}")]
    RegistryCorrupt(String),

    #[error("cron project directory is missing or unsafe: {0}")]
    ProjectMissing(String),

    #[error("cron job `{name}` changed since it was approved and requires re-approval")]
    NeedsApproval { name: String },

    #[error("cron I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl CronError {
    /// Stable machine-readable error code for JSON envelopes and diagnostics.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ScheduleInvalid { .. } => "cron.schedule_invalid",
            Self::TimezoneInvalid { .. } => "cron.timezone_invalid",
            Self::InvalidName { .. } => "cron.invalid_name",
            Self::JobNotFound { .. } => "cron.job_not_found",
            Self::JobExists { .. } => "cron.job_exists",
            Self::NameAmbiguous { .. } => "cron.name_ambiguous",
            Self::RegistryCorrupt(_) => "cron.registry_corrupt",
            Self::ProjectMissing(_) => "cron.project_missing",
            Self::NeedsApproval { .. } => "cron.needs_approval",
            Self::Io(_) => "cron.io",
        }
    }
}
