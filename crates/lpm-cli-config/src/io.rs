use crate::global_config::GlobalConfig;
use lpm_common::LpmError;

pub fn read_config(path: &std::path::Path) -> Result<toml::Value, LpmError> {
    let content = match lpm_common::read_text_file_capped_nofollow(
        path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            return Ok(toml::Value::Table(toml::map::Map::new()));
        }
        Err(error) => return Err(LpmError::Config(error.to_string())),
    };
    toml::from_str(&content).map_err(|e| LpmError::Config(format!("config parse error: {e}")))
}

/// Runs `body` holding the transaction lock every config write takes, so
/// neither `config.toml` nor a posture change made through it lands until
/// `body` returns.
pub async fn with_config_transaction_lock<R, E: From<LpmError>>(
    body: impl FnOnce() -> Result<R, E>,
) -> Result<R, E> {
    let path = lpm_common::LpmRoot::from_env()?.root().join("config.toml");
    ensure_config_parent(&path)?;
    let _lock = acquire_config_lock(&path.with_file_name(".config.lock")).await?;
    body()
}

/// Runs `update` under `.config.lock` with a validated `GlobalConfig`,
/// writes `config.toml` atomically when changed, and commits `transaction`,
/// restoring the previous file snapshot if the commit fails.
pub async fn update_config_with_commit<R, Tx>(
    path: &std::path::Path,
    begin_transaction: impl FnOnce() -> Result<Tx, LpmError>,
    update: impl FnOnce(&mut GlobalConfig) -> Result<(R, bool), LpmError>,
    commit: impl FnOnce(Tx) -> Result<(), LpmError>,
    on_commit_failure: impl FnOnce(LpmError, Result<(), LpmError>) -> LpmError,
) -> Result<R, LpmError> {
    ensure_config_parent(path)?;
    let lock_path = path.with_file_name(".config.lock");
    let _lock = acquire_config_lock(&lock_path).await?;
    let snapshot = ConfigFileSnapshot::capture(path)?;
    let transaction = begin_transaction()?;
    let mut config = GlobalConfig::from_value(snapshot.parse(path)?)?;
    let (result, storage_changed) = update(&mut config)?;
    config.validate_security_controls()?;
    let config = config.into_value();
    let config_changed = storage_changed && snapshot.differs_from(&config, path)?;
    if config_changed {
        write_config(path, &config, snapshot.content.as_deref())?;
    }
    if let Err(error) = commit(transaction) {
        let rollback = if config_changed {
            snapshot.restore(path)
        } else {
            Ok(())
        };
        return Err(on_commit_failure(error, rollback));
    }
    Ok(result)
}

fn ensure_config_parent(path: &std::path::Path) -> Result<(), LpmError> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    #[cfg(unix)]
    let create_parent = !parent.exists();
    std::fs::create_dir_all(parent)?;
    #[cfg(unix)]
    if create_parent {
        use std::os::unix::fs::PermissionsExt as _;

        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

async fn acquire_config_lock(
    path: &std::path::Path,
) -> Result<lpm_common::ExclusiveLockHandle, LpmError> {
    acquire_config_lock_with_timeout(path, std::time::Duration::from_secs(30)).await
}

/// Active test waiters observing config-lock contention. Stays zero outside
/// `wait_for_config_lock_contention`, so unified `test-support` builds never
/// record or allocate during production retries.
#[cfg(any(test, feature = "test-support"))]
static CONFIG_LOCK_CONTENTION_RECORDERS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Config locks found held while at least one test waiter is observing.
#[cfg(any(test, feature = "test-support"))]
static CONTENDED_CONFIG_LOCKS: std::sync::Mutex<Vec<std::path::PathBuf>> =
    std::sync::Mutex::new(Vec::new());

/// Waits until a caller has found `path` held, or panics after `timeout`.
#[cfg(any(test, feature = "test-support"))]
pub fn wait_for_config_lock_contention(path: &std::path::Path, timeout: std::time::Duration) {
    struct RecorderGuard;
    impl Drop for RecorderGuard {
        fn drop(&mut self) {
            if CONFIG_LOCK_CONTENTION_RECORDERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
                == 1
            {
                CONTENDED_CONFIG_LOCKS
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
            }
        }
    }

    CONFIG_LOCK_CONTENTION_RECORDERS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    let _guard = RecorderGuard;
    let deadline = std::time::Instant::now() + timeout;
    while !CONTENDED_CONFIG_LOCKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|contended| contended == path)
    {
        assert!(
            std::time::Instant::now() < deadline,
            "nothing waited on the config lock {}",
            path.display()
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

async fn acquire_config_lock_with_timeout(
    path: &std::path::Path,
    timeout: std::time::Duration,
) -> Result<lpm_common::ExclusiveLockHandle, LpmError> {
    let started = std::time::Instant::now();
    loop {
        if let Some(lock) = lpm_common::try_acquire_exclusive_lock(path)? {
            return Ok(lock);
        }
        #[cfg(any(test, feature = "test-support"))]
        if CONFIG_LOCK_CONTENTION_RECORDERS.load(std::sync::atomic::Ordering::Acquire) > 0 {
            CONTENDED_CONFIG_LOCKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(path.to_path_buf());
        }
        if started.elapsed() >= timeout {
            return Err(LpmError::Config(format!(
                "timed out after {} seconds waiting for the config transaction lock {}. Another \
                 LPM command is changing your settings, possibly waiting at an approval prompt; \
                 finish or cancel it, then retry.",
                timeout.as_secs_f64(),
                path.display()
            )));
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

struct ConfigFileSnapshot {
    content: Option<String>,
    #[cfg(unix)]
    mode: Option<u32>,
}

impl ConfigFileSnapshot {
    fn capture(path: &std::path::Path) -> Result<Self, LpmError> {
        match lpm_common::read_text_file_capped_nofollow(
            path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) {
            Ok(content) => {
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt as _;
                    Some(std::fs::metadata(path)?.permissions().mode() & 0o7777)
                };
                Ok(Self {
                    content: Some(content),
                    #[cfg(unix)]
                    mode,
                })
            }
            Err(lpm_common::BoundedReadError::NotFound { .. }) => Ok(Self {
                content: None,
                #[cfg(unix)]
                mode: None,
            }),
            Err(error) => Err(LpmError::Config(error.to_string())),
        }
    }

    pub fn restore(&self, path: &std::path::Path) -> Result<(), LpmError> {
        if let Some(content) = self.content.as_ref() {
            let options = lpm_common::AtomicWriteOptions::new();
            #[cfg(unix)]
            let options = self.mode.map_or(options, |mode| options.unix_mode(mode));
            lpm_common::write_file_atomic_with_options(path, content.as_bytes(), options)?;
        } else {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(LpmError::Io(error)),
            }
        }
        Ok(())
    }

    pub fn parse(&self, path: &std::path::Path) -> Result<toml::Value, LpmError> {
        match self.content.as_deref() {
            Some(content) => toml::from_str(content)
                .map_err(|error| LpmError::Config(format!("config parse error: {error}"))),
            None => Ok(toml::Value::Table(toml::map::Map::new())),
        }
        .map_err(|error| match error {
            LpmError::Config(message) => LpmError::Config(format!("{}: {message}", path.display())),
            error => error,
        })
    }

    pub fn differs_from(
        &self,
        config: &toml::Value,
        path: &std::path::Path,
    ) -> Result<bool, LpmError> {
        match self.content.as_deref() {
            Some(content) => {
                let current: toml::Value = toml::from_str(content).map_err(|error| {
                    LpmError::Config(format!("config parse error in {}: {error}", path.display()))
                })?;
                Ok(current != *config)
            }
            None => Ok(config.as_table().is_some_and(|table| !table.is_empty())),
        }
    }
}

fn write_config(
    path: &std::path::Path,
    config: &toml::Value,
    existing: Option<&str>,
) -> Result<(), LpmError> {
    ensure_config_parent(path)?;
    let content = render_config_preserving_layout(path, existing.unwrap_or_default(), config)?;
    if content.len() as u64 > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES {
        return Err(LpmError::Config(format!(
            "config serialize error: {} exceeds the {}-byte limit after serialization",
            path.display(),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )));
    }
    lpm_common::write_file_atomic_with_options(
        path,
        content,
        lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
    )
    .map_err(LpmError::Io)
}

fn render_config_preserving_layout(
    path: &std::path::Path,
    existing: &str,
    config: &toml::Value,
) -> Result<String, LpmError> {
    let mut document = existing
        .parse::<toml_edit::DocumentMut>()
        .map_err(|error| {
            LpmError::Config(format!("config parse error in {}: {error}", path.display()))
        })?;
    let replacement = toml::to_string_pretty(config)
        .map_err(|error| LpmError::Config(format!("config serialize error: {error}")))?
        .parse::<toml_edit::DocumentMut>()
        .map_err(|error| LpmError::Config(format!("config serialize error: {error}")))?;
    merge_document_table(document.as_table_mut(), replacement.as_table());
    Ok(document.to_string())
}

fn merge_document_table(target: &mut toml_edit::Table, replacement: &toml_edit::Table) {
    let removed: Vec<_> = target
        .iter()
        .filter(|(key, _)| !replacement.contains_key(key))
        .map(|(key, _)| key.to_string())
        .collect();
    for key in removed {
        target.remove(&key);
    }

    for (key, replacement_item) in replacement {
        let Some(target_item) = target.get_mut(key) else {
            target.insert(key, replacement_item.clone());
            continue;
        };
        if document_items_equal(target_item, replacement_item) {
            continue;
        }
        if let (Some(target_table), Some(replacement_table)) =
            (target_item.as_table_mut(), replacement_item.as_table())
        {
            merge_document_table(target_table, replacement_table);
        } else {
            let mut item = replacement_item.clone();
            preserve_item_decor(target_item, &mut item);
            *target_item = item;
        }
    }
}

fn document_items_equal(left: &toml_edit::Item, right: &toml_edit::Item) -> bool {
    match (left, right) {
        (toml_edit::Item::None, toml_edit::Item::None) => true,
        (toml_edit::Item::Value(left), toml_edit::Item::Value(right)) => {
            document_values_equal(left, right)
        }
        (toml_edit::Item::Table(left), toml_edit::Item::Table(right)) => {
            document_tables_equal(left, right)
        }
        (toml_edit::Item::ArrayOfTables(left), toml_edit::Item::ArrayOfTables(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right.iter())
                    .all(|(left, right)| document_tables_equal(left, right))
        }
        _ => false,
    }
}

fn document_values_equal(left: &toml_edit::Value, right: &toml_edit::Value) -> bool {
    match (left, right) {
        (toml_edit::Value::String(left), toml_edit::Value::String(right)) => {
            left.value() == right.value()
        }
        (toml_edit::Value::Integer(left), toml_edit::Value::Integer(right)) => {
            left.value() == right.value()
        }
        (toml_edit::Value::Float(left), toml_edit::Value::Float(right)) => {
            left.value() == right.value()
        }
        (toml_edit::Value::Boolean(left), toml_edit::Value::Boolean(right)) => {
            left.value() == right.value()
        }
        (toml_edit::Value::Datetime(left), toml_edit::Value::Datetime(right)) => {
            left.value() == right.value()
        }
        (toml_edit::Value::Array(left), toml_edit::Value::Array(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right.iter())
                    .all(|(left, right)| document_values_equal(left, right))
        }
        (toml_edit::Value::InlineTable(left), toml_edit::Value::InlineTable(right)) => {
            left.len() == right.len()
                && left.iter().all(|(key, left)| {
                    right
                        .get(key)
                        .is_some_and(|right| document_values_equal(left, right))
                })
        }
        _ => false,
    }
}

fn document_tables_equal(left: &toml_edit::Table, right: &toml_edit::Table) -> bool {
    left.len() == right.len()
        && left.iter().all(|(key, left)| {
            right
                .get(key)
                .is_some_and(|right| document_items_equal(left, right))
        })
}

fn preserve_item_decor(previous: &toml_edit::Item, replacement: &mut toml_edit::Item) {
    match (previous, replacement) {
        (toml_edit::Item::Value(previous), toml_edit::Item::Value(replacement)) => {
            *replacement.decor_mut() = previous.decor().clone();
        }
        (toml_edit::Item::Table(previous), toml_edit::Item::Table(replacement)) => {
            *replacement.decor_mut() = previous.decor().clone();
        }
        _ => {}
    }
}

/// A TOML value as JSON. A datetime becomes its TOML text: serde would
/// otherwise wrap it in the `toml` crate's private datetime marker.
pub fn config_value_to_json(value: &toml::Value) -> serde_json::Value {
    match value {
        toml::Value::String(value) => serde_json::Value::String(value.clone()),
        toml::Value::Integer(value) => serde_json::Value::from(*value),
        toml::Value::Float(value) => serde_json::Number::from_f64(*value)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        toml::Value::Boolean(value) => serde_json::Value::Bool(*value),
        toml::Value::Datetime(value) => serde_json::Value::String(value.to_string()),
        toml::Value::Array(values) => {
            serde_json::Value::Array(values.iter().map(config_value_to_json).collect())
        }
        toml::Value::Table(table) => serde_json::Value::Object(
            table
                .iter()
                .map(|(key, value)| (key.clone(), config_value_to_json(value)))
                .collect(),
        ),
    }
}

pub fn redact_config_json_value(key: &str, value: serde_json::Value) -> serde_json::Value {
    if config_key_is_sensitive(key) {
        return serde_json::Value::String("[REDACTED]".to_string());
    }
    match value {
        serde_json::Value::String(value) => {
            serde_json::Value::String(redact_url_credentials(value))
        }
        serde_json::Value::Array(values) if key == "command" || key.ends_with(".command") => {
            serde_json::Value::Array(redact_command_arguments(values))
        }
        serde_json::Value::Array(values) => serde_json::Value::Array(
            values
                .into_iter()
                .map(|value| redact_config_json_value(key, value))
                .collect(),
        ),
        serde_json::Value::Object(values) => serde_json::Value::Object(
            values
                .into_iter()
                .map(|(child, value)| {
                    let child_key = if key.is_empty() {
                        child.clone()
                    } else {
                        format!("{key}.{child}")
                    };
                    (child, redact_config_json_value(&child_key, value))
                })
                .collect(),
        ),
        value => value,
    }
}

fn config_key_is_sensitive(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase();
    normalized.split('.').any(|component| {
        let compact: String = component
            .chars()
            .filter(|character| character.is_ascii_alphanumeric())
            .collect();
        component
            .split(|character: char| !character.is_ascii_alphanumeric())
            .any(is_sensitive_key_part)
            || [
                "password",
                "passwd",
                "secret",
                "token",
                "credential",
                "credentials",
                "authorization",
                "apikey",
                "accesstoken",
                "refreshtoken",
                "clientsecret",
                "privatekey",
                "cookie",
                "signature",
            ]
            .iter()
            .any(|suffix| compact == *suffix || compact.ends_with(suffix))
    })
}

fn is_sensitive_key_part(part: &str) -> bool {
    matches!(
        part,
        "auth"
            | "password"
            | "passwd"
            | "secret"
            | "token"
            | "credential"
            | "credentials"
            | "authorization"
            | "apikey"
            | "accesstoken"
            | "refreshtoken"
            | "clientsecret"
            | "privatekey"
            | "cookie"
            | "signature"
    )
}

fn redact_url_credentials(value: String) -> String {
    if !value.contains("://") {
        return value;
    }
    let Ok(mut url) = url::Url::parse(&value) else {
        return value;
    };
    let mut changed = false;
    if !url.username().is_empty() {
        let _ = url.set_username("REDACTED");
        changed = true;
    }
    if url.password().is_some() {
        let _ = url.set_password(Some("REDACTED"));
        changed = true;
    }
    if url.query().is_some() {
        let pairs: Vec<_> = url
            .query_pairs()
            .map(|(key, value)| {
                let value = if config_key_is_sensitive(&key) {
                    std::borrow::Cow::Borrowed("REDACTED")
                } else {
                    value
                };
                (key.into_owned(), value.into_owned())
            })
            .collect();
        if pairs.iter().any(|(_, value)| value == "REDACTED") {
            url.query_pairs_mut().clear().extend_pairs(pairs);
            changed = true;
        }
    }
    if changed { url.to_string() } else { value }
}

fn redact_command_arguments(mut values: Vec<serde_json::Value>) -> Vec<serde_json::Value> {
    let mut redact_next = false;
    for value in &mut values {
        let Some(argument) = value.as_str() else {
            redact_next = false;
            continue;
        };
        if redact_next {
            *value = serde_json::Value::String("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        // Classify complete URLs and headers before splitting assignments: their
        // credentials can contain '=' and must not survive as part of a flag name.
        let redacted_url = redact_url_credentials(argument.to_string());
        if redacted_url != argument {
            *value = serde_json::Value::String(redacted_url);
        } else if argument
            .split_once(':')
            .is_some_and(|(header, _)| config_key_is_sensitive(header))
        {
            *value = serde_json::Value::String(format!(
                "{}: [REDACTED]",
                argument.split_once(':').expect("header was present").0
            ));
        } else if let Some((flag, assigned)) = argument.split_once('=') {
            if config_key_is_sensitive(flag) {
                *value = serde_json::Value::String(format!("{flag}=[REDACTED]"));
            } else {
                let redacted = redact_url_credentials(assigned.to_string());
                if redacted != assigned {
                    *value = serde_json::Value::String(format!("{flag}={redacted}"));
                }
            }
        } else if argument.starts_with('-')
            && config_key_is_sensitive(argument.trim_start_matches('-'))
        {
            redact_next = true;
        }
    }
    values
}

pub fn config_value_at_path<'a>(
    config: &'a toml::map::Map<String, toml::Value>,
    key: &str,
) -> Option<&'a toml::Value> {
    let mut segments = key.split('.');
    let first = segments.next()?;
    if first.is_empty() {
        return None;
    }
    let mut value = config.get(first)?;
    for segment in segments {
        if segment.is_empty() {
            return None;
        }
        value = value.as_table()?.get(segment)?;
    }
    Some(value)
}

pub fn remove_config_value_at_path(
    config: &mut toml::map::Map<String, toml::Value>,
    key: &str,
) -> bool {
    let mut segments = key.split('.').peekable();
    let mut table = config;
    while let Some(segment) = segments.next() {
        if segment.is_empty() {
            return false;
        }
        if segments.peek().is_none() {
            return table.remove(segment).is_some();
        }
        let Some(next) = table.get_mut(segment).and_then(toml::Value::as_table_mut) else {
            return false;
        };
        table = next;
    }
    false
}

pub fn config_value_for_display(value: &toml::Value) -> String {
    match value {
        toml::Value::Boolean(value) => value.to_string(),
        toml::Value::Integer(value) => value.to_string(),
        toml::Value::Float(value) => value.to_string(),
        toml::Value::Datetime(value) => value.to_string(),
        _ => value.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_redaction_handles_url_values_in_flag_assignments() {
        assert_eq!(
            redact_config_json_value(
                "command",
                serde_json::json!([
                    "fixture",
                    "--endpoint=https://user:password@example.com/?token=credential"
                ])
            )[1],
            "--endpoint=https://REDACTED:REDACTED@example.com/?token=REDACTED"
        );
    }

    #[test]
    fn command_redaction_hides_complete_authorization_headers_with_padding() {
        assert_eq!(
            redact_config_json_value(
                "command",
                serde_json::json!(["fixture", "--header", "Authorization: Basic credential=="])
            )[2],
            "Authorization: [REDACTED]"
        );
    }

    #[test]
    fn command_redaction_handles_credential_urls_before_flag_detection() {
        let value = redact_config_json_value(
            "policy.extensions.fixture.command",
            serde_json::json!([
                "/usr/bin/fixture",
                "--endpoint",
                "https://fixture-user:fixture-password@example.com/feed?token=fixture-token",
                "--mode",
                "report"
            ]),
        );
        assert_eq!(
            value[2],
            "https://REDACTED:REDACTED@example.com/feed?token=REDACTED"
        );
        assert_eq!(value[3], "--mode");
        assert_eq!(value[4], "report");
    }

    #[test]
    fn config_writer_rejects_serialized_output_above_the_read_cap() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "color = \"always\"\n").unwrap();
        let before = std::fs::read(&path).unwrap();
        let oversized = "x".repeat(lpm_common::CONFIG_FILE_SIZE_CAP_BYTES as usize);
        let mut table = toml::map::Map::new();
        table.insert("payload".to_string(), toml::Value::String(oversized));

        let err = write_config(
            &path,
            &toml::Value::Table(table),
            Some("color = \"always\"\n"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("exceeds"), "got: {err}");
        assert_eq!(std::fs::read(path).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn config_reader_rejects_a_fifo_without_waiting_for_a_writer() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let result = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(
            result,
            0,
            "mkfifo failed: {}",
            std::io::Error::last_os_error()
        );

        let started = std::time::Instant::now();
        let err = read_config(&path).unwrap_err();
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(err.to_string().contains("regular file"), "got: {err}");
    }

    #[tokio::test]
    async fn config_lock_contention_has_a_bounded_wait() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join(".config.lock");
        let _held = lpm_common::acquire_exclusive_lock(&path).unwrap();

        let started = std::time::Instant::now();
        let error =
            match acquire_config_lock_with_timeout(&path, std::time::Duration::from_millis(75))
                .await
            {
                Ok(_) => panic!("contended config lock unexpectedly succeeded"),
                Err(error) => error,
            };

        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(error.to_string().contains("timed out"), "got: {error}");
        assert!(
            error
                .to_string()
                .contains("finish or cancel it, then retry"),
            "got: {error}"
        );
        assert!(
            !CONTENDED_CONFIG_LOCKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .any(|recorded| recorded == &path),
            "contended config lock must not accumulate in global state without an active waiter"
        );
    }

    #[test]
    fn redaction_covers_composite_secret_keys_urls_and_command_arguments() {
        assert_eq!(
            redact_config_json_value("registry.api_key", serde_json::json!("secret")),
            serde_json::json!("[REDACTED]")
        );
        assert_eq!(
            redact_config_json_value(
                "registry",
                serde_json::json!("https://user:pass@example.test/path?access_token=secret")
            ),
            serde_json::json!("https://REDACTED:REDACTED@example.test/path?access_token=REDACTED")
        );
        assert_eq!(
            redact_config_json_value(
                "policy.extensions.scan.command",
                serde_json::json!([
                    "scanner",
                    "--api-key",
                    "secret",
                    "https://user:pass@example.test/input"
                ])
            ),
            serde_json::json!([
                "scanner",
                "--api-key",
                "[REDACTED]",
                "https://REDACTED:REDACTED@example.test/input"
            ])
        );
    }
}
