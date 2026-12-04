//! Building an upload's request, and giving up on one only once it stops moving.

use super::*;

/// The most of an upload the operating system may still be sending once its
/// last bytes are handed over: the largest send buffer Linux and macOS grow a
/// socket's to by default.
pub(super) const UPLOAD_BYTES_IN_FLIGHT: u64 = 4 * 1024 * 1024;
/// The slowest uplink an upload allows for while those bytes drain: 1 Mbit/s.
pub(super) const SLOWEST_UPLINK_BYTES_PER_SECOND: u64 = 128 * 1024;
/// One upload attempt's request, reading the artifact from its start, and
/// how its body moves.
pub(super) fn upload_request(
    client: &Client,
    url: &reqwest::Url,
    bearer: String,
    artifact: &File,
    artifact_len: u64,
    digests: &ArtifactDigests,
    duration_ms: u64,
) -> Result<(reqwest::RequestBuilder, Arc<UploadProgress>), RemoteCacheRequestError> {
    let mut body_file = artifact.try_clone().map_err(|error| {
        RemoteCacheRequestError::Message(format!(
            "failed to retain remote cache artifact for upload: {error}"
        ))
    })?;
    body_file.rewind().map_err(|error| {
        RemoteCacheRequestError::Message(format!(
            "failed to rewind remote cache artifact for upload: {error}"
        ))
    })?;
    let progress = UploadProgress::new(artifact_len);
    let moved = Arc::clone(&progress);
    let body = futures::StreamExt::inspect(
        tokio_util::io::ReaderStream::with_capacity(
            tokio::fs::File::from_std(body_file),
            UPLOAD_READ_BYTES,
        ),
        move |chunk| {
            if let Ok(chunk) = chunk {
                moved.moved(chunk.len());
            }
        },
    );
    let mut request = client
        .put(url.clone())
        .bearer_auth(bearer)
        // Vercel's cache refuses an upload without it (HTTP 415).
        .header(CONTENT_TYPE, "application/octet-stream")
        .header(CONTENT_LENGTH, artifact_len.to_string())
        .header(ARTIFACT_DURATION_HEADER, duration_ms.to_string())
        .header(ARTIFACT_SHA_HEADER, digests.sha256_hex.as_str())
        .header(
            ARTIFACT_CLIENT_INTERACTIVE_HEADER,
            if std::io::stdout().is_terminal() {
                "1"
            } else {
                "0"
            },
        )
        .body(Body::wrap_stream(body));
    if let Some(tag) = digests.hmac_tag.as_deref() {
        request = request.header(ARTIFACT_TAG_HEADER, tag);
    }
    if let Some(ci) = ci_name() {
        request = request.header(ARTIFACT_CLIENT_CI_HEADER, ci);
    }
    Ok((request, progress))
}

/// When an upload's body last handed bytes to its connection, and whether it
/// has handed over all of them, for [`until_stalled`].
pub(super) struct UploadProgress {
    pub(super) started: tokio::time::Instant,
    pub(super) last_moved_ms: AtomicU64,
    pub(super) sent: AtomicU64,
    pub(super) len: u64,
}

impl UploadProgress {
    pub(super) fn new(len: u64) -> Arc<Self> {
        Arc::new(Self {
            started: tokio::time::Instant::now(),
            last_moved_ms: AtomicU64::new(0),
            sent: AtomicU64::new(0),
            len,
        })
    }

    pub(super) fn moved(&self, bytes: usize) {
        self.sent.fetch_add(bytes as u64, Ordering::Relaxed);
        self.last_moved_ms.store(
            u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    pub(super) fn quiet_for(&self) -> Duration {
        self.started.elapsed().saturating_sub(Duration::from_millis(
            self.last_moved_ms.load(Ordering::Relaxed),
        ))
    }

    pub(super) fn body_sent(&self) -> bool {
        self.sent.load(Ordering::Relaxed) >= self.len
    }
}

/// Runs an upload's request until it answers, or until its body stops moving
/// for `idle`; None when it stalled. The operating system may still be
/// sending up to [`UPLOAD_BYTES_IN_FLIGHT`] once the body is all handed over,
/// so the server then gets as long as those bytes take at the slowest uplink,
/// on top of `idle`, to receive them and answer.
pub(super) async fn until_stalled<T>(
    progress: &UploadProgress,
    idle: Duration,
    request: impl Future<Output = T>,
) -> Option<T> {
    let draining = idle + in_flight_drain(progress.len);
    tokio::pin!(request);
    loop {
        let allowed = if progress.body_sent() { draining } else { idle };
        let quiet = progress.quiet_for();
        if quiet >= allowed {
            return None;
        }
        tokio::select! {
            biased;
            answered = &mut request => return Some(answered),
            () = tokio::time::sleep(allowed - quiet) => {}
        }
    }
}

/// How long the part of an upload of `len` bytes the operating system may
/// still hold takes to leave at the slowest uplink allowed for.
pub(super) fn in_flight_drain(len: u64) -> Duration {
    Duration::from_millis(len.min(UPLOAD_BYTES_IN_FLIGHT) * 1000 / SLOWEST_UPLINK_BYTES_PER_SECOND)
}

/// Writes the artifact for `key` from its local cache entry to a private
/// temporary file, hashing it as it is written.
pub(super) fn write_artifact_from_local_entry(
    published: &lpm_task::cache::PublishedCacheEntry,
    signature_key: Option<&str>,
) -> Result<(tempfile::NamedTempFile, ArtifactDigests), String> {
    let artifact = tempfile::NamedTempFile::new()
        .map_err(|e| format!("failed to create remote cache artifact temp file: {e}"))?;
    let file = artifact
        .as_file()
        .try_clone()
        .map_err(|e| format!("failed to open remote cache artifact temp file: {e}"))?;
    let writer = DigestWriter::new(
        std::io::BufWriter::with_capacity(UPLOAD_READ_BYTES, file),
        signature_key,
    )?;
    let writer = lpm_task::cache::write_remote_artifact_from_local_entry(published, writer)
        .map_err(|e| format!("failed to create remote cache artifact: {e}"))?;
    Ok((artifact, writer.finish()?))
}

/// The CI the artifact was built in, as `x-artifact-client-ci` names it, or
/// None outside CI. Vercel's cache refuses a value that reads as a number.
pub(super) fn ci_name() -> Option<&'static str> {
    const NAMED: [&str; 5] = [
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "BUILDKITE",
        "CIRCLECI",
        "VERCEL",
    ];
    let set = |name: &str| std::env::var(name).is_ok_and(|value| !value.is_empty());
    NAMED
        .into_iter()
        .find(|name| set(name))
        .or_else(|| set("CI").then_some("CI"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    #[tokio::test(start_paused = true)]
    async fn an_upload_has_no_deadline_while_its_body_keeps_moving() {
        let idle = Duration::from_secs(30);
        let progress = UploadProgress::new(10 * MIB);
        let moving = Arc::clone(&progress);
        let started = tokio::time::Instant::now();

        let answered = until_stalled(&progress, idle, async move {
            for _ in 0..9 {
                tokio::time::sleep(Duration::from_secs(20)).await;
                moving.moved(MIB as usize);
            }
            tokio::time::sleep(Duration::from_secs(25)).await;
            "answered"
        })
        .await;

        assert_eq!(answered, Some("answered"));
        assert_eq!(started.elapsed(), Duration::from_secs(205));
    }

    #[tokio::test(start_paused = true)]
    async fn an_upload_whose_body_stops_moving_is_given_up_after_the_idle_timeout() {
        let idle = Duration::from_secs(30);
        let progress = UploadProgress::new(10 * MIB);
        progress.moved(MIB as usize);
        let started = tokio::time::Instant::now();

        let answered = until_stalled(&progress, idle, std::future::pending::<()>()).await;

        assert_eq!(answered, None);
        assert_eq!(started.elapsed(), idle);
    }

    #[tokio::test(start_paused = true)]
    async fn a_sent_upload_waits_for_the_bytes_the_os_still_holds_to_drain() {
        let idle = Duration::from_secs(30);
        let drain = in_flight_drain(64 * MIB);
        assert_eq!(drain, Duration::from_secs(32), "4 MiB at 1 Mbit/s");
        assert_eq!(in_flight_drain(64 * 1024), Duration::from_millis(500));

        let sent = UploadProgress::new(64 * MIB);
        sent.moved(64 * MIB as usize);
        let answered = until_stalled(&sent, idle, async {
            tokio::time::sleep(idle + drain - Duration::from_secs(1)).await;
            "answered"
        })
        .await;
        assert_eq!(answered, Some("answered"));

        let unanswered = UploadProgress::new(64 * MIB);
        unanswered.moved(64 * MIB as usize);
        let started = tokio::time::Instant::now();
        let answered = until_stalled(&unanswered, idle, std::future::pending::<()>()).await;
        assert_eq!(answered, None);
        assert_eq!(started.elapsed(), idle + drain);
    }
}
