//! `lpm mcp serve`: the stdio MCP server an editor launches.

use super::hosted::HostedRegistry;
use super::local_tools::{self, LocalTool, LocalTools};
use lpm_common::LpmError;
use lpm_registry::RegistryClient;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, ErrorData, Implementation, ListToolsResult,
    PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig, SubscriptionFilter,
};
use rmcp::service::{Peer, RequestContext, ServerInitializeError, SubscriptionContext};
use rmcp::{RoleServer, ServerHandler, ServiceExt};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// How long a tool listing waits for the registry's tools. The local tools
/// shouldn't wait on a slow network, and the registry's tools are announced
/// when they arrive.
const LISTING_WAIT: Duration = Duration::from_secs(5);

/// The first wait before the registry's tools are asked for again after a
/// listing went without them, doubled after each failure up to the longest.
const RECOVERY_FIRST_WAIT: Duration = Duration::from_secs(2);
const RECOVERY_LONGEST_WAIT: Duration = Duration::from_secs(60);

const INSTRUCTIONS: &str = "LPM.dev is a package registry for JavaScript and Swift. Its packages are named @lpm.dev/owner.package-name.
- Find packages with lpm_search, and evaluate one with lpm_package before recommending or installing it.
- Install a package as a dependency with lpm_install, or copy a package's source into a project to customize it with lpm_add. Both take the project's absolute path.
- Check a project's installed dependencies with lpm_audit.
Registry tools read what the LPM.dev account signed in with `lpm login` can read, and public packages without one.";

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub(super) async fn serve(
    client: &RegistryClient,
    explicit_token: Option<&str>,
) -> Result<(), LpmError> {
    let retired = tokio::task::spawn_blocking(super::remove_retired_runtime);
    let shutdown = CancellationToken::new();
    let _cancel_on_drop = CancelOnDrop(shutdown.clone());
    let server = LpmServer {
        hosted: Arc::new(HostedRegistry::new(client.clone_with_config())),
        local: LocalTools::new(
            std::env::current_exe()?,
            client,
            explicit_token.map(str::to_owned),
        ),
        tools_changed: Arc::new(tokio::sync::watch::Sender::new(0)),
        recovering: Arc::new(AtomicBool::new(false)),
        shutdown,
    };
    let (_, stdout) = rmcp::transport::stdio_pipes();
    let running = server
        .serve((stdin_on_own_thread()?, stdout))
        .await
        .map_err(startup_failure)?;
    running.waiting().await.map_err(service_task_failed)?;
    let _ = retired.await;
    Ok(())
}

const STDIN_READ_BYTES: usize = 64 * 1024;
const STDIN_CHUNKS_IN_FLIGHT: usize = 4;

/// Standard input, read on a thread of its own.
///
/// rmcp reads stdin on tokio's blocking pool unless both streams are Linux
/// FIFOs, and editors that launch servers through Node pass sockets. A read
/// waiting for the editor's next message holds its pool thread until the
/// editor writes, so with the pool capped it can leave no thread to write the
/// reply the editor is waiting for. The process doesn't wait for this thread
/// at exit: it can sit in a read until the editor closes stdin.
fn stdin_on_own_thread() -> std::io::Result<impl tokio::io::AsyncRead + Send + Unpin + 'static> {
    let (chunks_tx, mut chunks_rx) = tokio::sync::mpsc::channel::<
        std::io::Result<std::io::Cursor<Vec<u8>>>,
    >(STDIN_CHUNKS_IN_FLIGHT);
    std::thread::Builder::new()
        .name("lpm-mcp-stdin".to_owned())
        .spawn(move || {
            let mut stdin = std::io::stdin().lock();
            let mut buffer = vec![0_u8; STDIN_READ_BYTES];
            loop {
                let chunk = match std::io::Read::read(&mut stdin, &mut buffer) {
                    Ok(0) => return,
                    Ok(read) => Ok(std::io::Cursor::new(buffer[..read].to_vec())),
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => Err(error),
                };
                let failed = chunk.is_err();
                if chunks_tx.blocking_send(chunk).is_err() || failed {
                    return;
                }
            }
        })?;
    Ok(tokio_util::io::StreamReader::new(futures::stream::poll_fn(
        move |cx| chunks_rx.poll_recv(cx),
    )))
}

/// Why the stdio server couldn't start. A handshake the client got wrong is
/// described without what it sent or asked for: either can carry a URL with
/// credentials, and an editor keeps this text in its logs.
fn startup_failure(error: ServerInitializeError) -> LpmError {
    let reason = match error {
        ServerInitializeError::ExpectedInitializeRequest(_) => {
            "the client's first message wasn't an initialize request".to_owned()
        }
        ServerInitializeError::InitializeFailed(refusal) => format!(
            "the client's initialize request was refused with JSON-RPC error {}",
            refusal.code.0
        ),
        error @ (ServerInitializeError::ConnectionClosed(_)
        | ServerInitializeError::UnexpectedInitializeResponse(_)
        | ServerInitializeError::TransportError { .. }
        | ServerInitializeError::Cancelled) => error.to_string(),
        _ => "the MCP handshake failed".to_owned(),
    };
    LpmError::Mcp(format!("the MCP server couldn't start: {reason}"))
}

/// The server's task ended without returning: it panicked or was cancelled.
fn service_task_failed(error: tokio::task::JoinError) -> LpmError {
    LpmError::Internal(format!("the MCP server stopped: {error}"))
}

struct LpmServer {
    hosted: Arc<HostedRegistry>,
    local: LocalTools,
    /// How many times the registry's tools arrived after a listing went
    /// without them, for `subscriptions/listen` streams.
    tools_changed: Arc<tokio::sync::watch::Sender<u64>>,
    /// Whether the registry's tools are being asked for again.
    recovering: Arc<AtomicBool>,
    /// Cancelled when `serve` stops so background recovery exits immediately.
    shutdown: CancellationToken,
}

impl LpmServer {
    /// Keep asking for the registry's tools after a listing went without
    /// them, and tell the client when they arrive, so they appear without
    /// restarting the server.
    fn recover_registry_tools(&self, peer: Peer<RoleServer>) {
        if self.recovering.swap(true, Ordering::AcqRel) {
            return;
        }
        let hosted = Arc::clone(&self.hosted);
        let tools_changed = Arc::clone(&self.tools_changed);
        let recovering = Arc::clone(&self.recovering);
        let shutdown = self.shutdown.clone();
        tokio::spawn(async move {
            let mut wait = RECOVERY_FIRST_WAIT;
            loop {
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => {
                        recovering.store(false, Ordering::Release);
                        return;
                    }
                    () = tokio::time::sleep(wait) => {}
                }
                let arrived = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => {
                        recovering.store(false, Ordering::Release);
                        return;
                    }
                    result = hosted.tools() => result.is_ok(),
                };
                if arrived {
                    break;
                }
                wait = (wait * 2).min(RECOVERY_LONGEST_WAIT);
            }
            recovering.store(false, Ordering::Release);
            tools_changed.send_modify(|arrivals| *arrivals += 1);
            // A 2026-07-28 client hears of the change on its listen stream;
            // an earlier one takes the notification unscoped.
            let earlier_revision = peer.peer_info().is_some_and(|info| {
                info.protocol_version.as_str() < ProtocolVersion::V_2026_07_28.as_str()
            });
            if earlier_revision && let Err(error) = peer.notify_tool_list_changed().await {
                tracing::debug!(
                    target: "lpm_cli::mcp",
                    "the client couldn't be told the tools changed: {error}"
                );
            }
        });
    }
}

impl ServerHandler for LpmServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_tool_list_changed()
                .build(),
        )
            .with_server_info(
                Implementation::new("lpm", env!("CARGO_PKG_VERSION"))
                    .with_title("LPM")
                    .with_description(
                        "Search and evaluate LPM.dev packages, and install, add, and audit them in projects on this machine.",
                    )
                    .with_website_url("https://lpm.dev/docs/ai/mcp"),
            )
            .with_instructions(INSTRUCTIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let local = local_tools::definitions();
        let mut tools = Vec::with_capacity(local.len() + 8);
        match tokio::time::timeout(LISTING_WAIT, self.hosted.tools()).await {
            Ok(Ok(registry)) => tools.extend(
                registry
                    .iter()
                    .filter(|tool| LocalTool::named(&tool.name).is_none())
                    .cloned(),
            ),
            Ok(Err(failure)) => {
                tracing::warn!(
                    target: "lpm_cli::mcp",
                    "listing only the local tools for now: {}",
                    self.hosted.explain(&failure)
                );
                self.recover_registry_tools(context.peer);
            }
            Err(_) => {
                tracing::warn!(
                    target: "lpm_cli::mcp",
                    "listing only the local tools for now: the registry's MCP server didn't list its tools within {} seconds",
                    LISTING_WAIT.as_secs()
                );
                self.recover_registry_tools(context.peer);
            }
        }
        tools.extend_from_slice(local);
        Ok(ListToolsResult::with_all_items(tools))
    }

    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        let mut accepted = SubscriptionFilter::new();
        accepted.tools_list_changed = requested.tools_list_changed;
        Some(accepted)
    }

    async fn listen(&self, context: SubscriptionContext) -> Result<(), ErrorData> {
        let mut changes = self.tools_changed.subscribe();
        // A stream opened after the registry's tools arrived hears of them at
        // once: its client may hold a listing from before they did.
        if *changes.borrow_and_update() > 0
            && context.sink().notify_tool_list_changed().await.is_err()
        {
            return Ok(());
        }
        loop {
            tokio::select! {
                () = context.cancelled() => return Ok(()),
                changed = changes.changed() => {
                    if changed.is_err() || context.sink().notify_tool_list_changed().await.is_err() {
                        return Ok(());
                    }
                }
            }
        }
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let result = match LocalTool::named(&request.name) {
            Some(tool) => self.local.call(tool, request.arguments, context.ct).await,
            // A registry call runs to its end even when the client cancels it:
            // stopping one mid-refresh could lose a rotated refresh token the
            // registry has already issued, and with it the user's login.
            None => {
                self.hosted
                    .call_tool(&request.name, request.arguments)
                    .await?
            }
        };
        Ok(result.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_server_task_that_never_finished_is_an_internal_error() {
        let task = tokio::spawn(std::future::pending::<()>());
        task.abort();

        let error = service_task_failed(task.await.unwrap_err());

        assert_eq!(error.error_code(), "internal");
        assert!(
            error.to_string().contains("the MCP server stopped"),
            "{error}"
        );
    }

    #[test]
    fn a_refused_handshake_leaves_out_what_the_client_asked_for() {
        let requested: rmcp::model::ProtocolVersion = serde_json::from_value(serde_json::json!(
            "https://x-access-token:MCP-VERSION-SECRET@example.com/"
        ))
        .unwrap();
        let refusal = ErrorData::unsupported_protocol_version(requested, &[]);

        let error = startup_failure(ServerInitializeError::InitializeFailed(refusal));

        let message = error.to_string();
        assert_eq!(error.error_code(), "mcp");
        assert!(message.contains("couldn't start"), "{message}");
        assert!(!message.contains("MCP-VERSION-SECRET"), "{message}");
    }
}
