mod dependencies;
mod primary_endpoint;
mod session_record;

use super::dev_ui;
use crate::install_ui;
use lpm_common::color::Painted;
use lpm_common::{LocalScheme, LocalTarget, LpmError};
use std::collections::HashMap;
use std::io::IsTerminal;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

struct LocalProxyRuntime {
    lease: lpm_proxy::RouteLease,
    bridges: Vec<lpm_proxy::HttpProxyHandle>,
    routes: Vec<lpm_proxy::Route>,
}

struct TunnelReadyPublication {
    session: lpm_tunnel::TunnelSession,
    local_target_url: String,
    tunnel_auth: Option<String>,
    usage: Option<lpm_tunnel::TunnelUsageMetadata>,
}

#[derive(Clone)]
struct TunnelShutdownBoundary {
    state: Arc<Mutex<TunnelShutdownState>>,
}

struct TunnelShutdownState {
    request: Option<tokio::sync::oneshot::Sender<()>>,
    completion: Option<std::sync::mpsc::Receiver<()>>,
}

struct TunnelTaskCompletion(Option<std::sync::mpsc::Sender<()>>);

impl TunnelShutdownBoundary {
    fn new() -> (
        Self,
        tokio::sync::oneshot::Receiver<()>,
        TunnelTaskCompletion,
    ) {
        let (request, request_rx) = tokio::sync::oneshot::channel();
        let (completion, completion_rx) = std::sync::mpsc::channel();
        (
            Self {
                state: Arc::new(Mutex::new(TunnelShutdownState {
                    request: Some(request),
                    completion: Some(completion_rx),
                })),
            },
            request_rx,
            TunnelTaskCompletion(Some(completion)),
        )
    }

    fn request(&self) -> Result<(), LpmError> {
        let request = self
            .state
            .lock()
            .map_err(|_| LpmError::Tunnel("tunnel shutdown state is poisoned".into()))?
            .request
            .take();
        if let Some(request) = request {
            let _ = request.send(());
        }
        Ok(())
    }

    fn request_and_wait(&self) -> Result<(), LpmError> {
        let completion = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| LpmError::Tunnel("tunnel shutdown state is poisoned".into()))?;
            if let Some(request) = state.request.take() {
                let _ = request.send(());
            }
            state.completion.take()
        };
        let Some(completion) = completion else {
            return Ok(());
        };
        completion
            .recv_timeout(std::time::Duration::from_secs(5))
            .map_err(|error| match error {
                std::sync::mpsc::RecvTimeoutError::Timeout => {
                    LpmError::Tunnel("tunnel did not acknowledge shutdown within 5 seconds".into())
                }
                std::sync::mpsc::RecvTimeoutError::Disconnected => {
                    LpmError::Tunnel("tunnel shutdown acknowledgement channel closed".into())
                }
            })
    }
}

impl Drop for TunnelTaskCompletion {
    fn drop(&mut self) {
        if let Some(completion) = self.0.take() {
            let _ = completion.send(());
        }
    }
}

struct ProxyRoutePublisher {
    command_tx: tokio::sync::mpsc::UnboundedSender<ProxyPublisherCommand>,
    worker: tokio::task::JoinHandle<()>,
}

enum ProxyPublisherCommand {
    Prepare {
        routes: Vec<lpm_proxy::Route>,
        bridges: Vec<lpm_proxy::HttpProxyHandle>,
        reply: tokio::sync::oneshot::Sender<Result<u64, LpmError>>,
    },
    Finalize {
        publication_id: u64,
        reply: tokio::sync::oneshot::Sender<Result<(), LpmError>>,
    },
    Accept {
        publication_id: u64,
    },
    Restore {
        publication_id: u64,
        reply: Option<tokio::sync::oneshot::Sender<Result<(), LpmError>>>,
    },
    Rollback {
        publication_id: u64,
        reply: Option<tokio::sync::oneshot::Sender<Result<(), LpmError>>>,
    },
    Release {
        reply: tokio::sync::oneshot::Sender<Result<(), LpmError>>,
    },
    #[cfg(all(test, unix))]
    Snapshot {
        reply: tokio::sync::oneshot::Sender<Vec<lpm_proxy::Route>>,
    },
}

struct PendingProxyPublication {
    publication_id: u64,
    routes: Vec<lpm_proxy::Route>,
    bridges: Vec<lpm_proxy::HttpProxyHandle>,
}

struct CommittedProxyPublication {
    publication_id: u64,
    previous_routes: Vec<lpm_proxy::Route>,
    previous_bridges: Vec<lpm_proxy::HttpProxyHandle>,
}

impl ProxyRoutePublisher {
    fn start(runtime: LocalProxyRuntime) -> Self {
        let (command_tx, command_rx) = tokio::sync::mpsc::unbounded_channel();
        let worker = tokio::spawn(run_proxy_route_publisher(runtime, command_rx));
        Self { command_tx, worker }
    }

    async fn release(self) -> Result<(), LpmError> {
        let (reply, response) = tokio::sync::oneshot::channel();
        let send_result = self
            .command_tx
            .send(ProxyPublisherCommand::Release { reply });
        drop(self.command_tx);
        let release_result = if send_result.is_ok() {
            response.await.map_err(|_| {
                LpmError::Internal("local proxy route publisher stopped during release".into())
            })?
        } else {
            Err(LpmError::Internal(
                "local proxy route publisher stopped before release".into(),
            ))
        };
        self.worker.await.map_err(|error| {
            LpmError::Internal(format!("local proxy route publisher task failed: {error}"))
        })?;
        release_result
    }
}

type ProxyLeaseSlot = Arc<tokio::sync::Mutex<Option<ProxyRoutePublisher>>>;

struct PreparedProxyRoutePlan {
    command_tx: tokio::sync::mpsc::UnboundedSender<ProxyPublisherCommand>,
    publication_id: u64,
    finalized: bool,
}

struct PublishedProxyRoutePlan {
    command_tx: tokio::sync::mpsc::UnboundedSender<ProxyPublisherCommand>,
    publication_id: u64,
    finalized: bool,
}

impl PreparedProxyRoutePlan {
    async fn finalize(self) -> Result<(), LpmError> {
        self.commit_reversible().await?.finalize();
        Ok(())
    }

    async fn commit_reversible(mut self) -> Result<PublishedProxyRoutePlan, LpmError> {
        let (reply, response) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(ProxyPublisherCommand::Finalize {
                publication_id: self.publication_id,
                reply,
            })
            .map_err(|_| {
                LpmError::Internal("local proxy route publisher stopped before finalization".into())
            })?;
        let result = response.await.map_err(|_| {
            LpmError::Internal("local proxy route publisher stopped during finalization".into())
        })?;
        self.finalized = true;
        result?;
        Ok(PublishedProxyRoutePlan {
            command_tx: self.command_tx.clone(),
            publication_id: self.publication_id,
            finalized: false,
        })
    }

    async fn rollback(mut self) -> Result<(), LpmError> {
        let (reply, response) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(ProxyPublisherCommand::Rollback {
                publication_id: self.publication_id,
                reply: Some(reply),
            })
            .map_err(|_| {
                LpmError::Internal("local proxy route publisher stopped before rollback".into())
            })?;
        let result = response.await.map_err(|_| {
            LpmError::Internal("local proxy route publisher stopped during rollback".into())
        })?;
        if result.is_ok() {
            self.finalized = true;
        }
        result
    }
}

impl PublishedProxyRoutePlan {
    fn finalize(mut self) {
        if self
            .command_tx
            .send(ProxyPublisherCommand::Accept {
                publication_id: self.publication_id,
            })
            .is_err()
        {
            tracing::error!("local proxy route publisher stopped before acceptance");
        }
        self.finalized = true;
    }

    async fn rollback(mut self) -> Result<(), LpmError> {
        let (reply, response) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(ProxyPublisherCommand::Restore {
                publication_id: self.publication_id,
                reply: Some(reply),
            })
            .map_err(|_| {
                LpmError::Internal("local proxy route publisher stopped before restoration".into())
            })?;
        let result = response.await.map_err(|_| {
            LpmError::Internal("local proxy route publisher stopped during restoration".into())
        })?;
        if result.is_ok() {
            self.finalized = true;
        }
        result
    }
}

impl Drop for PreparedProxyRoutePlan {
    fn drop(&mut self) {
        if !self.finalized
            && self
                .command_tx
                .send(ProxyPublisherCommand::Rollback {
                    publication_id: self.publication_id,
                    reply: None,
                })
                .is_err()
        {
            tracing::error!("local proxy route publisher stopped before automatic rollback");
        }
    }
}

impl Drop for PublishedProxyRoutePlan {
    fn drop(&mut self) {
        if !self.finalized
            && self
                .command_tx
                .send(ProxyPublisherCommand::Restore {
                    publication_id: self.publication_id,
                    reply: None,
                })
                .is_err()
        {
            tracing::error!("local proxy route publisher stopped before automatic restoration");
        }
    }
}

async fn run_proxy_route_publisher(
    mut runtime: LocalProxyRuntime,
    mut command_rx: tokio::sync::mpsc::UnboundedReceiver<ProxyPublisherCommand>,
) {
    let mut pending = None::<PendingProxyPublication>;
    let mut committed = None::<CommittedProxyPublication>;
    let mut next_publication_id = 1u64;
    let mut failed_closed = None::<String>;

    while let Some(command) = command_rx.recv().await {
        match command {
            ProxyPublisherCommand::Prepare {
                routes,
                bridges,
                reply,
            } => {
                if let Some(error) = failed_closed.as_ref() {
                    let _ = reply.send(Err(LpmError::Proxy(error.clone())));
                    continue;
                }
                if pending.is_some() || committed.is_some() {
                    let _ = reply.send(Err(LpmError::Internal(
                        "local proxy route publication is already pending acceptance".into(),
                    )));
                    continue;
                }
                let publication_id = next_publication_id;
                next_publication_id = next_publication_id.wrapping_add(1).max(1);
                match runtime
                    .lease
                    .stage_routes(publication_id, routes.clone())
                    .await
                {
                    Ok(()) => {
                        pending = Some(PendingProxyPublication {
                            publication_id,
                            routes,
                            bridges,
                        });
                        if reply.send(Ok(publication_id)).is_err()
                            && let Err(error) = rollback_proxy_publication(
                                &mut runtime,
                                &mut pending,
                                &mut failed_closed,
                                publication_id,
                            )
                            .await
                        {
                            tracing::error!(
                                "cancelled local proxy route publication could not roll back: {error}"
                            );
                        }
                    }
                    Err(error) => {
                        let error = map_proxy_register_error(error);
                        if runtime.lease.lease_id().is_none() {
                            fail_proxy_publisher_closed(
                                &mut runtime,
                                &mut pending,
                                &mut failed_closed,
                                &error,
                            );
                        }
                        let _ = reply.send(Err(error));
                    }
                }
            }
            ProxyPublisherCommand::Finalize {
                publication_id,
                reply,
            } => {
                let result = commit_proxy_publication(
                    &mut runtime,
                    &mut pending,
                    &mut failed_closed,
                    publication_id,
                )
                .await;
                match result {
                    Ok(publication) => {
                        committed = Some(publication);
                        if reply.send(Ok(())).is_err()
                            && let Err(error) = restore_proxy_publication(
                                &mut runtime,
                                &mut committed,
                                publication_id,
                            )
                            .await
                        {
                            tracing::error!(
                                "cancelled local proxy route finalization could not restore the previous generation: {error}"
                            );
                        }
                    }
                    Err(error) => {
                        let _ = reply.send(Err(error));
                    }
                }
            }
            ProxyPublisherCommand::Accept { publication_id } => {
                if let Err(error) = accept_proxy_publication(&mut committed, publication_id) {
                    tracing::error!("local proxy route acceptance failed: {error}");
                }
            }
            ProxyPublisherCommand::Restore {
                publication_id,
                reply,
            } => {
                let result =
                    restore_proxy_publication(&mut runtime, &mut committed, publication_id).await;
                if let Some(reply) = reply {
                    let _ = reply.send(result);
                } else if let Err(error) = result {
                    tracing::error!("automatic local proxy route restoration failed: {error}");
                }
            }
            ProxyPublisherCommand::Rollback {
                publication_id,
                reply,
            } => {
                let result = if let Some(error) = failed_closed.as_ref() {
                    Err(LpmError::Proxy(error.clone()))
                } else {
                    rollback_proxy_publication(
                        &mut runtime,
                        &mut pending,
                        &mut failed_closed,
                        publication_id,
                    )
                    .await
                };
                if let Some(reply) = reply {
                    let _ = reply.send(result);
                } else if let Err(error) = result {
                    tracing::error!("automatic local proxy route rollback failed: {error}");
                }
            }
            ProxyPublisherCommand::Release { reply } => {
                let result = runtime.lease.release().await.map(|_| ()).map_err(|error| {
                    LpmError::Proxy(format!("local proxy route release failed: {error}"))
                });
                let _ = reply.send(result);
                return;
            }
            #[cfg(all(test, unix))]
            ProxyPublisherCommand::Snapshot { reply } => {
                let _ = reply.send(runtime.routes.clone());
            }
        }
    }

    if let Err(error) = runtime.lease.release().await {
        tracing::error!("local proxy route publisher shutdown failed: {error}");
    }
}

async fn rollback_proxy_publication(
    runtime: &mut LocalProxyRuntime,
    pending: &mut Option<PendingProxyPublication>,
    failed_closed: &mut Option<String>,
    publication_id: u64,
) -> Result<(), LpmError> {
    let candidate = pending.as_ref().ok_or_else(|| {
        LpmError::Internal(format!(
            "local proxy route publication {publication_id} is not pending"
        ))
    })?;
    if candidate.publication_id != publication_id {
        return Err(LpmError::Internal(format!(
            "local proxy route publication {publication_id} cannot roll back pending publication {}",
            candidate.publication_id,
        )));
    }
    match runtime.lease.rollback_routes(publication_id).await {
        Ok(()) => {
            pending.take();
            Ok(())
        }
        Err(error) => {
            let error = map_proxy_register_error(error);
            if runtime.lease.lease_id().is_none() {
                fail_proxy_publisher_closed(runtime, pending, failed_closed, &error);
            }
            Err(error)
        }
    }
}

async fn commit_proxy_publication(
    runtime: &mut LocalProxyRuntime,
    pending: &mut Option<PendingProxyPublication>,
    failed_closed: &mut Option<String>,
    publication_id: u64,
) -> Result<CommittedProxyPublication, LpmError> {
    if let Some(error) = failed_closed.as_ref() {
        return Err(LpmError::Proxy(error.clone()));
    }
    let candidate = pending.as_ref().ok_or_else(|| {
        LpmError::Internal(format!(
            "local proxy route publication {publication_id} is not pending"
        ))
    })?;
    if candidate.publication_id != publication_id {
        return Err(LpmError::Internal(format!(
            "local proxy route publication {publication_id} cannot commit pending publication {}",
            candidate.publication_id,
        )));
    }

    match runtime.lease.commit_routes(publication_id).await {
        Ok(()) => {
            let candidate = pending
                .take()
                .expect("validated proxy publication must remain pending");
            Ok(CommittedProxyPublication {
                publication_id,
                previous_routes: std::mem::replace(&mut runtime.routes, candidate.routes),
                previous_bridges: std::mem::replace(&mut runtime.bridges, candidate.bridges),
            })
        }
        Err(commit_error) => {
            let commit_error = map_proxy_register_error(commit_error);
            if runtime.lease.lease_id().is_none() {
                fail_proxy_publisher_closed(runtime, pending, failed_closed, &commit_error);
                return Err(commit_error);
            }
            match runtime.lease.rollback_routes(publication_id).await {
                Ok(()) => {
                    pending.take();
                    Err(commit_error)
                }
                Err(rollback_error) => {
                    let rollback_error = map_proxy_register_error(rollback_error);
                    if runtime.lease.lease_id().is_none() {
                        fail_proxy_publisher_closed(
                            runtime,
                            pending,
                            failed_closed,
                            &rollback_error,
                        );
                    }
                    Err(LpmError::Proxy(format!(
                        "{}; discarding the staged proxy routes also failed: {}",
                        error_detail(&commit_error),
                        error_detail(&rollback_error)
                    )))
                }
            }
        }
    }
}

fn accept_proxy_publication(
    committed: &mut Option<CommittedProxyPublication>,
    publication_id: u64,
) -> Result<(), LpmError> {
    let publication = committed.as_ref().ok_or_else(|| {
        LpmError::Internal(format!(
            "local proxy route publication {publication_id} is not awaiting acceptance"
        ))
    })?;
    if publication.publication_id != publication_id {
        return Err(LpmError::Internal(format!(
            "local proxy route publication {publication_id} cannot accept publication {}",
            publication.publication_id,
        )));
    }
    committed.take();
    Ok(())
}

async fn restore_proxy_publication(
    runtime: &mut LocalProxyRuntime,
    committed: &mut Option<CommittedProxyPublication>,
    publication_id: u64,
) -> Result<(), LpmError> {
    let publication = committed.as_ref().ok_or_else(|| {
        LpmError::Internal(format!(
            "local proxy route publication {publication_id} is not awaiting restoration"
        ))
    })?;
    if publication.publication_id != publication_id {
        return Err(LpmError::Internal(format!(
            "local proxy route publication {publication_id} cannot restore publication {}",
            publication.publication_id,
        )));
    }
    let previous_routes = publication.previous_routes.clone();
    if let Err(error) = runtime.lease.replace_routes(previous_routes).await {
        let error = map_proxy_register_error(error);
        if runtime.lease.lease_id().is_none() {
            runtime.routes.clear();
            runtime.bridges.clear();
            committed.take();
        }
        return Err(error);
    }
    let publication = committed
        .take()
        .expect("validated proxy publication must remain reversible");
    runtime.routes = publication.previous_routes;
    runtime.bridges = publication.previous_bridges;
    Ok(())
}

fn fail_proxy_publisher_closed(
    runtime: &mut LocalProxyRuntime,
    pending: &mut Option<PendingProxyPublication>,
    failed_closed: &mut Option<String>,
    error: &LpmError,
) {
    pending.take();
    runtime.routes.clear();
    runtime.bridges.clear();
    *failed_closed = Some(format!(
        "local proxy route publisher failed closed after an ambiguous control operation: {}",
        error_detail(error)
    ));
}

#[allow(clippy::too_many_arguments)]
fn publish_initial_runtime(
    runtime_handle: &tokio::runtime::Handle,
    endpoint: &lpm_runner::dev_endpoint::DevEndpoint,
    endpoints: lpm_runner::orchestrator::ServiceEndpointMap,
    active_frontends: DevFrontends,
    prepared_session: lpm_runner::dev_session::PreparedDevSession,
    frontend_slot: &Arc<Mutex<Option<DevFrontends>>>,
    dev_session_slot: &Arc<Mutex<Option<lpm_runner::dev_session::DevSessionLease>>>,
    service_endpoint_slot: &Arc<Mutex<lpm_runner::orchestrator::ServiceEndpointMap>>,
    inspector_state: Option<&lpm_inspect::state::InspectorState>,
    tunnel_live_target: Option<&Arc<RwLock<LocalTarget>>>,
    tunnel_publication: Option<&TunnelReadyPublication>,
    tunnel_published: Option<&Arc<AtomicBool>>,
    prepared_proxy_plan: Option<PreparedProxyRoutePlan>,
    before_visible_commit: impl FnOnce() -> Result<(), LpmError>,
) -> Result<(), LpmError> {
    before_visible_commit()?;
    let mut frontends = frontend_slot
        .lock()
        .map_err(|_| LpmError::Internal("dev frontend state is poisoned".into()))?;
    let mut session = dev_session_slot
        .lock()
        .map_err(|_| LpmError::Internal("dev session state is poisoned".into()))?;
    let mut published_endpoints = service_endpoint_slot
        .lock()
        .map_err(|_| LpmError::Internal("service endpoint state is poisoned".into()))?;
    let mut tunnel_target = tunnel_live_target
        .map(|target| {
            target
                .write()
                .map_err(|_| LpmError::Tunnel("tunnel endpoint state is poisoned".into()))
        })
        .transpose()?;
    let published_proxy = match prepared_proxy_plan {
        Some(proxy_plan) => Some(runtime_handle.block_on(proxy_plan.commit_reversible())?),
        None => None,
    };
    let mut published_inspector_session = if let Some(publication) = tunnel_publication {
        let inspector_state = inspector_state
            .ok_or_else(|| LpmError::Tunnel("tunnel inspector state is not initialized".into()));
        let inspector_state = match inspector_state {
            Ok(state) => state,
            Err(error) => {
                return Err(rollback_published_proxy_after(
                    runtime_handle,
                    error,
                    published_proxy,
                ));
            }
        };
        let publication = match prepare_tunnel_connection(inspector_state, publication) {
            Ok(publication) => publication,
            Err(error) => {
                return Err(rollback_published_proxy_after(
                    runtime_handle,
                    error,
                    published_proxy,
                ));
            }
        };
        Some(publication)
    } else {
        None
    };

    let published_session = match prepared_session.commit_reversible() {
        Ok(session) => session,
        Err(error) => {
            let error = rollback_inspector_session_after(error, published_inspector_session);
            return Err(rollback_published_proxy_after(
                runtime_handle,
                error,
                published_proxy,
            ));
        }
    };
    if let Some(publication) = published_inspector_session.as_mut()
        && let Err(finalize_error) = publication.finalize()
    {
        drop(published_session);
        let error = rollback_inspector_session_after(
            crate::commands::tunnel::inspector_write_error(
                "publish the inspector session",
                finalize_error,
            ),
            published_inspector_session,
        );
        return Err(rollback_published_proxy_after(
            runtime_handle,
            error,
            published_proxy,
        ));
    }
    let published_session = published_session.finalize();
    if let Some(state) = inspector_state {
        state.set_local_target(endpoint.target.clone());
    }
    if let Some(target) = tunnel_target.as_mut() {
        **target = endpoint.target.clone();
    }
    if let Some(proxy) = published_proxy {
        proxy.finalize();
    }
    if let Some(previous) = session.as_mut() {
        previous.suppress_recent_history();
    }
    *frontends = Some(active_frontends);
    *session = Some(published_session);
    *published_endpoints = endpoints;
    if let Some(published) = tunnel_published {
        published.store(true, Ordering::Release);
    }
    if let Some(publication) = tunnel_publication {
        render_tunnel_connection(publication);
    }
    Ok(())
}

fn rollback_inspector_session_after(
    error: LpmError,
    publication: Option<lpm_inspect::state::PublishedInspectorSession>,
) -> LpmError {
    let Some(publication) = publication else {
        return error;
    };
    match publication.rollback() {
        Ok(()) => error,
        Err(rollback_error) => with_cleanup_note(
            error,
            format!("restoring the inspector session also failed: {rollback_error}"),
        ),
    }
}

/// An error's message, without the prefix its kind adds.
fn error_detail(error: &LpmError) -> String {
    match error {
        LpmError::Io(error) => error.to_string(),
        LpmError::Tunnel(message)
        | LpmError::Proxy(message)
        | LpmError::Script(message)
        | LpmError::Dev(message)
        | LpmError::Task(message)
        | LpmError::Hosts(message) => message.clone(),
        other => other.to_string(),
    }
}

/// `error` with `note`, such as a cleanup that failed after it, joined to
/// its message under the error's own code. An error that can't carry text,
/// such as a cancelled prompt's exit status, comes back unchanged and the
/// note is warned instead, unless the dashboard draws the terminal.
fn with_cleanup_note(error: LpmError, note: impl std::fmt::Display) -> LpmError {
    let (error, unreported) = error.with_note(note);
    if let Some(note) = unreported
        && !lpm_runner::orchestrator::dashboard_owns_terminal()
    {
        dev_ui::warn(&note);
    }
    error
}

fn rollback_published_proxy_after(
    runtime_handle: &tokio::runtime::Handle,
    error: LpmError,
    published_proxy: Option<PublishedProxyRoutePlan>,
) -> LpmError {
    let Some(published_proxy) = published_proxy else {
        return error;
    };
    match runtime_handle.block_on(published_proxy.rollback()) {
        Ok(()) => error,
        Err(rollback_error) => with_cleanup_note(
            error,
            format!("restoring local proxy routes also failed: {rollback_error}"),
        ),
    }
}

fn rollback_prepared_proxy_after(
    runtime_handle: &tokio::runtime::Handle,
    error: LpmError,
    prepared_proxy: Option<PreparedProxyRoutePlan>,
) -> LpmError {
    let Some(prepared_proxy) = prepared_proxy else {
        return error;
    };
    match runtime_handle.block_on(prepared_proxy.rollback()) {
        Ok(()) => error,
        Err(rollback_error) => with_cleanup_note(
            error,
            format!("restoring local proxy routes also failed: {rollback_error}"),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn publish_primary_endpoint(
    runtime_handle: &tokio::runtime::Handle,
    service: String,
    endpoint: lpm_runner::dev_endpoint::DevEndpoint,
    frontend_slot: &Arc<Mutex<Option<DevFrontends>>>,
    dev_session_slot: &Arc<Mutex<Option<lpm_runner::dev_session::DevSessionLease>>>,
    service_endpoint_slot: &Arc<Mutex<lpm_runner::orchestrator::ServiceEndpointMap>>,
    inspector_state: Option<&lpm_inspect::state::InspectorState>,
    tunnel_live_target: Option<&Arc<RwLock<LocalTarget>>>,
    prepare_session: impl FnOnce() -> Result<lpm_runner::dev_session::PreparedDevSession, LpmError>,
    prepared_proxy_plan: Option<PreparedProxyRoutePlan>,
    before_visible_commit: impl FnOnce() -> Result<(), LpmError>,
) -> Result<(), LpmError> {
    if let Err(error) = before_visible_commit() {
        return Err(rollback_prepared_proxy_after(
            runtime_handle,
            error,
            prepared_proxy_plan,
        ));
    }

    let mut frontends = match frontend_slot.lock() {
        Ok(frontends) => frontends,
        Err(_) => {
            return Err(rollback_prepared_proxy_after(
                runtime_handle,
                LpmError::Internal("dev frontend state is poisoned".to_string()),
                prepared_proxy_plan,
            ));
        }
    };
    let frontends = match frontends.as_mut() {
        Some(frontends) => frontends,
        None => {
            return Err(rollback_prepared_proxy_after(
                runtime_handle,
                LpmError::Internal("dev frontend state is not initialized".to_string()),
                prepared_proxy_plan,
            ));
        }
    };
    let mut session_slot = match dev_session_slot.lock() {
        Ok(session) => session,
        Err(_) => {
            return Err(rollback_prepared_proxy_after(
                runtime_handle,
                LpmError::Internal("dev session state is poisoned".to_string()),
                prepared_proxy_plan,
            ));
        }
    };
    let mut endpoints = match service_endpoint_slot.lock() {
        Ok(endpoints) => endpoints,
        Err(_) => {
            return Err(rollback_prepared_proxy_after(
                runtime_handle,
                LpmError::Internal("service endpoint state is poisoned".to_string()),
                prepared_proxy_plan,
            ));
        }
    };
    let mut tunnel_target = match tunnel_live_target {
        Some(target) => match target.write() {
            Ok(target) => Some(target),
            Err(_) => {
                return Err(rollback_prepared_proxy_after(
                    runtime_handle,
                    LpmError::Tunnel("tunnel endpoint state is poisoned".to_string()),
                    prepared_proxy_plan,
                ));
            }
        },
        None => None,
    };
    let previous_target = frontends.child_target.clone();
    if let Err(error) = frontends.update_child_target(endpoint.target.clone()) {
        return Err(rollback_prepared_proxy_after(
            runtime_handle,
            error,
            prepared_proxy_plan,
        ));
    }

    let published_proxy = match prepared_proxy_plan {
        Some(proxy_plan) => match runtime_handle.block_on(proxy_plan.commit_reversible()) {
            Ok(proxy) => Some(proxy),
            Err(error) => {
                let restore_error = frontends.update_child_target(previous_target).err();
                return match restore_error {
                    None => Err(error),
                    Some(restore_error) => Err(with_cleanup_note(
                        error,
                        format!("restoring the local frontend also failed: {restore_error}"),
                    )),
                };
            }
        },
        None => None,
    };

    // Staged under the session lock, which a tunnel reconnect's republish
    // also holds, so the record never goes back to an earlier generation
    // and a failed commit restores the record published last.
    let session_lease = match prepare_session().and_then(|prepared| prepared.commit()) {
        Ok(session) => session,
        Err(error) => {
            let mut rollback_errors = Vec::new();
            if let Err(restore_error) = frontends.update_child_target(previous_target) {
                rollback_errors.push(format!("restore local frontend: {restore_error}"));
            }
            let error = if rollback_errors.is_empty() {
                error
            } else {
                with_cleanup_note(
                    error,
                    format!(
                        "endpoint publication rollback also failed: {}",
                        rollback_errors.join("; ")
                    ),
                )
            };
            return Err(rollback_published_proxy_after(
                runtime_handle,
                error,
                published_proxy,
            ));
        }
    };
    if let Some(state) = inspector_state {
        state.set_local_target(endpoint.target.clone());
    }
    if let Some(target) = tunnel_target.as_mut() {
        **target = endpoint.target.clone();
    }
    endpoints.insert(service, endpoint);
    if let Some(previous) = session_slot.as_mut() {
        previous.suppress_recent_history();
    }
    *session_slot = Some(session_lease);
    if let Some(proxy) = published_proxy {
        proxy.finalize();
    }
    Ok(())
}

fn tunnel_notice_hint(message: &str) -> Option<&'static str> {
    if message.contains("not claimed") {
        Some("Run: lpm tunnel claim <domain>")
    } else if message.contains("concurrent") {
        Some("Close another tunnel first")
    } else {
        None
    }
}

fn show_tunnel_notice(message: &str) {
    dev_ui::warn(message);
    if let Some(hint) = tunnel_notice_hint(message) {
        dev_ui::hint_line(hint);
    }
}

fn tunnel_failure_hint(error: &LpmError) -> Option<String> {
    match error {
        LpmError::TunnelAccess { help, .. } => Some(help.clone()),
        _ => tunnel_notice_hint(&error.to_string()).map(str::to_owned),
    }
}

fn show_tunnel_failure(error: &LpmError) {
    dev_ui::warn(&format!("Tunnel failed: {error}"));
    if let Some(hint) = tunnel_failure_hint(error) {
        dev_ui::hint_line(&hint);
    }
}

fn publish_tunnel_connection(
    inspector_state: &lpm_inspect::state::InspectorState,
    publication: &TunnelReadyPublication,
) -> Result<(), LpmError> {
    prepare_tunnel_connection(inspector_state, publication)?
        .finalize()
        .map_err(|error| {
            crate::commands::tunnel::inspector_write_error("publish the inspector session", error)
        })?;
    render_tunnel_connection(publication);
    Ok(())
}

fn prepare_tunnel_connection(
    inspector_state: &lpm_inspect::state::InspectorState,
    publication: &TunnelReadyPublication,
) -> Result<lpm_inspect::state::PublishedInspectorSession, LpmError> {
    inspector_state
        .start_session_reversible(
            publication.session.session_id.clone(),
            Some(publication.session.domain.clone()),
            publication.session.local_port,
            None,
            publication.session.tunnel_url.clone(),
        )
        .map_err(|error| {
            crate::commands::tunnel::inspector_write_error("persist inspector session start", error)
        })
}

fn render_tunnel_connection(publication: &TunnelReadyPublication) {
    dev_ui::trusted_detail_line(
        "Tunnel",
        install_ui::terminal_line!(
            "{} → {}",
            install_ui::url(&publication.session.tunnel_url),
            publication.local_target_url,
        ),
    );
    if let Some(limits) =
        crate::commands::tunnel::tunnel_limit_summary(publication.session.limits.as_ref())
    {
        dev_ui::hint_line(&format!("Tunnel limits: {limits}"));
    }
    if let Some(usage) = crate::commands::tunnel::tunnel_usage_summary(publication.usage.as_ref()) {
        dev_ui::hint_line(&format!("Tunnel usage: {usage}"));
    }
    if let Some(auth) = publication.tunnel_auth.as_deref() {
        dev_ui::hint_line(&format!(
            "Auth required: {}",
            crate::commands::tunnel::tunnel_auth_header_summary(
                auth,
                std::io::stderr().is_terminal(),
            )
        ));
    }
}

async fn prepare_service_runtime_hints(
    project_dir: &Path,
    services: &HashMap<String, lpm_runner::lpm_json::ServiceConfig>,
    root_hint: &lpm_runner::bin_path::ManagedRuntimeHint,
) -> Result<HashMap<String, lpm_runner::bin_path::ManagedRuntimeHint>, LpmError> {
    let mut hints = HashMap::with_capacity(services.len());
    let mut hints_by_directory = HashMap::with_capacity(services.len());
    let mut node_versions = crate::engine_check::path_node_versions();
    let project_root = project_dir.canonicalize().map_err(|error| {
        LpmError::Dev(format!(
            "resolve dev project directory {}: {error}",
            project_dir.display()
        ))
    })?;
    hints_by_directory.insert(project_root.clone(), root_hint.clone());
    let mut bun_versions = lpm_runtime::effective::PathBunVersionCache::default();
    let mut cached_root_selectors = None;
    let mut ordered_names: Vec<_> = services.keys().cloned().collect();
    ordered_names.sort_unstable();
    for name in ordered_names {
        let config = &services[&name];
        let service_dir = config
            .cwd
            .as_deref()
            .map(|cwd| lpm_runner::orchestrator::safe_resolve_cwd(project_dir, cwd))
            .transpose()
            .map_err(|error| LpmError::Task(format!("service '{name}': {}", error_detail(&error))))?
            .unwrap_or_else(|| project_root.clone());
        let hint = if let Some(hint) = hints_by_directory.get(&service_dir) {
            hint.clone()
        } else {
            let selectors = lpm_runtime::detect::detect_runtime_versions(&service_dir)?;
            let hint = if selectors.is_empty() {
                if service_dir.join(lpm_lockfile::LOCKFILE_NAME).is_file() {
                    let service_locked =
                        super::run::load_locked_runtimes_for_project(&service_dir)?;
                    super::run::verify_runtime_hint_against_locked(
                        &project_root,
                        &[],
                        root_hint,
                        &service_locked,
                        &mut cached_root_selectors,
                    )?;
                }
                root_hint.clone()
            } else {
                let locked_runtimes = super::run::load_locked_runtimes_for_project(&service_dir)?;
                super::run::ensure_member_runtimes_with_root(
                    &service_dir,
                    &project_root,
                    selectors,
                    root_hint,
                    &locked_runtimes,
                    None,
                    None,
                    &mut cached_root_selectors,
                    &mut node_versions,
                    &mut bun_versions,
                )
                .await?
            };
            super::run::validate_runtime_with_cache_and_bun(
                &service_dir,
                &hint,
                false,
                &mut node_versions,
                &mut bun_versions,
            )?;
            hints_by_directory.insert(service_dir, hint.clone());
            hint
        };
        hints.insert(name, hint);
    }
    Ok(hints)
}

struct DevCertSetup {
    setup: lpm_cert::HttpsSetup,
    inject_env: bool,
}

#[derive(Clone)]
struct DevTlsMaterial {
    cert_pem: Arc<[u8]>,
    key_pem: Arc<[u8]>,
    _runtime_lease: lpm_cert::RuntimeCertificateLease,
}

struct DevFrontends {
    child_target: LocalTarget,
    local_target: LocalTarget,
    network_port: Option<u16>,
    /// Whether LPM serves the session on a LAN address. A child that listens
    /// on every interface itself shows from each scan instead, so a restart
    /// that stops doing so can't leave LAN access published.
    lan_served: bool,
    /// Whether `handles` hold LPM's browser-facing HTTPS frontend, rather
    /// than only LAN frontends next to the child's own loopback address.
    browser_frontend: bool,
    upstream: Option<lpm_proxy::FrontendUpstream>,
    handles: Vec<lpm_proxy::HttpProxyHandle>,
}

impl DevFrontends {
    fn validate_child_target(&self, child_target: &LocalTarget) -> Result<(), LpmError> {
        for handle in &self.handles {
            handle
                .validate_upstream_update(child_target)
                .map_err(|error| {
                    LpmError::Dev(format!("update LPM dev frontend upstream: {error}"))
                })?;
        }
        Ok(())
    }

    /// The browser-facing target once the child serves `child_target`: LPM's
    /// own frontend keeps its port, a direct child target is the target itself.
    fn local_target_for(&self, child_target: &LocalTarget) -> LocalTarget {
        if self.browser_frontend {
            LocalTarget {
                base_path: child_target.base_path.clone(),
                ..self.local_target.clone()
            }
        } else {
            child_target.clone()
        }
    }

    /// The port LAN devices reach the session on, for its record: `None`
    /// unless some LAN address actually serves it.
    #[inline]
    fn lan_port(&self) -> Option<u16> {
        self.network_port.filter(|_| self.lan_served)
    }

    fn update_child_target(&mut self, child_target: LocalTarget) -> Result<(), LpmError> {
        self.validate_child_target(&child_target)?;
        if let Some(upstream) = &self.upstream {
            upstream.update(child_target.clone()).map_err(|error| {
                LpmError::Dev(format!("update LPM dev frontend upstream: {error}"))
            })?;
        }
        self.local_target = self.local_target_for(&child_target);
        self.child_target = child_target;
        Ok(())
    }
}

/// What the primary service's readiness confirmation is based on.
fn primary_readiness_evidence(
    config: &lpm_runner::lpm_json::LpmJsonConfig,
    service: &str,
) -> lpm_runner::dev_session::ReadinessEvidence {
    match config.services.get(service) {
        Some(service) if service.ready_url.is_some() || service.ready_port.is_some() => {
            lpm_runner::dev_session::ReadinessEvidence::ReadinessCheck
        }
        _ => lpm_runner::dev_session::ReadinessEvidence::Listener,
    }
}

fn build_service_endpoints(
    endpoints: &std::collections::HashMap<String, lpm_runner::dev_endpoint::DevEndpoint>,
    primary_service: Option<&str>,
    primary_override: Option<(LocalScheme, &str, u16, &str)>,
    local_display_host: &str,
) -> Vec<lpm_runner::dev_session::DevServiceEndpoint> {
    if endpoints.len() <= 1 && primary_service.is_some() {
        return Vec::new();
    }
    let mut services: Vec<lpm_runner::dev_session::DevServiceEndpoint> = endpoints
        .iter()
        .map(|(name, endpoint)| {
            let primary = primary_service == Some(name.as_str());
            let (scheme, host, port, base_path) =
                if primary && let Some((scheme, host, port, base_path)) = primary_override {
                    (scheme, host.to_string(), port, base_path.to_string())
                } else {
                    (
                        endpoint.target.scheme,
                        local_display_host.to_string(),
                        endpoint.target.port,
                        endpoint.target.base_path.clone(),
                    )
                };
            lpm_runner::dev_session::DevServiceEndpoint {
                name: name.clone(),
                scheme,
                host,
                port,
                base_path,
                owner_pid: endpoint.owner_pid,
                owner_identity: endpoint.owner_identity.clone(),
                ready: true,
                primary,
            }
        })
        .collect();
    services.sort_by(|a, b| a.name.cmp(&b.name));
    services
}

/// The `*.localhost` names the proxy routes to `service`.
fn primary_proxy_hosts(
    routes: Option<&[lpm_runner::local_domains::LocalDomainRoute]>,
    service: &str,
) -> Vec<String> {
    routes
        .into_iter()
        .flatten()
        .filter(|route| route.service.as_deref() == Some(service))
        .map(|route| route.host.clone())
        .collect()
}

/// Build the consent value for `ensure_https_with_consent` based on the dev flags.
///
/// - `--yes` → PreApproved.
/// - Otherwise → Prompt(callback). The callback enforces the TTY requirement
///   only when consent is actually needed; if the CA is already trusted, the
///   callback is never invoked and non-TTY contexts proceed cleanly.
/// - The callback errors on decline so `lpm dev --https` aborts cleanly instead
///   of silently continuing with an untrusted cert (which would make the dev
///   server's HTTPS effectively useless).
fn build_consent(yes: bool, non_interactive: bool) -> lpm_cert::TrustStoreConsent<'static> {
    if yes {
        return lpm_cert::TrustStoreConsent::PreApproved;
    }
    lpm_cert::TrustStoreConsent::Prompt(Box::new(move |req| {
        if non_interactive || !std::io::stdin().is_terminal() {
            return Err(LpmError::ConfirmationRequired {
                command: "lpm dev",
                change: "install the LPM local development CA in your system trust store".into(),
                help: "Run `lpm cert trust` first, or run it again with `--yes`. It asks only in an interactive terminal.",
                agent_command: None,
            });
        }
        eprintln!();
        eprintln!(
            "  {}",
            "LPM needs to install a local Certificate Authority into your".bold()
        );
        eprintln!(
            "  {}",
            "system trust store to serve trusted HTTPS for development.".bold()
        );
        eprintln!();
        print_cert_prompt_field("Subject:", "LPM Local Development CA");
        print_cert_prompt_field("Fingerprint:", &req.fingerprint);
        print_cert_prompt_field("Expires:", &req.expires);
        print_cert_prompt_field("Permitted:", &req.permitted_names.join(", "));
        if !req.name_constraints_enabled {
            eprintln!(
                "    {}",
                "Note: this CA may sign any name; `lpm cert rotate --name-constraints` limits it to local ones"
                    .dimmed()
            );
        }
        eprintln!();
        eprintln!("  You can remove it at any time with `lpm cert uninstall`.");
        eprintln!();
        let answer = cliclack::confirm("Install now?")
            .initial_value(false)
            .interact()
            .map_err(crate::prompt::prompt_err)?;
        if !answer {
            return Err(LpmError::ConfirmationDeclined(
                "trust-store install declined; aborting `lpm dev --https`. Run `lpm cert trust` when you're ready, or pass `--yes` to skip the prompt.".into(),
            ));
        }
        Ok(true)
    }))
}

fn print_cert_prompt_field(label: &'static str, value: &str) {
    eprintln!("{}", format_cert_prompt_field(label, value));
}

fn format_cert_prompt_field(label: &'static str, value: &str) -> install_ui::TerminalLine {
    crate::install_ui::terminal_line!("    {} {}", install_ui::dim(&format!("{label:<12}")), value,)
}

/// Runs the `.env` and HTTPS setups to the end and races the runtime
/// download against them. A failed or cancelled setup drops the download,
/// but only once the other setup has finished too: a blocking setup left
/// running as the process exits could stop halfway through a trust-store
/// install, or with its consent prompt holding the terminal in raw mode.
async fn join_startup_setup<Env, Https, Runtime>(
    env_setup: impl std::future::Future<Output = Result<Env, LpmError>>,
    https_setup: impl std::future::Future<Output = Result<Https, LpmError>>,
    runtime_download: impl std::future::Future<Output = Runtime>,
) -> Result<(Env, Https, Runtime), LpmError> {
    let ((env, https), runtime) = tokio::try_join!(
        async {
            let (env, https) = tokio::join!(env_setup, https_setup);
            Ok::<_, LpmError>((env?, https?))
        },
        async { Ok(runtime_download.await) },
    )?;
    Ok((env, https, runtime))
}

/// Run the `lpm dev` command with zero-config detection.
///
/// Auto-detects features from lpm.json: tunnel.domain, services.
/// Auto-installs dependencies if stale. Auto-copies .env.example.
/// Opens browser after services are ready.
///
/// `inspect_port`: `Some(n)` binds the inspector to that exact port and
/// fails loudly on `AddrInUse`. `None` auto-picks a free ephemeral port.
/// `no_inspect` skips the inspector entirely. All three are no-ops when
/// `tunnel` is false.
fn single_service_managed_port_args(
    project_dir: &Path,
    command: &str,
    port: u16,
) -> Result<Vec<String>, LpmError> {
    single_service_managed_port_args_with(
        project_dir,
        command,
        port,
        lpm_cert::framework::CommandPortPlanner::load,
    )
}

fn single_service_managed_port_args_with(
    project_dir: &Path,
    command: &str,
    port: u16,
    load_planner: impl FnOnce(&Path) -> lpm_cert::framework::CommandPortPlanner,
) -> Result<Vec<String>, LpmError> {
    load_planner(project_dir)
        .managed_port_args(command, port)
        .map_err(LpmError::Script)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DevDepsCheckFlags {
    pub no_install: bool,
    pub no_verify_deps: bool,
    pub no_https: bool,
    pub no_env_check: bool,
    pub scrub_env: bool,
    pub tunnel_explicit: bool,
    pub https_explicit: bool,
    pub json_output: bool,
}

#[expect(clippy::too_many_arguments)]
pub async fn run(
    client: &lpm_registry::RegistryClient,
    project_dir: &Path,
    detected_runtimes: Vec<lpm_runtime::detect::DetectedRuntimeVersion>,
    https: bool,
    tunnel: bool,
    network: bool,
    port: Option<u16>,
    host: Option<&str>,
    token: Option<&str>,
    tunnel_relay_url: Option<&str>,
    tunnel_domain: Option<&str>,
    tunnel_source: Option<&str>,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_open: bool,
    deps_flags: DevDepsCheckFlags,
    quiet: bool,
    dashboard: bool,
    pre_parsed_config: Option<lpm_runner::lpm_json::LpmJsonConfig>,
    tunnel_auth: bool,
    no_inspect: bool,
    inspect_port: Option<u16>,
    yes: bool,
    allow_ca_bootstrap: bool,
) -> Result<(), LpmError> {
    let mut extra_env: Vec<(String, String)> = Vec::new();
    crate::workspace_focus::check_project_dir_within_focus(project_dir)?;
    validate_dev_host_flag(host, https)?;
    let detected_runtimes =
        super::run::inherit_workspace_root_runtimes(project_dir, detected_runtimes)?;

    let lpm_config = if let Some(cfg) = pre_parsed_config {
        lpm_runner::lpm_json::apply_workspace_env_contract(project_dir, Some(cfg), None)
            .map_err(LpmError::EnvValidation)?
    } else {
        lpm_runner::lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
            .map_err(lpm_runner::lpm_json::LpmJsonContractError::into_lpm_error)?
    };
    let lpm_config = lpm_config
        .map(|mut config| {
            if config.services.is_empty() {
                return Ok(config);
            }
            let configured_primary =
                lpm_runner::service_graph::primary_service_name(&config.services)
                    .map_err(LpmError::Task)?
                    .map(str::to_string);
            let active_services = lpm_runner::service_graph::select_active_services_ref(
                &config.services,
                extra_args,
            )
            .map_err(LpmError::NotFound)?;
            let active_primary = lpm_runner::service_graph::primary_service_name(&active_services)
                .map_err(LpmError::Internal)?
                .map(str::to_string);
            let primary_endpoint_requested = port.is_some()
                || https
                || network
                || tunnel
                || config
                    .proxy
                    .as_ref()
                    .and_then(|proxy| proxy.host.as_ref())
                    .is_some();
            if primary_endpoint_requested && active_primary != configured_primary {
                let configured_primary = configured_primary.as_deref().unwrap_or("<none>");
                return Err(LpmError::Task(format!(
                    "filtered services exclude the configured primary service `{configured_primary}`; include it when using a primary port, HTTPS, network access, a tunnel, or a proxy host"
                )));
            }
            if primary_endpoint_requested && active_primary.is_none() {
                return Err(LpmError::Task(
                    "multi-service dev features require exactly one active service marked `primary`"
                        .to_string(),
                ));
            }
            if let std::borrow::Cow::Owned(active_services) = active_services {
                config.services = active_services;
            }
            Ok(config)
        })
        .transpose()?
        .map(Arc::new);
    if let Some(config) = lpm_config.as_ref() {
        preflight_service_directories(project_dir, &config.services)?;
        let service_dirs: Vec<std::path::PathBuf> = config
            .services
            .values()
            .filter_map(|service| service.cwd.as_deref().map(|rel| project_dir.join(rel)))
            .collect();
        if !service_dirs.is_empty() {
            crate::workspace_focus::check_project_dirs_within_focus(&service_dirs)?;
        }
    }
    let has_services = lpm_config.as_ref().is_some_and(|c| !c.services.is_empty());
    if dashboard && has_services {
        ensure_dashboard_tty(
            std::io::stdin().is_terminal(),
            std::io::stdout().is_terminal(),
        )?;
    }
    let relaunch_flags = lpm_runner::dev_session::DevRelaunchFlags {
        tunnel,
        tunnel_explicit: tunnel && deps_flags.tunnel_explicit,
        tunnel_auth: tunnel && tunnel_auth,
        https,
        https_explicit: https && deps_flags.https_explicit,
        no_https: deps_flags.no_https,
        network,
        scrub_env: deps_flags.scrub_env,
        no_install: deps_flags.no_install,
        no_verify_deps: deps_flags.no_verify_deps,
        no_env_check: deps_flags.no_env_check,
        no_inspect: tunnel && no_inspect,
        inspect_port: if tunnel && !no_inspect {
            inspect_port
        } else {
            None
        },
        port,
        host: host.map(str::to_owned),
        tunnel_domain: (tunnel && tunnel_source == Some("--domain"))
            .then(|| tunnel_domain.map(str::to_owned))
            .flatten(),
        requested_environment: env_mode.map(str::to_owned),
        has_extra_args: !has_services && !extra_args.is_empty(),
        launch_path: lpm_runner::dev_session::capture_launch_path(),
        selected_services: if has_services {
            extra_args.to_vec()
        } else {
            Vec::new()
        },
    };
    let launch_recorder = session_record::LaunchRecorder::new_with_relaunch_flags(
        lpm_config.clone(),
        env_mode,
        Some(relaunch_flags),
    );
    let orchestrator_command_controller = lpm_config.as_ref().and_then(|config| {
        (has_services && (dashboard || tunnel)).then(|| {
            lpm_runner::orchestrator::OrchestratorCommandController::new(config.services.len())
        })
    });
    let single_dev_command = if has_services {
        None
    } else {
        Some(lpm_runner::script::script_command_with_config(
            project_dir,
            "dev",
            lpm_config.as_deref(),
        )?)
    };
    let requested_port = port;
    let (port, single_port_lease) = resolve_dev_port(port, has_services);
    if tunnel
        && !no_inspect
        && let Some(inspect_port) = inspect_port
    {
        preflight_explicit_inspector_port(inspect_port, port, lpm_config.as_deref())?;
    }

    // Warn about privileged ports that may require elevated permissions
    if is_privileged_port(port) {
        dev_ui::warn(&format!(
            "Port {} is privileged. You may need elevated permissions (sudo) on Linux.",
            port
        ));
    }

    let local_domain_hostnames = lpm_config
        .as_ref()
        .map(|config| lpm_runner::local_domains::configured_hostnames(config))
        .unwrap_or_default();
    let cert_extra_permitted_dns = lpm_config
        .as_ref()
        .map(|config| lpm_runner::lpm_json::validated_cert_extra_permitted_dns(config))
        .transpose()
        .map_err(LpmError::Task)?
        .map(|entries| lpm_cert::name_constraints::dns_subtrees_from_entries(&entries))
        .unwrap_or_default();
    let startup_proxy_lines = lpm_config
        .as_ref()
        .map(|config| startup_proxy_lines_from_config(config))
        .unwrap_or_default();

    // Validate any already-running proxy daemon before certificate trust-store
    // installation, without starting a new daemon prior to consent.
    if !local_domain_hostnames.is_empty() {
        let config = lpm_config.as_ref().ok_or_else(|| {
            LpmError::Internal("local domains require an lpm.json configuration".to_string())
        })?;
        preflight_running_local_proxy_contract(config).await?;
    }
    let hosts_consent_confirmed = if !local_domain_hostnames.is_empty() {
        preflight_hosts_file_consent(
            project_dir,
            &local_domain_hostnames,
            yes,
            deps_flags.json_output,
        )?
    } else {
        false
    };

    // ── Collect startup info for banner ─────────────────────────────
    let mut startup = StartupInfo {
        deps_status: String::new(),
        env_status: None,
        https_active: false,
        tunnel_url: None,
        tunnel_source: None,
        network_addr: None,
        node_version: None,
        node_source: None,
        inspector_url: None,
        proxy_lines: startup_proxy_lines,
    };

    // Certificate consent uses process stdio; it must finish before the
    // nested install suppresses output. Installation also needs the runtime.
    let env_dir = project_dir.to_path_buf();
    let https_dir = project_dir.to_path_buf();
    let host_owned = host.map(|h| h.to_string());
    let local_display_host = host.unwrap_or("localhost").to_string();

    // Pre-compute network info and machine mDNS hostname once (used for cert SANs,
    // Vite allowed hosts, frontend Host guard, and display).
    let network_info = if network {
        Some(lpm_network::get_network_info(port, https)?)
    } else {
        None
    };
    let mdns_local_hostname = network.then(machine_mdns_local_hostname).flatten();

    // Clone for the spawn_blocking closure (cert SANs need the IP list and .local host)
    let network_info_for_cert = network_info.clone();
    let mdns_local_hostname_for_cert = mdns_local_hostname.clone();
    let local_domain_hostnames_for_cert = local_domain_hostnames.clone();
    let cert_extra_permitted_dns_for_cert = cert_extra_permitted_dns.clone();

    let selected_node_source = detected_runtimes
        .iter()
        .find(|detected| detected.runtime == lpm_runtime::detect::RuntimeKind::Node)
        .map(lpm_runtime::detect::DetectedRuntimeVersion::source_label);
    let dev_entrypoint_compatibility_bins = dev_entrypoint_compatibility_bins(project_dir);

    let (env_status, https_setup, runtime_hint) = join_startup_setup(
        async {
            let dir = env_dir.clone();
            tokio::task::spawn_blocking(move || auto_copy_env_example(&dir))
                .await
                .map_err(|error| LpmError::Internal(format!(".env setup task panicked: {error}")))?
        },
        async {
            if https || !local_domain_hostnames_for_cert.is_empty() {
                let dir = https_dir.clone();
                let host_clone = host_owned.clone();
                let net_info = network_info_for_cert;
                let mdns_host_clone = mdns_local_hostname_for_cert;
                let yes_local = yes;
                let json_output_local = deps_flags.json_output;
                let inject_env = false;
                let setup = tokio::task::spawn_blocking(move || {
                    let mut extra_hostnames: Vec<String> = Vec::new();
                    if let Some(h) = host_clone {
                        push_unique_hostname(&mut extra_hostnames, h);
                    }
                    extend_unique_hostnames(&mut extra_hostnames, local_domain_hostnames_for_cert);
                    if let Some(ref info) = net_info {
                        let network_names =
                            collect_network_cert_san_candidates(info, https, mdns_host_clone);
                        // Names the CA may not sign, such as a public IP, are
                        // left out rather than failing the session.
                        let refused = lpm_cert::names_the_root_would_refuse(&network_names)?;
                        if !refused.is_empty() {
                            tracing::warn!(
                                "not naming {} in the certificate: the local CA signs only local \
                                 and private addresses; `lpm cert rotate --no-name-constraints` \
                                 replaces it with one that may sign any",
                                refused.join(", ")
                            );
                        }
                        for name in network_names {
                            if !refused.contains(&name) {
                                push_unique_hostname(&mut extra_hostnames, name);
                            }
                        }
                    }
                    let consent = build_consent(yes_local, json_output_local);
                    lpm_cert::ensure_https_with_consent_and_permitted_dns(
                        &dir,
                        &extra_hostnames,
                        &cert_extra_permitted_dns_for_cert,
                        consent,
                    )
                })
                .await
                .map_err(|e| LpmError::Internal(format!("HTTPS setup panicked: {e}")))?;
                Ok::<_, LpmError>(Some(DevCertSetup {
                    setup: setup?,
                    inject_env,
                }))
            } else {
                Ok::<_, LpmError>(None)
            }
        },
        super::run::ensure_detected_runtimes_for_project(project_dir, detected_runtimes),
    )
    .await?;

    startup.env_status = env_status;
    let https_setup: Option<DevCertSetup> = https_setup;
    let runtime_hint = runtime_hint?;
    let script_path =
        lpm_runner::bin_path::build_path_with_bins_pre_resolved(project_dir, &runtime_hint)?;
    let node_versions = Arc::new(crate::engine_check::path_node_versions());
    let effective_node = node_versions.resolve_with_observed_shared(
        project_dir,
        std::ffi::OsStr::new(&script_path),
        None,
    );
    if let Some(requirement) =
        crate::engine_check::resolve_root_node_engine_requirement(project_dir)?
    {
        crate::engine_check::enforce_resolved_node_for_run(
            requirement,
            effective_node.clone(),
            false,
        )?;
    }
    let mut root_bun_versions = lpm_runtime::effective::PathBunVersionCache::default();
    super::run::validate_dev_engine_runtime_constraints(
        project_dir,
        std::ffi::OsStr::new(&script_path),
        Some(&effective_node),
        &mut root_bun_versions,
        false,
    )?;
    if let Some(version) = effective_node.version() {
        startup.node_version = Some(format!("v{version}"));
        startup.node_source = Some(node_source_for_resolution(
            project_dir,
            &runtime_hint,
            &effective_node,
            selected_node_source.as_deref(),
        ));
    }

    let dev_verify_mode = crate::verify_deps::resolve_dev_mode(
        project_dir,
        deps_flags.no_install,
        deps_flags.no_verify_deps,
    )?;
    startup.deps_status = if deps_flags.no_install {
        crate::verify_deps::record_skipped_scope_for_project(project_dir);
        "skipped (--no-install)".to_string()
    } else if deps_flags.no_verify_deps {
        crate::verify_deps::record_skipped_scope_for_project(project_dir);
        "skipped (--no-verify-deps)".to_string()
    } else {
        let recorded = crate::verify_deps::recorded_dev_outcome(project_dir);
        if recorded == Some(crate::verify_deps::VerifiedOutcome::Skipped) {
            "skipped (parent --no-verify-deps)".to_string()
        } else if recorded == Some(crate::verify_deps::VerifiedOutcome::Fresh) {
            if dev_entrypoint_compatibility_missing(project_dir, &dev_entrypoint_compatibility_bins)
            {
                let start = std::time::Instant::now();
                let (_, omit_policy) = dev_deps_freshness(project_dir);
                crate::engine_check::scope_shared_node_versions(
                    node_versions,
                    run_dev_auto_install(
                        client,
                        project_dir,
                        &dev_entrypoint_compatibility_bins,
                        false,
                        omit_policy,
                        start,
                    ),
                )
                .await?
            } else {
                "up to date (already verified)".to_string()
            }
        } else if recorded == Some(crate::verify_deps::VerifiedOutcome::Warned)
            && dev_verify_mode == crate::verify_deps_config::VerifyDepsMode::Warn
        {
            "out of date (warn)".to_string()
        } else {
            match dev_verify_mode {
                crate::verify_deps_config::VerifyDepsMode::Off => {
                    "skipped (verify-deps-before-run=off)".to_string()
                }
                crate::verify_deps_config::VerifyDepsMode::Warn => {
                    let (mut status, was_stale, omit_policy) =
                        dev_verify_without_install(project_dir, false)?;
                    if was_stale {
                        crate::verify_deps::record_warned_scope_for_project(project_dir);
                    } else {
                        if dev_entrypoint_compatibility_missing(
                            project_dir,
                            &dev_entrypoint_compatibility_bins,
                        ) {
                            let start = std::time::Instant::now();
                            status = crate::engine_check::scope_shared_node_versions(
                                node_versions,
                                run_dev_auto_install(
                                    client,
                                    project_dir,
                                    &dev_entrypoint_compatibility_bins,
                                    false,
                                    omit_policy,
                                    start,
                                ),
                            )
                            .await?;
                        }
                        crate::verify_deps::record_fresh_scope_for_project(project_dir);
                    }
                    status
                }
                crate::verify_deps_config::VerifyDepsMode::Error => {
                    let (mut status, _, omit_policy) =
                        dev_verify_without_install(project_dir, true)?;
                    if dev_entrypoint_compatibility_missing(
                        project_dir,
                        &dev_entrypoint_compatibility_bins,
                    ) {
                        let start = std::time::Instant::now();
                        status = crate::engine_check::scope_shared_node_versions(
                            node_versions,
                            run_dev_auto_install(
                                client,
                                project_dir,
                                &dev_entrypoint_compatibility_bins,
                                false,
                                omit_policy,
                                start,
                            ),
                        )
                        .await?;
                    }
                    crate::verify_deps::record_fresh_scope_for_project(project_dir);
                    status
                }
                crate::verify_deps_config::VerifyDepsMode::Prompt => {
                    if dev_has_no_dependencies_to_verify(project_dir)? {
                        "none".to_string()
                    } else {
                        let start = std::time::Instant::now();
                        let (stale, omit_policy) = dev_deps_freshness(project_dir);
                        let compat_missing = dev_entrypoint_compatibility_missing(
                            project_dir,
                            &dev_entrypoint_compatibility_bins,
                        );
                        let status = if stale {
                            if !crate::verify_deps::prompt_to_install_stale_deps(
                                deps_flags.json_output,
                            )? {
                                return Err(crate::verify_deps::stale_deps_error());
                            }
                            crate::engine_check::scope_shared_node_versions(
                                node_versions,
                                run_dev_auto_install(
                                    client,
                                    project_dir,
                                    &dev_entrypoint_compatibility_bins,
                                    true,
                                    omit_policy,
                                    start,
                                ),
                            )
                            .await?
                        } else if compat_missing {
                            crate::engine_check::scope_shared_node_versions(
                                node_versions,
                                run_dev_auto_install(
                                    client,
                                    project_dir,
                                    &dev_entrypoint_compatibility_bins,
                                    false,
                                    omit_policy,
                                    start,
                                ),
                            )
                            .await?
                        } else {
                            format!("up to date ({})", format_duration(start.elapsed()))
                        };
                        crate::verify_deps::record_fresh_scope_for_project(project_dir);
                        status
                    }
                }
                crate::verify_deps_config::VerifyDepsMode::Install => {
                    let status = crate::engine_check::scope_shared_node_versions(
                        node_versions,
                        auto_install_if_stale(
                            client,
                            project_dir,
                            &dev_entrypoint_compatibility_bins,
                        ),
                    )
                    .await?;
                    crate::verify_deps::record_fresh_scope_for_project(project_dir);
                    status
                }
            }
        }
    };
    if let Some(marker) = lpm_runner::script::verified_deps_marker() {
        extra_env.push((
            lpm_runner::script::LPM_DEPS_VERIFIED_ENV.to_string(),
            marker,
        ));
    }
    if let Some(marker) = lpm_runner::script::pm_warned_marker() {
        extra_env.push((
            lpm_runner::script::LPM_PM_POLICY_WARNED_ENV.to_string(),
            marker,
        ));
    }
    let tls_material = if let Some(cert_setup) = https_setup {
        let setup = cert_setup.setup;
        if setup.ca_freshly_installed {
            dev_ui::done("root CA generated and installed to trust store");
        }
        if setup.cert_freshly_generated {
            dev_ui::done("project certificate generated");
        }
        if cert_setup.inject_env {
            extra_env.extend(setup.env_vars.clone());
        }
        Some(DevTlsMaterial {
            cert_pem: setup.cert_pem.into(),
            key_pem: setup.key_pem.into(),
            _runtime_lease: setup.runtime_lease,
        })
    } else {
        None
    };
    startup.https_active = https;

    let proxy_port = if !local_domain_hostnames.is_empty() {
        let config = lpm_config.as_ref().ok_or_else(|| {
            LpmError::Internal("local domains require an lpm.json configuration".to_string())
        })?;
        Some(ensure_local_proxy_running(project_dir, config, deps_flags.json_output).await?)
    } else {
        None
    };
    if let Some(port) = proxy_port {
        for line in &mut startup.proxy_lines {
            line.port = port;
        }
    }

    let mut project_port_planner: Option<lpm_cert::framework::CommandPortPlanner> = None;
    let mut script_default_env: Vec<(String, String)> = Vec::new();
    let mut service_default_envs: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let custom_hosts = custom_non_localhost_non_ip_hosts(host, &local_domain_hostnames);
    let needs_framework_check = network || !custom_hosts.is_empty();
    if needs_framework_check {
        let planner = lpm_cert::framework::CommandPortPlanner::load(project_dir);
        let framework = planner.framework().clone();
        if framework == lpm_cert::framework::Framework::Vite
            && let Some(ref net_info) = network_info
            && let Some(ref primary) = net_info.primary
        {
            extra_env.push(("VITE_HMR_HOST".to_string(), primary.ip.clone()));
        }
        let mut uncovered_vite_hosts: Vec<String> = Vec::new();
        if has_services {
            if let Some(cfg) = lpm_config.as_deref() {
                let (planned_envs, uncovered) = plan_services_vite_allowed_hosts(
                    project_dir,
                    &planner,
                    cfg,
                    host,
                    mdns_local_hostname.as_deref(),
                );
                service_default_envs = planned_envs;
                uncovered_vite_hosts = uncovered;
            }
        } else {
            let (injected, uncovered) = plan_single_service_vite_allowed_hosts(
                project_dir,
                &planner,
                single_dev_command.as_deref(),
                host,
                &local_domain_hostnames,
                mdns_local_hostname.as_deref(),
            );
            if let Some(val) = injected {
                script_default_env.push((VITE_ALLOWED_HOSTS_ENV.to_string(), val));
            }
            uncovered_vite_hosts = uncovered;
        }
        if !deps_flags.json_output && !quiet {
            if let Some(hint) = vite_uncovered_hosts_hint(&uncovered_vite_hosts) {
                dev_ui::warn(&hint);
            }
            if let Some(hint) = framework_origin_host_hint(
                &framework,
                network_info.as_ref(),
                host,
                &local_domain_hostnames,
            ) {
                dev_ui::warn(&hint);
            }
        }
        project_port_planner = Some(planner);
    }

    let mut frontend_allowed_hosts: Vec<String> = Vec::new();
    if let Some(h) = host {
        push_unique_hostname(&mut frontend_allowed_hosts, h.to_string());
    }
    extend_unique_hostnames(&mut frontend_allowed_hosts, local_domain_hostnames.clone());
    if let Some(mdns_host) = mdns_local_hostname {
        push_unique_hostname(&mut frontend_allowed_hosts, mdns_host);
    }

    // ── Dashboard event channel ─────────────────────────────────────
    // When --dashboard is active, orchestrator events and webhook events
    // are forwarded through this channel to the TUI.
    let (dashboard_event_tx, dashboard_event_rx) = if dashboard {
        let (tx, rx) = std::sync::mpsc::sync_channel::<lpm_dashboard::DashboardEvent>(256);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };

    // ── Tunnel setup ───────────────────────────────────────────────────
    let mut tunnel_handle: Option<tokio::task::JoinHandle<Result<(), LpmError>>> = None;
    let mut tunnel_shutdown_boundary: Option<TunnelShutdownBoundary> = None;
    let single_tunnel_shutdown_slot = Arc::new(Mutex::new(None::<TunnelShutdownBoundary>));
    let mut capture_consumer_handle: Option<tokio::task::JoinHandle<()>> = None;
    let mut inspector_handle: Option<lpm_inspect::InspectorHandle> = None;
    let mut multi_inspector_state = None;
    let mut multi_tunnel_ready_rx = None;
    let mut multi_tunnel_target_tx = None;
    let mut multi_tunnel_live_target = None;
    let mut multi_tunnel_published = None;
    let mut multi_tunnel_forwarding_controller = None;
    let dev_session_slot = Arc::new(Mutex::new(None::<lpm_runner::dev_session::DevSessionLease>));
    let confirmed_tunnel = session_record::ConfirmedTunnel::default();
    if has_services {
        let confirmed = confirmed_tunnel.clone();
        let recorder = Arc::clone(&launch_recorder);
        // Each refresh also publishes a confirmed tunnel an earlier attempt
        // failed to, which no relay callback would retry.
        session_record::keep_record(&dev_session_slot, move |record| {
            confirmed.sync(&recorder, record);
            session_record::refresh_record(record);
        });
    }
    if tunnel && has_services {
        let (tunnel_target_tx, target_rx) = tokio::sync::oneshot::channel::<LocalTarget>();
        multi_tunnel_target_tx = Some(tunnel_target_tx);
        let live_local_target =
            Arc::new(RwLock::new(LocalTarget::loopback(LocalScheme::Http, port)));
        multi_tunnel_live_target = Some(Arc::clone(&live_local_target));
        let published_for_connect = Arc::new(AtomicBool::new(false));
        multi_tunnel_published = Some(Arc::clone(&published_for_connect));
        let token = token.ok_or_else(|| {
            LpmError::Tunnel("authentication required for tunnel. Run `lpm login` first.".into())
        })?;

        // Tunnel source for banner (resolved in main.rs: "lpm.json", "--domain", "--tunnel")
        startup.tunnel_source = tunnel_source.map(|s| s.to_string());

        // Proactive guidance for configured domains
        if let Some(domain) = tunnel_domain
            && !quiet
        {
            dev_ui::trusted_detail("Tunnel domain", &install_ui::cyan(domain));
        }

        // ── Inspector startup (paired with tunnel) ──────────────────
        // The browser inspector is the same surface as `lpm tunnel
        // inspect --ui` — real-time webhook capture, replay, snapshots.
        // It runs alongside the dashboard's webhook tab (which is
        // text-only) so the user can pick whichever fits the moment.
        // Quiet by default — we never auto-open a browser tab here.
        let inspector_db = crate::commands::tunnel::open_inspector_db(project_dir)?;
        let capture_store = crate::commands::tunnel::CaptureStore::of(&inspector_db);
        let inspector_state = lpm_inspect::state::InspectorState::with_db_pending(inspector_db);
        let project_dir_for_mask = project_dir.to_path_buf();
        let env_mode_for_mask = env_mode.map(str::to_owned);
        match tokio::task::spawn_blocking(move || {
            lpm_runner::script::load_project_mask_patterns(
                &project_dir_for_mask,
                Some("dev"),
                env_mode_for_mask.as_deref(),
                false,
            )
        })
        .await
        {
            Ok(lpm_runner::script::ProjectMaskingState::Unprotected)
            | Ok(lpm_runner::script::ProjectMaskingState::Protected(None)) => {}
            Ok(lpm_runner::script::ProjectMaskingState::Protected(Some(patterns))) => {
                inspector_state.set_mask_patterns(Some(Arc::clone(&patterns)));
                let _ = lpm_common::secret_mask::activate_for_session(patterns);
            }
            Ok(lpm_runner::script::ProjectMaskingState::FailClosed { reason, .. }) => {
                tracing::warn!(
                    "could not load secret-masking patterns for dev inspector ({reason}); failing closed"
                );
                inspector_state.set_fail_closed_masking();
            }
            Err(error) => {
                tracing::warn!(
                    "secret-masking pattern loader task failed ({error}); failing closed"
                );
                inspector_state.set_fail_closed_masking();
            }
        }
        multi_inspector_state = Some(inspector_state.clone());
        if !no_inspect {
            // `Some(n)` → strict bind, fatal on AddrInUse (matches the
            // `--inspect-port N` user contract). `None` → auto-pick a
            // free ephemeral port; failure is best-effort.
            let (port_to_bind, strict) = match inspect_port {
                Some(n) => (n, true),
                None => (0, false),
            };
            match lpm_inspect::start(inspector_state.clone(), port_to_bind).await {
                Ok(handle) => {
                    startup.inspector_url = Some(handle.url.clone());
                    inspector_handle = Some(handle);
                }
                Err(e) if strict => return Err(e),
                Err(e) => {
                    if !quiet {
                        dev_ui::warn(&format!("inspector failed to start: {e}"));
                    }
                }
            }
        }

        // Create webhook capture channel.
        let (webhook_tx, mut webhook_rx) =
            tokio::sync::mpsc::channel::<lpm_tunnel::client::CapturedWebhookEvent>(64);

        crate::commands::tunnel::warn_capture_persistence(project_dir, capture_store, !quiet).await;

        // Dashboard webhook channel: when --dashboard is active, webhooks are
        // forwarded to the dashboard TUI via a std::sync channel.
        let dashboard_webhook_tx: Option<
            std::sync::mpsc::SyncSender<lpm_dashboard::DashboardEvent>,
        > = dashboard_event_tx.clone();

        // Generate tunnel auth token if requested (random 32-byte hex, one per session)
        let tunnel_auth_token = if tunnel_auth {
            use rand::RngExt;
            let mut bytes = [0u8; 32];
            rand::rng().fill(&mut bytes);
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            Some(hex)
        } else {
            None
        };

        let (forwarding_controller, forwarding_admission) =
            lpm_tunnel::client::forwarding_admission_barrier();
        multi_tunnel_forwarding_controller = Some(forwarding_controller);
        let relay_url = tunnel_relay_url.map_or_else(lpm_tunnel::resolve_relay_url, str::to_owned);
        let token_provider =
            crate::tunnel_session_auth::refresh_backed_provider(client, &relay_url)?;
        let options = lpm_tunnel::client::TunnelOptions {
            relay_url,
            token: token.to_string(),
            token_provider,
            local_target: LocalTarget::loopback(LocalScheme::Http, port),
            live_local_target: None,
            domain: tunnel_domain.map(|s| s.to_string()),
            tunnel_auth: tunnel_auth_token.clone(),
            webhook_tx: Some(webhook_tx),
            auto_ack: false,
            ws_tx: None,
            forwarding_admission: Some(forwarding_admission),
            shutdown: None,
        };

        let inspector_state_for_consumer = inspector_state.clone();
        capture_consumer_handle = Some(tokio::spawn(async move {
            while let Some(captured) = webhook_rx.recv().await {
                let webhook = inspector_state_for_consumer.push_captured(captured).await;

                // Forward to dashboard if active
                if let Some(ref tx) = dashboard_webhook_tx {
                    let _ = tx.try_send(lpm_dashboard::DashboardEvent::WebhookCaptured(
                        Arc::clone(&webhook),
                    ));
                }

                // Inline display: skip when dashboard is active (dashboard shows its own view),
                // skip GET/HEAD/OPTIONS (health checks, browsers), and respect --quiet flag
                if dashboard || quiet {
                    continue;
                }
                let method_upper = webhook.method.to_uppercase();
                if method_upper == "GET" || method_upper == "HEAD" || method_upper == "OPTIONS" {
                    continue;
                }

                install_ui::detail_line(format_dev_webhook_line(
                    &webhook.method,
                    &webhook.path,
                    webhook.response_status,
                    webhook.duration_ms,
                    &webhook.summary,
                ));

                // Show signature diagnostic if present
                if let Some(ref diag) = webhook.signature_diagnostic {
                    install_ui::detail_line(crate::install_ui::terminal_line!(
                        "           {} {}",
                        install_ui::yellow("!"),
                        lpm_common::sanitize_for_terminal(diag)
                    ));
                }
            }
        }));

        // Start tunnel in background task, storing the handle for clean shutdown
        let mut options_clone = options;
        let tunnel_cancel = tokio_util::sync::CancellationToken::new();
        options_clone.shutdown = Some(tunnel_cancel.clone());
        let tunnel_auth_display = tunnel_auth_token;
        let tunnel_protected = tunnel_auth_display.is_some();
        let confirmed_for_connect = confirmed_tunnel.clone();
        let record_for_connect = Arc::clone(&dev_session_slot);
        let recorder_for_connect = Arc::clone(&launch_recorder);
        let confirmed_for_end = confirmed_tunnel.clone();
        let record_for_end = Arc::clone(&dev_session_slot);
        let recorder_for_end = Arc::clone(&launch_recorder);
        let (tunnel_ready_tx, tunnel_ready_rx) = tokio::sync::oneshot::channel();
        multi_tunnel_ready_rx = Some(tunnel_ready_rx);
        let tunnel_ready_tx = Arc::new(Mutex::new(Some(tunnel_ready_tx)));
        let ready_for_connect = Arc::clone(&tunnel_ready_tx);
        let inspector_state_for_connect = inspector_state.clone();
        let latest_usage = Arc::new(Mutex::new(None::<lpm_tunnel::TunnelUsageMetadata>));
        let usage_for_connect = latest_usage.clone();
        let usage_for_notices = latest_usage;
        let (shutdown_boundary, mut shutdown_rx, tunnel_completion) = TunnelShutdownBoundary::new();
        let tunnel_failure_controller = orchestrator_command_controller.clone();
        tunnel_shutdown_boundary = Some(shutdown_boundary);
        tunnel_handle = Some(tokio::spawn(async move {
            let _tunnel_completion = tunnel_completion;
            // A relay's normal close, which returns `Ok`, ends the tunnel too,
            // and the services keep running without it.
            let _unpublish = session_record::UnpublishOnEnd::new(move || {
                confirmed_for_end.ended(&recorder_for_end, &record_for_end);
            });
            let local_target = tokio::select! {
                target = target_rx => {
                    let Ok(target) = target else {
                        return Ok(());
                    };
                    target
                }
                _ = &mut shutdown_rx => return Ok(()),
            };
            let local_target_url = local_target.url();
            options_clone.local_target = local_target.clone();
            *live_local_target
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = local_target;
            options_clone.live_local_target = Some(live_local_target);
            let connect = lpm_tunnel::client::connect_with_usage_fallible(
                &options_clone,
                move |session| {
                    confirmed_for_connect.confirmed(
                        session_record::tunnel_exposure(session, tunnel_protected),
                        &recorder_for_connect,
                        &record_for_connect,
                    );
                    let usage = usage_for_connect
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .clone();
                    let publication = TunnelReadyPublication {
                        session: session.clone(),
                        local_target_url: local_target_url.clone(),
                        tunnel_auth: tunnel_auth_display.clone(),
                        usage,
                    };
                    if let Some(sender) = ready_for_connect
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .take()
                    {
                        sender.send(Ok(publication)).map_err(|_| {
                            LpmError::Tunnel(
                                "runtime stopped before tunnel publication completed".into(),
                            )
                        })?;
                    } else if published_for_connect.load(Ordering::Acquire) {
                        publish_tunnel_connection(&inspector_state_for_connect, &publication)?;
                    }
                    Ok(())
                },
                show_tunnel_notice,
                move |usage, update| {
                    *usage_for_notices
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(usage.clone());
                    if update == lpm_tunnel::UsageUpdate::Notice
                        && let Some(summary) =
                            crate::commands::tunnel::tunnel_usage_summary(Some(usage))
                    {
                        show_tunnel_notice(&format!("Tunnel usage: {summary}"));
                    }
                },
            );
            tokio::pin!(connect);
            let result = tokio::select! {
                result = &mut connect => result,
                _ = &mut shutdown_rx => {
                    tunnel_cancel.cancel();
                    connect.await
                },
            };
            if let Err(error) = &result {
                if let Some(sender) = tunnel_ready_tx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                {
                    let _ = sender.send(Err::<TunnelReadyPublication, String>(error.to_string()));
                }
                show_tunnel_failure(error);
                if let Some(controller) = tunnel_failure_controller.as_ref() {
                    controller.send(lpm_runner::orchestrator::OrchestratorCommand::StopAll);
                }
            }
            result
        }));
    }

    let multi_tunnel_abort_handle = tunnel_handle.as_ref().map(|handle| handle.abort_handle());

    // ── Check for multi-service orchestration ──────────────────────────
    if has_services {
        let preparation = async {
            let config = lpm_config.as_ref().ok_or_else(|| {
                LpmError::Internal(
                    "multi-service configuration disappeared before startup".to_string(),
                )
            })?;
            let primary = primary_endpoint::select(
                project_dir,
                config,
                requested_port.is_some() || https || network || tunnel,
            )?;
            let primary_command_port = primary.as_ref().and_then(|primary| primary.command_port);
            let primary_service = primary.map(|primary| primary.name);
            let service_runtime_hints =
                prepare_service_runtime_hints(project_dir, &config.services, &runtime_hint).await?;
            let dashboard_services = if dashboard {
                let mut services = build_dashboard_services(config)?;
                for service in &mut services {
                    service.proxy_port = proxy_port;
                }
                services
            } else {
                Vec::new()
            };
            let hosts_file_lease = prepare_local_hosts_file(
                project_dir,
                &local_domain_hostnames,
                yes || hosts_consent_confirmed,
                deps_flags.json_output,
            )?;
            Ok::<_, LpmError>((
                config,
                primary_service,
                primary_command_port,
                service_runtime_hints,
                dashboard_services,
                hosts_file_lease,
            ))
        }
        .await;
        let (
            config,
            primary_service,
            primary_command_port,
            service_runtime_hints,
            dashboard_services,
            hosts_file_lease,
        ) = match preparation {
            Ok(preparation) => preparation,
            Err(error) => {
                return cleanup_failed_multi_service_preparation(
                    error,
                    tunnel_handle,
                    tunnel_shutdown_boundary.as_ref(),
                    capture_consumer_handle,
                    multi_inspector_state,
                    inspector_handle,
                )
                .await;
            }
        };
        let services = &config.services;
        print_startup_banner(&startup, project_dir);
        let open_browser = primary_service.is_some() && should_open_browser(true, no_open, is_ci());
        let frontend_slot = Arc::new(Mutex::new(None::<DevFrontends>));
        let service_endpoint_slot = Arc::new(Mutex::new(
            lpm_runner::orchestrator::ServiceEndpointMap::new(),
        ));
        let multi_started = std::time::Instant::now();

        // Bridge orchestrator events to the dashboard when --dashboard is active.
        // The orchestrator sends OrchestratorEvent, the dashboard receives DashboardEvent.
        let orchestrator_event_tx = dashboard_event_tx.as_ref().map(|dash_tx| {
            let (orch_tx, orch_rx) =
                std::sync::mpsc::sync_channel::<lpm_runner::orchestrator::OrchestratorEvent>(256);
            let dash_tx = dash_tx.clone();
            std::thread::spawn(move || {
                while let Ok(event) = orch_rx.recv() {
                    let dash_event = match event {
                        lpm_runner::orchestrator::OrchestratorEvent::ServiceLog {
                            service_index,
                            line,
                            ..
                        } => lpm_dashboard::DashboardEvent::ServiceLog {
                            index: service_index,
                            line,
                        },
                        lpm_runner::orchestrator::OrchestratorEvent::StatusChange {
                            service_index,
                            status,
                        } => lpm_dashboard::DashboardEvent::StatusChange {
                            index: service_index,
                            status: convert_service_status(&status),
                        },
                    };
                    match dash_event {
                        event @ lpm_dashboard::DashboardEvent::ServiceLog { .. } => {
                            if matches!(
                                dash_tx.try_send(event),
                                Err(std::sync::mpsc::TrySendError::Disconnected(_))
                            ) {
                                break;
                            }
                        }
                        event => {
                            if dash_tx.send(event).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            orch_tx
        });

        let proxy_lease = Arc::new(tokio::sync::Mutex::new(None));
        let dashboard_ports_tx = dashboard_event_tx.clone();
        let on_ports_assigned = dashboard_ports_tx.map(|tx| {
            Box::new(move |ports: &lpm_runner::orchestrator::ServicePortMap| {
                for (service, port) in ports {
                    let _ = tx.send(lpm_dashboard::DashboardEvent::PortAssigned {
                        service: service.clone(),
                        port: *port,
                    });
                }
                Ok(())
            }) as lpm_runner::orchestrator::PortsAssignedCallback
        });

        let manage_primary_endpoint = primary_service.is_some();
        let register_local_proxy = !local_domain_hostnames.is_empty();
        let on_all_ready = Some({
            let primary_service = primary_service.clone();
            let project_dir = project_dir.to_path_buf();
            let proxy_config = config.clone();
            let proxy_lease = Arc::clone(&proxy_lease);
            let runtime_handle = tokio::runtime::Handle::current();
            let frontend_slot = Arc::clone(&frontend_slot);
            let dev_session_slot = Arc::clone(&dev_session_slot);
            let inspector_state = multi_inspector_state.clone();
            let tunnel_target_tx = multi_tunnel_target_tx.take();
            let tunnel_ready_rx = multi_tunnel_ready_rx.take();
            let tunnel_live_target = multi_tunnel_live_target.clone();
            let tunnel_published = multi_tunnel_published.clone();
            let tunnel_forwarding_controller = multi_tunnel_forwarding_controller.clone();
            let tunnel_abort_handle = multi_tunnel_abort_handle.clone();
            let local_display_host = local_display_host.clone();
            let service_endpoint_slot = Arc::clone(&service_endpoint_slot);
            let tls_material = tls_material.clone();
            let launch_recorder = Arc::clone(&launch_recorder);
            let confirmed_tunnel = confirmed_tunnel.clone();
            Box::new(move |ready: lpm_runner::orchestrator::ReadyServices| {
                let lpm_runner::orchestrator::ReadyServices {
                    endpoints,
                    ready_at: services_ready_at,
                } = ready;
                // Ready since its primary service passed its check, which
                // services started after it don't move.
                let ready_at = primary_service
                    .as_ref()
                    .and_then(|service| services_ready_at.get(service).copied())
                    .unwrap_or_else(std::time::SystemTime::now);
                let publication_result = (|| -> Result<(), LpmError> {
                    let (prepared_proxy_plan, registered_proxy_routes) = if register_local_proxy {
                        let final_targets = endpoints
                            .iter()
                            .map(|(service, endpoint)| (service.clone(), endpoint.target.clone()))
                            .collect();
                        let plan = lpm_runner::local_domains::plan_multi_service_routes(
                            &proxy_config,
                            &final_targets,
                        )
                        .map_err(LpmError::Dev)?;
                        let routes = plan.routes;
                        let prepared =
                            runtime_handle.block_on(prepare_initial_proxy_route_plan(
                                &project_dir,
                                routes.clone(),
                                Arc::clone(&proxy_lease),
                            ))?;
                        (Some(prepared), Some(routes))
                    } else {
                        (None, None)
                    };

                    let Some(primary_service) = primary_service else {
                        if let Some(proxy_plan) = prepared_proxy_plan {
                            runtime_handle.block_on(proxy_plan.finalize())?;
                        }
                        if !endpoints.is_empty() {
                            let services = build_service_endpoints(
                                &endpoints,
                                None,
                                None,
                                &local_display_host,
                            );
                            let proxy_hosts = registered_proxy_routes
                                .as_deref()
                                .into_iter()
                                .flatten()
                                .map(|route| route.host.clone())
                                .collect();
                            let launch =
                                launch_recorder.launch(session_record::PublishedEndpoint {
                                    ready_at,
                                    readiness: lpm_runner::dev_session::ReadinessEvidence::Listener,
                                    preview: None,
                                    proxy_hosts,
                                    network: None,
                                    tunnel: None,
                                    services,
                                    no_primary: true,
                                });
                            // Publish a `port: 0` placeholder target so older CLIs never
                            // treat a no-primary launch as an active tunnel target, while
                            // current CLIs derive session readiness from the live verified
                            // `services` endpoints.
                            let placeholder_target = lpm_common::LocalTarget {
                                scheme: lpm_common::LocalScheme::Http,
                                address: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                                port: 0,
                                base_path: "/".to_string(),
                                any_loopback_family: true,
                            };
                            match launch_recorder.prepare(
                                lpm_runner::dev_session::DevSessionEndpoint {
                                    project_dir: &project_dir,
                                    target: placeholder_target,
                                    owner_pid: None,
                                    owner_identity: None,
                                    service: None,
                                    https_active: false,
                                },
                                launch,
                            ) {
                                Ok(prepared) => match prepared.commit() {
                                    Ok(mut lease) => match dev_session_slot.lock() {
                                        Ok(mut slot) => {
                                            if let Some(previous) = slot.as_mut() {
                                                previous.suppress_recent_history();
                                            }
                                            *slot = Some(lease);
                                        }
                                        Err(_) => {
                                            lease.suppress_recent_history();
                                            tracing::warn!(
                                                "failed to store no-primary dev session lease: state lock poisoned"
                                            );
                                        }
                                    },
                                    Err(err) => tracing::warn!(
                                        "failed to publish no-primary dev session record: {err}"
                                    ),
                                },
                                Err(err) => tracing::warn!(
                                    "failed to prepare no-primary dev session record: {err}"
                                ),
                            }
                        }
                        *service_endpoint_slot.lock().map_err(|_| {
                            LpmError::Internal("service endpoint state is poisoned".into())
                        })? = endpoints;
                        if let Some(routes) = registered_proxy_routes.as_deref() {
                            print_registered_proxy_routes(routes);
                        }
                        return Ok(());
                    };
                    let endpoint = endpoints.get(&primary_service).cloned().ok_or_else(|| {
                        LpmError::Dev(format!(
                            "primary service `{primary_service}` did not open its assigned local endpoint"
                        ))
                    })?;
                    let child_target = endpoint.target.clone();
                    let active_frontends =
                        runtime_handle.block_on(start_single_service_frontends(
                            &project_dir,
                            child_target.clone(),
                            endpoint.owner_pid,
                            https,
                            network,
                            requested_port,
                            &frontend_allowed_hosts,
                            tls_material.as_ref(),
                        ))?;
                    let local_target = active_frontends.local_target.clone();

                    if let Some(network_port) = active_frontends.network_port {
                        let network_info = lpm_network::get_network_info(
                            network_port,
                            local_target.scheme == LocalScheme::Https,
                        )?;
                        runtime_handle.block_on(display_network_access(
                            &network_info,
                            network_port,
                            local_target.scheme == LocalScheme::Https,
                            &local_target.base_path,
                            allow_ca_bootstrap,
                        ))?;
                    }

                    let local_url = format!(
                        "{}://{}:{}{}",
                        local_target.scheme,
                        local_display_host,
                        local_target.port,
                        local_target.base_path
                    );

                    if let Some(sender) = tunnel_target_tx
                        && let Err(_target) = sender.send(child_target.clone())
                    {
                        return Err(LpmError::Tunnel(
                            "tunnel stopped before the primary service became ready".to_string(),
                        ));
                    }
                    let tunnel_publication = tunnel_ready_rx
                        .map(|receiver| {
                            runtime_handle.block_on(wait_for_tunnel_readiness(
                                receiver,
                                std::time::Duration::from_secs(20),
                            ))
                        })
                        .transpose()?;
                    let services = build_service_endpoints(
                        &endpoints,
                        Some(&primary_service),
                        Some((
                            local_target.scheme,
                            &local_display_host,
                            local_target.port,
                            &local_target.base_path,
                        )),
                        &local_display_host,
                    );
                    let launch = launch_recorder.launch(session_record::PublishedEndpoint {
                        ready_at,
                        readiness: primary_readiness_evidence(&proxy_config, &primary_service),
                        preview: Some(session_record::preview_url(
                            &local_target,
                            &local_display_host,
                        )),
                        proxy_hosts: primary_proxy_hosts(
                            registered_proxy_routes.as_deref(),
                            &primary_service,
                        ),
                        network: session_record::network_exposure(
                            active_frontends.lan_port(),
                            local_target.scheme == LocalScheme::Https,
                        ),
                        tunnel: tunnel_publication.as_ref().map(|publication| {
                            session_record::tunnel_exposure(
                                &publication.session,
                                publication.tunnel_auth.is_some(),
                            )
                        }),
                        services,
                        no_primary: false,
                    });
                    let prepared_session = launch_recorder.prepare(
                        lpm_runner::dev_session::DevSessionEndpoint {
                            project_dir: &project_dir,
                            target: child_target,
                            owner_pid: endpoint.owner_pid,
                            owner_identity: endpoint.owner_identity.clone(),
                            service: Some(primary_service),
                            https_active: https,
                        },
                        launch,
                    )?;
                    publish_initial_runtime(
                        &runtime_handle,
                        &endpoint,
                        endpoints,
                        active_frontends,
                        prepared_session,
                        &frontend_slot,
                        &dev_session_slot,
                        &service_endpoint_slot,
                        inspector_state.as_ref(),
                        tunnel_live_target.as_ref(),
                        tunnel_publication.as_ref(),
                        tunnel_published.as_ref(),
                        prepared_proxy_plan,
                        || Ok(()),
                    )?;
                    // A reconnect before the first record found no record to update.
                    confirmed_tunnel.sync(&launch_recorder, &dev_session_slot);
                    let terminal_free = !lpm_runner::orchestrator::dashboard_owns_terminal();
                    if terminal_free && let Some(routes) = registered_proxy_routes.as_deref() {
                        print_registered_proxy_routes(routes);
                    }
                    if let Some(controller) = tunnel_forwarding_controller.as_ref() {
                        controller.open();
                    }
                    if terminal_free {
                        dev_ui::trusted_detail("Local", &install_ui::url(&local_url));
                        dev_ui::blank_line();
                        dev_ui::done_ready("Local server", multi_started.elapsed());
                    }
                    if open_browser {
                        let _ = lpm_common::browser::open(local_url);
                    }
                    Ok(())
                })();
                if let Err(error) = publication_result {
                    if let Some(controller) = tunnel_forwarding_controller.as_ref() {
                        controller.reject();
                    }
                    if let Some(handle) = tunnel_abort_handle.as_ref() {
                        handle.abort();
                    }
                    if register_local_proxy
                        && let Err(cleanup_error) =
                            runtime_handle.block_on(release_proxy_lease(&proxy_lease))
                    {
                        return Err(with_cleanup_note(
                            error,
                            format!("local proxy route cleanup also failed: {cleanup_error}"),
                        ));
                    }
                    return Err(error);
                }
                Ok(())
            }) as lpm_runner::orchestrator::AllReadyCallback
        });

        let on_endpoint_changed = Some({
            let primary_service = primary_service.clone();
            let project_dir = project_dir.to_path_buf();
            let proxy_config = config.clone();
            let proxy_lease = Arc::clone(&proxy_lease);
            let runtime_handle = tokio::runtime::Handle::current();
            let frontend_slot = Arc::clone(&frontend_slot);
            let dev_session_slot = Arc::clone(&dev_session_slot);
            let service_endpoint_slot = Arc::clone(&service_endpoint_slot);
            let inspector_state = multi_inspector_state.clone();
            let tunnel_live_target = multi_tunnel_live_target.clone();
            let local_display_host = local_display_host.clone();
            let launch_recorder = Arc::clone(&launch_recorder);
            let confirmed_tunnel = confirmed_tunnel.clone();
            Box::new(
                move |endpoint: lpm_runner::dev_endpoint::DevEndpoint, ready_at| {
                    let service = endpoint.service.clone().ok_or_else(|| {
                        LpmError::Internal(
                            "restarted service endpoint is missing its service name".to_string(),
                        )
                    })?;
                    let (candidate_endpoints, final_targets) = {
                        let endpoints = service_endpoint_slot.lock().map_err(|_| {
                            LpmError::Internal("service endpoint state is poisoned".to_string())
                        })?;
                        let mut candidate = endpoints.clone();
                        candidate.insert(service.clone(), endpoint.clone());
                        let targets = candidate
                            .iter()
                            .map(|(name, endpoint)| (name.clone(), endpoint.target.clone()))
                            .collect();
                        (candidate, targets)
                    };

                    let primary_changed = primary_service.as_deref() == Some(service.as_str());
                    let next_frontend = if primary_changed {
                        let frontends = frontend_slot.lock().map_err(|_| {
                            LpmError::Internal("dev frontend state is poisoned".to_string())
                        })?;
                        let frontends = frontends.as_ref().ok_or_else(|| {
                            LpmError::Internal("dev frontend state is not initialized".to_string())
                        })?;
                        frontends.validate_child_target(&endpoint.target)?;
                        Some((
                            frontends.local_target_for(&endpoint.target),
                            frontends.lan_port(),
                        ))
                    } else {
                        None
                    };

                    let (prepared_proxy_plan, planned_routes) = if register_local_proxy {
                        let plan = lpm_runner::local_domains::plan_multi_service_routes(
                            &proxy_config,
                            &final_targets,
                        )
                        .map_err(LpmError::Dev)?;
                        let planned_routes = plan.routes.clone();
                        (
                            Some(runtime_handle.block_on(prepare_proxy_route_plan(
                                &project_dir,
                                plan.routes,
                                Arc::clone(&proxy_lease),
                            ))?),
                            Some(planned_routes),
                        )
                    } else {
                        (None, None)
                    };
                    if !primary_changed {
                        let snapshot_endpoints = {
                            let mut published_endpoints =
                                service_endpoint_slot.lock().map_err(|_| {
                                    LpmError::Internal(
                                        "service endpoint state is poisoned".to_string(),
                                    )
                                })?;
                            if let Some(proxy_plan) = prepared_proxy_plan {
                                runtime_handle.block_on(proxy_plan.finalize())?;
                            }
                            published_endpoints.insert(service, endpoint);
                            published_endpoints.clone()
                        };
                        if let Ok(mut slot) = dev_session_slot.lock()
                            && let Some(lease) = slot.as_mut()
                        {
                            let primary_override = lease
                                .launch()
                                .and_then(|l| l.preview.as_ref())
                                .map(|preview| {
                                    (
                                        preview.scheme,
                                        preview.host.clone(),
                                        preview.port,
                                        preview.base_path.clone(),
                                    )
                                });
                            let services = build_service_endpoints(
                                &snapshot_endpoints,
                                primary_service.as_deref(),
                                primary_override.as_ref().map(|(scheme, host, port, path)| {
                                    (*scheme, host.as_str(), *port, path.as_str())
                                }),
                                &local_display_host,
                            );
                            launch_recorder.publish_services(lease, services);
                        }
                        return Ok(());
                    }

                    let Some((local_target, network_port)) = next_frontend else {
                        return Err(rollback_prepared_proxy_after(
                            &runtime_handle,
                            LpmError::Internal(
                                "primary endpoint publication is missing its frontend".into(),
                            ),
                            prepared_proxy_plan,
                        ));
                    };
                    let record_service = service.clone();
                    let record_target = endpoint.target.clone();
                    let record_owner_pid = endpoint.owner_pid;
                    let record_owner_identity = endpoint.owner_identity.clone();
                    let updated_services = build_service_endpoints(
                        &candidate_endpoints,
                        Some(&record_service),
                        Some((
                            local_target.scheme,
                            &local_display_host,
                            local_target.port,
                            &local_target.base_path,
                        )),
                        &local_display_host,
                    );
                    let prepare_session = || {
                        let launch = launch_recorder.launch(session_record::PublishedEndpoint {
                            ready_at,
                            readiness: primary_readiness_evidence(&proxy_config, &record_service),
                            preview: Some(session_record::preview_url(
                                &local_target,
                                &local_display_host,
                            )),
                            proxy_hosts: primary_proxy_hosts(
                                planned_routes.as_deref(),
                                &record_service,
                            ),
                            network: session_record::network_exposure(
                                network_port,
                                local_target.scheme == LocalScheme::Https,
                            ),
                            tunnel: confirmed_tunnel.latest(),
                            services: updated_services.clone(),
                            no_primary: false,
                        });
                        launch_recorder.prepare(
                            lpm_runner::dev_session::DevSessionEndpoint {
                                project_dir: &project_dir,
                                target: record_target,
                                owner_pid: record_owner_pid,
                                owner_identity: record_owner_identity,
                                service: Some(record_service.clone()),
                                https_active: https,
                            },
                            launch,
                        )
                    };

                    publish_primary_endpoint(
                        &runtime_handle,
                        service,
                        endpoint,
                        &frontend_slot,
                        &dev_session_slot,
                        &service_endpoint_slot,
                        inspector_state.as_ref(),
                        tunnel_live_target.as_ref(),
                        prepare_session,
                        prepared_proxy_plan,
                        || Ok(()),
                    )
                },
            ) as lpm_runner::orchestrator::EndpointChangedCallback
        });

        let on_shutdown_started = tunnel_shutdown_boundary.clone().map(|boundary| {
            Box::new(move || boundary.request_and_wait()) as lpm_runner::ShutdownStartedCallback
        });
        let options = lpm_runner::orchestrator::OrchestratorOptions {
            https: false,
            filter: Vec::new(),
            extra_envs: extra_env.clone(),
            service_default_envs,
            env_mode: env_mode.map(str::to_string),
            service_runtime_hints,
            event_tx: orchestrator_event_tx,
            command_rx: None,
            command_controller: orchestrator_command_controller.clone(),
            on_ports_assigned,
            on_shutdown_started,
            on_all_ready,
            on_endpoint_changed,
            primary_port: requested_port.filter(|_| !https),
            primary_command_port,
            manage_primary_endpoint,
            reserved_frontend_port: requested_port.filter(|_| https),
            on_environment_loaded: Some(launch_recorder.environment_callback()),
        };

        if dashboard {
            // Dashboard mode: run orchestrator in a background thread,
            // launch the TUI dashboard on the current thread (it blocks until quit).
            //
            // The dashboard sends service intents directly to the bounded
            // orchestrator controller and stays in the TUI until shutdown.
            let command_controller = orchestrator_command_controller.ok_or_else(|| {
                LpmError::Internal("dashboard command controller was not initialized".to_string())
            })?;
            let project_dir_owned = project_dir.to_path_buf();
            let orchestrator_config = Arc::clone(config);
            let dashboard_terminal_tx = dashboard_event_tx.clone();
            let dashboard_terminal = lpm_runner::orchestrator::DashboardTerminalHold::acquire();
            let orch_handle = std::thread::spawn(move || {
                run_dashboard_orchestrator(dashboard_terminal_tx, || {
                    lpm_runner::orchestrator::run_services_with_config(
                        &project_dir_owned,
                        &orchestrator_config.services,
                        Some(&orchestrator_config),
                        options,
                    )
                })
            });

            let shutdown_controller = command_controller.clone();
            let dashboard_controller = command_controller.clone();
            let dashboard_command_sink: lpm_dashboard::DashboardCommandSink =
                Arc::new(move |command| {
                    dashboard_controller.send(dashboard_orchestrator_command(command));
                });

            let inspector_url_for_dashboard = inspector_handle.as_ref().map(|h| h.url.clone());

            let dashboard_result = if let Some(rx) = dashboard_event_rx {
                let result = lpm_dashboard::run_dashboard(
                    dashboard_services,
                    rx,
                    Some(dashboard_command_sink),
                    inspector_url_for_dashboard,
                )
                .map(|_| ());
                drop(dashboard_terminal);
                result.map_err(map_dashboard_io_error)
            } else {
                Ok(())
            };
            let (tunnel_shutdown_result, tunnel_task_left) =
                stop_multi_service_tunnel(tunnel_handle, tunnel_shutdown_boundary.as_ref()).await;
            shutdown_controller.send(lpm_runner::orchestrator::OrchestratorCommand::StopAll);
            let orchestrator_result = orch_handle.join().unwrap_or_else(|_| {
                Err(LpmError::Internal(
                    "service orchestrator panicked".to_string(),
                ))
            });
            let result = orchestrator_result.and(dashboard_result);
            let result = combine_tunnel_cleanup_results(result, tunnel_shutdown_result);

            let result = release_multi_service_runtime(result, &frontend_slot, &dev_session_slot);
            let result = release_proxy_lease_after(result, &proxy_lease).await;
            let result = release_hosts_file_after(result, hosts_file_lease);
            let result = combine_tunnel_cleanup_results(result, tunnel_task_left.wait().await);

            return finalize_multi_service_tunnel_after(
                result,
                capture_consumer_handle,
                multi_inspector_state,
                inspector_handle,
            )
            .await;
        }

        let result = lpm_runner::orchestrator::run_services_with_config(
            project_dir,
            services,
            Some(config.as_ref()),
            options,
        );
        let (tunnel_shutdown_result, tunnel_task_left) =
            stop_multi_service_tunnel(tunnel_handle, tunnel_shutdown_boundary.as_ref()).await;
        let result = combine_tunnel_cleanup_results(result, tunnel_shutdown_result);
        let result = release_multi_service_runtime(result, &frontend_slot, &dev_session_slot);
        let result = release_proxy_lease_after(result, &proxy_lease).await;
        let result = release_hosts_file_after(result, hosts_file_lease);
        let result = combine_tunnel_cleanup_results(result, tunnel_task_left.wait().await);
        return finalize_multi_service_tunnel_after(
            result,
            capture_consumer_handle,
            multi_inspector_state,
            inspector_handle,
        )
        .await;
    }

    // ── Single service: start dev server ────────────────────────────
    let proxy_lease = Arc::new(tokio::sync::Mutex::new(None));
    let dev_command = single_dev_command.ok_or_else(|| {
        LpmError::Internal("single-service dev command was not prepared".to_string())
    })?;
    let mut script_env = extra_env.clone();
    let explicit_inspector_port = if tunnel && !no_inspect {
        inspect_port
    } else {
        None
    };
    let (child_port_hint, internal_port_lease) = if https {
        let (internal_port, lease) =
            find_internal_dev_port_excluding_with_lease(port, explicit_inspector_port)?;
        (internal_port, lease)
    } else {
        (port, None)
    };
    let mut port_leases = SingleServicePortLeases::new(single_port_lease, internal_port_lease);
    let child_requested_port = if https {
        Some(child_port_hint)
    } else {
        requested_port
    };
    if let Some(requested_port) = child_requested_port {
        upsert_extra_env(&mut script_env, "PORT", requested_port.to_string());
    }
    let mut script_args = extra_args.to_vec();
    if let Some(requested_port) = child_requested_port {
        let managed = if let Some(planner) = project_port_planner.as_ref() {
            planner
                .managed_port_args(&dev_command, requested_port)
                .map_err(LpmError::Script)?
        } else {
            single_service_managed_port_args(project_dir, &dev_command, requested_port)?
        };
        script_args.extend(managed);
    }
    // Every early return above happens before the hosts file changes, so a
    // rejected port can't leave the session's entries behind.
    let hosts_file_lease = prepare_local_hosts_file(
        project_dir,
        &local_domain_hostnames,
        yes || hosts_consent_confirmed,
        deps_flags.json_output,
    )?;

    let endpoint_required = https
        || network
        || tunnel
        || lpm_config
            .as_ref()
            .and_then(|config| config.proxy.as_ref())
            .is_some_and(|proxy| proxy.host.is_some());
    let (endpoint_tx, endpoint_rx) = tokio::sync::oneshot::channel();
    let script_project_dir = project_dir.to_path_buf();
    let script_env_mode = env_mode.map(str::to_string);
    let script_runtime_hint = runtime_hint.clone();
    let script_config = lpm_config.clone();
    let startup_started = std::time::Instant::now();
    let script_stop_requested = Arc::new(AtomicBool::new(false));
    let script_stop_for_runner = Arc::clone(&script_stop_requested);
    let script_tunnel_shutdown_slot = Arc::clone(&single_tunnel_shutdown_slot);
    let script_environment_loaded = launch_recorder.environment_callback();
    let session_record = session_record::SingleServiceRecord::new(Arc::clone(&launch_recorder));
    session_record::keep_record(
        &session_record,
        session_record::SingleServiceRecord::refresh,
    );
    let script_handle = lpm_common::own_thread::run_on_own_thread(
        "lpm-dev-script",
        Some(lpm_common::own_thread::RUNTIME_THREAD_STACK_BYTES),
        move || {
            lpm_runner::script::run_dev_script_with_envs_and_config(
                &script_project_dir,
                &script_args,
                script_env_mode.as_deref(),
                &script_env,
                &script_runtime_hint,
                script_config.as_deref(),
                lpm_runner::script::DevScriptEndpointOptions {
                    requested_port: child_requested_port,
                    default_port: Some(child_port_hint),
                    default_envs: script_default_env,
                    discovery: lpm_runner::shell::EndpointDiscovery::required(endpoint_required),
                    stop_requested: script_stop_for_runner,
                    on_endpoint: Box::new(move |result| {
                        let _ = endpoint_tx.send(result);
                    }),
                    on_shutdown_started: Some(Box::new(move || {
                        let boundary = script_tunnel_shutdown_slot
                            .lock()
                            .map_err(|_| {
                                LpmError::Tunnel(
                                    "single-service tunnel shutdown state is poisoned".into(),
                                )
                            })?
                            .clone();
                        boundary.map_or(Ok(()), |boundary| boundary.request_and_wait())
                    })),
                    on_environment_loaded: Some(script_environment_loaded),
                },
            )
        },
    );
    tokio::pin!(script_handle);

    let endpoint_result = tokio::select! {
        endpoint = endpoint_rx => endpoint.ok(),
        script_result = &mut script_handle => {
            let script_result = script_result
                .map_err(|error| LpmError::Internal(format!("dev script task: {error}")))?;
            if script_result.is_ok() {
                print_startup_banner(&startup, project_dir);
            }
            let result = release_proxy_lease_after(script_result, &proxy_lease).await;
            return release_hosts_file_after(result, hosts_file_lease);
        }
    };

    let ready_at = std::time::SystemTime::now();
    let endpoint = match endpoint_result {
        Some(Ok(Some(endpoint))) => Some(endpoint),
        Some(Ok(None)) | None => None,
        Some(Err(error)) => {
            let _ = script_handle.await;
            drop(port_leases);
            let result =
                release_proxy_lease_after(Err(LpmError::Script(error)), &proxy_lease).await;
            return release_hosts_file_after(result, hosts_file_lease);
        }
    };

    let setup_result = async {
        let mut frontends = None;
        if let Some(endpoint) = endpoint {
            let endpoint_owner_pid = endpoint.owner_pid;
            let endpoint_owner_identity = endpoint.owner_identity;
            let child_target = endpoint.target;
            // Release the child's startup lease once it has bound its endpoint
            // (so frameworks that choose their own port do not hold the default
            // port). Under --https, keep the public port lease until the HTTPS
            // frontend listener has bound below. When discovery timed out with
            // `Ok(None)`, keep leases alive until the child exits.
            port_leases.release_after_child_bound(https);
            let active_frontends = start_single_service_frontends(
                project_dir,
                child_target.clone(),
                endpoint_owner_pid,
                https,
                network,
                requested_port,
                &frontend_allowed_hosts,
                tls_material.as_ref(),
            )
            .await?;
            port_leases.release_after_frontends_bound();
            let target = active_frontends.local_target.clone();
            if tunnel {
                let tunnel_token = token
                    .ok_or_else(|| {
                        LpmError::Tunnel(
                            "authentication required for tunnel. Run `lpm login` first.".into(),
                        )
                    })?
                    .to_string();
                let tunnel_project_dir = project_dir.to_path_buf();
                let tunnel_domain = tunnel_domain.map(str::to_string);
                let tunnel_relay_url =
                    tunnel_relay_url.map_or_else(lpm_tunnel::resolve_relay_url, str::to_owned);
                let tunnel_token_provider =
                    crate::tunnel_session_auth::refresh_backed_provider(client, &tunnel_relay_url)?;
                let tunnel_target = child_target.clone();
                let (shutdown_boundary, shutdown_rx, tunnel_completion) =
                    TunnelShutdownBoundary::new();
                *single_tunnel_shutdown_slot.lock().map_err(|_| {
                    LpmError::Tunnel("single-service tunnel shutdown state is poisoned".into())
                })? = Some(shutdown_boundary.clone());
                tunnel_shutdown_boundary = Some(shutdown_boundary);
                startup.tunnel_source = tunnel_source.map(str::to_string);
                if let Some(domain) = tunnel_domain.as_deref()
                    && !quiet
                {
                    dev_ui::trusted_detail("Tunnel domain", &install_ui::cyan(domain));
                }
                let tunnel_record = Arc::clone(&session_record);
                let ended_record = Arc::clone(&session_record);
                let on_connected: crate::commands::tunnel::TunnelConnectedHook =
                    Arc::new(move |session: &lpm_tunnel::TunnelSession| {
                        tunnel_record.tunnel_connected(session_record::tunnel_exposure(
                            session,
                            tunnel_auth,
                        ));
                    });
                tunnel_handle = Some(tokio::spawn(async move {
                    let _tunnel_completion = tunnel_completion;
                    let _unpublish =
                        session_record::UnpublishOnEnd::new(move || ended_record.tunnel_ended());
                    let result = crate::commands::tunnel::run_start(
                        Some(&tunnel_token),
                        tunnel_target,
                        tunnel_domain.as_deref(),
                        false,
                        &tunnel_project_dir,
                        tunnel_auth,
                        no_inspect,
                        inspect_port,
                        false,
                        None,
                        Some(&tunnel_relay_url),
                        tunnel_token_provider,
                        !quiet,
                        crate::commands::tunnel::TunnelView::Lines,
                        Some(shutdown_rx),
                        Some(on_connected),
                    )
                    .await;
                    if let Err(error) = &result {
                        show_tunnel_failure(error);
                    }
                    result
                }));
            }
            if let Some(network_port) = active_frontends.network_port {
                let current_network_info = lpm_network::get_network_info(network_port, https)?;
                startup.network_addr = display_network_access(
                    &current_network_info,
                    network_port,
                    https,
                    &target.base_path,
                    allow_ca_bootstrap,
                )
                .await?;
            }
            print_startup_banner(&startup, project_dir);
            let url = format!(
                "{}://{}:{}{}",
                target.scheme, local_display_host, target.port, target.base_path
            );
            dev_ui::trusted_detail("Local", &install_ui::url(&url));
            dev_ui::blank_line();
            dev_ui::done_ready("Local server", startup_started.elapsed());

            let mut proxy_hosts = Vec::new();
            if let Some(config) = lpm_config.as_ref()
                && let Some(plan) = lpm_runner::local_domains::plan_single_service_route(
                    config,
                    child_target.clone(),
                )
            {
                proxy_hosts = plan.routes.iter().map(|route| route.host.clone()).collect();
                register_proxy_route_plan(project_dir, plan.routes, Arc::clone(&proxy_lease))
                    .await?;
            }

            session_record.register(
                lpm_runner::dev_session::DevSessionEndpoint {
                    project_dir,
                    target: child_target,
                    owner_pid: endpoint_owner_pid,
                    owner_identity: endpoint_owner_identity,
                    service: None,
                    https_active: https,
                },
                session_record::PublishedEndpoint {
                    ready_at,
                    readiness: lpm_runner::dev_session::ReadinessEvidence::Listener,
                    preview: Some(session_record::preview_url(&target, &local_display_host)),
                    proxy_hosts,
                    network: session_record::network_exposure(active_frontends.lan_port(), https),
                    tunnel: None,
                    services: Vec::new(),
                    no_primary: false,
                },
            )?;
            if should_open_browser(true, no_open, is_ci()) {
                let _ = lpm_common::browser::open(&url);
            }
            frontends = Some(active_frontends);
        } else {
            print_startup_banner(&startup, project_dir);
        }
        Ok::<_, LpmError>(frontends)
    }
    .await;

    let frontends = match setup_result {
        Ok(runtime) => runtime,
        Err(error) => {
            session_record.release_suppressed();
            let (tunnel_shutdown_result, tunnel_task_left) =
                shutdown_spawned_tunnel(tunnel_handle.take(), tunnel_shutdown_boundary.as_ref())
                    .await;
            script_stop_requested.store(true, Ordering::Release);
            let _ = script_handle.await;
            let result = release_proxy_lease_after(Err(error), &proxy_lease).await;
            let result = release_hosts_file_after(result, hosts_file_lease);
            let result = combine_tunnel_cleanup_results(result, tunnel_shutdown_result);
            let result = combine_tunnel_cleanup_results(result, tunnel_task_left.wait().await);
            let inspector_result = match inspector_handle.take() {
                Some(handle) => handle.shutdown().await,
                None => Ok(()),
            };
            return combine_tunnel_cleanup_results(result, inspector_result);
        }
    };

    let (script_result, tunnel_shutdown_result, tunnel_task_left) =
        if let Some(mut active_tunnel_handle) = tunnel_handle.take() {
            tokio::select! {
                script_join = &mut script_handle => {
                    let script_result = script_join.map_err(|error| {
                        LpmError::Internal(format!("dev script task: {error}"))
                    })?;
                    let (tunnel_result, tunnel_task_left) = shutdown_spawned_tunnel(
                        Some(active_tunnel_handle),
                        tunnel_shutdown_boundary.as_ref(),
                    )
                    .await;
                    (script_result, tunnel_result, tunnel_task_left)
                }
                tunnel_join = &mut active_tunnel_handle => {
                    let tunnel_result = match tunnel_join {
                        Ok(result) => result,
                        Err(error) if error.is_cancelled() => Ok(()),
                        Err(error) => Err(LpmError::Tunnel(format!(
                            "tunnel task failed: {error}"
                        ))),
                    };
                    script_stop_requested.store(true, Ordering::Release);
                    let script_result = script_handle.await.map_err(|error| {
                        LpmError::Internal(format!("dev script task: {error}"))
                    })?;
                    (script_result, tunnel_result, TunnelTaskLeft(None))
                }
            }
        } else {
            let script_result = script_handle
                .await
                .map_err(|error| LpmError::Internal(format!("dev script task: {error}")))?;
            (script_result, Ok(()), TunnelTaskLeft(None))
        };
    drop(frontends);
    drop(port_leases);
    session_record.release_with_exit_code(dev_result_exit_code(&script_result));
    let result = release_proxy_lease_after(script_result, &proxy_lease).await;
    let result = release_hosts_file_after(result, hosts_file_lease);
    let result = combine_tunnel_cleanup_results(result, tunnel_shutdown_result);
    let result = combine_tunnel_cleanup_results(result, tunnel_task_left.wait().await);
    let inspector_result = match inspector_handle {
        Some(handle) => handle.shutdown().await,
        None => Ok(()),
    };
    combine_tunnel_cleanup_results(result, inspector_result)
}

fn preflight_service_directories(
    project_dir: &Path,
    services: &HashMap<String, lpm_runner::lpm_json::ServiceConfig>,
) -> Result<(), LpmError> {
    let mut names: Vec<&String> = services.keys().collect();
    names.sort_unstable();
    for name in names {
        let Some(cwd) = services[name].cwd.as_deref() else {
            continue;
        };
        let resolved =
            lpm_runner::orchestrator::safe_resolve_cwd(project_dir, cwd).map_err(|error| {
                LpmError::Task(format!("service '{name}': {}", error_detail(&error)))
            })?;
        if !resolved.is_dir() {
            return Err(LpmError::Task(format!(
                "service '{name}' cwd '{}' is not an existing directory",
                resolved.display()
            )));
        }
    }
    Ok(())
}

fn preflight_explicit_inspector_port(
    port: u16,
    dev_port: u16,
    config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
) -> Result<(), LpmError> {
    if port == dev_port {
        return Err(LpmError::Tunnel(format!(
            "inspector port {port} conflicts with the dev port. Pass `--inspect-port <N>` to choose another."
        )));
    }
    if let Some(config) = config {
        let mut service_names: Vec<_> = config.services.keys().collect();
        service_names.sort_unstable();
        for name in service_names {
            let service = &config.services[name];
            if service.port == Some(port) {
                return Err(LpmError::Tunnel(format!(
                    "inspector port {port} conflicts with configured service '{name}'. Pass `--inspect-port <N>` to choose another."
                )));
            }
            if service.ready_port == Some(port) {
                return Err(LpmError::Tunnel(format!(
                    "inspector port {port} conflicts with the readiness port for configured service '{name}'. Pass `--inspect-port <N>` to choose another."
                )));
            }
        }
        if let Some(proxy) = config.proxy.as_ref() {
            let proxy_port = proxy.port.unwrap_or(443);
            if port == proxy_port {
                return Err(LpmError::Tunnel(format!(
                    "inspector port {port} conflicts with the configured HTTPS proxy. Pass `--inspect-port <N>` to choose another."
                )));
            }
            if proxy.http_redirect.unwrap_or(true) && port == 80 {
                return Err(LpmError::Tunnel(
                    "inspector port 80 conflicts with the configured HTTP redirect listener. Pass `--inspect-port <N>` to choose another."
                        .to_string(),
                ));
            }
        }
    }
    match std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)) {
        Ok(listener) => {
            drop(listener);
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            Err(LpmError::Tunnel(format!(
                "inspector port {port} is already in use. Pass `--inspect-port <N>` to choose another, or omit the flag to auto-pick a free port."
            )))
        }
        Err(error) => Err(LpmError::Tunnel(format!(
            "failed to preflight inspector port {port}: {error}"
        ))),
    }
}

fn startup_proxy_lines_from_config(
    config: &lpm_runner::lpm_json::LpmJsonConfig,
) -> Vec<StartupProxyLine> {
    let mut lines = Vec::new();

    if config.services.is_empty() {
        if let Some(host) = config.proxy.as_ref().and_then(|proxy| proxy.host.as_ref()) {
            push_startup_proxy_line(&mut lines, host, None);
        }
        for line in &mut lines {
            line.port = config
                .proxy
                .as_ref()
                .and_then(|proxy| proxy.port)
                .unwrap_or(443);
        }
        return lines;
    }

    let mut service_names: Vec<&String> = config.services.keys().collect();
    service_names.sort();
    for service_name in service_names {
        let service = &config.services[service_name];
        if let Some(host) = service.host.as_ref() {
            push_startup_proxy_line(&mut lines, host, Some(service_name.clone()));
        }
    }

    if let Some(host) = config.proxy.as_ref().and_then(|proxy| proxy.host.as_ref()) {
        match primary_proxy_service_for_display(config) {
            Some(service_name) => {
                if config.services.contains_key(service_name) {
                    push_startup_proxy_line(&mut lines, host, Some(service_name.to_string()));
                }
            }
            None => lines.push(StartupProxyLine {
                port: 443,
                host: host.clone(),
                target: "primary service required".to_string(),
                service: None,
            }),
        }
    }

    for line in &mut lines {
        line.port = config
            .proxy
            .as_ref()
            .and_then(|proxy| proxy.port)
            .unwrap_or(443);
    }
    lines
}

fn ensure_dashboard_tty(stdin_is_tty: bool, stdout_is_tty: bool) -> Result<(), LpmError> {
    if stdin_is_tty && stdout_is_tty {
        Ok(())
    } else {
        Err(LpmError::Dev(
            lpm_dashboard::NON_TTY_DASHBOARD_ERROR.to_string(),
        ))
    }
}

fn map_dashboard_io_error(error: std::io::Error) -> LpmError {
    if error.kind() == std::io::ErrorKind::NotConnected
        && error.to_string() == lpm_dashboard::NON_TTY_DASHBOARD_ERROR
    {
        LpmError::Dev(lpm_dashboard::NON_TTY_DASHBOARD_ERROR.to_string())
    } else {
        LpmError::Io(error)
    }
}

fn run_dashboard_orchestrator(
    terminal_tx: Option<std::sync::mpsc::SyncSender<lpm_dashboard::DashboardEvent>>,
    run: impl FnOnce() -> Result<(), LpmError>,
) -> Result<(), LpmError> {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).unwrap_or_else(|_| {
        Err(LpmError::Internal(
            "service orchestrator panicked while the dashboard was active".to_string(),
        ))
    });
    if let Some(tx) = terminal_tx {
        let event = match &result {
            Ok(()) => lpm_dashboard::DashboardEvent::Shutdown,
            Err(error) => lpm_dashboard::DashboardEvent::FatalError(error.to_string()),
        };
        let _ = tx.send(event);
    }
    result
}

fn dashboard_orchestrator_command(
    command: lpm_dashboard::DashboardCommand,
) -> lpm_runner::orchestrator::OrchestratorCommand {
    match command {
        lpm_dashboard::DashboardCommand::RestartService(index) => {
            lpm_runner::orchestrator::OrchestratorCommand::RestartService(index)
        }
        lpm_dashboard::DashboardCommand::StopService(index) => {
            lpm_runner::orchestrator::OrchestratorCommand::StopService(index)
        }
        lpm_dashboard::DashboardCommand::StopAll => {
            lpm_runner::orchestrator::OrchestratorCommand::StopAll
        }
    }
}

fn dashboard_service_hosts(
    config: &lpm_runner::lpm_json::LpmJsonConfig,
    service_name: &str,
) -> Vec<String> {
    let mut hosts = Vec::new();
    if let Some(service) = config.services.get(service_name)
        && let Some(host) = service.host.as_ref()
    {
        push_unique_hostname(&mut hosts, host.clone());
    }
    if let Some(proxy_host) = config.proxy.as_ref().and_then(|proxy| proxy.host.as_ref())
        && primary_proxy_service_for_display(config) == Some(service_name)
    {
        push_unique_hostname(&mut hosts, proxy_host.clone());
    }
    hosts
}

fn dashboard_service_names(
    services: &HashMap<String, lpm_runner::lpm_json::ServiceConfig>,
) -> Result<Vec<String>, LpmError> {
    lpm_runner::service_graph::topological_sort(services)
        .map(|groups| groups.into_iter().flatten().collect())
        .map_err(LpmError::Task)
}

fn build_dashboard_services(
    config: &lpm_runner::lpm_json::LpmJsonConfig,
) -> Result<Vec<lpm_dashboard::ServiceState>, LpmError> {
    dashboard_service_names(&config.services).map(|service_names| {
        let per_service_log_bytes = (16 * 1024 * 1024) / service_names.len().max(1);
        service_names
            .into_iter()
            .map(|name| {
                let service = &config.services[&name];
                lpm_dashboard::ServiceState {
                    proxy_port: None,
                    hosts: dashboard_service_hosts(config, &name),
                    name,
                    port: service.port,
                    status: lpm_dashboard::ServiceStatus::Starting,
                    logs: lpm_dashboard::LogBuffer::with_limits(5000, per_service_log_bytes),
                }
            })
            .collect()
    })
}

fn primary_proxy_service_for_display(config: &lpm_runner::lpm_json::LpmJsonConfig) -> Option<&str> {
    let mut primary = config
        .services
        .iter()
        .filter(|(_, service)| service.primary)
        .map(|(name, _)| name.as_str());
    if let Some(name) = primary.next() {
        return primary.next().is_none().then_some(name);
    }

    if config.services.len() == 1 {
        return config.services.keys().next().map(String::as_str);
    }

    None
}

fn push_startup_proxy_line(lines: &mut Vec<StartupProxyLine>, host: &str, service: Option<String>) {
    if lines
        .iter()
        .any(|line| line.host.eq_ignore_ascii_case(host))
    {
        return;
    }
    lines.push(StartupProxyLine {
        port: 443,
        host: host.to_string(),
        target: "resolving endpoint".to_string(),
        service,
    });
}

async fn preflight_running_local_proxy_contract(
    config: &lpm_runner::lpm_json::LpmJsonConfig,
) -> Result<(), LpmError> {
    match lpm_proxy::status().await {
        Ok(status) if status.running => {
            validate_local_proxy_listener_contract(config, &status).map_err(|error| {
                LpmError::Proxy(format!(
                    "local proxy listener contract does not match lpm.json: {error}. Restart it with `{}` before using `host` in lpm.json.",
                    local_proxy_https_start_command()
                ))
            })?;
            status.https_port().ok_or_else(|| {
                LpmError::Proxy("local proxy did not report a valid HTTPS endpoint".into())
            })?;
            Ok(())
        }
        Ok(_) => Ok(()),
        Err(err) => Err(LpmError::Proxy(format!(
            "local proxy status check failed: {err}"
        ))),
    }
}

async fn ensure_local_proxy_running(
    project_dir: &Path,
    config: &lpm_runner::lpm_json::LpmJsonConfig,
    json_output: bool,
) -> Result<u16, LpmError> {
    let status = match lpm_proxy::status().await {
        Ok(status) if status.running => status,
        Ok(_) => {
            let start =
                crate::commands::proxy::ensure_detached_started_for_config(project_dir, config)
                    .await
                    .map_err(|err| {
                        let msg = err.to_string();
                        if msg.contains("lpm proxy install") || msg.contains("proxy.port") {
                            LpmError::Proxy(format!("local proxy auto-start failed: {msg}"))
                        } else {
                            LpmError::Proxy(format!(
                                "local proxy auto-start failed: {msg}. Start it with `{}` before using `host` in lpm.json.",
                                local_proxy_https_start_command()
                            ))
                        }
                    })?;
            if start.started && !json_output {
                dev_ui::done("local proxy control daemon started in the background");
            }
            start.status
        }
        Err(err) => {
            return Err(LpmError::Proxy(format!(
                "local proxy status check failed: {err}"
            )));
        }
    };

    validate_local_proxy_listener_contract(config, &status).map_err(|error| {
        LpmError::Proxy(format!(
            "local proxy listener contract does not match lpm.json: {error}. Restart it with `{}` before using `host` in lpm.json.",
            local_proxy_https_start_command()
        ))
    })?;
    status
        .https_port()
        .ok_or_else(|| LpmError::Proxy("local proxy did not report a valid HTTPS endpoint".into()))
}

fn validate_local_proxy_listener_contract(
    config: &lpm_runner::lpm_json::LpmJsonConfig,
    status: &lpm_proxy::ProxyStatus,
) -> Result<(), String> {
    if !status.running {
        return Err("local proxy is not running".to_string());
    }
    let tls_addr = status
        .tls_addr
        .as_deref()
        .ok_or_else(|| "local proxy is running without an HTTPS listener".to_string())?;
    let socket_addr = tls_addr.strip_prefix("https://").unwrap_or(tls_addr);
    let actual_tls_port = socket_addr
        .parse::<std::net::SocketAddr>()
        .map_err(|_| format!("local proxy reported an invalid HTTPS listener `{tls_addr}`"))?
        .port();
    if status.https_port().is_none_or(|port| port == 0) {
        return Err("local proxy reported an invalid public HTTPS listener".into());
    }
    let proxy = config.proxy.as_ref();
    if let Some(expected_tls_port) = proxy.and_then(|proxy| proxy.port)
        && expected_tls_port != 0
        && expected_tls_port != 443
        && status.public_tls_addr.is_none()
        && actual_tls_port != expected_tls_port
    {
        return Err(format!(
            "expected HTTPS port {expected_tls_port}, but the running proxy listens on {actual_tls_port}"
        ));
    }

    if let Some(redirect_expected) = proxy.and_then(|proxy| proxy.http_redirect) {
        let redirect_active = status.http_redirect_addr.is_some();
        if redirect_expected != redirect_active {
            let expected = if redirect_expected {
                "enabled"
            } else {
                "disabled"
            };
            let actual = if redirect_active {
                "enabled"
            } else {
                "disabled"
            };
            return Err(format!(
                "expected the HTTP redirect listener to be {expected}, but it is {actual}"
            ));
        }
    }

    Ok(())
}

fn preflight_hosts_file_consent(
    project_dir: &Path,
    hostnames: &[String],
    yes: bool,
    non_interactive: bool,
) -> Result<bool, LpmError> {
    let Some(plan) = lpm_runner::local_domains::plan_hosts_file_update(project_dir, hostnames)
        .map_err(|err| LpmError::Hosts(format!("local hosts file planning failed: {err}")))?
    else {
        return Ok(false);
    };
    confirm_hosts_file_update(&plan, yes, non_interactive)?;
    Ok(true)
}

fn prepare_local_hosts_file(
    project_dir: &Path,
    hostnames: &[String],
    yes: bool,
    non_interactive: bool,
) -> Result<Option<lpm_runner::local_domains::ManagedHostsFile>, LpmError> {
    let Some(plan) = lpm_runner::local_domains::plan_hosts_file_update(project_dir, hostnames)
        .map_err(|err| LpmError::Hosts(format!("local hosts file planning failed: {err}")))?
    else {
        return Ok(None);
    };

    confirm_hosts_file_update(&plan, yes, non_interactive)?;
    let lease = crate::commands::hosts::apply_hosts_file_plan_with_permission(&plan).map_err(|error| {
        error.into_error(|reason| LpmError::Hosts(format!(
            "local hosts file update failed for {}: {reason}. Run `lpm dev` with permission to edit the hosts file (sudo on Unix, Administrator on Windows), or use `.localhost` hosts that do not need a hosts-file entry.",
            plan.path.display()
        )))
    })?;
    if lease.changed() && !non_interactive {
        dev_ui::done("hosts file updated for local domains");
    }
    Ok(Some(lease))
}

fn confirm_hosts_file_update(
    plan: &lpm_runner::local_domains::HostsFilePlan,
    yes: bool,
    non_interactive: bool,
) -> Result<(), LpmError> {
    if yes {
        return Ok(());
    }
    if non_interactive || !std::io::stdin().is_terminal() {
        return Err(LpmError::ConfirmationRequired {
            command: "lpm dev",
            change: format!("add {} to the hosts file", plan.hosts.join(", ")),
            help: "Use `.localhost` hosts, which need no hosts file entry, or run it again with `--yes`. It asks only in an interactive terminal.",
            agent_command: None,
        });
    }

    eprintln!();
    eprintln!(
        "  {}",
        "LPM needs to update your hosts file for local domains.".bold()
    );
    eprintln!();
    print_cert_prompt_field("Hosts file:", &plan.path.display().to_string());
    print_cert_prompt_field("Backup:", &plan.backup_path.display().to_string());
    print_cert_prompt_field("Hosts:", &plan.hosts.join(", "));
    eprintln!();
    let answer = cliclack::confirm("Update hosts file now?")
        .initial_value(false)
        .interact()
        .map_err(crate::prompt::prompt_err)?;
    if !answer {
        return Err(LpmError::ConfirmationDeclined(
            "hosts file update declined; aborting `lpm dev`. Use `.localhost` hosts, or pass `--yes` when you're ready.".into(),
        ));
    }
    Ok(())
}

async fn register_proxy_route_plan(
    project_dir: &Path,
    routes: Vec<lpm_runner::local_domains::LocalDomainRoute>,
    proxy_lease: ProxyLeaseSlot,
) -> Result<(), LpmError> {
    if routes.is_empty() {
        return Ok(());
    }

    let prepared =
        prepare_initial_proxy_route_plan(project_dir, routes.clone(), proxy_lease).await?;
    prepared.finalize().await?;
    print_registered_proxy_routes(&routes);
    Ok(())
}

async fn prepare_initial_proxy_route_plan(
    project_dir: &Path,
    routes: Vec<lpm_runner::local_domains::LocalDomainRoute>,
    proxy_lease: ProxyLeaseSlot,
) -> Result<PreparedProxyRoutePlan, LpmError> {
    if routes.is_empty() {
        return Err(LpmError::Internal(
            "cannot initialize a local proxy route lease with no routes".into(),
        ));
    }

    let (proxy_routes, bridges) = prepare_proxy_routes(project_dir, &routes).await?;
    let lease = register_staged_proxy_routes().await?;
    store_proxy_lease(
        Arc::clone(&proxy_lease),
        LocalProxyRuntime {
            lease,
            bridges: Vec::new(),
            routes: Vec::new(),
        },
    )
    .await?;
    match stage_proxy_route_plan(proxy_routes, bridges, Arc::clone(&proxy_lease)).await {
        Ok(plan) => Ok(plan),
        Err(error) => {
            let cleanup = release_proxy_lease(&proxy_lease).await;
            match cleanup {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(with_cleanup_note(
                    error,
                    format!(
                        "releasing the uninitialized local proxy lease also failed: {cleanup_error}"
                    ),
                )),
            }
        }
    }
}

async fn prepare_proxy_route_plan(
    project_dir: &Path,
    routes: Vec<lpm_runner::local_domains::LocalDomainRoute>,
    proxy_lease: ProxyLeaseSlot,
) -> Result<PreparedProxyRoutePlan, LpmError> {
    if routes.is_empty() {
        return Err(LpmError::Internal(
            "cannot replace a local proxy route lease with no routes".into(),
        ));
    }

    let (proxy_routes, bridges) = prepare_proxy_routes(project_dir, &routes).await?;
    stage_proxy_route_plan(proxy_routes, bridges, proxy_lease).await
}

async fn stage_proxy_route_plan(
    proxy_routes: Vec<lpm_proxy::Route>,
    bridges: Vec<lpm_proxy::HttpProxyHandle>,
    proxy_lease: ProxyLeaseSlot,
) -> Result<PreparedProxyRoutePlan, LpmError> {
    let command_tx = proxy_lease
        .lock()
        .await
        .as_ref()
        .map(|publisher| publisher.command_tx.clone())
        .ok_or_else(|| LpmError::Internal("local proxy route lease is not initialized".into()))?;
    let (reply, response) = tokio::sync::oneshot::channel();
    command_tx
        .send(ProxyPublisherCommand::Prepare {
            routes: proxy_routes,
            bridges,
            reply,
        })
        .map_err(|_| LpmError::Internal("local proxy route publisher stopped".into()))?;
    let publication_id = response.await.map_err(|_| {
        LpmError::Internal("local proxy route publisher stopped during replacement".into())
    })??;
    Ok(PreparedProxyRoutePlan {
        command_tx,
        publication_id,
        finalized: false,
    })
}

async fn prepare_proxy_routes(
    project_dir: &Path,
    routes: &[lpm_runner::local_domains::LocalDomainRoute],
) -> Result<(Vec<lpm_proxy::Route>, Vec<lpm_proxy::HttpProxyHandle>), LpmError> {
    let mut proxy_routes = Vec::with_capacity(routes.len());
    let mut bridges = Vec::with_capacity(routes.len());
    for route in routes {
        if route.upstream.scheme != LocalScheme::Http {
            return Err(LpmError::Dev(format!(
                "local-domain proxy host `{}` requires a plain HTTP child, but service {} reported {}; disable framework HTTPS and let the LPM proxy terminate TLS",
                route.host,
                route.service.as_deref().unwrap_or("dev"),
                route.upstream.url(),
            )));
        }
        let upstream_port = if proxy_can_reach_target_directly(&route.upstream) {
            route.upstream.port
        } else {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .map_err(|error| {
                    LpmError::Dev(format!(
                        "bind local proxy bridge for `{}`: {error}",
                        route.host
                    ))
                })?;
            let bridge = lpm_proxy::start_http_bridge_on_listener_for_host(
                listener,
                route.upstream.clone(),
                &route.host,
            )
            .map_err(|error| {
                LpmError::Dev(format!(
                    "start local proxy bridge for `{}`: {error}",
                    route.host
                ))
            })?;
            let port = bridge.port();
            bridges.push(bridge);
            port
        };
        proxy_routes.push(lpm_proxy::Route {
            host: route.host.clone(),
            upstream_port,
            project_dir: project_dir.to_path_buf(),
            service: route.service.clone(),
        });
    }
    Ok((proxy_routes, bridges))
}

fn proxy_can_reach_target_directly(target: &LocalTarget) -> bool {
    target.scheme == LocalScheme::Http
        && target.address == IpAddr::V4(Ipv4Addr::LOCALHOST)
        && target.base_path == "/"
}

async fn store_proxy_lease(
    proxy_lease: ProxyLeaseSlot,
    runtime: LocalProxyRuntime,
) -> Result<(), LpmError> {
    let mut guard = proxy_lease.lock().await;
    if guard.is_some() {
        return Err(LpmError::Internal(
            "local proxy route lease is already initialized".into(),
        ));
    }
    *guard = Some(ProxyRoutePublisher::start(runtime));
    Ok(())
}

async fn register_staged_proxy_routes() -> Result<lpm_proxy::RouteLease, LpmError> {
    lpm_proxy::register_staged()
        .await
        .map_err(map_proxy_register_error)
}

fn map_proxy_register_error(err: lpm_proxy::ProxyError) -> LpmError {
    match err {
        lpm_proxy::ProxyError::IpcUnavailable(_) | lpm_proxy::ProxyError::IpcUnsupported => {
            LpmError::Proxy(format!(
                "local proxy is not running. Start it with `{}` before using `host` in lpm.json.",
                local_proxy_https_start_command()
            ))
        }
        other => LpmError::Proxy(format!("local proxy route registration failed: {other}")),
    }
}

fn local_proxy_https_start_command() -> String {
    install_ui::yellow("lpm proxy start --tls-port 9443").to_string()
}

async fn release_proxy_lease_after(
    result: Result<(), LpmError>,
    proxy_lease: &ProxyLeaseSlot,
) -> Result<(), LpmError> {
    let release_result = release_proxy_lease(proxy_lease).await;
    match (result, release_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(release_err)) => Err(release_err),
        (Err(primary), Ok(())) => Err(primary),
        (Err(primary), Err(release_err)) => Err(with_cleanup_note(
            primary,
            format!("local proxy route cleanup also failed: {release_err}"),
        )),
    }
}

async fn shutdown_spawned_tunnel(
    tunnel_handle: Option<tokio::task::JoinHandle<Result<(), LpmError>>>,
    shutdown_boundary: Option<&TunnelShutdownBoundary>,
) -> (Result<(), LpmError>, TunnelTaskLeft) {
    stop_multi_service_tunnel(tunnel_handle, shutdown_boundary).await
}

async fn wait_for_tunnel_readiness<T>(
    receiver: tokio::sync::oneshot::Receiver<Result<T, String>>,
    timeout: std::time::Duration,
) -> Result<T, LpmError> {
    match tokio::time::timeout(timeout, receiver).await {
        Ok(Ok(Ok(publication))) => Ok(publication),
        Ok(Ok(Err(error))) => Err(LpmError::Tunnel(format!(
            "tunnel failed before runtime publication: {error}"
        ))),
        Ok(Err(_)) => Err(LpmError::Tunnel(
            "tunnel stopped before confirming readiness".to_string(),
        )),
        Err(_) => Err(LpmError::Tunnel(
            "timed out waiting for the tunnel to become ready".to_string(),
        )),
    }
}

const TUNNEL_STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// What stopping a tunnel left to wait for: nothing, or, where the console
/// window started closing, its task, which lpm waits for only after releasing
/// its proxy routes and hosts-file entries.
#[must_use]
struct TunnelTaskLeft(Option<tokio::task::JoinHandle<Result<(), LpmError>>>);

impl TunnelTaskLeft {
    /// Waits, up to five seconds, for what the tunnel task has left to do,
    /// such as storing the last requests it captured.
    async fn wait(self) -> Result<(), LpmError> {
        match self.0 {
            Some(handle) => wait_for_tunnel_task(handle).await,
            None => Ok(()),
        }
    }
}

async fn stop_multi_service_tunnel(
    tunnel_handle: Option<tokio::task::JoinHandle<Result<(), LpmError>>>,
    shutdown_boundary: Option<&TunnelShutdownBoundary>,
) -> (Result<(), LpmError>, TunnelTaskLeft) {
    stop_tunnel_while(
        tunnel_handle,
        shutdown_boundary,
        lpm_runner::execution::console_closing,
    )
    .await
}

/// Asks the tunnel to stop and waits for its task, up to five seconds. Once
/// the console window is `closing`, before the wait or during it, it leaves
/// the task to wait for later: Windows ends lpm within about five seconds of
/// the close, which releasing the proxy routes and hosts-file entries needs
/// first.
async fn stop_tunnel_while(
    tunnel_handle: Option<tokio::task::JoinHandle<Result<(), LpmError>>>,
    shutdown_boundary: Option<&TunnelShutdownBoundary>,
    closing: impl Fn() -> bool,
) -> (Result<(), LpmError>, TunnelTaskLeft) {
    let request_result = match shutdown_boundary {
        Some(boundary) => boundary.request(),
        None => Ok(()),
    };
    let Some(mut handle) = tunnel_handle else {
        return (request_result, TunnelTaskLeft(None));
    };
    let deadline = tokio::time::Instant::now() + TUNNEL_STOP_TIMEOUT;
    loop {
        if closing() {
            return (request_result, TunnelTaskLeft(Some(handle)));
        }
        let slice_end =
            deadline.min(tokio::time::Instant::now() + std::time::Duration::from_millis(50));
        let task_result = match tokio::time::timeout_at(slice_end, &mut handle).await {
            Ok(joined) => tunnel_task_outcome(joined),
            Err(_) if tokio::time::Instant::now() >= deadline => abort_tunnel_task(handle).await,
            Err(_) => continue,
        };
        return (
            combine_tunnel_cleanup_results(request_result, task_result),
            TunnelTaskLeft(None),
        );
    }
}

async fn wait_for_tunnel_task(
    mut handle: tokio::task::JoinHandle<Result<(), LpmError>>,
) -> Result<(), LpmError> {
    match tokio::time::timeout(TUNNEL_STOP_TIMEOUT, &mut handle).await {
        Ok(joined) => tunnel_task_outcome(joined),
        Err(_) => abort_tunnel_task(handle).await,
    }
}

fn tunnel_task_outcome(
    joined: Result<Result<(), LpmError>, tokio::task::JoinError>,
) -> Result<(), LpmError> {
    match joined {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error),
        Err(error) if error.is_cancelled() => Ok(()),
        Err(error) => Err(LpmError::Tunnel(format!(
            "tunnel task failed during shutdown: {error}"
        ))),
    }
}

/// Aborts a tunnel task that didn't stop in time.
async fn abort_tunnel_task(
    handle: tokio::task::JoinHandle<Result<(), LpmError>>,
) -> Result<(), LpmError> {
    handle.abort();
    let join_result = handle.await;
    let timeout_error = LpmError::Tunnel("tunnel did not stop within 5 seconds".to_string());
    match join_result {
        Ok(Ok(())) => Err(timeout_error),
        Ok(Err(error)) => Err(LpmError::Tunnel(format!(
            "{timeout_error}; tunnel task also failed: {error}"
        ))),
        Err(error) if error.is_cancelled() => Err(timeout_error),
        Err(error) => Err(LpmError::Tunnel(format!(
            "{timeout_error}; aborting the tunnel task also failed: {error}"
        ))),
    }
}

async fn cleanup_failed_multi_service_preparation(
    error: LpmError,
    tunnel_handle: Option<tokio::task::JoinHandle<Result<(), LpmError>>>,
    shutdown_boundary: Option<&TunnelShutdownBoundary>,
    capture_consumer_handle: Option<tokio::task::JoinHandle<()>>,
    inspector_state: Option<lpm_inspect::state::InspectorState>,
    inspector_handle: Option<lpm_inspect::InspectorHandle>,
) -> Result<(), LpmError> {
    let (tunnel_result, tunnel_task_left) =
        stop_multi_service_tunnel(tunnel_handle, shutdown_boundary).await;
    let tunnel_result =
        combine_tunnel_cleanup_results(tunnel_result, tunnel_task_left.wait().await);
    let result = combine_tunnel_cleanup_results(Err(error), tunnel_result);
    finalize_multi_service_tunnel_after(
        result,
        capture_consumer_handle,
        inspector_state,
        inspector_handle,
    )
    .await
}

async fn finalize_multi_service_tunnel_after(
    result: Result<(), LpmError>,
    capture_consumer_handle: Option<tokio::task::JoinHandle<()>>,
    inspector_state: Option<lpm_inspect::state::InspectorState>,
    inspector_handle: Option<lpm_inspect::InspectorHandle>,
) -> Result<(), LpmError> {
    let capture_result = match capture_consumer_handle {
        Some(handle) => handle
            .await
            .map_err(|error| LpmError::Tunnel(format!("capture task failed: {error}"))),
        None => Ok(()),
    };
    let persistence_result = if let Some(state) = inspector_state {
        let (end_result, flush_result) =
            crate::commands::tunnel::finish_capture_session(&state).await;
        combine_tunnel_cleanup_results(end_result, flush_result)
    } else {
        Ok(())
    };
    let inspector_result = match inspector_handle {
        Some(handle) => handle.shutdown().await,
        None => Ok(()),
    };

    let cleanup_result = combine_tunnel_cleanup_results(capture_result, persistence_result);
    let cleanup_result = combine_tunnel_cleanup_results(cleanup_result, inspector_result);
    compose_tunnel_runtime_and_cleanup(result, cleanup_result)
}

fn combine_tunnel_cleanup_results(
    first: Result<(), LpmError>,
    second: Result<(), LpmError>,
) -> Result<(), LpmError> {
    match (first, second) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(first), Err(second)) => Err(with_cleanup_note(first, error_detail(&second))),
    }
}

fn compose_tunnel_runtime_and_cleanup(
    result: Result<(), LpmError>,
    cleanup_result: Result<(), LpmError>,
) -> Result<(), LpmError> {
    match (result, cleanup_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(cleanup_error)) => Err(cleanup_error),
        (Err(primary), Ok(())) => Err(primary),
        (Err(primary), Err(cleanup_error)) => Err(with_cleanup_note(
            primary,
            format!(
                "tunnel capture cleanup also failed: {}",
                error_detail(&cleanup_error)
            ),
        )),
    }
}

fn dev_result_exit_code(result: &Result<(), LpmError>) -> Option<i32> {
    match result {
        Ok(()) => Some(0),
        Err(LpmError::ExitCode(code))
        | Err(LpmError::ScriptWithOutput { code, .. })
        | Err(LpmError::ScriptPhase { code, .. }) => Some(*code),
        Err(LpmError::Script(_)) => Some(1),
        Err(_) => None,
    }
}

fn release_multi_service_runtime(
    result: Result<(), LpmError>,
    frontend_slot: &Arc<Mutex<Option<DevFrontends>>>,
    dev_session_slot: &Arc<Mutex<Option<lpm_runner::dev_session::DevSessionLease>>>,
) -> Result<(), LpmError> {
    let exit_code = dev_result_exit_code(&result);
    let release_result = (|| {
        let frontends = frontend_slot
            .lock()
            .map_err(|_| LpmError::Internal("dev frontend state is poisoned".to_string()))?
            .take();
        let mut session = dev_session_slot
            .lock()
            .map_err(|_| LpmError::Internal("dev session state is poisoned".to_string()))?
            .take();
        if let Some(session) = session.as_mut() {
            session.set_exit_code(exit_code);
        }
        drop(frontends);
        drop(session);
        Ok(())
    })();
    match (result, release_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(release_err)) => Err(release_err),
        (Err(primary), Ok(())) => Err(primary),
        (Err(primary), Err(release_err)) => Err(with_cleanup_note(
            primary,
            format!("dev runtime cleanup also failed: {release_err}"),
        )),
    }
}

fn release_hosts_file_after(
    result: Result<(), LpmError>,
    hosts_file: Option<lpm_runner::local_domains::ManagedHostsFile>,
) -> Result<(), LpmError> {
    let release_result = match hosts_file {
        Some(hosts_file) => crate::commands::hosts::release_hosts_file_with_permission(hosts_file),
        None => Ok(()),
    };
    finish_hosts_file_release(result, release_result)
}

/// `result`, the session's, after the hosts file was released, or failed to
/// be: a release failure ends a session that succeeded, and joins one that
/// failed as a note under its code.
fn finish_hosts_file_release(
    result: Result<(), LpmError>,
    release_result: Result<(), crate::elevation::ElevationError>,
) -> Result<(), LpmError> {
    use crate::elevation::ElevationError;
    match (result, release_result) {
        (result, Ok(())) => result,
        (Ok(()), Err(ElevationError::Declined(message))) => Err(LpmError::ConfirmationDeclined(
            format!("{message}; {HOSTS_ENTRIES_LEFT}"),
        )),
        (Ok(()), Err(ElevationError::Failed(reason))) => Err(LpmError::Hosts(format!(
            "local hosts file cleanup failed: {reason}"
        ))),
        (Err(primary), Err(ElevationError::Declined(message))) => Err(with_cleanup_note(
            primary,
            format!("local hosts file cleanup failed: {message}; {HOSTS_ENTRIES_LEFT}"),
        )),
        (Err(primary), Err(ElevationError::Failed(reason))) => Err(with_cleanup_note(
            primary,
            format!("local hosts file cleanup failed: {reason}"),
        )),
    }
}

/// What a declined hosts-file release leaves, and how to remove it.
const HOSTS_ENTRIES_LEFT: &str =
    "LPM's entries remain in the hosts file; run `lpm hosts clean` to remove them";

async fn release_proxy_lease(proxy_lease: &ProxyLeaseSlot) -> Result<(), LpmError> {
    let publisher = {
        let mut guard = proxy_lease.lock().await;
        guard.take()
    };
    if let Some(publisher) = publisher {
        publisher.release().await?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
async fn proxy_route_snapshot(proxy_lease: &ProxyLeaseSlot) -> Vec<lpm_proxy::Route> {
    let command_tx = proxy_lease
        .lock()
        .await
        .as_ref()
        .unwrap()
        .command_tx
        .clone();
    let (reply, response) = tokio::sync::oneshot::channel();
    command_tx
        .send(ProxyPublisherCommand::Snapshot { reply })
        .unwrap();
    response.await.unwrap()
}

fn print_registered_proxy_routes(routes: &[lpm_runner::local_domains::LocalDomainRoute]) {
    for route in routes {
        let upstream = if proxy_can_reach_target_directly(&route.upstream) {
            format!("localhost:{}", route.upstream.port)
        } else {
            route.upstream.url()
        };
        let target = format!("{} -> {upstream}", route.host);
        if let Some(ref service) = route.service {
            dev_ui::trusted_detail_with_hint("Proxy", &install_ui::yellow(&target), service);
        } else {
            dev_ui::trusted_detail("Proxy", &install_ui::yellow(&target));
        }
    }
    dev_ui::blank_line();
}

fn extend_unique_hostnames(hostnames: &mut Vec<String>, extra: impl IntoIterator<Item = String>) {
    for hostname in extra {
        push_unique_hostname(hostnames, hostname);
    }
}

fn push_unique_hostname(hostnames: &mut Vec<String>, hostname: String) {
    if !hostnames
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(&hostname))
    {
        hostnames.push(hostname);
    }
}

// ── Startup info ────────────────────────────────────────────────────

struct StartupInfo {
    /// "up to date (2ms)" or "installed 847 packages in 3.2s" or "skipped (--no-install)"
    deps_status: String,
    /// "loaded" or "created from .env.example" or None (no .env.example)
    env_status: Option<String>,
    /// Whether HTTPS certificate was set up
    https_active: bool,
    /// Tunnel URL once connected (may not be known yet at banner time)
    tunnel_url: Option<String>,
    /// Where the tunnel config came from: "lpm.json", "--domain", "--tunnel"
    tunnel_source: Option<String>,
    /// Network address (e.g. "192.168.1.42:3000")
    network_addr: Option<String>,
    /// Node.js version string (e.g. "v20.11.0"), pre-fetched in parallel
    node_version: Option<String>,
    /// Source of the executable reported by `node_version`.
    node_source: Option<String>,
    /// Live browser-inspector URL (e.g. `http://127.0.0.1:53412`) when
    /// `--tunnel` started one. Printed in the banner so the user can
    /// copy-paste it; the dashboard's `o` key opens the same URL.
    inspector_url: Option<String>,
    proxy_lines: Vec<StartupProxyLine>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StartupProxyLine {
    port: u16,
    host: String,
    target: String,
    service: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct StartupBannerLine {
    label: &'static str,
    value: String,
    hint: Option<String>,
}

fn node_source_for_resolution(
    project_dir: &Path,
    runtime_hint: &lpm_runner::bin_path::ManagedRuntimeHint,
    resolution: &lpm_runtime::effective::PathNodeResolution,
    selected_source: Option<&str>,
) -> String {
    let Some(executable) = resolution.executable() else {
        return "system PATH".to_string();
    };
    if runtime_hint
        .bin_dir(lpm_runtime::detect::RuntimeKind::Node)
        .is_some_and(|bin_dir| executable.starts_with(bin_dir))
    {
        return selected_source.unwrap_or("managed runtime").to_string();
    }
    if lpm_runner::bin_path::find_bin_dirs(project_dir)
        .iter()
        .any(|bin_dir| executable.starts_with(bin_dir))
    {
        return "project PATH".to_string();
    }
    "system PATH".to_string()
}

fn normalize_env_banner_status(status: &str) -> (String, Option<String>) {
    match status {
        ".env loaded" => ("loaded".to_string(), Some("(.env)".to_string())),
        "created from .env.example" => ("created".to_string(), Some("(.env.example)".to_string())),
        _ => (status.to_string(), None),
    }
}

fn split_trailing_parenthetical(status: &str) -> (String, Option<String>) {
    let Some(open_index) = status.rfind(" (") else {
        return (status.to_string(), None);
    };
    if !status.ends_with(')') {
        return (status.to_string(), None);
    }
    (
        status[..open_index].to_string(),
        Some(status[open_index + 1..].to_string()),
    )
}

fn startup_banner_lines(info: &StartupInfo, _project_dir: &Path) -> Vec<StartupBannerLine> {
    let mut lines = Vec::new();

    if let Some(ref version) = info.node_version {
        lines.push(StartupBannerLine {
            label: "Node",
            value: version.clone(),
            hint: info
                .node_source
                .as_ref()
                .map(|source| format!("({source})")),
        });
    }

    if !info.deps_status.is_empty() {
        let (value, hint) = split_trailing_parenthetical(&info.deps_status);
        lines.push(StartupBannerLine {
            label: "Deps",
            value,
            hint,
        });
    }

    if let Some(ref status) = info.env_status {
        let (value, hint) = normalize_env_banner_status(status);
        lines.push(StartupBannerLine {
            label: "Env",
            value,
            hint,
        });
    }

    if info.https_active {
        lines.push(StartupBannerLine {
            label: "HTTPS",
            value: "enabled".to_string(),
            hint: Some("(trusted local certificate)".to_string()),
        });
    }

    for proxy in &info.proxy_lines {
        lines.push(StartupBannerLine {
            label: "Proxy",
            value: format!(
                "https://{}{} -> {}",
                proxy.host,
                if proxy.port == 443 {
                    String::new()
                } else {
                    format!(":{}", proxy.port)
                },
                proxy.target
            ),
            hint: proxy.service.as_ref().map(|service| format!("({service})")),
        });
    }

    if let Some(ref source) = info.tunnel_source {
        lines.push(StartupBannerLine {
            label: "Tunnel",
            value: info
                .tunnel_url
                .clone()
                .unwrap_or_else(|| "connecting...".to_string()),
            hint: Some(format!("({source})")),
        });
    }

    if let Some(ref url) = info.inspector_url {
        lines.push(StartupBannerLine {
            label: "Inspect",
            value: url.clone(),
            hint: None,
        });
    }

    if let Some(ref addr) = info.network_addr {
        lines.push(StartupBannerLine {
            label: "Network",
            value: addr.clone(),
            hint: None,
        });
    }

    lines
}

fn print_startup_banner(info: &StartupInfo, project_dir: &Path) {
    dev_ui::blank_line();

    for line in startup_banner_lines(info, project_dir) {
        if let Some(hint) = line.hint {
            dev_ui::readiness_with_hint(line.label, &line.value, &hint);
        } else {
            dev_ui::readiness(line.label, &line.value);
        }
    }

    dev_ui::blank_line();
}

// ── Zero-config helpers ──────────────────────────────────────────────

/// Check if dependencies are up to date by comparing install hash.
///
/// delegates to the shared `install_state::check_install_state()`
/// which has the stronger semantics (lockfile required, mtime check).
///
/// Returns `(needs_install, computed_hash)`. The hash is `None` only when
/// there is no `package.json` (nothing to install). Returning the hash
/// avoids re-reading package.json and lockfile when install is needed.
fn needs_install(project_dir: &std::path::Path) -> (bool, Option<String>) {
    let target =
        lpm_runtime::effective_runtime::detect_effective_runtime_for_project(project_dir).target;
    let state = lpm_common::platform::with_sync_target_platform(target, || {
        crate::install_state::check_install_state(project_dir)
    });
    match state.hash {
        // No package.json → nothing to install (not stale, just absent)
        None => (false, None),
        Some(hash) => (!state.up_to_date, Some(hash)),
    }
}

fn dev_has_no_dependencies_to_verify(project_dir: &std::path::Path) -> Result<bool, LpmError> {
    if !project_dir.join("package.json").exists() {
        return Ok(true);
    }
    if dependencies::can_skip_fresh_install(project_dir)? {
        return Ok(true);
    }
    if project_dir.join(lpm_lockfile::LOCKFILE_NAME).exists()
        || project_dir.join(".lpm").join("install-hash").exists()
        || project_dir
            .join(".lpm")
            .join("install-omit-state.json")
            .exists()
        || project_dir.join("node_modules").exists()
        || crate::install_recovery::pending(project_dir)
    {
        return Ok(false);
    }
    let package = lpm_workspace::read_package_json(&project_dir.join("package.json"))
        .map_err(|error| LpmError::PackageJson(format!("failed to read package.json: {error}")))?;
    Ok(crate::verify_deps::package_has_no_dependencies(&package))
}

fn dev_deps_freshness(
    project_dir: &std::path::Path,
) -> (bool, crate::commands::install::InstallOmitPolicy) {
    if crate::install_recovery::pending(project_dir) {
        return (true, crate::commands::install::InstallOmitPolicy::default());
    }
    if let Some((fresh, omit_policy)) = crate::verify_deps::check_project_omit_state(project_dir) {
        return (!fresh, omit_policy);
    }
    if let Ok(content) = lpm_common::read_text_file_capped(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        let Ok(global) = lpm_cli_config::GlobalConfig::load_checked() else {
            return (true, crate::commands::install::InstallOmitPolicy::default());
        };
        let target =
            lpm_runtime::effective_runtime::detect_effective_runtime_for_project(project_dir)
                .target;
        let state = lpm_common::platform::with_sync_target_platform(target, || {
            crate::install_state::check_install_state_with_content_and_config_for_verify_deps(
                project_dir,
                &content,
                &global,
            )
        });
        return (
            !state.up_to_date,
            crate::commands::install::InstallOmitPolicy::default(),
        );
    }
    let (stale, _) = needs_install(project_dir);
    (
        stale,
        crate::commands::install::InstallOmitPolicy::default(),
    )
}

fn dev_verify_without_install(
    project_dir: &std::path::Path,
    fail_on_stale: bool,
) -> Result<(String, bool, crate::commands::install::InstallOmitPolicy), LpmError> {
    if dev_has_no_dependencies_to_verify(project_dir)? {
        return Ok((
            "none".to_string(),
            false,
            crate::commands::install::InstallOmitPolicy::default(),
        ));
    }
    let start = std::time::Instant::now();
    let (stale, omit_policy) = dev_deps_freshness(project_dir);
    if !stale {
        return Ok((
            format!("up to date ({})", format_duration(start.elapsed())),
            false,
            omit_policy,
        ));
    }
    if fail_on_stale {
        return Err(crate::verify_deps::stale_deps_error());
    }
    crate::verify_deps::emit_stale_warning();
    Ok(("out of date (warn)".to_string(), true, omit_policy))
}

/// Auto-install dependencies if the install hash doesn't match.
///
/// Compares sha256(package.json + lockfile) against `.lpm/install-hash`.
/// If different or missing, runs `lpm install`. ~2ms when up-to-date.
///
/// Returns a status string for the startup banner.
async fn auto_install_if_stale(
    client: &lpm_registry::RegistryClient,
    project_dir: &std::path::Path,
    compatibility_bin_names: &[String],
) -> Result<String, LpmError> {
    let pkg_json = project_dir.join("package.json");
    if !pkg_json.exists() {
        return Ok("none".to_string());
    }
    if dependencies::can_skip_fresh_install(project_dir)? {
        return Ok("none".to_string());
    }

    let start = std::time::Instant::now();

    let (stale, omit_policy) = dev_deps_freshness(project_dir);
    let compatibility_missing =
        dev_entrypoint_compatibility_missing(project_dir, compatibility_bin_names);
    if !stale && !compatibility_missing {
        let elapsed = start.elapsed();
        return Ok(format!("up to date ({})", format_duration(elapsed)));
    }

    run_dev_auto_install(
        client,
        project_dir,
        compatibility_bin_names,
        stale,
        omit_policy,
        start,
    )
    .await
}

async fn run_dev_auto_install(
    client: &lpm_registry::RegistryClient,
    project_dir: &std::path::Path,
    compatibility_bin_names: &[String],
    stale: bool,
    omit_policy: crate::commands::install::InstallOmitPolicy,
    start: std::time::Instant,
) -> Result<String, LpmError> {
    if stale {
        dev_ui::phase("Dependencies out of date, installing...");
    } else {
        dev_ui::phase("Preparing dev tool compatibility...");
    }

    // Single-writer ownership: `run_with_options` is the only writer
    // of `.lpm/install-hash`. This branch must not write a stale,
    // pre-install single-line hash AFTER the install returned,
    // clobbering the v6 mtime / linker metadata the install pipeline
    // had just written and (worse) using the pre-install hash even
    // though save policy may have rewritten ranges during install.
    // The install pipeline now writes the correct v6 hash on every
    // successful exit path; this branch just propagates success.
    //
    // Use the injected client so nested installs preserve the caller's
    // registry, authentication, and test configuration.
    let firewall_bypass_report =
        std::sync::Arc::new(crate::commands::install::FirewallBypassReport::default());
    let nested_install_result = {
        let _stdout_suppressed = crate::output::suppress_stdout(true).map_err(LpmError::Dev)?;
        let _stderr_suppressed = crate::output::suppress_stderr(true).map_err(LpmError::Dev)?;

        crate::commands::install::run_with_options_with_lpm_root(
            client,
            project_dir,
            false, // json_output
            false, // offline
            crate::commands::install::FrozenLockfileMode::Auto,
            false, // force
            false, // allow_new
            false, // strict_integrity
            false, // no_engine_strict
            None,  // strict_peer_dependencies_override
            None,  // linker_override
            crate::lpm_skills_config::LpmSkillsPreference::Config,
            true,  // no_security_summary
            false, // auto_build
            None,  // target_set: dev is single-project
            None,  // direct_versions_out: dev does not finalize placeholders
            None,  // requested_add_count: dev auto-install is not an add-path install
            Some(crate::script_policy_config::ScriptPolicy::Deny),
            None, // advisor_override: `lpm dev` does not expose `--advisor`
            None, // min_release_age_override: `lpm dev` uses the chain
            &[],
            crate::provenance_fetch::DriftIgnorePolicy::default(), // drift-ignore: `lpm dev` enforces drift
            crate::provenance_fetch::resolve_verify_policy_no_cli(), // verify-policy: `lpm dev` honors env + config posture chain
            omit_policy,
            // `lpm dev` does not surface its own
            // sandbox-mode flags. The env / config / default chain
            // inside `rebuild::run` still applies.
            false, // strict_sandbox
            false, // no_sandbox
            false, // verbose: internal pipeline, no user-facing Done footer
            false, // audit_after_install: internal pipeline never runs audit
            false, // timing: dev auto-install does not expose install's --timing flag
            compatibility_bin_names,
            true,
            false,
            Some(
                crate::commands::install::InstallCallerContext::reporting_firewall_bypasses(
                    std::sync::Arc::clone(&firewall_bypass_report),
                )
                .with_skip_root_lifecycle(true),
            ),
            lpm_common::LpmRoot::from_env()?,
        )
        .await
    };

    // A failed install can have let a version through before it failed.
    firewall_bypass_report.take().print();
    // Its firewall check can have spent the job's publish token while stderr
    // was muted.
    crate::oidc::warn_spent_by_the_firewall_if_unreported();
    match nested_install_result {
        // The install finished; only its Pool attribution can still fail
        // the command, with its own error.
        Ok(completion) => completion
            .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
            .map(|()| {
                let elapsed = start.elapsed();
                format!("installed in {}", format_duration(elapsed))
            }),
        Err(error) => Err(auto_install_failure(error)),
    }
}

/// The error `lpm dev` reports when its dependency install fails: the
/// install's own error, so its code survives, with the step it stopped
/// and how to skip it joined to the message.
fn auto_install_failure(error: LpmError) -> LpmError {
    match error {
        // A firewall block keeps its kind, so the error names the command that
        // lets the versions through. The install showed the versions under
        // the gag, so they are shown here.
        LpmError::NpmFirewallBlocked(blocked) => {
            for line in crate::cli::npm_firewall_block_package_lines(&blocked) {
                crate::install_ui::detail_line(line);
            }
            LpmError::NpmFirewallBlocked(blocked)
        }
        // A Socket.dev block lists its versions itself.
        blocked @ LpmError::SocketFirewallBlocked(_) => blocked,
        LpmError::ProjectFile(message) => LpmError::ProjectFile(format!(
            "auto-install failed: {message}\n    Use --no-install to skip dependency installation."
        )),
        cancelled @ (LpmError::ExitCode(_) | LpmError::Interrupted { .. }) => cancelled,
        error => {
            let (error, unreported) = error
                .with_note("auto-install failed; use --no-install to skip dependency installation");
            if let Some(note) = unreported {
                crate::output::warn(&note);
            }
            error
        }
    }
}

fn dev_entrypoint_compatibility_bins(project_dir: &Path) -> Vec<String> {
    let Ok(script_cmd) = lpm_runner::script::script_command(project_dir, "dev") else {
        return Vec::new();
    };
    first_script_binary_name(&script_cmd)
        .map(|bin| vec![bin])
        .unwrap_or_default()
}

fn dev_entrypoint_compatibility_missing(project_dir: &Path, bin_names: &[String]) -> bool {
    !bin_names.is_empty()
        && lpm_store::StoreVersion::from_env().uses_virtual_store()
        && !lpm_linker::v2::project_compatibility_bins_ready(project_dir, bin_names)
}

fn first_script_binary_name(script_cmd: &str) -> Option<String> {
    let words = shlex::split(script_cmd)?;
    let mut index = 0usize;
    while index < words.len() {
        let word = words[index].as_str();
        if is_shell_assignment(word) {
            index += 1;
            continue;
        }
        match word {
            "env" | "command" => {
                index += 1;
                continue;
            }
            "cross-env" | "cross-env-shell" => {
                index += 1;
                while index < words.len() && is_shell_assignment(&words[index]) {
                    index += 1;
                }
                continue;
            }
            _ => return normalize_script_binary_name(word),
        }
    }
    None
}

fn is_shell_assignment(word: &str) -> bool {
    let Some((key, _)) = word.split_once('=') else {
        return false;
    };
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn normalize_script_binary_name(word: &str) -> Option<String> {
    if word.is_empty()
        || word.starts_with('-')
        || word.contains('/')
        || word.contains('\\')
        || word.contains('\0')
        || matches!(
            word,
            "node"
                | "npm"
                | "npx"
                | "pnpm"
                | "yarn"
                | "bun"
                | "lpm"
                | "cd"
                | "echo"
                | "export"
                | "set"
                | "source"
                | "."
                | "&&"
                | "||"
                | ";"
                | "|"
        )
    {
        return None;
    }
    Some(word.to_string())
}

/// Copy a regular example only when the destination is absent, keeping the
/// new `.env` out of git. A destination created concurrently is kept.
fn auto_copy_env_example(project_dir: &std::path::Path) -> Result<Option<String>, LpmError> {
    use std::io::ErrorKind;

    let env_file = project_dir.join(".env");
    let example_file = project_dir.join(".env.example");
    match std::fs::symlink_metadata(&env_file) {
        Ok(_) => return Ok(Some(".env loaded".to_string())),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(LpmError::Io(error)),
    }

    let source_metadata = match std::fs::symlink_metadata(&example_file) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(LpmError::Dev(format!(
                "inspect {}: {error}",
                example_file.display()
            )));
        }
    };
    if source_metadata.file_type().is_symlink() || !source_metadata.is_file() {
        return Err(LpmError::ProjectFile(format!(
            "refusing to copy {} because it is not a regular file",
            example_file.display()
        )));
    }

    let (contents, _opened_metadata) = lpm_common::read_regular_file_capped_with_metadata(
        &example_file,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if _opened_metadata.dev() != source_metadata.dev()
            || _opened_metadata.ino() != source_metadata.ino()
        {
            return Err(LpmError::ProjectFile(format!(
                "{} changed while it was being opened; retry lpm dev",
                example_file.display()
            )));
        }
    }

    let write = match lpm_common::project_secret::write_secret_file(
        project_dir,
        &env_file,
        &contents,
        lpm_common::project_secret::SecretFileOptions {
            ignore_file: lpm_common::project_secret::IgnoreFile::ProjectGitignore,
            on_ignore_failure: lpm_common::project_secret::IgnoreFailure::Warn,
            existing: lpm_common::project_secret::Existing::Keep,
        },
    ) {
        Ok(write) => write,
        Err(error @ lpm_common::project_secret::SecretFileError::Tracked { .. }) => {
            dev_ui::warn(&format!("Not creating .env from .env.example: {error}"));
            return Ok(Some(".env not created: tracked by git".to_string()));
        }
        Err(error) => return Err(LpmError::from(error)),
    };
    if !write.written {
        return Ok(Some(".env loaded".to_string()));
    }
    dev_ui::warn("No .env file found. Created from .env.example");
    for warning in &write.warnings {
        dev_ui::warn(warning);
    }
    dev_ui::hint_line("Review .env and fill in missing values");
    dev_ui::trusted_hint_line(install_ui::terminal_line!(
        "Or use {} to store project secrets",
        install_ui::yellow("lpm env set"),
    ));
    Ok(Some("created from .env.example".to_string()))
}

/// Format a Duration as human-readable (e.g. "42ms" or "3.2s").
fn format_duration(d: std::time::Duration) -> String {
    let ms = d.as_millis();
    if ms < 1000 {
        format!("{ms}ms")
    } else {
        format!("{:.1}s", ms as f64 / 1000.0)
    }
}

fn format_dev_webhook_status(status: u16) -> install_ui::TerminalFragment {
    let status_label = status.to_string();
    if status >= 500 {
        install_ui::red(&status_label)
    } else if status >= 400 {
        install_ui::yellow(&status_label)
    } else {
        install_ui::status_ok(&status_label)
    }
}

fn format_dev_webhook_line(
    method: &str,
    path: &str,
    response_status: u16,
    duration_ms: u64,
    summary: &str,
) -> install_ui::TerminalLine {
    let method = method.to_uppercase();
    let warning = if response_status >= 400 {
        crate::install_ui::terminal_line!(" {}", install_ui::yellow("!"))
    } else {
        install_ui::TerminalLine::new("")
    };
    crate::install_ui::terminal_line!(
        "  {} {} {} -> {} {} — {}{}",
        install_ui::dim("tunnel"),
        install_ui::yellow(&method),
        install_ui::cyan(path),
        format_dev_webhook_status(response_status),
        install_ui::dim(&format!("({duration_ms}ms)")),
        summary,
        warning
    )
}

/// Check if a port number is in the privileged range (< 1024).
///
/// On Linux, binding to ports below 1024 requires root or `CAP_NET_BIND_SERVICE`.
/// macOS is more lenient but we still warn to avoid confusion.
fn is_privileged_port(port: u16) -> bool {
    port < 1024
}

struct SingleServicePortLeases {
    public_port_lease: Option<lpm_runner::ports::PortLease>,
    internal_port_lease: Option<lpm_runner::ports::PortLease>,
}

impl SingleServicePortLeases {
    fn new(
        public_port_lease: Option<lpm_runner::ports::PortLease>,
        internal_port_lease: Option<lpm_runner::ports::PortLease>,
    ) -> Self {
        Self {
            public_port_lease,
            internal_port_lease,
        }
    }

    fn release_after_child_bound(&mut self, https: bool) {
        let _ = self.internal_port_lease.take();
        if !https {
            let _ = self.public_port_lease.take();
        }
    }

    fn release_after_frontends_bound(&mut self) {
        let _ = self.public_port_lease.take();
        let _ = self.internal_port_lease.take();
    }
}

fn resolve_dev_port(
    requested: Option<u16>,
    has_services: bool,
) -> (u16, Option<lpm_runner::ports::PortLease>) {
    if let Some(port) = requested {
        let lease = if has_services {
            None
        } else {
            lpm_runner::ports::try_reserve_port(port).ok().flatten()
        };
        return (port, lease);
    }
    if has_services {
        return (3000, None);
    }
    match lpm_runner::ports::reserve_available_port(3000, &[]) {
        Ok((port, lease)) => (port, Some(lease)),
        Err(_) => (
            lpm_runner::ports::find_available_port(3000).unwrap_or(3000),
            None,
        ),
    }
}

fn find_internal_dev_port_excluding_with_lease(
    public_port: u16,
    excluded_port: Option<u16>,
) -> Result<(u16, Option<lpm_runner::ports::PortLease>), LpmError> {
    let mut excluded = vec![public_port];
    if let Some(port) = excluded_port {
        excluded.push(port);
    }
    let reserve = |start| lpm_runner::ports::reserve_available_port(start, &excluded).ok();
    if let Some((port, lease)) = public_port
        .checked_add(1)
        .and_then(reserve)
        .or_else(|| (public_port >= 3000).then(|| reserve(3000)).flatten())
    {
        return Ok((port, Some(lease)));
    }
    let port = find_internal_dev_port_excluding(public_port, excluded_port)?;
    Ok((port, None))
}

fn find_internal_dev_port_excluding(
    public_port: u16,
    excluded_port: Option<u16>,
) -> Result<u16, LpmError> {
    let find_candidate = |start| {
        let mut start = start;
        loop {
            let port = lpm_runner::ports::find_available_port(start)?;
            if port != public_port && Some(port) != excluded_port {
                return Some(port);
            }
            start = port.checked_add(1)?;
        }
    };
    public_port
        .checked_add(1)
        .and_then(find_candidate)
        .or_else(|| find_candidate(3000))
        .ok_or_else(|| LpmError::Dev("no available internal dev-server port found".to_string()))
}

fn validate_dev_host_flag(host: Option<&str>, https: bool) -> Result<(), LpmError> {
    let Some(host) = host else {
        return Ok(());
    };
    if lpm_cert::validate_hostname(host).is_err() {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: format!("`--host` value `{host}` is not a valid host name or IP address"),
        });
    }
    if !https {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::MissingRequiredArgument,
            message: "`--host` sets the HTTPS certificate hostname and requires `--https`. Use `--network` to listen on the LAN, or pass `-- --host ...` to forward `--host` to the dev script.".into(),
        });
    }
    Ok(())
}

fn is_loopback_or_localhost_origin(host: &str) -> bool {
    let bare = host.trim().trim_end_matches('.').to_ascii_lowercase();
    bare == "localhost"
        || bare.ends_with(".localhost")
        || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

const VITE_ALLOWED_HOSTS_ENV: &str = "__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS";

fn is_vite_family_framework(framework: &lpm_cert::framework::Framework) -> bool {
    matches!(
        framework,
        lpm_cert::framework::Framework::Vite
            | lpm_cert::framework::Framework::SvelteKit
            | lpm_cert::framework::Framework::Remix
            | lpm_cert::framework::Framework::Astro
            | lpm_cert::framework::Framework::Nuxt
    )
}

fn normalize_vite_allowed_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.parse::<IpAddr>().is_ok()
        || is_loopback_or_localhost_origin(&trimmed)
    {
        return None;
    }
    if let Some(suffix) = trimmed.strip_prefix("*.") {
        if suffix.is_empty() {
            return None;
        }
        return Some(format!(".{suffix}"));
    }
    Some(trimmed)
}

fn vite_version_supports_comma_allowed_hosts(version: &str) -> bool {
    let core = version.trim().split(['-', '+']).next().unwrap_or_default();
    let mut parts = core.split('.');
    let (Some(major), Some(minor), Some(patch)) = (
        parts.next().and_then(|s| s.parse::<u64>().ok()),
        parts.next().and_then(|s| s.parse::<u64>().ok()),
        parts.next().and_then(|s| s.parse::<u64>().ok()),
    ) else {
        return false;
    };
    (major, minor, patch) >= (8, 1, 0)
}

fn installed_vite_supports_comma_allowed_hosts(
    service_dir: &Path,
    project_dir: &Path,
    workspace_root: Option<&Path>,
) -> bool {
    let mut candidates = vec![service_dir.join("node_modules/vite/package.json")];
    if service_dir != project_dir {
        candidates.push(project_dir.join("node_modules/vite/package.json"));
    }
    if let Some(ws_root) = workspace_root
        && ws_root != project_dir
        && ws_root != service_dir
    {
        candidates.push(ws_root.join("node_modules/vite/package.json"));
    }
    for path in candidates {
        let Ok(contents) =
            lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        else {
            continue;
        };
        if let Ok(pkg) = serde_json::from_str::<serde_json::Value>(&contents)
            && let Some(version) = pkg.get("version").and_then(serde_json::Value::as_str)
        {
            return vite_version_supports_comma_allowed_hosts(version);
        }
    }
    false
}

fn plan_vite_allowed_hosts(
    raw_hosts: &[String],
    supports_comma: bool,
) -> (Option<String>, Vec<String>) {
    let mut normalized: Vec<String> = Vec::new();
    for raw in raw_hosts {
        let Some(host) = normalize_vite_allowed_host(raw) else {
            continue;
        };
        if !normalized.iter().any(|existing| existing == &host) {
            normalized.push(host);
        }
    }
    match normalized.len() {
        0 => (None, Vec::new()),
        1 => (Some(normalized.remove(0)), Vec::new()),
        _ if supports_comma => (Some(normalized.join(",")), Vec::new()),
        _ => {
            let primary = normalized.remove(0);
            (Some(primary), normalized)
        }
    }
}

fn command_or_manifest_is_vite_family(
    planner: &lpm_cert::framework::CommandPortPlanner,
    command: Option<&str>,
    fallback_planners: &[&lpm_cert::framework::CommandPortPlanner],
) -> bool {
    if let Some(cmd) = command
        && let Some(cmd_fw) = planner.command_framework(cmd)
    {
        return is_vite_family_framework(&cmd_fw);
    }
    if is_vite_family_framework(planner.framework()) {
        return true;
    }
    if let Some(cmd) = command
        && !planner.defines_command_script(cmd)
    {
        for fallback in fallback_planners {
            if let Some(cmd_fw) = fallback.command_framework(cmd) {
                return is_vite_family_framework(&cmd_fw);
            }
        }
    }
    false
}

fn plan_single_service_vite_allowed_hosts(
    project_dir: &Path,
    project_planner: &lpm_cert::framework::CommandPortPlanner,
    dev_command: Option<&str>,
    cli_host: Option<&str>,
    local_domain_hostnames: &[String],
    mdns_local_hostname: Option<&str>,
) -> (Option<String>, Vec<String>) {
    let workspace_root = lpm_workspace::find_workspace_root(project_dir)
        .ok()
        .flatten()
        .filter(|ws| ws != project_dir);
    let ws_planner = workspace_root
        .as_deref()
        .map(lpm_cert::framework::CommandPortPlanner::load);
    let fallbacks: Vec<&lpm_cert::framework::CommandPortPlanner> = ws_planner.iter().collect();
    if !command_or_manifest_is_vite_family(project_planner, dev_command, &fallbacks) {
        return (None, Vec::new());
    }
    let supports_comma = installed_vite_supports_comma_allowed_hosts(
        project_dir,
        project_dir,
        workspace_root.as_deref(),
    );
    let mut raw_hosts = Vec::new();
    if let Some(h) = cli_host {
        raw_hosts.push(h.to_string());
    }
    raw_hosts.extend(local_domain_hostnames.iter().cloned());
    if let Some(mdns) = mdns_local_hostname {
        raw_hosts.push(mdns.to_string());
    }
    plan_vite_allowed_hosts(&raw_hosts, supports_comma)
}

type ServiceDefaultEnvMap = HashMap<String, Vec<(String, String)>>;

fn plan_services_vite_allowed_hosts(
    project_dir: &Path,
    root_planner: &lpm_cert::framework::CommandPortPlanner,
    config: &lpm_runner::lpm_json::LpmJsonConfig,
    cli_host: Option<&str>,
    mdns_local_hostname: Option<&str>,
) -> (ServiceDefaultEnvMap, Vec<String>) {
    let primary_service = lpm_runner::service_graph::primary_service_name(&config.services)
        .ok()
        .flatten();
    let workspace_root = lpm_workspace::find_workspace_root(project_dir)
        .ok()
        .flatten()
        .filter(|ws| ws != project_dir);
    let ws_planner = workspace_root
        .as_deref()
        .map(lpm_cert::framework::CommandPortPlanner::load);

    let mut service_names: Vec<&String> = config.services.keys().collect();
    service_names.sort_unstable();

    let mut planners_by_dir: HashMap<std::path::PathBuf, lpm_cert::framework::CommandPortPlanner> =
        HashMap::new();
    planners_by_dir.insert(project_dir.to_path_buf(), root_planner.clone());

    let mut per_service_defaults: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut uncovered: Vec<String> = Vec::new();

    for name in service_names {
        let service = &config.services[name];
        let service_dir = service
            .cwd
            .as_deref()
            .and_then(|cwd| lpm_runner::orchestrator::safe_resolve_cwd(project_dir, cwd).ok())
            .unwrap_or_else(|| project_dir.to_path_buf());
        let service_planner = planners_by_dir
            .entry(service_dir.clone())
            .or_insert_with(|| lpm_cert::framework::CommandPortPlanner::load(&service_dir));
        let mut fallbacks: Vec<&lpm_cert::framework::CommandPortPlanner> = Vec::new();
        if service_dir != project_dir {
            fallbacks.push(root_planner);
        }
        if let Some(ref ws) = ws_planner {
            fallbacks.push(ws);
        }
        if !command_or_manifest_is_vite_family(service_planner, Some(&service.command), &fallbacks)
        {
            continue;
        }
        let mut raw_hosts = Vec::new();
        let is_primary = primary_service == Some(name.as_str());
        if is_primary {
            if let Some(h) = cli_host {
                raw_hosts.push(h.to_string());
            }
            if let Some(h) = config.proxy.as_ref().and_then(|p| p.host.as_deref()) {
                raw_hosts.push(h.to_string());
            }
        }
        if let Some(h) = service.host.as_deref() {
            raw_hosts.push(h.to_string());
        }
        if is_primary && let Some(mdns) = mdns_local_hostname {
            raw_hosts.push(mdns.to_string());
        }
        let supports_comma = installed_vite_supports_comma_allowed_hosts(
            &service_dir,
            project_dir,
            workspace_root.as_deref(),
        );
        let (injected, extra_uncovered) = plan_vite_allowed_hosts(&raw_hosts, supports_comma);
        if let Some(value) = injected {
            per_service_defaults
                .entry(name.clone())
                .or_default()
                .push((VITE_ALLOWED_HOSTS_ENV.to_string(), value));
        }
        for host in extra_uncovered {
            if !uncovered.iter().any(|existing| existing == &host) {
                uncovered.push(host);
            }
        }
    }

    (per_service_defaults, uncovered)
}

fn vite_uncovered_hosts_hint(uncovered: &[String]) -> Option<String> {
    if uncovered.is_empty() {
        return None;
    }
    let quoted = uncovered
        .iter()
        .map(|origin| format!("\"{origin}\""))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "Vite < 8.1.0 only accepts one host via `__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS`; add [{quoted}] to `server.allowedHosts` in vite.config.* if requests to those hosts return 403."
    ))
}

fn custom_non_localhost_non_ip_hosts(
    host: Option<&str>,
    local_domain_hostnames: &[String],
) -> Vec<String> {
    let mut hosts = Vec::new();
    let mut push_custom = |raw: &str| {
        let trimmed = raw.trim().trim_end_matches('.');
        if trimmed.is_empty()
            || trimmed.parse::<IpAddr>().is_ok()
            || is_loopback_or_localhost_origin(trimmed)
        {
            return;
        }
        if !hosts
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
        {
            hosts.push(trimmed.to_string());
        }
    };
    if let Some(h) = host {
        push_custom(h);
    }
    for h in local_domain_hostnames {
        push_custom(h);
    }
    hosts
}

fn collect_network_cert_san_candidates(
    info: &lpm_network::NetworkInfo,
    https: bool,
    mdns_local_hostname: Option<String>,
) -> Vec<String> {
    let mut network_names: Vec<String> = info
        .addresses
        .iter()
        .filter(|addr| !addr.is_ipv6)
        .map(|addr| addr.ip.clone())
        .collect();
    if https && let Some(mdns_host) = mdns_local_hostname {
        push_unique_hostname(&mut network_names, mdns_host);
    }
    network_names
}

fn machine_mdns_local_hostname() -> Option<String> {
    #[cfg(unix)]
    let raw = {
        let mut buf = [0u8; 256];
        // SAFETY: `buf` is a writable stack buffer of length `buf.len()`.
        if unsafe { libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len()) } != 0 {
            return None;
        }
        buf[buf.len() - 1] = 0;
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        std::str::from_utf8(&buf[..len]).ok()?.trim().to_string()
    };
    #[cfg(windows)]
    let raw = std::env::var("COMPUTERNAME").ok()?.trim().to_string();
    #[cfg(not(any(unix, windows)))]
    let raw = String::new();

    let base = raw.trim_end_matches('.');
    if base.is_empty() {
        return None;
    }
    let lowered = base.to_ascii_lowercase();
    let local_name = if lowered.ends_with(".local") {
        lowered
    } else if !lowered.contains('.') {
        format!("{lowered}.local")
    } else {
        format!("{}.local", lowered.split('.').next().unwrap_or(&lowered))
    };
    lpm_cert::validate_hostname(&local_name)
        .ok()
        .map(|()| local_name)
}

fn framework_origin_host_hint(
    framework: &lpm_cert::framework::Framework,
    network_info: Option<&lpm_network::NetworkInfo>,
    host: Option<&str>,
    local_domain_hostnames: &[String],
) -> Option<String> {
    match framework {
        lpm_cert::framework::Framework::NextJs => {
            nextjs_allowed_dev_origins_hint(network_info, host, local_domain_hostnames)
        }
        lpm_cert::framework::Framework::CreateReactApp => {
            let custom = custom_non_localhost_non_ip_hosts(host, local_domain_hostnames);
            if custom.is_empty() {
                return None;
            }
            let quoted = custom
                .iter()
                .map(|origin| format!("\"{origin}\""))
                .collect::<Vec<_>>()
                .join(", ");
            Some(format!(
                "webpack-dev-server may reject custom hostnames; if requests return 403, add [{quoted}] to `allowedHosts` (or use a `*.localhost` host)."
            ))
        }
        _ => None,
    }
}

fn nextjs_allowed_dev_origins_hint(
    network_info: Option<&lpm_network::NetworkInfo>,
    host: Option<&str>,
    local_domain_hostnames: &[String],
) -> Option<String> {
    let mut origins = Vec::new();
    let mut push_unique = |origin: &str| {
        if !is_loopback_or_localhost_origin(origin)
            && !origins
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(origin))
        {
            origins.push(origin.to_string());
        }
    };
    if let Some(info) = network_info
        && let Some(primary) = info.primary.as_ref()
    {
        push_unique(&primary.ip);
    }
    if let Some(h) = host {
        push_unique(h);
    }
    for h in local_domain_hostnames {
        push_unique(h);
    }
    if origins.is_empty() {
        return None;
    }
    let quoted = origins
        .iter()
        .map(|origin| format!("\"{origin}\""))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "Next.js blocks HMR and interactive pages from non-localhost origins by default; add [{quoted}] to `allowedDevOrigins` in next.config.* (or use a `*.localhost` host)."
    ))
}

fn ipv6_bind_fallback_allowed(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::AddrInUse {
        return false;
    }
    matches!(
        error.kind(),
        std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::Unsupported
    ) || lpm_runner::ports::address_family_missing(error)
        || error
            .raw_os_error()
            .is_some_and(|code| matches!(code, 10043 | 10046 | 10047 | 10049))
}

async fn bind_https_frontend_listeners(
    public_port: u16,
    network: bool,
) -> Result<(u16, Vec<tokio::net::TcpListener>), LpmError> {
    let v4_addr = if network {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    };
    let v6_loopback = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
    bind_https_frontend_listeners_with(
        public_port,
        v4_addr,
        |addr, port| async move {
            let listener = tokio::net::TcpListener::bind((addr, port)).await?;
            let bound = listener.local_addr()?.port();
            Ok((bound, listener))
        },
        |port| async move { tokio::net::TcpListener::bind((v6_loopback, port)).await },
    )
    .await
}

async fn bind_https_frontend_listeners_with<L, F4, Fut4, F6, Fut6>(
    public_port: u16,
    v4_addr: IpAddr,
    mut bind_v4: F4,
    mut bind_v6: F6,
) -> Result<(u16, Vec<L>), LpmError>
where
    F4: FnMut(IpAddr, u16) -> Fut4,
    Fut4: std::future::Future<Output = std::io::Result<(u16, L)>>,
    F6: FnMut(u16) -> Fut6,
    Fut6: std::future::Future<Output = std::io::Result<L>>,
{
    if public_port != 0 {
        let (bound_port, v4_listener) =
            bind_v4(v4_addr, public_port).await.map_err(|error| {
                if error.kind() == std::io::ErrorKind::AddrInUse {
                    LpmError::Dev(format!(
                        "bind LPM HTTPS frontend on {v4_addr}:{public_port}: port {public_port} is already in use"
                    ))
                } else {
                    LpmError::Dev(format!(
                        "bind LPM HTTPS frontend on {v4_addr}:{public_port}: {error}"
                    ))
                }
            })?;
        match bind_v6(bound_port).await {
            Ok(v6_listener) => return Ok((bound_port, vec![v4_listener, v6_listener])),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                return Err(LpmError::Dev(format!(
                    "bind LPM HTTPS frontend on [::1]:{bound_port}: port {bound_port} is already in use (another process is listening on IPv6 loopback)"
                )));
            }
            Err(error) if ipv6_bind_fallback_allowed(&error) => {
                tracing::debug!(
                    %error,
                    port = bound_port,
                    "IPv6 loopback unavailable for HTTPS frontend; falling back to IPv4"
                );
                return Ok((bound_port, vec![v4_listener]));
            }
            Err(error) => {
                return Err(LpmError::Dev(format!(
                    "bind LPM HTTPS frontend on [::1]:{bound_port}: {error}"
                )));
            }
        }
    }

    for _ in 0..8 {
        let (chosen_port, v4_listener) = bind_v4(v4_addr, 0).await.map_err(|error| {
            LpmError::Dev(format!("bind LPM HTTPS frontend on {v4_addr}:0: {error}"))
        })?;
        match bind_v6(chosen_port).await {
            Ok(v6_listener) => return Ok((chosen_port, vec![v4_listener, v6_listener])),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                continue;
            }
            Err(error) if ipv6_bind_fallback_allowed(&error) => {
                tracing::debug!(
                    %error,
                    port = chosen_port,
                    "IPv6 loopback unavailable for HTTPS frontend; falling back to IPv4"
                );
                return Ok((chosen_port, vec![v4_listener]));
            }
            Err(error) => {
                return Err(LpmError::Dev(format!(
                    "bind LPM HTTPS frontend on [::1]:{chosen_port}: {error}"
                )));
            }
        }
    }
    Err(LpmError::Dev(
        "bind LPM HTTPS frontend: could not find a free port available on both 127.0.0.1 and [::1]"
            .to_string(),
    ))
}

#[expect(clippy::too_many_arguments)]
async fn start_single_service_frontends(
    _project_dir: &Path,
    child_target: LocalTarget,
    child_owner_pid: Option<u32>,
    https: bool,
    network: bool,
    requested_port: Option<u16>,
    allowed_hosts: &[String],
    tls_material: Option<&DevTlsMaterial>,
) -> Result<DevFrontends, LpmError> {
    if child_target.scheme == LocalScheme::Https {
        if https {
            let port_context = requested_port
                .filter(|port| *port != child_target.port)
                .map_or_else(String::new, |public_port| {
                    format!(" or remap it to requested public port {public_port}")
                });
            return Err(LpmError::Dev(format!(
                "the child already serves HTTPS on port {}, so LPM CLI cannot terminate TLS{port_context}; configure the child to serve plain HTTP",
                child_target.port
            )));
        }
        if network {
            return Err(LpmError::Network(
                "the HTTPS child is loopback-only, so `--network` cannot publish it without a TLS-aware frontend; configure the child to serve plain HTTP and let LPM CLI terminate HTTPS"
                    .to_string(),
            ));
        }
        return Ok(DevFrontends {
            child_target: child_target.clone(),
            local_target: child_target.clone(),
            network_port: network.then_some(child_target.port),
            lan_served: false,
            browser_frontend: false,
            upstream: None,
            handles: Vec::new(),
        });
    }

    let allowed_hosts = allowed_hosts.to_vec();

    if https {
        let tls_material = tls_material.ok_or_else(|| {
            LpmError::Internal(
                "HTTPS certificate material was not retained after setup".to_string(),
            )
        })?;
        let public_port = requested_port.unwrap_or(0);
        let (bound_port, listeners) = bind_https_frontend_listeners(public_port, network).await?;
        let upstream = lpm_proxy::FrontendUpstream::new(child_target.clone())
            .map_err(|error| LpmError::Dev(format!("prepare LPM HTTPS frontend: {error}")))?
            .with_allowed_hosts(allowed_hosts);
        let mut handles = Vec::with_capacity(listeners.len());
        for listener in listeners {
            let handle = lpm_proxy::start_tls_frontend_on_listener_with_pem_and_upstream(
                listener,
                &tls_material.cert_pem,
                &tls_material.key_pem,
                upstream.clone(),
            )
            .await
            .map_err(|error| LpmError::Dev(format!("start LPM HTTPS frontend: {error}")))?;
            handles.push(handle);
        }
        return Ok(DevFrontends {
            child_target: child_target.clone(),
            local_target: LocalTarget::loopback(LocalScheme::Https, bound_port)
                .with_base_path(child_target.base_path.clone()),
            network_port: network.then_some(bound_port),
            lan_served: network,
            browser_frontend: true,
            upstream: Some(upstream),
            handles,
        });
    }

    let upstream = network
        .then(|| {
            lpm_proxy::FrontendUpstream::new(child_target.clone())
                .map(|u| u.with_allowed_hosts(allowed_hosts))
        })
        .transpose()
        .map_err(|error| LpmError::Network(format!("prepare LPM network frontend: {error}")))?;
    let (handles, lan_served) = match upstream.as_ref() {
        Some(upstream) => {
            let network_info = lpm_network::get_network_info(child_target.port, false)?;
            let addresses: Vec<IpAddr> = network_info
                .addresses
                .iter()
                .filter(|address| !address.is_ipv6)
                .filter_map(|address| address.ip.parse().ok())
                .collect();
            start_lan_frontends(&addresses, &child_target, child_owner_pid, upstream).await?
        }
        None => (Vec::new(), false),
    };

    Ok(DevFrontends {
        network_port: network.then_some(child_target.port),
        lan_served,
        browser_frontend: false,
        local_target: child_target.clone(),
        child_target,
        upstream,
        handles,
    })
}

/// Binds an HTTP frontend for the child on each LAN address, or accepts the
/// child's own listener there. Also returns whether LPM serves any of them.
async fn start_lan_frontends(
    addresses: &[IpAddr],
    child_target: &LocalTarget,
    child_owner_pid: Option<u32>,
    upstream: &lpm_proxy::FrontendUpstream,
) -> Result<(Vec<lpm_proxy::HttpProxyHandle>, bool), LpmError> {
    let mut handles = Vec::with_capacity(addresses.len());
    for &ip in addresses {
        match tokio::net::TcpListener::bind((ip, child_target.port)).await {
            Ok(listener) => {
                let handle = lpm_proxy::start_http_frontend_on_listener_with_upstream(
                    listener,
                    upstream.clone(),
                )
                .map_err(|error| {
                    LpmError::Network(format!(
                        "start LPM network frontend on {ip}:{}: {error}",
                        child_target.port
                    ))
                })?;
                handles.push(handle);
            }
            Err(error) => {
                let listeners = lpm_runner::ports::list_listening_ports();
                let owned = lan_listener_is_owned_by_child(
                    &listeners,
                    ip,
                    child_target.port,
                    child_owner_pid,
                ) || {
                    #[cfg(target_os = "linux")]
                    {
                        ip.is_ipv4()
                            && error.kind() == std::io::ErrorKind::AddrInUse
                            && child_owner_pid.is_some_and(|pid| {
                                lpm_runner::ports::linux_dual_stack_ipv6_wildcard_owned_by_pid(
                                    child_target.port,
                                    pid,
                                )
                            })
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        false
                    }
                };
                let reachable = tokio::time::timeout(
                    std::time::Duration::from_millis(300),
                    tokio::net::TcpStream::connect((ip, child_target.port)),
                )
                .await
                .is_ok_and(|result| result.is_ok());
                if !owned || !reachable {
                    return Err(LpmError::Network(format!(
                        "bind LPM network frontend on {ip}:{}: {error}; the existing listener is not owned by the verified child endpoint",
                        child_target.port,
                    )));
                }
            }
        }
    }
    let served = !handles.is_empty();
    Ok((handles, served))
}

fn lan_listener_is_owned_by_child(
    listeners: &[lpm_runner::ports::ListeningPort],
    address: IpAddr,
    port: u16,
    child_owner_pid: Option<u32>,
) -> bool {
    let Some(child_owner_pid) = child_owner_pid else {
        return false;
    };
    listeners
        .iter()
        .any(|listener| listener.pid == Some(child_owner_pid) && listener.listens_on(address, port))
}

async fn display_network_access(
    network_info: &lpm_network::NetworkInfo,
    port: u16,
    https: bool,
    base_path: &str,
    allow_ca_bootstrap: bool,
) -> Result<Option<String>, LpmError> {
    let scheme = if https { "https" } else { "http" };
    let mut network_addr = None;
    let primary = network_info
        .primary
        .as_ref()
        .filter(|address| !address.is_ipv6)
        .or_else(|| {
            network_info
                .addresses
                .iter()
                .find(|address| !address.is_ipv6)
        });
    if let Some(primary) = primary {
        network_addr = Some(format!("{}:{port}", primary.ip));
        let url = format_network_url(scheme, &primary.ip, primary.is_ipv6, port, base_path);
        dev_ui::blank_line();
        dev_ui::trusted_detail_with_hint(
            "Network",
            &install_ui::url(&url),
            &format!("({})", primary.interface_type),
        );
        for address in network_info
            .addresses
            .iter()
            .filter(|address| !address.is_preferred && !address.is_ipv6)
        {
            let url = format_network_url(scheme, &address.ip, address.is_ipv6, port, base_path);
            dev_ui::trusted_hint_line(install_ui::terminal_line!(
                "{} {}",
                install_ui::url(&url),
                install_ui::dim(&format!("({})", address.interface_type)),
            ));
        }

        if https
            && let Ok(ca_cert_path) = lpm_cert::paths::ca_cert_path()
            && ca_cert_path.exists()
        {
            if allow_ca_bootstrap {
                let ca_cert_data = lpm_common::read_file_capped(
                    &ca_cert_path,
                    lpm_common::TLS_MATERIAL_FILE_SIZE_CAP_BYTES,
                )?;
                if !ca_cert_data.is_empty() {
                    let ca_port = start_ca_cert_server(ca_cert_data).await?;
                    dev_ui::blank_line();
                    dev_ui::trusted_detail_line(
                        "Mobile",
                        install_ui::terminal_line!(
                            "First time on mobile? Visit {} to install the CA certificate",
                            install_ui::url(&format!("http://{}:{ca_port}", primary.ip)),
                        ),
                    );
                }
            } else {
                dev_ui::blank_line();
                dev_ui::trusted_detail_line(
                    "Mobile",
                    install_ui::terminal_line!(
                        "enable with {} or copy {} to the device manually",
                        install_ui::cyan("--allow-ca-bootstrap"),
                        install_ui::cyan("rootCA.pem"),
                    ),
                );
            }
        }
    } else {
        dev_ui::warn("no IPv4 network interfaces found");
    }

    let qr_code = primary
        .map(|address| format_network_url(scheme, &address.ip, address.is_ipv6, port, base_path))
        .and_then(|url| lpm_network::qr::render_qr_code(&url).ok())
        .unwrap_or_default();
    if !qr_code.is_empty() {
        dev_ui::blank_line();
        dev_ui::untrusted_block(&qr_code);
    }
    for warning in &network_info.warnings {
        dev_ui::warn(warning);
    }
    dev_ui::blank_line();
    Ok(network_addr)
}

fn format_network_url(
    scheme: &str,
    address: &str,
    is_ipv6: bool,
    port: u16,
    base_path: &str,
) -> String {
    if is_ipv6 {
        format!("{scheme}://[{address}]:{port}{base_path}")
    } else {
        format!("{scheme}://{address}:{port}{base_path}")
    }
}

fn upsert_extra_env(extra_env: &mut Vec<(String, String)>, key: &str, value: String) {
    if let Some((_, existing)) = extra_env.iter_mut().find(|(env_key, _)| env_key == key) {
        *existing = value;
    } else {
        extra_env.push((key.to_string(), value));
    }
}

/// Convert orchestrator's `ServiceStatus` to dashboard's `ServiceStatus`.
///
/// The two enums are structurally similar but live in different crates.
fn convert_service_status(
    status: &lpm_runner::orchestrator::ServiceStatus,
) -> lpm_dashboard::ServiceStatus {
    match status {
        lpm_runner::orchestrator::ServiceStatus::Pending
        | lpm_runner::orchestrator::ServiceStatus::Starting => {
            lpm_dashboard::ServiceStatus::Starting
        }
        lpm_runner::orchestrator::ServiceStatus::WaitingForDep(dep) => {
            lpm_dashboard::ServiceStatus::WaitingForDep(dep.clone())
        }
        lpm_runner::orchestrator::ServiceStatus::Ready => lpm_dashboard::ServiceStatus::Ready,
        lpm_runner::orchestrator::ServiceStatus::ReadinessFailed(error) => {
            lpm_dashboard::ServiceStatus::ReadinessFailed(error.clone())
        }
        lpm_runner::orchestrator::ServiceStatus::Crashed(code) => {
            lpm_dashboard::ServiceStatus::Crashed(format!("exit code {code}"))
        }
        lpm_runner::orchestrator::ServiceStatus::Stopped => lpm_dashboard::ServiceStatus::Stopped,
    }
}

/// Determine whether the browser should be opened after readiness check.
///
/// Returns `true` only when the service is ready, the user hasn't disabled
/// browser opening (`--no-open`), and we're not running in CI.
fn should_open_browser(ready: bool, no_open: bool, is_ci: bool) -> bool {
    ready && !no_open && !is_ci
}

/// Detect if running in CI environment.
fn is_ci() -> bool {
    std::env::var("CI").is_ok()
        || std::env::var("CONTINUOUS_INTEGRATION").is_ok()
        || std::env::var("GITHUB_ACTIONS").is_ok()
}

async fn start_ca_cert_server(ca_cert_data: Vec<u8>) -> Result<u16, LpmError> {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|error| LpmError::Network(format!("bind mobile CA bootstrap server: {error}")))?;
    let port = listener
        .local_addr()
        .map_err(|error| LpmError::Network(format!("read CA bootstrap address: {error}")))?
        .port();
    tokio::spawn(serve_ca_cert(listener, Arc::<[u8]>::from(ca_cert_data)));
    Ok(port)
}

async fn serve_ca_cert(listener: tokio::net::TcpListener, ca_cert_data: Arc<[u8]>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const CONNECTION_LIMIT: usize = 16;
    const IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
    let permits = Arc::new(tokio::sync::Semaphore::new(CONNECTION_LIMIT));
    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(conn) => conn,
            Err(_) => break,
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            continue;
        };

        let cert_data = Arc::clone(&ca_cert_data);
        tokio::spawn(async move {
            let _permit = permit;
            let request = async {
                let mut buf = [0u8; 4096];
                if stream.read(&mut buf).await? == 0 {
                    return Ok::<(), std::io::Error>(());
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/x-pem-file\r\n\
                     Content-Disposition: attachment; filename=\"lpm-ca.pem\"\r\n\
                     Content-Length: {}\r\n\
                     Cache-Control: no-store\r\n\
                     Connection: close\r\n\
                     \r\n",
                    cert_data.len()
                );
                stream.write_all(response.as_bytes()).await?;
                stream.write_all(&cert_data).await?;
                stream.flush().await
            };
            let _ = tokio::time::timeout(IO_TIMEOUT, request).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_declined_hosts_cleanup_says_lpms_entries_remain_and_how_to_remove_them() {
        let error = finish_hosts_file_release(
            Ok(()),
            Err(crate::elevation::ElevationError::Declined(
                "Windows elevation was cancelled for the privileged hosts-file helper".into(),
            )),
        )
        .unwrap_err();

        assert_eq!(error.error_code(), "confirmation_declined");
        let message = error.to_string();
        assert!(message.contains("remain in the hosts file"), "{message}");
        assert!(message.contains("`lpm hosts clean`"), "{message}");
    }

    #[test]
    fn a_declined_hosts_cleanup_after_a_failed_session_joins_it_as_a_failed_cleanup() {
        let error = finish_hosts_file_release(
            Err(LpmError::Dev("the dev server exited".into())),
            Err(crate::elevation::ElevationError::Declined(
                "Windows elevation was cancelled for the privileged hosts-file helper".into(),
            )),
        )
        .unwrap_err();

        assert_eq!(error.error_code(), "dev");
        let message = error.to_string();
        assert!(
            message.contains("local hosts file cleanup failed: Windows elevation was cancelled"),
            "{message}"
        );
        assert!(message.contains("`lpm hosts clean`"), "{message}");
    }

    #[test]
    fn tunnel_failure_hints_explain_account_refusals_by_their_code() {
        let refused = LpmError::tunnel_access("plan_required", "Tunnels need a Pro plan");
        let hint = tunnel_failure_hint(&refused).unwrap();
        assert!(hint.contains("lpm dev --domain <domain>"), "{hint}");
        assert!(hint.contains("https://lpm.dev/pricing"), "{hint}");
        assert_eq!(
            tunnel_failure_hint(&LpmError::Tunnel(
                "relay rejected connection: Domain is not claimed by you (domain_not_owned)".into()
            ))
            .as_deref(),
            Some("Run: lpm tunnel claim <domain>")
        );
        assert_eq!(
            tunnel_failure_hint(&LpmError::Tunnel("connection reset".into())),
            None
        );
    }
    use crate::install_state::compute_install_hash;
    use std::collections::HashMap;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn internal_dev_port_excludes_the_explicit_inspector_port() {
        let (public_port, inspector_port) = (30_000..60_000)
            .find_map(|public_port| {
                let public =
                    std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, public_port))
                        .ok()?;
                let inspector_port = public_port.checked_add(1)?;
                let inspector =
                    std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, inspector_port))
                        .ok()?;
                drop(inspector);
                drop(public);
                Some((public_port, inspector_port))
            })
            .expect("two consecutive test ports");

        let selected = find_internal_dev_port_excluding(public_port, Some(inspector_port)).unwrap();

        assert_ne!(selected, inspector_port);
    }

    #[test]
    fn single_service_port_planning_loads_the_manifest_once() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"devDependencies":{"vite":"^7.0.0"}}"#,
        )
        .unwrap();
        let loads = std::cell::Cell::new(0);

        let args =
            single_service_managed_port_args_with(project.path(), "vite", 5174, |directory| {
                loads.set(loads.get() + 1);
                lpm_cert::framework::CommandPortPlanner::load(directory)
            })
            .unwrap();

        assert_eq!(args, ["--port", "5174", "--strictPort"]);
        assert_eq!(loads.get(), 1);
    }

    #[cfg(unix)]
    async fn start_proxy_test_upstream(response: &'static str) -> u16 {
        use axum::Router;
        use axum::routing::get;

        let listener = tokio::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new().fallback(get(move || async move { response })),
            )
            .await
            .unwrap();
        });
        port
    }

    #[cfg(unix)]
    async fn wait_for_test_proxy(socket_path: &Path) {
        for _ in 0..100 {
            if lpm_proxy::send_request_to_path(socket_path, lpm_proxy::ProxyRequest::Status)
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("proxy control socket did not become ready");
    }

    #[cfg(unix)]
    async fn stop_test_proxy(
        socket_path: &Path,
        server: tokio::task::JoinHandle<Result<(), lpm_proxy::ProxyError>>,
    ) {
        let stopped = lpm_proxy::send_request_to_path(socket_path, lpm_proxy::ProxyRequest::Stop)
            .await
            .unwrap();
        assert_eq!(stopped, lpm_proxy::ProxyResponse::Stopped);
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn lan_frontends_with_no_address_to_bind_publish_no_lan_access() {
        let child = LocalTarget::loopback(LocalScheme::Http, 41_873);
        let upstream = lpm_proxy::FrontendUpstream::new(child.clone()).unwrap();

        let (handles, served) = start_lan_frontends(&[], &child, None, &upstream)
            .await
            .unwrap();
        let frontends = DevFrontends {
            child_target: child.clone(),
            local_target: child.clone(),
            network_port: Some(child.port),
            lan_served: served,
            browser_frontend: false,
            upstream: Some(upstream),
            handles,
        };

        assert_eq!(frontends.network_port, Some(child.port));
        assert_eq!(
            frontends.lan_port(),
            None,
            "LAN access was published although no LAN address serves the session"
        );
    }

    #[tokio::test]
    async fn a_bound_lan_frontend_publishes_lan_access() {
        let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let child = LocalTarget {
            address: std::net::Ipv6Addr::LOCALHOST.into(),
            ..LocalTarget::loopback(LocalScheme::Http, port)
        };
        let upstream = lpm_proxy::FrontendUpstream::new(child.clone()).unwrap();

        let (handles, served) =
            start_lan_frontends(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &child, None, &upstream)
                .await
                .unwrap();

        assert!(served);
        assert_eq!(handles.len(), 1);
    }

    #[tokio::test]
    async fn a_child_s_own_lan_listener_is_not_lan_access_lpm_serves() {
        let child = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = child.local_addr().unwrap().port();
        let target = LocalTarget::loopback(LocalScheme::Http, port);
        let upstream = lpm_proxy::FrontendUpstream::new(target.clone()).unwrap();

        let (handles, served) = start_lan_frontends(
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            &target,
            Some(std::process::id()),
            &upstream,
        )
        .await
        .unwrap();

        assert!(handles.is_empty());
        assert!(
            !served,
            "the child's own listener was published as LAN access LPM serves"
        );
        drop(child);
    }

    #[tokio::test]
    async fn a_child_behind_lan_frontends_stays_its_own_browser_target_after_a_restart() {
        let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let before = LocalTarget {
            address: std::net::Ipv6Addr::LOCALHOST.into(),
            ..LocalTarget::loopback(LocalScheme::Http, port)
        };
        let upstream = lpm_proxy::FrontendUpstream::new(before.clone()).unwrap();
        let (handles, _) =
            start_lan_frontends(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &before, None, &upstream)
                .await
                .unwrap();
        let frontends = DevFrontends {
            child_target: before.clone(),
            local_target: before.clone(),
            network_port: Some(port),
            lan_served: true,
            browser_frontend: false,
            upstream: Some(upstream),
            handles,
        };
        let after = LocalTarget {
            address: Ipv4Addr::LOCALHOST.into(),
            base_path: "/app".to_string(),
            ..before.clone()
        };

        assert_eq!(
            frontends.local_target_for(&after),
            after,
            "the preview kept the address the child no longer listens on"
        );
    }

    #[tokio::test]
    async fn mobile_ca_bootstrap_drops_an_idle_connection() {
        use tokio::io::AsyncReadExt;

        let port = start_ca_cert_server(b"test certificate".to_vec())
            .await
            .unwrap();
        let mut stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let mut byte = [0u8; 1];

        let read = tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut byte))
            .await
            .expect("idle bootstrap connection must be closed within the timeout")
            .unwrap();

        assert_eq!(read, 0);
    }

    #[test]
    fn local_proxy_accepts_the_installed_public_endpoint_instead_of_its_backend_port() {
        let config: lpm_runner::lpm_json::LpmJsonConfig = serde_json::from_str(
            r#"{"proxy":{"host":"app.localhost","port":8443,"httpRedirect":false}}"#,
        )
        .unwrap();
        let status: lpm_proxy::ProxyStatus = serde_json::from_value(serde_json::json!({
            "running":true,"pid":42,"httpAddr":null,"httpRedirectAddr":null,
            "tlsAddr":"https://127.0.0.1:9444", "public_tls_addr":"https://127.0.0.1:443",
            "routes":[],"stale":false,"stateError":null
        }))
        .unwrap();
        validate_local_proxy_listener_contract(&config, &status).unwrap();
    }

    #[test]
    fn local_proxy_rejects_a_high_tls_port_that_differs_from_lpm_json() {
        let config = lpm_runner::lpm_json::LpmJsonConfig {
            proxy: Some(lpm_runner::lpm_json::ProxyConfig {
                host: Some("app.localhost".to_string()),
                port: Some(9443),
                http_redirect: Some(false),
            }),
            ..Default::default()
        };
        let status = lpm_proxy::ProxyStatus {
            public_tls_addr: None,
            running: true,
            pid: Some(42),
            http_addr: None,
            http_redirect_addr: None,
            tls_addr: Some("127.0.0.1:10443".to_string()),
            routes: Vec::new(),
            stale: false,
            state_error: None,
        };

        let error = validate_local_proxy_listener_contract(&config, &status).unwrap_err();

        assert!(error.contains("9443"), "got {error}");
        assert!(error.contains("10443"), "got {error}");
    }

    #[test]
    fn local_proxy_accepts_scheme_qualified_tls_listener_status() {
        let config = lpm_runner::lpm_json::LpmJsonConfig {
            proxy: Some(lpm_runner::lpm_json::ProxyConfig {
                host: Some("app.localhost".to_string()),
                port: Some(9443),
                http_redirect: Some(false),
            }),
            ..Default::default()
        };
        let status = lpm_proxy::ProxyStatus {
            public_tls_addr: None,
            running: true,
            pid: Some(42),
            http_addr: None,
            http_redirect_addr: None,
            tls_addr: Some("https://127.0.0.1:9443".to_string()),
            routes: Vec::new(),
            stale: false,
            state_error: None,
        };

        validate_local_proxy_listener_contract(&config, &status).unwrap();
    }

    #[test]
    fn local_proxy_accepts_an_assigned_port_for_an_ephemeral_tls_request() {
        let config = lpm_runner::lpm_json::LpmJsonConfig {
            proxy: Some(lpm_runner::lpm_json::ProxyConfig {
                host: Some("app.localhost".to_string()),
                port: Some(0),
                http_redirect: Some(false),
            }),
            ..Default::default()
        };
        let status = lpm_proxy::ProxyStatus {
            public_tls_addr: None,
            running: true,
            pid: Some(42),
            http_addr: None,
            http_redirect_addr: None,
            tls_addr: Some("127.0.0.1:10443".to_string()),
            routes: Vec::new(),
            stale: false,
            state_error: None,
        };

        validate_local_proxy_listener_contract(&config, &status).unwrap();
    }

    #[test]
    fn local_proxy_accepts_a_disabled_redirect_when_lpm_json_does_not_specify_one() {
        let config = lpm_runner::lpm_json::LpmJsonConfig {
            proxy: Some(lpm_runner::lpm_json::ProxyConfig {
                host: Some("app.localhost".to_string()),
                port: Some(9443),
                http_redirect: None,
            }),
            ..Default::default()
        };
        let status = lpm_proxy::ProxyStatus {
            public_tls_addr: None,
            running: true,
            pid: Some(42),
            http_addr: None,
            http_redirect_addr: None,
            tls_addr: Some("127.0.0.1:9443".to_string()),
            routes: Vec::new(),
            stale: false,
            state_error: None,
        };

        validate_local_proxy_listener_contract(&config, &status).unwrap();
    }

    #[test]
    fn local_proxy_rejects_a_nonstandard_privileged_tls_port_mismatch() {
        let config = lpm_runner::lpm_json::LpmJsonConfig {
            proxy: Some(lpm_runner::lpm_json::ProxyConfig {
                host: Some("app.localhost".to_string()),
                port: Some(444),
                http_redirect: Some(false),
            }),
            ..Default::default()
        };
        let status = lpm_proxy::ProxyStatus {
            public_tls_addr: None,
            running: true,
            pid: Some(42),
            http_addr: None,
            http_redirect_addr: None,
            tls_addr: Some("127.0.0.1:10443".to_string()),
            routes: Vec::new(),
            stale: false,
            state_error: None,
        };

        let error = validate_local_proxy_listener_contract(&config, &status).unwrap_err();

        assert!(error.contains("444"), "got {error}");
        assert!(error.contains("10443"), "got {error}");
    }

    #[test]
    fn local_proxy_rejects_a_redirect_listener_disabled_by_lpm_json() {
        let config = lpm_runner::lpm_json::LpmJsonConfig {
            proxy: Some(lpm_runner::lpm_json::ProxyConfig {
                host: Some("app.localhost".to_string()),
                port: Some(9443),
                http_redirect: Some(false),
            }),
            ..Default::default()
        };
        let status = lpm_proxy::ProxyStatus {
            public_tls_addr: None,
            running: true,
            pid: Some(42),
            http_addr: None,
            http_redirect_addr: Some("127.0.0.1:8080".to_string()),
            tls_addr: Some("127.0.0.1:9443".to_string()),
            routes: Vec::new(),
            stale: false,
            state_error: None,
        };

        let error = validate_local_proxy_listener_contract(&config, &status).unwrap_err();

        assert!(error.contains("redirect"), "got {error}");
        assert!(error.contains("disabled"), "got {error}");
    }

    #[test]
    fn local_proxy_allows_a_forwarded_backend_for_privileged_tls_and_redirect_ports() {
        let config = lpm_runner::lpm_json::LpmJsonConfig {
            services: HashMap::from([(
                "web".to_string(),
                lpm_runner::lpm_json::ServiceConfig {
                    command: "node server.js".to_string(),
                    host: Some("web.localhost".to_string()),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        let status = lpm_proxy::ProxyStatus {
            public_tls_addr: None,
            running: true,
            pid: Some(42),
            http_addr: None,
            http_redirect_addr: Some("127.0.0.1:9080".to_string()),
            tls_addr: Some("127.0.0.1:9443".to_string()),
            routes: Vec::new(),
            stale: false,
            state_error: None,
        };

        validate_local_proxy_listener_contract(&config, &status).unwrap();
    }

    #[cfg(unix)]
    /// Puts a folder where the staged record was, so its commit fails: a
    /// folder can't be renamed over the published record, and unlike a
    /// deleted file the commit doesn't stage it again.
    fn block_staged_dev_session(root: &lpm_common::LpmRoot) {
        let staged = fs::read_dir(root.dev_sessions_dir())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".next"))
            })
            .expect("prepared dev session did not create a staged record");
        fs::remove_file(&staged).unwrap();
        fs::create_dir(&staged).unwrap();
    }

    #[test]
    fn selecting_the_primary_endpoint_preserves_it_for_future_route_rebuilds() {
        let endpoints = lpm_runner::orchestrator::ServiceEndpointMap::from([
            (
                "web".to_string(),
                lpm_runner::dev_endpoint::DevEndpoint {
                    target: LocalTarget::loopback(LocalScheme::Http, 3000),
                    owner_pid: Some(1),
                    owner_identity: None,
                    service: Some("web".to_string()),
                },
            ),
            (
                "api".to_string(),
                lpm_runner::dev_endpoint::DevEndpoint {
                    target: LocalTarget::loopback(LocalScheme::Http, 4000),
                    owner_pid: Some(2),
                    owner_identity: None,
                    service: Some("api".to_string()),
                },
            ),
        ]);

        let selected = endpoints.get("web").cloned().unwrap();

        assert_eq!(selected.target.port, 3000);
        assert_eq!(endpoints.len(), 2);
        assert_eq!(endpoints["web"].target.port, 3000);
    }

    #[tokio::test]
    async fn tunnel_publication_wait_rejects_a_dropped_connection_attempt() {
        let (sender, receiver) = tokio::sync::oneshot::channel::<Result<(), String>>();
        drop(sender);

        let error = wait_for_tunnel_readiness(receiver, std::time::Duration::from_secs(1))
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("stopped before confirming readiness")
        );
    }

    #[tokio::test]
    async fn tunnel_publication_wait_reports_the_connection_failure() {
        let (sender, receiver) = tokio::sync::oneshot::channel::<Result<(), String>>();
        sender
            .send(Err("relay rejected token".to_string()))
            .unwrap();

        let error = wait_for_tunnel_readiness(receiver, std::time::Duration::from_secs(1))
            .await
            .unwrap_err();

        assert!(error.to_string().contains("relay rejected token"));
    }

    /// As the console window closes, the tunnel is asked to stop, and its
    /// task is left to wait for until lpm has released what the session
    /// holds: Windows ends lpm within about five seconds of the close. The
    /// task then still gets to finish, as by storing what it captured.
    #[tokio::test]
    async fn a_closing_window_asks_the_tunnel_to_stop_and_waits_for_it_last() {
        let (boundary, stop_requested, _completion) = TunnelShutdownBoundary::new();
        let finished = Arc::new(AtomicBool::new(false));
        let task_finished = Arc::clone(&finished);
        let tunnel_handle = tokio::spawn(async move {
            let _ = stop_requested.await;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            task_finished.store(true, Ordering::Release);
            Ok(())
        });

        let began = std::time::Instant::now();
        let (result, left) = stop_tunnel_while(Some(tunnel_handle), Some(&boundary), || true).await;
        let returned_after = began.elapsed();
        let finished_before_the_releases = finished.load(Ordering::Acquire);
        let waited = left.wait().await;

        assert!(result.is_ok(), "{result:?}");
        assert!(
            returned_after < std::time::Duration::from_millis(100),
            "waited {returned_after:?} before the releases"
        );
        assert!(!finished_before_the_releases);
        assert!(waited.is_ok(), "{waited:?}");
        assert!(
            finished.load(Ordering::Acquire),
            "the tunnel task was cut short"
        );
    }

    /// A window that closes while lpm waits for the tunnel, as after a
    /// Ctrl+C, ends the wait too.
    #[tokio::test]
    async fn a_window_closing_during_the_tunnel_wait_ends_it() {
        let tunnel_handle = tokio::spawn(std::future::pending::<Result<(), LpmError>>());
        let began = std::time::Instant::now();

        let (result, left) = stop_tunnel_while(Some(tunnel_handle), None, || {
            began.elapsed() > std::time::Duration::from_millis(200)
        })
        .await;

        assert!(result.is_ok(), "{result:?}");
        assert!(
            began.elapsed() < std::time::Duration::from_secs(2),
            "waited {:?}",
            began.elapsed()
        );
        assert!(left.0.is_some());
        left.0.unwrap().abort();
    }

    #[tokio::test]
    async fn tunnel_shutdown_reports_a_panicked_task() {
        let tunnel_handle = tokio::spawn(async {
            panic!("injected tunnel task panic");
        });

        let (result, left) = shutdown_spawned_tunnel(Some(tunnel_handle), None).await;
        assert!(left.0.is_none());
        let error = result.unwrap_err();

        assert!(
            error
                .to_string()
                .contains("tunnel task failed during shutdown")
        );
        assert!(error.to_string().contains("injected tunnel task panic"));
    }

    #[tokio::test]
    async fn failed_multi_service_preparation_closes_inspector_and_flushes_captures() {
        let project = TempDir::new().unwrap();
        let db = lpm_inspect::db::InspectorDb::open(project.path()).unwrap();
        let state = lpm_inspect::state::InspectorState::with_db_pending(db.clone());
        state
            .start_session_immediate(
                "setup-session".to_string(),
                None,
                3000,
                Some("web".to_string()),
            )
            .unwrap();
        state
            .push(lpm_tunnel::webhook::CapturedWebhook {
                id: "queued-before-setup-failure".to_string(),
                timestamp: "2026-08-14T12:00:00Z".to_string(),
                method: "POST".to_string(),
                path: "/hook".to_string(),
                request_headers: HashMap::new(),
                request_body: b"request".to_vec(),
                response_status: 202,
                response_headers: HashMap::new(),
                response_body: b"accepted".to_vec(),
                duration_ms: 1,
                provider: None,
                summary: "queued capture".to_string(),
                signature_diagnostic: None,
                auto_acked: false,
                response_body_incomplete: false,
            })
            .await;
        let inspector = lpm_inspect::start(state.clone(), 0).await.unwrap();
        let inspector_port = inspector.port;

        let error = cleanup_failed_multi_service_preparation(
            LpmError::Dev("injected multi-service preparation failure".to_string()),
            None,
            None,
            None,
            Some(state),
            Some(inspector),
        )
        .await
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("injected multi-service preparation failure")
        );
        assert!(
            db.get_webhook("queued-before-setup-failure")
                .await
                .unwrap()
                .is_some()
        );
        let rebound = lpm_inspect::start(
            lpm_inspect::state::InspectorState::pending(),
            inspector_port,
        )
        .await
        .expect("failed setup cleanup must release the inspector listener");
        rebound.shutdown().await.unwrap();
    }

    #[test]
    fn tunnel_finalization_preserves_primary_and_every_cleanup_failure() {
        let cleanup = combine_tunnel_cleanup_results(
            Err(LpmError::Tunnel("capture task failed".to_string())),
            Err(LpmError::Tunnel("inspector session end failed".to_string())),
        );

        let error = compose_tunnel_runtime_and_cleanup(
            Err(LpmError::Dev("runtime failed".to_string())),
            cleanup,
        )
        .unwrap_err();

        assert_eq!(error.error_code(), "dev", "{error:?}");
        let message = error.to_string();
        assert!(message.contains("runtime failed"), "{message}");
        assert!(message.contains("capture task failed"), "{message}");
        assert!(
            message.contains("inspector session end failed"),
            "{message}"
        );
    }

    #[test]
    fn a_cancelled_prompt_still_exits_130_when_stopping_the_tunnel_also_fails() {
        let tunnel_stop_failed = || Err(LpmError::Tunnel("tunnel task failed".to_string()));

        let stopped =
            combine_tunnel_cleanup_results(Err(LpmError::ExitCode(130)), tunnel_stop_failed())
                .unwrap_err();
        let finalized =
            compose_tunnel_runtime_and_cleanup(Err(LpmError::ExitCode(130)), tunnel_stop_failed())
                .unwrap_err();

        assert!(matches!(stopped, LpmError::ExitCode(130)), "{stopped:?}");
        assert!(
            matches!(finalized, LpmError::ExitCode(130)),
            "{finalized:?}"
        );
    }

    #[test]
    fn a_failed_proxy_rollback_joins_the_primary_error_under_its_code() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let plan_whose_rollback_fails = || {
            let (command_tx, command_rx) = tokio::sync::mpsc::unbounded_channel();
            drop(command_rx);
            PreparedProxyRoutePlan {
                command_tx,
                publication_id: 1,
                finalized: false,
            }
        };

        let failed = rollback_prepared_proxy_after(
            runtime.handle(),
            LpmError::Dev("update LPM dev frontend upstream failed".to_string()),
            Some(plan_whose_rollback_fails()),
        );
        let cancelled = rollback_prepared_proxy_after(
            runtime.handle(),
            LpmError::ExitCode(130),
            Some(plan_whose_rollback_fails()),
        );

        assert_eq!(failed.error_code(), "dev", "{failed:?}");
        assert_eq!(
            failed.to_string(),
            "lpm dev error: update LPM dev frontend upstream failed; restoring local proxy \
             routes also failed: internal error: local proxy route publisher stopped before \
             rollback"
        );
        assert!(
            matches!(cancelled, LpmError::ExitCode(130)),
            "{cancelled:?}"
        );
    }

    #[test]
    fn a_failed_auto_install_keeps_the_install_error_code_and_names_the_step() {
        let failed = auto_install_failure(LpmError::Network("registry unreachable".to_string()));
        let cancelled = auto_install_failure(LpmError::ExitCode(130));
        let interrupted = auto_install_failure(LpmError::Interrupted {
            message: "Install interrupted".to_string(),
            exit_code: 143,
        });

        assert_eq!(failed.error_code(), "network", "{failed:?}");
        assert_eq!(
            failed.to_string(),
            "network error: registry unreachable; auto-install failed; use --no-install to skip \
             dependency installation"
        );
        assert!(
            matches!(cancelled, LpmError::ExitCode(130)),
            "{cancelled:?}"
        );
        assert!(
            matches!(
                interrupted,
                LpmError::Interrupted {
                    ref message,
                    exit_code: 143
                } if message == "Install interrupted"
            ),
            "{interrupted:?}"
        );
    }

    #[tokio::test]
    async fn a_failed_startup_setup_waits_for_the_other_and_drops_the_runtime_download() {
        let https_setup_finished = Arc::new(AtomicBool::new(false));
        let runtime_download_finished = Arc::new(AtomicBool::new(false));

        let result = join_startup_setup(
            async { Err::<(), _>(LpmError::Dev("inspect .env.example failed".to_string())) },
            {
                let finished = Arc::clone(&https_setup_finished);
                async move {
                    tokio::task::spawn_blocking(move || {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                        finished.store(true, Ordering::Release);
                    })
                    .await
                    .unwrap();
                    Ok::<_, LpmError>(())
                }
            },
            {
                let finished = Arc::clone(&runtime_download_finished);
                async move {
                    std::future::pending::<()>().await;
                    finished.store(true, Ordering::Release);
                }
            },
        )
        .await;

        assert!(
            matches!(&result, Err(LpmError::Dev(message)) if message == "inspect .env.example failed"),
            "{result:?}"
        );
        assert!(
            https_setup_finished.load(Ordering::Acquire),
            "the HTTPS setup was detached while it was still running"
        );
        assert!(!runtime_download_finished.load(Ordering::Acquire));
    }

    /// An inspector whose capture database lost its tables after it was
    /// opened, so its every write fails as the disk's would.
    fn inspector_whose_writes_fail(
        project: &Path,
    ) -> (
        lpm_inspect::state::InspectorState,
        lpm_inspect::state::PublishedInspectorSession,
    ) {
        let db = lpm_inspect::db::InspectorDb::open(project).unwrap();
        let state = lpm_inspect::state::InspectorState::with_db(3000, db);
        state
            .start_session_immediate("running".to_string(), None, 3000, None)
            .unwrap();
        let publication = state
            .start_session_reversible(
                "published".to_string(),
                None,
                3000,
                None,
                "https://example.lpm.fyi".to_string(),
            )
            .unwrap();
        rusqlite::Connection::open(project.join(".lpm/inspector.db"))
            .unwrap()
            .execute_batch(
                "PRAGMA foreign_keys=OFF; DROP TABLE requests_fts; DROP TABLE requests; \
                 DROP TABLE pending_sessions; DROP TABLE sessions;",
            )
            .unwrap();
        (state, publication)
    }

    fn ready_publication() -> TunnelReadyPublication {
        TunnelReadyPublication {
            session: lpm_tunnel::TunnelSession {
                tunnel_url: "https://example.lpm.fyi".to_string(),
                domain: "example.lpm.fyi".to_string(),
                session_id: "session".to_string(),
                local_port: 3000,
                plan: None,
                base_domain: None,
                domain_kind: None,
                limits: None,
            },
            local_target_url: "http://127.0.0.1:3000".to_string(),
            tunnel_auth: None,
            usage: None,
        }
    }

    #[tokio::test]
    async fn capture_store_failures_stay_disk_errors_through_dev_s_tunnel_lifecycle() {
        let project = TempDir::new().unwrap();
        let (state, publication) = inspector_whose_writes_fail(project.path());

        let started = prepare_tunnel_connection(&state, &ready_publication())
            .map(drop)
            .unwrap_err();
        let rolled_back = rollback_inspector_session_after(
            LpmError::Io(std::io::Error::other("disk full")),
            Some(publication),
        );
        state
            .push(lpm_tunnel::webhook::CapturedWebhook {
                id: "queued".to_string(),
                timestamp: "2026-08-14T12:00:00Z".to_string(),
                method: "POST".to_string(),
                path: "/hook".to_string(),
                request_headers: HashMap::new(),
                request_body: b"request".to_vec(),
                response_status: 202,
                response_headers: HashMap::new(),
                response_body: b"accepted".to_vec(),
                duration_ms: 1,
                provider: None,
                summary: "queued capture".to_string(),
                signature_diagnostic: None,
                auto_acked: false,
                response_body_incomplete: false,
            })
            .await;
        let finished = finalize_multi_service_tunnel_after(Ok(()), None, Some(state), None)
            .await
            .unwrap_err();

        assert!(
            matches!(&started, LpmError::Io(error) if error.to_string().contains("persist inspector session start")),
            "{started:?}"
        );
        assert!(
            matches!(&rolled_back, LpmError::Io(error) if error.to_string().contains("disk full")
                && error.to_string().contains("restoring the inspector session also failed")),
            "{rolled_back:?}"
        );
        assert!(
            matches!(&finished, LpmError::Io(error) if error.to_string().contains("persist inspector session end")
                && error.to_string().contains("commit captures")),
            "{finished:?}"
        );
    }

    #[test]
    fn a_cleanup_failure_after_another_keeps_the_first_one_s_kind() {
        let io = || {
            LpmError::Io(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                "disk full",
            ))
        };
        let tunnel = || LpmError::Tunnel("relay closed".to_string());

        let disk_first = combine_tunnel_cleanup_results(Err(io()), Err(tunnel())).unwrap_err();
        let tunnel_first = combine_tunnel_cleanup_results(Err(tunnel()), Err(io())).unwrap_err();
        let primary_disk =
            compose_tunnel_runtime_and_cleanup(Err(io()), Err(tunnel())).unwrap_err();

        assert!(
            matches!(&disk_first, LpmError::Io(error) if error.kind() == std::io::ErrorKind::StorageFull
                && error.to_string() == "disk full; relay closed"),
            "{disk_first:?}"
        );
        assert!(
            matches!(&tunnel_first, LpmError::Tunnel(message) if message == "relay closed; disk full"),
            "{tunnel_first:?}"
        );
        assert!(
            matches!(&primary_disk, LpmError::Io(error)
                if error.to_string() == "disk full; tunnel capture cleanup also failed: relay closed"),
            "{primary_disk:?}"
        );
    }

    #[test]
    fn tunnel_shutdown_boundary_returns_only_after_task_acknowledgement() {
        let (boundary, shutdown_rx, completion) = TunnelShutdownBoundary::new();
        let acknowledged = Arc::new(AtomicBool::new(false));
        let task_acknowledged = Arc::clone(&acknowledged);
        let task = std::thread::spawn(move || {
            shutdown_rx.blocking_recv().unwrap();
            task_acknowledged.store(true, Ordering::Release);
            drop(completion);
        });

        boundary.request_and_wait().unwrap();
        task.join().unwrap();

        assert!(acknowledged.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn failed_initial_publication_keeps_runtime_and_tunnel_surfaces_hidden() {
        let home = TempDir::new().unwrap();
        let project = TempDir::new().unwrap();
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_HOME",
            std::ffi::OsString::from(home.path().as_os_str()),
        )]);
        let old_target = LocalTarget::loopback(LocalScheme::Http, 3000);
        let new_target = LocalTarget::loopback(LocalScheme::Http, 4000);
        let endpoint = lpm_runner::dev_endpoint::DevEndpoint {
            target: new_target.clone(),
            owner_pid: Some(42),
            owner_identity: None,
            service: Some("web".to_string()),
        };
        let endpoints = lpm_runner::orchestrator::ServiceEndpointMap::from([(
            "web".to_string(),
            endpoint.clone(),
        )]);
        let prepared_session = lpm_runner::dev_session::PreparedDevSession::prepare(
            lpm_runner::dev_session::DevSessionEndpoint {
                project_dir: project.path(),
                target: new_target.clone(),
                owner_pid: endpoint.owner_pid,
                owner_identity: endpoint.owner_identity.clone(),
                service: endpoint.service.clone(),
                https_active: false,
            },
            None,
        )
        .unwrap();
        let frontend_slot = Arc::new(Mutex::new(None));
        let session_slot = Arc::new(Mutex::new(None));
        let endpoint_slot = Arc::new(Mutex::new(
            lpm_runner::orchestrator::ServiceEndpointMap::new(),
        ));
        let inspector_db = lpm_inspect::db::InspectorDb::open(project.path()).unwrap();
        let inspector = lpm_inspect::state::InspectorState::with_db_for_target(
            old_target.clone(),
            inspector_db,
        );
        let tunnel_target = Arc::new(RwLock::new(old_target.clone()));
        let tunnel_published = Arc::new(AtomicBool::new(false));
        let tunnel_publication = TunnelReadyPublication {
            session: lpm_tunnel::TunnelSession {
                tunnel_url: "https://example.lpm.fyi".to_string(),
                domain: "example.lpm.fyi".to_string(),
                session_id: "session".to_string(),
                local_port: new_target.port,
                plan: None,
                base_domain: None,
                domain_kind: None,
                limits: None,
            },
            local_target_url: new_target.url(),
            tunnel_auth: None,
            usage: None,
        };
        let runtime_handle = tokio::runtime::Handle::current();

        let error = publish_initial_runtime(
            &runtime_handle,
            &endpoint,
            endpoints,
            DevFrontends {
                child_target: new_target.clone(),
                local_target: new_target,
                network_port: None,
                lan_served: false,
                browser_frontend: false,
                upstream: None,
                handles: Vec::new(),
            },
            prepared_session,
            &frontend_slot,
            &session_slot,
            &endpoint_slot,
            Some(&inspector),
            Some(&tunnel_target),
            Some(&tunnel_publication),
            Some(&tunnel_published),
            None,
            || Err(LpmError::Dev("injected publication failure".into())),
        )
        .unwrap_err();

        assert!(error.to_string().contains("injected publication failure"));
        assert!(frontend_slot.lock().unwrap().is_none());
        assert!(session_slot.lock().unwrap().is_none());
        assert!(endpoint_slot.lock().unwrap().is_empty());
        assert_eq!(inspector.local_target(), old_target);
        assert_eq!(*tunnel_target.read().unwrap(), old_target);
        assert!(!tunnel_published.load(Ordering::Acquire));
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_initial_session_commit_keeps_tunnel_publication_hidden() {
        let home = TempDir::new().unwrap();
        let project = TempDir::new().unwrap();
        let root = lpm_common::LpmRoot::from_dir(home.path());
        let socket_path = root.proxy_socket();
        let state_path = root.proxy_state();
        let server_socket = socket_path.clone();
        let server_state = state_path.clone();
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_HOME",
            std::ffi::OsString::from(home.path().as_os_str()),
        )]);
        let server = tokio::spawn(async move {
            lpm_proxy::serve_control_at_path(&server_socket, &server_state).await
        });
        wait_for_test_proxy(&socket_path).await;
        let old_target = LocalTarget::loopback(LocalScheme::Http, 3000);
        let new_target = LocalTarget::loopback(LocalScheme::Http, 4000);
        let endpoint = lpm_runner::dev_endpoint::DevEndpoint {
            target: new_target.clone(),
            owner_pid: None,
            owner_identity: None,
            service: Some("web".to_string()),
        };
        let prepared_session = lpm_runner::dev_session::PreparedDevSession::prepare(
            lpm_runner::dev_session::DevSessionEndpoint {
                project_dir: project.path(),
                target: new_target.clone(),
                owner_pid: None,
                owner_identity: None,
                service: endpoint.service.clone(),
                https_active: false,
            },
            None,
        )
        .unwrap();
        let inspector_db = lpm_inspect::db::InspectorDb::open(project.path()).unwrap();
        let inspector = lpm_inspect::state::InspectorState::with_db_for_target(
            old_target.clone(),
            inspector_db.clone(),
        );
        let tunnel_target = Arc::new(RwLock::new(old_target.clone()));
        let tunnel_published = Arc::new(AtomicBool::new(false));
        let tunnel_publication = TunnelReadyPublication {
            session: lpm_tunnel::TunnelSession {
                tunnel_url: "https://example.lpm.fyi".to_string(),
                domain: "example.lpm.fyi".to_string(),
                session_id: "session".to_string(),
                local_port: new_target.port,
                plan: None,
                base_domain: None,
                domain_kind: None,
                limits: None,
            },
            local_target_url: new_target.url(),
            tunnel_auth: None,
            usage: None,
        };
        let runtime_handle = tokio::runtime::Handle::current();
        let frontend_slot = Arc::new(Mutex::new(None));
        let session_slot = Arc::new(Mutex::new(None));
        let endpoint_slot = Arc::new(Mutex::new(
            lpm_runner::orchestrator::ServiceEndpointMap::new(),
        ));
        let proxy_lease = Arc::new(tokio::sync::Mutex::new(None));
        let proxy_plan = prepare_initial_proxy_route_plan(
            project.path(),
            vec![lpm_runner::local_domains::LocalDomainRoute {
                host: "app.localhost".to_string(),
                upstream: LocalTarget::loopback(LocalScheme::Http, 4000),
                service: Some("web".to_string()),
            }],
            Arc::clone(&proxy_lease),
        )
        .await
        .unwrap();

        let error = tokio::task::block_in_place(|| {
            publish_initial_runtime(
                &runtime_handle,
                &endpoint,
                lpm_runner::orchestrator::ServiceEndpointMap::from([(
                    "web".to_string(),
                    endpoint.clone(),
                )]),
                DevFrontends {
                    child_target: new_target.clone(),
                    local_target: new_target,
                    network_port: None,
                    lan_served: false,
                    browser_frontend: false,
                    upstream: None,
                    handles: Vec::new(),
                },
                prepared_session,
                &frontend_slot,
                &session_slot,
                &endpoint_slot,
                Some(&inspector),
                Some(&tunnel_target),
                Some(&tunnel_publication),
                Some(&tunnel_published),
                Some(proxy_plan),
                || {
                    // Without its folder the record can't be staged again.
                    fs::remove_dir_all(root.dev_sessions_dir()).unwrap();
                    Ok(())
                },
            )
        })
        .unwrap_err();

        assert!(error.to_string().contains("No such file or directory"));
        assert!(inspector.get_tunnel_url().await.is_none());
        assert!(inspector_db.list_sessions(10).await.unwrap().is_empty());
        assert_eq!(inspector.local_target(), old_target);
        assert_eq!(*tunnel_target.read().unwrap(), old_target);
        assert!(!tunnel_published.load(Ordering::Acquire));
        assert!(frontend_slot.lock().unwrap().is_none());
        assert!(session_slot.lock().unwrap().is_none());
        assert!(endpoint_slot.lock().unwrap().is_empty());
        let proxy_snapshot = proxy_route_snapshot(&proxy_lease).await;
        assert!(proxy_snapshot.is_empty(), "{proxy_snapshot:?}");

        release_proxy_lease(&proxy_lease).await.unwrap();
        stop_test_proxy(&socket_path, server).await;
    }

    #[test]
    fn privileged_port_detection() {
        assert!(is_privileged_port(80));
        assert!(is_privileged_port(443));
        assert!(is_privileged_port(1));
        assert!(is_privileged_port(1023));
        assert!(!is_privileged_port(1024));
        assert!(!is_privileged_port(3000));
        assert!(!is_privileged_port(8080));
    }

    #[test]
    fn network_urls_preserve_base_paths_and_bracket_ipv6_addresses() {
        assert_eq!(
            format_network_url("http", "192.0.2.10", false, 5173, "/app/"),
            "http://192.0.2.10:5173/app/"
        );
        assert_eq!(
            format_network_url("https", "2001:db8::1", true, 8443, "/app/"),
            "https://[2001:db8::1]:8443/app/"
        );
    }

    #[test]
    fn is_ci_detects_ci_env() {
        // Verify the function exists and returns bool — value depends on environment
        let _result: bool = is_ci();
    }

    #[test]
    fn first_script_binary_name_detects_plain_framework_entrypoint() {
        assert_eq!(
            first_script_binary_name("next dev --turbo").as_deref(),
            Some("next"),
        );
    }

    #[test]
    fn first_script_binary_name_skips_assignments_and_env_wrappers() {
        assert_eq!(
            first_script_binary_name("NODE_OPTIONS=--trace-warnings cross-env FOO=bar vite --host")
                .as_deref(),
            Some("vite"),
        );
    }

    #[test]
    fn first_script_binary_name_returns_none_for_runtime_commands() {
        assert_eq!(first_script_binary_name("node server.js"), None);
    }

    #[test]
    fn first_script_binary_name_returns_none_for_path_commands() {
        assert_eq!(
            first_script_binary_name("./node_modules/.bin/next dev"),
            None
        );
    }

    #[test]
    fn lan_listener_must_match_the_verified_child_owner() {
        let ip = "192.0.2.10".parse::<IpAddr>().unwrap();
        let rows = vec![lpm_runner::ports::ListeningPort {
            port: 5173,
            address: Some(ip.to_string()),
            address_family: Some(lpm_runner::ports::ListeningAddressFamily::Ipv4),
            pid: Some(200),
            process: Some("unrelated".to_string()),
            command: None,
            cwd: None,
            project_dir: None,
            project: None,
            framework: None,
            uptime: None,
        }];

        assert!(!lan_listener_is_owned_by_child(&rows, ip, 5173, Some(100),));
        assert!(lan_listener_is_owned_by_child(&rows, ip, 5173, Some(200),));
        assert!(!lan_listener_is_owned_by_child(&rows, ip, 5173, None));
    }

    #[test]
    fn ipv6_wildcard_listener_does_not_authenticate_an_ipv4_lan_target() {
        let ip = "192.0.2.10".parse::<IpAddr>().unwrap();
        let rows = vec![lpm_runner::ports::ListeningPort {
            port: 5173,
            address: None,
            address_family: Some(lpm_runner::ports::ListeningAddressFamily::Ipv6),
            pid: Some(200),
            process: Some("node".to_string()),
            command: None,
            cwd: None,
            project_dir: None,
            project: None,
            framework: None,
            uptime: None,
        }];

        assert!(!lan_listener_is_owned_by_child(&rows, ip, 5173, Some(200)));
    }

    #[tokio::test]
    async fn an_https_child_rejects_a_different_requested_public_port() {
        let project = TempDir::new().unwrap();
        let child = LocalTarget::loopback(LocalScheme::Https, 5173);

        let result = start_single_service_frontends(
            project.path(),
            child,
            None,
            true,
            false,
            Some(4000),
            &[],
            None,
        )
        .await;
        let Err(error) = result else {
            panic!("an existing HTTPS child cannot be remapped without a TLS-aware frontend");
        };

        assert!(error.to_string().contains("already serves HTTPS"));
        assert!(error.to_string().contains("5173"));
        assert!(error.to_string().contains("4000"));
    }

    #[tokio::test]
    async fn an_https_child_rejects_lpm_tls_termination_mode() {
        let project = TempDir::new().unwrap();
        let child = LocalTarget::loopback(LocalScheme::Https, 5173);

        let result = start_single_service_frontends(
            project.path(),
            child,
            None,
            true,
            false,
            None,
            &[],
            None,
        )
        .await;
        let Err(error) = result else {
            panic!("LPM TLS termination requires a plain HTTP child");
        };

        assert_eq!(error.error_code(), "dev");
        assert!(error.to_string().contains("already serves HTTPS"));
        assert!(error.to_string().contains("plain HTTP"));
    }

    #[tokio::test]
    async fn an_https_child_does_not_claim_unavailable_lan_forwarding() {
        let project = TempDir::new().unwrap();
        let child = LocalTarget::loopback(LocalScheme::Https, 5173);

        let result = start_single_service_frontends(
            project.path(),
            child,
            None,
            false,
            true,
            None,
            &[],
            None,
        )
        .await;
        let Err(error) = result else {
            panic!("an HTTPS loopback child cannot be advertised on the LAN without forwarding");
        };

        assert!(error.to_string().contains("HTTPS child"));
        assert!(error.to_string().contains("--network"));
    }

    #[tokio::test]
    async fn a_local_domain_route_rejects_an_https_child() {
        let project = TempDir::new().unwrap();
        let routes = vec![lpm_runner::local_domains::LocalDomainRoute {
            host: "app.localhost".to_string(),
            upstream: LocalTarget::loopback(LocalScheme::Https, 5173),
            service: Some("web".to_string()),
        }];

        let Err(error) = prepare_proxy_routes(project.path(), &routes).await else {
            panic!("the local-domain proxy cannot safely forward to a framework HTTPS child");
        };

        assert_eq!(error.error_code(), "dev");
        assert!(error.to_string().contains("requires a plain HTTP child"));
        assert!(error.to_string().contains("https://127.0.0.1:5173/"));
    }

    #[tokio::test]
    async fn https_frontend_fails_when_requested_port_is_already_bound_on_ipv6_loopback() {
        let Ok(ipv6_occupant) =
            tokio::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).await
        else {
            return;
        };
        let occupied_port = ipv6_occupant.local_addr().unwrap().port();

        let (ca_cert, ca_key) = lpm_cert::ca::generate_ca().unwrap();
        let (cert_pem, key_pem) =
            lpm_cert::cert::generate_project_cert(&ca_cert, &ca_key, &[]).unwrap();
        let home = TempDir::new().unwrap();
        let project = TempDir::new().unwrap();
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_HOME",
            std::ffi::OsString::from(home.path().as_os_str()),
        )]);
        let setup = lpm_cert::ensure_https_with_consent(
            project.path(),
            &[],
            lpm_cert::TrustStoreConsent::Decline,
        )
        .unwrap();
        let tls_material = DevTlsMaterial {
            cert_pem: cert_pem.into_bytes().into(),
            key_pem: key_pem.into_bytes().into(),
            _runtime_lease: setup.runtime_lease,
        };
        let child = LocalTarget::loopback(LocalScheme::Http, 5173);

        let result = start_single_service_frontends(
            project.path(),
            child,
            None,
            true,
            false,
            Some(occupied_port),
            &[],
            Some(&tls_material),
        )
        .await;
        drop(ipv6_occupant);

        let Err(error) = result else {
            panic!(
                "HTTPS frontend must fail when requested port {occupied_port} is already taken on [::1]"
            );
        };
        let msg = error.to_string();
        assert!(
            msg.contains("bind LPM HTTPS frontend")
                && msg.contains(&occupied_port.to_string())
                && msg.contains("in use"),
            "expected port-in-use error naming {occupied_port}, got: {msg}"
        );
    }

    #[test]
    fn vite_allowed_hosts_normalizes_casing_wildcards_versions_and_per_service_scope() {
        assert_eq!(
            normalize_vite_allowed_host("Shop.TEST."),
            Some("shop.test".to_string())
        );
        assert_eq!(
            normalize_vite_allowed_host("*.App.Test"),
            Some(".app.test".to_string())
        );
        assert_eq!(normalize_vite_allowed_host("app.localhost"), None);
        assert_eq!(normalize_vite_allowed_host("127.0.0.1"), None);

        assert!(!vite_version_supports_comma_allowed_hosts("6.3.1"));
        assert!(!vite_version_supports_comma_allowed_hosts("7.0.0"));
        assert!(!vite_version_supports_comma_allowed_hosts("8.0.16"));
        assert!(vite_version_supports_comma_allowed_hosts("8.1.0"));
        assert!(vite_version_supports_comma_allowed_hosts("8.1.6"));
        assert!(vite_version_supports_comma_allowed_hosts("8.1.7"));
        assert!(vite_version_supports_comma_allowed_hosts("8.2.0-beta.1"));

        // Vite < 8.1.0 injects only the primary host and reports extras for a hint.
        let (injected, uncovered) = plan_vite_allowed_hosts(
            &[
                "Shop.TEST".to_string(),
                "app.localhost".to_string(),
                "*.Api.Test".to_string(),
                "shop.test".to_string(),
            ],
            false,
        );
        assert_eq!(injected.as_deref(), Some("shop.test"));
        assert_eq!(uncovered, vec![".api.test".to_string()]);
        let hint = vite_uncovered_hosts_hint(&uncovered).expect("uncovered hint");
        assert!(
            hint.contains("8.1.0") && hint.contains("\".api.test\""),
            "{hint}"
        );

        // Vite >= 8.1.0 supports comma-joined hosts with no uncovered extras.
        let (injected_v8, uncovered_v8) =
            plan_vite_allowed_hosts(&["Shop.TEST".to_string(), "*.Api.Test".to_string()], true);
        assert_eq!(injected_v8.as_deref(), Some("shop.test,.api.test"));
        assert!(uncovered_v8.is_empty());

        // Single-service --network with no explicit --host injects the mDNS .local host.
        let single_dir = TempDir::new().unwrap();
        std::fs::write(
            single_dir.path().join("package.json"),
            r#"{"devDependencies":{"vite":"^7.0.0"},"scripts":{"dev":"vite"}}"#,
        )
        .unwrap();
        let single_planner = lpm_cert::framework::CommandPortPlanner::load(single_dir.path());
        let (mdns_only, mdns_uncovered) = plan_single_service_vite_allowed_hosts(
            single_dir.path(),
            &single_planner,
            Some("vite"),
            None,
            &[],
            Some("workstation.local"),
        );
        assert_eq!(mdns_only.as_deref(), Some("workstation.local"));
        assert!(mdns_uncovered.is_empty());

        // Explicit --host takes precedence over .local on Vite < 8.1.0, and .local appears in hint.
        let (explicit_first, extra_mdns) = plan_single_service_vite_allowed_hosts(
            single_dir.path(),
            &single_planner,
            Some("vite"),
            Some("shop.test"),
            &[],
            Some("workstation.local"),
        );
        assert_eq!(explicit_first.as_deref(), Some("shop.test"));
        assert_eq!(extra_mdns, vec!["workstation.local".to_string()]);

        // Multi-service projects scope each Vite service to its own host only,
        // and detect workspace-root-installed Vite services running from a subdirectory cwd.
        let dir = TempDir::new().unwrap();
        let web_dir = dir.path().join("web");
        let admin_dir = dir.path().join("admin");
        let api_dir = dir.path().join("api");
        let root_vite_pkg = dir.path().join("node_modules/vite");
        std::fs::create_dir_all(&web_dir).unwrap();
        std::fs::create_dir_all(&admin_dir).unwrap();
        std::fs::create_dir_all(&api_dir).unwrap();
        std::fs::create_dir_all(&root_vite_pkg).unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"mono","workspaces":["web","admin","api"],"scripts":{"dev":"vite"},"devDependencies":{"vite":"^8.1.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            root_vite_pkg.join("package.json"),
            r#"{"name":"vite","version":"8.1.0"}"#,
        )
        .unwrap();
        // `web` has no `vite` dependency of its own — it inherits Vite from the workspace root.
        std::fs::write(
            web_dir.join("package.json"),
            r#"{"name":"web","scripts":{"dev":"vite"}}"#,
        )
        .unwrap();
        std::fs::write(
            admin_dir.join("package.json"),
            r#"{"devDependencies":{"vite":"^7.0.0"}}"#,
        )
        .unwrap();
        // `api` defines its own non-Vite `dev` script, so root `"dev": "vite"` must not leak into it.
        std::fs::write(
            api_dir.join("package.json"),
            r#"{"dependencies":{"express":"^4.0.0"},"scripts":{"dev":"node server.js"}}"#,
        )
        .unwrap();

        let mut services = HashMap::new();
        services.insert(
            "web".to_string(),
            lpm_runner::lpm_json::ServiceConfig {
                command: "npm run dev".to_string(),
                cwd: Some("web".to_string()),
                host: Some("Web.TEST".to_string()),
                primary: true,
                ..Default::default()
            },
        );
        services.insert(
            "admin".to_string(),
            lpm_runner::lpm_json::ServiceConfig {
                command: "vite".to_string(),
                cwd: Some("admin".to_string()),
                host: Some("*.Admin.TEST".to_string()),
                ..Default::default()
            },
        );
        services.insert(
            "api".to_string(),
            lpm_runner::lpm_json::ServiceConfig {
                command: "npm run dev".to_string(),
                cwd: Some("api".to_string()),
                host: Some("api.test".to_string()),
                ..Default::default()
            },
        );
        let cfg = lpm_runner::lpm_json::LpmJsonConfig {
            services,
            ..Default::default()
        };
        let root_planner = lpm_cert::framework::CommandPortPlanner::load(dir.path());
        let (per_service, svc_uncovered) = plan_services_vite_allowed_hosts(
            dir.path(),
            &root_planner,
            &cfg,
            None,
            Some("workstation.local"),
        );
        assert!(svc_uncovered.is_empty());
        assert_eq!(
            per_service.get("web"),
            Some(&vec![(
                VITE_ALLOWED_HOSTS_ENV.to_string(),
                "web.test,workstation.local".to_string()
            )]),
            "workspace-root Vite 8.1.0 service in subdir cwd must receive its own host plus primary mDNS host"
        );
        assert_eq!(
            per_service.get("admin"),
            Some(&vec![(
                VITE_ALLOWED_HOSTS_ENV.to_string(),
                ".admin.test".to_string()
            )])
        );
        assert!(
            !per_service.contains_key("api"),
            "non-Vite sibling service must not be misdetected as Vite via workspace root"
        );

        // HTTPS + --network cert SAN planning includes the .local mDNS hostname alongside LAN IPs.
        let net_info = lpm_network::NetworkInfo {
            addresses: vec![lpm_network::NetworkAddress {
                ip: "192.168.1.42".to_string(),
                interface_name: "en0".to_string(),
                interface_type: lpm_network::InterfaceType::WiFi,
                is_preferred: true,
                is_ipv6: false,
            }],
            primary: None,
            qr_code: String::new(),
            warnings: Vec::new(),
        };
        assert_eq!(
            collect_network_cert_san_candidates(
                &net_info,
                true,
                Some("workstation.local".to_string())
            ),
            vec!["192.168.1.42".to_string(), "workstation.local".to_string()]
        );

        // Unknown and Vite frameworks do not emit generic allowedHosts warnings.
        assert!(
            framework_origin_host_hint(
                &lpm_cert::framework::Framework::Unknown,
                None,
                Some("shop.test"),
                &[]
            )
            .is_none()
        );
        assert!(
            framework_origin_host_hint(
                &lpm_cert::framework::Framework::Vite,
                None,
                Some("shop.test"),
                &[]
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn https_frontend_propagates_unexpected_ipv6_bind_error_in_explicit_and_auto_port_modes()
    {
        let explicit_err = bind_https_frontend_listeners_with(
            8443,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            |_addr, port| async move { Ok((port, port)) },
            |_port| async move { Err(std::io::Error::other("too many open files")) },
        )
        .await
        .expect_err("unexpected IPv6 bind error must fail in explicit-port mode");
        assert!(
            explicit_err.to_string().contains("too many open files"),
            "{explicit_err}"
        );

        let auto_err = bind_https_frontend_listeners_with(
            0,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            |_addr, _port| async move { Ok((41_000u16, 41_000u16)) },
            |_port| async move { Err(std::io::Error::other("too many open files")) },
        )
        .await
        .expect_err("unexpected IPv6 bind error must fail in auto-port mode");
        assert!(
            auto_err.to_string().contains("too many open files"),
            "{auto_err}"
        );
    }

    #[tokio::test]
    async fn https_frontend_auto_port_fails_when_ipv6_retries_exhaust_with_addr_in_use() {
        let mut next_port = 40_000u16;
        let err = bind_https_frontend_listeners_with(
            0,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            |_addr, _port| {
                let p = next_port;
                next_port += 1;
                async move { Ok((p, p)) }
            },
            |_port| async move { Err(std::io::Error::from(std::io::ErrorKind::AddrInUse)) },
        )
        .await
        .expect_err("exhausted IPv6 AddrInUse retries must fail rather than returning a contested IPv4-only listener");
        assert!(
            err.to_string().contains("bind LPM HTTPS frontend"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn ipv6_bind_fallback_allows_unavailable_family_and_permission_denied_but_not_addr_in_use() {
        assert!(!ipv6_bind_fallback_allowed(&std::io::Error::from(
            std::io::ErrorKind::AddrInUse
        )));
        assert!(ipv6_bind_fallback_allowed(&std::io::Error::from(
            std::io::ErrorKind::AddrNotAvailable
        )));
        assert!(ipv6_bind_fallback_allowed(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
        for winsock_code in [10043, 10046, 10047, 10049] {
            assert!(
                ipv6_bind_fallback_allowed(&std::io::Error::from_raw_os_error(winsock_code)),
                "Winsock code {winsock_code} must allow IPv4 fallback"
            );
        }
    }

    #[test]
    fn dev_host_flag_requires_https_and_rejects_invalid_hostnames() {
        assert!(validate_dev_host_flag(None, false).is_ok());
        assert!(validate_dev_host_flag(Some("shop.test"), true).is_ok());
        assert!(validate_dev_host_flag(Some("app.localhost"), true).is_ok());

        for bad in ["", "bad host", "http://x"] {
            let err = validate_dev_host_flag(Some(bad), true).unwrap_err();
            assert!(
                err.to_string().contains("not a valid host name"),
                "expected invalid host error for `{bad}`, got: {err}"
            );
        }

        let err = validate_dev_host_flag(Some("shop.test"), false).unwrap_err();
        assert!(
            err.to_string().contains("requires `--https`"),
            "expected --https requirement error, got: {err}"
        );
    }

    #[test]
    fn nextjs_allowed_dev_origins_hint_names_lan_and_custom_hosts_but_skips_localhost() {
        assert!(
            nextjs_allowed_dev_origins_hint(None, Some("app.localhost"), &[]).is_none(),
            "*.localhost needs no allowedDevOrigins config"
        );
        let hint =
            nextjs_allowed_dev_origins_hint(None, Some("shop.test"), &["api.test".to_string()])
                .expect("custom hosts should produce allowedDevOrigins hint");
        assert!(hint.contains("allowedDevOrigins"), "{hint}");
        assert!(hint.contains("\"shop.test\""), "{hint}");
        assert!(hint.contains("\"api.test\""), "{hint}");
    }

    #[tokio::test]
    async fn dev_with_untrusted_ca_and_proxy_host_does_not_start_proxy_daemon_before_consent() {
        let home = TempDir::new().unwrap();
        let project = TempDir::new().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0","scripts":{"dev":"node -e \"\""}}"#,
        )
        .unwrap();
        std::fs::write(
            project.path().join("lpm.json"),
            r#"{"proxy":{"host":"app.localhost","port":42977,"httpRedirect":false}}"#,
        )
        .unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", home.path().as_os_str().to_owned()),
            ("LPM_HOME", home.path().join(".lpm").into_os_string()),
        ]);
        let client = lpm_registry::RegistryClient::new();

        let err = run(
            &client,
            project.path(),
            Vec::new(),
            false,
            false,
            false,
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            None,
            true,
            DevDepsCheckFlags {
                no_install: true,
                no_verify_deps: true,
                no_env_check: true,
                json_output: true,
                ..Default::default()
            },
            false,
            false,
            None,
            false,
            true,
            None,
            false,
            false,
        )
        .await
        .expect_err("non-TTY untrusted CA without --yes must fail before starting proxy");

        assert_eq!(
            err.error_code(),
            "confirmation_required",
            "unexpected error: {err}"
        );
        let status = lpm_proxy::status().await.unwrap();
        assert!(
            !status.running,
            "proxy daemon must not be left running when dev fails before starting"
        );
    }

    #[test]
    fn single_service_port_leases_keep_https_public_port_until_frontends_bind_and_hold_on_slow_startup()
     {
        let public_port = lpm_runner::ports::find_available_port(43_000).unwrap();
        let internal_port = lpm_runner::ports::find_available_port(public_port + 1).unwrap();
        let public_lease = lpm_runner::ports::try_reserve_port(public_port)
            .unwrap()
            .expect("public port lease");
        let internal_lease = lpm_runner::ports::try_reserve_port(internal_port)
            .unwrap()
            .expect("internal port lease");

        let mut leases = SingleServicePortLeases::new(Some(public_lease), Some(internal_lease));

        // Under --https, once the child binds its internal port, the internal
        // lease is released while the public HTTPS port stays reserved until
        // the public frontend listener binds.
        leases.release_after_child_bound(true);
        let reacquired_internal = lpm_runner::ports::try_reserve_port(internal_port)
            .unwrap()
            .expect("internal port lease should be released after child binds");
        drop(reacquired_internal);
        assert!(
            lpm_runner::ports::try_reserve_port(public_port)
                .unwrap()
                .is_none(),
            "public HTTPS port lease must remain held until frontends bind"
        );
        // Because PortLease is a lockfile reservation, binding the public port
        // succeeds while the lease is still held.
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, public_port))
            .expect("lockfile port lease must not block binding the public port");
        leases.release_after_frontends_bound();
        drop(listener);
        let reacquired_public = lpm_runner::ports::try_reserve_port(public_port)
            .unwrap()
            .expect("public port lease should be released after frontends bind");
        drop(reacquired_public);

        // Plain HTTP slow startup (`Ok(None)`): neither release hook runs, so
        // the port stays leased until `leases` drops on child exit.
        let slow_lease = lpm_runner::ports::try_reserve_port(public_port)
            .unwrap()
            .expect("slow startup port lease");
        let slow_leases = SingleServicePortLeases::new(Some(slow_lease), None);
        assert!(
            lpm_runner::ports::try_reserve_port(public_port)
                .unwrap()
                .is_none(),
            "port lease must stay held while a slow child is still starting"
        );
        drop(slow_leases);
        let after_exit = lpm_runner::ports::try_reserve_port(public_port)
            .unwrap()
            .expect("port lease must be released when the child exits");
        drop(after_exit);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn preparing_proxy_routes_keeps_the_candidate_generation_hidden() {
        let home = TempDir::new().unwrap();
        let project = TempDir::new().unwrap();
        let root = lpm_common::LpmRoot::from_dir(home.path());
        let socket_path = root.proxy_socket();
        let state_path = root.proxy_state();
        let server_socket = socket_path.clone();
        let server_state = state_path.clone();
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_HOME",
            std::ffi::OsString::from(home.path().as_os_str()),
        )]);
        let server = tokio::spawn(async move {
            lpm_proxy::serve_control_at_path(&server_socket, &server_state).await
        });
        wait_for_test_proxy(&socket_path).await;

        let proxy_lease = Arc::new(tokio::sync::Mutex::new(None));
        let route = |port| lpm_runner::local_domains::LocalDomainRoute {
            host: "app.localhost".to_string(),
            upstream: LocalTarget::loopback(LocalScheme::Http, port),
            service: Some("web".to_string()),
        };
        register_proxy_route_plan(project.path(), vec![route(3000)], Arc::clone(&proxy_lease))
            .await
            .unwrap();

        let candidate =
            prepare_proxy_route_plan(project.path(), vec![route(4000)], Arc::clone(&proxy_lease))
                .await
                .unwrap();
        let listed = lpm_proxy::send_request_to_path(&socket_path, lpm_proxy::ProxyRequest::List)
            .await
            .unwrap();
        let lpm_proxy::ProxyResponse::Routes { routes } = listed else {
            panic!("expected proxy route listing");
        };

        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].upstream_port, 3000);

        candidate.rollback().await.unwrap();
        release_proxy_lease(&proxy_lease).await.unwrap();
        stop_test_proxy(&socket_path, server).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn committed_proxy_routes_restore_the_previous_generation_before_acceptance() {
        let home = TempDir::new().unwrap();
        let project = TempDir::new().unwrap();
        let root = lpm_common::LpmRoot::from_dir(home.path());
        let socket_path = root.proxy_socket();
        let state_path = root.proxy_state();
        let server_socket = socket_path.clone();
        let server_state = state_path.clone();
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_HOME",
            std::ffi::OsString::from(home.path().as_os_str()),
        )]);
        let server = tokio::spawn(async move {
            lpm_proxy::serve_control_at_path(&server_socket, &server_state).await
        });
        wait_for_test_proxy(&socket_path).await;

        let proxy_lease = Arc::new(tokio::sync::Mutex::new(None));
        let route = |port| lpm_runner::local_domains::LocalDomainRoute {
            host: "app.localhost".to_string(),
            upstream: LocalTarget::loopback(LocalScheme::Http, port),
            service: Some("web".to_string()),
        };
        register_proxy_route_plan(project.path(), vec![route(3000)], Arc::clone(&proxy_lease))
            .await
            .unwrap();
        let published =
            prepare_proxy_route_plan(project.path(), vec![route(4000)], Arc::clone(&proxy_lease))
                .await
                .unwrap()
                .commit_reversible()
                .await
                .unwrap();

        assert_eq!(
            proxy_route_snapshot(&proxy_lease).await[0].upstream_port,
            4000
        );
        published.rollback().await.unwrap();
        assert_eq!(
            proxy_route_snapshot(&proxy_lease).await[0].upstream_port,
            3000
        );

        release_proxy_lease(&proxy_lease).await.unwrap();
        stop_test_proxy(&socket_path, server).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rolling_back_proxy_routes_keeps_the_previous_bridge_reachable() {
        let home = TempDir::new().unwrap();
        let project = TempDir::new().unwrap();
        let root = lpm_common::LpmRoot::from_dir(home.path());
        let socket_path = root.proxy_socket();
        let state_path = root.proxy_state();
        let server_socket = socket_path.clone();
        let server_state = state_path.clone();
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_HOME",
            std::ffi::OsString::from(home.path().as_os_str()),
        )]);
        let server = tokio::spawn(async move {
            lpm_proxy::serve_control_at_path(&server_socket, &server_state).await
        });
        wait_for_test_proxy(&socket_path).await;

        let old_port = start_proxy_test_upstream("old generation").await;
        let new_port = start_proxy_test_upstream("new generation").await;
        let proxy_lease = Arc::new(tokio::sync::Mutex::new(None));
        register_proxy_route_plan(
            project.path(),
            vec![lpm_runner::local_domains::LocalDomainRoute {
                host: "app.localhost".to_string(),
                upstream: LocalTarget {
                    scheme: LocalScheme::Http,
                    address: std::net::Ipv6Addr::LOCALHOST.into(),
                    port: old_port,
                    base_path: "/old".to_string(),
                    any_loopback_family: false,
                },
                service: Some("web".to_string()),
            }],
            Arc::clone(&proxy_lease),
        )
        .await
        .unwrap();

        let plan = prepare_proxy_route_plan(
            project.path(),
            vec![lpm_runner::local_domains::LocalDomainRoute {
                host: "app.localhost".to_string(),
                upstream: LocalTarget {
                    scheme: LocalScheme::Http,
                    address: std::net::Ipv6Addr::LOCALHOST.into(),
                    port: new_port,
                    base_path: "/new".to_string(),
                    any_loopback_family: false,
                },
                service: Some("web".to_string()),
            }],
            Arc::clone(&proxy_lease),
        )
        .await
        .unwrap();

        plan.rollback().await.unwrap();
        let old_bridge_port = proxy_route_snapshot(&proxy_lease).await[0].upstream_port;
        let response = reqwest::get(format!("http://127.0.0.1:{old_bridge_port}/health"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();

        assert_eq!(response, "old generation");
        drop(proxy_lease);
        for _ in 0..100 {
            let listed =
                lpm_proxy::send_request_to_path(&socket_path, lpm_proxy::ProxyRequest::List)
                    .await
                    .unwrap();
            if listed == (lpm_proxy::ProxyResponse::Routes { routes: Vec::new() }) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        stop_test_proxy(&socket_path, server).await;
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_proxy_replacement_rolls_back_before_the_next_request() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        async fn read_request(
            lines: &mut tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
        ) -> lpm_proxy::ProxyRequest {
            let line = lines.next_line().await.unwrap().unwrap();
            serde_json::from_str(&line).unwrap()
        }

        async fn write_response(
            writer: &mut tokio::net::unix::OwnedWriteHalf,
            response: &lpm_proxy::ProxyResponse,
        ) {
            let mut encoded = serde_json::to_vec(response).unwrap();
            encoded.push(b'\n');
            writer.write_all(&encoded).await.unwrap();
            writer.flush().await.unwrap();
        }

        let home = TempDir::new().unwrap();
        let project = TempDir::new().unwrap();
        let root = lpm_common::LpmRoot::from_dir(home.path());
        let socket_path = root.proxy_socket();
        std::fs::create_dir_all(socket_path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let (replacement_applied_tx, replacement_applied_rx) = tokio::sync::oneshot::channel();
        let (allow_response_tx, allow_response_rx) = tokio::sync::oneshot::channel();
        let (rollback_applied_tx, rollback_applied_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();

            let lpm_proxy::ProxyRequest::RegisterStagedLease { .. } =
                read_request(&mut lines).await
            else {
                panic!("expected a staged connection-backed lease registration");
            };
            let lease_id = lpm_proxy::RouteLeaseId::from_raw(1);
            write_response(
                &mut writer,
                &lpm_proxy::ProxyResponse::Registered { lease_id },
            )
            .await;

            let lpm_proxy::ProxyRequest::Stage {
                lease_id: initial_lease,
                publication_id: initial_publication,
                routes: old_routes,
            } = read_request(&mut lines).await
            else {
                panic!("expected the initial staged routes");
            };
            assert_eq!(initial_lease, lease_id);
            write_response(
                &mut writer,
                &lpm_proxy::ProxyResponse::Staged {
                    publication_id: initial_publication,
                },
            )
            .await;
            let lpm_proxy::ProxyRequest::Commit {
                lease_id: initial_commit_lease,
                publication_id: initial_commit,
            } = read_request(&mut lines).await
            else {
                panic!("expected the initial publication commit");
            };
            assert_eq!(initial_commit_lease, lease_id);
            assert_eq!(initial_commit, initial_publication);
            write_response(
                &mut writer,
                &lpm_proxy::ProxyResponse::Committed {
                    publication_id: initial_publication,
                },
            )
            .await;

            let lpm_proxy::ProxyRequest::Stage {
                lease_id: candidate_lease,
                publication_id: candidate_publication,
                routes: candidate_routes,
            } = read_request(&mut lines).await
            else {
                panic!("expected the candidate stage");
            };
            assert_eq!(candidate_lease, lease_id);
            assert_ne!(candidate_routes, old_routes);
            replacement_applied_tx.send(()).unwrap();
            allow_response_rx.await.unwrap();
            write_response(
                &mut writer,
                &lpm_proxy::ProxyResponse::Staged {
                    publication_id: candidate_publication,
                },
            )
            .await;

            let lpm_proxy::ProxyRequest::Rollback {
                lease_id: rollback_lease_id,
                publication_id: rollback_publication,
            } = read_request(&mut lines).await
            else {
                panic!("expected cancellation rollback before another request");
            };
            assert_eq!(rollback_lease_id, lease_id);
            assert_eq!(rollback_publication, candidate_publication);
            write_response(
                &mut writer,
                &lpm_proxy::ProxyResponse::RolledBack {
                    publication_id: candidate_publication,
                },
            )
            .await;
            rollback_applied_tx.send(()).unwrap();

            let lpm_proxy::ProxyRequest::Stage { .. } = read_request(&mut lines).await else {
                panic!("expected the stage after cancellation rollback");
            };
            write_response(
                &mut writer,
                &lpm_proxy::ProxyResponse::Error {
                    message: "injected replacement rejection".to_string(),
                },
            )
            .await;

            let lpm_proxy::ProxyRequest::Release {
                lease_id: released_lease,
            } = read_request(&mut lines).await
            else {
                panic!("expected lease release after the rejected stage");
            };
            assert_eq!(released_lease, lease_id);
            write_response(
                &mut writer,
                &lpm_proxy::ProxyResponse::Released { removed: 1 },
            )
            .await;
        });
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_HOME",
            std::ffi::OsString::from(home.path().as_os_str()),
        )]);

        let old_port = start_proxy_test_upstream("old generation").await;
        let new_port = start_proxy_test_upstream("candidate generation").await;
        let rejected_port = start_proxy_test_upstream("rejected generation").await;
        let proxy_lease = Arc::new(tokio::sync::Mutex::new(None));
        let route = |port, base_path: &str| lpm_runner::local_domains::LocalDomainRoute {
            host: "app.localhost".to_string(),
            upstream: LocalTarget {
                scheme: LocalScheme::Http,
                address: std::net::Ipv6Addr::LOCALHOST.into(),
                port,
                base_path: base_path.to_string(),
                any_loopback_family: false,
            },
            service: Some("web".to_string()),
        };
        register_proxy_route_plan(
            project.path(),
            vec![route(old_port, "/old")],
            Arc::clone(&proxy_lease),
        )
        .await
        .unwrap();

        let replacement_project = project.path().to_path_buf();
        let replacement_lease = Arc::clone(&proxy_lease);
        let replacement = tokio::spawn(async move {
            prepare_proxy_route_plan(
                &replacement_project,
                vec![route(new_port, "/candidate")],
                replacement_lease,
            )
            .await
        });
        replacement_applied_rx.await.unwrap();
        replacement.abort();
        let _ = replacement.await;
        allow_response_tx.send(()).unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(1), rollback_applied_rx)
            .await
            .expect("cancelled replacement did not roll back the daemon route")
            .unwrap();
        let Err(error) = prepare_proxy_route_plan(
            project.path(),
            vec![route(rejected_port, "/rejected")],
            Arc::clone(&proxy_lease),
        )
        .await
        else {
            panic!("the daemon rejection must not consume a stale replacement response");
        };

        assert!(error.to_string().contains("injected replacement rejection"));
        release_proxy_lease(&proxy_lease).await.unwrap();
        server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_primary_publication_keeps_every_runtime_surface_on_the_old_generation() {
        let home = TempDir::new().unwrap();
        let project = TempDir::new().unwrap();
        let root = lpm_common::LpmRoot::from_dir(home.path());
        let socket_path = root.proxy_socket();
        let state_path = root.proxy_state();
        let server_socket = socket_path.clone();
        let server_state = state_path.clone();
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_HOME",
            std::ffi::OsString::from(home.path().as_os_str()),
        )]);
        let server = tokio::spawn(async move {
            lpm_proxy::serve_control_at_path(&server_socket, &server_state).await
        });
        wait_for_test_proxy(&socket_path).await;

        let old_port = start_proxy_test_upstream("old generation").await;
        let new_port = start_proxy_test_upstream("new generation").await;
        let old_target = LocalTarget {
            scheme: LocalScheme::Http,
            address: std::net::Ipv6Addr::LOCALHOST.into(),
            port: old_port,
            base_path: "/old".to_string(),
            any_loopback_family: false,
        };
        let new_target = LocalTarget {
            scheme: LocalScheme::Http,
            address: std::net::Ipv6Addr::LOCALHOST.into(),
            port: new_port,
            base_path: "/new".to_string(),
            any_loopback_family: false,
        };
        let proxy_lease = Arc::new(tokio::sync::Mutex::new(None));
        register_proxy_route_plan(
            project.path(),
            vec![lpm_runner::local_domains::LocalDomainRoute {
                host: "app.localhost".to_string(),
                upstream: old_target.clone(),
                service: Some("web".to_string()),
            }],
            Arc::clone(&proxy_lease),
        )
        .await
        .unwrap();
        let proxy_plan = prepare_proxy_route_plan(
            project.path(),
            vec![lpm_runner::local_domains::LocalDomainRoute {
                host: "app.localhost".to_string(),
                upstream: new_target.clone(),
                service: Some("web".to_string()),
            }],
            Arc::clone(&proxy_lease),
        )
        .await
        .unwrap();

        let old_endpoint = lpm_runner::dev_endpoint::DevEndpoint {
            target: old_target.clone(),
            owner_pid: None,
            owner_identity: None,
            service: Some("web".to_string()),
        };
        let new_endpoint = lpm_runner::dev_endpoint::DevEndpoint {
            target: new_target.clone(),
            owner_pid: None,
            owner_identity: None,
            service: Some("web".to_string()),
        };
        let old_session = lpm_runner::dev_session::DevSessionLease::register(
            lpm_runner::dev_session::DevSessionEndpoint {
                project_dir: project.path(),
                target: old_target.clone(),
                owner_pid: None,
                owner_identity: None,
                service: Some("web".to_string()),
                https_active: false,
            },
            None,
        )
        .unwrap();
        let frontend_slot = Arc::new(Mutex::new(Some(DevFrontends {
            child_target: old_target.clone(),
            local_target: old_target.clone(),
            network_port: None,
            lan_served: false,
            browser_frontend: false,
            upstream: None,
            handles: Vec::new(),
        })));
        let dev_session_slot = Arc::new(Mutex::new(Some(old_session)));
        let service_endpoint_slot = Arc::new(Mutex::new(
            lpm_runner::orchestrator::ServiceEndpointMap::from([("web".to_string(), old_endpoint)]),
        ));
        let prepare_session = || {
            assert!(
                dev_session_slot.try_lock().is_err(),
                "the restart record was staged outside the session lock a tunnel republish takes"
            );
            let prepared = lpm_runner::dev_session::PreparedDevSession::prepare(
                lpm_runner::dev_session::DevSessionEndpoint {
                    project_dir: project.path(),
                    target: new_target.clone(),
                    owner_pid: None,
                    owner_identity: None,
                    service: Some("web".to_string()),
                    https_active: false,
                },
                None,
            )?;
            block_staged_dev_session(&root);
            Ok(prepared)
        };
        let inspector = lpm_inspect::state::InspectorState::new_for_target(old_target.clone());
        let tunnel_target = Arc::new(RwLock::new(old_target.clone()));
        let runtime_handle = tokio::runtime::Handle::current();

        let error = tokio::task::block_in_place(|| {
            publish_primary_endpoint(
                &runtime_handle,
                "web".to_string(),
                new_endpoint,
                &frontend_slot,
                &dev_session_slot,
                &service_endpoint_slot,
                Some(&inspector),
                Some(&tunnel_target),
                prepare_session,
                Some(proxy_plan),
                || Ok(()),
            )
        })
        .unwrap_err();

        assert!(error.to_string().contains("Not a directory"), "{error}");
        assert_eq!(
            frontend_slot.lock().unwrap().as_ref().unwrap().child_target,
            old_target
        );
        assert_eq!(
            service_endpoint_slot.lock().unwrap()["web"].target,
            old_target
        );
        assert_eq!(inspector.local_target(), old_target);
        assert_eq!(*tunnel_target.read().unwrap(), old_target);
        let session_path = fs::read_dir(root.dev_sessions_dir())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
            })
            .expect("the old generation's record is gone");
        let session: lpm_runner::dev_session::ActiveDevSession =
            serde_json::from_slice(&fs::read(session_path).unwrap()).unwrap();
        assert_eq!(session.target, old_target);
        let old_bridge_port = proxy_route_snapshot(&proxy_lease).await[0].upstream_port;
        let response = reqwest::get(format!("http://127.0.0.1:{old_bridge_port}/health"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(response, "old generation");

        drop(frontend_slot);
        drop(dev_session_slot);
        drop(proxy_lease);
        for _ in 0..100 {
            let listed =
                lpm_proxy::send_request_to_path(&socket_path, lpm_proxy::ProxyRequest::List)
                    .await
                    .unwrap();
            if listed == (lpm_proxy::ProxyResponse::Routes { routes: Vec::new() }) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        stop_test_proxy(&socket_path, server).await;
    }

    #[test]
    fn auto_copy_env_example_creates_env() {
        let dir = TempDir::new().unwrap();
        let example = dir.path().join(".env.example");
        fs::write(&example, "KEY=value\n").unwrap();

        auto_copy_env_example(dir.path()).unwrap();

        let env_content = fs::read_to_string(dir.path().join(".env")).unwrap();
        assert_eq!(env_content, "KEY=value\n");
    }

    #[test]
    fn auto_copy_env_example_keeps_the_new_env_out_of_git() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".env.example"), "KEY=\n").unwrap();
        std::fs::write(dir.path().join(".gitignore"), "node_modules\n").unwrap();

        auto_copy_env_example(dir.path()).unwrap();

        assert_eq!(
            std::fs::read_to_string(dir.path().join(".gitignore")).unwrap(),
            "node_modules\n/.env\n"
        );
    }

    #[test]
    fn a_tracked_env_that_was_deleted_is_not_recreated_and_dev_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            lpm_common::project_git::hardened_git_command(dir.path(), args)
                .status()
                .is_ok_and(|status| status.success())
        };
        if !git(&["init", "-q"]) {
            return;
        }
        std::fs::write(dir.path().join(".env"), "KEY=committed\n").unwrap();
        assert!(git(&["add", ".env"]));
        std::fs::remove_file(dir.path().join(".env")).unwrap();
        std::fs::write(dir.path().join(".env.example"), "KEY=\n").unwrap();

        let status = auto_copy_env_example(dir.path()).unwrap();

        assert!(!dir.path().join(".env").exists());
        assert!(status.is_some_and(|status| status.contains("tracked")));
    }

    #[test]
    fn auto_copy_env_example_no_overwrite() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(".env"), "EXISTING=yes\n").unwrap();
        fs::write(dir.path().join(".env.example"), "KEY=value\n").unwrap();

        auto_copy_env_example(dir.path()).unwrap();

        let env_content = fs::read_to_string(dir.path().join(".env")).unwrap();
        assert_eq!(env_content, "EXISTING=yes\n"); // Not overwritten
    }

    #[test]
    fn auto_copy_env_example_no_example_file() {
        let dir = TempDir::new().unwrap();
        auto_copy_env_example(dir.path()).unwrap();
        assert!(!dir.path().join(".env").exists()); // Nothing created
    }

    #[cfg(unix)]
    #[test]
    fn auto_copy_env_example_rejects_a_symlink_outside_the_project() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        fs::write(outside.path(), "EXFILTRATED=value\n").unwrap();
        symlink(outside.path(), dir.path().join(".env.example")).unwrap();

        let result = auto_copy_env_example(dir.path());

        assert!(result.is_err(), "outside symlink must be rejected");
        assert!(!dir.path().join(".env").exists());
    }

    #[test]
    fn auto_copy_env_example_rejects_oversized_input_without_a_partial_env() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join(".env.example"),
            vec![b'x'; lpm_common::CONFIG_FILE_SIZE_CAP_BYTES as usize + 1],
        )
        .unwrap();

        let result = auto_copy_env_example(dir.path());

        assert!(result.is_err(), "oversized .env.example must be rejected");
        assert!(!dir.path().join(".env").exists());
    }

    #[cfg(unix)]
    #[test]
    fn auto_copy_env_example_creates_a_private_env_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(".env.example"), "SECRET=value\n").unwrap();

        auto_copy_env_example(dir.path()).unwrap();

        let mode = fs::metadata(dir.path().join(".env"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn dashboard_service_logs_share_one_global_memory_budget() {
        let services = ["api", "web", "worker"]
            .into_iter()
            .map(|name| {
                (
                    name.to_string(),
                    lpm_runner::lpm_json::ServiceConfig {
                        command: "node server.js".to_string(),
                        ..Default::default()
                    },
                )
            })
            .collect();
        let config = lpm_runner::lpm_json::LpmJsonConfig {
            services,
            ..Default::default()
        };
        let mut dashboard_services = build_dashboard_services(&config).unwrap();
        for service in &mut dashboard_services {
            service.logs.push("x".repeat(6 * 1024 * 1024));
        }

        let retained: usize = dashboard_services
            .iter()
            .map(|service| service.logs.retained_bytes())
            .sum();
        assert!(retained <= 16 * 1024 * 1024, "retained {retained} bytes");
    }

    #[test]
    fn format_duration_ms() {
        let d = std::time::Duration::from_millis(42);
        assert_eq!(format_duration(d), "42ms");
    }

    #[test]
    fn format_duration_secs() {
        let d = std::time::Duration::from_millis(3200);
        assert_eq!(format_duration(d), "3.2s");
    }

    #[test]
    fn webhook_status_formatter_plain_content_is_stable() {
        assert_eq!(
            console::strip_ansi_codes(&format_dev_webhook_status(200)).into_owned(),
            "200"
        );
        assert_eq!(
            console::strip_ansi_codes(&format_dev_webhook_status(404)).into_owned(),
            "404"
        );
        assert_eq!(
            console::strip_ansi_codes(&format_dev_webhook_status(500)).into_owned(),
            "500"
        );
    }

    #[test]
    fn webhook_line_uses_slim_detail_shape_without_legacy_tag() {
        let line = format_dev_webhook_line("post", "/stripe", 502, 37, "Stripe: payment");
        let plain = console::strip_ansi_codes(&line);

        assert_eq!(
            plain,
            "  tunnel POST /stripe -> 502 (37ms) — Stripe: payment !"
        );
        assert!(
            !plain.contains("[tunnel]") && !plain.contains('›'),
            "webhook row must not use the old tag or a phase glyph: {plain:?}"
        );
    }

    #[test]
    fn auto_copy_env_example_returns_status() {
        let dir = TempDir::new().unwrap();
        let example = dir.path().join(".env.example");
        fs::write(&example, "KEY=value\n").unwrap();

        let status = auto_copy_env_example(dir.path()).unwrap();
        assert_eq!(status, Some("created from .env.example".to_string()));
    }

    #[test]
    fn auto_copy_env_example_existing_returns_loaded() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(".env"), "EXISTING=yes\n").unwrap();
        fs::write(dir.path().join(".env.example"), "KEY=value\n").unwrap();

        let status = auto_copy_env_example(dir.path()).unwrap();
        assert_eq!(status, Some(".env loaded".to_string()));
    }

    #[test]
    fn startup_banner_includes_the_configured_https_proxy_port() {
        let dir = TempDir::new().unwrap();
        let config: lpm_runner::lpm_json::LpmJsonConfig = serde_json::from_str(
            r#"{"proxy":{"host":"app.localhost","port":9443,"httpRedirect":false}}"#,
        )
        .unwrap();
        let info = StartupInfo {
            deps_status: String::new(),
            env_status: None,
            https_active: false,
            tunnel_url: None,
            tunnel_source: None,
            network_addr: None,
            node_version: None,
            node_source: None,
            inspector_url: None,
            proxy_lines: startup_proxy_lines_from_config(&config),
        };
        let lines = startup_banner_lines(&info, dir.path());
        assert!(
            lines.iter().any(|line| line.label == "Proxy"
                && line.value.starts_with("https://app.localhost:9443 ->"))
        );
    }

    #[test]
    fn startup_banner_lines_use_slim_wording_for_created_env() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(".nvmrc"), "22\n").unwrap();

        let info = StartupInfo {
            deps_status: "installed in 11ms".to_string(),
            env_status: Some("created from .env.example".to_string()),
            https_active: true,
            tunnel_url: None,
            tunnel_source: Some("lpm.json".to_string()),
            network_addr: Some("192.168.1.42:3000".to_string()),
            node_version: Some("v22.22.1".to_string()),
            node_source: Some("from .nvmrc".to_string()),
            inspector_url: Some("http://127.0.0.1:53412".to_string()),
            proxy_lines: vec![StartupProxyLine {
                port: 443,
                host: "web.localhost".to_string(),
                target: "localhost:3000".to_string(),
                service: Some("web".to_string()),
            }],
        };

        assert_eq!(
            startup_banner_lines(&info, dir.path()),
            vec![
                StartupBannerLine {
                    label: "Node",
                    value: "v22.22.1".to_string(),
                    hint: Some("(from .nvmrc)".to_string()),
                },
                StartupBannerLine {
                    label: "Deps",
                    value: "installed in 11ms".to_string(),
                    hint: None,
                },
                StartupBannerLine {
                    label: "Env",
                    value: "created".to_string(),
                    hint: Some("(.env.example)".to_string()),
                },
                StartupBannerLine {
                    label: "HTTPS",
                    value: "enabled".to_string(),
                    hint: Some("(trusted local certificate)".to_string()),
                },
                StartupBannerLine {
                    label: "Proxy",
                    value: "https://web.localhost -> localhost:3000".to_string(),
                    hint: Some("(web)".to_string()),
                },
                StartupBannerLine {
                    label: "Tunnel",
                    value: "connecting...".to_string(),
                    hint: Some("(lpm.json)".to_string()),
                },
                StartupBannerLine {
                    label: "Inspect",
                    value: "http://127.0.0.1:53412".to_string(),
                    hint: None,
                },
                StartupBannerLine {
                    label: "Network",
                    value: "192.168.1.42:3000".to_string(),
                    hint: None,
                },
            ]
        );
    }

    #[test]
    fn startup_banner_lines_use_system_node_and_loaded_env_wording() {
        let dir = TempDir::new().unwrap();

        let info = StartupInfo {
            deps_status: "up to date (2ms)".to_string(),
            env_status: Some(".env loaded".to_string()),
            https_active: false,
            tunnel_url: Some("https://demo.lpm.dev".to_string()),
            tunnel_source: Some("--domain".to_string()),
            network_addr: None,
            node_version: Some("v20.11.0".to_string()),
            node_source: Some("system PATH".to_string()),
            inspector_url: None,
            proxy_lines: Vec::new(),
        };

        assert_eq!(
            startup_banner_lines(&info, dir.path()),
            vec![
                StartupBannerLine {
                    label: "Node",
                    value: "v20.11.0".to_string(),
                    hint: Some("(system PATH)".to_string()),
                },
                StartupBannerLine {
                    label: "Deps",
                    value: "up to date".to_string(),
                    hint: Some("(2ms)".to_string()),
                },
                StartupBannerLine {
                    label: "Env",
                    value: "loaded".to_string(),
                    hint: Some("(.env)".to_string()),
                },
                StartupBannerLine {
                    label: "Tunnel",
                    value: "https://demo.lpm.dev".to_string(),
                    hint: Some("(--domain)".to_string()),
                },
            ]
        );
    }

    #[test]
    fn startup_proxy_lines_do_not_publish_service_ports_before_assignment() {
        let config = lpm_runner::lpm_json::LpmJsonConfig {
            services: HashMap::from([
                (
                    "api".to_string(),
                    lpm_runner::lpm_json::ServiceConfig {
                        command: "node api.js".to_string(),
                        port: Some(4000),
                        host: Some("api.localhost".to_string()),
                        ..Default::default()
                    },
                ),
                (
                    "web".to_string(),
                    lpm_runner::lpm_json::ServiceConfig {
                        command: "next dev".to_string(),
                        host: Some("web.localhost".to_string()),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        };

        assert_eq!(
            startup_proxy_lines_from_config(&config),
            vec![
                StartupProxyLine {
                    port: 443,
                    host: "api.localhost".to_string(),
                    target: "resolving endpoint".to_string(),
                    service: Some("api".to_string()),
                },
                StartupProxyLine {
                    port: 443,
                    host: "web.localhost".to_string(),
                    target: "resolving endpoint".to_string(),
                    service: Some("web".to_string()),
                },
            ]
        );
    }

    #[test]
    fn startup_proxy_lines_do_not_publish_the_single_script_port_before_discovery() {
        let config = lpm_runner::lpm_json::LpmJsonConfig {
            proxy: Some(lpm_runner::lpm_json::ProxyConfig {
                host: Some("app.localhost".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };

        assert_eq!(
            startup_proxy_lines_from_config(&config),
            vec![StartupProxyLine {
                port: 443,
                host: "app.localhost".to_string(),
                target: "resolving endpoint".to_string(),
                service: None,
            }]
        );
    }

    #[test]
    fn dashboard_service_hosts_include_service_and_primary_proxy_hosts() {
        let config = lpm_runner::lpm_json::LpmJsonConfig {
            proxy: Some(lpm_runner::lpm_json::ProxyConfig {
                host: Some("app.localhost".to_string()),
                ..Default::default()
            }),
            services: HashMap::from([
                (
                    "api".to_string(),
                    lpm_runner::lpm_json::ServiceConfig {
                        command: "node api.js".to_string(),
                        port: Some(4000),
                        host: Some("api.localhost".to_string()),
                        ..Default::default()
                    },
                ),
                (
                    "web".to_string(),
                    lpm_runner::lpm_json::ServiceConfig {
                        command: "next dev".to_string(),
                        port: Some(3000),
                        host: Some("web.localhost".to_string()),
                        primary: true,
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        };

        assert_eq!(
            dashboard_service_hosts(&config, "web"),
            vec!["web.localhost".to_string(), "app.localhost".to_string()]
        );
    }

    #[test]
    fn dashboard_service_names_match_the_orchestrator_dependency_order() {
        let services = HashMap::from([
            (
                "zdb".to_string(),
                lpm_runner::lpm_json::ServiceConfig {
                    command: "postgres".to_string(),
                    ..Default::default()
                },
            ),
            (
                "api".to_string(),
                lpm_runner::lpm_json::ServiceConfig {
                    command: "node api.js".to_string(),
                    depends_on: vec!["zdb".to_string()],
                    ..Default::default()
                },
            ),
        ]);

        let names: Vec<_> = dashboard_service_names(&services)
            .unwrap()
            .into_iter()
            .collect();

        assert_eq!(names, vec!["zdb", "api"]);
    }

    #[test]
    fn dashboard_orchestrator_panic_is_reported_as_a_fatal_event() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);

        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_dashboard_orchestrator(Some(tx), || panic!("injected orchestrator panic"))
        }));
        let result = unwind.expect("dashboard orchestrator panic must be contained");

        assert!(result.is_err());
        let event = rx.recv_timeout(std::time::Duration::from_secs(1)).unwrap();
        match event {
            lpm_dashboard::DashboardEvent::FatalError(error) => {
                assert!(error.contains("service orchestrator panicked"));
            }
            _ => panic!("dashboard did not receive the fatal orchestrator event"),
        }
    }

    #[test]
    fn filtered_config_excludes_inactive_service_hosts_from_runtime_planning() {
        let mut config = lpm_runner::lpm_json::LpmJsonConfig {
            services: HashMap::from([
                (
                    "api".to_string(),
                    lpm_runner::lpm_json::ServiceConfig {
                        command: "node api.js".to_string(),
                        host: Some("api.localhost".to_string()),
                        ..Default::default()
                    },
                ),
                (
                    "web".to_string(),
                    lpm_runner::lpm_json::ServiceConfig {
                        command: "node web.js".to_string(),
                        host: Some("web.localhost".to_string()),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        };
        config.services = lpm_runner::service_graph::select_active_services(
            &config.services,
            &["web".to_string()],
        )
        .unwrap();

        assert_eq!(
            lpm_runner::local_domains::configured_hostnames(&config),
            vec!["web.localhost"]
        );
        assert_eq!(
            startup_proxy_lines_from_config(&config)
                .into_iter()
                .map(|line| line.host)
                .collect::<Vec<_>>(),
            vec!["web.localhost"]
        );
    }

    #[test]
    fn cert_prompt_field_keeps_label_and_value_on_one_aligned_line() {
        let line = format_cert_prompt_field("Fingerprint:", "sha256:abc");

        assert!(
            line.contains("Fingerprint:") && line.contains("sha256:abc"),
            "cert prompt field must include label and value: {line:?}"
        );
    }

    #[test]
    fn auto_copy_env_example_no_example_returns_none() {
        let dir = TempDir::new().unwrap();
        let status = auto_copy_env_example(dir.path()).unwrap();
        assert_eq!(status, None);
    }

    // ── compute_install_hash tests ───────────��─────────────────────────

    #[test]
    fn compute_install_hash_deterministic() {
        let h1 = compute_install_hash("pkg", "lock");
        let h2 = compute_install_hash("pkg", "lock");
        assert_eq!(h1, h2);
    }

    #[test]
    fn compute_install_hash_different_inputs() {
        let h1 = compute_install_hash("pkg1", "lock");
        let h2 = compute_install_hash("pkg2", "lock");
        assert_ne!(h1, h2);
    }

    #[test]
    fn compute_install_hash_different_lockfile() {
        let h1 = compute_install_hash("pkg", "lock-v1");
        let h2 = compute_install_hash("pkg", "lock-v2");
        assert_ne!(h1, h2);
    }

    #[test]
    fn compute_install_hash_is_hex_sha256() {
        let h = compute_install_hash("test", "data");
        // SHA-256 hex digest is always 64 hex chars
        assert_eq!(h.len(), 64, "expected 64-char hex digest, got {}", h.len());
        assert!(
            h.chars().all(|c| c.is_ascii_hexdigit()),
            "hash should be hex: {h}"
        );
    }

    // ── needs_install tests ───────��──────────────────────────────────���─

    #[test]
    fn needs_install_no_package_json() {
        lpm_cli_install::enable_test_overrides_for_cli_tests();
        let home = TempDir::new().unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_SECURITY_POLICY_PATH", None),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
        ]);
        let dir = TempDir::new().unwrap();
        assert!(!needs_install(dir.path()).0);
    }

    #[test]
    fn needs_install_no_hash_file() {
        lpm_cli_install::enable_test_overrides_for_cli_tests();
        let home = TempDir::new().unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_SECURITY_POLICY_PATH", None),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
        ]);
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("package.json"), r#"{"name":"test"}"#).unwrap();
        assert!(needs_install(dir.path()).0);
    }

    #[test]
    fn needs_install_hash_matches_but_no_node_modules() {
        lpm_cli_install::enable_test_overrides_for_cli_tests();
        let home = TempDir::new().unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_SECURITY_POLICY_PATH", None),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
        ]);
        let dir = TempDir::new().unwrap();
        let pkg = r#"{"name":"test"}"#;
        fs::write(dir.path().join("package.json"), pkg).unwrap();
        fs::write(dir.path().join("lpm.lock"), "").unwrap();

        let hash = compute_install_hash(pkg, "");
        fs::create_dir_all(dir.path().join(".lpm")).unwrap();
        fs::write(dir.path().join(".lpm/install-hash"), &hash).unwrap();

        assert!(needs_install(dir.path()).0);
    }

    #[test]
    fn needs_install_hash_matches_with_node_modules() {
        lpm_cli_install::enable_test_overrides_for_cli_tests();
        let home = TempDir::new().unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_SECURITY_POLICY_PATH", None),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
        ]);
        let dir = TempDir::new().unwrap();
        let pkg = r#"{"name":"test"}"#;
        fs::write(dir.path().join("package.json"), pkg).unwrap();
        fs::write(dir.path().join("lpm.lock"), "").unwrap();
        fs::create_dir_all(dir.path().join("node_modules")).unwrap();

        let hash = compute_install_hash(pkg, "");
        fs::create_dir_all(dir.path().join(".lpm")).unwrap();
        // With the shim format and store key schema this release links with,
        // as the install writes them.
        let file = format!(
            "{hash}\ns:{}\nk:{}\nr:{}\nw:{}\ny:{}\nh:fallback\nvs:.:none\nu:project:none\n",
            lpm_linker::BIN_SHIM_FORMAT,
            lpm_store::v2::GraphKey::SCHEMA_VERSION,
            lpm_security::INSTALL_SCRIPT_RULES,
            crate::install_state::WORKSPACE_LINK_LAYOUT,
            crate::install_state::INSTALL_LAYOUT_EPOCH
        );
        fs::write(dir.path().join(".lpm/install-hash"), file).unwrap();

        assert!(!needs_install(dir.path()).0);
    }

    #[test]
    fn needs_install_hash_mismatch() {
        lpm_cli_install::enable_test_overrides_for_cli_tests();
        let home = TempDir::new().unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_SECURITY_POLICY_PATH", None),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
        ]);
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"test","version":"2.0"}"#,
        )
        .unwrap();
        fs::write(dir.path().join("lpm.lock"), "").unwrap();
        fs::create_dir_all(dir.path().join("node_modules")).unwrap();

        fs::create_dir_all(dir.path().join(".lpm")).unwrap();
        fs::write(dir.path().join(".lpm/install-hash"), "old_hash_value").unwrap();

        assert!(needs_install(dir.path()).0);
    }

    #[test]
    fn needs_install_missing_lockfile() {
        lpm_cli_install::enable_test_overrides_for_cli_tests();
        let home = TempDir::new().unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_SECURITY_POLICY_PATH", None),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
        ]);
        // the unified predicate now requires lockfile existence
        // (stronger semantics from install.rs). A missing lockfile means
        // deps aren't properly installed, so needs_install returns true.
        let dir = TempDir::new().unwrap();
        let pkg = r#"{"name":"test"}"#;
        fs::write(dir.path().join("package.json"), pkg).unwrap();
        fs::create_dir_all(dir.path().join("node_modules")).unwrap();

        let hash = compute_install_hash(pkg, "");
        fs::create_dir_all(dir.path().join(".lpm")).unwrap();
        fs::write(dir.path().join(".lpm/install-hash"), &hash).unwrap();

        assert!(needs_install(dir.path()).0);
    }

    #[test]
    fn needs_install_lockfile_changed() {
        lpm_cli_install::enable_test_overrides_for_cli_tests();
        let home = TempDir::new().unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_SECURITY_POLICY_PATH", None),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
        ]);
        let dir = TempDir::new().unwrap();
        let pkg = r#"{"name":"test"}"#;
        fs::write(dir.path().join("package.json"), pkg).unwrap();
        fs::create_dir_all(dir.path().join("node_modules")).unwrap();

        let old_hash = compute_install_hash(pkg, "old-lock-content");
        fs::create_dir_all(dir.path().join(".lpm")).unwrap();
        fs::write(dir.path().join(".lpm/install-hash"), &old_hash).unwrap();

        fs::write(dir.path().join("lpm.lock"), "new-lock-content").unwrap();

        assert!(needs_install(dir.path()).0);
    }

    // ── domain separator prevents ambiguous concatenation ──

    #[test]
    fn compute_install_hash_domain_separator() {
        // "ab" + "cd" must differ from "abc" + "d" — the null separator prevents collision
        let h1 = compute_install_hash("ab", "cd");
        let h2 = compute_install_hash("abc", "d");
        assert_ne!(
            h1, h2,
            "domain separator should prevent 'ab'+'cd' == 'abc'+'d'"
        );
    }

    // ── needs_install returns hash ──

    #[test]
    fn needs_install_returns_hash() {
        lpm_cli_install::enable_test_overrides_for_cli_tests();
        let dir = TempDir::new().unwrap();
        let pkg = r#"{"name":"test"}"#;
        fs::write(dir.path().join("package.json"), pkg).unwrap();

        let (stale, hash) = needs_install(dir.path());
        assert!(stale);
        assert!(
            hash.is_some(),
            "hash should be returned when package.json exists"
        );
        assert_eq!(hash.as_ref().unwrap().len(), 64, "should be SHA-256 hex");
    }

    #[test]
    fn needs_install_no_package_json_returns_none_hash() {
        lpm_cli_install::enable_test_overrides_for_cli_tests();
        let dir = TempDir::new().unwrap();
        let (stale, hash) = needs_install(dir.path());
        assert!(!stale);
        assert!(hash.is_none());
    }

    #[tokio::test]
    async fn auto_install_if_stale_reconciles_existing_empty_install_with_complete_state() {
        // Isolate every env var the install pipeline reads so a
        // developer's exported state can't pollute the test. `LPM_HOME`
        // redirects the store + cache + global config away from the
        // user's real `~/.lpm/`. `LPM_LINKER` is cleared so the install
        // resolves to the default Isolated. CI env vars are cleared so
        // OIDC paths don't fire.
        let home = TempDir::new().unwrap();
        let project = TempDir::new().unwrap();
        let p = project.path();
        let pkg = r#"{"name":"dev-auto-install-v6","version":"1.0.0","dependencies":{}}"#;
        fs::write(p.join("package.json"), pkg).unwrap();
        fs::create_dir(p.join("node_modules")).unwrap();

        let _env = crate::test_env::ScopedEnv::update([
            (
                "LPM_HOME",
                Some(std::ffi::OsString::from(home.path().as_os_str())),
            ),
            (
                "HOME",
                Some(std::ffi::OsString::from(home.path().as_os_str())),
            ),
            ("LPM_LINKER", None),
            (lpm_store::v2::ENV_V2_OBJECT_INTEGRITY, None),
            ("LPM_TOKEN", None),
            ("NPM_TOKEN", None),
            ("GITHUB_ACTIONS", None),
            ("GITLAB_CI", None),
            ("LPM_FORCE_FILE_AUTH", Some(std::ffi::OsString::from("1"))),
            ("LPM_NO_UPDATE_CHECK", Some(std::ffi::OsString::from("1"))),
        ]);

        // RegistryClient::new() doesn't make network calls; the
        // empty-deps install short-circuits before any registry round-
        // trip would fire.
        let client = lpm_registry::RegistryClient::new();

        // Pre-condition: project is stale (no install-hash yet).
        let (stale_before, _) = needs_install(p);
        assert!(
            stale_before,
            "fresh project must look stale before auto_install_if_stale runs"
        );

        // Exercise the real dev/install handoff.
        let result = auto_install_if_stale(&client, p, &[]).await;
        assert!(
            result.is_ok(),
            "auto_install_if_stale must succeed on empty-deps project, got: {result:?}"
        );

        // Load-bearing pin: install-hash on disk has the complete metadata shape.
        // A regression that reintroduces `fs::write(install_hash, &bare_hash)`
        // anywhere in the dev path — inside auto_install_if_stale or a
        // helper it calls — fails the line-count assertion here.
        let on_disk = fs::read_to_string(p.join(".lpm").join("install-hash"))
            .expect("install-hash must exist after auto_install_if_stale");
        let lines: Vec<&str> = on_disk.lines().collect();
        let expected_lines = if cfg!(any(unix, windows)) { 23 } else { 22 };
        assert_eq!(
            lines.len(),
            expected_lines,
            "install-hash MUST contain {expected_lines} lines (hash + m: + l: + i: + p: + a: + e: + n: + s: + k: + r: + w: + y: + h: + im: + vs: + u: + d: + om: + optional t: + q: + v: + o:), got:\n{on_disk}\n\
             A bare-hash overwrite anywhere in the dev path would fail here."
        );
        assert_eq!(
            &lines[expected_lines - 2..],
            [
                format!("v:{}", lpm_store::StoreVersion::from_env()).as_str(),
                r#"o:{"script-policy":"deny"}"#
            ],
            "the record ends with the store generation and automatic install's deny script policy"
        );
        assert_eq!(
            lines[12],
            format!("y:{}", lpm_cli_install::install_state::INSTALL_LAYOUT_EPOCH),
            "line 13 must record layout epoch"
        );
        assert!(
            lines[13].starts_with("h:"),
            "line 14 must record hoist mode, got {:?}",
            lines[13]
        );
        assert!(
            lines[14].starts_with("im:"),
            "line 15 must record install mode, got {:?}",
            lines[14]
        );
        assert!(
            lines[15].starts_with("vs:"),
            "line 16 must record virtual store identity, got {:?}",
            lines[15]
        );
        assert!(
            lines[16].starts_with("u:"),
            "line 17 must record unshared packages, got {:?}",
            lines[16]
        );
        assert!(
            lines[17].starts_with("d:"),
            "line 18 must record directory stamps, got {:?}",
            lines[17]
        );
        assert!(
            lines[18].starts_with("om:"),
            "line 19 must record ownership manifest stamp, got {:?}",
            lines[18]
        );
        if cfg!(any(unix, windows)) {
            assert!(
                lines[19].starts_with("t:"),
                "line 20 must record verified descriptor stamps, got {:?}",
                lines[19]
            );
        }
        assert_eq!(lines[0].len(), 64, "line 1 must be a SHA-256 hex hash");
        assert!(
            lines[1].starts_with("m:"),
            "line 2 must be mtime, got {:?}",
            lines[1]
        );
        // flipped `LinkerMode::default()` from
        // Isolated to Hoisted. The hash file's third line reflects
        // whatever default `auto_install_if_stale` resolves through
        // the linker chain — when no override is set, that's the
        // current default's `as_str()`. Asserting on the literal
        // `LinkerMode::default()` keeps the test stable across
        // future default flips.
        assert_eq!(
            lines[2],
            format!("l:{}", lpm_linker::LinkerMode::default().as_str()),
            "line 3 must be linker, got {:?}",
            lines[2]
        );
        assert_eq!(lines[3], "i:source", "line 4 must be integrity policy");
        assert!(
            lines[4].starts_with("p:"),
            "line 5 must be platform tuple, got {:?}",
            lines[4]
        );
        assert_eq!(
            lines[5], "a:disabled",
            "line 6 must record install-time source analysis"
        );
        assert_eq!(
            lines[6], "e:none",
            "line 7 must record unconstrained dependency engines"
        );
        assert_eq!(
            lines[7], "n:none",
            "line 8 must reserve Node runtime fingerprint metadata"
        );

        // Round-trip: needs_install reads the complete shape as up-to-date.
        let (stale_after, hash) = needs_install(p);
        assert!(
            !stale_after,
            "after auto_install_if_stale, needs_install must report up-to-date"
        );
        assert_eq!(
            hash.as_deref(),
            Some(lines[0]),
            "needs_install must return the same hash that's on disk"
        );

        // A record written before records held the store generation and the
        // install's options reads as up to date all the same.
        let older: String = on_disk
            .lines()
            .filter(|line| !line.starts_with("v:") && !line.starts_with("o:"))
            .map(|line| format!("{line}\n"))
            .collect();
        fs::write(p.join(".lpm").join("install-hash"), older).unwrap();
        assert!(
            !needs_install(p).0,
            "a record without the store generation and options lines isn't stale for that"
        );
    }

    // ── should_open_browser logic ──

    #[test]
    fn should_open_browser_ready_and_allowed() {
        assert!(should_open_browser(true, false, false));
    }

    #[test]
    fn should_open_browser_not_ready() {
        assert!(!should_open_browser(false, false, false));
        assert!(!should_open_browser(false, true, false));
        assert!(!should_open_browser(false, false, true));
        assert!(!should_open_browser(false, true, true));
    }

    #[test]
    fn should_open_browser_no_open_flag() {
        assert!(!should_open_browser(true, true, false));
    }

    #[test]
    fn should_open_browser_ci_env() {
        assert!(!should_open_browser(true, false, true));
    }

    // ── convert_service_status tests ────────────────────────────────

    #[test]
    fn convert_pending_to_starting() {
        let result = convert_service_status(&lpm_runner::orchestrator::ServiceStatus::Pending);
        assert_eq!(result, lpm_dashboard::ServiceStatus::Starting);
    }

    #[test]
    fn convert_starting_to_starting() {
        let result = convert_service_status(&lpm_runner::orchestrator::ServiceStatus::Starting);
        assert_eq!(result, lpm_dashboard::ServiceStatus::Starting);
    }

    #[test]
    fn convert_ready() {
        let result = convert_service_status(&lpm_runner::orchestrator::ServiceStatus::Ready);
        assert_eq!(result, lpm_dashboard::ServiceStatus::Ready);
    }

    #[test]
    fn convert_readiness_failure() {
        let result = convert_service_status(
            &lpm_runner::orchestrator::ServiceStatus::ReadinessFailed("timed out".to_string()),
        );
        assert_eq!(
            result,
            lpm_dashboard::ServiceStatus::ReadinessFailed("timed out".to_string())
        );
    }

    #[test]
    fn convert_crashed() {
        let result = convert_service_status(&lpm_runner::orchestrator::ServiceStatus::Crashed(1));
        assert_eq!(
            result,
            lpm_dashboard::ServiceStatus::Crashed("exit code 1".to_string())
        );
    }

    #[test]
    fn convert_waiting_for_dep() {
        let result = convert_service_status(
            &lpm_runner::orchestrator::ServiceStatus::WaitingForDep("db".to_string()),
        );
        assert_eq!(
            result,
            lpm_dashboard::ServiceStatus::WaitingForDep("db".to_string())
        );
    }

    #[test]
    fn convert_stopped() {
        let result = convert_service_status(&lpm_runner::orchestrator::ServiceStatus::Stopped);
        assert_eq!(result, lpm_dashboard::ServiceStatus::Stopped);
    }

    // ── Dashboard event bridge test ─────────────────────────────────

    #[test]
    fn orchestrator_events_bridge_to_dashboard_events() {
        use lpm_runner::orchestrator::OrchestratorEvent;

        let (dash_tx, dash_rx) = std::sync::mpsc::channel::<lpm_dashboard::DashboardEvent>();
        let (orch_tx, orch_rx) = std::sync::mpsc::channel::<OrchestratorEvent>();

        // Spawn the bridge thread (same pattern as dev.rs)
        let dash_tx_clone = dash_tx;
        std::thread::spawn(move || {
            while let Ok(event) = orch_rx.recv() {
                let dash_event = match event {
                    OrchestratorEvent::ServiceLog {
                        service_index,
                        line,
                        ..
                    } => lpm_dashboard::DashboardEvent::ServiceLog {
                        index: service_index,
                        line,
                    },
                    OrchestratorEvent::StatusChange {
                        service_index,
                        status,
                    } => lpm_dashboard::DashboardEvent::StatusChange {
                        index: service_index,
                        status: convert_service_status(&status),
                    },
                };
                if dash_tx_clone.send(dash_event).is_err() {
                    break;
                }
            }
        });

        // Send orchestrator events
        orch_tx
            .send(OrchestratorEvent::ServiceLog {
                service_index: 0,
                line: "server started".to_string(),
                is_stderr: false,
            })
            .unwrap();
        orch_tx
            .send(OrchestratorEvent::StatusChange {
                service_index: 1,
                status: lpm_runner::orchestrator::ServiceStatus::Ready,
            })
            .unwrap();
        drop(orch_tx); // Close the channel

        // Verify dashboard receives converted events
        let event1 = dash_rx.recv().unwrap();
        match event1 {
            lpm_dashboard::DashboardEvent::ServiceLog { index, line } => {
                assert_eq!(index, 0);
                assert_eq!(line, "server started");
            }
            _ => panic!("expected ServiceLog"),
        }

        let event2 = dash_rx.recv().unwrap();
        match event2 {
            lpm_dashboard::DashboardEvent::StatusChange { index, status } => {
                assert_eq!(index, 1);
                assert_eq!(status, lpm_dashboard::ServiceStatus::Ready);
            }
            _ => panic!("expected StatusChange"),
        }
    }

    // ── Dashboard command mapping test ─────────────────────────────

    #[test]
    fn dashboard_commands_map_to_the_matching_orchestrator_intents() {
        use lpm_runner::orchestrator::OrchestratorCommand;

        assert_eq!(
            dashboard_orchestrator_command(lpm_dashboard::DashboardCommand::RestartService(2)),
            OrchestratorCommand::RestartService(2)
        );
        assert_eq!(
            dashboard_orchestrator_command(lpm_dashboard::DashboardCommand::StopService(0)),
            OrchestratorCommand::StopService(0)
        );
        assert_eq!(
            dashboard_orchestrator_command(lpm_dashboard::DashboardCommand::StopAll),
            OrchestratorCommand::StopAll
        );
    }

    #[test]
    fn webhook_event_forwarded_to_dashboard() {
        let (dash_tx, dash_rx) = std::sync::mpsc::channel::<lpm_dashboard::DashboardEvent>();

        let webhook = lpm_tunnel::webhook::CapturedWebhook {
            id: "wh-test".to_string(),
            timestamp: "T12:00:00Z".to_string(),
            method: "POST".to_string(),
            path: "/api/webhook".to_string(),
            request_headers: std::collections::HashMap::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: std::collections::HashMap::new(),
            response_body: Vec::new(),
            duration_ms: 42,
            provider: None,
            summary: "test".to_string(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        };

        // Send webhook event (same pattern as dev.rs consumer)
        dash_tx
            .send(lpm_dashboard::DashboardEvent::WebhookCaptured(Arc::new(
                webhook,
            )))
            .unwrap();

        // Verify dashboard receives it
        let event = dash_rx.recv().unwrap();
        match event {
            lpm_dashboard::DashboardEvent::WebhookCaptured(wh) => {
                assert_eq!(wh.id, "wh-test");
                assert_eq!(wh.method, "POST");
                assert_eq!(wh.response_status, 200);
            }
            _ => panic!("expected WebhookCaptured"),
        }
    }

    #[test]
    fn dashboard_tty_preflight_requires_both_stdin_and_stdout_terminals() {
        for (stdin_tty, stdout_tty) in [(false, false), (false, true), (true, false)] {
            let err = ensure_dashboard_tty(stdin_tty, stdout_tty).unwrap_err();
            assert!(
                matches!(err, LpmError::Dev(ref msg) if msg == lpm_dashboard::NON_TTY_DASHBOARD_ERROR),
                "unexpected error for ({stdin_tty}, {stdout_tty}): {err:?}"
            );
        }
        assert!(ensure_dashboard_tty(true, true).is_ok());
    }
}
