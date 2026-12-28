use super::*;

#[derive(Debug, Clone, Default)]
pub(crate) struct ProxyListenerAddrs {
    pub(crate) http_addr: Option<String>,
    pub(crate) http_redirect_addr: Option<String>,
    pub(crate) tls_addr: Option<String>,
    pub(crate) public_tls_addr: Option<String>,
}

#[derive(Clone)]
pub(crate) struct ControlStreamContext {
    registry: Arc<RwLock<RouteRegistry>>,
    state_write_lock: Arc<tokio::sync::Mutex<()>>,
    state_path: PathBuf,
    endpoint: String,
    listener_addrs: ProxyListenerAddrs,
    tls_cert_store: Option<TlsCertificateStore>,
}

#[inline]
fn read_registry(
    registry: &RwLock<RouteRegistry>,
) -> std::sync::RwLockReadGuard<'_, RouteRegistry> {
    registry
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[inline]
fn write_registry(
    registry: &RwLock<RouteRegistry>,
) -> std::sync::RwLockWriteGuard<'_, RouteRegistry> {
    registry
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(unix)]
pub fn serve_control_default() -> lpm_common::BoxFuture<'static, Result<(), ProxyError>> {
    Box::pin(async move { serve_control_default_with_options(ProxyDaemonOptions::default()).await })
}

#[cfg(unix)]
pub fn serve_control_default_with_options(
    options: ProxyDaemonOptions,
) -> lpm_common::BoxFuture<'static, Result<(), ProxyError>> {
    Box::pin(async move {
        let root = lpm_common::LpmRoot::from_env()
            .map_err(|err| ProxyError::StatePath(err.to_string()))?;
        ensure_lpm_root(root.root())?;
        serve_control_at_path_with_options(&root.proxy_socket(), &root.proxy_state(), options).await
    })
}

#[cfg(windows)]
pub fn serve_control_default() -> lpm_common::BoxFuture<'static, Result<(), ProxyError>> {
    Box::pin(async move { serve_control_default_with_options(ProxyDaemonOptions::default()).await })
}

#[cfg(windows)]
pub fn serve_control_default_with_options(
    options: ProxyDaemonOptions,
) -> lpm_common::BoxFuture<'static, Result<(), ProxyError>> {
    Box::pin(async move {
        let root = lpm_common::LpmRoot::from_env()
            .map_err(|err| ProxyError::StatePath(err.to_string()))?;
        ensure_lpm_root(root.root())?;
        let pipe_names = proxy_pipe_names_for_root(root.root());
        serve_control_at_first_pipe(&pipe_names, &root.proxy_state(), options).await
    })
}

#[cfg(not(any(unix, windows)))]
pub fn serve_control_default() -> lpm_common::BoxFuture<'static, Result<(), ProxyError>> {
    Box::pin(async move { Err(ProxyError::IpcUnsupported) })
}

#[cfg(not(any(unix, windows)))]
pub fn serve_control_default_with_options(
    _options: ProxyDaemonOptions,
) -> lpm_common::BoxFuture<'static, Result<(), ProxyError>> {
    Box::pin(async move { Err(ProxyError::IpcUnsupported) })
}

#[cfg(unix)]
pub fn serve_control_at_path<'fut>(
    socket_path: &'fut Path,
    state_path: &'fut Path,
) -> lpm_common::BoxFuture<'fut, Result<(), ProxyError>> {
    Box::pin(async move {
        serve_control_at_path_with_options(socket_path, state_path, ProxyDaemonOptions::default())
            .await
    })
}

#[cfg(unix)]
pub fn serve_control_at_path_with_options<'fut>(
    socket_path: &'fut Path,
    state_path: &'fut Path,
    options: ProxyDaemonOptions,
) -> lpm_common::BoxFuture<'fut, Result<(), ProxyError>> {
    Box::pin(async move {
        use tokio::net::UnixListener;

        if let Some(parent) = socket_path.parent() {
            ensure_lpm_root(parent)?;
        }
        // Held for the daemon's life. Two starters racing after a crash would
        // otherwise both find the old socket dead, and the second would delete
        // the socket the first just bound, leaving a daemon nothing can reach.
        let _daemon_lock =
            lpm_common::try_acquire_exclusive_lock(socket_path.with_extension("lock"))
                .map_err(|error| ProxyError::Ipc(format!("lock the proxy daemon: {error}")))?
                .ok_or_else(|| {
                    ProxyError::Ipc(format!(
                        "local proxy daemon already owns {}",
                        socket_path.display()
                    ))
                })?;
        if socket_path.exists() {
            match send_request_to_path(socket_path, ProxyRequest::Status).await {
                Ok(_) => {
                    return Err(ProxyError::Ipc(format!(
                        "local proxy daemon already owns {}",
                        socket_path.display()
                    )));
                }
                Err(ProxyError::IpcUnavailable(_)) => {
                    std::fs::remove_file(socket_path)
                        .map_err(|err| ProxyError::Ipc(format!("remove stale socket: {err}")))?;
                }
                Err(err) => return Err(err),
            }
        }

        let listener = UnixListener::bind(socket_path)
            .map_err(|err| ProxyError::Ipc(format!("bind {}: {err}", socket_path.display())))?;
        let registry = Arc::new(RwLock::new(RouteRegistry::new()));
        let state_write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let tls_cert_store = options.tls_port.map(|_| TlsCertificateStore::default());
        let tls_proxy = match (options.tls_port, tls_cert_store.clone()) {
            (Some(port), Some(cert_store)) => {
                Some(start_tls_proxy(Arc::clone(&registry), cert_store, port).await?)
            }
            _ => None,
        };
        let http_proxy = match options.http_port {
            Some(port) => Some(start_http_proxy(Arc::clone(&registry), port).await?),
            None => None,
        };
        let http_redirect_proxy = match (options.http_redirect_port, tls_proxy.as_ref()) {
            (Some(port), Some(tls_proxy)) => Some(
                start_http_redirect(
                    Arc::clone(&registry),
                    port,
                    options.public_tls_port.unwrap_or(tls_proxy.port()),
                )
                .await?,
            ),
            (Some(_), None) => {
                return Err(ProxyError::Http(
                    "HTTP redirect listener requires a TLS listener".into(),
                ));
            }
            (None, _) => None,
        };
        let listener_addrs = ProxyListenerAddrs {
            public_tls_addr: options
                .public_tls_port
                .map(|port| format!("https://127.0.0.1:{port}")),
            http_addr: http_proxy
                .as_ref()
                .map(|handle| format!("http://{}", handle.addr())),
            http_redirect_addr: http_redirect_proxy
                .as_ref()
                .map(|handle| format!("http://{}", handle.addr())),
            tls_addr: tls_proxy
                .as_ref()
                .map(|handle| format!("https://{}", handle.addr())),
        };
        write_state_file(
            state_path,
            &ProxyDaemonState {
                pid: std::process::id(),
                endpoint: Some(socket_path.display().to_string()),
                http_addr: listener_addrs.http_addr.clone(),
                http_redirect_addr: listener_addrs.http_redirect_addr.clone(),
                tls_addr: listener_addrs.tls_addr.clone(),
                public_tls_addr: listener_addrs.public_tls_addr.clone(),
                routes: Vec::new(),
            },
        )?;

        let result = serve_unix_listener(
            listener,
            Arc::clone(&registry),
            state_write_lock,
            state_path,
            socket_path,
            listener_addrs,
            tls_cert_store,
        )
        .await;
        drop(http_redirect_proxy);
        drop(tls_proxy);
        drop(http_proxy);
        let _ = std::fs::remove_file(socket_path);
        let _ = std::fs::remove_file(state_path);
        result
    })
}

#[cfg(windows)]
pub fn serve_control_at_pipe<'fut>(
    pipe_name: &'fut str,
    state_path: &'fut Path,
) -> lpm_common::BoxFuture<'fut, Result<(), ProxyError>> {
    Box::pin(async move {
        serve_control_at_pipe_with_options(pipe_name, state_path, ProxyDaemonOptions::default())
            .await
    })
}

#[cfg(windows)]
pub fn serve_control_at_pipe_with_options<'fut>(
    pipe_name: &'fut str,
    state_path: &'fut Path,
    options: ProxyDaemonOptions,
) -> lpm_common::BoxFuture<'fut, Result<(), ProxyError>> {
    Box::pin(async move { serve_control_at_first_pipe(&[pipe_name], state_path, options).await })
}

/// Serves the control pipe `pipe_names[0]`, unless a proxy already answers
/// on one of `pipe_names`.
#[cfg(windows)]
pub(crate) async fn serve_control_at_first_pipe<S: AsRef<str> + Sync>(
    pipe_names: &[S],
    state_path: &Path,
    options: ProxyDaemonOptions,
) -> Result<(), ProxyError> {
    let Some(pipe_name) = pipe_names.first().map(AsRef::as_ref) else {
        return Err(ProxyError::Ipc("no control pipe to serve".into()));
    };
    match connect_first_named_pipe_client(pipe_names).await {
        Ok((client, owned)) => match send_request_on_stream(client, ProxyRequest::Status).await {
            Ok(_) => {
                return Err(ProxyError::Ipc(format!(
                    "local proxy daemon already owns {owned}"
                )));
            }
            Err(ProxyError::IpcUnavailable(_)) => {}
            Err(err) => return Err(err),
        },
        Err(ProxyError::IpcUnavailable(_)) => {}
        Err(err) => return Err(err),
    }

    let registry = Arc::new(RwLock::new(RouteRegistry::new()));
    let state_write_lock = Arc::new(tokio::sync::Mutex::new(()));
    let tls_cert_store = options.tls_port.map(|_| TlsCertificateStore::default());
    let tls_proxy = match (options.tls_port, tls_cert_store.clone()) {
        (Some(port), Some(cert_store)) => {
            Some(start_tls_proxy(Arc::clone(&registry), cert_store, port).await?)
        }
        _ => None,
    };
    let http_proxy = match options.http_port {
        Some(port) => Some(start_http_proxy(Arc::clone(&registry), port).await?),
        None => None,
    };
    let http_redirect_proxy = match (options.http_redirect_port, tls_proxy.as_ref()) {
        (Some(port), Some(tls_proxy)) => Some(
            start_http_redirect(
                Arc::clone(&registry),
                port,
                options.public_tls_port.unwrap_or(tls_proxy.port()),
            )
            .await?,
        ),
        (Some(_), None) => {
            return Err(ProxyError::Http(
                "HTTP redirect listener requires a TLS listener".into(),
            ));
        }
        (None, _) => None,
    };
    let listener_addrs = ProxyListenerAddrs {
        public_tls_addr: options
            .public_tls_port
            .map(|port| format!("https://127.0.0.1:{port}")),
        http_addr: http_proxy
            .as_ref()
            .map(|handle| format!("http://{}", handle.addr())),
        http_redirect_addr: http_redirect_proxy
            .as_ref()
            .map(|handle| format!("http://{}", handle.addr())),
        tls_addr: tls_proxy
            .as_ref()
            .map(|handle| format!("https://{}", handle.addr())),
    };
    write_state_file(
        state_path,
        &ProxyDaemonState {
            pid: std::process::id(),
            endpoint: Some(pipe_name.to_string()),
            http_addr: listener_addrs.http_addr.clone(),
            http_redirect_addr: listener_addrs.http_redirect_addr.clone(),
            tls_addr: listener_addrs.tls_addr.clone(),
            public_tls_addr: listener_addrs.public_tls_addr.clone(),
            routes: Vec::new(),
        },
    )?;

    let result = serve_named_pipe_listener(
        pipe_name,
        Arc::clone(&registry),
        state_write_lock,
        state_path,
        listener_addrs,
        tls_cert_store,
    )
    .await;
    drop(http_redirect_proxy);
    drop(tls_proxy);
    drop(http_proxy);
    let _ = std::fs::remove_file(state_path);
    result
}

#[cfg(unix)]
async fn serve_unix_listener(
    listener: tokio::net::UnixListener,
    registry: Arc<RwLock<RouteRegistry>>,
    state_write_lock: Arc<tokio::sync::Mutex<()>>,
    state_path: &Path,
    socket_path: &Path,
    listener_addrs: ProxyListenerAddrs,
    tls_cert_store: Option<TlsCertificateStore>,
) -> Result<(), ProxyError> {
    let mut prune_interval = tokio::time::interval(Duration::from_secs(5));
    let (stop_tx, mut stop_rx) = tokio::sync::mpsc::channel::<()>(1);
    let capacity = Arc::new(tokio::sync::Semaphore::new(CONTROL_CONNECTION_LIMIT));
    let mut connections = tokio::task::JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted
                    .map_err(|err| ProxyError::Ipc(format!("accept control connection: {err}")))?;
                if validate_unix_control_peer(&stream).is_err() {
                    continue;
                }
                let Ok(permit) = Arc::clone(&capacity).try_acquire_owned() else {
                    continue;
                };
                let context = ControlStreamContext {
                    registry: Arc::clone(&registry),
                    state_write_lock: Arc::clone(&state_write_lock),
                    state_path: state_path.to_path_buf(),
                    endpoint: socket_path.display().to_string(),
                    listener_addrs: listener_addrs.clone(),
                    tls_cert_store: tls_cert_store.clone(),
                };
                let stop_tx = stop_tx.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    if matches!(
                        handle_control_stream(
                            stream,
                            context,
                        )
                        .await,
                        Ok(true)
                    ) {
                        let _ = stop_tx.try_send(());
                    }
                });
            }
            _ = prune_interval.tick() => {
                let endpoint = socket_path.display().to_string();
                prune_dead_leases_and_publish(
                    &registry,
                    &state_write_lock,
                    state_path,
                    &endpoint,
                    &listener_addrs,
                    tls_cert_store.as_ref(),
                )
                .await;
            }
            _ = stop_rx.recv() => break,
        }
    }

    connections.abort_all();
    while connections.join_next().await.is_some() {}
    Ok(())
}

#[cfg(windows)]
async fn serve_named_pipe_listener(
    pipe_name: &str,
    registry: Arc<RwLock<RouteRegistry>>,
    state_write_lock: Arc<tokio::sync::Mutex<()>>,
    state_path: &Path,
    listener_addrs: ProxyListenerAddrs,
    tls_cert_store: Option<TlsCertificateStore>,
) -> Result<(), ProxyError> {
    let expected_client_sid = current_user_sid_sddl()?;
    let mut server = create_named_pipe_server(pipe_name, true, &expected_client_sid)?;
    let mut prune_interval = tokio::time::interval(Duration::from_secs(5));
    let (stop_tx, mut stop_rx) = tokio::sync::mpsc::channel::<()>(1);
    let capacity = Arc::new(tokio::sync::Semaphore::new(CONTROL_CONNECTION_LIMIT));
    let mut connections = tokio::task::JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        tokio::select! {
            connected = server.connect() => {
                connected.map_err(|err| ProxyError::Ipc(format!("accept control pipe connection: {err}")))?;
                let stream = server;
                server = create_named_pipe_server(pipe_name, false, &expected_client_sid)?;
                let Ok(permit) = Arc::clone(&capacity).try_acquire_owned() else {
                    continue;
                };
                let context = ControlStreamContext {
                    registry: Arc::clone(&registry),
                    state_write_lock: Arc::clone(&state_write_lock),
                    state_path: state_path.to_path_buf(),
                    endpoint: pipe_name.to_string(),
                    listener_addrs: listener_addrs.clone(),
                    tls_cert_store: tls_cert_store.clone(),
                };
                let stop_tx = stop_tx.clone();
                let expected_client_sid = expected_client_sid.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    if matches!(
                        handle_windows_control_stream(
                            stream,
                            context,
                            expected_client_sid,
                        )
                        .await,
                        Ok(true)
                    ) {
                        let _ = stop_tx.try_send(());
                    }
                });
            }
            _ = prune_interval.tick() => {
                prune_dead_leases_and_publish(
                    &registry,
                    &state_write_lock,
                    state_path,
                    pipe_name,
                    &listener_addrs,
                    tls_cert_store.as_ref(),
                )
                .await;
            }
            _ = stop_rx.recv() => break,
        }
    }

    connections.abort_all();
    while connections.join_next().await.is_some() {}
    Ok(())
}

#[cfg_attr(windows, allow(dead_code))]
pub(crate) async fn handle_control_stream<S>(
    mut stream: S,
    context: ControlStreamContext,
) -> Result<bool, ProxyError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let request = match read_proxy_request_with_timeout(&mut stream).await {
        Ok(request) => request,
        Err(ProxyError::IpcProtocol(message)) if message == EMPTY_CONTROL_FRAME_MESSAGE => {
            return Ok(false);
        }
        Err(err) => return Err(err),
    };
    handle_control_request(&mut stream, request, context).await
}

pub(crate) async fn handle_control_request<S>(
    stream: &mut S,
    request: ProxyRequest,
    context: ControlStreamContext,
) -> Result<bool, ProxyError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    match request {
        ProxyRequest::RegisterLease { owner_pid, routes } => {
            return handle_connection_backed_lease_stream(stream, owner_pid, routes, context).await;
        }
        ProxyRequest::RegisterStagedLease { owner_pid } => {
            return handle_connection_backed_staged_lease_stream(stream, owner_pid, context).await;
        }
        request @ (ProxyRequest::Register { .. }
        | ProxyRequest::Replace { .. }
        | ProxyRequest::Release { .. }) => {
            return handle_transactional_request(stream, request, context).await;
        }
        request => {
            let (response, should_stop) =
                handle_request(&context.registry, request, context.listener_addrs.clone());
            write_response(stream, &response).await?;
            Ok(should_stop)
        }
    }
}

async fn handle_transactional_request<S>(
    stream: &mut S,
    request: ProxyRequest,
    context: ControlStreamContext,
) -> Result<bool, ProxyError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let routes = match &request {
        ProxyRequest::Register { routes, .. } | ProxyRequest::Replace { routes, .. } => {
            Some(routes.as_slice())
        }
        ProxyRequest::Release { .. } => None,
        _ => {
            return Err(ProxyError::IpcProtocol(
                "unsupported transactional control request".to_string(),
            ));
        }
    };
    if let Some(routes) = routes
        && let Err(error) =
            prepare_tls_certificates_if_enabled(context.tls_cert_store.as_ref(), routes).await
    {
        write_response(
            stream,
            &ProxyResponse::Error {
                message: error.to_string(),
            },
        )
        .await?;
        return Ok(false);
    }

    let _write_guard = context.state_write_lock.lock().await;
    let previous_registry = read_registry(&context.registry).clone();
    let previous_certificates = context
        .tls_cert_store
        .as_ref()
        .map(TlsCertificateStore::snapshot)
        .transpose()?;
    let (response, should_stop) =
        handle_request(&context.registry, request, context.listener_addrs.clone());
    if matches!(response, ProxyResponse::Error { .. }) {
        write_response(stream, &response).await?;
        return Ok(should_stop);
    }

    if let Err(write_error) = write_current_state_locked(
        &context.registry,
        &context.state_path,
        &context.endpoint,
        &context.listener_addrs,
        context.tls_cert_store.as_ref(),
    )
    .await
    {
        *write_registry(&context.registry) = previous_registry;
        if let (Some(cert_store), Some(previous_certificates)) =
            (context.tls_cert_store.as_ref(), previous_certificates)
            && let Err(restore_error) = cert_store.replace(previous_certificates)
        {
            return Err(ProxyError::StateWrite(format!(
                "{write_error}; restoring the previous TLS certificate store also failed: {restore_error}"
            )));
        }
        write_response(
            stream,
            &ProxyResponse::Error {
                message: write_error.to_string(),
            },
        )
        .await?;
        return Ok(false);
    }

    if let Err(response_error) = write_response(stream, &response).await {
        *write_registry(&context.registry) = previous_registry;
        if let (Some(cert_store), Some(previous_certificates)) =
            (context.tls_cert_store.as_ref(), previous_certificates)
            && let Err(restore_error) = cert_store.replace(previous_certificates)
        {
            return Err(ProxyError::Ipc(format!(
                "{response_error}; restoring the previous TLS certificate store also failed: {restore_error}"
            )));
        }
        if let Err(restore_error) = write_current_state_locked(
            &context.registry,
            &context.state_path,
            &context.endpoint,
            &context.listener_addrs,
            context.tls_cert_store.as_ref(),
        )
        .await
        {
            return Err(ProxyError::Ipc(format!(
                "{response_error}; restoring the previous proxy state also failed: {restore_error}"
            )));
        }
        return Err(response_error);
    }
    Ok(should_stop)
}

pub(crate) async fn handle_connection_backed_lease_stream<S>(
    stream: &mut S,
    owner_pid: u32,
    routes: Vec<Route>,
    context: ControlStreamContext,
) -> Result<bool, ProxyError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    handle_connection_backed_lease_stream_inner(stream, owner_pid, Some(routes), context).await
}

async fn handle_connection_backed_staged_lease_stream<S>(
    stream: &mut S,
    owner_pid: u32,
    context: ControlStreamContext,
) -> Result<bool, ProxyError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    handle_connection_backed_lease_stream_inner(stream, owner_pid, None, context).await
}

async fn handle_connection_backed_lease_stream_inner<S>(
    stream: &mut S,
    owner_pid: u32,
    initial_routes: Option<Vec<Route>>,
    context: ControlStreamContext,
) -> Result<bool, ProxyError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if let Some(routes) = initial_routes.as_deref()
        && let Err(err) =
            prepare_tls_certificates_if_enabled(context.tls_cert_store.as_ref(), routes).await
    {
        write_response(
            stream,
            &ProxyResponse::Error {
                message: err.to_string(),
            },
        )
        .await?;
        return Ok(false);
    }

    let lease_id = match register_connection_backed_lease(&context, owner_pid, initial_routes).await
    {
        Ok(lease_id) => lease_id,
        Err(err) => {
            write_response(
                stream,
                &ProxyResponse::Error {
                    message: err.to_string(),
                },
            )
            .await?;
            return Ok(false);
        }
    };
    let result = async {
        write_response(stream, &ProxyResponse::Registered { lease_id }).await?;

        let mut staged_routes = None::<(u64, Vec<Route>)>;
        loop {
        let request = match read_proxy_request_after_activity(stream).await {
            Ok(request) => request,
            Err(ProxyError::IpcProtocol(message)) if message == EMPTY_CONTROL_FRAME_MESSAGE => {
                release_connection_backed_lease(&context, lease_id).await?;
                return Ok(false);
            }
            Err(err) => {
                release_connection_backed_lease(&context, lease_id).await?;
                return Err(err);
            }
        };

        match request {
            ProxyRequest::Stage {
                lease_id: requested,
                publication_id,
                routes,
            } if requested == lease_id => {
                if staged_routes.is_some() {
                    write_response(
                        stream,
                        &ProxyResponse::Error {
                            message: "a proxy route publication is already staged".to_string(),
                        },
                    )
                    .await?;
                    continue;
                }
                if let Err(err) =
                    prepare_tls_certificates_if_enabled(context.tls_cert_store.as_ref(), &routes)
                        .await
                {
                    write_response(
                        stream,
                        &ProxyResponse::Error {
                            message: err.to_string(),
                        },
                    )
                    .await?;
                    continue;
                }
                let validation = {
                    let mut candidate = read_registry(&context.registry).clone();
                    candidate.prune_dead_leases();
                    candidate.validate_replacement(lease_id, &routes)
                };
                match validation {
                    Ok(()) => {
                        staged_routes = Some((publication_id, routes));
                        write_response(stream, &ProxyResponse::Staged { publication_id }).await?;
                    }
                    Err(err) => {
                        write_response(
                            stream,
                            &ProxyResponse::Error {
                                message: err.to_string(),
                            },
                        )
                        .await?;
                    }
                }
            }
            ProxyRequest::Commit {
                lease_id: requested,
                publication_id,
            } if requested == lease_id => {
                let Some((staged_id, _)) = staged_routes.as_ref() else {
                    write_response(
                        stream,
                        &ProxyResponse::Error {
                            message: "no proxy route publication is staged".to_string(),
                        },
                    )
                    .await?;
                    continue;
                };
                if *staged_id != publication_id {
                    write_response(
                        stream,
                        &ProxyResponse::Error {
                            message: format!(
                                "proxy route publication {publication_id} does not match staged publication {staged_id}"
                            ),
                        },
                    )
                    .await?;
                    continue;
                }
                let Some((_, routes)) = staged_routes.as_ref() else {
                    continue;
                };
                let routes = routes.clone();
                let response =
                    match commit_connection_backed_routes(&context, lease_id, routes).await {
                        Ok(()) => {
                            staged_routes = None;
                            ProxyResponse::Committed { publication_id }
                        }
                        Err(err) => ProxyResponse::Error {
                            message: err.to_string(),
                        },
                    };
                write_response(stream, &response).await?;
            }
            ProxyRequest::Rollback {
                lease_id: requested,
                publication_id,
            } if requested == lease_id => {
                let matches = staged_routes
                    .as_ref()
                    .is_some_and(|(staged_id, _)| *staged_id == publication_id);
                if matches {
                    staged_routes = None;
                    write_response(stream, &ProxyResponse::RolledBack { publication_id }).await?;
                } else {
                    write_response(
                        stream,
                        &ProxyResponse::Error {
                            message: format!(
                                "proxy route publication {publication_id} is not staged"
                            ),
                        },
                    )
                    .await?;
                }
            }
            ProxyRequest::Release {
                lease_id: requested,
            } if requested == lease_id => {
                match commit_connection_backed_release(&context, lease_id).await {
                    Ok(removed) => {
                        write_response(stream, &ProxyResponse::Released { removed }).await?;
                        return Ok(false);
                    }
                    Err(error) => {
                        write_response(
                            stream,
                            &ProxyResponse::Error {
                                message: error.to_string(),
                            },
                        )
                        .await?;
                    }
                }
            }
            ProxyRequest::Replace {
                lease_id: requested,
                routes,
            } if requested == lease_id => {
                if !routes.is_empty()
                    && let Err(err) = prepare_tls_certificates_if_enabled(
                        context.tls_cert_store.as_ref(),
                        &routes,
                    )
                    .await
                {
                    write_response(
                        stream,
                        &ProxyResponse::Error {
                            message: err.to_string(),
                        },
                    )
                    .await?;
                    continue;
                }

                let response = match commit_connection_backed_routes(&context, lease_id, routes)
                    .await
                {
                    Ok(()) => ProxyResponse::Replaced,
                    Err(err) => ProxyResponse::Error {
                        message: err.to_string(),
                    },
                };
                write_response(stream, &response).await?;
            }
            ProxyRequest::Release { .. }
            | ProxyRequest::Replace { .. }
            | ProxyRequest::Stage { .. }
            | ProxyRequest::Commit { .. }
            | ProxyRequest::Rollback { .. } => {
                write_response(
                    stream,
                    &ProxyResponse::Error {
                        message: format!("lease {lease_id} is bound to this control connection"),
                    },
                )
                .await?;
            }
            ProxyRequest::Register { .. }
            | ProxyRequest::RegisterLease { .. }
            | ProxyRequest::RegisterStagedLease { .. } => {
                write_response(
                    stream,
                    &ProxyResponse::Error {
                        message: "control connection already owns a lease".to_string(),
                    },
                )
                .await?;
            }
            ProxyRequest::Stop => {
                {
                    let _write_guard = context.state_write_lock.lock().await;
                    write_registry(&context.registry).release(lease_id);
                }
                write_response(stream, &ProxyResponse::Stopped).await?;
                return Ok(true);
            }
            request => {
                let (response, _) = handle_request(
                    &context.registry,
                    request,
                    context.listener_addrs.clone(),
                );
                write_response(stream, &response).await?;
            }
        }
    }
    }
    .await;
    if matches!(result, Ok(true)) {
        return Ok(true);
    }
    let cleanup = release_connection_backed_lease(&context, lease_id).await;
    match (result, cleanup) {
        (Ok(should_stop), Ok(())) => Ok(should_stop),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(cleanup_error)) => Err(cleanup_error),
        (Err(error), Err(cleanup_error)) => Err(ProxyError::Ipc(format!(
            "connection-backed proxy lease failed: {error}; lease cleanup also failed: {cleanup_error}"
        ))),
    }
}

async fn register_connection_backed_lease(
    context: &ControlStreamContext,
    owner_pid: u32,
    initial_routes: Option<Vec<Route>>,
) -> Result<RouteLeaseId, ProxyError> {
    let _write_guard = context.state_write_lock.lock().await;
    let previous = read_registry(&context.registry).clone();
    let mut candidate = previous.clone();
    candidate.prune_dead_leases();
    let lease_id = match initial_routes {
        Some(routes) => candidate.register_routes(owner_pid, routes)?,
        None => candidate.register_lease(owner_pid),
    };
    publish_registry(context, previous, candidate).await?;
    Ok(lease_id)
}

async fn commit_connection_backed_routes(
    context: &ControlStreamContext,
    lease_id: RouteLeaseId,
    routes: Vec<Route>,
) -> Result<(), ProxyError> {
    let _write_guard = context.state_write_lock.lock().await;
    let previous = read_registry(&context.registry).clone();
    let mut candidate = previous.clone();
    candidate.prune_dead_leases();
    if routes.is_empty() {
        candidate.restore_routes_for_lease(lease_id, routes)?;
    } else {
        candidate.replace_routes(lease_id, routes)?;
    }
    publish_registry(context, previous, candidate).await
}

async fn prune_dead_leases_and_publish(
    registry: &RwLock<RouteRegistry>,
    state_write_lock: &tokio::sync::Mutex<()>,
    state_path: &Path,
    endpoint: &str,
    listener_addrs: &ProxyListenerAddrs,
    tls_cert_store: Option<&TlsCertificateStore>,
) {
    // Skip the tick if a publish holds the write lock: waiting here would stall
    // the accept loop, and registration/commit already prune dead leases.
    let Ok(_write_guard) = state_write_lock.try_lock() else {
        return;
    };
    let removed = write_registry(registry).prune_dead_leases();
    // A failed refresh keeps the daemon serving the routes it
    // has; stopping it would drop every project's routes.
    if removed > 0
        && let Err(error) = write_current_state_locked(
            registry,
            state_path,
            endpoint,
            listener_addrs,
            tls_cert_store,
        )
        .await
    {
        eprintln!("lpm proxy: could not publish routes after pruning dead leases: {error}");
    }
}

async fn commit_connection_backed_release(
    context: &ControlStreamContext,
    lease_id: RouteLeaseId,
) -> Result<usize, ProxyError> {
    let _write_guard = context.state_write_lock.lock().await;
    let (previous, mut candidate) = {
        let registry = read_registry(&context.registry);
        (registry.clone(), registry.clone())
    };
    let removed = candidate.release(lease_id);
    publish_registry(context, previous, candidate).await?;
    Ok(removed)
}

/// Publishes `candidate` in place of `previous`: its certificates, then its
/// routes, then the state file, restoring `previous` if the state file can't
/// be written. The caller holds the state write lock. Certificates load and
/// the state file is written without the route registry locked, so requests
/// keep routing while either waits on the disk or on another process's
/// certificate lock.
async fn publish_registry(
    context: &ControlStreamContext,
    previous: RouteRegistry,
    candidate: RouteRegistry,
) -> Result<(), ProxyError> {
    let published_routes = candidate.statuses();
    let previous_certificates = context
        .tls_cert_store
        .as_ref()
        .map(TlsCertificateStore::snapshot)
        .transpose()?;
    if let (Some(cert_store), Some(current_keys)) = (
        context.tls_cert_store.as_ref(),
        previous_certificates.clone(),
    ) {
        cert_store.replace(certificates_for(current_keys, published_routes.clone()).await?)?;
    }
    *write_registry(&context.registry) = candidate;

    let state = ProxyDaemonState {
        pid: std::process::id(),
        endpoint: Some(context.endpoint.clone()),
        http_addr: context.listener_addrs.http_addr.clone(),
        http_redirect_addr: context.listener_addrs.http_redirect_addr.clone(),
        tls_addr: context.listener_addrs.tls_addr.clone(),
        public_tls_addr: context.listener_addrs.public_tls_addr.clone(),
        routes: published_routes,
    };
    let state_path = context.state_path.clone();
    let write_result =
        match tokio::task::spawn_blocking(move || write_state_file(&state_path, &state)).await {
            Ok(result) => result,
            Err(error) => Err(ProxyError::StateWrite(format!(
                "state write task failed: {error}"
            ))),
        };
    if let Err(write_error) = write_result {
        *write_registry(&context.registry) = previous;
        if let (Some(cert_store), Some(previous_certificates)) =
            (context.tls_cert_store.as_ref(), previous_certificates)
            && let Err(restore_error) = cert_store.replace(previous_certificates)
        {
            return Err(ProxyError::StateWrite(format!(
                "{write_error}; restoring the previous TLS certificate store also failed: {restore_error}"
            )));
        }
        return Err(write_error);
    }
    Ok(())
}

/// Certificates for `routes`, loaded on the blocking pool: a project that
/// gained a host may wait on its certificate files or another process's
/// certificate lock.
async fn certificates_for(
    current_keys: HashMap<String, Arc<rustls::sign::CertifiedKey>>,
    routes: Vec<RouteStatus>,
) -> Result<HashMap<String, Arc<rustls::sign::CertifiedKey>>, ProxyError> {
    tokio::task::spawn_blocking(move || certificate_map_for_routes(&current_keys, &routes))
        .await
        .map_err(|error| ProxyError::Tls(format!("certificate refresh task failed: {error}")))?
}

pub(crate) async fn release_connection_backed_lease(
    context: &ControlStreamContext,
    lease_id: RouteLeaseId,
) -> Result<(), ProxyError> {
    commit_connection_backed_release(context, lease_id)
        .await
        .map(|_| ())
}

async fn write_current_state_locked(
    registry: &RwLock<RouteRegistry>,
    state_path: &Path,
    endpoint: &str,
    listener_addrs: &ProxyListenerAddrs,
    tls_cert_store: Option<&TlsCertificateStore>,
) -> Result<(), ProxyError> {
    let routes = read_registry(registry).statuses();
    if let Some(cert_store) = tls_cert_store {
        cert_store.replace(certificates_for(cert_store.snapshot()?, routes.clone()).await?)?;
    }
    let state = ProxyDaemonState {
        pid: std::process::id(),
        endpoint: Some(endpoint.to_string()),
        http_addr: listener_addrs.http_addr.clone(),
        http_redirect_addr: listener_addrs.http_redirect_addr.clone(),
        tls_addr: listener_addrs.tls_addr.clone(),
        public_tls_addr: listener_addrs.public_tls_addr.clone(),
        routes,
    };
    let state_path = state_path.to_path_buf();
    tokio::task::spawn_blocking(move || write_state_file(&state_path, &state))
        .await
        .map_err(|error| ProxyError::StateWrite(format!("state write task failed: {error}")))?
}

pub(crate) fn handle_request(
    registry: &RwLock<RouteRegistry>,
    request: ProxyRequest,
    listener_addrs: ProxyListenerAddrs,
) -> (ProxyResponse, bool) {
    match request {
        ProxyRequest::Status => {
            let routes = read_registry(registry).statuses();
            (
                ProxyResponse::Status {
                    status: ProxyStatus {
                        running: true,
                        pid: Some(std::process::id()),
                        http_addr: listener_addrs.http_addr,
                        http_redirect_addr: listener_addrs.http_redirect_addr,
                        tls_addr: listener_addrs.tls_addr,
                        public_tls_addr: listener_addrs.public_tls_addr,
                        routes,
                        stale: false,
                        state_error: None,
                    },
                },
                false,
            )
        }
        ProxyRequest::List => {
            let routes = read_registry(registry).statuses();
            (ProxyResponse::Routes { routes }, false)
        }
        ProxyRequest::Register { owner_pid, routes }
        | ProxyRequest::RegisterLease { owner_pid, routes } => {
            let mut registry = write_registry(registry);
            registry.prune_dead_leases();
            match registry.register_routes(owner_pid, routes) {
                Ok(lease_id) => (ProxyResponse::Registered { lease_id }, false),
                Err(err) => (
                    ProxyResponse::Error {
                        message: err.to_string(),
                    },
                    false,
                ),
            }
        }
        ProxyRequest::RegisterStagedLease { owner_pid } => {
            let mut registry = write_registry(registry);
            registry.prune_dead_leases();
            let lease_id = registry.register_lease(owner_pid);
            (ProxyResponse::Registered { lease_id }, false)
        }
        ProxyRequest::Replace { lease_id, routes } => {
            let mut registry = write_registry(registry);
            registry.prune_dead_leases();
            match registry.replace_routes(lease_id, routes) {
                Ok(()) => (ProxyResponse::Replaced, false),
                Err(err) => (
                    ProxyResponse::Error {
                        message: err.to_string(),
                    },
                    false,
                ),
            }
        }
        ProxyRequest::Release { lease_id } => {
            let mut registry = write_registry(registry);
            let removed = registry.release(lease_id);
            (ProxyResponse::Released { removed }, false)
        }
        ProxyRequest::Stage { .. }
        | ProxyRequest::Commit { .. }
        | ProxyRequest::Rollback { .. } => (
            ProxyResponse::Error {
                message: "staged proxy publications require their lease connection".to_string(),
            },
            false,
        ),
        ProxyRequest::Stop => (ProxyResponse::Stopped, true),
    }
}

#[cfg(test)]
mod connection_cleanup_tests {
    use super::*;

    #[tokio::test]
    async fn failed_registration_response_releases_the_connection_backed_lease() {
        let temp = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(RouteRegistry::new()));
        let context = ControlStreamContext {
            registry: Arc::clone(&registry),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path: temp.path().join("proxy.json"),
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: None,
        };
        let (mut server, client) = tokio::io::duplex(1024);
        drop(client);
        let routes = vec![Route {
            host: "app.localhost".to_string(),
            upstream_port: 3000,
            project_dir: temp.path().to_path_buf(),
            service: Some("web".to_string()),
        }];

        handle_connection_backed_lease_stream(&mut server, std::process::id(), routes, context)
            .await
            .unwrap_err();

        assert!(read_registry(&registry).statuses().is_empty());
    }

    #[tokio::test]
    async fn failed_legacy_registration_state_write_restores_the_registry() {
        let temp = tempfile::tempdir().unwrap();
        let state_path = temp.path().join("proxy.json");
        std::fs::create_dir(&state_path).unwrap();
        let registry = Arc::new(RwLock::new(RouteRegistry::new()));
        let context = ControlStreamContext {
            registry: Arc::clone(&registry),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path,
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: None,
        };
        let (mut server, _client) = tokio::io::duplex(1024);

        let _ = handle_control_request(
            &mut server,
            ProxyRequest::Register {
                owner_pid: std::process::id(),
                routes: vec![Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 3000,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            },
            context,
        )
        .await;

        assert!(read_registry(&registry).statuses().is_empty());
    }

    #[tokio::test]
    async fn failed_legacy_replace_state_write_restores_the_previous_routes() {
        let temp = tempfile::tempdir().unwrap();
        let state_path = temp.path().join("proxy.json");
        std::fs::create_dir(&state_path).unwrap();
        let mut initial = RouteRegistry::new();
        let lease_id = initial
            .register_routes(
                std::process::id(),
                vec![Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 3000,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            )
            .unwrap();
        let registry = Arc::new(RwLock::new(initial));
        let context = ControlStreamContext {
            registry: Arc::clone(&registry),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path,
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: None,
        };
        let (mut server, _client) = tokio::io::duplex(1024);

        let _ = handle_control_request(
            &mut server,
            ProxyRequest::Replace {
                lease_id,
                routes: vec![Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 4000,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            },
            context,
        )
        .await;

        assert_eq!(
            read_registry(&registry)
                .lookup_host("app.localhost")
                .unwrap()
                .upstream_port,
            3000
        );
    }

    #[tokio::test]
    async fn failed_legacy_registration_response_restores_registry_and_state() {
        let temp = tempfile::tempdir().unwrap();
        let state_path = temp.path().join("proxy.json");
        let registry = Arc::new(RwLock::new(RouteRegistry::new()));
        let context = ControlStreamContext {
            registry: Arc::clone(&registry),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path: state_path.clone(),
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: None,
        };
        let (mut server, _client) = tokio::io::duplex(1);

        handle_control_request(
            &mut server,
            ProxyRequest::Register {
                owner_pid: std::process::id(),
                routes: vec![Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 3000,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            },
            context,
        )
        .await
        .unwrap_err();

        assert!(read_registry(&registry).statuses().is_empty());
        let persisted: ProxyDaemonState =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert!(persisted.routes.is_empty());
    }

    #[tokio::test]
    async fn failed_connection_replace_keeps_the_previous_published_routes() {
        let temp = tempfile::tempdir().unwrap();
        let state_path = temp.path().join("proxy.json");
        let registry = Arc::new(RwLock::new(RouteRegistry::new()));
        let context = ControlStreamContext {
            registry: Arc::clone(&registry),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path: state_path.clone(),
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: None,
        };
        let (server, mut client) = tokio::io::duplex(4096);
        let handler = tokio::spawn(handle_control_stream(server, context));
        let registered = send_request_on_stream_ref(
            &mut client,
            ProxyRequest::RegisterLease {
                owner_pid: std::process::id(),
                routes: vec![Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 3000,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            },
        )
        .await
        .unwrap();
        let ProxyResponse::Registered { lease_id } = registered else {
            panic!("expected registered response, got {registered:?}");
        };
        std::fs::remove_file(&state_path).unwrap();
        std::fs::create_dir(&state_path).unwrap();

        let response = send_request_on_stream_ref(
            &mut client,
            ProxyRequest::Replace {
                lease_id,
                routes: vec![Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 4000,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            },
        )
        .await;

        assert!(matches!(response, Ok(ProxyResponse::Error { .. })));
        assert_eq!(
            read_registry(&registry)
                .lookup_host("app.localhost")
                .unwrap()
                .upstream_port,
            3000
        );
        handler.abort();
    }

    #[tokio::test]
    async fn failed_connection_release_keeps_the_lease_published() {
        let temp = tempfile::tempdir().unwrap();
        let state_path = temp.path().join("proxy.json");
        let registry = Arc::new(RwLock::new(RouteRegistry::new()));
        let context = ControlStreamContext {
            registry: Arc::clone(&registry),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path: state_path.clone(),
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: None,
        };
        let (server, mut client) = tokio::io::duplex(4096);
        let handler = tokio::spawn(handle_control_stream(server, context));
        let registered = send_request_on_stream_ref(
            &mut client,
            ProxyRequest::RegisterLease {
                owner_pid: std::process::id(),
                routes: vec![Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 3000,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            },
        )
        .await
        .unwrap();
        let ProxyResponse::Registered { lease_id } = registered else {
            panic!("expected registered response, got {registered:?}");
        };
        std::fs::remove_file(&state_path).unwrap();
        std::fs::create_dir(&state_path).unwrap();

        let response =
            send_request_on_stream_ref(&mut client, ProxyRequest::Release { lease_id }).await;

        assert!(matches!(response, Ok(ProxyResponse::Error { .. })));
        assert!(
            read_registry(&registry)
                .lookup_host("app.localhost")
                .is_some()
        );
        handler.abort();
    }

    #[tokio::test]
    async fn control_stream_times_out_before_an_initial_frame() {
        let temp = tempfile::tempdir().unwrap();
        let context = ControlStreamContext {
            registry: Arc::new(RwLock::new(RouteRegistry::new())),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path: temp.path().join("proxy.json"),
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: None,
        };
        let (server, _silent_client) = tokio::io::duplex(64);

        let error = tokio::time::timeout(
            IPC_REQUEST_TIMEOUT + Duration::from_millis(500),
            handle_control_stream(server, context),
        )
        .await
        .expect("control stream retained a client past the initial-frame deadline")
        .unwrap_err();

        assert!(error.to_string().contains("timed out"), "got {error}");
    }

    #[tokio::test]
    async fn lease_stream_times_out_after_a_partial_control_frame() {
        use tokio::io::AsyncWriteExt;

        let temp = tempfile::tempdir().unwrap();
        let context = ControlStreamContext {
            registry: Arc::new(RwLock::new(RouteRegistry::new())),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path: temp.path().join("proxy.json"),
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: None,
        };
        let (server, mut client) = tokio::io::duplex(1024);
        let handler = tokio::spawn(handle_control_stream(server, context));
        let registered = send_request_on_stream_ref(
            &mut client,
            ProxyRequest::RegisterStagedLease {
                owner_pid: std::process::id(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(registered, ProxyResponse::Registered { .. }));
        client.write_all(b"{").await.unwrap();

        let error = tokio::time::timeout(IPC_REQUEST_TIMEOUT + Duration::from_millis(500), handler)
            .await
            .expect("lease stream retained a partial control frame past its deadline")
            .unwrap()
            .unwrap_err();

        assert!(error.to_string().contains("timed out"), "got {error}");
    }

    #[cfg(all(unix, debug_assertions))]
    #[tokio::test]
    async fn failed_commit_certificate_refresh_restores_routes_and_tls_store() {
        let (_home, _guard) = crate::tests::setup_cert_home_async().await;
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        crate::tests::prepare_project_cert(&project, &["app.localhost"]);
        let mut initial_registry = RouteRegistry::new();
        let lease_id = initial_registry
            .register_routes(
                std::process::id(),
                vec![Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 3000,
                    project_dir: project.clone(),
                    service: Some("web".to_string()),
                }],
            )
            .unwrap();
        let tls_cert_store = TlsCertificateStore::default();
        refresh_tls_cert_store(&tls_cert_store, &initial_registry.statuses()).unwrap();
        std::fs::remove_file(project.join(".lpm/certs/key.pem")).unwrap();
        let registry = Arc::new(RwLock::new(initial_registry));
        let context = ControlStreamContext {
            registry: Arc::clone(&registry),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path: temp.path().join("proxy.json"),
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: Some(tls_cert_store.clone()),
        };

        commit_connection_backed_routes(
            &context,
            lease_id,
            vec![
                Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 4000,
                    project_dir: project.clone(),
                    service: Some("web".to_string()),
                },
                Route {
                    host: "api.localhost".to_string(),
                    upstream_port: 4001,
                    project_dir: project,
                    service: Some("api".to_string()),
                },
            ],
        )
        .await
        .unwrap_err();

        let routes = read_registry(&registry).statuses();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].upstream_port, 3000);
        assert!(tls_cert_store.get("app.localhost").is_some());
        assert!(tls_cert_store.get("api.localhost").is_none());
    }

    #[cfg(all(unix, debug_assertions))]
    #[tokio::test]
    async fn failed_state_write_restores_the_previous_tls_certificate_store() {
        let (_home, _guard) = crate::tests::setup_cert_home_async().await;
        let previous_project = tempfile::tempdir().unwrap();
        crate::tests::prepare_project_cert(previous_project.path(), &["app.localhost"]);
        let next_project = tempfile::tempdir().unwrap();
        crate::tests::prepare_project_cert(next_project.path(), &["api.localhost"]);
        let mut initial = RouteRegistry::new();
        initial
            .register_routes(
                std::process::id(),
                vec![Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 3000,
                    project_dir: previous_project.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            )
            .unwrap();
        let store = TlsCertificateStore::default();
        refresh_tls_cert_store(&store, &initial.statuses()).unwrap();
        let registry = Arc::new(RwLock::new(initial));
        let state_path_parent = tempfile::tempdir().unwrap();
        let state_path = state_path_parent.path().join("proxy.json");
        std::fs::create_dir(&state_path).unwrap();
        let context = ControlStreamContext {
            registry: Arc::clone(&registry),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path,
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: Some(store.clone()),
        };

        register_connection_backed_lease(
            &context,
            std::process::id(),
            Some(vec![Route {
                host: "api.localhost".to_string(),
                upstream_port: 4000,
                project_dir: next_project.path().to_path_buf(),
                service: Some("api".to_string()),
            }]),
        )
        .await
        .unwrap_err();

        assert!(store.get("app.localhost").is_some());
        assert!(store.get("api.localhost").is_none());
        let routes = read_registry(&registry).statuses();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].host, "app.localhost");
    }

    #[tokio::test]
    async fn staged_lease_registration_survives_concurrent_route_publish() {
        let temp = tempfile::tempdir().unwrap();
        let state_path = temp.path().join("proxy.json");
        let mut initial = RouteRegistry::new();
        let lease_a = initial.register_lease(std::process::id());
        let registry = Arc::new(RwLock::new(initial));
        let context = ControlStreamContext {
            registry: Arc::clone(&registry),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path: state_path.clone(),
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: None,
        };

        let hold_publish = context.state_write_lock.lock().await;
        let mut candidate = read_registry(&registry).clone();
        candidate
            .replace_routes(
                lease_a,
                vec![Route {
                    host: "alpha.localhost".to_string(),
                    upstream_port: 3001,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            )
            .unwrap();

        let (server_b, mut client_b) = tokio::io::duplex(4096);
        let handler_b = tokio::spawn(handle_control_stream(server_b, context.clone()));
        let register_b = tokio::spawn(async move {
            let response = send_request_on_stream_ref(
                &mut client_b,
                ProxyRequest::RegisterStagedLease {
                    owner_pid: std::process::id(),
                },
            )
            .await;
            (client_b, response)
        });

        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(
            !register_b.is_finished(),
            "registration must wait for state_write_lock"
        );
        *write_registry(&registry) = candidate;
        drop(hold_publish);

        let (mut client_b, registered_b) = register_b.await.unwrap();
        let ProxyResponse::Registered { lease_id: lease_b } = registered_b.unwrap() else {
            panic!("expected registered response for concurrent staged lease");
        };

        let staged = send_request_on_stream_ref(
            &mut client_b,
            ProxyRequest::Stage {
                lease_id: lease_b,
                publication_id: 1,
                routes: vec![Route {
                    host: "beta.localhost".to_string(),
                    upstream_port: 3002,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            },
        )
        .await
        .unwrap();
        assert_eq!(staged, ProxyResponse::Staged { publication_id: 1 });

        let committed = send_request_on_stream_ref(
            &mut client_b,
            ProxyRequest::Commit {
                lease_id: lease_b,
                publication_id: 1,
            },
        )
        .await
        .unwrap();
        assert_eq!(committed, ProxyResponse::Committed { publication_id: 1 });

        assert_eq!(
            read_registry(&registry)
                .lookup_host("alpha.localhost")
                .map(|route| route.upstream_port),
            Some(3001)
        );
        assert_eq!(
            read_registry(&registry)
                .lookup_host("beta.localhost")
                .map(|route| route.upstream_port),
            Some(3002)
        );
        let persisted: ProxyDaemonState =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(persisted.routes.len(), 2);

        drop(client_b);
        let _ = handler_b.await;
    }

    #[tokio::test]
    async fn direct_lease_registration_survives_concurrent_route_publish() {
        let temp = tempfile::tempdir().unwrap();
        let state_path = temp.path().join("proxy.json");
        let mut initial = RouteRegistry::new();
        let lease_a = initial.register_lease(std::process::id());
        let registry = Arc::new(RwLock::new(initial));
        let context = ControlStreamContext {
            registry: Arc::clone(&registry),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path: state_path.clone(),
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: None,
        };

        let hold_publish = context.state_write_lock.lock().await;
        let mut candidate = read_registry(&registry).clone();
        candidate
            .replace_routes(
                lease_a,
                vec![Route {
                    host: "alpha.localhost".to_string(),
                    upstream_port: 3001,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            )
            .unwrap();

        let (server_b, mut client_b) = tokio::io::duplex(4096);
        let handler_b = tokio::spawn(handle_control_stream(server_b, context.clone()));
        let project_dir = temp.path().to_path_buf();
        let register_b = tokio::spawn(async move {
            let response = send_request_on_stream_ref(
                &mut client_b,
                ProxyRequest::RegisterLease {
                    owner_pid: std::process::id(),
                    routes: vec![Route {
                        host: "beta.localhost".to_string(),
                        upstream_port: 3002,
                        project_dir,
                        service: Some("web".to_string()),
                    }],
                },
            )
            .await;
            (client_b, response)
        });

        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(
            !register_b.is_finished(),
            "registration must wait for state_write_lock"
        );
        *write_registry(&registry) = candidate;
        drop(hold_publish);

        let (client_b, registered_b) = register_b.await.unwrap();
        assert!(matches!(
            registered_b.unwrap(),
            ProxyResponse::Registered { .. }
        ));
        assert_eq!(
            read_registry(&registry)
                .lookup_host("alpha.localhost")
                .map(|route| route.upstream_port),
            Some(3001)
        );
        assert_eq!(
            read_registry(&registry)
                .lookup_host("beta.localhost")
                .map(|route| route.upstream_port),
            Some(3002)
        );
        let persisted: ProxyDaemonState =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(persisted.routes.len(), 2);

        drop(client_b);
        let _ = handler_b.await;
    }

    #[tokio::test]
    async fn staging_routes_ignores_dead_owner_without_mutating_registry_before_commit() {
        let temp = tempfile::tempdir().unwrap();
        let state_path = temp.path().join("proxy.json");
        let registry = Arc::new(RwLock::new(RouteRegistry::new()));
        let context = ControlStreamContext {
            registry: Arc::clone(&registry),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path: state_path.clone(),
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: None,
        };

        let (server, mut client) = tokio::io::duplex(4096);
        let handler = tokio::spawn(handle_control_stream(server, context.clone()));
        let registered = send_request_on_stream_ref(
            &mut client,
            ProxyRequest::RegisterStagedLease {
                owner_pid: std::process::id(),
            },
        )
        .await
        .unwrap();
        let ProxyResponse::Registered { lease_id } = registered else {
            panic!("expected registered response, got {registered:?}");
        };

        write_registry(&registry)
            .register_routes(
                0,
                vec![Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 3000,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            )
            .unwrap();

        let hold_publish = context.state_write_lock.lock().await;
        let staged = send_request_on_stream_ref(
            &mut client,
            ProxyRequest::Stage {
                lease_id,
                publication_id: 1,
                routes: vec![Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 4000,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            },
        )
        .await
        .unwrap();
        assert_eq!(staged, ProxyResponse::Staged { publication_id: 1 });
        assert_eq!(
            read_registry(&registry)
                .lookup_host("app.localhost")
                .map(|route| route.upstream_port),
            Some(3000),
            "staging must not mutate the live registry before commit"
        );

        let rolled_back = send_request_on_stream_ref(
            &mut client,
            ProxyRequest::Rollback {
                lease_id,
                publication_id: 1,
            },
        )
        .await
        .unwrap();
        assert_eq!(rolled_back, ProxyResponse::RolledBack { publication_id: 1 });
        assert_eq!(
            read_registry(&registry)
                .lookup_host("app.localhost")
                .map(|route| route.upstream_port),
            Some(3000)
        );
        drop(hold_publish);

        let staged_again = send_request_on_stream_ref(
            &mut client,
            ProxyRequest::Stage {
                lease_id,
                publication_id: 2,
                routes: vec![Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 4000,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            },
        )
        .await
        .unwrap();
        assert_eq!(staged_again, ProxyResponse::Staged { publication_id: 2 });
        let committed = send_request_on_stream_ref(
            &mut client,
            ProxyRequest::Commit {
                lease_id,
                publication_id: 2,
            },
        )
        .await
        .unwrap();
        assert_eq!(committed, ProxyResponse::Committed { publication_id: 2 });
        assert_eq!(
            read_registry(&registry)
                .lookup_host("app.localhost")
                .map(|route| route.upstream_port),
            Some(4000)
        );

        drop(client);
        let _ = handler.await;
    }

    #[tokio::test]
    async fn dead_lease_prune_skips_while_publish_holds_write_lock() {
        let temp = tempfile::tempdir().unwrap();
        let state_path = temp.path().join("proxy.json");
        let mut initial = RouteRegistry::new();
        let live_lease = initial.register_lease(std::process::id());
        initial
            .register_routes(
                0,
                vec![Route {
                    host: "stale.localhost".to_string(),
                    upstream_port: 3000,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("stale".to_string()),
                }],
            )
            .unwrap();
        let registry = Arc::new(RwLock::new(initial));
        let state_write_lock = Arc::new(tokio::sync::Mutex::new(()));

        let hold_publish = state_write_lock.lock().await;
        let mut candidate = read_registry(&registry).clone();
        candidate
            .replace_routes(
                live_lease,
                vec![Route {
                    host: "live.localhost".to_string(),
                    upstream_port: 3001,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            )
            .unwrap();

        prune_dead_leases_and_publish(
            &registry,
            &state_write_lock,
            &state_path,
            "test-endpoint",
            &ProxyListenerAddrs::default(),
            None,
        )
        .await;
        assert!(
            read_registry(&registry)
                .lookup_host("stale.localhost")
                .is_some(),
            "prune must skip instead of mutating or stalling while state_write_lock is held"
        );

        *write_registry(&registry) = candidate;
        drop(hold_publish);

        prune_dead_leases_and_publish(
            &registry,
            &state_write_lock,
            &state_path,
            "test-endpoint",
            &ProxyListenerAddrs::default(),
            None,
        )
        .await;
        assert!(
            read_registry(&registry)
                .lookup_host("stale.localhost")
                .is_none()
        );
        assert_eq!(
            read_registry(&registry)
                .lookup_host("live.localhost")
                .map(|route| route.upstream_port),
            Some(3001)
        );
        let persisted: ProxyDaemonState =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(persisted.routes.len(), 1);
        assert_eq!(persisted.routes[0].host, "live.localhost");
    }

    #[tokio::test]
    async fn dead_lease_prune_succeeds_even_when_state_file_cannot_be_written() {
        let temp = tempfile::tempdir().unwrap();
        let state_path = temp.path().join("proxy.json");
        std::fs::create_dir(&state_path).unwrap();
        let mut initial = RouteRegistry::new();
        initial
            .register_routes(
                0,
                vec![Route {
                    host: "stale.localhost".to_string(),
                    upstream_port: 3000,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("stale".to_string()),
                }],
            )
            .unwrap();
        let registry = Arc::new(RwLock::new(initial));
        let state_write_lock = Arc::new(tokio::sync::Mutex::new(()));

        prune_dead_leases_and_publish(
            &registry,
            &state_write_lock,
            &state_path,
            "test-endpoint",
            &ProxyListenerAddrs::default(),
            None,
        )
        .await;

        assert!(
            read_registry(&registry)
                .lookup_host("stale.localhost")
                .is_none()
        );
    }

    #[tokio::test]
    async fn failed_connection_lease_registration_state_write_restores_the_registry() {
        let temp = tempfile::tempdir().unwrap();
        let state_path = temp.path().join("proxy.json");
        std::fs::create_dir(&state_path).unwrap();
        let registry = Arc::new(RwLock::new(RouteRegistry::new()));
        let context = ControlStreamContext {
            registry: Arc::clone(&registry),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path,
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: None,
        };
        let (server, mut client) = tokio::io::duplex(4096);
        let handler = tokio::spawn(handle_control_stream(server, context));

        let response = send_request_on_stream_ref(
            &mut client,
            ProxyRequest::RegisterLease {
                owner_pid: std::process::id(),
                routes: vec![Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 3000,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            },
        )
        .await
        .unwrap();

        assert!(matches!(response, ProxyResponse::Error { .. }));
        assert!(read_registry(&registry).statuses().is_empty());
        assert!(!handler.await.unwrap().unwrap());
    }

    #[tokio::test]
    async fn stop_on_lease_stream_still_signals_shutdown_when_state_write_fails() {
        let temp = tempfile::tempdir().unwrap();
        let state_path = temp.path().join("proxy.json");
        let registry = Arc::new(RwLock::new(RouteRegistry::new()));
        let context = ControlStreamContext {
            registry: Arc::clone(&registry),
            state_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            state_path: state_path.clone(),
            endpoint: "test-endpoint".to_string(),
            listener_addrs: ProxyListenerAddrs::default(),
            tls_cert_store: None,
        };
        let (server, mut client) = tokio::io::duplex(4096);
        let handler = tokio::spawn(handle_control_stream(server, context));
        let registered = send_request_on_stream_ref(
            &mut client,
            ProxyRequest::RegisterLease {
                owner_pid: std::process::id(),
                routes: vec![Route {
                    host: "app.localhost".to_string(),
                    upstream_port: 3000,
                    project_dir: temp.path().to_path_buf(),
                    service: Some("web".to_string()),
                }],
            },
        )
        .await
        .unwrap();
        assert!(matches!(registered, ProxyResponse::Registered { .. }));

        std::fs::remove_file(&state_path).unwrap();
        std::fs::create_dir(&state_path).unwrap();

        let stopped = send_request_on_stream_ref(&mut client, ProxyRequest::Stop)
            .await
            .unwrap();
        assert_eq!(stopped, ProxyResponse::Stopped);
        assert!(
            handler.await.unwrap().unwrap(),
            "Stop must still signal daemon shutdown even if state persistence fails"
        );
        assert!(read_registry(&registry).statuses().is_empty());
    }
}
