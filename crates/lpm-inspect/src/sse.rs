//! Server-Sent Events (SSE) endpoint for real-time request streaming.
//!
//! Browsers connect to `GET /api/stream` and receive a continuous stream of
//! captured requests as they flow through the tunnel. Uses `tokio::sync::broadcast`
//! so multiple browser tabs can subscribe independently.
//!
//! # Backpressure
//!
//! The broadcast channel has a bounded capacity (512 events). If a browser
//! falls behind (e.g., tab in background), it receives a `lagged` event
//! with the count of missed events, and should re-fetch via the REST API.

use crate::server::ServerShutdown;
use crate::state::{DbRefreshEvent, InspectorState};
use axum::Extension;
use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::StreamExt;
use futures_util::stream::Stream;
use std::convert::Infallible;

/// SSE stream handler.
///
/// Each connected browser gets an independent receiver from the broadcast channel.
/// Events are JSON-serialized request summaries. Full bodies remain available
/// through the authenticated request-detail endpoint.
pub async fn stream(
    State(state): State<InspectorState>,
    Extension(shutdown): Extension<ServerShutdown>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let mut rx = state.subscribe();
    let observes_database = state.observes_database();
    let mut db_rx = if observes_database {
        Some(state.subscribe_db_refresh().await)
    } else {
        None
    };

    let stream = async_stream::stream! {
        // Close the fetch-before-subscribe race in the standalone observer:
        // once EventSource is established, force one authoritative reload.
        if observes_database {
            yield Ok(Event::default().event("refresh").data("{}"));
        }

        loop {
            tokio::select! {
                received = rx.recv() => match received {
                    Ok(capture) => {
                        match serde_json::to_string(capture.as_ref()) {
                            Ok(json) => {
                                yield Ok(Event::default().event("request").data(json));
                            }
                            Err(e) => {
                                tracing::warn!("failed to serialize SSE event: {e}");
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                        let gap = serde_json::json!({ "missed": count });
                        yield Ok(Event::default().event("lagged").data(gap.to_string()));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        break;
                    }
                },
                refresh = async {
                    match db_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if db_rx.is_some() => match refresh {
                    Ok(DbRefreshEvent::Refresh)
                    | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        yield Ok(Event::default().event("refresh").data("{}"));
                    }
                    Ok(DbRefreshEvent::StorageError) => {
                        yield Ok(Event::default().event("storage_error").data("{}"));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        db_rx = None;
                    }
                }
            }
        }
    };

    Sse::new(stream.take_until(shutdown.requested())).keep_alive(KeepAlive::default())
}

/// SSE stream for WebSocket events.
pub async fn ws_stream(
    State(state): State<InspectorState>,
    Extension(shutdown): Extension<ServerShutdown>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let mut rx = state.subscribe_ws();

    let stream = async_stream::stream! {
        loop {
            match rx.recv().await {
                Ok(event) => {
                    match serde_json::to_string(&*event) {
                        Ok(json) => {
                            yield Ok(Event::default().event("ws_event").data(json));
                        }
                        Err(e) => {
                            tracing::warn!("failed to serialize WS SSE event: {e}");
                        }
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                    let gap = serde_json::json!({ "missed": count });
                    yield Ok(Event::default().event("ws_lagged").data(gap.to_string()));
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    break;
                }
            }
        }
    };

    Sse::new(stream.take_until(shutdown.requested())).keep_alive(KeepAlive::default())
}
