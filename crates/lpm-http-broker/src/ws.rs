//! WebSocket MITM relay via `tokio-tungstenite`: strips `Sec-WebSocket-Extensions`,
//! substitutes single-occurrence JSON field placements (Phoenix v1 objects & v2 arrays
//! for `phx_join` / `access_token`), scrubs server-to-client frames, and binds
//! lifetime to session revocation.

use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use lpm_env_companion::brokered::HttpPlacement;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio_tungstenite::WebSocketStream;
use tungstenite::Message;

use crate::matching::{ActiveHttpBinding, binding_matches_host};
use crate::scrub::ResponseScrubber;

/// Outcome statistics of a relayed WebSocket session.
#[derive(Debug, Clone, Default)]
pub struct WsRelayStats {
    pub substituted_frames: u64,
    pub scrubbed_frames: u64,
    pub bytes_to_client: u64,
    pub bytes_to_upstream: u64,
}

/// Relays frames bidirectionally between `client_ws` and `upstream_ws` until
/// either side closes or `revoke_rx` fires.
pub async fn relay_websocket<C, U>(
    client_ws: WebSocketStream<C>,
    upstream_ws: WebSocketStream<U>,
    connect_host: String,
    canonical_path: String,
    bindings: Arc<Vec<ActiveHttpBinding>>,
    scrubber: Arc<ResponseScrubber>,
    mut revoke_rx: watch::Receiver<bool>,
) -> WsRelayStats
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut c_sink, mut c_stream) = client_ws.split();
    let (mut u_sink, mut u_stream) = upstream_ws.split();

    let mut stats = WsRelayStats::default();

    loop {
        if *revoke_rx.borrow() {
            let _ = c_sink.close().await;
            let _ = u_sink.close().await;
            break;
        }
        tokio::select! {
            biased;
            _ = revoke_rx.changed() => {
                if *revoke_rx.borrow() {
                    let _ = c_sink.close().await;
                    let _ = u_sink.close().await;
                    break;
                }
            }
            c_msg = c_stream.next() => {
                match c_msg {
                    Some(Ok(msg)) => {
                        let out_msg = match msg {
                            Message::Text(text) => {
                                stats.bytes_to_upstream = stats.bytes_to_upstream.saturating_add(text.len() as u64);
                                match rewrite_client_ws_text_frame(
                                    text.as_str(),
                                    &connect_host,
                                    &canonical_path,
                                    &bindings,
                                ) {
                                    WsFrameAction::Forward(s) => Message::Text(s.into()),
                                    WsFrameAction::Substituted(s) => {
                                        stats.substituted_frames += 1;
                                        Message::Text(s.into())
                                    }
                                }
                            }
                            Message::Binary(b) => {
                                stats.bytes_to_upstream = stats.bytes_to_upstream.saturating_add(b.len() as u64);
                                // Binary frames are never substituted.
                                Message::Binary(b)
                            }
                            Message::Ping(p) => Message::Ping(p),
                            Message::Pong(p) => Message::Pong(p),
                            Message::Close(frame) => {
                                let _ = u_sink.send(Message::Close(frame)).await;
                                break;
                            }
                            Message::Frame(_) => continue,
                        };
                        if u_sink.send(out_msg).await.is_err() {
                            break;
                        }
                    }
                    Some(Err(_)) | None => {
                        let _ = u_sink.close().await;
                        break;
                    }
                }
            }
            u_msg = u_stream.next() => {
                match u_msg {
                    Some(Ok(msg)) => {
                        let out_msg = match msg {
                            Message::Text(text) => {
                                let (scrubbed, hit) = scrubber.scrub_slice(text.as_bytes());
                                if hit {
                                    stats.scrubbed_frames += 1;
                                }
                                stats.bytes_to_client = stats.bytes_to_client.saturating_add(scrubbed.len() as u64);
                                let s = String::from_utf8(scrubbed)
                                    .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
                                Message::Text(s.into())
                            }
                            Message::Binary(bin) => {
                                let (scrubbed, hit) = scrubber.scrub_slice(&bin);
                                if hit {
                                    stats.scrubbed_frames += 1;
                                }
                                stats.bytes_to_client = stats.bytes_to_client.saturating_add(scrubbed.len() as u64);
                                Message::Binary(scrubbed.into())
                            }
                            Message::Ping(p) => Message::Ping(p),
                            Message::Pong(p) => Message::Pong(p),
                            Message::Close(frame) => {
                                let _ = c_sink.send(Message::Close(frame)).await;
                                break;
                            }
                            Message::Frame(_) => continue,
                        };
                        if c_sink.send(out_msg).await.is_err() {
                            break;
                        }
                    }
                    Some(Err(_)) | None => {
                        let _ = c_sink.close().await;
                        break;
                    }
                }
            }
        }
    }

    stats
}

#[derive(Debug, PartialEq, Eq)]
pub enum WsFrameAction {
    Forward(String),
    Substituted(String),
}

/// Evaluates a single client->server WebSocket text frame for placement-bound
/// JSON field substitution (Phoenix v1 objects and Phoenix v2 5-element arrays).
///
/// Substitutes ONLY when:
/// - The binding matches `connect_host` and the upgrade `canonical_path` matches
///   `WebsocketJsonField.path_prefix`.
/// - The stand-in occurs **at most once** in the entire raw frame (prevents
///   duplicate-key / reflection smuggling).
/// - The frame parses as a Phoenix v1 object (`{"event": ..., "payload": ...}`)
///   or Phoenix v2 array (`[join_ref, ref, topic, event, payload]`) whose event
///   is in `events` and whose exact `field_path` value equals the stand-in.
pub fn rewrite_client_ws_text_frame(
    raw_text: &str,
    connect_host: &str,
    canonical_path: &str,
    bindings: &[ActiveHttpBinding],
) -> WsFrameAction {
    // Find which binding's stand-in appears in the frame.
    let mut candidate: Option<&ActiveHttpBinding> = None;
    for active in bindings {
        if active.standin.is_empty() {
            continue;
        }
        let occurrences = raw_text.matches(&active.standin).count();
        if occurrences == 0 {
            continue;
        }
        // Multiple occurrences or stand-ins from multiple bindings -> never substitute.
        if occurrences > 1 || candidate.is_some() {
            return WsFrameAction::Forward(raw_text.to_owned());
        }
        if !binding_matches_host(&active.binding, connect_host) {
            return WsFrameAction::Forward(raw_text.to_owned());
        }
        candidate = Some(active);
    }

    let Some(active) = candidate else {
        return WsFrameAction::Forward(raw_text.to_owned());
    };
    let Ok(real_str) = std::str::from_utf8(&active.real_secret) else {
        return WsFrameAction::Forward(raw_text.to_owned());
    };
    if real_str.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return WsFrameAction::Forward(raw_text.to_owned());
    }

    let Ok(mut json) = serde_json::from_str::<Value>(raw_text) else {
        return WsFrameAction::Forward(raw_text.to_owned());
    };

    for placement in &active.binding.placements {
        let HttpPlacement::WebsocketJsonField {
            path_prefix,
            events,
            field_path,
        } = placement
        else {
            continue;
        };
        if !ws_path_matches_prefix(canonical_path, path_prefix) {
            continue;
        }
        if try_substitute_phoenix_frame(&mut json, events, field_path, &active.standin, real_str)
            && let Ok(serialized) = serde_json::to_string(&json)
        {
            return WsFrameAction::Substituted(serialized);
        }
    }

    WsFrameAction::Forward(raw_text.to_owned())
}

fn ws_path_matches_prefix(canonical_path: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    let c = canonical_path.trim_end_matches('/');
    c == p || c.strip_prefix(p).is_some_and(|rest| rest.starts_with('/'))
}

fn try_substitute_phoenix_frame(
    root: &mut Value,
    allowed_events: &[String],
    field_path: &[String],
    standin: &str,
    real_str: &str,
) -> bool {
    if field_path.is_empty() {
        return false;
    }
    match root {
        // Phoenix v1 object: {"topic": "...", "event": "phx_join", "payload": {...}, "ref": "..."}
        Value::Object(obj) => {
            let Some(event_name) = obj.get("event").and_then(Value::as_str) else {
                return false;
            };
            if !allowed_events.iter().any(|e| e == event_name) {
                return false;
            }
            substitute_at_path(root, field_path, standin, real_str)
        }
        // Phoenix v2 array: [join_ref, ref, topic, event, payload]
        Value::Array(arr) if arr.len() == 5 => {
            let Some(event_name) = arr[3].as_str() else {
                return false;
            };
            if !allowed_events.iter().any(|e| e == event_name) {
                return false;
            }
            // In Phoenix v2, `arr[4]` is the payload object; strip leading `"payload"` segment.
            let sub_path = if field_path.first().map(String::as_str) == Some("payload") {
                &field_path[1..]
            } else {
                field_path
            };
            if sub_path.is_empty() {
                return false;
            }
            substitute_at_path(&mut arr[4], sub_path, standin, real_str)
        }
        _ => false,
    }
}

fn substitute_at_path(node: &mut Value, path: &[String], standin: &str, real_str: &str) -> bool {
    let mut cur = node;
    for seg in path {
        let Some(obj) = cur.as_object_mut() else {
            return false;
        };
        let Some(next) = obj.get_mut(seg.as_str()) else {
            return false;
        };
        cur = next;
    }
    if cur.as_str() == Some(standin) {
        *cur = Value::String(real_str.to_owned());
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_env_companion::brokered::{
        HttpBinding, HttpPathPolicy, HttpPathRule, HttpPlaceholderKind, HttpUpstreamTrust,
        PlaceholderCharset,
    };
    use zeroize::Zeroizing;

    fn supabase_binding(standin: &str, real: &str) -> ActiveHttpBinding {
        ActiveHttpBinding {
            env_key: "SUPABASE_SERVICE_ROLE_KEY".to_owned(),
            binding: HttpBinding {
                hosts: vec!["proj.supabase.co".to_owned()],
                placements: vec![HttpPlacement::WebsocketJsonField {
                    path_prefix: "/realtime/v1/".to_owned(),
                    events: vec!["phx_join".to_owned(), "access_token".to_owned()],
                    field_path: vec!["payload".to_owned(), "access_token".to_owned()],
                }],
                path_policy: HttpPathPolicy::DenyList {
                    denied: vec![HttpPathRule {
                        methods: vec![],
                        path_prefix: "/functions/v1".to_owned(),
                        exact: false,
                    }],
                },
                preset_id: Some("supabase".to_owned()),
                placeholder: HttpPlaceholderKind::SameClassRandom {
                    charset: PlaceholderCharset::Alphanumeric,
                    length: 32,
                },
                upstream_trust: HttpUpstreamTrust::BundledRoots {},
                redact_response_fields: vec![],
                is_admin_class: false,
            },
            standin: standin.to_owned(),
            real_secret: Zeroizing::new(real.as_bytes().to_vec()),
        }
    }

    #[test]
    fn phoenix_v1_and_v2_frames_substitute_only_allowed_events_and_single_occurrences() {
        let standin = "sb_secret_lpm123456789012345678";
        let real = "sb_secret_realvalue987654321098";
        let bindings = vec![supabase_binding(standin, real)];

        // Phoenix v1 phx_join -> substituted
        let v1_join = format!(
            r#"{{"topic":"realtime:public","event":"phx_join","payload":{{"access_token":"{standin}"}},"ref":"1"}}"#
        );
        let WsFrameAction::Substituted(out) = rewrite_client_ws_text_frame(
            &v1_join,
            "proj.supabase.co",
            "/realtime/v1/websocket",
            &bindings,
        ) else {
            panic!("expected v1 phx_join substitution");
        };
        assert!(out.contains(real));
        assert!(!out.contains(standin));

        // Phoenix v2 access_token array -> substituted
        let v2_tok =
            format!(r#"["1","2","realtime:public","access_token",{{"access_token":"{standin}"}}]"#);
        let WsFrameAction::Substituted(out2) = rewrite_client_ws_text_frame(
            &v2_tok,
            "proj.supabase.co",
            "/realtime/v1/websocket",
            &bindings,
        ) else {
            panic!("expected v2 access_token substitution");
        };
        assert!(out2.contains(real));

        // Disallowed event (`broadcast`) -> NOT substituted
        let bad_ev =
            format!(r#"["1","2","realtime:public","broadcast",{{"access_token":"{standin}"}}]"#);
        assert!(matches!(
            rewrite_client_ws_text_frame(
                &bad_ev,
                "proj.supabase.co",
                "/realtime/v1/websocket",
                &bindings
            ),
            WsFrameAction::Forward(_)
        ));

        // Duplicate occurrence in one frame -> NOT substituted
        let dup = format!(
            r#"{{"topic":"{standin}","event":"phx_join","payload":{{"access_token":"{standin}"}},"ref":"1"}}"#
        );
        assert!(matches!(
            rewrite_client_ws_text_frame(
                &dup,
                "proj.supabase.co",
                "/realtime/v1/websocket",
                &bindings
            ),
            WsFrameAction::Forward(_)
        ));

        // Wrong path prefix -> NOT substituted
        assert!(matches!(
            rewrite_client_ws_text_frame(
                &v1_join,
                "proj.supabase.co",
                "/other/v1/websocket",
                &bindings
            ),
            WsFrameAction::Forward(_)
        ));
    }
}
