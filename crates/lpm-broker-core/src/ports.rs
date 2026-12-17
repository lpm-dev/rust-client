//! Fixed 64-port local broker block (`23552..=23615`) allocator with one
//! shared HTTPS proxy listener port, 60 s ended-session port hold, oldest-hold
//! reclamation, and strict preferred-port PG resume support.

use std::collections::BTreeSet;

use lpm_broker_protocol::{PORT_BLOCK_END, PORT_BLOCK_START, SessionId, is_in_port_block};
use thiserror::Error;

/// Number of ports in the frozen local broker block (`23552..=23615`).
pub const PORT_BLOCK_COUNT: usize = (PORT_BLOCK_END - PORT_BLOCK_START + 1) as usize;
/// Hold duration after a session closes before a port returns to the free pool (60 s).
pub const PORT_HOLD_MS: u64 = 60_000;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PortAllocError {
    #[error(
        "all {PORT_BLOCK_COUNT} broker ports ({PORT_BLOCK_START}..={PORT_BLOCK_END}) are in use"
    )]
    PortsExhausted,
    #[error("requested port {0} is outside {PORT_BLOCK_START}..={PORT_BLOCK_END}")]
    PortOutOfRange(u16),
    #[error("duplicate preferred port {0} in a single session request")]
    DuplicatePreferredPort(u16),
    #[error("preferred resume port {0} is already in use by another live session")]
    PreferredPortBusy(u16),
}

/// Typed purpose of a port allocation so no PG binding ID can ever collide with
/// the shared HTTPS proxy listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortRequestKind {
    PgBinding {
        binding_id: String,
        preferred_port: Option<u16>,
        /// When true (Agent-restart PG resume), a busy preferred port fails
        /// instead of silently switching to another port.
        require_preferred: bool,
    },
    SharedHttpProxy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PortSlot {
    Free,
    ActivePg {
        session_id: SessionId,
        binding_id: String,
    },
    ActiveSharedHttp {
        sessions: BTreeSet<SessionId>,
    },
    Held {
        released_at_ms: u64,
        release_seq: u64,
        last_binding_id: Option<String>,
    },
}

/// Allocated PostgreSQL `(binding_id, port)` pairs and optional shared HTTPS
/// proxy port returned by [`PortAllocator::allocate_session`].
pub type SessionPortAllocation = (Vec<(String, u16)>, Option<u16>);

/// Pure sans-IO allocator for the 64-port local broker block (`23552..=23615`).
#[derive(Debug, Clone)]
pub struct PortBlockAllocator {
    slots: Vec<PortSlot>,
    shared_http_slot: Option<usize>,
    next_cursor: usize,
    next_release_seq: u64,
}

impl Default for PortBlockAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl PortBlockAllocator {
    pub fn new() -> Self {
        Self {
            slots: vec![PortSlot::Free; PORT_BLOCK_COUNT],
            shared_http_slot: None,
            next_cursor: 0,
            next_release_seq: 1,
        }
    }

    /// Returns the currently active shared HTTPS proxy port, if any HTTPS
    /// session is live.
    pub fn shared_http_port(&self) -> Option<u16> {
        self.shared_http_slot.map(index_to_port)
    }

    /// Reaps any held ports whose 60-second hold period has elapsed.
    pub fn reap_expired_holds(&mut self, now_ms: u64) {
        for slot in &mut self.slots {
            if let PortSlot::Held { released_at_ms, .. } = slot
                && now_ms.saturating_sub(*released_at_ms) >= PORT_HOLD_MS
            {
                *slot = PortSlot::Free;
            }
        }
    }

    /// Atomically allocates ports for `session_id`: one dedicated port per
    /// PostgreSQL binding and (when requested) membership in the single shared
    /// HTTPS proxy listener port.
    ///
    /// On failure, every slot reverts to its exact pre-call state.
    /// Allocated PostgreSQL `(binding_id, port)` pairs and optional shared
    /// HTTPS proxy port for one session.
    pub fn allocate_session(
        &mut self,
        now_ms: u64,
        session_id: &SessionId,
        pg_requests: &[(String, Option<u16>, bool)],
        needs_http_proxy: bool,
    ) -> Result<SessionPortAllocation, PortAllocError> {
        self.reap_expired_holds(now_ms);

        let mut seen_preferred = Vec::with_capacity(pg_requests.len());
        for (_, preferred, _) in pg_requests {
            if let Some(port) = *preferred {
                if !is_in_port_block(port) {
                    return Err(PortAllocError::PortOutOfRange(port));
                }
                if seen_preferred.contains(&port) {
                    return Err(PortAllocError::DuplicatePreferredPort(port));
                }
                seen_preferred.push(port);
            }
        }

        let snapshot_slots = self.slots.clone();
        let snapshot_http = self.shared_http_slot;
        let snapshot_cursor = self.next_cursor;

        let mut pg_assigned = Vec::with_capacity(pg_requests.len());
        for (binding_id, preferred, require_preferred) in pg_requests {
            match self.allocate_pg_one(session_id, binding_id, *preferred, *require_preferred) {
                Ok(port) => pg_assigned.push((binding_id.clone(), port)),
                Err(err) => {
                    self.slots = snapshot_slots;
                    self.shared_http_slot = snapshot_http;
                    self.next_cursor = snapshot_cursor;
                    return Err(err);
                }
            }
        }

        let http_port = if needs_http_proxy {
            match self.allocate_shared_http(session_id) {
                Ok(port) => Some(port),
                Err(err) => {
                    self.slots = snapshot_slots;
                    self.shared_http_slot = snapshot_http;
                    self.next_cursor = snapshot_cursor;
                    return Err(err);
                }
            }
        } else {
            None
        };

        Ok((pg_assigned, http_port))
    }

    fn allocate_pg_one(
        &mut self,
        session_id: &SessionId,
        binding_id: &str,
        preferred: Option<u16>,
        require_preferred: bool,
    ) -> Result<u16, PortAllocError> {
        if let Some(port) = preferred {
            let idx = port_to_index(port)?;
            match &self.slots[idx] {
                PortSlot::Free => {
                    self.slots[idx] = PortSlot::ActivePg {
                        session_id: session_id.clone(),
                        binding_id: binding_id.to_owned(),
                    };
                    return Ok(port);
                }
                PortSlot::Held {
                    last_binding_id, ..
                } if last_binding_id.as_deref() == Some(binding_id) => {
                    self.slots[idx] = PortSlot::ActivePg {
                        session_id: session_id.clone(),
                        binding_id: binding_id.to_owned(),
                    };
                    return Ok(port);
                }
                PortSlot::ActivePg { .. } | PortSlot::ActiveSharedHttp { .. } => {
                    if require_preferred {
                        return Err(PortAllocError::PreferredPortBusy(port));
                    }
                }
                PortSlot::Held { .. } => {
                    // Held by a different binding's ended session; don't steal
                    // unless pool exhaustion forces oldest-hold reclamation.
                    if require_preferred {
                        return Err(PortAllocError::PreferredPortBusy(port));
                    }
                }
            }
        }

        let idx = self.claim_free_or_oldest_held()?;
        self.slots[idx] = PortSlot::ActivePg {
            session_id: session_id.clone(),
            binding_id: binding_id.to_owned(),
        };
        Ok(index_to_port(idx))
    }

    fn allocate_shared_http(&mut self, session_id: &SessionId) -> Result<u16, PortAllocError> {
        if let Some(idx) = self.shared_http_slot
            && let PortSlot::ActiveSharedHttp { sessions } = &mut self.slots[idx]
        {
            sessions.insert(session_id.clone());
            return Ok(index_to_port(idx));
        }

        let idx = self.claim_free_or_oldest_held()?;
        let mut sessions = BTreeSet::new();
        sessions.insert(session_id.clone());
        self.slots[idx] = PortSlot::ActiveSharedHttp { sessions };
        self.shared_http_slot = Some(idx);
        Ok(index_to_port(idx))
    }

    fn claim_free_or_oldest_held(&mut self) -> Result<usize, PortAllocError> {
        for offset in 0..PORT_BLOCK_COUNT {
            let idx = (self.next_cursor + offset) % PORT_BLOCK_COUNT;
            if matches!(self.slots[idx], PortSlot::Free) {
                self.next_cursor = (idx + 1) % PORT_BLOCK_COUNT;
                return Ok(idx);
            }
        }

        let mut oldest: Option<(usize, u64, u64)> = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if let PortSlot::Held {
                released_at_ms,
                release_seq,
                ..
            } = *slot
            {
                let replace = match oldest {
                    None => true,
                    Some((_, best_ts, best_seq)) => {
                        (released_at_ms, release_seq) < (best_ts, best_seq)
                    }
                };
                if replace {
                    oldest = Some((idx, released_at_ms, release_seq));
                }
            }
        }
        if let Some((idx, _, _)) = oldest {
            self.next_cursor = (idx + 1) % PORT_BLOCK_COUNT;
            return Ok(idx);
        }

        Err(PortAllocError::PortsExhausted)
    }

    /// Releases every port owned by `session_id` into the 60-second hold state.
    ///
    /// The shared HTTPS proxy port stays active until the LAST HTTPS session
    /// detaches from it.
    pub fn release_session(&mut self, now_ms: u64, session_id: &SessionId) -> Vec<u16> {
        let mut released = Vec::new();
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            match slot {
                PortSlot::ActivePg {
                    session_id: owner,
                    binding_id,
                } if owner == session_id => {
                    let seq = self.next_release_seq;
                    self.next_release_seq = self.next_release_seq.wrapping_add(1);
                    let bid = std::mem::take(binding_id);
                    *slot = PortSlot::Held {
                        released_at_ms: now_ms,
                        release_seq: seq,
                        last_binding_id: Some(bid),
                    };
                    released.push(index_to_port(idx));
                }
                PortSlot::ActiveSharedHttp { sessions } => {
                    if sessions.remove(session_id) && sessions.is_empty() {
                        let seq = self.next_release_seq;
                        self.next_release_seq = self.next_release_seq.wrapping_add(1);
                        *slot = PortSlot::Held {
                            released_at_ms: now_ms,
                            release_seq: seq,
                            last_binding_id: None,
                        };
                        self.shared_http_slot = None;
                        released.push(index_to_port(idx));
                    }
                }
                _ => {}
            }
        }
        released
    }

    /// Immediately frees every port owned by `session_id` without entering hold
    /// (used when rolling back a failed Relay grant before a session became live).
    pub fn abort_session(&mut self, session_id: &SessionId) {
        for slot in &mut self.slots {
            match slot {
                PortSlot::ActivePg {
                    session_id: owner, ..
                } if owner == session_id => {
                    *slot = PortSlot::Free;
                }
                PortSlot::ActiveSharedHttp { sessions } => {
                    if sessions.remove(session_id) && sessions.is_empty() {
                        *slot = PortSlot::Free;
                        self.shared_http_slot = None;
                    }
                }
                _ => {}
            }
        }
    }

    /// Moves every active port across all sessions into the 60-second hold state.
    pub fn release_all(&mut self, now_ms: u64) {
        for slot in &mut self.slots {
            match slot {
                PortSlot::ActivePg { binding_id, .. } => {
                    let seq = self.next_release_seq;
                    self.next_release_seq = self.next_release_seq.wrapping_add(1);
                    let bid = std::mem::take(binding_id);
                    *slot = PortSlot::Held {
                        released_at_ms: now_ms,
                        release_seq: seq,
                        last_binding_id: Some(bid),
                    };
                }
                PortSlot::ActiveSharedHttp { .. } => {
                    let seq = self.next_release_seq;
                    self.next_release_seq = self.next_release_seq.wrapping_add(1);
                    *slot = PortSlot::Held {
                        released_at_ms: now_ms,
                        release_seq: seq,
                        last_binding_id: None,
                    };
                    self.shared_http_slot = None;
                }
                _ => {}
            }
        }
    }

    /// Count of currently active ports.
    pub fn active_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| {
                matches!(
                    s,
                    PortSlot::ActivePg { .. } | PortSlot::ActiveSharedHttp { .. }
                )
            })
            .count()
    }

    /// Count of currently held (cooldown) ports.
    pub fn held_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s, PortSlot::Held { .. }))
            .count()
    }
}

fn port_to_index(port: u16) -> Result<usize, PortAllocError> {
    if !is_in_port_block(port) {
        return Err(PortAllocError::PortOutOfRange(port));
    }
    Ok((port - PORT_BLOCK_START) as usize)
}

#[inline]
fn index_to_port(idx: usize) -> u16 {
    PORT_BLOCK_START + idx as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(n: usize) -> SessionId {
        SessionId::new(format!("sess-{n}")).unwrap()
    }

    #[test]
    fn shares_one_http_proxy_port_across_concurrent_sessions_and_releases_when_last_ends() {
        let mut alloc = PortBlockAllocator::new();
        let (_, p1) = alloc.allocate_session(1_000, &sid(1), &[], true).unwrap();
        let (_, p2) = alloc.allocate_session(1_100, &sid(2), &[], true).unwrap();
        assert_eq!(p1, p2);
        assert_eq!(alloc.active_count(), 1);

        // Ending first session keeps shared HTTP port active for second session.
        assert!(alloc.release_session(1_200, &sid(1)).is_empty());
        assert_eq!(alloc.active_count(), 1);

        // Ending second session moves shared HTTP port into 60 s hold.
        assert_eq!(alloc.release_session(1_300, &sid(2)), vec![p1.unwrap()]);
        assert_eq!(alloc.active_count(), 0);
        assert_eq!(alloc.held_count(), 1);
    }

    #[test]
    fn holds_released_ports_for_60s_and_reclaims_oldest_hold_when_pool_is_full() {
        let mut alloc = PortBlockAllocator::new();
        let mut sessions = Vec::new();
        for i in 0..PORT_BLOCK_COUNT {
            let s = sid(i);
            let (pg, _) = alloc
                .allocate_session(1_000, &s, &[("pg".to_owned(), None, false)], false)
                .expect("allocate within 64 ports");
            assert_eq!(pg[0].1, PORT_BLOCK_START + i as u16);
            sessions.push((s, pg[0].1));
        }

        assert_eq!(
            alloc.allocate_session(2_000, &sid(999), &[("pg".to_owned(), None, false)], false),
            Err(PortAllocError::PortsExhausted)
        );

        alloc.release_session(2_000, &sessions[5].0);
        alloc.release_session(3_000, &sessions[2].0);
        assert_eq!(alloc.active_count(), 62);
        assert_eq!(alloc.held_count(), 2);

        let (reclaimed, _) = alloc
            .allocate_session(10_000, &sid(1000), &[("pg".to_owned(), None, false)], false)
            .expect("reclaim oldest hold");
        assert_eq!(reclaimed[0].1, sessions[5].1);

        alloc.reap_expired_holds(63_000);
        assert_eq!(alloc.held_count(), 0);
    }

    #[test]
    fn strict_pg_resume_refuses_busy_port_and_other_bindings_hold() {
        let mut alloc = PortBlockAllocator::new();
        let s1 = sid(1);
        let (first, _) = alloc
            .allocate_session(1_000, &s1, &[("pg-a".to_owned(), None, false)], false)
            .unwrap();
        let p1 = first[0].1;

        // While active, strict resume refuses instead of silently switching ports.
        assert_eq!(
            alloc.allocate_session(
                1_500,
                &sid(2),
                &[("pg-a".to_owned(), Some(p1), true)],
                false
            ),
            Err(PortAllocError::PreferredPortBusy(p1))
        );

        alloc.release_session(2_000, &s1);

        // Different binding cannot steal pg-a's 60 s hold via strict resume.
        assert_eq!(
            alloc.allocate_session(
                2_500,
                &sid(3),
                &[("pg-other".to_owned(), Some(p1), true)],
                false
            ),
            Err(PortAllocError::PreferredPortBusy(p1))
        );

        // Same binding resuming reuses its own held port cleanly.
        let (resumed, _) = alloc
            .allocate_session(
                3_000,
                &sid(4),
                &[("pg-a".to_owned(), Some(p1), true)],
                false,
            )
            .unwrap();
        assert_eq!(resumed[0].1, p1);
    }
}
