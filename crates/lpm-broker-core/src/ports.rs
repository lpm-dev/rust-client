//! Fixed 64-port local broker block (`23552..=23615`) allocator with 60 s
//! ended-session port hold, oldest-hold reclamation, and preferred-port PG
//! resume support.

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PortSlot {
    Free,
    Active {
        session_id: SessionId,
        binding_id: String,
    },
    Held {
        released_at_ms: u64,
        release_seq: u64,
    },
}

/// Pure sans-IO allocator for the 64-port local broker block (`23552..=23615`).
#[derive(Debug, Clone)]
pub struct PortBlockAllocator {
    slots: Vec<PortSlot>,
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
            next_cursor: 0,
            next_release_seq: 1,
        }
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

    /// Atomically allocates one port per `(binding_id, preferred_port)` entry
    /// for `session_id`.
    ///
    /// On failure (e.g. `PortsExhausted`), every slot reverts to its exact
    /// pre-call state (including previously held ports).
    pub fn allocate_batch(
        &mut self,
        now_ms: u64,
        session_id: &SessionId,
        requests: &[(String, Option<u16>)],
    ) -> Result<Vec<(String, u16)>, PortAllocError> {
        self.reap_expired_holds(now_ms);

        // Validate preferred ports up front before mutating state.
        let mut seen_preferred = Vec::with_capacity(requests.len());
        for (_, preferred) in requests {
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
        let snapshot_cursor = self.next_cursor;

        let mut assigned = Vec::with_capacity(requests.len());
        for (binding_id, preferred) in requests {
            match self.allocate_one_inner(session_id, binding_id, *preferred) {
                Ok(port) => assigned.push((binding_id.clone(), port)),
                Err(err) => {
                    self.slots = snapshot_slots;
                    self.next_cursor = snapshot_cursor;
                    return Err(err);
                }
            }
        }
        Ok(assigned)
    }

    fn allocate_one_inner(
        &mut self,
        session_id: &SessionId,
        binding_id: &str,
        preferred: Option<u16>,
    ) -> Result<u16, PortAllocError> {
        // 1. Honor preferred port for PG resume if Free or Held.
        if let Some(port) = preferred {
            let idx = port_to_index(port)?;
            if matches!(self.slots[idx], PortSlot::Free | PortSlot::Held { .. }) {
                self.slots[idx] = PortSlot::Active {
                    session_id: session_id.clone(),
                    binding_id: binding_id.to_owned(),
                };
                return Ok(port);
            }
        }

        // 2. Pick the next Free port starting from `next_cursor`.
        for offset in 0..PORT_BLOCK_COUNT {
            let idx = (self.next_cursor + offset) % PORT_BLOCK_COUNT;
            if matches!(self.slots[idx], PortSlot::Free) {
                self.slots[idx] = PortSlot::Active {
                    session_id: session_id.clone(),
                    binding_id: binding_id.to_owned(),
                };
                self.next_cursor = (idx + 1) % PORT_BLOCK_COUNT;
                return Ok(index_to_port(idx));
            }
        }

        // 3. No free port left: reclaim the oldest Held port.
        let mut oldest: Option<(usize, u64, u64)> = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if let PortSlot::Held {
                released_at_ms,
                release_seq,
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
            self.slots[idx] = PortSlot::Active {
                session_id: session_id.clone(),
                binding_id: binding_id.to_owned(),
            };
            self.next_cursor = (idx + 1) % PORT_BLOCK_COUNT;
            return Ok(index_to_port(idx));
        }

        Err(PortAllocError::PortsExhausted)
    }

    /// Moves every active port owned by `session_id` into the 60-second hold
    /// state and returns the released ports.
    pub fn release_session(&mut self, now_ms: u64, session_id: &SessionId) -> Vec<u16> {
        let mut released = Vec::new();
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            let matches = matches!(
                slot,
                PortSlot::Active { session_id: owner, .. } if owner == session_id
            );
            if matches {
                let seq = self.next_release_seq;
                self.next_release_seq = self.next_release_seq.wrapping_add(1);
                *slot = PortSlot::Held {
                    released_at_ms: now_ms,
                    release_seq: seq,
                };
                released.push(index_to_port(idx));
            }
        }
        released
    }

    /// Immediately frees every active port owned by `session_id` without
    /// entering hold (used when rolling back a failed Relay grant before the
    /// session ever became live).
    pub fn abort_session(&mut self, session_id: &SessionId) {
        for slot in &mut self.slots {
            if matches!(slot, PortSlot::Active { session_id: owner, .. } if owner == session_id) {
                *slot = PortSlot::Free;
            }
        }
    }

    /// Moves every active port across all sessions into the 60-second hold state.
    pub fn release_all(&mut self, now_ms: u64) {
        for slot in &mut self.slots {
            if matches!(slot, PortSlot::Active { .. }) {
                let seq = self.next_release_seq;
                self.next_release_seq = self.next_release_seq.wrapping_add(1);
                *slot = PortSlot::Held {
                    released_at_ms: now_ms,
                    release_seq: seq,
                };
            }
        }
    }

    /// Count of currently active ports.
    pub fn active_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s, PortSlot::Active { .. }))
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
    fn holds_released_ports_for_60s_and_reclaims_oldest_hold_when_pool_is_full() {
        let mut alloc = PortBlockAllocator::new();
        let mut sessions = Vec::new();
        for i in 0..PORT_BLOCK_COUNT {
            let s = sid(i);
            let res = alloc
                .allocate_batch(1_000, &s, &[("pg".to_owned(), None)])
                .expect("allocate within 64 ports");
            assert_eq!(res[0].1, PORT_BLOCK_START + i as u16);
            sessions.push((s, res[0].1));
        }

        // Pool full -> PortsExhausted.
        assert_eq!(
            alloc.allocate_batch(2_000, &sid(999), &[("pg".to_owned(), None)]),
            Err(PortAllocError::PortsExhausted)
        );

        // Release session 5 at t=2_000, session 2 at t=3_000.
        alloc.release_session(2_000, &sessions[5].0);
        alloc.release_session(3_000, &sessions[2].0);
        assert_eq!(alloc.active_count(), 62);
        assert_eq!(alloc.held_count(), 2);

        // At t=10_000 (within 60 s), oldest hold (session 5's port) is reclaimed first.
        let reclaimed = alloc
            .allocate_batch(10_000, &sid(1000), &[("pg".to_owned(), None)])
            .expect("reclaim oldest hold");
        assert_eq!(reclaimed[0].1, sessions[5].1);

        // After 60 s (t=63_000), session 2's hold expires to Free.
        alloc.reap_expired_holds(63_000);
        assert_eq!(alloc.held_count(), 0);
    }

    #[test]
    fn preferred_port_reuses_held_port_and_batch_allocation_rolls_back_atomically() {
        let mut alloc = PortBlockAllocator::new();
        let s1 = sid(1);
        let first = alloc
            .allocate_batch(1_000, &s1, &[("pg".to_owned(), None)])
            .unwrap();
        let p1 = first[0].1;
        alloc.release_session(2_000, &s1);

        // Preferred port during 60 s hold is honored immediately for PG resume.
        let s2 = sid(2);
        let resumed = alloc
            .allocate_batch(3_000, &s2, &[("pg".to_owned(), Some(p1))])
            .unwrap();
        assert_eq!(resumed[0].1, p1);

        // Atomic batch rollback when requesting more ports than available.
        let s3 = sid(3);
        let too_many: Vec<_> = (0..64).map(|i| (format!("b{i}"), None)).collect();
        assert_eq!(
            alloc.allocate_batch(4_000, &s3, &too_many),
            Err(PortAllocError::PortsExhausted)
        );
        assert_eq!(alloc.active_count(), 1);
    }
}
