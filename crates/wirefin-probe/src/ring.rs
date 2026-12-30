//! Strictly byte-bounded FIFO packet ring buffer indexed by `flow_id`.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};

use wirefin_core::RawPacket;

use crate::protocol::FlowRawStatus;

/// Conservative per-packet memory overhead estimate (struct + Arc + map entries).
const PACKET_OVERHEAD_BYTES: usize = 128;

/// Maximum number of flow IDs retained in the evicted-history set.
const MAX_SEEN_FLOW_HISTORY: usize = 16_384;

struct RingSlot {
    seq: u64,
    flow_id: u64,
    approx_bytes: usize,
    packet: RawPacket,
}

/// Byte-bounded FIFO ring buffer storing raw packets for on-demand `fetch_flow` exports.
///
/// Packets are stored inline in a contiguous monotonic `VecDeque<RingSlot>`, enabling O(1)
/// direct indexing by `seq - base_seq` without a secondary `HashMap<u64, RawPacket>`.
pub struct PacketRingBuffer {
    cap_bytes: usize,
    used_bytes: usize,
    next_seq: u64,
    evicted_packets: u64,
    slots: VecDeque<RingSlot>,
    by_flow: HashMap<u64, VecDeque<u64>>,
    seen_flows: HashSet<u64>,
    seen_order: VecDeque<u64>,
}

impl PacketRingBuffer {
    /// Creates a new ring buffer capped at `cap_bytes`. `0` disables raw packet retention.
    pub fn new(cap_bytes: usize) -> Self {
        Self {
            cap_bytes,
            used_bytes: 0,
            next_seq: 1,
            evicted_packets: 0,
            slots: VecDeque::new(),
            by_flow: HashMap::new(),
            seen_flows: HashSet::new(),
            seen_order: VecDeque::new(),
        }
    }

    pub fn cap_bytes(&self) -> usize {
        self.cap_bytes
    }

    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub fn evicted_packets(&self) -> u64 {
        self.evicted_packets
    }

    pub fn packet_count(&self) -> usize {
        self.slots.len()
    }

    /// Returns `true` if at least one packet for `flow_id` is currently buffered.
    pub fn has_flow(&self, flow_id: u64) -> bool {
        self.by_flow.get(&flow_id).is_some_and(|q| !q.is_empty())
    }

    /// Pushes a packet associated with `flow_id`, evicting oldest packets as needed.
    ///
    /// Returns `false` if retention is disabled or the single packet exceeds `cap_bytes`.
    pub fn push(&mut self, flow_id: u64, packet: RawPacket) -> bool {
        if self.cap_bytes == 0 {
            return false;
        }
        let approx_bytes = packet.data.len().saturating_add(PACKET_OVERHEAD_BYTES);
        if approx_bytes > self.cap_bytes {
            return false;
        }
        while self.used_bytes.saturating_add(approx_bytes) > self.cap_bytes {
            if !self.evict_oldest() {
                break;
            }
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        self.slots.push_back(RingSlot {
            seq,
            flow_id,
            approx_bytes,
            packet,
        });
        match self.by_flow.entry(flow_id) {
            Entry::Occupied(mut e) => e.get_mut().push_back(seq),
            Entry::Vacant(v) => {
                let mut q = VecDeque::with_capacity(4);
                q.push_back(seq);
                v.insert(q);
                self.record_seen_flow(flow_id);
            }
        }
        self.used_bytes = self.used_bytes.saturating_add(approx_bytes);
        true
    }

    /// Exports all currently buffered packets for `flow_id` in chronological/sequence order.
    pub fn export_flow_packets(&self, flow_id: u64) -> (FlowRawStatus, Vec<RawPacket>) {
        if self.cap_bytes == 0 {
            return (FlowRawStatus::Disabled, Vec::new());
        }
        if let Some(seqs) = self.by_flow.get(&flow_id)
            && !seqs.is_empty()
            && let Some(base_seq) = self.slots.front().map(|s| s.seq)
        {
            let mut out = Vec::with_capacity(seqs.len());
            for &seq in seqs {
                if let Some(idx) = seq
                    .checked_sub(base_seq)
                    .and_then(|d| usize::try_from(d).ok())
                    && let Some(slot) = self.slots.get(idx)
                    && slot.seq == seq
                {
                    out.push(slot.packet.clone());
                }
            }
            if !out.is_empty() {
                return (FlowRawStatus::Ok, out);
            }
        }
        if self.seen_flows.contains(&flow_id) {
            (FlowRawStatus::Evicted, Vec::new())
        } else {
            (FlowRawStatus::NotFound, Vec::new())
        }
    }

    fn evict_oldest(&mut self) -> bool {
        let Some(slot) = self.slots.pop_front() else {
            return false;
        };
        self.used_bytes = self.used_bytes.saturating_sub(slot.approx_bytes);
        self.evicted_packets = self.evicted_packets.saturating_add(1);

        if let Some(flow_seqs) = self.by_flow.get_mut(&slot.flow_id) {
            if flow_seqs.front() == Some(&slot.seq) {
                flow_seqs.pop_front();
            } else {
                flow_seqs.retain(|&s| s != slot.seq);
            }
            if flow_seqs.is_empty() {
                self.by_flow.remove(&slot.flow_id);
            }
        }
        true
    }

    fn record_seen_flow(&mut self, flow_id: u64) {
        if self.seen_flows.insert(flow_id) {
            self.seen_order.push_back(flow_id);
            while self.seen_order.len() > MAX_SEEN_FLOW_HISTORY {
                if let Some(old) = self.seen_order.pop_front()
                    && !self.by_flow.contains_key(&old)
                {
                    self.seen_flows.remove(&old);
                }
            }
        }
    }
}
