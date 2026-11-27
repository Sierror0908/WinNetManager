use dashmap::DashMap;
use serde::Serialize;
use std::{
    collections::{HashMap, VecDeque},
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, Serialize)]
pub struct ConnRecord {
    pub id: u64,
    pub pid: u32,
    pub process: String,
    pub proto: &'static str,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub action: String,
    pub rule_name: String,
    pub status: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub started_ms: u64,
    pub ended_ms: Option<u64>,
}

pub struct TrafficStats {
    next_id: AtomicU64,
    pub total_bypassed_tcp: AtomicU64,
    pub total_bypassed_udp: AtomicU64,
    pub total_passed: AtomicU64,
    pub total_blocked: AtomicU64,
    pub total_tx_bytes: AtomicU64,
    pub total_rx_bytes: AtomicU64,
    pub packets_diverted: AtomicU64,
    pub packets_passthrough: AtomicU64,
    pub packets_redirected: AtomicU64,
    pub checksums_fixed: AtomicU64,
    pub send_errors: AtomicU64,
    pub ipv6_fallback_blocked: AtomicU64,
    active: DashMap<u64, ConnRecord>,
    recent_closed: Mutex<VecDeque<ConnRecord>>,
    rule_hits: DashMap<String, AtomicU64>,
}

impl TrafficStats {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            total_bypassed_tcp: AtomicU64::new(0),
            total_bypassed_udp: AtomicU64::new(0),
            total_passed: AtomicU64::new(0),
            total_blocked: AtomicU64::new(0),
            total_tx_bytes: AtomicU64::new(0),
            total_rx_bytes: AtomicU64::new(0),
            packets_diverted: AtomicU64::new(0),
            packets_passthrough: AtomicU64::new(0),
            packets_redirected: AtomicU64::new(0),
            checksums_fixed: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
            ipv6_fallback_blocked: AtomicU64::new(0),
            active: DashMap::new(),
            recent_closed: Mutex::new(VecDeque::with_capacity(200)),
            rule_hits: DashMap::new(),
        }
    }

    pub fn record_rule_hit(&self, rule_name: Option<&str>) {
        if let Some(name) = rule_name {
            if !name.is_empty() && name != "-" {
                if let Some(counter) = self.rule_hits.get(name) {
                    counter.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.rule_hits
                        .entry(name.to_string())
                        .or_insert_with(|| AtomicU64::new(0))
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    pub fn open_conn(
        &self,
        pid: u32,
        process: String,
        proto: &'static str,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        action: &str,
        rule_name: Option<&str>,
    ) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let rec = ConnRecord {
            id,
            pid,
            process,
            proto,
            local_ip: local_ip.to_string(),
            local_port,
            remote_ip: remote_ip.to_string(),
            remote_port,
            action: action.to_string(),
            rule_name: rule_name.unwrap_or("-").to_string(),
            status: "active".to_string(),
            tx_bytes: 0,
            rx_bytes: 0,
            started_ms: now_ms(),
            ended_ms: None,
        };
        self.active.insert(id, rec);
        id
    }

    pub fn record_event_only(
        &self,
        pid: u32,
        process: String,
        proto: &'static str,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        action: &str,
        rule_name: Option<&str>,
        status: &str,
    ) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let t = now_ms();
        let rec = ConnRecord {
            id,
            pid,
            process,
            proto,
            local_ip: local_ip.to_string(),
            local_port,
            remote_ip: remote_ip.to_string(),
            remote_port,
            action: action.to_string(),
            rule_name: rule_name.unwrap_or("-").to_string(),
            status: status.to_string(),
            tx_bytes: 0,
            rx_bytes: 0,
            started_ms: t,
            ended_ms: Some(t),
        };
        self.push_closed(rec);
    }

    pub fn update_remote_ip(&self, id: u64, remote_display: String) {
        if let Some(mut entry) = self.active.get_mut(&id) {
            entry.remote_ip = remote_display;
        }
    }

    pub fn add_bytes(&self, id: u64, tx: u64, rx: u64) {
        if tx > 0 {
            self.total_tx_bytes.fetch_add(tx, Ordering::Relaxed);
        }
        if rx > 0 {
            self.total_rx_bytes.fetch_add(rx, Ordering::Relaxed);
        }
        if let Some(mut entry) = self.active.get_mut(&id) {
            entry.tx_bytes += tx;
            entry.rx_bytes += rx;
        }
    }

    pub fn close_conn(&self, id: u64, status: &str) {
        if let Some((_, mut rec)) = self.active.remove(&id) {
            rec.status = status.to_string();
            rec.ended_ms = Some(now_ms());
            self.push_closed(rec);
        }
    }

    /// Move all remaining active records to recent_closed when engine stops.
    pub fn close_all_active(&self, status: &str) {
        let ids: Vec<u64> = self.active.iter().map(|e| *e.key()).collect();
        for id in ids {
            self.close_conn(id, status);
        }
    }

    pub fn reset_counters(&self) {
        self.total_bypassed_tcp.store(0, Ordering::Relaxed);
        self.total_bypassed_udp.store(0, Ordering::Relaxed);
        self.total_passed.store(0, Ordering::Relaxed);
        self.total_blocked.store(0, Ordering::Relaxed);
        self.total_tx_bytes.store(0, Ordering::Relaxed);
        self.total_rx_bytes.store(0, Ordering::Relaxed);
        self.packets_diverted.store(0, Ordering::Relaxed);
        self.packets_passthrough.store(0, Ordering::Relaxed);
        self.packets_redirected.store(0, Ordering::Relaxed);
        self.checksums_fixed.store(0, Ordering::Relaxed);
        self.send_errors.store(0, Ordering::Relaxed);
        self.ipv6_fallback_blocked.store(0, Ordering::Relaxed);
        self.rule_hits.clear();
        for mut entry in self.active.iter_mut() {
            entry.tx_bytes = 0;
            entry.rx_bytes = 0;
        }
        if let Ok(mut q) = self.recent_closed.lock() {
            q.clear();
        }
    }

    fn push_closed(&self, rec: ConnRecord) {
        if let Ok(mut q) = self.recent_closed.lock() {
            if q.len() >= 200 {
                q.pop_back();
            }
            q.push_front(rec);
        }
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        let mut active: Vec<ConnRecord> = self.active.iter().map(|e| e.value().clone()).collect();
        active.sort_by(|a, b| b.id.cmp(&a.id));

        let recent_closed: Vec<ConnRecord> = self
            .recent_closed
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default();

        let rule_hits: HashMap<String, u64> = self
            .rule_hits
            .iter()
            .map(|e| (e.key().clone(), e.value().load(Ordering::Relaxed)))
            .collect();

        StatsSnapshot {
            total_bypassed_tcp: self.total_bypassed_tcp.load(Ordering::Relaxed),
            total_bypassed_udp: self.total_bypassed_udp.load(Ordering::Relaxed),
            total_passed: self.total_passed.load(Ordering::Relaxed),
            total_blocked: self.total_blocked.load(Ordering::Relaxed),
            total_tx_bytes: self.total_tx_bytes.load(Ordering::Relaxed),
            total_rx_bytes: self.total_rx_bytes.load(Ordering::Relaxed),
            packets_diverted: self.packets_diverted.load(Ordering::Relaxed),
            packets_passthrough: self.packets_passthrough.load(Ordering::Relaxed),
            packets_redirected: self.packets_redirected.load(Ordering::Relaxed),
            checksums_fixed: self.checksums_fixed.load(Ordering::Relaxed),
            send_errors: self.send_errors.load(Ordering::Relaxed),
            ipv6_fallback_blocked: self.ipv6_fallback_blocked.load(Ordering::Relaxed),
            active_count: active.len(),
            active,
            recent_closed,
            rule_hits,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsSnapshot {
    pub total_bypassed_tcp: u64,
    pub total_bypassed_udp: u64,
    pub total_passed: u64,
    pub total_blocked: u64,
    pub total_tx_bytes: u64,
    pub total_rx_bytes: u64,
    pub packets_diverted: u64,
    pub packets_passthrough: u64,
    pub packets_redirected: u64,
    pub checksums_fixed: u64,
    pub send_errors: u64,
    pub ipv6_fallback_blocked: u64,
    pub active_count: usize,
    pub active: Vec<ConnRecord>,
    pub recent_closed: Vec<ConnRecord>,
    pub rule_hits: HashMap<String, u64>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
