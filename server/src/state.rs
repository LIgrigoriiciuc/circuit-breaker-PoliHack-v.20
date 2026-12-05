//! Everything the server knows, held in memory.

use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

pub type SharedState = Arc<Mutex<AppState>>;

pub const STORE_COUNT: u32 = 20;
/// Cooling capacities, repeated across the fleet.
const CAPACITIES_KW: [f64; 4] = [5.0, 10.0, 25.0, 50.0];
pub const DEFAULT_SETPOINT_C: f64 = -18.0;
const DEFAULT_OUTSIDE_TEMP_C: f64 = 30.0;
/// Owner-set "at once" limit.
const DEFAULT_KW_LIMIT: f64 = 100.0;
/// Stores whose gates may hold a lease (used when the coordinator is offline).
/// Every other gate has a hard cap of 0.
const LEASED_STORE_IDS: [u32; 4] = [2, 6, 14, 18];
const LEASED_HARD_CAP_KW: f64 = 25.0;
/// Owner-set "per day" limit, in warm degree-ticks.
const DEFAULT_DAILY_LIMIT: f64 = 400.0;

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)] // `Recovering` and `SafeMode` arrive with step 4
pub enum Status {
    Ok,
    AtRisk,
    Recovering,
    SafeMode,
}

/// One refrigerated store. Serialized as-is into `GET /api/state`,
/// so skipped fields are internal and not part of the API.
#[derive(Debug, Clone, Serialize)]
pub struct Store {
    pub id: u32,
    pub name: String,
    pub kw: f64,
    pub temp_c: f64,
    pub setpoint_c: f64,
    /// What the independent sensor reports.
    #[serde(skip)]
    #[allow(dead_code)] // read by the recovery check (step 4)
    pub sensor_temp_c: f64,
    pub compressor_kw: f64,
    pub defrost: bool,
    pub status: Status,
    pub lease_kw: f64,
    pub hard_cap_kw: f64,
    /// Actors allowed to touch this store.
    #[serde(skip)]
    pub reachable_by: Vec<String>,
    /// This store's share of `budget.kw_at_risk`; 0 if it isn't counted.
    #[serde(skip)]
    pub at_risk_kw: f64,
}

impl Store {
    /// Above this temperature the store is unsafe.
    pub fn safe_max_c(&self) -> f64 {
        self.setpoint_c + 3.0
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Budget {
    pub kw_at_risk: f64,
    pub kw_limit: f64,
    pub daily_used: f64,
    pub daily_limit: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    Human,
    Ai,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Allowed,
    Blocked,
}

/// One entry of the audit log, as returned by `GET /api/events`.
#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub id: u64,
    /// Local wall-clock time, `HH:MM:SS`.
    pub ts: String,
    pub kind: EventKind,
    pub actor: String,
    pub actor_type: ActorType,
    pub store_id: u32,
    pub reason: String,
    pub detail: String,
}

#[derive(Debug)]
pub struct AppState {
    pub outside_temp_c: f64,
    pub defense_enabled: bool,
    pub coordinator_online: bool,
    pub budget: Budget,
    pub stores: Vec<Store>,
    /// Always empty until approvals are built (step 9).
    pub pending_approvals: Vec<serde_json::Value>,
    /// Append-only, ids ascending from 1.
    pub events: Vec<Event>,
}

impl AppState {
    pub fn new() -> Self {
        let stores: Vec<Store> = (1..=STORE_COUNT).map(new_store).collect();

        // Owner invariant: the fleet limit must hold even if every gate spends its cap.
        let total_caps: f64 = stores.iter().map(|s| s.hard_cap_kw).sum();
        assert!(
            total_caps <= DEFAULT_KW_LIMIT,
            "sum of hard caps ({total_caps} kW) exceeds the fleet limit"
        );

        AppState {
            outside_temp_c: DEFAULT_OUTSIDE_TEMP_C,
            defense_enabled: true,
            coordinator_online: true,
            budget: Budget {
                kw_at_risk: 0.0,
                kw_limit: DEFAULT_KW_LIMIT,
                daily_used: 0.0,
                daily_limit: DEFAULT_DAILY_LIMIT,
            },
            stores,
            pending_approvals: Vec::new(),
            events: Vec::new(),
        }
    }

    /// Appends to the audit log and returns the new event's id.
    #[allow(clippy::too_many_arguments)]
    pub fn log_event(
        &mut self,
        kind: EventKind,
        actor: &str,
        actor_type: ActorType,
        store_id: u32,
        reason: &str,
        detail: String,
    ) -> u64 {
        let id = self.events.len() as u64 + 1;
        self.events.push(Event {
            id,
            ts: chrono::Local::now().format("%H:%M:%S").to_string(),
            kind,
            actor: actor.to_string(),
            actor_type,
            store_id,
            reason: reason.to_string(),
            detail,
        });
        id
    }

    /// Events with an id greater than `since`, oldest first.
    pub fn events_since(&self, since: u64) -> &[Event] {
        let start = usize::try_from(since).unwrap_or(usize::MAX);
        &self.events[start.min(self.events.len())..]
    }
}

fn new_store(id: u32) -> Store {
    let kw = CAPACITIES_KW[(id as usize - 1) % CAPACITIES_KW.len()];
    // Spread the starting temperatures so the stores don't cycle in lockstep.
    let temp_c = DEFAULT_SETPOINT_C - 0.5 + f64::from(id % 5) * 0.2;
    let hard_cap_kw = if LEASED_STORE_IDS.contains(&id) {
        LEASED_HARD_CAP_KW
    } else {
        0.0
    };
    let contractor = if id <= 10 {
        "contractor_ion"
    } else {
        "contractor_ana"
    };

    Store {
        id,
        name: format!("Store {id}"),
        kw,
        temp_c,
        setpoint_c: DEFAULT_SETPOINT_C,
        sensor_temp_c: temp_c,
        compressor_kw: 0.0,
        defrost: false,
        status: Status::Ok,
        lease_kw: hard_cap_kw,
        hard_cap_kw,
        reachable_by: ["owner", contractor, "ai_agent"].map(String::from).to_vec(),
        at_risk_kw: 0.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hard_caps_fit_within_fleet_limit() {
        let state = AppState::new();
        let caps: f64 = state.stores.iter().map(|s| s.hard_cap_kw).sum();
        assert!(caps <= state.budget.kw_limit + 1e-9);
        assert!(state.stores.iter().all(|s| s.lease_kw <= s.hard_cap_kw));
    }

    #[test]
    fn default_numbers_match_the_guide() {
        let state = AppState::new();
        assert_eq!(state.budget.kw_limit, 100.0);
        assert_eq!(state.stores.iter().map(|s| s.kw).sum::<f64>(), 450.0);
        let capped: Vec<u32> = state
            .stores
            .iter()
            .filter(|s| s.hard_cap_kw == 25.0)
            .map(|s| s.id)
            .collect();
        assert_eq!(capped, [2, 6, 14, 18]);
    }

    #[test]
    fn events_since_returns_only_newer_events() {
        let mut state = AppState::new();
        for _ in 0..3 {
            state.log_event(
                EventKind::Allowed,
                "owner",
                ActorType::Human,
                1,
                "test",
                String::new(),
            );
        }
        let ids = |since| {
            state
                .events_since(since)
                .iter()
                .map(|e| e.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(0), [1, 2, 3]);
        assert_eq!(ids(2), [3]);
        assert!(ids(3).is_empty());
        assert!(ids(u64::MAX).is_empty());
    }

    #[test]
    fn contractors_split_the_fleet() {
        let state = AppState::new();
        for s in &state.stores {
            let ion = s.reachable_by.iter().any(|a| a == "contractor_ion");
            assert_eq!(ion, s.id <= 10);
        }
    }
}
