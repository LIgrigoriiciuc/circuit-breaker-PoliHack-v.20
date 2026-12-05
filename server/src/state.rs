//! Everything the server knows, held in memory.

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use plant::{Plant, DEFAULT_OUTSIDE_TEMP_C, STORE_COUNT};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::alerts::{self, Alerts};
use crate::approvals::Approval;
use crate::config;
use crate::coordinator::{self, LEASE_TICKS};
use crate::field::{Change, Write};
use crate::gate;
use crate::honeypot::Honeypot;
use crate::normal::NormalOps;

pub type SharedState = Arc<Mutex<AppState>>;

/// The owner's reference temperature. Remote commands can't change it.
const BASELINE_TEMP_C: f64 = -18.0;
/// Above this a store is unsafe, whatever its setpoint says.
pub const SAFE_MAX_C: f64 = BASELINE_TEMP_C + 3.0;
/// Owner-set "at once" limit.
const DEFAULT_KW_LIMIT: f64 = 100.0;
/// Stores whose gates may hold a lease (used when the coordinator is offline).
/// Every other gate has a hard cap of 0.
const LEASED_STORE_IDS: [u32; 4] = [2, 6, 14, 18];
const LEASED_HARD_CAP_KW: f64 = 25.0;
/// Owner-set "per day" limit, in warm degree-ticks: about five full defrosts.
const DEFAULT_DAILY_LIMIT: f64 = 6000.0;
/// Owner limits on single commands (check 4).
const DEFAULT_MAX_SETPOINT_C: f64 = config::HIGHEST_MAX_SETPOINT_C;
const DEFAULT_MAX_DEFROST_TICKS: u64 = 120;
/// Length of the demo "day" that the daily count looks back over: 10 minutes.
pub const DAY_TICKS: usize = 1200;

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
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
    pub sensor_temp_c: f64,
    /// Simulated attacker spoof: the sensor reports this instead of `temp_c`.
    #[serde(skip)]
    pub spoof_c: Option<f64>,
    pub compressor_kw: f64,
    pub defrost: bool,
    #[serde(skip)]
    pub defrost_duration_ticks: u64,
    /// Duration asked for by the command that started the current defrost, if any.
    #[serde(skip)]
    pub defrost_override_ticks: Option<u64>,
    /// Ticks spent in the current defrost. The controllers keep their own count;
    /// this one belongs to the test fleet.
    #[cfg(test)]
    #[serde(skip)]
    pub defrost_elapsed_ticks: u64,
    pub status: Status,
    pub lease_kw: f64,
    pub hard_cap_kw: f64,
    /// The tick at which the lease runs out unless the coordinator renews it.
    #[serde(skip)]
    pub lease_expires_tick: u64,
    /// Actors allowed to touch this store.
    #[serde(skip)]
    pub reachable_by: Vec<String>,
    /// This store's share of `budget.kw_at_risk`; 0 if it isn't counted.
    #[serde(skip)]
    pub at_risk_kw: f64,
    #[serde(skip)]
    pub recovery: Recovery,
    /// Set by a physically inconsistent reading. Until the owner unlocks,
    /// nothing this sensor says can release capacity.
    #[serde(skip)]
    pub sensor_distrusted: bool,
    /// Set while the store is part of an approved maintenance window.
    #[serde(skip)]
    pub window: Option<Window>,
    /// False while the store's controller can't be reached.
    /// Only sent when false.
    #[serde(skip_serializing_if = "is_true")]
    pub available: bool,
    /// Whether the current outage of the controller has been logged.
    #[serde(skip)]
    pub reported_lost: bool,
    /// Changes queued for the controller and not yet written.
    #[serde(skip)]
    pub pending_writes: u32,
    /// Physics ticks covered by the readings since they were last judged
    /// (usually 1); 0 if there is nothing new.
    #[serde(skip)]
    pub fresh_ticks: u32,
    /// The controller's sample counter at the last poll.
    #[serde(skip)]
    pub last_sample: Option<u16>,
}

fn is_true(value: &bool) -> bool {
    *value
}

/// An owner-approved maintenance window on one store (see approvals.rs).
#[derive(Debug, Clone)]
pub struct Window {
    /// Who asked for it; others can't make risky changes here meanwhile.
    pub actor: String,
    pub expires_tick: u64,
}

/// What the coordinator has observed about a store (see coordinator.rs).
#[derive(Debug, Clone, Default)]
pub struct Recovery {
    /// Consecutive ticks with a safe sensor reading and no defrost.
    pub safe_ticks: u32,
    /// Whether the compressor drew power during those ticks.
    pub compressor_ran: bool,
    /// Highest sensor reading since the compressor last stopped.
    pub off_peak_c: Option<f64>,
    /// Sensor reading on the previous tick.
    pub last_reading_c: Option<f64>,
    /// Defrost ticks since the sensor's rise was last judged, and that rise.
    pub defrost_ticks: u32,
    pub defrost_rise_c: f64,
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
    InconsistentReading,
    SafeMode,
    LeaseRefused,
    ControllerUnreachable,
    ControllerRestored,
    ApprovalRequested,
    Approved,
    Denied,
    HoneypotLogin,
    ScopeViolation,
    HoneypotChange,
    TokenRevoked,
    /// Something the owner should know about (see alerts.rs).
    Alert,
    Admin,
}

/// One entry of the audit log, as returned by `GET /api/events`.
#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub id: u64,
    /// Local wall-clock time, `HH:MM:SS`.
    pub ts: String,
    pub kind: EventKind,
    pub actor: String,
    /// `null` for events raised by the system or by unauthenticated callers.
    pub actor_type: Option<ActorType>,
    /// `null` for events that aren't about one store.
    pub store_id: Option<u32>,
    pub reason: String,
    pub detail: String,
}

/// The limits of check 4, set by the owner (see config.rs).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_setpoint_c: f64,
    pub max_defrost_ticks: u64,
}

#[derive(Debug)]
pub struct AppState {
    pub outside_temp_c: f64,
    pub defense_enabled: bool,
    pub coordinator_online: bool,
    pub budget: Budget,
    pub limits: Limits,
    pub stores: Vec<Store>,
    /// Requests waiting for the owner.
    pub pending_approvals: Vec<Approval>,
    /// Like event ids, approval ids survive a reset.
    next_approval_id: u64,
    /// Audit log, ids ascending.
    pub events: Vec<Event>,
    /// Survives a reset, so ids are never reused.
    next_event_id: u64,
    /// Actors whose token no longer works. Only a reset restores them.
    pub revoked_actors: HashSet<String>,
    /// Background generator of legitimate work, and its counters.
    pub normal: NormalOps,
    pub honeypot: Honeypot,
    pub alerts: Alerts,
    /// Simulation ticks since start or reset.
    pub tick: u64,
    /// Warm degree-ticks of each of the last `DAY_TICKS` ticks.
    recent_damage: VecDeque<f64>,
    /// Queue to the controllers; `None` only in tests that need no connection.
    field: Option<UnboundedSender<Write>>,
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
            limits: Limits {
                max_setpoint_c: DEFAULT_MAX_SETPOINT_C,
                max_defrost_ticks: DEFAULT_MAX_DEFROST_TICKS,
            },
            stores,
            pending_approvals: Vec::new(),
            events: Vec::new(),
            next_event_id: 1,
            next_approval_id: 1,
            revoked_actors: HashSet::new(),
            normal: NormalOps::default(),
            honeypot: Honeypot::default(),
            alerts: Alerts::default(),
            tick: 0,
            recent_damage: VecDeque::with_capacity(DAY_TICKS + 1),
            field: None,
        }
    }

    /// Connects the state to the controllers: the stores are unavailable until
    /// they answer, and changes are queued for them.
    pub fn connect_field(&mut self) -> UnboundedReceiver<Write> {
        let (sender, receiver) = mpsc::unbounded_channel();
        self.field = Some(sender);
        for store in &mut self.stores {
            store.available = false;
        }
        receiver
    }

    /// Queues a change for a store's controller. Does nothing without a
    /// connection (tests), where changing the state is all there is to do.
    pub fn send_field(&mut self, store_id: u32, change: Change) {
        let Some(field) = &self.field else { return };
        let Some(store) = self.stores.iter_mut().find(|s| s.id == store_id) else {
            return;
        };
        if field.send(Write { store_id, change }).is_ok() {
            store.pending_writes += 1;
        }
    }

    /// Appends to the audit log and returns the new event's id.
    #[allow(clippy::too_many_arguments)]
    pub fn log_event(
        &mut self,
        kind: EventKind,
        actor: &str,
        actor_type: Option<ActorType>,
        store_id: Option<u32>,
        reason: &str,
        detail: String,
    ) -> u64 {
        let id = self.next_event_id;
        self.next_event_id += 1;
        self.events.push(Event {
            id,
            ts: chrono::Local::now().format("%H:%M:%S").to_string(),
            kind,
            actor: actor.to_string(),
            actor_type,
            store_id,
            reason: reason.to_string(),
            detail: detail.clone(),
        });
        // May log an `alert` right after this event.
        alerts::on_event(self, kind, actor, store_id, reason, &detail);
        id
    }

    /// Events with an id greater than `since`, oldest first.
    pub fn events_since(&self, since: u64) -> &[Event] {
        let start = self.events.partition_point(|e| e.id <= since);
        &self.events[start..]
    }

    /// Owner switch for the "without defense" demo.
    pub fn set_defense(&mut self, enabled: bool) -> u64 {
        let was = self.defense_enabled;
        self.defense_enabled = enabled;
        let (reason, detail) = if enabled {
            ("defense_enabled", "defense switched on")
        } else {
            ("defense_disabled", "defense switched off")
        };
        let id = self.log_admin(reason, detail);
        // Asking for "off" is always worth an alert, even if it was off already.
        if was != enabled || !enabled {
            alerts::settings_changed(self, None, "defense", on_off(was), on_off(enabled));
        }
        id
    }

    /// Simulated network partition between the coordinator and every gate.
    pub fn set_coordinator(&mut self, online: bool) -> u64 {
        // Gates keep whatever they held when the link dropped, so bring that
        // up to date first. Reconnecting renews the leases straight away.
        if self.coordinator_online {
            coordinator::refresh_leases(self);
        }
        self.coordinator_online = online;
        if online {
            coordinator::refresh_leases(self);
            self.log_admin(
                "coordinator_online",
                "coordinator reachable: leases renewed",
            )
        } else {
            self.log_admin(
                "coordinator_offline",
                "coordinator unreachable: each gate can spend only its own lease",
            )
        }
    }

    /// Owner switch for the background generator of legitimate work.
    pub fn set_normal(&mut self, enabled: bool) -> u64 {
        let was = self.normal.enabled;
        self.normal.set_enabled(enabled);
        let (reason, detail) = if enabled {
            ("normal_ops_enabled", "normal operations switched on")
        } else {
            ("normal_ops_disabled", "normal operations switched off")
        };
        let id = self.log_admin(reason, detail);
        if was != enabled {
            alerts::settings_changed(self, None, "normal_ops", on_off(was), on_off(enabled));
        }
        id
    }

    /// Back to a fresh, healthy fleet with the defense on and an empty log.
    pub fn reset(&mut self) -> u64 {
        let next_event_id = self.next_event_id;
        let next_approval_id = self.next_approval_id;
        let field = self.field.take();
        let outbox = self.alerts.take_outbox();
        let links: Vec<(bool, bool)> = self
            .stores
            .iter()
            .map(|s| (s.available, s.reported_lost))
            .collect();
        *self = AppState::new();
        self.next_event_id = next_event_id;
        self.next_approval_id = next_approval_id;
        // A reset doesn't change which controllers can be reached.
        self.field = field;
        self.alerts.restore_outbox(outbox);
        for (store, (available, reported_lost)) in self.stores.iter_mut().zip(links) {
            store.available = available;
            store.reported_lost = reported_lost;
        }
        for store_id in 1..=STORE_COUNT {
            self.send_field(store_id, Change::Reset);
        }
        self.log_admin("reset", "simulation reset")
    }

    pub fn take_approval_id(&mut self) -> u64 {
        let id = self.next_approval_id;
        self.next_approval_id += 1;
        id
    }

    /// Disables an actor's token, cancels anything it has waiting for approval
    /// and ends its maintenance windows.
    pub fn revoke_token(&mut self, actor: &str, actor_type: ActorType, reason: &str) -> u64 {
        self.revoked_actors.insert(actor.to_string());
        self.pending_approvals.retain(|a| a.actor != actor);
        for store in &mut self.stores {
            if store.window.as_ref().is_some_and(|w| w.actor == actor) {
                store.window = None;
            }
        }
        self.log_event(
            EventKind::TokenRevoked,
            actor,
            Some(actor_type),
            None,
            reason,
            format!("token of {actor} disabled; pending approvals cancelled"),
        )
    }

    /// Adds one tick's warm degree-ticks to the rolling day.
    pub fn record_damage(&mut self, degree_ticks: f64) {
        self.recent_damage.push_back(degree_ticks);
        if self.recent_damage.len() > DAY_TICKS {
            self.recent_damage.pop_front();
        }
        // Summed afresh, so float errors can't pile up over a long run.
        self.budget.daily_used = self.recent_damage.iter().sum();
    }

    pub fn set_outside_temp(&mut self, celsius: f64) -> u64 {
        self.outside_temp_c = celsius;
        for store_id in 1..=STORE_COUNT {
            self.send_field(store_id, Change::Outside(celsius));
        }
        self.log_admin(
            "outside_temp",
            &format!("outside temperature set to {celsius:.1} °C"),
        )
    }

    /// Blocks remote changes on the matching stores. Equipment keeps running.
    /// Returns how many weren't in safe mode already.
    pub fn enter_safe_mode(&mut self, matches: impl Fn(&Store) -> bool) -> usize {
        let mut entered = 0;
        for store in &mut self.stores {
            if !matches(store) {
                continue;
            }
            // A store in safe mode gets no extra budget.
            store.window = None;
            if store.status != Status::SafeMode {
                store.status = Status::SafeMode;
                entered += 1;
            }
        }
        entered
    }

    /// Plants a fake sensor reading (simulated attacker). `None` if there is no such store.
    pub fn spoof_sensor(&mut self, store_id: u32, sensor_temp_c: f64) -> Option<u64> {
        let store = self.stores.iter_mut().find(|s| s.id == store_id)?;
        store.spoof_c = Some(sensor_temp_c);
        self.send_field(store_id, Change::Spoof(Some(sensor_temp_c)));
        Some(self.log_admin_on(
            Some(store_id),
            "sensor_spoof",
            &format!("simulated attacker: sensor now reports {sensor_temp_c:.1} °C"),
        ))
    }

    /// The owner has inspected the safe-mode stores: remote changes are possible
    /// again and any simulated spoof is gone. Counted kW stays counted until
    /// recovery is proven afresh.
    pub fn unlock(&mut self) -> u64 {
        let mut unlocked = Vec::new();
        for store in self
            .stores
            .iter_mut()
            .filter(|s| s.status == Status::SafeMode)
        {
            store.status = if store.at_risk_kw > 0.0 {
                Status::AtRisk
            } else {
                Status::Ok
            };
            store.spoof_c = None;
            store.sensor_distrusted = false;
            store.sensor_temp_c = store.temp_c;
            store.recovery = Recovery::default();
            unlocked.push(store.id);
        }
        for &store_id in &unlocked {
            self.send_field(store_id, Change::Spoof(None));
        }
        self.honeypot.forget_signals();
        let count = unlocked.len();
        let id = self.log_admin("unlock", &format!("owner unlocked {count} store(s)"));
        if count > 0 {
            let stores: Vec<String> = unlocked.iter().map(u32::to_string).collect();
            let single = gate::single(&unlocked);
            alerts::settings_changed(self, single, "safe_mode_stores", stores.join(", "), "none");
        }
        id
    }

    fn log_admin(&mut self, reason: &str, detail: &str) -> u64 {
        self.log_admin_on(None, reason, detail)
    }

    fn log_admin_on(&mut self, store_id: Option<u32>, reason: &str, detail: &str) -> u64 {
        self.log_event(
            EventKind::Admin,
            "owner",
            Some(ActorType::Human),
            store_id,
            reason,
            detail.to_string(),
        )
    }
}

fn on_off(enabled: bool) -> &'static str {
    if enabled {
        "on"
    } else {
        "off"
    }
}

fn new_store(id: u32) -> Store {
    let plant = Plant::factory(id);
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
        kw: plant.kw,
        temp_c: plant.temp_c,
        setpoint_c: plant.setpoint_c,
        sensor_temp_c: plant.sensor_temp_c,
        spoof_c: plant.spoof_c,
        compressor_kw: plant.compressor_kw,
        defrost: plant.defrost,
        defrost_duration_ticks: plant.defrost_duration_ticks,
        defrost_override_ticks: plant.defrost_override_ticks,
        #[cfg(test)]
        defrost_elapsed_ticks: plant.defrost_elapsed_ticks,
        status: Status::Ok,
        lease_kw: hard_cap_kw,
        hard_cap_kw,
        lease_expires_tick: LEASE_TICKS,
        reachable_by: ["owner", contractor, "ai_agent"].map(String::from).to_vec(),
        at_risk_kw: 0.0,
        recovery: Recovery::default(),
        sensor_distrusted: false,
        window: None,
        available: true,
        reported_lost: false,
        pending_writes: 0,
        fresh_ticks: 1,
        last_sample: None,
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
                Some(ActorType::Human),
                Some(1),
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
    fn reset_restores_the_fleet_without_reusing_event_ids() {
        let mut state = AppState::new();
        state.set_defense(false);
        state.stores[0].defrost = true;
        state.budget.kw_at_risk = 50.0;

        let reset_id = state.reset();

        // Event 2 is the alert about the defense.
        assert_eq!(reset_id, 3);
        assert!(state.defense_enabled);
        assert!(!state.stores[0].defrost);
        assert_eq!(state.budget.kw_at_risk, 0.0);
        // A client that last saw event 2 gets the reset, and nothing stale.
        let newer: Vec<u64> = state.events_since(2).iter().map(|e| e.id).collect();
        assert_eq!(newer, [3]);
        assert_eq!(state.events.len(), 1);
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
