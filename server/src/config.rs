//! The limits only the owner may change: both budgets, the command limits of
//! check 4 and each gate's hard cap.
//!
//! An update is checked as a whole and applied only if everything in it is
//! valid. Every value that actually changes is logged with its old and new value.

use serde::{Deserialize, Serialize};

use crate::alerts;
use crate::coordinator;
use crate::state::{ActorType, AppState, EventKind, SAFE_MAX_C};

/// The owner can't allow a setpoint above this: 1 °C under the safety line,
/// so that recovery stays possible.
pub const HIGHEST_MAX_SETPOINT_C: f64 = SAFE_MAX_C - 1.0;
/// Tolerance for float sums, so caps adding up to exactly the limit are fine.
const EPSILON_KW: f64 = 1e-9;

/// Body of `GET /api/config`.
#[derive(Debug, Serialize)]
pub struct Config {
    pub kw_limit: f64,
    pub daily_limit: f64,
    pub max_setpoint_c: f64,
    pub max_defrost_ticks: u64,
    pub stores: Vec<StoreCap>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreCap {
    pub id: u32,
    pub hard_cap_kw: f64,
}

/// Body of `PUT /api/config`. Only what is sent changes. A misspelled field
/// is an error rather than silently ignored.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    pub kw_limit: Option<f64>,
    pub daily_limit: Option<f64>,
    pub max_setpoint_c: Option<f64>,
    pub max_defrost_ticks: Option<u64>,
    #[serde(default)]
    pub stores: Vec<StoreCap>,
}

#[derive(Debug, PartialEq)]
pub struct Rejected {
    pub reason: &'static str,
    pub detail: String,
}

fn rejected(reason: &'static str, detail: String) -> Rejected {
    Rejected { reason, detail }
}

pub fn current(state: &AppState) -> Config {
    Config {
        kw_limit: state.budget.kw_limit,
        daily_limit: state.budget.daily_limit,
        max_setpoint_c: state.limits.max_setpoint_c,
        max_defrost_ticks: state.limits.max_defrost_ticks,
        stores: state
            .stores
            .iter()
            .map(|s| StoreCap {
                id: s.id,
                hard_cap_kw: s.hard_cap_kw,
            })
            .collect(),
    }
}

/// Applies an update from the owner. Returns the ids of the events logging
/// the changes; none if nothing differed. A refused update changes nothing
/// and is logged too.
pub fn update(state: &mut AppState, update: &Update) -> Result<Vec<u64>, Rejected> {
    if let Err(refusal) = validate(state, update) {
        log_rejection(state, &refusal);
        return Err(refusal);
    }
    Ok(apply(state, update))
}

pub fn log_rejection(state: &mut AppState, refusal: &Rejected) {
    state.log_event(
        EventKind::Blocked,
        "owner",
        Some(ActorType::Human),
        None,
        refusal.reason,
        format!("configuration unchanged: {}", refusal.detail),
    );
}

fn validate(state: &AppState, update: &Update) -> Result<(), Rejected> {
    // The gates can't be told about new limits while they are cut off.
    if !state.coordinator_online {
        return Err(rejected(
            "coordinator_offline",
            "limits can only be changed while the coordinator is online".to_string(),
        ));
    }
    for (name, value) in [
        ("kw_limit", update.kw_limit),
        ("daily_limit", update.daily_limit),
    ] {
        if let Some(v) = value.filter(|v| !(v.is_finite() && *v > 0.0)) {
            return Err(rejected(
                "invalid_value",
                format!("{name} must be a positive number, got {v}"),
            ));
        }
    }
    if let Some(v) = update.max_setpoint_c {
        if !(v.is_finite() && v <= HIGHEST_MAX_SETPOINT_C) {
            return Err(rejected(
                "setpoint_limit_too_high",
                format!("max_setpoint_c must be <= {HIGHEST_MAX_SETPOINT_C} °C, got {v}"),
            ));
        }
    }
    if update.max_defrost_ticks == Some(0) {
        return Err(rejected(
            "invalid_value",
            "max_defrost_ticks must be at least 1".to_string(),
        ));
    }

    let mut caps: Vec<f64> = state.stores.iter().map(|s| s.hard_cap_kw).collect();
    let mut seen = Vec::new();
    for cap in &update.stores {
        let Some(index) = state.stores.iter().position(|s| s.id == cap.id) else {
            return Err(rejected("unknown_store", format!("no store {}", cap.id)));
        };
        if seen.contains(&cap.id) {
            return Err(rejected(
                "invalid_value",
                format!("store {} is listed twice", cap.id),
            ));
        }
        seen.push(cap.id);
        if !(cap.hard_cap_kw.is_finite() && cap.hard_cap_kw >= 0.0) {
            return Err(rejected(
                "invalid_value",
                format!("hard_cap_kw of store {} must be 0 or more", cap.id),
            ));
        }
        caps[index] = cap.hard_cap_kw;
    }

    // The invariant that keeps the fleet limit even with a hacked coordinator.
    let total: f64 = caps.iter().sum();
    let limit = update.kw_limit.unwrap_or(state.budget.kw_limit);
    if total > limit + EPSILON_KW {
        return Err(rejected(
            "hard_caps_exceed_limit",
            format!(
                "the hard caps would add up to {total} kW, above the fleet limit of {limit} kW"
            ),
        ));
    }
    Ok(())
}

fn apply(state: &mut AppState, update: &Update) -> Vec<u64> {
    let mut changes: Vec<(Option<u32>, String, f64, f64)> = Vec::new();
    let mut note = |store_id, name: &str, old: f64, new: f64| {
        if old != new {
            changes.push((store_id, name.to_string(), old, new));
        }
    };

    if let Some(v) = update.kw_limit {
        note(None, "kw_limit", state.budget.kw_limit, v);
        state.budget.kw_limit = v;
    }
    if let Some(v) = update.daily_limit {
        note(None, "daily_limit", state.budget.daily_limit, v);
        state.budget.daily_limit = v;
    }
    if let Some(v) = update.max_setpoint_c {
        note(None, "max_setpoint_c", state.limits.max_setpoint_c, v);
        state.limits.max_setpoint_c = v;
    }
    if let Some(v) = update.max_defrost_ticks {
        let old = state.limits.max_defrost_ticks;
        note(None, "max_defrost_ticks", old as f64, v as f64);
        state.limits.max_defrost_ticks = v;
    }
    for cap in &update.stores {
        if let Some(store) = state.stores.iter_mut().find(|s| s.id == cap.id) {
            let name = format!("hard_cap_kw of store {}", cap.id);
            note(Some(cap.id), &name, store.hard_cap_kw, cap.hard_cap_kw);
            store.hard_cap_kw = cap.hard_cap_kw;
        }
    }

    // Gates get leases that fit the new limits straight away.
    coordinator::refresh_leases(state);
    changes
        .into_iter()
        .map(|(store_id, name, old, new)| {
            let id = state.log_event(
                EventKind::Admin,
                "owner",
                Some(ActorType::Human),
                store_id,
                "config_changed",
                format!("{name}: {old} → {new}"),
            );
            alerts::settings_changed(state, store_id, &name, old, new);
            id
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;
    use crate::approvals;
    use crate::gate::{self, Command};

    fn change(state: &mut AppState, body: Value) -> Result<Vec<u64>, Rejected> {
        update(state, &serde_json::from_value(body).unwrap())
    }

    fn command(store_ids: &[u32], field: &str, value: Value) -> Command {
        serde_json::from_value(json!({
            "actor": "contractor_ion", "actor_type": "human", "token": "tok-ion",
            "store_ids": store_ids, "field": field, "value": value,
        }))
        .unwrap()
    }

    fn reason(state: &mut AppState, store: u32, field: &str, value: Value) -> String {
        gate::handle(state, &command(&[store], field, value)).reason
    }

    #[test]
    fn each_change_is_logged_with_old_and_new_value() {
        let mut state = AppState::new();
        let ids = change(
            &mut state,
            json!({ "kw_limit": 150, "daily_limit": 6000, "max_defrost_ticks": 60,
                    "stores": [{ "id": 1, "hard_cap_kw": 20 }] }),
        )
        .unwrap();
        // The daily limit was already 6000, so it isn't a change.
        assert_eq!(ids.len(), 3);
        let logged: Vec<(Option<u32>, &str)> = state
            .events
            .iter()
            .filter(|e| e.kind == EventKind::Admin)
            .map(|e| (e.store_id, e.detail.as_str()))
            .collect();
        assert_eq!(
            logged,
            [
                (None, "kw_limit: 100 → 150"),
                (None, "max_defrost_ticks: 120 → 60"),
                (Some(1), "hard_cap_kw of store 1: 0 → 20"),
            ]
        );
        // Each change also alerts the owner (see alerts.rs).
        assert_eq!(state.events.len(), 6);
        assert_eq!(state.stores[0].lease_kw, 20.0);
    }

    #[test]
    fn invalid_updates_change_nothing() {
        let cases = [
            (json!({ "kw_limit": 0 }), "invalid_value"),
            (json!({ "daily_limit": -1 }), "invalid_value"),
            (
                json!({ "max_setpoint_c": -15.9 }),
                "setpoint_limit_too_high",
            ),
            (json!({ "max_defrost_ticks": 0 }), "invalid_value"),
            (json!({ "kw_limit": 99 }), "hard_caps_exceed_limit"),
            (
                json!({ "stores": [{ "id": 1, "hard_cap_kw": 1 }] }),
                "hard_caps_exceed_limit",
            ),
            (
                json!({ "stores": [{ "id": 1, "hard_cap_kw": -1 }] }),
                "invalid_value",
            ),
            (
                json!({ "stores": [{ "id": 99, "hard_cap_kw": 0 }] }),
                "unknown_store",
            ),
            (
                json!({ "stores": [{ "id": 2, "hard_cap_kw": 1 }, { "id": 2, "hard_cap_kw": 2 }] }),
                "invalid_value",
            ),
            // One bad value spoils the whole update.
            (
                json!({ "daily_limit": 9000, "kw_limit": -5 }),
                "invalid_value",
            ),
        ];
        for (body, expected) in cases {
            let mut state = AppState::new();
            let refusal = change(&mut state, body.clone()).unwrap_err();
            assert_eq!(refusal.reason, expected, "{body}");
            assert_eq!(state.budget.kw_limit, 100.0);
            assert_eq!(state.budget.daily_limit, 6000.0);
            assert_eq!(state.stores[0].hard_cap_kw, 0.0);
            assert_eq!(state.events.last().unwrap().kind, EventKind::Blocked);
        }
    }

    #[test]
    fn caps_and_limit_can_move_together() {
        let mut state = AppState::new();
        // Valid only as a pair: a lower limit with lower caps.
        let body = json!({ "kw_limit": 50, "stores": [
            { "id": 2, "hard_cap_kw": 0 }, { "id": 6, "hard_cap_kw": 0 } ] });
        change(&mut state, body).unwrap();
        assert_eq!(state.budget.kw_limit, 50.0);
        let leases: f64 = state.stores.iter().map(|s| s.lease_kw).sum();
        assert!(leases <= 50.0);
    }

    #[test]
    fn the_gate_follows_the_new_limits() {
        let mut state = AppState::new();
        change(&mut state, json!({ "max_setpoint_c": -20 })).unwrap();
        assert_eq!(
            reason(&mut state, 1, "setpoint", json!(-19)),
            "over_owner_limit"
        );
        change(&mut state, json!({ "kw_limit": 200 })).unwrap();
        // 75 + 75 kW, which the default limit of 100 would refuse.
        for store in [4, 8] {
            assert_eq!(
                reason(&mut state, store, "defrost", json!(true)),
                "within_budget"
            );
        }
        state.budget.daily_used = 10.0;
        change(&mut state, json!({ "daily_limit": 10 })).unwrap();
        assert_eq!(
            reason(&mut state, 1, "defrost", json!(true)),
            "daily_budget_full"
        );
    }

    #[test]
    fn a_shorter_defrost_limit_also_cuts_plain_defrosts() {
        let mut state = AppState::new();
        change(&mut state, json!({ "max_defrost_ticks": 20 })).unwrap();
        assert_eq!(
            reason(&mut state, 1, "defrost_duration", json!(21)),
            "over_owner_limit"
        );
        // No duration asked for: the store's own 40 ticks are cut to the limit.
        assert_eq!(
            reason(&mut state, 1, "defrost", json!(true)),
            "within_budget"
        );
        assert_eq!(state.stores[0].defrost_override_ticks, Some(20));
        assert_eq!(state.stores[0].defrost_duration_ticks, 40);
    }

    #[test]
    fn a_waiting_request_is_judged_by_the_limits_at_approval() {
        let mut state = AppState::new();
        gate::handle(&mut state, &command(&[1, 2], "setpoint", json!(-17)));
        let id = state.pending_approvals[0].id;
        change(&mut state, json!({ "max_setpoint_c": -20 })).unwrap();
        let response = approvals::resolve(&mut state, id, true).unwrap();
        assert_eq!(response.reason, "over_owner_limit");
        assert_eq!(state.pending_approvals.len(), 1);
        assert_eq!(state.stores[0].setpoint_c, -18.0);
    }

    #[test]
    fn limits_cannot_change_while_the_gates_are_cut_off() {
        let mut state = AppState::new();
        state.set_coordinator(false);
        let refusal = change(&mut state, json!({ "kw_limit": 500 })).unwrap_err();
        assert_eq!(refusal.reason, "coordinator_offline");
        assert_eq!(state.budget.kw_limit, 100.0);
    }

    #[test]
    fn reset_restores_the_default_limits() {
        let mut state = AppState::new();
        change(
            &mut state,
            json!({ "kw_limit": 300, "max_defrost_ticks": 5 }),
        )
        .unwrap();
        state.reset();
        assert_eq!(state.budget.kw_limit, 100.0);
        assert_eq!(state.limits.max_defrost_ticks, 120);
    }
}
