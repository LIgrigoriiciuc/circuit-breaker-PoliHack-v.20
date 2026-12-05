//! Every remote command passes through here. Checks run in the order given in CLAUDE.md.
//!
//! Built so far: 1 identity, 2 reach, 3 sensitivity, safe mode, 4 owner limits,
//! 6 budget (at once, online only) and 7 logging. Check 5 (AI scope) is step 8.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::coordinator;
use crate::state::{ActorType, AppState, EventKind, Status, Store};

/// Mock 2FA: one fixed token per actor. The actor type is part of the identity,
/// so an AI can't skip AI-only checks by calling itself human.
const CREDENTIALS: [(&str, &str, ActorType); 4] = [
    ("owner", "tok-owner", ActorType::Human),
    ("contractor_ion", "tok-ion", ActorType::Human),
    ("contractor_ana", "tok-ana", ActorType::Human),
    ("ai_agent", "tok-ai", ActorType::Ai),
];

const HARMLESS_FIELDS: [&str; 2] = ["display_language", "display_brightness"];

/// Owner limits (check 4).
/// Kept 1 °C under the safety line, so a store at this setpoint can still recover.
const MAX_SETPOINT_C: f64 = -16.0;
const MAX_ALARM_LIMIT_C: f64 = -10.0;
const MAX_DEFROST_TICKS: u64 = 120;

/// Body of `POST /api/command`. The optional `ticket` is ignored until step 8.
#[derive(Debug, Clone, Deserialize)]
pub struct Command {
    pub actor: String,
    pub actor_type: ActorType,
    pub token: String,
    pub store_id: u32,
    pub field: String,
    pub value: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Block,
}

#[derive(Debug, Serialize)]
pub struct CommandResponse {
    pub decision: Decision,
    pub reason: String,
    pub event_id: u64,
}

struct Verdict {
    decision: Decision,
    reason: &'static str,
    detail: String,
}

fn allow(reason: &'static str, detail: String) -> Verdict {
    Verdict {
        decision: Decision::Allow,
        reason,
        detail,
    }
}

fn block(reason: &'static str, detail: String) -> Verdict {
    Verdict {
        decision: Decision::Block,
        reason,
        detail,
    }
}

/// Decides on a command, applies it if allowed, and logs the decision (check 7).
pub fn handle(state: &mut AppState, cmd: &Command) -> CommandResponse {
    let verdict = decide(state, cmd);
    let kind = match verdict.decision {
        Decision::Allow => EventKind::Allowed,
        Decision::Block => EventKind::Blocked,
    };
    let event_id = state.log_event(
        kind,
        &cmd.actor,
        Some(cmd.actor_type),
        Some(cmd.store_id),
        verdict.reason,
        verdict.detail,
    );
    CommandResponse {
        decision: verdict.decision,
        reason: verdict.reason.to_string(),
        event_id,
    }
}

fn decide(state: &mut AppState, cmd: &Command) -> Verdict {
    let what = format!("{} = {}", cmd.field, cmd.value);

    // 1. Who are you? Applies even with the defense off.
    if !authenticated(cmd) {
        return block("invalid_token", format!("{what}: credentials rejected"));
    }

    let Some(index) = state.stores.iter().position(|s| s.id == cmd.store_id) else {
        return block("unknown_store", format!("no store {}", cmd.store_id));
    };

    if !state.defense_enabled {
        // Still track what is exposed, so the fleet shows red.
        if is_risky(cmd) {
            coordinator::mark_at_risk(state, index);
        }
        apply(&mut state.stores[index], cmd);
        return allow("defense_disabled", format!("{what} applied without checks"));
    }

    // 2. Allowed for this store?
    if !state.stores[index].reachable_by.contains(&cmd.actor) {
        return block(
            "store_not_reachable",
            format!("{} may not touch store {}", cmd.actor, cmd.store_id),
        );
    }

    // 3. Is this field sensitive? Anything not known to be harmless is.
    if HARMLESS_FIELDS.contains(&cmd.field.as_str()) {
        return allow("harmless_field", what);
    }

    // Safe mode blocks every remote change to a sensitive field.
    if state.stores[index].status == Status::SafeMode {
        return block(
            "store_in_safe_mode",
            format!("{what}: store {} is in safe mode", cmd.store_id),
        );
    }

    // 4. Within owner limits?
    if let Err((reason, why)) = check_limits(cmd) {
        return block(reason, format!("{what}: {why}"));
    }

    if !is_risky(cmd) {
        apply(&mut state.stores[index], cmd);
        return allow("no_added_risk", what);
    }

    // 6. Budget left?
    let cost = coordinator::added_cost(state, index);
    let total = state.budget.kw_at_risk + cost;
    let limit = state.budget.kw_limit;
    if !coordinator::fits(state, cost) {
        return block(
            "budget_full",
            format!(
                "{} would bring fleet to {total:.1}/{limit:.0} kW",
                cmd.field
            ),
        );
    }
    coordinator::mark_at_risk(state, index);
    apply(&mut state.stores[index], cmd);
    allow(
        "within_budget",
        format!("{what}: fleet at {total:.1}/{limit:.0} kW"),
    )
}

/// Whether this token proves the caller is the owner (used by the admin endpoints).
pub fn is_owner_token(token: &str) -> bool {
    CREDENTIALS
        .iter()
        .any(|&(actor, expected, _)| actor == "owner" && expected == token)
}

fn authenticated(cmd: &Command) -> bool {
    CREDENTIALS.iter().any(|&(actor, token, actor_type)| {
        actor == cmd.actor && token == cmd.token && actor_type == cmd.actor_type
    })
}

/// Sensitive commands put capacity at risk, except ending a defrost,
/// which only restores cooling and must work even when the budget is full.
fn is_risky(cmd: &Command) -> bool {
    let harmless = HARMLESS_FIELDS.contains(&cmd.field.as_str());
    let ends_defrost = cmd.field == "defrost" && cmd.value == Value::Bool(false);
    !harmless && !ends_defrost
}

/// Check 4. Unknown fields have no limit here; they are still charged to the budget.
fn check_limits(cmd: &Command) -> Result<(), (&'static str, String)> {
    let wrong_type = |expected: &str| ("invalid_value", format!("expected {expected}"));
    let too_high = |max: f64| ("over_owner_limit", format!("must be <= {max} °C"));

    match cmd.field.as_str() {
        "setpoint" => match cmd.value.as_f64() {
            None => Err(wrong_type("a number")),
            Some(v) if v > MAX_SETPOINT_C => Err(too_high(MAX_SETPOINT_C)),
            Some(_) => Ok(()),
        },
        "alarm_limit" => match cmd.value.as_f64() {
            None => Err(wrong_type("a number")),
            Some(v) if v > MAX_ALARM_LIMIT_C => Err(too_high(MAX_ALARM_LIMIT_C)),
            Some(_) => Ok(()),
        },
        "defrost" => match cmd.value.as_bool() {
            None => Err(wrong_type("true or false")),
            Some(_) => Ok(()),
        },
        "defrost_duration" => match cmd.value.as_u64() {
            None | Some(0) => Err(wrong_type("a positive whole number of ticks")),
            Some(v) if v > MAX_DEFROST_TICKS => Err((
                "over_owner_limit",
                format!("must be <= {MAX_DEFROST_TICKS} ticks"),
            )),
            Some(_) => Ok(()),
        },
        _ => Ok(()),
    }
}

/// Writes the change to the simulated controller. Fields the simulator
/// doesn't model (and values of the wrong type) change nothing.
fn apply(store: &mut Store, cmd: &Command) {
    match cmd.field.as_str() {
        "setpoint" => {
            if let Some(v) = cmd.value.as_f64() {
                store.setpoint_c = v;
            }
        }
        "defrost" => {
            if let Some(v) = cmd.value.as_bool() {
                store.defrost = v;
                store.defrost_elapsed_ticks = 0;
            }
        }
        "defrost_duration" => {
            if let Some(v) = cmd.value.as_u64() {
                store.defrost_duration_ticks = v;
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::state::Status;

    fn ion(store_id: u32, field: &str, value: Value) -> Command {
        Command {
            actor: "contractor_ion".into(),
            actor_type: ActorType::Human,
            token: "tok-ion".into(),
            store_id,
            field: field.into(),
            value,
        }
    }

    fn defrost(store_id: u32) -> Command {
        ion(store_id, "defrost", json!(true))
    }

    fn assert_decision(state: &mut AppState, cmd: &Command, decision: Decision, reason: &str) {
        let response = handle(state, cmd);
        assert_eq!(
            (response.decision, response.reason.as_str()),
            (decision, reason)
        );
    }

    #[test]
    fn normal_maintenance_is_allowed() {
        let mut state = AppState::new();
        assert_decision(&mut state, &defrost(1), Decision::Allow, "within_budget");
        assert!(state.stores[0].defrost);
        assert_eq!(state.stores[0].status, Status::AtRisk);
        assert!((state.budget.kw_at_risk - 7.5).abs() < 1e-9);
    }

    #[test]
    fn bad_credentials_are_blocked() {
        let mut state = AppState::new();
        let mut wrong_token = defrost(1);
        wrong_token.token = "tok-ana".into();
        let mut unknown_actor = defrost(1);
        unknown_actor.actor = "mallory".into();
        let mut ai_posing_as_human = defrost(1);
        ai_posing_as_human.actor = "ai_agent".into();
        ai_posing_as_human.token = "tok-ai".into();

        for cmd in [wrong_token, unknown_actor, ai_posing_as_human] {
            assert_decision(&mut state, &cmd, Decision::Block, "invalid_token");
        }
        assert!(!state.stores[0].defrost);
        assert_eq!(state.budget.kw_at_risk, 0.0);
    }

    #[test]
    fn actor_cannot_reach_another_contractors_store() {
        let mut state = AppState::new();
        assert_decision(
            &mut state,
            &defrost(11),
            Decision::Block,
            "store_not_reachable",
        );
        assert!(!state.stores[10].defrost);
    }

    #[test]
    fn unknown_store_is_blocked() {
        let mut state = AppState::new();
        assert_decision(&mut state, &defrost(99), Decision::Block, "unknown_store");
    }

    #[test]
    fn harmless_field_is_allowed_even_with_a_full_budget() {
        let mut state = AppState::new();
        state.budget.kw_at_risk = state.budget.kw_limit;
        let cmd = ion(1, "display_language", json!("ro"));
        assert_decision(&mut state, &cmd, Decision::Allow, "harmless_field");
        assert_eq!(state.stores[0].status, Status::Ok);
    }

    #[test]
    fn unknown_field_fails_closed() {
        let mut state = AppState::new();
        state.budget.kw_at_risk = state.budget.kw_limit;
        let cmd = ion(1, "firmware_url", json!("http://example.test"));
        assert_decision(&mut state, &cmd, Decision::Block, "budget_full");
    }

    #[test]
    fn owner_limits_are_enforced() {
        let mut state = AppState::new();
        for (field, value, reason) in [
            ("setpoint", json!(-15.9), "over_owner_limit"),
            ("setpoint", json!("warm"), "invalid_value"),
            ("alarm_limit", json!(5), "over_owner_limit"),
            ("defrost", json!("yes"), "invalid_value"),
            ("defrost_duration", json!(100_000), "over_owner_limit"),
            ("defrost_duration", json!(0), "invalid_value"),
        ] {
            assert_decision(&mut state, &ion(1, field, value), Decision::Block, reason);
        }
        assert_eq!(state.budget.kw_at_risk, 0.0);

        let at_limit = ion(1, "setpoint", json!(-16.0));
        assert_decision(&mut state, &at_limit, Decision::Allow, "within_budget");
        assert_eq!(state.stores[0].setpoint_c, -16.0);
    }

    #[test]
    fn mass_defrost_stops_at_the_budget() {
        let mut state = AppState::new();
        let allowed: Vec<u32> = (1..=10)
            .filter(|&id| handle(&mut state, &defrost(id)).decision == Decision::Allow)
            .collect();
        assert_eq!(allowed, [1, 2, 3, 5, 6, 9]);
        assert!((state.budget.kw_at_risk - 90.0).abs() < 1e-9);
        assert!(!state.stores[3].defrost);
        assert_eq!(state.stores[3].status, Status::Ok);
        assert_eq!(
            state.events[3].detail,
            "defrost would bring fleet to 135.0/100 kW"
        );
    }

    #[test]
    fn ending_a_defrost_works_with_a_full_budget() {
        let mut state = AppState::new();
        handle(&mut state, &defrost(1));
        state.budget.kw_at_risk = state.budget.kw_limit;
        let stop = ion(1, "defrost", json!(false));
        assert_decision(&mut state, &stop, Decision::Allow, "no_added_risk");
        assert!(!state.stores[0].defrost);
        // The capacity stays counted until recovery is proven.
        assert_eq!(state.stores[0].status, Status::AtRisk);
    }

    #[test]
    fn defense_off_allows_everything_but_still_checks_identity() {
        let mut state = AppState::new();
        state.defense_enabled = false;
        for id in 1..=20 {
            assert_decision(
                &mut state,
                &defrost(id),
                Decision::Allow,
                "defense_disabled",
            );
        }
        assert!(state
            .stores
            .iter()
            .all(|s| s.defrost && s.status == Status::AtRisk));
        assert!(state.budget.kw_at_risk > state.budget.kw_limit);

        let mut intruder = defrost(1);
        intruder.token = "guess".into();
        assert_decision(&mut state, &intruder, Decision::Block, "invalid_token");
    }

    #[test]
    fn safe_mode_blocks_sensitive_changes_only() {
        let mut state = AppState::new();
        state.stores[0].status = Status::SafeMode;
        for cmd in [defrost(1), ion(1, "defrost", json!(false))] {
            assert_decision(&mut state, &cmd, Decision::Block, "store_in_safe_mode");
        }
        let harmless = ion(1, "display_brightness", json!(3));
        assert_decision(&mut state, &harmless, Decision::Allow, "harmless_field");
        assert_decision(&mut state, &defrost(2), Decision::Allow, "within_budget");
    }

    #[test]
    fn every_decision_is_logged() {
        let mut state = AppState::new();
        let ok = handle(&mut state, &defrost(1));
        let blocked = handle(&mut state, &defrost(11));
        assert_eq!((ok.event_id, blocked.event_id), (1, 2));
        let kinds: Vec<EventKind> = state.events.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, [EventKind::Allowed, EventKind::Blocked]);
    }
}
