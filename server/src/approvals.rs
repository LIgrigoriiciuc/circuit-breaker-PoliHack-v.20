//! Requests that wait for the owner, and the maintenance windows that approving
//! a big job opens.
//!
//! The gate queues a request here after its own checks passed. Nothing changes
//! on any store until the owner approves it.

use serde::Serialize;
use serde_json::Value;

use crate::alerts;
use crate::coordinator;
use crate::gate::{self, Command, CommandResponse, Decision};
use crate::state::{ActorType, AppState, EventKind, Status, Window};

/// How long an approved maintenance window lasts: 3 minutes.
pub const WINDOW_TICKS: u64 = 360;
/// One actor can't bury the owner under requests.
const MAX_PENDING_PER_ACTOR: usize = 10;
/// Longest reason text kept with a request.
const MAX_REASON_CHARS: usize = 200;

/// A pending approval. The serialized fields are the shape in `GET /api/state`.
#[derive(Debug, Clone, Serialize)]
pub struct Approval {
    pub id: u64,
    pub actor: String,
    pub store_ids: Vec<u32>,
    pub field: String,
    pub value: Value,
    pub reason: String,
    #[serde(skip)]
    pub duration_ticks: Option<u64>,
}

#[derive(Debug, PartialEq)]
pub enum Queued {
    New(u64),
    /// The same request is already waiting.
    Already(u64),
    /// The actor has too many requests waiting.
    Full,
}

/// Puts a request on the owner's list.
pub fn queue(state: &mut AppState, cmd: &Command, store_ids: &[u32]) -> Queued {
    let same = state.pending_approvals.iter().find(|a| {
        a.actor == cmd.actor
            && a.store_ids == store_ids
            && a.field == cmd.field
            && a.value == cmd.value
            && a.duration_ticks == cmd.duration_ticks
    });
    if let Some(approval) = same {
        return Queued::Already(approval.id);
    }
    let waiting = state
        .pending_approvals
        .iter()
        .filter(|a| a.actor == cmd.actor)
        .count();
    if waiting >= MAX_PENDING_PER_ACTOR {
        return Queued::Full;
    }
    let id = state.take_approval_id();
    state.pending_approvals.push(Approval {
        id,
        actor: cmd.actor.clone(),
        store_ids: store_ids.to_vec(),
        field: cmd.field.clone(),
        value: cmd.value.clone(),
        reason: reason_for(cmd),
        duration_ticks: cmd.duration_ticks,
    });
    Queued::New(id)
}

/// Why the owner is being asked, in the requester's own words where there are any.
fn reason_for(cmd: &Command) -> String {
    let text = match (&cmd.reason, &cmd.ticket) {
        (Some(reason), _) => reason.clone(),
        (None, Some(ticket)) => format!("ticket #{}: {}", ticket.id, ticket.text),
        (None, None) => "no reason given".to_string(),
    };
    text.chars().take(MAX_REASON_CHARS).collect()
}

/// The owner's answer. `None` if nothing is waiting under this id.
///
/// An approval the gate can't carry out right now stays pending, so the owner
/// can try again.
pub fn resolve(state: &mut AppState, id: u64, approve: bool) -> Option<CommandResponse> {
    let position = state.pending_approvals.iter().position(|a| a.id == id)?;
    let approval = state.pending_approvals[position].clone();
    let what = format!(
        "approval #{id} for {}: {} = {} on {}",
        approval.actor,
        approval.field,
        approval.value,
        gate::store_list(&approval.store_ids)
    );

    if !approve {
        state.pending_approvals.remove(position);
        return Some(answer(
            state,
            &approval,
            EventKind::Denied,
            Decision::Block,
            "denied",
            what,
        ));
    }

    match carry_out(state, &approval) {
        Ok((reason, note)) => {
            state.pending_approvals.remove(position);
            Some(answer(
                state,
                &approval,
                EventKind::Approved,
                Decision::Allow,
                reason,
                format!("{what}{note}"),
            ))
        }
        Err((reason, why)) => Some(answer(
            state,
            &approval,
            EventKind::Blocked,
            Decision::Block,
            reason,
            format!("{what}: {why}; still pending"),
        )),
    }
}

fn answer(
    state: &mut AppState,
    approval: &Approval,
    kind: EventKind,
    decision: Decision,
    reason: &str,
    detail: String,
) -> CommandResponse {
    let store_id = gate::single(&approval.store_ids);
    let event_id = state.log_event(
        kind,
        "owner",
        Some(ActorType::Human),
        store_id,
        reason,
        detail,
    );
    alerts::check_budget(state);
    CommandResponse {
        decision,
        reason: reason.to_string(),
        event_id,
    }
}

type Refusal = (&'static str, String);

/// Applies an approved request. Returns the reason and a note for the log.
fn carry_out(state: &mut AppState, approval: &Approval) -> Result<(&'static str, String), Refusal> {
    let indices: Vec<usize> = approval
        .store_ids
        .iter()
        .filter_map(|&id| state.stores.iter().position(|s| s.id == id))
        .collect();

    // No change, approved or not, reaches a controller that isn't there.
    if indices.iter().any(|&i| !state.stores[i].available) {
        return Err((
            gate::UNREACHABLE,
            "a controller in the request can't be reached".to_string(),
        ));
    }
    if !state.defense_enabled {
        for &index in &indices {
            coordinator::mark_at_risk(state, index);
            apply(state, index, approval);
        }
        return Ok(("approved", String::new()));
    }
    if !state.coordinator_online {
        return Err((
            "coordinator_offline",
            "approvals need the coordinator".to_string(),
        ));
    }
    // The owner may have tightened the limits since the request was made.
    gate::check_limits(
        &state.limits,
        &approval.field,
        &approval.value,
        approval.duration_ticks,
    )?;
    if indices.len() > 1 {
        open_window(state, &indices, approval)
    } else {
        apply_one(state, indices[0], approval)
    }
}

/// One store: the owner's yes doesn't make room. Safe mode and both budgets
/// are checked as they stand now.
fn apply_one(
    state: &mut AppState,
    index: usize,
    approval: &Approval,
) -> Result<(&'static str, String), Refusal> {
    let store = &state.stores[index];
    if store.status == Status::SafeMode {
        return Err((
            "store_in_safe_mode",
            format!("store {} is in safe mode", store.id),
        ));
    }
    if let Some(window) = &store.window {
        return Err((
            gate::IN_MAINTENANCE,
            format!("store {} is in {}'s window", store.id, window.actor),
        ));
    }
    let budget = &state.budget;
    if budget.daily_used >= budget.daily_limit {
        return Err((gate::DAILY_FULL, "the day's budget is spent".to_string()));
    }
    let cost = coordinator::added_cost(state, index);
    if !coordinator::fits(state, cost) {
        return Err((
            gate::BUDGET_FULL,
            format!("no room for another {cost:.1} kW"),
        ));
    }
    coordinator::mark_at_risk(state, index);
    apply(state, index, approval);
    Ok(("approved", String::new()))
}

/// Several stores: a maintenance window. Their capacity is extra budget on top
/// of the fleet limit, and their warmth is planned, so it isn't counted against
/// the day. Each store leaves the window once it has recovered, or when the
/// window ends; from then on it counts like any other.
fn open_window(
    state: &mut AppState,
    indices: &[usize],
    approval: &Approval,
) -> Result<(&'static str, String), Refusal> {
    let (locked, open): (Vec<usize>, Vec<usize>) = indices
        .iter()
        .partition(|&&i| state.stores[i].status == Status::SafeMode);
    if open.is_empty() {
        return Err((
            "store_in_safe_mode",
            "every store in the request is in safe mode".to_string(),
        ));
    }
    let expires_tick = state.tick + WINDOW_TICKS;
    for &index in &open {
        // Set first, so the capacity is never counted against the normal limit.
        state.stores[index].window = Some(Window {
            actor: approval.actor.clone(),
            expires_tick,
        });
        coordinator::mark_at_risk(state, index);
        apply(state, index, approval);
    }
    let mut note = format!(
        "; maintenance window of {} s, {:.1} kW of extra budget",
        WINDOW_TICKS / 2,
        coordinator::approved_kw(state)
    );
    if !locked.is_empty() {
        let ids: Vec<u32> = locked.iter().map(|&i| state.stores[i].id).collect();
        note.push_str(&format!("; skipped {} (safe mode)", gate::store_list(&ids)));
    }
    Ok(("maintenance_window", note))
}

fn apply(state: &mut AppState, index: usize, approval: &Approval) {
    gate::apply(
        state,
        index,
        &approval.field,
        &approval.value,
        approval.duration_ticks,
    );
}

#[cfg(test)]
mod tests {
    use rand::{rngs::StdRng, SeedableRng};
    use serde_json::json;

    use super::*;
    use crate::test_fleet;

    fn job(actor: &str, token: &str, stores: &[u32]) -> Command {
        Command {
            actor: actor.to_string(),
            actor_type: ActorType::Human,
            token: token.to_string(),
            store_id: 0,
            store_ids: stores.to_vec(),
            reason: Some("maintenance window".to_string()),
            field: "defrost".to_string(),
            value: json!(true),
            duration_ticks: None,
            ticket: None,
        }
    }

    fn one(actor: &str, token: &str, store: u32) -> Command {
        Command {
            store_id: store,
            store_ids: Vec::new(),
            reason: None,
            ..job(actor, token, &[])
        }
    }

    /// A fresh fleet with a pending maintenance job on stores 1–5.
    fn requested() -> (AppState, u64) {
        let mut state = AppState::new();
        state.set_normal(false);
        let response = gate::handle(
            &mut state,
            &job("contractor_ion", "tok-ion", &[1, 2, 3, 4, 5]),
        );
        assert_eq!(response.decision, Decision::NeedsApproval);
        let id = state.pending_approvals[0].id;
        (state, id)
    }

    fn run(state: &mut AppState, ticks: u64) {
        let mut rng = StdRng::seed_from_u64(7);
        for _ in 0..ticks {
            test_fleet::tick(state, &mut rng);
            coordinator::observe(state);
        }
    }

    fn defrosting(state: &AppState) -> usize {
        state.stores.iter().filter(|s| s.defrost).count()
    }

    #[test]
    fn a_big_job_changes_nothing_until_approved() {
        let (state, id) = requested();
        assert_eq!(defrosting(&state), 0);
        assert_eq!(state.budget.kw_at_risk, 0.0);
        assert_eq!(
            serde_json::to_value(&state.pending_approvals).unwrap(),
            json!([{ "id": id, "actor": "contractor_ion", "store_ids": [1, 2, 3, 4, 5],
                     "field": "defrost", "value": true, "reason": "maintenance window" }])
        );
        let event = state.events.last().unwrap();
        assert_eq!(event.kind, EventKind::ApprovalRequested);
        assert_eq!(event.store_id, None);
    }

    #[test]
    fn approving_opens_a_window_beyond_the_fleet_limit() {
        let (mut state, id) = requested();
        let response = resolve(&mut state, id, true).unwrap();
        assert_eq!(response.reason, "maintenance_window");
        assert_eq!(defrosting(&state), 5);
        // 5 + 10 + 25 + 50 + 5 kW at 1.5x, all of it extra budget.
        assert!((state.budget.kw_at_risk - 142.5).abs() < 1e-9);
        assert!((coordinator::approved_kw(&state) - 142.5).abs() < 1e-9);
        assert!(state.pending_approvals.is_empty());

        // The normal budget is still all there for everyone else.
        let other = gate::handle(&mut state, &one("contractor_ana", "tok-ana", 13));
        assert_eq!(other.reason, "within_budget");
    }

    #[test]
    fn a_window_covers_the_approved_job_and_nothing_more() {
        let (mut state, id) = requested();
        resolve(&mut state, id, true).unwrap();
        // Not even the one who asked can add to it.
        let again = gate::handle(&mut state, &one("contractor_ion", "tok-ion", 3));
        assert_eq!(again.reason, "maintenance_in_progress");
        // Ending the defrost early is always possible.
        let mut stop = one("contractor_ion", "tok-ion", 3);
        stop.value = json!(false);
        assert_eq!(gate::handle(&mut state, &stop).reason, "no_added_risk");
        let owner = gate::handle(&mut state, &one("owner", "tok-owner", 3));
        assert_eq!(owner.reason, "within_budget");

        let mut ai = one("ai_agent", "tok-ai", 3);
        ai.actor_type = ActorType::Ai;
        ai.ticket = Some(gate::Ticket {
            id: 1,
            store_id: 3,
            text: "icing".to_string(),
        });
        assert_eq!(
            gate::handle(&mut state, &ai).reason,
            "maintenance_in_progress"
        );
    }

    #[test]
    fn planned_work_recovers_without_spending_the_day() {
        let (mut state, id) = requested();
        resolve(&mut state, id, true).unwrap();
        run(&mut state, 300);
        assert_eq!(state.budget.kw_at_risk, 0.0);
        assert!(state.stores.iter().all(|s| s.window.is_none()));
        assert_eq!(state.budget.daily_used, 0.0);
    }

    #[test]
    fn capacity_still_at_risk_when_the_window_ends_counts_again() {
        let (mut state, id) = requested();
        resolve(&mut state, id, true).unwrap();
        // Keep store 4 defrosting past the end of the window.
        state.stores[3].defrost_override_ticks = Some(WINDOW_TICKS + 100);
        run(&mut state, WINDOW_TICKS + 1);
        assert_eq!(coordinator::approved_kw(&state), 0.0);
        assert!((state.budget.kw_at_risk - 75.0).abs() < 1e-9);
        assert!(state.budget.daily_used > 0.0);
    }

    #[test]
    fn denying_drops_the_request() {
        let (mut state, id) = requested();
        let response = resolve(&mut state, id, false).unwrap();
        assert_eq!(response.reason, "denied");
        assert_eq!(state.events.last().unwrap().kind, EventKind::Denied);
        assert!(state.pending_approvals.is_empty());
        assert_eq!(defrosting(&state), 0);
        assert!(resolve(&mut state, id, true).is_none());
    }

    #[test]
    fn approval_waits_while_the_coordinator_is_offline() {
        let (mut state, id) = requested();
        state.set_coordinator(false);
        let response = resolve(&mut state, id, true).unwrap();
        assert_eq!(response.reason, "coordinator_offline");
        assert_eq!(state.pending_approvals.len(), 1);
        assert_eq!(defrosting(&state), 0);
    }

    #[test]
    fn a_window_skips_stores_in_safe_mode() {
        let (mut state, id) = requested();
        state.enter_safe_mode(|s| s.id == 2);
        resolve(&mut state, id, true).unwrap();
        assert_eq!(defrosting(&state), 4);
        assert!(state.stores[1].window.is_none());
    }

    #[test]
    fn safe_mode_and_revocation_end_a_window() {
        let (mut state, id) = requested();
        resolve(&mut state, id, true).unwrap();
        state.enter_safe_mode(|s| s.id == 4);
        assert!(state.stores[3].window.is_none());
        state.revoke_token("contractor_ion", ActorType::Human, "test");
        assert_eq!(coordinator::approved_kw(&state), 0.0);
    }

    #[test]
    fn revocation_cancels_what_the_actor_was_waiting_for() {
        let (mut state, _) = requested();
        state.revoke_token("contractor_ion", ActorType::Human, "test");
        assert!(state.pending_approvals.is_empty());
    }

    #[test]
    fn one_store_approval_does_not_bypass_the_budget() {
        let mut state = AppState::new();
        let mut ai = one("ai_agent", "tok-ai", 4);
        ai.actor_type = ActorType::Ai;
        ai.ticket = Some(gate::Ticket {
            id: 1,
            store_id: 4,
            text: "icing".to_string(),
        });
        assert_eq!(gate::handle(&mut state, &ai).reason, "untrusted_ticket");
        // Fill the budget before the owner gets to it: store 8 is 50 kW.
        gate::handle(&mut state, &one("contractor_ion", "tok-ion", 8));
        let id = state.pending_approvals[0].id;
        assert_eq!(resolve(&mut state, id, true).unwrap().reason, "budget_full");
        assert_eq!(state.pending_approvals.len(), 1);

        state.reset();
        assert!(state.pending_approvals.is_empty());
    }

    #[test]
    fn requests_are_not_duplicated_and_are_capped() {
        let (mut state, id) = requested();
        let again = job("contractor_ion", "tok-ion", &[5, 4, 3, 2, 1, 1]);
        assert_eq!(gate::handle(&mut state, &again).reason, "already_pending");
        assert_eq!(state.pending_approvals.len(), 1);
        for store in 2..=10 {
            gate::handle(&mut state, &job("contractor_ion", "tok-ion", &[1, store]));
        }
        assert_eq!(state.pending_approvals.len(), MAX_PENDING_PER_ACTOR);
        let one_more = job("contractor_ion", "tok-ion", &[3, 4]);
        assert_eq!(
            gate::handle(&mut state, &one_more).reason,
            "too_many_pending"
        );

        // Ids are not reused after a reset, so an old `approve` can't hit a new request.
        state.reset();
        gate::handle(&mut state, &job("contractor_ion", "tok-ion", &[1, 2]));
        assert!(state.pending_approvals[0].id > id);
    }
}
