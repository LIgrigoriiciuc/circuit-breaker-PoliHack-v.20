//! HTTP handlers. Response shapes follow the API contract in CLAUDE.md.

use axum::{
    extract::{Query, State},
    Json,
};
use serde::{Deserialize, Serialize};

use crate::gate::{self, Command, CommandResponse};
use crate::state::{Budget, Event, SharedState, Store};

#[derive(Serialize)]
pub struct StateResponse {
    outside_temp_c: f64,
    defense_enabled: bool,
    coordinator_online: bool,
    budget: Budget,
    stores: Vec<Store>,
    pending_approvals: Vec<serde_json::Value>,
}

/// `GET /api/state`
pub async fn get_state(State(state): State<SharedState>) -> Json<StateResponse> {
    let state = state.lock().unwrap();

    // Round for display only; the simulation keeps full precision.
    let mut budget = state.budget.clone();
    budget.kw_at_risk = round1(budget.kw_at_risk);
    budget.kw_limit = round1(budget.kw_limit);
    budget.daily_used = round1(budget.daily_used);

    let mut stores = state.stores.clone();
    for s in &mut stores {
        s.temp_c = round1(s.temp_c);
        s.compressor_kw = round2(s.compressor_kw);
        s.lease_kw = round2(s.lease_kw);
        s.hard_cap_kw = round2(s.hard_cap_kw);
    }

    Json(StateResponse {
        outside_temp_c: state.outside_temp_c,
        defense_enabled: state.defense_enabled,
        coordinator_online: state.coordinator_online,
        budget,
        stores,
        pending_approvals: state.pending_approvals.clone(),
    })
}

/// `POST /api/command`
pub async fn post_command(
    State(state): State<SharedState>,
    Json(command): Json<Command>,
) -> Json<CommandResponse> {
    Json(gate::handle(&mut state.lock().unwrap(), &command))
}

#[derive(Deserialize)]
pub struct EventsQuery {
    #[serde(default)]
    since: u64,
}

/// `GET /api/events?since=<id>`
pub async fn get_events(
    State(state): State<SharedState>,
    Query(query): Query<EventsQuery>,
) -> Json<Vec<Event>> {
    Json(state.lock().unwrap().events_since(query.since).to_vec())
}

#[derive(Serialize)]
pub struct AdminResponse {
    ok: bool,
    event_id: u64,
}

impl AdminResponse {
    fn ok(event_id: u64) -> Json<Self> {
        Json(AdminResponse { ok: true, event_id })
    }
}

#[derive(Deserialize)]
pub struct DefenseRequest {
    enabled: bool,
}

/// `POST /api/admin/defense`
pub async fn post_defense(
    State(state): State<SharedState>,
    Json(request): Json<DefenseRequest>,
) -> Json<AdminResponse> {
    AdminResponse::ok(state.lock().unwrap().set_defense(request.enabled))
}

/// `POST /api/admin/reset`
pub async fn post_reset(State(state): State<SharedState>) -> Json<AdminResponse> {
    AdminResponse::ok(state.lock().unwrap().reset())
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}
