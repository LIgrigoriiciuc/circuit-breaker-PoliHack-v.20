//! HTTP handlers. Response shapes follow the API contract in CLAUDE.md.

use axum::{
    extract::{Form, Path, Query, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tower_http::cors::CorsLayer;

use crate::approvals::{self, Approval};
use crate::config::{self, Config};
use crate::coordinator;
use crate::gate::{self, Command, CommandResponse};
use crate::honeypot;
use crate::state::{Budget, Event, EventKind, SharedState, Store};

/// Cookie that ties a fake change to the fake login before it.
const SESSION_COOKIE: &str = "ctrl_session";

/// Outside temperatures the simulation accepts.
const OUTSIDE_TEMP_RANGE_C: std::ops::RangeInclusive<f64> = -40.0..=60.0;

/// Header carrying the owner token on admin requests.
const TOKEN_HEADER: &str = "x-token";

/// All API routes. Anything added to `admin`, `approvals` or `config` requires
/// the owner token.
pub fn router(state: SharedState) -> Router {
    let admin = Router::new()
        .route("/defense", post(post_defense))
        .route("/normal", post(post_normal))
        .route("/coordinator", post(post_coordinator))
        .route("/hacked_coordinator", post(post_hacked_coordinator))
        .route("/spoof", post(post_spoof))
        .route("/outside_temp", post(post_outside_temp))
        .route("/unlock", post(post_unlock))
        .route("/reset", post(post_reset))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_owner));

    let approvals = Router::new()
        .route("/{id}", post(post_approval))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_owner));

    let config = Router::new()
        .route("/api/config", get(get_config).put(put_config))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_owner));

    Router::new()
        .merge(config)
        .route("/api/state", get(get_state))
        .route("/api/command", post(post_command))
        .route("/api/events", get(get_events))
        .nest("/api/admin", admin)
        .nest("/api/approvals", approvals)
        .route(
            "/honeypot/login",
            get(get_honeypot_login).post(post_honeypot_login),
        )
        .route("/honeypot/change", post(post_honeypot_change))
        .with_state(state)
}

/// CORS wraps everything, so browser preflights succeed without a token.
pub fn with_cors(router: Router) -> Router {
    router.layer(CorsLayer::permissive())
}

async fn require_owner(
    State(state): State<SharedState>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Response {
    let token = headers.get(TOKEN_HEADER).and_then(|v| v.to_str().ok());
    if token.is_some_and(gate::is_owner_token) {
        return next.run(request).await;
    }
    state.lock().unwrap().log_event(
        EventKind::Blocked,
        "unknown",
        None,
        None,
        "invalid_token",
        "owner-only request without the owner token".to_string(),
    );
    let body = Json(json!({ "ok": false, "reason": "invalid_token" }));
    (StatusCode::UNAUTHORIZED, body).into_response()
}

#[derive(Serialize)]
pub struct StateResponse {
    outside_temp_c: f64,
    defense_enabled: bool,
    coordinator_online: bool,
    budget: BudgetView,
    stores: Vec<Store>,
    pending_approvals: Vec<Approval>,
    /// Routine defrosts by the background generator (see normal.rs).
    legit_allowed: u64,
    legit_deferred: u64,
    legit_completed: u64,
    legit_avg_delay_s: f64,
}

#[derive(Serialize)]
pub struct BudgetView {
    #[serde(flatten)]
    budget: Budget,
    /// The part of `kw_at_risk` covered by approved maintenance windows,
    /// and so not counted against `kw_limit`.
    approved_kw: f64,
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
        budget: BudgetView {
            budget,
            approved_kw: round1(coordinator::approved_kw(&state)),
        },
        stores,
        pending_approvals: state.pending_approvals.clone(),
        legit_allowed: state.normal.legit_allowed,
        legit_deferred: state.normal.legit_deferred,
        legit_completed: state.normal.legit_completed,
        legit_avg_delay_s: round1(state.normal.average_delay_s()),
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

/// `GET /api/config` (owner only)
pub async fn get_config(State(state): State<SharedState>) -> Json<Config> {
    Json(config::current(&state.lock().unwrap()))
}

/// `PUT /api/config` (owner only). The body is parsed here, so that a bad one
/// gets the same kind of answer as a bad value.
pub async fn put_config(State(state): State<SharedState>, body: String) -> Response {
    let mut state = state.lock().unwrap();
    let outcome = match serde_json::from_str::<config::Update>(&body) {
        Ok(update) => config::update(&mut state, &update),
        Err(error) => {
            let refusal = config::Rejected {
                reason: "invalid_value",
                detail: error.to_string(),
            };
            config::log_rejection(&mut state, &refusal);
            Err(refusal)
        }
    };
    match outcome {
        Ok(event_ids) => {
            let config = config::current(&state);
            Json(json!({ "ok": true, "event_ids": event_ids, "config": config })).into_response()
        }
        Err(refusal) => {
            let status = if refusal.reason == "coordinator_offline" {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            let body = Json(json!({
                "ok": false, "reason": refusal.reason, "detail": refusal.detail
            }));
            (status, body).into_response()
        }
    }
}

#[derive(Deserialize)]
pub struct ApprovalRequest {
    approve: bool,
}

/// `POST /api/approvals/{id}` (owner only)
pub async fn post_approval(
    State(state): State<SharedState>,
    Path(id): Path<u64>,
    Json(request): Json<ApprovalRequest>,
) -> Response {
    match approvals::resolve(&mut state.lock().unwrap(), id, request.approve) {
        Some(response) => Json(response).into_response(),
        None => {
            let body = Json(json!({ "ok": false, "reason": "unknown_approval" }));
            (StatusCode::NOT_FOUND, body).into_response()
        }
    }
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

/// Body of the on/off admin switches.
#[derive(Deserialize)]
pub struct SwitchRequest {
    enabled: bool,
}

/// `POST /api/admin/defense`
pub async fn post_defense(
    State(state): State<SharedState>,
    Json(request): Json<SwitchRequest>,
) -> Json<AdminResponse> {
    AdminResponse::ok(state.lock().unwrap().set_defense(request.enabled))
}

/// `POST /api/admin/normal`
pub async fn post_normal(
    State(state): State<SharedState>,
    Json(request): Json<SwitchRequest>,
) -> Json<AdminResponse> {
    AdminResponse::ok(state.lock().unwrap().set_normal(request.enabled))
}

#[derive(Deserialize)]
pub struct CoordinatorRequest {
    online: bool,
}

/// `POST /api/admin/coordinator`
pub async fn post_coordinator(
    State(state): State<SharedState>,
    Json(request): Json<CoordinatorRequest>,
) -> Json<AdminResponse> {
    AdminResponse::ok(state.lock().unwrap().set_coordinator(request.online))
}

#[derive(Deserialize)]
pub struct LeaseRequest {
    store_id: u32,
    lease_kw: f64,
}

/// `POST /api/admin/hacked_coordinator`: a compromised coordinator sends a gate a lease.
pub async fn post_hacked_coordinator(
    State(state): State<SharedState>,
    Json(request): Json<LeaseRequest>,
) -> Response {
    let outcome = gate::offer_lease(
        &mut state.lock().unwrap(),
        request.store_id,
        request.lease_kw,
    );
    match outcome {
        Some((true, event_id)) => AdminResponse::ok(event_id).into_response(),
        Some((false, event_id)) => {
            Json(json!({ "ok": false, "reason": "above_hard_cap", "event_id": event_id }))
                .into_response()
        }
        None => unknown_store(),
    }
}

fn unknown_store() -> Response {
    let body = Json(json!({ "ok": false, "reason": "unknown_store" }));
    (StatusCode::NOT_FOUND, body).into_response()
}

#[derive(Deserialize)]
pub struct OutsideTempRequest {
    celsius: f64,
}

/// `POST /api/admin/outside_temp`
pub async fn post_outside_temp(
    State(state): State<SharedState>,
    Json(request): Json<OutsideTempRequest>,
) -> Response {
    if !OUTSIDE_TEMP_RANGE_C.contains(&request.celsius) {
        let body = Json(json!({ "ok": false, "reason": "invalid_value" }));
        return (StatusCode::BAD_REQUEST, body).into_response();
    }
    AdminResponse::ok(state.lock().unwrap().set_outside_temp(request.celsius)).into_response()
}

#[derive(Deserialize)]
pub struct SpoofRequest {
    store_id: u32,
    sensor_temp_c: f64,
}

/// `POST /api/admin/spoof`
pub async fn post_spoof(
    State(state): State<SharedState>,
    Json(request): Json<SpoofRequest>,
) -> Response {
    let event_id = state
        .lock()
        .unwrap()
        .spoof_sensor(request.store_id, request.sensor_temp_c);
    match event_id {
        Some(id) => AdminResponse::ok(id).into_response(),
        None => unknown_store(),
    }
}

/// `POST /api/admin/unlock`
pub async fn post_unlock(State(state): State<SharedState>) -> Json<AdminResponse> {
    AdminResponse::ok(state.lock().unwrap().unlock())
}

/// `POST /api/admin/reset`
pub async fn post_reset(State(state): State<SharedState>) -> Json<AdminResponse> {
    AdminResponse::ok(state.lock().unwrap().reset())
}

/// `GET /honeypot/login`
pub async fn get_honeypot_login() -> Html<&'static str> {
    Html(honeypot::LOGIN_PAGE)
}

#[derive(Deserialize)]
pub struct LoginForm {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

/// `POST /honeypot/login`
pub async fn post_honeypot_login(
    State(state): State<SharedState>,
    Form(form): Form<LoginForm>,
) -> Response {
    let session = format!("{:016x}", rand::random::<u64>());
    let cookie = format!("{SESSION_COOKIE}={session}; Path=/honeypot; HttpOnly; SameSite=Strict");
    honeypot::login(
        &mut state.lock().unwrap(),
        session,
        &form.username,
        &form.password,
    );
    ([(header::SET_COOKIE, cookie)], Html(honeypot::PANEL_PAGE)).into_response()
}

#[derive(Deserialize)]
pub struct ChangeForm {
    #[serde(default)]
    field: String,
    #[serde(default)]
    value: String,
}

/// `POST /honeypot/change`
pub async fn post_honeypot_change(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Form(form): Form<ChangeForm>,
) -> Html<&'static str> {
    honeypot::change(
        &mut state.lock().unwrap(),
        session_from(&headers),
        &form.field,
        &form.value,
    );
    Html(honeypot::DONE_PAGE)
}

fn session_from(headers: &HeaderMap) -> Option<&str> {
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    cookies.split(';').find_map(|pair| {
        let (name, value) = pair.trim().split_once('=')?;
        (name == SESSION_COOKIE).then_some(value)
    })
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{body::Body, http::Method};
    use tower::ServiceExt;

    use super::*;
    use crate::state::AppState;

    fn state() -> SharedState {
        Arc::new(Mutex::new(AppState::new()))
    }

    async fn admin_post(state: &SharedState, path: &str, token: Option<&str>) -> StatusCode {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("content-type", "application/json");
        if let Some(token) = token {
            request = request.header("X-Token", token);
        }
        let body = r#"{"enabled":false,"online":false,"store_id":1,"sensor_temp_c":-18,"lease_kw":500,"celsius":45}"#;
        let request = request.body(Body::from(body)).unwrap();
        router(state.clone())
            .oneshot(request)
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn every_admin_endpoint_requires_the_owner_token() {
        let state = state();
        for path in [
            "defense",
            "normal",
            "coordinator",
            "hacked_coordinator",
            "spoof",
            "outside_temp",
            "unlock",
            "reset",
        ] {
            let path = format!("/api/admin/{path}");
            for token in [None, Some("tok-ion"), Some("tok-ai"), Some("")] {
                let status = admin_post(&state, &path, token).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{path} {token:?}");
            }
        }
        let state = state.lock().unwrap();
        assert!(state.defense_enabled);
        assert!(state.normal.enabled);
        assert!(state.coordinator_online);
        assert_eq!(state.outside_temp_c, 30.0);
        assert!(state.stores[0].spoof_c.is_none());
        assert!(state.events.iter().all(|e| e.kind == EventKind::Blocked));
    }

    #[tokio::test]
    async fn owner_token_is_accepted() {
        let state = state();
        let status = admin_post(&state, "/api/admin/defense", Some("tok-owner")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!state.lock().unwrap().defense_enabled);
    }

    #[tokio::test]
    async fn owner_can_take_the_coordinator_offline_and_offer_leases() {
        let state = state();
        for path in ["/api/admin/coordinator", "/api/admin/hacked_coordinator"] {
            assert_eq!(
                admin_post(&state, path, Some("tok-owner")).await,
                StatusCode::OK
            );
        }
        let state = state.lock().unwrap();
        assert!(!state.coordinator_online);
        assert_eq!(state.stores[0].lease_kw, 0.0);
        assert_eq!(state.events.last().unwrap().kind, EventKind::LeaseRefused);
    }

    #[tokio::test]
    async fn owner_can_change_the_weather_within_reason() {
        let state = state();
        let status = admin_post(&state, "/api/admin/outside_temp", Some("tok-owner")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(state.lock().unwrap().outside_temp_c, 45.0);
        for celsius in [-41.0, 61.0] {
            let response =
                post_outside_temp(State(state.clone()), Json(OutsideTempRequest { celsius })).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        assert_eq!(state.lock().unwrap().outside_temp_c, 45.0);
    }

    #[tokio::test]
    async fn owner_can_switch_normal_operations_off() {
        let state = state();
        let status = admin_post(&state, "/api/admin/normal", Some("tok-owner")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!state.lock().unwrap().normal.enabled);
    }

    async fn config_request(
        state: &SharedState,
        method: Method,
        token: &str,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .method(method)
            .uri("/api/config")
            .header("X-Token", token)
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = router(state.clone()).oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn only_the_owner_reads_and_changes_the_config() {
        let state = state();
        for method in [Method::GET, Method::PUT] {
            for token in ["", "tok-ion", "tok-ai"] {
                let (status, _) =
                    config_request(&state, method.clone(), token, r#"{"kw_limit":900}"#).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {token}");
            }
        }
        assert_eq!(state.lock().unwrap().budget.kw_limit, 100.0);

        let (status, json) = config_request(&state, Method::GET, "tok-owner", "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["kw_limit"], 100.0);
        assert_eq!(json["daily_limit"], 6000.0);
        assert_eq!(json["max_setpoint_c"], -16.0);
        assert_eq!(json["max_defrost_ticks"], 120);
        assert_eq!(json["stores"][1], json!({ "id": 2, "hard_cap_kw": 25.0 }));

        let body = r#"{"kw_limit":120}"#;
        let (status, json) = config_request(&state, Method::PUT, "tok-owner", body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["ok"], true);
        assert_eq!(json["config"]["kw_limit"], 120.0);
        assert_eq!(json["event_ids"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_bad_config_body_is_refused_with_a_reason() {
        let state = state();
        for body in [
            "not json",
            r#"{"kw_limt":120}"#,
            r#"{"kw_limit":"120"}"#,
            r#"{"max_defrost_ticks":-5}"#,
            r#"{"kw_limit":10}"#,
        ] {
            let (status, json) = config_request(&state, Method::PUT, "tok-owner", body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(json["ok"], false);
            assert!(!json["detail"].as_str().unwrap().is_empty(), "{body}");
        }
        assert_eq!(state.lock().unwrap().budget.kw_limit, 100.0);
    }

    #[tokio::test]
    async fn only_the_owner_answers_approvals() {
        let state = state();
        let command: Command = serde_json::from_value(json!({
            "actor": "contractor_ion", "actor_type": "human", "token": "tok-ion",
            "store_ids": [1, 2], "field": "defrost", "value": true
        }))
        .unwrap();
        let response = post_command(State(state.clone()), Json(command)).await.0;
        assert_eq!(response.decision, gate::Decision::NeedsApproval);

        let answer = |path: &'static str, token: &'static str| {
            let state = state.clone();
            async move {
                let request = Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .header("content-type", "application/json")
                    .header("X-Token", token)
                    .body(Body::from(r#"{"approve":true}"#))
                    .unwrap();
                router(state).oneshot(request).await.unwrap().status()
            }
        };
        let path = "/api/approvals/1";
        assert_eq!(answer(path, "tok-ion").await, StatusCode::UNAUTHORIZED);
        assert_eq!(state.lock().unwrap().pending_approvals.len(), 1);
        assert_eq!(answer(path, "tok-owner").await, StatusCode::OK);
        assert_eq!(answer(path, "tok-owner").await, StatusCode::NOT_FOUND);

        let json = serde_json::to_value(get_state(State(state)).await.0).unwrap();
        assert_eq!(json["budget"]["approved_kw"], 22.5);
        assert_eq!(json["budget"]["kw_at_risk"], 22.5);
        assert_eq!(json["pending_approvals"], json!([]));
    }

    #[tokio::test]
    async fn state_reports_the_legitimate_work_counters() {
        let state = state();
        state.lock().unwrap().normal.legit_deferred = 2;
        let json = serde_json::to_value(get_state(State(state)).await.0).unwrap();
        assert_eq!(json["legit_allowed"], 0);
        assert_eq!(json["legit_deferred"], 2);
        assert_eq!(json["legit_completed"], 0);
        assert_eq!(json["legit_avg_delay_s"], 0.0);
        assert!(json.get("legit_blocked").is_none());
    }

    async fn send_form(state: &SharedState, path: &str, body: &str, cookie: &str) -> Response {
        let request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("cookie", cookie)
            .body(Body::from(body.to_string()))
            .unwrap();
        router(state.clone()).oneshot(request).await.unwrap()
    }

    #[tokio::test]
    async fn fake_controller_ties_the_change_to_the_login_by_cookie() {
        let state = state();
        let page = Request::builder()
            .uri("/honeypot/login")
            .body(Body::empty())
            .unwrap();
        let response = router(state.clone()).oneshot(page).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = "username=contractor_ion&password=tok-ion";
        let response = send_form(&state, "/honeypot/login", body, "").await;
        let cookie = response.headers()["set-cookie"].to_str().unwrap();
        let cookie = cookie.split(';').next().unwrap().to_string();

        let body = "field=setpoint&value=5";
        let cookie = format!("theme=old; {cookie}");
        let response = send_form(&state, "/honeypot/change", body, &cookie).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(state
            .lock()
            .unwrap()
            .revoked_actors
            .contains("contractor_ion"));
    }

    #[tokio::test]
    async fn browser_preflight_may_send_the_token_header() {
        let request = Request::builder()
            .method(Method::OPTIONS)
            .uri("/api/admin/reset")
            .header("origin", "http://dashboard.test")
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "x-token,content-type")
            .body(Body::empty())
            .unwrap();
        let response = with_cors(router(state())).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response
            .headers()
            .contains_key("access-control-allow-headers"));
    }
}
