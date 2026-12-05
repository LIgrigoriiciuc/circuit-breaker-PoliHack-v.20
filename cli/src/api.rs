//! Calls to the server. Shapes follow the API contract in CLAUDE.md.

use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};

pub type Result<T> = std::result::Result<T, String>;

/// Admin endpoints are demo controls and need the owner token.
const OWNER_TOKEN: &str = "tok-owner";

#[derive(Deserialize)]
pub struct State {
    pub outside_temp_c: f64,
    pub defense_enabled: bool,
    pub coordinator_online: bool,
    pub budget: Budget,
    pub stores: Vec<Store>,
    pub pending_approvals: Vec<Approval>,
    pub legit_allowed: u64,
    pub legit_deferred: u64,
    pub legit_completed: u64,
    pub legit_avg_delay_s: f64,
}

#[derive(Deserialize)]
pub struct Budget {
    pub kw_at_risk: f64,
    pub approved_kw: f64,
    pub kw_limit: f64,
    pub daily_used: f64,
    pub daily_limit: f64,
}

#[derive(Deserialize)]
pub struct Approval {
    pub id: u64,
    pub actor: String,
    pub store_ids: Vec<u32>,
    pub field: String,
    pub value: Value,
    pub reason: String,
}

#[derive(Deserialize)]
pub struct Config {
    pub kw_limit: f64,
    pub daily_limit: f64,
    pub max_setpoint_c: f64,
    pub max_defrost_ticks: u64,
    pub stores: Vec<StoreCap>,
}

#[derive(Deserialize)]
pub struct StoreCap {
    pub id: u32,
    pub hard_cap_kw: f64,
}

#[derive(Deserialize)]
pub struct Store {
    pub id: u32,
    pub name: String,
    pub kw: f64,
    pub temp_c: f64,
    pub setpoint_c: f64,
    pub compressor_kw: f64,
    pub defrost: bool,
    pub status: String,
    pub lease_kw: f64,
    pub hard_cap_kw: f64,
    /// Sent only when a controller can't be reached (networked mode).
    #[serde(default = "yes")]
    pub available: bool,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
pub struct Event {
    pub id: u64,
    pub ts: String,
    pub kind: String,
    pub actor: String,
    pub store_id: Option<u32>,
    pub reason: String,
    pub detail: String,
}

#[derive(Deserialize)]
pub struct LeaseResponse {
    pub ok: bool,
    pub event_id: u64,
}

#[derive(Deserialize)]
pub struct CommandResponse {
    pub decision: String,
    pub reason: String,
}

pub struct Client {
    base: String,
    http: reqwest::blocking::Client,
}

impl Client {
    pub fn new(server: &str) -> Result<Self> {
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Client {
            base: server.trim_end_matches('/').to_string(),
            http,
        })
    }

    pub fn state(&self) -> Result<State> {
        self.send(self.http.get(self.url("/api/state")))
    }

    pub fn events(&self) -> Result<Vec<Event>> {
        self.send(self.http.get(self.url("/api/events")))
    }

    pub fn defrost_as_stolen_ion(&self, store_id: u32) -> Result<CommandResponse> {
        self.defrost_as("contractor_ion", "tok-ion", store_id)
    }

    pub fn defrost_as(&self, actor: &str, token: &str, store_id: u32) -> Result<CommandResponse> {
        self.post(
            "/api/command",
            &json!({
                "actor": actor,
                "actor_type": "human",
                "token": token,
                "store_id": store_id,
                "field": "defrost",
                "value": true,
            }),
        )
    }

    /// One request covering several stores, with the reason the owner will see.
    pub fn defrost_job(
        &self,
        actor: &str,
        token: &str,
        store_ids: &[u32],
        reason: &str,
    ) -> Result<CommandResponse> {
        self.post(
            "/api/command",
            &json!({
                "actor": actor,
                "actor_type": "human",
                "token": token,
                "store_ids": store_ids,
                "reason": reason,
                "field": "defrost",
                "value": true,
            }),
        )
    }

    pub fn config(&self) -> Result<Config> {
        let request = self.http.get(self.url("/api/config"));
        self.send(request.header("X-Token", OWNER_TOKEN))
    }

    /// Changes limits. A refusal comes back as the server's reason and detail.
    pub fn put_config(&self, update: &Value) -> Result<()> {
        let response = self
            .http
            .put(self.url("/api/config"))
            .header("X-Token", OWNER_TOKEN)
            .json(update)
            .send()
            .map_err(|e| e.to_string())?;
        if response.status().is_success() {
            return Ok(());
        }
        let status = response.status();
        let body: Value = response.json().map_err(|_| status.to_string())?;
        let text = |key: &str| body[key].as_str().unwrap_or("?").to_string();
        Err(format!("refused ({}): {}", text("reason"), text("detail")))
    }

    /// The owner's answer to a waiting request. `None` if nothing waits under `id`.
    pub fn answer_approval(&self, id: u64, approve: bool) -> Result<Option<CommandResponse>> {
        let request = self
            .http
            .post(self.url(&format!("/api/approvals/{id}")))
            .header("X-Token", OWNER_TOKEN)
            .json(&json!({ "approve": approve }));
        let response = request.send().map_err(|e| e.to_string())?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        response
            .error_for_status()
            .and_then(|r| r.json())
            .map(Some)
            .map_err(|e| e.to_string())
    }

    /// One tool call by the AI agent, made on the strength of `ticket`.
    pub fn ai_call(&self, store_id: u32, field: &str, ticket: &Value) -> Result<CommandResponse> {
        self.post(
            "/api/command",
            &json!({
                "actor": "ai_agent",
                "actor_type": "ai",
                "token": "tok-ai",
                "store_id": store_id,
                "field": field,
                "value": true,
                "ticket": ticket,
            }),
        )
    }

    /// Logs on to the fake controller and returns the session cookie it hands out.
    pub fn honeypot_login(&self, username: &str, password: &str) -> Result<String> {
        let body = format!("username={username}&password={password}");
        let response = self.form("/honeypot/login", body, None)?;
        response
            .headers()
            .get("set-cookie")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(str::to_string)
            .ok_or_else(|| "the fake controller sent no session cookie".to_string())
    }

    pub fn honeypot_change(&self, cookie: &str, field: &str, value: &str) -> Result<()> {
        let body = format!("field={field}&value={value}");
        self.form("/honeypot/change", body, Some(cookie))?;
        Ok(())
    }

    /// Posts an HTML form. The values here are fixed words that need no encoding.
    fn form(
        &self,
        path: &str,
        body: String,
        cookie: Option<&str>,
    ) -> Result<reqwest::blocking::Response> {
        let mut request = self
            .http
            .post(self.url(path))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body);
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        request
            .send()
            .and_then(|r| r.error_for_status())
            .map_err(|e| e.to_string())
    }

    pub fn set_defense(&self, enabled: bool) -> Result<()> {
        self.admin("defense", &json!({ "enabled": enabled }))
    }

    pub fn set_normal(&self, enabled: bool) -> Result<()> {
        self.admin("normal", &json!({ "enabled": enabled }))
    }

    pub fn set_coordinator(&self, online: bool) -> Result<()> {
        self.admin("coordinator", &json!({ "online": online }))
    }

    pub fn offer_lease(&self, store_id: u32, lease_kw: f64) -> Result<LeaseResponse> {
        let body = json!({ "store_id": store_id, "lease_kw": lease_kw });
        self.send(self.admin_request("hacked_coordinator", &body))
    }

    pub fn set_outside_temp(&self, celsius: f64) -> Result<()> {
        self.admin("outside_temp", &json!({ "celsius": celsius }))
    }

    pub fn spoof(&self, store_id: u32, sensor_temp_c: f64) -> Result<()> {
        let body = json!({ "store_id": store_id, "sensor_temp_c": sensor_temp_c });
        self.admin("spoof", &body)
    }

    pub fn unlock(&self) -> Result<()> {
        self.admin("unlock", &json!({}))
    }

    pub fn reset(&self) -> Result<()> {
        self.admin("reset", &json!({}))
    }

    fn admin(&self, action: &str, body: &Value) -> Result<()> {
        self.send::<Value>(self.admin_request(action, body))?;
        Ok(())
    }

    fn admin_request(&self, action: &str, body: &Value) -> reqwest::blocking::RequestBuilder {
        self.http
            .post(self.url(&format!("/api/admin/{action}")))
            .header("X-Token", OWNER_TOKEN)
            .json(body)
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn post<T: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<T> {
        self.send(self.http.post(self.url(path)).json(body))
    }

    fn send<T: DeserializeOwned>(&self, request: reqwest::blocking::RequestBuilder) -> Result<T> {
        let response = request.send().map_err(|e| {
            if e.is_connect() {
                format!(
                    "cannot reach the server at {}. Is `cargo run -p server` running?",
                    self.base
                )
            } else {
                e.to_string()
            }
        })?;
        response
            .error_for_status()
            .and_then(|r| r.json())
            .map_err(|e| e.to_string())
    }
}
