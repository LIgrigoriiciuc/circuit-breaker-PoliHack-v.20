mod api;
mod coordinator;
mod gate;
mod sim;
mod state;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    routing::{get, post},
    Router,
};
use tower_http::{cors::CorsLayer, services::ServeDir};

use state::{AppState, SharedState};

const ADDR: &str = "0.0.0.0:3000";
const TICK: Duration = Duration::from_millis(500);
/// The frontend's folder, resolved at build time so `cargo run` works from any directory.
const WEB_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../web");

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let state: SharedState = Arc::new(Mutex::new(AppState::new()));

    tokio::spawn(sim_loop(state.clone()));

    let app = Router::new()
        .route("/api/state", get(api::get_state))
        .route("/api/command", post(api::post_command))
        .route("/api/events", get(api::get_events))
        .route("/api/admin/defense", post(api::post_defense))
        .route("/api/admin/reset", post(api::post_reset))
        .fallback_service(ServeDir::new(WEB_DIR))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(ADDR).await?;
    println!("Circuit Breaker server listening on http://{ADDR}");
    axum::serve(listener, app).await
}

/// Advances the simulated fleet forever, one tick every 500 ms.
async fn sim_loop(state: SharedState) {
    let mut interval = tokio::time::interval(TICK);
    loop {
        interval.tick().await;
        sim::tick(&mut state.lock().unwrap(), &mut rand::rng());
    }
}
