mod api;
mod approvals;
mod config;
mod coordinator;
mod gate;
mod honeypot;
mod normal;
mod sim;
mod state;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tower_http::services::ServeDir;

use state::{AppState, SharedState};

const ADDR: &str = "0.0.0.0:3000";
const TICK: Duration = Duration::from_millis(500);
/// The frontend's folder, resolved at build time so `cargo run` works from any directory.
const WEB_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../web");

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let state: SharedState = Arc::new(Mutex::new(AppState::new()));

    tokio::spawn(sim_loop(state.clone()));

    let routes = api::router(state).fallback_service(ServeDir::new(WEB_DIR));
    let app = api::with_cors(routes);

    let listener = tokio::net::TcpListener::bind(ADDR).await?;
    println!("Circuit Breaker server listening on http://{ADDR}");
    axum::serve(listener, app).await
}

/// Advances the simulated fleet forever, one tick every 500 ms.
async fn sim_loop(state: SharedState) {
    let mut interval = tokio::time::interval(TICK);
    loop {
        interval.tick().await;
        let mut state = state.lock().unwrap();
        let mut rng = rand::rng();
        sim::tick(&mut state, &mut rng);
        coordinator::observe(&mut state);
        normal::tick(&mut state, &mut rng);
    }
}
