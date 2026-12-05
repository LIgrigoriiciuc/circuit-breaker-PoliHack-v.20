mod alerts;
mod api;
mod approvals;
mod config;
mod coordinator;
mod field;
mod gate;
mod honeypot;
mod normal;
mod sim;
mod state;
mod telegram;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::{Parser, ValueEnum};
use tower_http::services::ServeDir;

use state::{AppState, SharedState};

const ADDR: &str = "0.0.0.0:3000";
const TICK: Duration = Duration::from_millis(500);
/// The frontend's folder, resolved at build time so `cargo run` works from any directory.
const WEB_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../web");

#[derive(Parser)]
#[command(name = "server", about = "Circuit Breaker server")]
struct Args {
    #[arg(long, value_enum, default_value_t = Mode::Single)]
    mode: Mode,
    /// Modbus TCP address of the controllers, as host:port (networked mode).
    #[arg(long, required_if_eq("mode", "networked"))]
    controllers: Option<String>,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Mode {
    /// Everything simulated inside this process.
    Single,
    /// The stores are controllers reached over Modbus TCP.
    Networked,
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args = Args::parse();
    let state: SharedState = Arc::new(Mutex::new(AppState::new()));

    if let Some(config) = telegram::config(|name| std::env::var(name).ok()) {
        state
            .lock()
            .unwrap()
            .alerts
            .connect(telegram::start(config));
        println!("Alerts are also sent to Telegram");
    }

    match (args.mode, args.controllers) {
        (Mode::Networked, Some(address)) => {
            let writes = state.lock().unwrap().connect_field();
            println!("Networked mode: controllers at {address}");
            tokio::spawn(field::run(state.clone(), address, writes));
        }
        _ => {
            tokio::spawn(sim_loop(state.clone()));
        }
    }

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
