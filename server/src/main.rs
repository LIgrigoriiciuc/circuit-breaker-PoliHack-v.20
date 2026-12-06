mod alerts;
mod api;
mod approvals;
mod config;
mod coordinator;
mod field;
mod gate;
mod honeypot;
mod normal;
mod state;
mod telegram;
/// Fridges inside the test process, so tests can fast-forward time.
#[cfg(test)]
mod test_fleet;

use std::sync::{Arc, Mutex};

use clap::Parser;
use tower_http::services::ServeDir;

use state::{AppState, SharedState};

const ADDR: &str = "0.0.0.0:3000";
/// The frontend's folder, resolved at build time so `cargo run` works from any directory.
const WEB_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../web");

#[derive(Parser)]
#[command(name = "server", about = "Circuit Breaker server")]
struct Args {
    /// Modbus TCP address of the controllers, as host:port.
    #[arg(long, default_value = "127.0.0.1:5502")]
    controllers: String,
}

/// Start of the gate. It prepares its memory, then does two things at once:
/// talks to the controllers (`field::run`) and serves the web API and dashboard.
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args = Args::parse();
    // The gate's own memory: a copy of the stores' readings, plus what only the
    // gate knows (budget, permissions, event log). Shared by both jobs below.
    let state: SharedState = Arc::new(Mutex::new(AppState::new()));

    // Optional: also send alerts to Telegram.
    if let Some(config) = telegram::config(|name| std::env::var(name).ok()) {
        state
            .lock()
            .unwrap()
            .alerts
            .connect(telegram::start(config));
        println!("Alerts are also sent to Telegram");
    }

    // Job 1, in the background. The fridges are behind the controllers: read
    // them, judge, write to them. `writes` is the queue of allowed changes.
    let writes = state.lock().unwrap().connect_field();
    println!("Controllers at {}", args.controllers);
    tokio::spawn(field::run(state.clone(), args.controllers, writes));

    // Job 2: the web server. API routes first; anything else is a file from web/.
    let routes = api::router(state).fallback_service(ServeDir::new(WEB_DIR));
    let app = api::with_cors(routes);

    let listener = tokio::net::TcpListener::bind(ADDR).await?;
    println!("Circuit Breaker server listening on http://{ADDR}");
    //listen to this port and serve the app
    axum::serve(listener, app).await
}
