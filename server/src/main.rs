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

    // The fridges are behind the controllers: read them, judge, write to them.
    let writes = state.lock().unwrap().connect_field();
    println!("Controllers at {}", args.controllers);
    tokio::spawn(field::run(state.clone(), args.controllers, writes));

    let routes = api::router(state).fallback_service(ServeDir::new(WEB_DIR));
    let app = api::with_cors(routes);

    let listener = tokio::net::TcpListener::bind(ADDR).await?;
    println!("Circuit Breaker server listening on http://{ADDR}");
    axum::serve(listener, app).await
}
