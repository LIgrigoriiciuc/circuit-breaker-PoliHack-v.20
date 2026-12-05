//! The simulated controllers, as a library so that the server's tests can run
//! them in-process.

mod fleet;
mod service;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use plant::TICK_MS;
use tokio::net::TcpListener;

use fleet::Fleet;

/// Runs the physics and answers Modbus TCP on `listener` until it fails.
pub async fn run(listener: TcpListener) -> std::io::Result<()> {
    let fleet = Arc::new(Mutex::new(Fleet::new()));
    let physics = tokio::spawn(run_physics(fleet.clone()));
    let result = service::serve(listener, fleet).await;
    physics.abort();
    result
}

async fn run_physics(fleet: Arc<Mutex<Fleet>>) {
    let mut interval = tokio::time::interval(Duration::from_millis(TICK_MS));
    loop {
        interval.tick().await;
        fleet.lock().unwrap().tick(&mut rand::rng());
    }
}
