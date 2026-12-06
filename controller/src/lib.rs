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
    // 20 simulated fridges, shared by the two jobs below.
    let fleet = Arc::new(Mutex::new(Fleet::new()));
    // Job 1: the physics, running in the background.
    let physics = tokio::spawn(run_physics(fleet.clone()));
    // Job 2: answer whoever reads or writes over Modbus. It never asks who
    // they are, like many old controllers. That is why a gate is needed.
    let result = service::serve(listener, fleet).await;
    physics.abort();
    result
}

/// Moves every fridge forward once every 500 ms (one "tick"), forever.
async fn run_physics(fleet: Arc<Mutex<Fleet>>) {
    let mut interval = tokio::time::interval(Duration::from_millis(TICK_MS));
    loop {
        interval.tick().await;
        fleet.lock().unwrap().tick(&mut rand::rng());
    }
}
