//! `controller`: the stores' refrigeration controllers as a Modbus TCP server,
//! one unit ID per store. Like many old controllers, it asks nobody who they
//! are: whoever can reach the port can run the equipment.

mod fleet;
mod service;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use plant::TICK_MS;
use tokio::net::TcpListener;

use fleet::Fleet;

#[derive(Parser)]
#[command(
    name = "controller",
    about = "Simulated Modbus TCP refrigeration controllers"
)]
struct Args {
    /// Address to listen on.
    #[arg(long, default_value = "127.0.0.1:5502")]
    listen: String,
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args = Args::parse();
    let fleet = Arc::new(Mutex::new(Fleet::new()));
    let listener = TcpListener::bind(&args.listen).await?;
    println!("Controllers for 20 stores on Modbus TCP {}", args.listen);
    tokio::spawn(run_physics(fleet.clone()));
    service::serve(listener, fleet).await
}

async fn run_physics(fleet: Arc<Mutex<Fleet>>) {
    let mut interval = tokio::time::interval(Duration::from_millis(TICK_MS));
    loop {
        interval.tick().await;
        fleet.lock().unwrap().tick(&mut rand::rng());
    }
}
