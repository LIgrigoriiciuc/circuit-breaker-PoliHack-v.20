//! `controller`: the stores' refrigeration controllers as a Modbus TCP server,
//! one unit ID per store. Like many old controllers, it asks nobody who they
//! are: whoever can reach the port can run the equipment.

use clap::Parser;
use tokio::net::TcpListener;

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

/// Start of the controller program: the "fridges" side of the demo.
/// It is a separate program from the gate (the server).
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args = Args::parse();
    // Open the Modbus TCP port, then run the 20 fridges behind it.
    let listener = TcpListener::bind(&args.listen).await?;
    println!("Controllers for 20 stores on Modbus TCP {}", args.listen);
    controller::run(listener).await
}
