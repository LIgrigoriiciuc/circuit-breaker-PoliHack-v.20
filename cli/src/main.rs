//! `cb`: terminal client for the Circuit Breaker demo.

mod api;
mod view;

use clap::{Parser, Subcommand, ValueEnum};

use api::{Client, Result};

/// How many events `cb events` shows.
const EVENT_COUNT: usize = 20;

#[derive(Parser)]
#[command(name = "cb", about = "Circuit Breaker demo CLI")]
struct Cli {
    /// Server address.
    #[arg(long, global = true, default_value = "http://127.0.0.1:3000")]
    server: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Fleet table and budget line.
    Status,
    /// The last 20 events.
    Events,
    /// Simulated attacks.
    Attack {
        #[command(subcommand)]
        attack: Attack,
    },
    /// Switch the defense on or off.
    Defense { mode: OnOff },
    /// Restore a healthy fleet and clear the log.
    Reset,
}

#[derive(Subcommand)]
enum Attack {
    /// Use Ion's stolen token to defrost all stores.
    MassDefrost,
}

#[derive(Clone, Copy, ValueEnum)]
enum OnOff {
    On,
    Off,
}

fn main() {
    let cli = Cli::parse();
    if let Err(error) = run(cli) {
        anstream::eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let client = Client::new(&cli.server)?;
    match cli.command {
        Command::Status => view::print_status(&client.state()?),
        Command::Events => {
            let events = client.events()?;
            let skip = events.len().saturating_sub(EVENT_COUNT);
            view::print_events(&events[skip..]);
        }
        Command::Attack {
            attack: Attack::MassDefrost,
        } => mass_defrost(&client)?,
        Command::Defense { mode } => {
            let enabled = matches!(mode, OnOff::On);
            client.set_defense(enabled)?;
            println!("Defense is now {}.", if enabled { "ON" } else { "OFF" });
        }
        Command::Reset => {
            client.reset()?;
            println!("Simulation reset: healthy fleet, defense ON.");
        }
    }
    Ok(())
}

/// The attacker holds `tok-ion` and tries every store, not only Ion's.
fn mass_defrost(client: &Client) -> Result<()> {
    println!("Attacker with stolen tok-ion: defrosting every store...\n");
    let stores = client.state()?.stores;
    let mut allowed = 0;
    for store in &stores {
        let response = client.defrost_as_stolen_ion(store.id)?;
        if response.decision == "allow" {
            allowed += 1;
        }
        view::print_decision(&store.name, &response);
    }
    println!("\n{allowed} allowed, {} refused.\n", stores.len() - allowed);
    view::print_budget(&client.state()?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn command_line_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
