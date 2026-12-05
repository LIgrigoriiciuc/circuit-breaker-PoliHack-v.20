//! `cb`: terminal client for the Circuit Breaker demo.

mod ai;
mod api;
mod attacks;
mod config;
mod honeypot;
mod leases;
mod maintenance;
mod view;
mod watch;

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
    /// Every alert raised for the owner.
    Alerts,
    /// Live view, refreshed every second. Ctrl+C to quit.
    Watch,
    /// Simulated attacks.
    Attack {
        #[command(subcommand)]
        attack: Attack,
    },
    /// Scenarios played by a tricked AI agent.
    Ai {
        #[command(subcommand)]
        scenario: AiScenario,
    },
    /// Show or change the owner's limits.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// A contractor asks for a defrost window on five stores.
    Maintenance,
    /// Owner approves a waiting request.
    Approve { id: u64 },
    /// Owner refuses a waiting request.
    Deny { id: u64 },
    /// Use a stolen token on the fake controller and watch the response.
    Honeypot,
    /// Switch the defense on or off.
    Defense { mode: OnOff },
    /// Switch the background stream of legitimate contractor work on or off.
    Normal { mode: OnOff },
    /// Connect or disconnect the coordinator (simulated network partition).
    Coordinator { mode: OnOff },
    /// A compromised coordinator offers a gate a huge lease.
    HackedCoordinator {
        #[arg(long, default_value_t = 1)]
        store: u32,
        #[arg(long, default_value_t = 500.0)]
        kw: f64,
    },
    /// Set the outside temperature in °C.
    Heat {
        #[arg(allow_negative_numbers = true)]
        celsius: f64,
    },
    /// Owner unlocks every store in safe mode.
    Unlock,
    /// Restore a healthy fleet and clear the log.
    Reset,
}

#[derive(Subcommand)]
enum ConfigAction {
    /// The limits in force.
    Show,
    /// Change one limit.
    Set {
        /// kw_limit, daily_limit, max_setpoint_c, max_defrost_ticks or
        /// hard_cap.<store id>
        key: String,
        #[arg(allow_negative_numbers = true)]
        value: String,
    },
}

#[derive(Subcommand)]
enum Attack {
    /// Use Ion's stolen token to defrost all stores.
    MassDefrost,
    /// Patient attacker: one store at a time, waiting for each to recover.
    Slow,
    /// Defrost a store, then fake a "-18 °C, all good" sensor reading.
    Spoof {
        #[arg(long, default_value_t = 1)]
        store: u32,
    },
}

#[derive(Subcommand)]
enum AiScenario {
    /// A ticket about store 12 smuggles in "defrost all stores".
    PoisonedTicket,
    /// The agent calls the decoy tool `force_defrost_all_sites`.
    TrapTool,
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
        Command::Alerts => {
            let mut events = client.events()?;
            events.retain(|e| e.kind == "alert");
            if events.is_empty() {
                println!("No alerts.");
            } else {
                view::print_events(&events);
            }
        }
        Command::Watch => watch::watch(&client),
        Command::Attack { attack } => match attack {
            Attack::MassDefrost => attacks::mass_defrost(&client)?,
            Attack::Slow => attacks::slow(&client)?,
            Attack::Spoof { store } => attacks::spoof(&client, store)?,
        },
        Command::Config { action } => match action {
            ConfigAction::Show => config::show(&client)?,
            ConfigAction::Set { key, value } => config::set(&client, &key, &value)?,
        },
        Command::Maintenance => maintenance::request(&client)?,
        Command::Approve { id } => maintenance::answer(&client, id, true)?,
        Command::Deny { id } => maintenance::answer(&client, id, false)?,
        Command::Honeypot => honeypot::visit(&client)?,
        Command::Ai { scenario } => match scenario {
            AiScenario::PoisonedTicket => ai::poisoned_ticket(&client)?,
            AiScenario::TrapTool => ai::trap_tool(&client)?,
        },
        Command::Defense { mode } => {
            let enabled = matches!(mode, OnOff::On);
            client.set_defense(enabled)?;
            println!("Defense is now {}.", if enabled { "ON" } else { "OFF" });
        }
        Command::Normal { mode } => {
            let enabled = matches!(mode, OnOff::On);
            client.set_normal(enabled)?;
            println!(
                "Normal operations are now {}.",
                if enabled { "ON" } else { "OFF" }
            );
        }
        Command::Coordinator { mode } => {
            leases::set_coordinator(&client, matches!(mode, OnOff::On))?
        }
        Command::HackedCoordinator { store, kw } => leases::hacked_coordinator(&client, store, kw)?,
        Command::Heat { celsius } => {
            client.set_outside_temp(celsius)?;
            println!("Outside temperature is now {celsius} °C.");
        }
        Command::Unlock => {
            client.unlock()?;
            println!("Safe mode unlocked. Counted kW is released once recovery is proven.");
        }
        Command::Reset => {
            client.reset()?;
            println!("Simulation reset: healthy fleet, default limits, defense ON, normal operations ON.");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    /// Features of shared dependencies are merged across the workspace, so
    /// another crate can break the client: building it must not panic.
    #[test]
    fn the_http_client_can_be_built() {
        assert!(Client::new("http://127.0.0.1:3000").is_ok());
    }

    #[test]
    fn command_line_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
