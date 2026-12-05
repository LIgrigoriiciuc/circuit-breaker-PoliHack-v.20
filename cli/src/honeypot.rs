//! An attacker with a stolen token finds the fake controller.

use anstream::println;

use crate::api::{Client, Result};
use crate::view;

/// One of Ion's stores, and one of Ana's small ones.
const ION_STORE: u32 = 1;
const ANA_STORE: u32 = 13;

pub fn visit(client: &Client) -> Result<()> {
    let last_id = client.events()?.last().map_or(0, |e| e.id);

    println!("1. Attacker finds an old controller page and logs on with stolen tok-ion.");
    let session = client.honeypot_login("contractor_ion", "tok-ion")?;
    println!("   The page lets them in. So far: an alert, nothing blocked.\n");

    println!("2. They try to change the setpoint to +5 °C.");
    client.honeypot_change(&session, "setpoint", "5")?;
    println!("   The page says \"command queued\".\n");

    println!("3. The same stolen token against a real store:");
    let response = client.defrost_as_stolen_ion(ION_STORE)?;
    view::print_decision(&format!("Store {ION_STORE}"), &response);
    println!("\n4. Ana, who has nothing to do with it, tries a routine job:");
    let response = client.defrost_as("contractor_ana", "tok-ana", ANA_STORE)?;
    view::print_decision(&format!("Store {ANA_STORE}"), &response);
    println!();

    // The routine background work is left out: only what this visit caused.
    let events: Vec<_> = client
        .events()?
        .into_iter()
        .filter(|e| e.id > last_id)
        .collect();
    view::print_events(&events);
    println!();

    let state = client.state()?;
    if !state.defense_enabled {
        println!("Defense is OFF: the honeypot only records.");
    }
    view::print_budget(&state);
    Ok(())
}
