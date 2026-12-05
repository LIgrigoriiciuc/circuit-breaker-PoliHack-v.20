//! The coordinator going away, or turning against the fleet.

use anstream::println;

use crate::api::{Client, Result, Store};
use crate::view;

pub fn set_coordinator(client: &Client, online: bool) -> Result<()> {
    client.set_coordinator(online)?;
    if online {
        println!("Coordinator is back ONLINE: leases renewed.");
    }
    let state = client.state()?;
    view::print_budget(&state);
    Ok(())
}

/// The gate itself must turn down a lease above the owner's hard cap.
pub fn hacked_coordinator(client: &Client, store_id: u32, lease_kw: f64) -> Result<()> {
    let before = find_store(client, store_id)?;
    println!(
        "Compromised coordinator offers {} a lease of {lease_kw} kW (owner's hard cap: {} kW).",
        before.name, before.hard_cap_kw
    );
    let response = client.offer_lease(store_id, lease_kw)?;
    let events: Vec<_> = client
        .events()?
        .into_iter()
        .filter(|e| e.id == response.event_id)
        .collect();
    view::print_events(&events);
    let after = find_store(client, store_id)?;
    let verdict = if response.ok {
        "The gate accepted it: it is within the hard cap."
    } else {
        "The gate refused it."
    };
    println!(
        "\n{verdict} {} holds a lease of {} kW.",
        after.name, after.lease_kw
    );
    Ok(())
}

fn find_store(client: &Client, store_id: u32) -> Result<Store> {
    client
        .state()?
        .stores
        .into_iter()
        .find(|s| s.id == store_id)
        .ok_or_else(|| format!("there is no store {store_id}"))
}
