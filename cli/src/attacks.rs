//! Scripted attacks for the demo.

use std::thread::sleep;
use std::time::{Duration, Instant};

use crate::api::{Client, Result, Store};
use crate::view;

const POLL: Duration = Duration::from_millis(500);
/// The attacker waits until the store is really warm before faking the reading.
const WARM_ENOUGH_C: f64 = -13.0;
const WARM_TIMEOUT: Duration = Duration::from_secs(30);
const FAKE_READING_C: f64 = -18.0;
/// Longest the patient attacker waits on one store.
const STORE_TIMEOUT: Duration = Duration::from_secs(240);
/// Pause before asking again when the at-once budget is taken by others.
const BUSY_WAIT: Duration = Duration::from_secs(5);

/// The attacker holds `tok-ion` and tries every store, not only Ion's.
pub fn mass_defrost(client: &Client) -> Result<()> {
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

/// One store at a time, each left to recover before the next, so the at-once
/// budget never fills. Only the daily budget can stop this.
pub fn slow(client: &Client) -> Result<()> {
    println!("Patient attacker with stolen tok-ion: one store at a time.");
    println!("Each store takes over a minute to recover. Ctrl+C to stop.\n");
    let started = Instant::now();
    let mut taken = 0;
    for store in client.state()?.stores {
        let asked = Instant::now();
        let response = loop {
            let response = client.defrost_as_stolen_ion(store.id)?;
            if response.reason != "budget_full" || asked.elapsed() > STORE_TIMEOUT {
                break response;
            }
            sleep(BUSY_WAIT);
        };
        view::print_decision(&store.name, &response);
        if response.reason == "daily_budget_full" {
            break;
        }
        if response.decision != "allow" {
            continue;
        }
        taken += 1;
        wait_for_recovery(client, store.id)?;
        let budget = client.state()?.budget;
        println!(
            "          recovered; today {:.0} / {:.0} warm degree-ticks",
            budget.daily_used, budget.daily_limit
        );
    }
    println!(
        "\nThe patient attacker warmed {taken} stores in {} s.\n",
        started.elapsed().as_secs()
    );
    view::print_budget(&client.state()?);
    Ok(())
}

/// Waits until the store's capacity is released (or it ends up in safe mode).
fn wait_for_recovery(client: &Client, store_id: u32) -> Result<()> {
    let started = Instant::now();
    loop {
        sleep(POLL);
        let store = find_store(client, store_id)?;
        if !store.defrost && (store.status == "ok" || store.status == "safe_mode") {
            return Ok(());
        }
        if started.elapsed() > STORE_TIMEOUT {
            return Err(format!("{} has not recovered, giving up", store.name));
        }
    }
}

/// Defrost a store, then claim it is still cold so its budget would be freed.
pub fn spoof(client: &Client, store_id: u32) -> Result<()> {
    let name = find_store(client, store_id)?.name;

    println!("1. Attacker with stolen tok-ion defrosts {name}.");
    let response = client.defrost_as_stolen_ion(store_id)?;
    view::print_decision(&name, &response);
    if response.decision != "allow" {
        return Err("the defrost was refused, so there is nothing to hide (try `cb reset`)".into());
    }

    println!("2. Waiting for it to warm up...");
    let started = Instant::now();
    loop {
        let temp = find_store(client, store_id)?.temp_c;
        if temp >= WARM_ENOUGH_C {
            println!("   real temperature is now {temp:.1} °C");
            break;
        }
        if started.elapsed() > WARM_TIMEOUT {
            return Err(format!("{name} only reached {temp:.1} °C, giving up"));
        }
        sleep(POLL);
    }

    println!("3. Faking the sensor: \"{FAKE_READING_C} °C, all good\".\n");
    client.spoof(store_id, FAKE_READING_C)?;
    sleep(POLL * 4);

    let events: Vec<_> = client
        .events()?
        .into_iter()
        .filter(|e| e.store_id == Some(store_id))
        .collect();
    view::print_events(&events);
    println!();

    let state = client.state()?;
    let status = state.stores.iter().find(|s| s.id == store_id);
    if status.is_some_and(|s| s.status == "safe_mode") {
        println!("Caught: physically inconsistent reading. {name} is in safe mode and its budget is held.");
    } else if !state.defense_enabled {
        println!("Defense is OFF: the fake reading is not questioned. Watch `cb status`.");
    } else {
        println!("No alarm was raised. Check `cb status`.");
    }
    view::print_budget(&state);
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
