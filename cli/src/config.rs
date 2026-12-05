//! The owner's limits: looking at them and changing one.

use anstream::println;
use serde_json::{json, Value};

use crate::api::{Client, Result};

const KEYS: &str =
    "kw_limit, daily_limit, max_setpoint_c, max_defrost_ticks or hard_cap.<store id>";

pub fn show(client: &Client) -> Result<()> {
    let config = client.config()?;
    println!("kw_limit           {} kW", config.kw_limit);
    println!(
        "daily_limit        {} warm degree-ticks",
        config.daily_limit
    );
    println!("max_setpoint_c     {} °C", config.max_setpoint_c);
    println!("max_defrost_ticks  {}", config.max_defrost_ticks);

    let caps: Vec<_> = config
        .stores
        .iter()
        .filter(|s| s.hard_cap_kw > 0.0)
        .collect();
    let total: f64 = caps.iter().map(|s| s.hard_cap_kw).sum();
    println!(
        "\nHard caps, {total} of {} kW (every other store has 0):",
        config.kw_limit
    );
    for store in caps {
        println!("  hard_cap.{:<8} {} kW", store.id, store.hard_cap_kw);
    }
    Ok(())
}

pub fn set(client: &Client, key: &str, value: &str) -> Result<()> {
    client.put_config(&update_for(key, value)?)?;
    println!("{key} is now {value}.\n");
    show(client)
}

/// The request body that changes one key. The server checks the value.
fn update_for(key: &str, value: &str) -> Result<Value> {
    let number: Value = serde_json::from_str(value)
        .ok()
        .filter(Value::is_number)
        .ok_or_else(|| format!("\"{value}\" is not a number"))?;
    if let Some(id) = key.strip_prefix("hard_cap.") {
        let id: u32 = id
            .parse()
            .map_err(|_| format!("\"{id}\" is not a store id"))?;
        return Ok(json!({ "stores": [{ "id": id, "hard_cap_kw": number }] }));
    }
    match key {
        "kw_limit" | "daily_limit" | "max_setpoint_c" | "max_defrost_ticks" => {
            Ok(json!({ key: number }))
        }
        _ => Err(format!("unknown key \"{key}\": use {KEYS}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_become_request_bodies() {
        assert_eq!(
            update_for("max_setpoint_c", "-18").unwrap(),
            json!({ "max_setpoint_c": -18 })
        );
        assert_eq!(
            update_for("hard_cap.2", "12.5").unwrap(),
            json!({ "stores": [{ "id": 2, "hard_cap_kw": 12.5 }] })
        );
        assert!(update_for("kw_limit", "lots").is_err());
        assert!(update_for("kw_limit", "true").is_err());
        assert!(update_for("hard_cap.x", "1").is_err());
        assert!(update_for("colour", "1").is_err());
    }
}
