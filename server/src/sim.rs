//! Simplified refrigeration physics: believable, not scientific.

use rand::Rng;

use crate::state::{AppState, Store, SAFE_MAX_C};

/// Warming per tick while defrosting, at 20 °C outside or cooler.
const DEFROST_RISE_C: f64 = 0.5;
/// Extra defrost warming for each degree outside above 20 °C (+30% at 30 °C).
const HEAT_FACTOR_PER_C: f64 = 0.03;
const COOLING_C: f64 = 0.3;
const DRIFT_C: f64 = 0.05;
const NOISE_C: f64 = 0.02;
/// Compressor power draw as a share of cooling capacity.
const COMPRESSOR_SHARE: f64 = 0.25;

/// Advances every store by one tick and accumulates warm degree-ticks.
pub fn tick(state: &mut AppState, rng: &mut impl Rng) {
    state.tick += 1;
    let outside = state.outside_temp_c;
    let mut damage = 0.0;
    for store in &mut state.stores {
        let noise = rng.random_range(-NOISE_C..=NOISE_C);
        step_store(store, outside, noise);
        // Warmth during an approved maintenance window was planned.
        if store.window.is_none() {
            damage += (store.temp_c - SAFE_MAX_C).max(0.0);
        }
    }
    state.record_damage(damage);
}

fn step_store(store: &mut Store, outside_c: f64, noise_c: f64) {
    let change = if store.defrost {
        store.compressor_kw = 0.0;
        DEFROST_RISE_C * (1.0 + (outside_c - 20.0).max(0.0) * HEAT_FACTOR_PER_C)
    } else if store.temp_c > store.setpoint_c {
        store.compressor_kw = store.kw * COMPRESSOR_SHARE;
        -COOLING_C
    } else {
        store.compressor_kw = 0.0;
        DRIFT_C
    };

    let mut temp = store.temp_c + change + noise_c;
    // A defrosting store can't get warmer than the air around it.
    if store.defrost {
        temp = temp.min(outside_c.max(store.temp_c));
    }
    store.temp_c = temp;
    store.sensor_temp_c = store.spoof_c.unwrap_or(temp);

    // The controller ends a defrost by itself once its duration is up.
    if store.defrost {
        store.defrost_elapsed_ticks += 1;
        let duration = store
            .defrost_override_ticks
            .unwrap_or(store.defrost_duration_ticks);
        if store.defrost_elapsed_ticks >= duration {
            store.defrost = false;
            store.defrost_elapsed_ticks = 0;
            store.defrost_override_ticks = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthy_fleet_stays_safe() {
        let mut state = AppState::new();
        let mut rng = rand::rng();
        for _ in 0..1000 {
            tick(&mut state, &mut rng);
        }
        assert!(state.stores.iter().all(|s| s.temp_c <= SAFE_MAX_C));
        assert_eq!(state.budget.daily_used, 0.0);
    }

    #[test]
    fn defrost_stops_compressor_and_warms_store() {
        let mut state = AppState::new();
        state.stores[0].defrost = true;
        let mut rng = rand::rng();
        for _ in 0..20 {
            tick(&mut state, &mut rng);
        }
        let store = &state.stores[0];
        assert_eq!(store.compressor_kw, 0.0);
        assert!(store.temp_c > SAFE_MAX_C);
        assert!(state.budget.daily_used > 0.0);
    }

    #[test]
    fn raising_the_setpoint_does_not_move_the_safety_line() {
        let mut state = AppState::new();
        state.stores[0].setpoint_c = 20.0;
        let mut rng = rand::rng();
        for _ in 0..200 {
            tick(&mut state, &mut rng);
        }
        assert!(state.stores[0].temp_c > SAFE_MAX_C);
        assert!(state.budget.daily_used > 0.0);
    }

    #[test]
    fn damage_older_than_a_day_drops_out_of_the_count() {
        let mut state = AppState::new();
        state.record_damage(100.0);
        for _ in 0..crate::state::DAY_TICKS - 1 {
            state.record_damage(0.0);
        }
        assert_eq!(state.budget.daily_used, 100.0);
        state.record_damage(1.0);
        assert_eq!(state.budget.daily_used, 1.0);
    }

    #[test]
    fn defrost_ends_after_its_duration() {
        let mut state = AppState::new();
        let store = &mut state.stores[0];
        store.defrost = true;
        store.defrost_duration_ticks = 3;
        for _ in 0..2 {
            step_store(store, 30.0, 0.0);
        }
        assert!(store.defrost);
        step_store(store, 30.0, 0.0);
        assert!(!store.defrost);
    }

    #[test]
    fn spoof_replaces_the_sensor_reading_only() {
        let mut state = AppState::new();
        let store = &mut state.stores[0];
        store.temp_c = -5.0;
        store.spoof_c = Some(-18.0);
        step_store(store, 30.0, 0.0);
        assert_eq!(store.sensor_temp_c, -18.0);
        assert!(store.temp_c > -6.0);
    }

    #[test]
    fn warm_store_cools_with_compressor_on() {
        let mut state = AppState::new();
        let store = &mut state.stores[0];
        store.temp_c = -10.0;
        step_store(store, 30.0, 0.0);
        assert!(store.temp_c < -10.0);
        assert_eq!(store.compressor_kw, store.kw * COMPRESSOR_SHARE);
    }
}
