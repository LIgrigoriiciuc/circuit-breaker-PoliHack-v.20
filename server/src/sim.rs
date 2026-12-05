//! The single-process simulation: steps every store with the shared physics
//! (the `plant` crate) and counts the day's damage.

use plant::{Plant, NOISE_C};
use rand::Rng;

use crate::state::{AppState, Store, SAFE_MAX_C};

/// Advances every store by one tick and accumulates warm degree-ticks.
pub fn tick(state: &mut AppState, rng: &mut impl Rng) {
    let outside = state.outside_temp_c;
    for store in &mut state.stores {
        let noise = rng.random_range(-NOISE_C..=NOISE_C);
        step_store(store, outside, noise);
    }
    count_tick(state);
}

/// Moves the server's clock on by one tick and adds that tick's warm
/// degree-ticks to the day.
pub fn count_tick(state: &mut AppState) {
    state.tick += 1;
    let damage = state
        .stores
        .iter()
        // Warmth during an approved maintenance window was planned.
        .filter(|s| s.window.is_none())
        .map(|s| (s.temp_c - SAFE_MAX_C).max(0.0))
        .sum();
    state.record_damage(damage);
}

fn step_store(store: &mut Store, outside_c: f64, noise_c: f64) {
    let mut plant = Plant {
        kw: store.kw,
        temp_c: store.temp_c,
        setpoint_c: store.setpoint_c,
        sensor_temp_c: store.sensor_temp_c,
        spoof_c: store.spoof_c,
        compressor_kw: store.compressor_kw,
        defrost: store.defrost,
        defrost_duration_ticks: store.defrost_duration_ticks,
        defrost_override_ticks: store.defrost_override_ticks,
        defrost_elapsed_ticks: store.defrost_elapsed_ticks,
    };
    plant.step(outside_c, noise_c);
    store.temp_c = plant.temp_c;
    store.sensor_temp_c = plant.sensor_temp_c;
    store.compressor_kw = plant.compressor_kw;
    store.defrost = plant.defrost;
    store.defrost_override_ticks = plant.defrost_override_ticks;
    store.defrost_elapsed_ticks = plant.defrost_elapsed_ticks;
}

#[cfg(test)]
mod tests {
    use plant::COMPRESSOR_SHARE;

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
