//! Budget 1: how much cooling capacity may be at risk at once, and the
//! physics checks that decide when it is released.

use crate::state::{AppState, EventKind, Recovery, Status, Store, SAFE_MAX_C};

/// Extra cost per degree outside above 20 °C (1.5x at 30 °C).
const HEAT_SLOPE_PER_C: f64 = 0.05;
/// Tolerance for float sums, so spending exactly the limit is allowed.
const EPSILON_KW: f64 = 1e-9;
/// Consecutive safe ticks needed before capacity is released (15 s).
const RECOVERY_TICKS: u32 = 30;
/// A sensor can't fall this far while the compressor stays off.
const MAX_OFF_DROP_C: f64 = 1.0;

pub fn heat_multiplier(outside_c: f64) -> f64 {
    1.0 + (outside_c - 20.0).max(0.0) * HEAT_SLOPE_PER_C
}

/// What a risky command on this store would add to `kw_at_risk`.
/// A store that is already counted is never charged twice.
pub fn added_cost(state: &AppState, store_index: usize) -> f64 {
    let store = &state.stores[store_index];
    if store.at_risk_kw > 0.0 {
        0.0
    } else {
        store.kw * heat_multiplier(state.outside_temp_c)
    }
}

pub fn fits(state: &AppState, cost_kw: f64) -> bool {
    // A free command still fits when the fleet is already over the limit
    // (possible after running with the defense off).
    cost_kw == 0.0 || state.budget.kw_at_risk + cost_kw <= state.budget.kw_limit + EPSILON_KW
}

/// Counts the store's capacity as at risk. Does not check the limit: call `fits` first.
pub fn mark_at_risk(state: &mut AppState, store_index: usize) {
    let cost = added_cost(state, store_index);
    let store = &mut state.stores[store_index];
    store.at_risk_kw += cost;
    // A new risky change restarts the proof of recovery.
    store.recovery.safe_ticks = 0;
    store.recovery.compressor_ran = false;
    if store.status != Status::SafeMode {
        store.status = Status::AtRisk;
    }
    state.budget.kw_at_risk += cost;
}

/// Looks at every store once per simulation tick: flags physically impossible
/// readings and releases the capacity of stores that really recovered.
/// Only uses what can be observed: sensor, compressor power and defrost flag.
pub fn observe(state: &mut AppState) {
    let mut inconsistent = Vec::new();
    let mut released = false;

    for store in &mut state.stores {
        let drop = drop_while_off(store);
        if store.status == Status::SafeMode {
            continue; // nothing is released until the owner unlocks
        }
        match drop {
            Some(drop) if state.defense_enabled && drop > MAX_OFF_DROP_C => {
                store.status = Status::SafeMode;
                store.recovery = Recovery::default();
                inconsistent.push((store.id, drop, store.sensor_temp_c));
            }
            _ => released |= track_recovery(store),
        }
    }

    if released {
        state.budget.kw_at_risk = state.stores.iter().map(|s| s.at_risk_kw).sum();
    }
    for (store_id, drop, reading) in inconsistent {
        state.log_event(
            EventKind::InconsistentReading,
            "system",
            None,
            Some(store_id),
            "physically_inconsistent_reading",
            format!(
                "physically inconsistent reading: sensor fell {drop:.1} °C to {reading:.1} °C \
                 with the compressor off; budget not released"
            ),
        );
        state.log_event(
            EventKind::SafeMode,
            "system",
            None,
            Some(store_id),
            "physically_inconsistent_reading",
            "remote changes to sensitive fields blocked; equipment keeps running".to_string(),
        );
    }
}

/// How far the sensor has fallen since the compressor stopped, if it is still off.
/// Tracking the peak also catches a slow, step-by-step fall.
fn drop_while_off(store: &mut Store) -> Option<f64> {
    if store.compressor_kw > 0.0 {
        store.recovery.off_peak_c = None;
        return None;
    }
    let reading = store.sensor_temp_c;
    let peak = store.recovery.off_peak_c.unwrap_or(reading).max(reading);
    store.recovery.off_peak_c = Some(peak);
    Some(peak - reading)
}

/// Advances the proof of recovery. Returns true if capacity was just released.
fn track_recovery(store: &mut Store) -> bool {
    if store.at_risk_kw == 0.0 {
        store.status = Status::Ok;
        return false;
    }
    if store.defrost || store.sensor_temp_c > SAFE_MAX_C {
        store.status = Status::AtRisk;
        store.recovery.safe_ticks = 0;
        store.recovery.compressor_ran = false;
        return false;
    }
    store.status = Status::Recovering;
    store.recovery.safe_ticks += 1;
    store.recovery.compressor_ran |= store.compressor_kw > 0.0;
    if store.recovery.safe_ticks < RECOVERY_TICKS || !store.recovery.compressor_ran {
        return false;
    }
    store.at_risk_kw = 0.0;
    store.status = Status::Ok;
    store.recovery.safe_ticks = 0;
    store.recovery.compressor_ran = false;
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim;

    fn run(state: &mut AppState, ticks: u32) {
        let mut rng = rand::rng();
        for _ in 0..ticks {
            sim::tick(state, &mut rng);
            observe(state);
        }
    }

    fn defrost(state: &mut AppState, index: usize) {
        mark_at_risk(state, index);
        state.stores[index].defrost = true;
    }

    /// Defrosts store 1 until it is clearly warm, then plants a "-18, all good" reading.
    fn spoof_during_defrost(state: &mut AppState) {
        defrost(state, 0);
        run(state, 10);
        state.spoof_sensor(1, -18.0);
        run(state, 1);
    }

    fn count(state: &AppState, kind: EventKind) -> usize {
        state.events.iter().filter(|e| e.kind == kind).count()
    }

    #[test]
    fn capacity_is_released_after_a_real_recovery() {
        let mut state = AppState::new();
        defrost(&mut state, 0);
        run(&mut state, 40);
        assert_eq!(state.stores[0].status, Status::AtRisk);
        assert!(state.budget.kw_at_risk > 0.0);

        run(&mut state, 300);
        assert_eq!(state.stores[0].status, Status::Ok);
        assert_eq!(state.budget.kw_at_risk, 0.0);
    }

    #[test]
    fn release_needs_the_full_run_of_safe_ticks() {
        let mut state = AppState::new();
        mark_at_risk(&mut state, 0);
        state.stores[0].compressor_kw = 1.0;
        for _ in 0..RECOVERY_TICKS - 1 {
            observe(&mut state);
        }
        assert_eq!(state.stores[0].status, Status::Recovering);
        assert!(state.budget.kw_at_risk > 0.0);
        observe(&mut state);
        assert_eq!(state.budget.kw_at_risk, 0.0);
    }

    #[test]
    fn an_unsafe_reading_restarts_the_count() {
        let mut state = AppState::new();
        mark_at_risk(&mut state, 0);
        state.stores[0].compressor_kw = 1.0;
        for _ in 0..RECOVERY_TICKS - 1 {
            observe(&mut state);
        }
        state.stores[0].sensor_temp_c = SAFE_MAX_C + 0.1;
        observe(&mut state);
        state.stores[0].sensor_temp_c = -18.0;
        observe(&mut state);
        assert!(state.budget.kw_at_risk > 0.0);
    }

    #[test]
    fn no_release_if_the_compressor_never_ran() {
        let mut state = AppState::new();
        mark_at_risk(&mut state, 0);
        state.stores[0].compressor_kw = 0.0;
        for _ in 0..RECOVERY_TICKS * 3 {
            observe(&mut state);
        }
        assert_eq!(state.stores[0].status, Status::Recovering);
        assert!(state.budget.kw_at_risk > 0.0);
    }

    #[test]
    fn spoofed_cold_reading_does_not_release_budget() {
        let mut state = AppState::new();
        spoof_during_defrost(&mut state);
        assert_eq!(state.stores[0].status, Status::SafeMode);

        // Long enough for the defrost to end and the store to cool for real.
        run(&mut state, 400);
        assert_eq!(state.stores[0].status, Status::SafeMode);
        assert!((state.budget.kw_at_risk - 7.5).abs() < 1e-9);
        assert_eq!(count(&state, EventKind::InconsistentReading), 1);
        assert_eq!(count(&state, EventKind::SafeMode), 1);
        // Safe mode never turns equipment off.
        assert!(!state.stores[0].defrost);
        assert!(state.stores[0].temp_c <= SAFE_MAX_C);
    }

    #[test]
    fn a_slow_fall_with_the_compressor_off_is_caught_too() {
        let mut state = AppState::new();
        state.stores[0].compressor_kw = 0.0;
        for step in 0..12 {
            state.stores[0].sensor_temp_c = -10.0 - 0.1 * f64::from(step);
            observe(&mut state);
        }
        assert_eq!(state.stores[0].status, Status::SafeMode);
    }

    #[test]
    fn normal_operation_raises_no_alarms() {
        let mut state = AppState::new();
        for index in [0, 1, 2] {
            defrost(&mut state, index);
        }
        state.stores[4].setpoint_c = -16.0;
        mark_at_risk(&mut state, 4);
        run(&mut state, 2000);
        assert_eq!(count(&state, EventKind::InconsistentReading), 0);
        // Including the store held at the warmest setpoint the owner allows.
        assert_eq!(state.budget.kw_at_risk, 0.0);
    }

    #[test]
    fn unlocked_store_must_prove_recovery_again() {
        let mut state = AppState::new();
        spoof_during_defrost(&mut state);
        state.unlock();
        assert_eq!(state.stores[0].status, Status::AtRisk);
        assert!(state.budget.kw_at_risk > 0.0);
        run(&mut state, 400);
        assert_eq!(state.stores[0].status, Status::Ok);
        assert_eq!(state.budget.kw_at_risk, 0.0);
    }

    #[test]
    fn with_the_defense_off_the_fake_reading_is_not_questioned() {
        let mut state = AppState::new();
        state.defense_enabled = false;
        spoof_during_defrost(&mut state);
        assert_ne!(state.stores[0].status, Status::SafeMode);
        assert_eq!(count(&state, EventKind::InconsistentReading), 0);
    }

    #[test]
    fn heat_multiplier_is_flat_then_linear() {
        assert_eq!(heat_multiplier(-5.0), 1.0);
        assert_eq!(heat_multiplier(20.0), 1.0);
        assert!((heat_multiplier(25.0) - 1.25).abs() < 1e-9);
        assert!((heat_multiplier(30.0) - 1.5).abs() < 1e-9);
    }

    #[test]
    fn cost_scales_with_capacity_and_heat() {
        let mut state = AppState::new();
        assert!((added_cost(&state, 3) - 75.0).abs() < 1e-9); // 50 kW at 30 °C
        state.outside_temp_c = 20.0;
        assert!((added_cost(&state, 3) - 50.0).abs() < 1e-9);
    }

    #[test]
    fn spending_exactly_the_limit_is_allowed() {
        let mut state = AppState::new();
        state.outside_temp_c = 20.0;
        mark_at_risk(&mut state, 3); // 50 kW
        let cost = added_cost(&state, 7); // another 50 kW
        assert!(fits(&state, cost));
        mark_at_risk(&mut state, 7);
        assert!(!fits(&state, added_cost(&state, 0)));
    }

    #[test]
    fn a_store_is_only_counted_once() {
        let mut state = AppState::new();
        mark_at_risk(&mut state, 0);
        mark_at_risk(&mut state, 0);
        assert!((state.budget.kw_at_risk - 7.5).abs() < 1e-9);
        assert_eq!(state.stores[0].status, Status::AtRisk);
    }
}
