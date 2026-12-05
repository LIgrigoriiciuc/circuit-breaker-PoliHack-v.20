//! Budget 1: how much cooling capacity may be at risk at once, the leases that
//! stand in for it when the coordinator is unreachable, and the physics checks
//! that decide when capacity is released.

use crate::alerts;
use crate::honeypot::{self, Signal};
use crate::state::{AppState, EventKind, Recovery, Status, Store, SAFE_MAX_C};

/// Extra cost per degree outside above 20 °C (1.5x at 30 °C).
const HEAT_SLOPE_PER_C: f64 = 0.05;
/// Tolerance for float sums, so spending exactly the limit is allowed.
const EPSILON_KW: f64 = 1e-9;
/// How long a lease lasts without renewal (2 minutes).
pub const LEASE_TICKS: u64 = 240;
/// Consecutive safe ticks needed before capacity is released (15 s).
const RECOVERY_TICKS: u32 = 30;
/// A sensor can't fall this far while the compressor stays off.
const MAX_OFF_DROP_C: f64 = 1.0;
/// Nor this far in a single tick, whatever the compressor does.
/// Real cooling is about 0.3 °C per tick.
const MAX_TICK_DROP_C: f64 = 0.5;
/// A defrost warms a store by at least 0.5 °C per tick, so over this many
/// defrost ticks the sensor must rise by at least `MIN_DEFROST_RISE_C`.
const DEFROST_WINDOW_TICKS: u32 = 5;
const MIN_DEFROST_RISE_C: f64 = 1.0;
/// This close to the outside temperature a defrosting store stops warming.
const OUTSIDE_MARGIN_C: f64 = 2.0;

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

/// Capacity at risk inside approved maintenance windows: extra budget.
pub fn approved_kw(state: &AppState) -> f64 {
    state
        .stores
        .iter()
        .filter(|s| s.window.is_some())
        // Not `sum`, which gives -0.0 for no windows at all.
        .fold(0.0, |total, s| total + s.at_risk_kw)
}

/// Capacity at risk that uses up the owner's fleet limit.
pub fn counted_kw(state: &AppState) -> f64 {
    state.budget.kw_at_risk - approved_kw(state)
}

pub fn fits(state: &AppState, cost_kw: f64) -> bool {
    // A free command still fits when the fleet is already over the limit
    // (possible after running with the defense off).
    cost_kw == 0.0 || counted_kw(state) + cost_kw <= state.budget.kw_limit + EPSILON_KW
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
    if state.coordinator_online {
        refresh_leases(state);
    }
}

/// Grants every gate a fresh lease: the most this store may have at risk if the
/// coordinator becomes unreachable. Room beyond what a store already holds is
/// handed out only from the unused fleet budget, in store order, so that going
/// offline can never push the fleet past its limit.
pub fn refresh_leases(state: &mut AppState) {
    let mut unused = (state.budget.kw_limit - counted_kw(state)).max(0.0);
    let expires = state.tick + LEASE_TICKS;
    for store in &mut state.stores {
        let wanted = (store.hard_cap_kw - store.at_risk_kw).max(0.0);
        let granted = wanted.min(unused);
        unused -= granted;
        store.lease_kw = (store.at_risk_kw + granted).min(store.hard_cap_kw);
        store.lease_expires_tick = expires;
    }
}

/// Drops leases that were not renewed in time. What a store has at risk stays
/// counted: only physics-checked recovery releases it.
fn expire_leases(state: &mut AppState) {
    for store in &mut state.stores {
        if state.tick >= store.lease_expires_tick {
            store.lease_kw = 0.0;
        }
    }
}

/// Offline check: may this gate, on its own, make a risky change that adds
/// `cost_kw`? Everything the store then has at risk must be inside its lease.
pub fn lease_covers(state: &AppState, store_index: usize, cost_kw: f64) -> Result<(), LeaseError> {
    let store = &state.stores[store_index];
    if state.tick >= store.lease_expires_tick {
        return Err(LeaseError::Expired);
    }
    if store.at_risk_kw + cost_kw > store.lease_kw + EPSILON_KW {
        return Err(LeaseError::Exceeded);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LeaseError {
    Expired,
    Exceeded,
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

/// Looks at every store once per tick: flags physically impossible
/// readings and releases the capacity of stores that really recovered.
/// Only uses what can be observed: sensor, compressor power, defrost flag and
/// outside temperature.
pub fn observe(state: &mut AppState) {
    let mut inconsistent = Vec::new();
    let mut released = false;

    for store in &mut state.stores {
        if store
            .window
            .as_ref()
            .is_some_and(|w| state.tick >= w.expires_tick)
        {
            store.window = None;
        }
        // Nothing new from this controller, nothing to judge.
        if store.fresh_ticks == 0 {
            continue;
        }
        let finding = check_reading(store, state.outside_temp_c);
        if store.sensor_distrusted {
            continue; // nothing is released until the owner unlocks
        }
        match finding {
            Some(what) if state.defense_enabled => {
                store.status = Status::SafeMode;
                store.sensor_distrusted = true;
                store.window = None;
                store.recovery = Recovery::default();
                inconsistent.push((store.id, what));
            }
            _ => {
                // Safe mode for another reason (honeypot) still lets a real
                // recovery release capacity, but stays until unlocked.
                let locked = store.status == Status::SafeMode;
                released |= track_recovery(store);
                if locked {
                    store.status = Status::SafeMode;
                }
            }
        }
    }

    if released {
        state.budget.kw_at_risk = state.stores.iter().map(|s| s.at_risk_kw).sum();
    }
    if state.coordinator_online {
        refresh_leases(state);
    } else {
        expire_leases(state);
    }
    for (store_id, what) in inconsistent {
        state.log_event(
            EventKind::InconsistentReading,
            "system",
            None,
            Some(store_id),
            "physically_inconsistent_reading",
            format!("physically inconsistent reading: {what}; budget not released"),
        );
        state.log_event(
            EventKind::SafeMode,
            "system",
            None,
            Some(store_id),
            "physically_inconsistent_reading",
            "remote changes to sensitive fields blocked; equipment keeps running".to_string(),
        );
        honeypot::record_signal(state, Signal::InconsistentReading);
    }
    alerts::check_budget(state);
}

/// Compares this tick's sensor reading with what the equipment could have done.
/// Returns what is impossible about it, if anything.
fn check_reading(store: &mut Store, outside_c: f64) -> Option<String> {
    let reading = store.sensor_temp_c;
    let previous = store.recovery.last_reading_c.replace(reading);
    let off_drop = drop_while_off(store);
    let defrost_rise = previous.and_then(|p| judge_defrost_rise(store, p, outside_c));

    if let Some(drop) = off_drop.filter(|&d| d > MAX_OFF_DROP_C) {
        return Some(format!(
            "sensor fell {drop:.1} °C to {reading:.1} °C with the compressor off"
        ));
    }
    if let Some(drop) = previous
        .map(|p| p - reading)
        .filter(|&d| d > MAX_TICK_DROP_C * f64::from(store.fresh_ticks))
    {
        return Some(format!(
            "sensor fell {drop:.1} °C to {reading:.1} °C in a single tick"
        ));
    }
    defrost_rise
        .filter(|&rise| rise < MIN_DEFROST_RISE_C)
        .map(|rise| {
            format!("sensor rose only {rise:.1} °C over {DEFROST_WINDOW_TICKS} ticks of defrost")
        })
}

/// Adds up how much the sensor rises on defrost ticks and returns the total
/// once a full window has been seen. The count carries over between defrosts,
/// so switching a defrost off and on in short bursts doesn't avoid the check.
fn judge_defrost_rise(store: &mut Store, previous_c: f64, outside_c: f64) -> Option<f64> {
    if !store.defrost || previous_c >= outside_c - OUTSIDE_MARGIN_C {
        return None;
    }
    let reading = store.sensor_temp_c;
    let ticks = store.fresh_ticks;
    let recovery = &mut store.recovery;
    recovery.defrost_ticks += ticks;
    recovery.defrost_rise_c += reading - previous_c;
    if recovery.defrost_ticks < DEFROST_WINDOW_TICKS {
        return None;
    }
    recovery.defrost_ticks = 0;
    Some(std::mem::take(&mut recovery.defrost_rise_c))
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
    store.recovery.safe_ticks += store.fresh_ticks;
    store.recovery.compressor_ran |= store.compressor_kw > 0.0;
    if store.recovery.safe_ticks < RECOVERY_TICKS || !store.recovery.compressor_ran {
        return false;
    }
    store.at_risk_kw = 0.0;
    store.window = None;
    store.status = Status::Ok;
    store.recovery.safe_ticks = 0;
    store.recovery.compressor_ran = false;
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fleet;

    fn run(state: &mut AppState, ticks: u32) {
        let mut rng = rand::rng();
        for _ in 0..ticks {
            test_fleet::tick(state, &mut rng);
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
        state.stores[0].sensor_temp_c = SAFE_MAX_C - 0.3;
        observe(&mut state);
        assert_eq!(state.stores[0].status, Status::Recovering);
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

    fn assert_caught_and_held(state: &mut AppState) {
        run(state, 400);
        assert_eq!(state.stores[0].status, Status::SafeMode);
        assert!(state.budget.kw_at_risk > 0.0);
        assert_eq!(count(state, EventKind::InconsistentReading), 1);
    }

    #[test]
    fn spoof_after_the_defrost_ends_is_caught_with_the_compressor_on() {
        let mut state = AppState::new();
        defrost(&mut state, 0);
        run(&mut state, 50);
        assert!(!state.stores[0].defrost);
        assert!(state.stores[0].compressor_kw > 0.0);
        assert!(state.stores[0].temp_c > SAFE_MAX_C);

        state.spoof_sensor(1, -18.0);
        run(&mut state, 1);
        assert_eq!(state.stores[0].status, Status::SafeMode);
        assert_caught_and_held(&mut state);
    }

    #[test]
    fn a_fall_just_over_the_per_tick_limit_is_caught_with_the_compressor_on() {
        for (fall, caught) in [(0.45, false), (0.55, true)] {
            let mut state = AppState::new();
            state.stores[0].compressor_kw = 1.0;
            for step in 0..4 {
                state.stores[0].sensor_temp_c = -10.0 - fall * f64::from(step);
                observe(&mut state);
            }
            assert_eq!(state.stores[0].status == Status::SafeMode, caught, "{fall}");
        }
    }

    #[test]
    fn real_cooling_never_looks_like_a_sudden_fall() {
        // Many noisy cool-downs of the whole fleet from well above the safe line.
        let mut state = AppState::new();
        for _ in 0..50 {
            for store in &mut state.stores {
                store.temp_c = 5.0;
                store.sensor_temp_c = 5.0;
                store.recovery = Recovery::default();
            }
            run(&mut state, 150);
        }
        assert_eq!(count(&state, EventKind::InconsistentReading), 0);
    }

    #[test]
    fn flat_spoof_from_the_start_of_a_defrost_is_caught() {
        let mut state = AppState::new();
        run(&mut state, 1);
        let reading = state.stores[0].sensor_temp_c;
        defrost(&mut state, 0);
        state.spoof_sensor(1, reading);
        run(&mut state, DEFROST_WINDOW_TICKS);
        assert_eq!(state.stores[0].status, Status::SafeMode);
        assert_caught_and_held(&mut state);
    }

    #[test]
    fn short_defrost_bursts_do_not_hide_a_flat_sensor() {
        let mut state = AppState::new();
        run(&mut state, 1);
        state.spoof_sensor(1, state.stores[0].sensor_temp_c);
        for _ in 0..3 {
            defrost(&mut state, 0);
            run(&mut state, DEFROST_WINDOW_TICKS - 1);
            state.stores[0].defrost = false;
            run(&mut state, 2);
        }
        assert_eq!(state.stores[0].status, Status::SafeMode);
    }

    #[test]
    fn repeated_and_unusual_defrosts_raise_no_alarms() {
        // (outside °C, defrost ticks): slowest warming, the longest the owner
        // allows, long enough to level off at the outside temperature, and
        // weather too cold for a defrost to warm anything.
        for (outside, ticks) in [
            (20.0, 40),
            (30.0, 120),
            (30.0, 400),
            (45.0, 40),
            (-16.0, 40),
            (-30.0, 40),
        ] {
            let mut state = AppState::new();
            state.outside_temp_c = outside;
            for round in 0..3 {
                for store in &mut state.stores {
                    store.defrost = true;
                    store.defrost_elapsed_ticks = 0;
                    store.defrost_duration_ticks = ticks;
                }
                // Later rounds start while stores are still warm.
                run(&mut state, ticks as u32 + 60 * round);
            }
            run(&mut state, 600);
            assert_eq!(
                count(&state, EventKind::InconsistentReading),
                0,
                "outside {outside}, {ticks} ticks"
            );
        }
    }

    #[test]
    fn short_honest_bursts_and_setpoint_changes_raise_no_alarms() {
        let mut state = AppState::new();
        for burst in 1..=12 {
            state.stores[0].defrost = true;
            state.stores[0].defrost_elapsed_ticks = 0;
            run(&mut state, burst);
            state.stores[0].defrost = false;
            state.stores[1].setpoint_c = if burst % 2 == 0 { -16.0 } else { -30.0 };
            run(&mut state, 3);
        }
        run(&mut state, 600);
        assert_eq!(count(&state, EventKind::InconsistentReading), 0);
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

    /// (store id, lease) for the stores that may hold one.
    fn leases(state: &AppState) -> Vec<(u32, f64)> {
        state
            .stores
            .iter()
            .filter(|s| s.hard_cap_kw > 0.0)
            .map(|s| (s.id, s.lease_kw))
            .collect()
    }

    #[test]
    fn with_a_free_budget_every_capped_gate_holds_its_full_lease() {
        let mut state = AppState::new();
        run(&mut state, 5);
        assert_eq!(
            leases(&state),
            [(2, 25.0), (6, 25.0), (14, 25.0), (18, 25.0)]
        );
        assert!(state
            .stores
            .iter()
            .all(|s| s.hard_cap_kw > 0.0 || s.lease_kw == 0.0));
    }

    #[test]
    fn leases_shrink_to_the_unused_budget() {
        let mut state = AppState::new();
        mark_at_risk(&mut state, 3); // 75 kW
        mark_at_risk(&mut state, 0); // 7.5 kW, leaves 17.5
        assert_eq!(leases(&state), [(2, 17.5), (6, 0.0), (14, 0.0), (18, 0.0)]);
    }

    #[test]
    fn offline_leases_expire_without_forgetting_risk() {
        let mut state = AppState::new();
        state.set_coordinator(false);
        defrost(&mut state, 1); // store 2, 15 kW
        state.stores[1].defrost_duration_ticks = 100_000;

        run(&mut state, LEASE_TICKS as u32 - 1);
        assert_eq!(state.stores[1].lease_kw, 25.0);
        assert_eq!(lease_covers(&state, 1, 0.0), Ok(()));
        run(&mut state, 1);
        assert_eq!(state.stores[1].lease_kw, 0.0);
        assert_eq!(lease_covers(&state, 1, 0.0), Err(LeaseError::Expired));
        assert!((state.budget.kw_at_risk - 15.0).abs() < 1e-9);

        // Only a real recovery releases it, offline or not.
        state.stores[1].defrost = false;
        run(&mut state, 400);
        assert_eq!(state.budget.kw_at_risk, 0.0);
        assert_eq!(state.stores[1].lease_kw, 0.0);

        state.set_coordinator(true);
        assert_eq!(state.stores[1].lease_kw, 25.0);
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
