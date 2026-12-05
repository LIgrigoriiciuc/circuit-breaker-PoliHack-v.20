//! Budget 1: how much cooling capacity may be at risk at once.
//!
//! Nothing is released yet: physics-checked recovery is step 4.

use crate::state::{AppState, Status};

/// Extra cost per degree outside above 20 °C (1.5x at 30 °C).
const HEAT_SLOPE_PER_C: f64 = 0.05;
/// Tolerance for float sums, so spending exactly the limit is allowed.
const EPSILON_KW: f64 = 1e-9;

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
    store.status = Status::AtRisk;
    state.budget.kw_at_risk += cost;
}

#[cfg(test)]
mod tests {
    use super::*;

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
