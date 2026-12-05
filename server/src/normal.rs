//! "Normal operations": honest contractors doing routine work in the background,
//! so the demo shows what the defense costs legitimate users.
//! Their commands go through the gate like anyone else's.

use rand::Rng;
use serde_json::{json, Value};

use crate::gate::{self, Command, Decision};
use crate::state::{ActorType, AppState};

const CONTRACTORS: [&str; 2] = ["contractor_ion", "contractor_ana"];
/// Ticks between routine defrosts: about 20 s.
const DEFROST_EVERY: std::ops::RangeInclusive<u32> = 36..=44;
/// Ticks between harmless changes: 20 to 60 s.
const HARMLESS_EVERY: std::ops::RangeInclusive<u32> = 40..=120;
const FIRST_DEFROST_TICKS: u32 = 40;
const FIRST_HARMLESS_TICKS: u32 = 20;

#[derive(Debug)]
pub struct NormalOps {
    pub enabled: bool,
    ticks_to_defrost: u32,
    ticks_to_harmless: u32,
    /// Routine defrosts the gate let through, and refused.
    /// Harmless changes aren't counted: they would only pad the numbers.
    pub legit_allowed: u64,
    pub legit_blocked: u64,
}

impl Default for NormalOps {
    fn default() -> Self {
        NormalOps {
            enabled: true,
            ticks_to_defrost: FIRST_DEFROST_TICKS,
            ticks_to_harmless: FIRST_HARMLESS_TICKS,
            legit_allowed: 0,
            legit_blocked: 0,
        }
    }
}

impl NormalOps {
    /// Switching on starts a full countdown, so nothing fires at once.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        self.ticks_to_defrost = FIRST_DEFROST_TICKS;
        self.ticks_to_harmless = FIRST_HARMLESS_TICKS;
    }
}

/// Advances the generator by one simulation tick.
pub fn tick(state: &mut AppState, rng: &mut impl Rng) {
    if !state.normal.enabled {
        return;
    }

    state.normal.ticks_to_defrost -= 1;
    if state.normal.ticks_to_defrost == 0 {
        state.normal.ticks_to_defrost = rng.random_range(DEFROST_EVERY);
        match send(state, rng, "defrost", json!(true)) {
            Some(Decision::Allow) => state.normal.legit_allowed += 1,
            Some(Decision::Block) => state.normal.legit_blocked += 1,
            None => {}
        }
    }

    state.normal.ticks_to_harmless -= 1;
    if state.normal.ticks_to_harmless == 0 {
        state.normal.ticks_to_harmless = rng.random_range(HARMLESS_EVERY);
        if rng.random_bool(0.5) {
            let language = if rng.random_bool(0.5) { "ro" } else { "en" };
            send(state, rng, "display_language", json!(language));
        } else {
            let brightness = rng.random_range(1..=10);
            send(state, rng, "display_brightness", json!(brightness));
        }
    }
}

/// A random contractor sends one command to a random store in their range.
fn send(state: &mut AppState, rng: &mut impl Rng, field: &str, value: Value) -> Option<Decision> {
    let actor = CONTRACTORS[rng.random_range(0..CONTRACTORS.len())];
    let reachable: Vec<u32> = state
        .stores
        .iter()
        .filter(|s| s.reachable_by.iter().any(|a| a == actor))
        .map(|s| s.id)
        .collect();
    if reachable.is_empty() {
        return None;
    }
    let command = Command {
        actor: actor.to_string(),
        actor_type: ActorType::Human,
        token: gate::token_for(actor)?.to_string(),
        store_id: reachable[rng.random_range(0..reachable.len())],
        field: field.to_string(),
        value,
        ticket: None,
    };
    Some(gate::handle(state, &command).decision)
}

#[cfg(test)]
mod tests {
    use rand::{rngs::StdRng, SeedableRng};

    use super::*;
    use crate::state::{Event, EventKind};
    use crate::{coordinator, sim};

    /// Runs the whole background loop, as the server does.
    fn run(state: &mut AppState, rng: &mut StdRng, ticks: u32) {
        for _ in 0..ticks {
            sim::tick(state, rng);
            coordinator::observe(state);
            tick(state, rng);
        }
    }

    fn from_contractors(state: &AppState) -> impl Iterator<Item = &Event> {
        state
            .events
            .iter()
            .filter(|e| CONTRACTORS.contains(&e.actor.as_str()))
    }

    fn is_defrost(e: &Event) -> bool {
        e.detail.starts_with("defrost")
    }

    #[test]
    fn is_on_by_default_and_sends_a_defrost_about_every_20_seconds() {
        let mut state = AppState::new();
        let mut rng = StdRng::seed_from_u64(1);
        assert!(state.normal.enabled);
        run(&mut state, &mut rng, FIRST_DEFROST_TICKS - 1);
        assert_eq!(state.normal.legit_allowed + state.normal.legit_blocked, 0);

        run(&mut state, &mut rng, 4000 - FIRST_DEFROST_TICKS + 1);
        let sent = state.normal.legit_allowed + state.normal.legit_blocked;
        assert!((90..=112).contains(&sent), "{sent} defrosts in 4000 ticks");
    }

    #[test]
    fn contractors_stay_in_their_own_range() {
        let mut state = AppState::new();
        let mut rng = StdRng::seed_from_u64(2);
        run(&mut state, &mut rng, 4000);
        for e in from_contractors(&state) {
            let id = e.store_id.unwrap();
            assert_eq!(id <= 10, e.actor == "contractor_ion", "{} on {id}", e.actor);
        }
        assert!(CONTRACTORS
            .iter()
            .all(|c| from_contractors(&state).any(|e| e.actor == *c)));
    }

    #[test]
    fn counters_cover_defrosts_and_not_harmless_changes() {
        let mut state = AppState::new();
        let mut rng = StdRng::seed_from_u64(3);
        run(&mut state, &mut rng, 4000);
        let count = |kind| {
            from_contractors(&state)
                .filter(|e| e.kind == kind && is_defrost(e))
                .count() as u64
        };
        assert_eq!(state.normal.legit_allowed, count(EventKind::Allowed));
        assert_eq!(state.normal.legit_blocked, count(EventKind::Blocked));
        assert!(from_contractors(&state).any(|e| e.reason == "harmless_field"));
    }

    #[test]
    fn honest_work_raises_no_alarms_and_respects_the_budget() {
        for seed in 0..5 {
            let mut state = AppState::new();
            let mut rng = StdRng::seed_from_u64(seed);
            for _ in 0..4000 {
                run(&mut state, &mut rng, 1);
                assert!(state.budget.kw_at_risk <= state.budget.kw_limit + 1e-9);
            }
            assert!(state
                .events
                .iter()
                .all(|e| e.kind != EventKind::InconsistentReading));
            assert!(state.normal.legit_allowed > 0);
        }
    }

    #[test]
    fn sends_nothing_while_switched_off() {
        let mut state = AppState::new();
        let mut rng = StdRng::seed_from_u64(4);
        state.set_normal(false);
        run(&mut state, &mut rng, 1000);
        assert_eq!(from_contractors(&state).count(), 0);

        state.set_normal(true);
        run(&mut state, &mut rng, FIRST_DEFROST_TICKS);
        assert_eq!(state.normal.legit_allowed + state.normal.legit_blocked, 1);
    }

    #[test]
    fn reset_clears_the_counters_and_switches_back_on() {
        let mut state = AppState::new();
        let mut rng = StdRng::seed_from_u64(5);
        run(&mut state, &mut rng, 400);
        state.set_normal(false);
        state.reset();
        assert!(state.normal.enabled);
        assert_eq!(state.normal.legit_allowed + state.normal.legit_blocked, 0);
    }
}
