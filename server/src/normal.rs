//! "Normal operations": honest contractors doing routine work in the background,
//! so the demo shows what the defense costs legitimate users.
//! Their commands go through the gate like anyone else's.

use rand::Rng;
use serde_json::{json, Value};

use crate::gate::{self, Command, CommandResponse, Decision};
use crate::state::{ActorType, AppState};

const CONTRACTORS: [&str; 2] = ["contractor_ion", "contractor_ana"];
/// Ticks between routine defrosts: about 40 s.
const DEFROST_EVERY: std::ops::RangeInclusive<u32> = 76..=84;
/// Ticks between harmless changes: 20 to 60 s.
const HARMLESS_EVERY: std::ops::RangeInclusive<u32> = 40..=120;
const FIRST_DEFROST_TICKS: u32 = 80;
const FIRST_HARMLESS_TICKS: u32 = 20;
/// A routine defrost is short (6 s). It applies to that command only.
const ROUTINE_DEFROST_TICKS: u64 = 12;
/// How long a defrost refused for lack of budget waits before being retried (60 s).
const RETRY_AFTER_TICKS: u64 = 120;
const SECONDS_PER_TICK: f64 = 0.5;

#[derive(Debug)]
pub struct NormalOps {
    pub enabled: bool,
    /// Ticks this generator has been running; stands still while it is off.
    clock: u64,
    ticks_to_defrost: u32,
    ticks_to_harmless: u32,
    /// Routine defrosts refused for lack of budget, waiting to be retried.
    waiting: Vec<Job>,
    /// Routine defrosts the gate let through at the first attempt.
    pub legit_allowed: u64,
    /// Routine defrosts that had to wait for budget at least once.
    pub legit_deferred: u64,
    /// Routine defrosts that got through, at once or after waiting.
    pub legit_completed: u64,
    /// Total time completed defrosts spent waiting.
    delay_ticks: u64,
}

#[derive(Debug, Clone)]
struct Job {
    actor: &'static str,
    store_id: u32,
    asked_at: u64,
    retry_at: u64,
    deferred: bool,
}

impl Default for NormalOps {
    fn default() -> Self {
        NormalOps {
            enabled: true,
            clock: 0,
            ticks_to_defrost: FIRST_DEFROST_TICKS,
            ticks_to_harmless: FIRST_HARMLESS_TICKS,
            waiting: Vec::new(),
            legit_allowed: 0,
            legit_deferred: 0,
            legit_completed: 0,
            delay_ticks: 0,
        }
    }
}

impl NormalOps {
    /// Switching on starts a full countdown, so nothing new fires at once.
    /// Work already waiting is kept.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        self.ticks_to_defrost = FIRST_DEFROST_TICKS;
        self.ticks_to_harmless = FIRST_HARMLESS_TICKS;
    }

    /// Average wait of the completed defrosts, counting those that didn't wait.
    pub fn average_delay_s(&self) -> f64 {
        if self.legit_completed == 0 {
            return 0.0;
        }
        self.delay_ticks as f64 * SECONDS_PER_TICK / self.legit_completed as f64
    }
}

/// Advances the generator by one simulation tick.
pub fn tick(state: &mut AppState, rng: &mut impl Rng) {
    if !state.normal.enabled {
        return;
    }
    state.normal.clock += 1;
    let now = state.normal.clock;

    // Older work goes first.
    let (due, later): (Vec<Job>, Vec<Job>) = std::mem::take(&mut state.normal.waiting)
        .into_iter()
        .partition(|job| job.retry_at <= now);
    state.normal.waiting = later;
    for job in due {
        attempt(state, job);
    }

    state.normal.ticks_to_defrost -= 1;
    if state.normal.ticks_to_defrost == 0 {
        state.normal.ticks_to_defrost = rng.random_range(DEFROST_EVERY);
        if let Some((actor, store_id)) = pick_target(state, rng) {
            let job = Job {
                actor,
                store_id,
                asked_at: now,
                retry_at: now,
                deferred: false,
            };
            attempt(state, job);
        }
    }

    state.normal.ticks_to_harmless -= 1;
    if state.normal.ticks_to_harmless == 0 {
        state.normal.ticks_to_harmless = rng.random_range(HARMLESS_EVERY);
        let (field, value) = if rng.random_bool(0.5) {
            let language = if rng.random_bool(0.5) { "ro" } else { "en" };
            ("display_language", json!(language))
        } else {
            ("display_brightness", json!(rng.random_range(1..=10)))
        };
        if let Some((actor, store_id)) = pick_target(state, rng) {
            send(state, actor, store_id, field, value, None);
        }
    }
}

/// Tries a routine defrost. Lack of budget or lease puts it back in the queue;
/// any other refusal (safe mode, disabled token) ends it.
fn attempt(state: &mut AppState, mut job: Job) {
    let Some(response) = send(
        state,
        job.actor,
        job.store_id,
        "defrost",
        json!(true),
        Some(ROUTINE_DEFROST_TICKS),
    ) else {
        return;
    };
    let now = state.normal.clock;
    let normal = &mut state.normal;
    if response.decision == Decision::Allow {
        normal.legit_completed += 1;
        normal.delay_ticks += now - job.asked_at;
        if !job.deferred {
            normal.legit_allowed += 1;
        }
    } else if gate::is_out_of_budget(&response.reason) {
        if !job.deferred {
            normal.legit_deferred += 1;
            job.deferred = true;
        }
        job.retry_at = now + RETRY_AFTER_TICKS;
        normal.waiting.push(job);
    }
}

/// A random contractor and a random store in their range.
fn pick_target(state: &AppState, rng: &mut impl Rng) -> Option<(&'static str, u32)> {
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
    Some((actor, reachable[rng.random_range(0..reachable.len())]))
}

fn send(
    state: &mut AppState,
    actor: &str,
    store_id: u32,
    field: &str,
    value: Value,
    duration_ticks: Option<u64>,
) -> Option<CommandResponse> {
    let command = Command {
        actor: actor.to_string(),
        actor_type: ActorType::Human,
        token: gate::token_for(actor)?.to_string(),
        store_id,
        store_ids: Vec::new(),
        reason: None,
        field: field.to_string(),
        value,
        duration_ticks,
        ticket: None,
    };
    Some(gate::handle(state, &command))
}

#[cfg(test)]
mod tests {
    use rand::{rngs::StdRng, SeedableRng};

    use super::*;
    use crate::state::{Event, EventKind};
    use crate::{coordinator, test_fleet};

    /// Runs the whole background loop, as the server does.
    fn run(state: &mut AppState, rng: &mut StdRng, ticks: u32) {
        for _ in 0..ticks {
            test_fleet::tick(state, rng);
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

    fn job(store_id: u32) -> Job {
        Job {
            actor: "contractor_ion",
            store_id,
            asked_at: 0,
            retry_at: 0,
            deferred: false,
        }
    }

    #[test]
    fn is_on_by_default_and_asks_for_a_defrost_about_every_40_seconds() {
        let mut state = AppState::new();
        let mut rng = StdRng::seed_from_u64(1);
        assert!(state.normal.enabled);
        run(&mut state, &mut rng, FIRST_DEFROST_TICKS - 1);
        assert_eq!(
            state.normal.legit_completed + state.normal.legit_deferred,
            0
        );

        run(&mut state, &mut rng, 8000 - FIRST_DEFROST_TICKS + 1);
        let asked = state.normal.legit_allowed + state.normal.legit_deferred;
        assert!(
            (94..=106).contains(&asked),
            "{asked} defrosts in 8000 ticks"
        );
    }

    #[test]
    fn routine_defrost_is_short_and_does_not_stick_to_the_store() {
        let mut state = AppState::new();
        let mut rng = StdRng::seed_from_u64(2);
        state.set_normal(false);
        attempt(&mut state, job(1));
        run(&mut state, &mut rng, ROUTINE_DEFROST_TICKS as u32 - 1);
        assert!(state.stores[0].defrost);
        run(&mut state, &mut rng, 1);
        assert!(!state.stores[0].defrost);

        // The next defrost without a duration, such as an attacker's, runs in full.
        send(
            &mut state,
            "contractor_ion",
            1,
            "defrost",
            json!(true),
            None,
        );
        run(&mut state, &mut rng, 39);
        assert!(state.stores[0].defrost);
        run(&mut state, &mut rng, 1);
        assert!(!state.stores[0].defrost);
    }

    #[test]
    fn a_defrost_refused_for_budget_is_retried_after_a_minute() {
        let mut state = AppState::new();
        let mut rng = StdRng::seed_from_u64(3);
        state.budget.kw_at_risk = state.budget.kw_limit;
        attempt(&mut state, job(1));
        assert_eq!(state.normal.legit_deferred, 1);
        assert_eq!(state.normal.legit_completed, 0);

        state.budget.kw_at_risk = 0.0;
        run(&mut state, &mut rng, RETRY_AFTER_TICKS as u32 - 1);
        assert!(!state.stores[0].defrost);
        // Only the retry: the generator's own first defrost comes at tick 80.
        let before = state.normal.legit_completed;
        run(&mut state, &mut rng, 1);
        assert_eq!(state.normal.legit_completed, before + 1);
        assert_eq!(state.normal.legit_deferred, 1);
        assert!(state.normal.waiting.is_empty());
        assert!(state.normal.average_delay_s() > 0.0);
    }

    /// A patient attacker: one store at a time, each fully recovered before the
    /// next. Returns how many stores they get before the daily budget stops them.
    fn slow_attack(state: &mut AppState, rng: &mut StdRng) -> u32 {
        let mut taken = 0;
        for store_id in 1..=10 {
            let index = store_id as usize - 1;
            loop {
                let response = send(
                    state,
                    "contractor_ion",
                    store_id,
                    "defrost",
                    json!(true),
                    None,
                )
                .unwrap();
                match response.reason.as_str() {
                    "within_budget" => break,
                    "budget_full" => run(state, rng, 10),
                    "daily_budget_full" => return taken,
                    other => panic!("unexpected refusal: {other}"),
                }
            }
            taken += 1;
            while state.stores[index].at_risk_kw > 0.0 {
                run(state, rng, 1);
            }
        }
        taken
    }

    #[test]
    fn slow_attack_is_stopped_by_the_day_after_four_or_five_stores() {
        for normal in [false, true] {
            for seed in 0..5 {
                let mut state = AppState::new();
                state.set_normal(normal);
                let mut rng = StdRng::seed_from_u64(seed);
                let taken = slow_attack(&mut state, &mut rng);
                assert!(
                    (4..=5).contains(&taken),
                    "normal={normal} seed={seed}: {taken}"
                );
            }
        }
    }

    #[test]
    fn routine_work_alone_stays_far_below_the_daily_limit() {
        let mut state = AppState::new();
        let mut rng = StdRng::seed_from_u64(11);
        for _ in 0..8000 {
            run(&mut state, &mut rng, 1);
            assert!(state.budget.daily_used < state.budget.daily_limit / 2.0);
        }
    }

    #[test]
    fn work_refused_for_lack_of_a_lease_waits_for_the_coordinator() {
        let mut state = AppState::new();
        state.set_coordinator(false);
        attempt(&mut state, job(1));
        assert_eq!(state.normal.legit_deferred, 1);

        state.set_coordinator(true);
        let waiting = state.normal.waiting.remove(0);
        attempt(&mut state, waiting);
        assert_eq!(state.normal.legit_completed, 1);
    }

    #[test]
    fn fleet_limit_holds_while_the_coordinator_comes_and_goes() {
        for seed in 0..20 {
            let mut state = AppState::new();
            let mut rng = StdRng::seed_from_u64(seed);
            for _ in 0..4000 {
                run(&mut state, &mut rng, 1);
                if rng.random_bool(0.01) {
                    let online = state.coordinator_online;
                    state.set_coordinator(!online);
                }
                // An eager contractor on top of the routine work.
                if rng.random_bool(0.2) {
                    if let Some((actor, store)) = pick_target(&state, &mut rng) {
                        send(&mut state, actor, store, "defrost", json!(true), None);
                    }
                }
                assert!(
                    state.budget.kw_at_risk <= state.budget.kw_limit + 1e-9,
                    "seed {seed}: {} kW",
                    state.budget.kw_at_risk
                );
            }
        }
    }

    #[test]
    fn a_job_deferred_twice_is_counted_once_and_keeps_its_age() {
        let mut state = AppState::new();
        state.budget.kw_at_risk = state.budget.kw_limit;
        attempt(&mut state, job(1));
        let waiting = state.normal.waiting.remove(0);
        state.normal.clock = RETRY_AFTER_TICKS;
        attempt(&mut state, waiting);
        assert_eq!(state.normal.legit_deferred, 1);

        let waiting = state.normal.waiting.remove(0);
        state.normal.clock = 2 * RETRY_AFTER_TICKS;
        state.budget.kw_at_risk = 0.0;
        attempt(&mut state, waiting);
        assert_eq!(state.normal.legit_completed, 1);
        assert_eq!(state.normal.legit_allowed, 0);
        assert_eq!(state.normal.average_delay_s(), 120.0);
    }

    #[test]
    fn a_defrost_refused_for_another_reason_is_not_retried() {
        let mut state = AppState::new();
        state.revoked_actors.insert("contractor_ion".into());
        attempt(&mut state, job(1));
        assert!(state.normal.waiting.is_empty());
        assert_eq!(state.normal.legit_deferred, 0);
    }

    #[test]
    fn contractors_stay_in_their_own_range() {
        let mut state = AppState::new();
        let mut rng = StdRng::seed_from_u64(4);
        run(&mut state, &mut rng, 8000);
        for e in from_contractors(&state) {
            let id = e.store_id.unwrap();
            assert_eq!(id <= 10, e.actor == "contractor_ion", "{} on {id}", e.actor);
        }
        assert!(CONTRACTORS
            .iter()
            .all(|c| from_contractors(&state).any(|e| e.actor == *c)));
    }

    #[test]
    fn counters_add_up_and_leave_harmless_changes_out() {
        let mut state = AppState::new();
        let mut rng = StdRng::seed_from_u64(5);
        run(&mut state, &mut rng, 8000);
        let normal = &state.normal;
        let allowed_events = from_contractors(&state)
            .filter(|e| e.kind == EventKind::Allowed && is_defrost(e))
            .count() as u64;
        assert_eq!(normal.legit_completed, allowed_events);
        // Every request is either through or still waiting.
        assert_eq!(
            normal.legit_allowed + normal.legit_deferred,
            normal.legit_completed + normal.waiting.len() as u64
        );
        assert!(from_contractors(&state).any(|e| e.reason == "harmless_field"));
    }

    #[test]
    fn honest_work_raises_no_alarms_and_respects_the_budget() {
        for seed in 0..5 {
            let mut state = AppState::new();
            let mut rng = StdRng::seed_from_u64(seed);
            for _ in 0..8000 {
                run(&mut state, &mut rng, 1);
                assert!(state.budget.kw_at_risk <= state.budget.kw_limit + 1e-9);
            }
            assert!(state
                .events
                .iter()
                .all(|e| e.kind != EventKind::InconsistentReading));
            assert!(state.normal.legit_completed > 0);
        }
    }

    #[test]
    fn sends_nothing_while_switched_off() {
        let mut state = AppState::new();
        let mut rng = StdRng::seed_from_u64(6);
        state.set_normal(false);
        run(&mut state, &mut rng, 1000);
        assert_eq!(from_contractors(&state).count(), 0);

        state.set_normal(true);
        run(&mut state, &mut rng, FIRST_DEFROST_TICKS);
        assert_eq!(state.normal.legit_completed, 1);
    }

    #[test]
    fn reset_clears_the_counters_and_switches_back_on() {
        let mut state = AppState::new();
        let mut rng = StdRng::seed_from_u64(7);
        run(&mut state, &mut rng, 800);
        state.set_normal(false);
        state.reset();
        assert!(state.normal.enabled);
        assert_eq!(
            state.normal.legit_completed + state.normal.legit_deferred,
            0
        );
        assert!(state.normal.waiting.is_empty());
    }
}
