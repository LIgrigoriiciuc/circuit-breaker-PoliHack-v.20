//! Owner alerts: one `alert` event per incident, optionally forwarded to
//! Telegram (see telegram.rs). Alerts only report; they never block anything.

use std::collections::{HashMap, VecDeque};
use std::fmt::Display;

use std::sync::mpsc::SyncSender;

use crate::gate;
use crate::state::{AppState, EventKind};

/// An at-once budget used beyond this share is worth telling the owner.
const BUDGET_SHARE: f64 = 0.8;
/// This many blocked risky commands by one actor look like an attack...
const BLOCKS_FOR_ALERT: usize = 3;
/// ...if they fall within this long (30 s). A quiet spell this long ends the incident.
const BLOCK_WINDOW_TICKS: u64 = 60;
/// Honeypot visits by the same actor closer together than this (60 s) are one incident.
const HONEYPOT_QUIET_TICKS: u64 = 120;

#[derive(Debug, Default)]
pub struct Alerts {
    /// Whether the current spell above the budget share has been reported.
    budget_high: bool,
    blocks: HashMap<String, Blocks>,
    /// Tick of the latest honeypot event, by kind and actor.
    honeypot: HashMap<(&'static str, String), u64>,
    /// Queue to the Telegram sender; `None` when Telegram isn't configured.
    outbox: Option<SyncSender<String>>,
}

/// One actor's recent blocked risky commands.
#[derive(Debug, Default)]
struct Blocks {
    /// Tick and target stores of the latest ones, oldest first.
    recent: VecDeque<(u64, Vec<u32>)>,
    reported: bool,
}

impl Alerts {
    pub fn connect(&mut self, outbox: SyncSender<String>) {
        self.outbox = Some(outbox);
    }

    /// Hands the outbox over, so that a reset keeps it.
    pub fn take_outbox(&mut self) -> Option<SyncSender<String>> {
        self.outbox.take()
    }

    pub fn restore_outbox(&mut self, outbox: Option<SyncSender<String>>) {
        self.outbox = outbox;
    }
}

fn raise(state: &mut AppState, reason: &str, store_id: Option<u32>, detail: String) {
    if let Some(outbox) = &state.alerts.outbox {
        // Never waits: if Telegram is far behind, this message is dropped.
        if outbox.try_send(detail.clone()).is_err() {
            eprintln!("Telegram: queue full, an alert was not sent");
        }
    }
    state.log_event(EventKind::Alert, "system", None, store_id, reason, detail);
}

/// Called for every event as it is logged.
pub fn on_event(
    state: &mut AppState,
    kind: EventKind,
    actor: &str,
    store_id: Option<u32>,
    reason: &str,
    detail: &str,
) {
    match kind {
        EventKind::HoneypotLogin => honeypot(state, "honeypot_login", actor, detail),
        EventKind::HoneypotChange => honeypot(state, "honeypot_change", actor, detail),
        EventKind::InconsistentReading => {
            let store = store_id.map_or_else(String::new, |id| format!("store {id}: "));
            raise(
                state,
                "inconsistent_reading",
                store_id,
                format!("{store}{detail}"),
            );
        }
        EventKind::TokenRevoked => {
            raise(state, "token_revoked", None, format!("{detail} ({reason})"));
        }
        _ => {}
    }
}

fn honeypot(state: &mut AppState, what: &'static str, actor: &str, detail: &str) {
    let now = state.tick;
    let previous = state.alerts.honeypot.insert((what, actor.to_string()), now);
    if previous.is_some_and(|tick| now - tick <= HONEYPOT_QUIET_TICKS) {
        return;
    }
    raise(state, what, None, format!("honeypot: {detail}"));
}

/// A risky command was refused. `who` names the caller; the gate keeps the
/// number of different names small, so strangers can't fill the memory.
pub fn blocked_command(state: &mut AppState, who: &str, store_ids: &[u32]) {
    let now = state.tick;
    let blocks = state.alerts.blocks.entry(who.to_string()).or_default();
    blocks
        .recent
        .retain(|&(tick, _)| now - tick <= BLOCK_WINDOW_TICKS);
    if blocks.recent.is_empty() {
        blocks.reported = false;
    }
    blocks.recent.push_back((now, store_ids.to_vec()));
    if blocks.recent.len() > BLOCKS_FOR_ALERT {
        blocks.recent.pop_front();
    }
    if blocks.reported || blocks.recent.len() < BLOCKS_FOR_ALERT {
        return;
    }
    blocks.reported = true;

    let mut ids: Vec<u32> = blocks
        .recent
        .iter()
        .flat_map(|(_, ids)| ids.clone())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    let single = gate::single(&ids);
    ids.truncate(20); // a request can name any number of stores
    let detail = format!(
        "possible attack: {who} blocked on {}",
        gate::store_list(&ids)
    );
    raise(state, "repeated_blocks", single, detail);
}

/// The owner token changed a setting. Every change is reported on its own: if
/// the token is stolen, this is how the real owner hears about it.
pub fn settings_changed(
    state: &mut AppState,
    store_id: Option<u32>,
    field: &str,
    old: impl Display,
    new: impl Display,
) {
    let detail = format!("settings changed by owner: {field} {old} -> {new}");
    raise(state, "settings_changed", store_id, detail);
}

/// Reports the at-once budget going above its warning share, once until it is
/// back at or below it. Capacity in approved windows counts: it is at risk too.
pub fn check_budget(state: &mut AppState) {
    let used = state.budget.kw_at_risk;
    let limit = state.budget.kw_limit;
    let high = used > limit * BUDGET_SHARE + 1e-9;
    if high == state.alerts.budget_high {
        return;
    }
    state.alerts.budget_high = high;
    if high {
        let detail = format!(
            "kW at risk is {used:.1} of {limit:.0} kW, above {:.0}% of the limit",
            BUDGET_SHARE * 100.0
        );
        raise(state, "kw_budget_high", None, detail);
    }
}

#[cfg(test)]
mod tests {
    use rand::{rngs::StdRng, SeedableRng};
    use serde_json::json;
    use std::sync::mpsc;

    use super::*;
    use crate::gate::Command;
    use crate::{config, coordinator, honeypot, normal, test_fleet};

    fn defrost(state: &mut AppState, token: &str, store_id: u32) {
        let cmd: Command = serde_json::from_value(json!({
            "actor": "contractor_ion", "actor_type": "human", "token": token,
            "store_id": store_id, "field": "defrost", "value": true,
        }))
        .unwrap();
        gate::handle(state, &cmd);
    }

    fn run(state: &mut AppState, ticks: u64) {
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..ticks {
            test_fleet::tick(state, &mut rng);
            coordinator::observe(state);
        }
    }

    fn alerts<'a>(state: &'a AppState, reason: &str) -> Vec<&'a str> {
        state
            .events
            .iter()
            .filter(|e| e.kind == EventKind::Alert && e.reason == reason)
            .map(|e| e.detail.as_str())
            .collect()
    }

    #[test]
    fn switching_the_defense_is_reported_and_off_always_is() {
        let mut state = AppState::new();
        state.set_defense(true); // already on: nothing changed
        assert!(alerts(&state, "settings_changed").is_empty());
        state.set_defense(false);
        state.set_defense(false);
        state.set_defense(true);
        assert_eq!(
            alerts(&state, "settings_changed"),
            [
                "settings changed by owner: defense on -> off",
                "settings changed by owner: defense off -> off",
                "settings changed by owner: defense off -> on",
            ]
        );
    }

    #[test]
    fn switching_normal_operations_is_reported_when_it_changes() {
        let mut state = AppState::new();
        state.set_normal(true);
        state.set_normal(false);
        state.set_normal(false);
        state.set_normal(true);
        assert_eq!(
            alerts(&state, "settings_changed"),
            [
                "settings changed by owner: normal_ops on -> off",
                "settings changed by owner: normal_ops off -> on",
            ]
        );
    }

    #[test]
    fn unlocking_is_reported_when_it_unlocks_something() {
        let mut state = AppState::new();
        state.unlock();
        assert!(alerts(&state, "settings_changed").is_empty());
        state.enter_safe_mode(|s| s.id == 3 || s.id == 7);
        state.unlock();
        assert_eq!(
            alerts(&state, "settings_changed"),
            ["settings changed by owner: safe_mode_stores 3, 7 -> none"]
        );
    }

    #[test]
    fn every_changed_limit_is_reported_with_old_and_new() {
        let mut state = AppState::new();
        let put = |state: &mut AppState, body| {
            config::update(state, &serde_json::from_value(body).unwrap()).map(|ids| ids.len())
        };
        let body = json!({ "kw_limit": 120, "daily_limit": 6000,
            "stores": [{ "id": 2, "hard_cap_kw": 10 }] });
        assert_eq!(put(&mut state, body.clone()).ok(), Some(2));
        assert_eq!(
            alerts(&state, "settings_changed"),
            [
                "settings changed by owner: kw_limit 100 -> 120",
                "settings changed by owner: hard_cap_kw of store 2 25 -> 10",
            ]
        );
        let on_store_2 = state
            .events
            .iter()
            .filter(|e| e.kind == EventKind::Alert && e.store_id == Some(2));
        assert_eq!(on_store_2.count(), 1);

        // Sending the same again, or something refused, changes nothing.
        assert_eq!(put(&mut state, body).ok(), Some(0));
        assert!(put(&mut state, json!({ "kw_limit": -1 })).is_err());
        assert_eq!(alerts(&state, "settings_changed").len(), 2);
    }

    #[test]
    fn a_full_budget_is_reported_once_per_spell() {
        let mut state = AppState::new();
        for store_id in 1..=10 {
            defrost(&mut state, "tok-ion", store_id);
        }
        assert!(state.budget.kw_at_risk > 80.0);
        run(&mut state, 20);
        assert_eq!(alerts(&state, "kw_budget_high").len(), 1);

        // Back below, then above again: a new incident.
        run(&mut state, 600);
        assert_eq!(state.budget.kw_at_risk, 0.0);
        state.reset();
        for store_id in 1..=10 {
            defrost(&mut state, "tok-ion", store_id);
        }
        assert_eq!(alerts(&state, "kw_budget_high").len(), 1);
        state.budget.kw_at_risk = 0.0;
        check_budget(&mut state);
        state.budget.kw_at_risk = 90.0;
        check_budget(&mut state);
        assert_eq!(alerts(&state, "kw_budget_high").len(), 2);
    }

    #[test]
    fn exactly_eighty_percent_is_not_reported() {
        let mut state = AppState::new();
        state.budget.kw_at_risk = 80.0;
        check_budget(&mut state);
        assert!(alerts(&state, "kw_budget_high").is_empty());
    }

    #[test]
    fn repeated_blocks_raise_one_alert_naming_the_stores() {
        let mut state = AppState::new();
        // Stores 11–20 are not Ion's.
        defrost(&mut state, "tok-ion", 11);
        defrost(&mut state, "tok-ion", 12);
        assert!(alerts(&state, "repeated_blocks").is_empty());
        for store_id in 13..=20 {
            defrost(&mut state, "tok-ion", store_id);
        }
        assert_eq!(
            alerts(&state, "repeated_blocks"),
            ["possible attack: contractor_ion blocked on stores 11, 12, 13"]
        );

        // After a quiet spell the next burst is a new incident.
        run(&mut state, BLOCK_WINDOW_TICKS + 1);
        for store_id in 14..=16 {
            defrost(&mut state, "tok-ion", store_id);
        }
        assert_eq!(alerts(&state, "repeated_blocks").len(), 2);
    }

    #[test]
    fn blocks_far_apart_are_not_an_attack() {
        let mut state = AppState::new();
        for store_id in 11..=16 {
            defrost(&mut state, "tok-ion", store_id);
            run(&mut state, BLOCK_WINDOW_TICKS / 2 + 1);
        }
        assert!(alerts(&state, "repeated_blocks").is_empty());
    }

    #[test]
    fn wrong_tokens_are_not_blamed_on_the_real_actor() {
        let mut state = AppState::new();
        for store_id in 1..=3 {
            defrost(&mut state, "guess", store_id);
        }
        assert_eq!(
            alerts(&state, "repeated_blocks"),
            ["possible attack: unauthenticated caller using the name contractor_ion blocked on stores 1, 2, 3"]
        );
    }

    #[test]
    fn a_honeypot_visit_and_its_consequences_are_each_reported_once() {
        let mut state = AppState::new();
        for session in ["a", "b", "c"] {
            honeypot::login(&mut state, session.into(), "contractor_ion", "tok-ion");
        }
        assert_eq!(alerts(&state, "honeypot_login").len(), 1);
        honeypot::change(&mut state, Some("a"), "defrost", "true");
        honeypot::change(&mut state, Some("b"), "defrost", "true");
        assert_eq!(alerts(&state, "honeypot_change").len(), 1);
        assert_eq!(alerts(&state, "token_revoked").len(), 1);
    }

    #[test]
    fn an_inconsistent_reading_is_reported_once() {
        let mut state = AppState::new();
        defrost(&mut state, "tok-ion", 1);
        run(&mut state, 20);
        state.spoof_sensor(1, -18.0);
        run(&mut state, 100);
        let found = alerts(&state, "inconsistent_reading");
        assert_eq!(found.len(), 1);
        assert!(found[0].starts_with("store 1: physically inconsistent reading"));
    }

    #[test]
    fn routine_work_alone_never_looks_like_an_attack() {
        let mut state = AppState::new();
        let mut rng = StdRng::seed_from_u64(7);
        // Two hours of normal operations on a hot day.
        for _ in 0..14_400 {
            test_fleet::tick(&mut state, &mut rng);
            coordinator::observe(&mut state);
            normal::tick(&mut state, &mut rng);
        }
        assert!(state.events.iter().any(|e| e.kind == EventKind::Allowed));
        assert!(state.events.iter().all(|e| e.kind != EventKind::Alert));
    }

    #[test]
    fn alerts_are_queued_for_telegram_and_survive_a_reset() {
        let mut state = AppState::new();
        let (sender, receiver) = mpsc::sync_channel(10);
        state.alerts.connect(sender);
        state.reset();
        honeypot::login(&mut state, "a".into(), "nobody", "x");
        let sent = receiver.try_recv().unwrap();
        assert_eq!(sent, alerts(&state, "honeypot_login")[0]);
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn a_full_telegram_queue_does_not_stop_the_gate() {
        let mut state = AppState::new();
        let (sender, _receiver) = mpsc::sync_channel(1);
        state.alerts.connect(sender);
        for store_id in 1..=20 {
            defrost(&mut state, "tok-ion", store_id);
        }
        assert!(alerts(&state, "repeated_blocks").len() == 1);
        assert!(alerts(&state, "kw_budget_high").len() == 1);
    }
}
